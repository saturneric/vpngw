//! The execution boundary.
//!
//! Every reconciliation action passes through here, and there is no other way to reach
//! [`Kernel::perform`]: an actor needs an [`ActionCtx`], whose constructor is private to this
//! module, and an [`ActionCtx`] is only ever handed out by [`Executor::run`]. Tracing is
//! therefore not something a call site can forget — an action that is not executed here cannot
//! be executed at all.
//!
//! The executor emits the whole lifecycle:
//!
//! ```text
//! ActionPlanned -> ActionStarted -> KernelWrite* -> ActionCompleted | ActionFailed
//!                                                 \ ActionSkipped
//! ```
//!
//! `ActionSkipped` matters as much as the rest. When one action in a subsystem fails, the
//! remaining ones there are usually dependent and are not attempted; recording that they were
//! *not tried* keeps them from looking like actions that succeeded, which is what stops a
//! generation from being called converged on the strength of work nobody did.

use std::sync::Arc;

use anyhow::Result;
use tracing::warn;
use vpngw_evidence::control::{
    ActorKind, DecisionReason, Justification, NoActionReason, Trigger,
};
use vpngw_evidence::ids::{ActionId, DecisionId, SnapshotId};
use vpngw_evidence::schema::{
    ActionCompleted, ActionFailed, ActionPlanned, ActionSkipped, ActionStarted, DecisionComputed,
    Event, Origin,
};
use vpngw_evidence::sink::TraceSink;

use crate::actors::Kernel;
use crate::controller::diff::{Action, Subsystem};
use crate::net::authority::MutationAuthority;
use crate::net::plan::PolicyPlan;
use crate::verify::convert;

/// Proof that an actor is running inside a planned, recorded action.
///
/// The only source of reconciliation [`MutationAuthority`], and therefore the only way for an
/// actor to change kernel state at all.
pub struct ActionCtx {
    id: ActionId,
    actor: ActorKind,
    sink: Arc<dyn TraceSink>,
}

impl ActionCtx {
    /// Private on purpose: see the module docs.
    fn new(id: ActionId, actor: ActorKind, sink: Arc<dyn TraceSink>) -> ActionCtx {
        ActionCtx { id, actor, sink }
    }

    pub fn id(&self) -> ActionId {
        self.id
    }

    /// Permission to change kernel state on this action's behalf.
    pub fn authority(&self) -> MutationAuthority {
        MutationAuthority::for_action(self.id, self.actor, self.sink.clone())
    }
}

/// One action the controller intends to carry out, and why.
pub(crate) struct Proposal {
    pub action: Action,
    pub justification: Justification,
}

/// A planned action, with its identity.
pub(crate) struct Planned {
    pub id: ActionId,
    pub action: Action,
    pub actor: ActorKind,
}

/// One decision and the actions it selected.
pub(crate) struct Round {
    pub decision: DecisionId,
    pub actions: Vec<Planned>,
}

/// What happened when a round was carried out.
#[derive(Default)]
pub(crate) struct Outcome {
    /// Human-readable failures, for the published status.
    pub failed: Vec<String>,
    pub failed_ids: Vec<ActionId>,
    pub skipped_ids: Vec<ActionId>,
}

pub(crate) struct Executor {
    sink: Arc<dyn TraceSink>,
}

impl Executor {
    pub(crate) fn new(sink: Arc<dyn TraceSink>) -> Executor {
        Executor { sink }
    }

    /// Publish the conclusion the controller drew, and announce the actions it chose.
    ///
    /// Ids are allocated before the decision is emitted, so a decision can name the actions it
    /// selected. Those actions are introduced by the `ActionPlanned` events that follow — the
    /// one place the trace refers forward, and it does so because the causality runs that way.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn decide(
        &self,
        pass: u64,
        trigger: Trigger,
        generation: u64,
        observed_snapshot: SnapshotId,
        reasons: Vec<DecisionReason>,
        proposals: Vec<Proposal>,
        no_action_because: Option<NoActionReason>,
        plan: &PolicyPlan,
    ) -> Result<Round> {
        let decision = self.sink.alloc_decision();
        let ids: Vec<ActionId> = proposals.iter().map(|_| self.sink.alloc_action()).collect();

        self.sink.emit(
            Origin::Controller,
            Some(generation),
            Event::DecisionComputed(DecisionComputed {
                decision_id: decision,
                pass,
                trigger,
                desired_generation: generation,
                observed_snapshot,
                reasons,
                actions: ids.clone(),
                no_action_because,
            }),
        )?;

        let mut actions = Vec::with_capacity(proposals.len());
        for (id, p) in ids.into_iter().zip(proposals) {
            let actor = actor_of(&p.action);
            self.sink.emit(
                Origin::Controller,
                Some(generation),
                Event::ActionPlanned(ActionPlanned {
                    action_id: id,
                    decision_id: decision,
                    actor,
                    kind: convert::action_kind(&p.action, plan),
                    justification: p.justification,
                }),
            )?;
            actions.push(Planned { id, action: p.action, actor });
        }
        Ok(Round { decision, actions })
    }

    /// Carry out a round in subsystem order.
    ///
    /// A failure stops that subsystem's remaining actions — they are usually dependent on the
    /// one that failed — but later subsystems still get their turn. The ordering itself is the
    /// fail-closed guarantee: the firewall goes in before anything can forward, and the device
    /// comes last.
    pub(crate) async fn run<K: Kernel>(
        &self,
        kernel: &K,
        round: &Round,
        generation: u64,
        plan: &PolicyPlan,
    ) -> Result<Outcome> {
        let mut out = Outcome::default();
        let mut blocked: Option<(Subsystem, ActionId)> = None;

        for planned in &round.actions {
            let subsystem = planned.action.subsystem();
            if let Some((failed_subsystem, because)) = blocked {
                if failed_subsystem == subsystem {
                    self.sink.emit(
                        Origin::Controller,
                        Some(generation),
                        Event::ActionSkipped(ActionSkipped {
                            action_id: planned.id,
                            because,
                        }),
                    )?;
                    out.skipped_ids.push(planned.id);
                    continue;
                }
            }

            self.sink.emit(
                Origin::Controller,
                Some(generation),
                Event::ActionStarted(ActionStarted { action_id: planned.id, attempt: 1 }),
            )?;

            let ctx = ActionCtx::new(planned.id, planned.actor, self.sink.clone());
            match kernel.perform(&ctx, &planned.action, plan).await {
                Ok(()) => {
                    self.sink.emit(
                        Origin::Controller,
                        Some(generation),
                        Event::ActionCompleted(ActionCompleted {
                            action_id: planned.id,
                            attempt: 1,
                        }),
                    )?;
                }
                Err(e) => {
                    warn!(action = ?planned.action, error = %e, "reconcile action failed");
                    self.sink.emit(
                        Origin::Controller,
                        Some(generation),
                        Event::ActionFailed(ActionFailed {
                            action_id: planned.id,
                            attempt: 1,
                            error: e.to_string(),
                            diagnostics: None,
                        }),
                    )?;
                    out.failed.push(format!("{:?}: {e}", planned.action));
                    out.failed_ids.push(planned.id);
                    blocked = Some((subsystem, planned.id));
                }
            }
        }
        Ok(out)
    }
}

/// Which actor owns an action.
pub(crate) fn actor_of(action: &Action) -> ActorKind {
    match action.subsystem() {
        Subsystem::Firewall => ActorKind::Firewall,
        // `EgressRoutes` is an ordering phase, not another actor: the routing actor performs
        // both, and the evidence schema records who did the work rather than when.
        Subsystem::Routing | Subsystem::EgressRoutes => ActorKind::Routing,
        Subsystem::Upstream => ActorKind::Upstream,
        Subsystem::Device => ActorKind::Device,
    }
}
