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
use tracing::{info, warn};
use vpngw_evidence::control::{
    ActorKind, DecisionReason, Justification, NoActionReason, Trigger,
};
use vpngw_evidence::ids::{ActionId, DecisionId, SnapshotId};
use vpngw_evidence::schema::{
    ActionCompleted, ActionFailed, ActionPlanned, ActionSkipped, ActionStarted, DecisionComputed,
    DriftDetected, Event, Origin, SnapshotPurpose,
};
use vpngw_evidence::sink::{SnapshotRequest, TraceSink};

use crate::actors::Kernel;
use crate::controller::diff::{diff, Action, Subsystem};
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
    /// one that failed. A *firewall* failure stops everything: the ordering exists because
    /// nothing downstream is safe without it, so carrying on to create `wg0` after failing to
    /// install the kill-switch would be doing the one thing the ordering was for.
    ///
    /// Before the client-facing device is created, the firewall is observed again and checked
    /// against [`crate::net::firewall::effective_protection`]. Ordering alone does not prove
    /// protection: the firewall action can report success having installed a table that is
    /// missing the kill-switch chain, or one left over from an earlier policy. The device is
    /// what makes client ingress possible, so that is where the check belongs.
    pub(crate) async fn run<K: Kernel>(
        &self,
        kernel: &K,
        round: &Round,
        pass: u64,
        generation: u64,
        plan: &PolicyPlan,
    ) -> Result<Outcome> {
        let mut out = Outcome::default();
        let mut blocked: Option<(Subsystem, ActionId)> = None;
        // Taken at most once, and only if this round is going to create the device.
        let mut checkpointed = false;

        for planned in &round.actions {
            let subsystem = planned.action.subsystem();
            if let Some((failed_subsystem, because)) = blocked {
                if failed_subsystem == subsystem || failed_subsystem == Subsystem::Firewall {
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

            // The gate. Only for the write that makes client ingress possible, and only once.
            let refused = if matches!(planned.action, Action::RestoreDevice) && !checkpointed {
                checkpointed = true;
                self.checkpoint(kernel, round.decision, pass, generation, plan).await?
            } else {
                None
            };

            let result = match refused {
                Some(why) => Err(anyhow::anyhow!(
                    "refused to create {}: the firewall does not protect the client path — {why}",
                    plan.device.iface
                )),
                None => kernel.perform(&ctx_for(planned, &self.sink), &planned.action, plan).await,
            };

            match result {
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

    /// Observe the firewall between the actions that build it and the one that opens the door.
    ///
    /// Returns `Some(why)` when the client path is not protected. An observation that fails is
    /// treated as a refusal too: not knowing whether the kill-switch is armed is not a reason to
    /// proceed as though it were.
    async fn checkpoint<K: Kernel>(
        &self,
        kernel: &K,
        decision: DecisionId,
        pass: u64,
        generation: u64,
        plan: &PolicyPlan,
    ) -> Result<Option<String>> {
        let state = match kernel.observe(plan, SnapshotPurpose::Standalone).await {
            Ok(state) => state,
            Err(e) => return Ok(Some(format!("it could not be observed: {e}"))),
        };

        // On the record, with the drift the controller itself read from it, so the evidence
        // shows what the gate was looking at rather than only what it concluded.
        let now_ns = self.sink.elapsed_ns();
        let taken_ns = now_ns.saturating_sub(state.taken_at.elapsed().as_nanos() as u64);
        let id = self.sink.snapshot(SnapshotRequest {
            purpose: SnapshotPurpose::Standalone,
            pass: Some(pass),
            caused_by: Some(decision),
            record: &|| convert::snapshot(&state, taken_ns),
        })?;
        let seen = diff(plan, &state);
        self.sink.emit(
            Origin::Controller,
            Some(generation),
            Event::DriftDetected(DriftDetected {
                pass: Some(pass),
                snapshot_id: id,
                purpose: SnapshotPurpose::Standalone,
                drift: seen.drift.iter().map(convert::drift).collect(),
            }),
        )?;
        match crate::net::firewall::effective_protection(&state.firewall, &plan.firewall) {
            Ok(()) => {
                info!(iface = %plan.device.iface, "firewall verified before creating the device");
                Ok(None)
            }
            Err(why) => Ok(Some(why)),
        }
    }
}

/// The permission an actor needs, minted for one planned action.
fn ctx_for(planned: &Planned, sink: &Arc<dyn TraceSink>) -> ActionCtx {
    ActionCtx::new(planned.id, planned.actor, sink.clone())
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
