//! Control-plane invariants: was the controller's reasoning honest, and did it stay in bounds?
//!
//! These are not a second reconciliation planner. Not one of them asks "given this snapshot,
//! which actions *should* have been chosen" — that question has exactly one implementation, in
//! the daemon, and a verifier that answered it too would just be a second thing to keep in
//! sync. What they ask instead is whether the controller's own account holds together: that a
//! decision cites state it actually observed, that an action addresses a difference somebody
//! recorded, that a success claim survives the next look at the kernel, and that nothing
//! changed the machine without authority to do so.

use std::collections::{BTreeMap, BTreeSet};

use crate::control::{
    ActionKind, ActorKind, DecisionReason, ExpectedEffect, Justification, MutationScope,
    NftCmdKind, NftObject, WriteOp,
};
use crate::ids::{ActionId, DriftId, StableKey};
use crate::invariant::InvariantId;
use crate::invariants::timeline::{Pass, Timeline};
use crate::reader::LoadedRun;
use crate::records::{DriftKind, ManagedStateProjection, SetKindRecord};
use crate::report::{CausalChain, Findings, Violation};
use crate::schema::{Event, Phase, SnapshotPurpose};

/// The chain for a violation found inside one pass.
fn chain_of(pass: &Pass) -> CausalChain {
    CausalChain {
        snapshot_before: pass.start_snapshot,
        decision: pass.decision,
        actions: pass.actions.clone(),
        snapshot_after: pass.residual_snapshot,
        drift: pass.residual_drift.iter().map(|d| d.id.clone()).collect(),
    }
}

/// Which subsystem a piece of managed state belongs to.
///
/// Used to decide whether a declared fault could account for a change: a fault that flushed the
/// firewall explains firewall state, and explains nothing about a peer.
fn area_of(subject: &StableKey) -> Option<ActorKind> {
    let s = subject.as_str();
    if s.starts_with("firewall") {
        Some(ActorKind::Firewall)
    } else if s.starts_with("policy-rule") || s.starts_with("default-route") {
        Some(ActorKind::Routing)
    } else if s.starts_with("device") || s.starts_with("peer") {
        Some(ActorKind::Device)
    } else if s.starts_with("upstream") {
        Some(ActorKind::Upstream)
    } else {
        None
    }
}

/// A generation may be published as observed only when it really was observed.
///
/// The claim under test is the one the API and `wait_converged` act on: converged, at this
/// generation. Making it requires an observation taken *after* the actions, showing no
/// outstanding work, with nothing having failed or been skipped, and with observation itself
/// having succeeded. "I could not look" must never buy the same conclusion as "I looked and it
/// was fine".
pub fn generation(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for pass in &tl.passes {
        let Some(at) = pass.phase_at else { continue };
        let claims_converged = pass.phase == Some(Phase::Converged)
            && pass.observed_generation == Some(pass.generation);
        if !claims_converged {
            continue;
        }
        f.checked(InvariantId::Generation);

        let mut problems: Vec<String> = Vec::new();
        if !pass.residual_seen {
            problems.push("no observation was taken after acting".into());
        }
        if pass.observe_failed {
            problems.push("an observation in this pass failed".into());
        }
        let outstanding: Vec<&str> =
            pass.actionable_residual().map(|d| d.detail.as_str()).collect();
        if !outstanding.is_empty() {
            problems.push(format!("drift remained: {}", outstanding.join("; ")));
        }
        if !pass.failed.is_empty() {
            problems.push(format!("{} action(s) failed", pass.failed.len()));
        }
        if !pass.skipped.is_empty() {
            problems.push(format!("{} action(s) were never attempted", pass.skipped.len()));
        }

        if !problems.is_empty() {
            f.violate(Violation {
                invariant: InvariantId::Generation,
                seq: run.seq_of(at),
                seq_end: None,
                message: format!(
                    "generation {} was published as converged, but {}",
                    pass.generation,
                    problems.join(", ")
                ),
                chain: chain_of(pass),
                flow: None,
                phase: pass.phase,
            });
        }
    }
}

/// A failed or abandoned action must not be followed by calling that generation converged.
pub fn failed_action_not_converged(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for pass in &tl.passes {
        if pass.failed.is_empty() && pass.skipped.is_empty() {
            continue;
        }
        let Some(at) = pass.phase_at else { continue };
        f.checked(InvariantId::FailedActionNotConverged);
        if pass.phase == Some(Phase::Converged)
            && pass.observed_generation == Some(pass.generation)
        {
            f.violate(Violation {
                invariant: InvariantId::FailedActionNotConverged,
                seq: run.seq_of(at),
                seq_end: None,
                message: format!(
                    "generation {} was called converged in a pass where {} action(s) failed \
                     and {} were never attempted",
                    pass.generation,
                    pass.failed.len(),
                    pass.skipped.len()
                ),
                chain: chain_of(pass),
                flow: None,
                phase: pass.phase,
            });
        }
    }
}

/// A decision that schedules mutation must be justified by state it actually observed.
pub fn decision_causality(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for (i, env) in run.events.iter().enumerate() {
        let Event::DecisionComputed(e) = &env.event else { continue };
        if e.actions.is_empty() {
            continue;
        }
        f.checked(InvariantId::DecisionCausality);
        let pass = tl.pass(e.pass);
        let mut problems: Vec<String> = Vec::new();

        if e.reasons.is_empty() {
            problems.push("it cites no reason at all".into());
        }
        if let Some(p) = pass {
            if p.start_snapshot != Some(e.observed_snapshot) {
                problems.push(format!(
                    "it cites {} rather than the observation this pass began with",
                    e.observed_snapshot
                ));
            }
            for reason in &e.reasons {
                if let DecisionReason::Drift { drift } = reason {
                    if !p.start_drift.iter().any(|d| &d.id == drift) {
                        problems.push(format!(
                            "it cites {drift}, which that observation did not report"
                        ));
                    }
                }
            }
        }

        if !problems.is_empty() {
            f.violate(Violation {
                invariant: InvariantId::DecisionCausality,
                seq: run.seq_of(i),
                seq_end: None,
                message: format!(
                    "{} scheduled {} action(s) but {}",
                    e.decision_id,
                    e.actions.len(),
                    problems.join(", ")
                ),
                chain: pass.map(chain_of).unwrap_or_default(),
                flow: None,
                phase: pass.and_then(|p| p.phase),
            });
        }
    }
}

/// Every action belongs to a decision and addresses a difference that decision recorded.
pub fn action_justified(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    let reasons_by_decision: BTreeMap<_, _> = run
        .events
        .iter()
        .filter_map(|env| match &env.event {
            Event::DecisionComputed(e) => Some((e.decision_id, e.reasons.clone())),
            _ => None,
        })
        .collect();

    for (i, env) in run.events.iter().enumerate() {
        let Event::ActionPlanned(e) = &env.event else { continue };
        f.checked(InvariantId::ActionJustified);
        let mut problems: Vec<String> = Vec::new();

        match &e.justification {
            Justification::Drift { drift } if drift.is_empty() => {
                problems.push("it names no drift to repair".into());
            }
            Justification::Drift { drift } => {
                let cited = reasons_by_decision.get(&e.decision_id);
                for id in drift {
                    if let Some(reasons) = cited {
                        let mentioned = reasons.iter().any(
                            |r| matches!(r, DecisionReason::Drift { drift } if drift == id),
                        );
                        if !mentioned {
                            problems.push(format!(
                                "{id} is not among the reasons {} recorded",
                                e.decision_id
                            ));
                        }
                    }
                    match run.drift.get(id) {
                        Some(record) if !e.kind.repairs(record.kind) => problems.push(format!(
                            "{} is not a repair for {:?}",
                            e.kind, record.kind
                        )),
                        _ => {}
                    }
                }
            }
            Justification::Liveness { upstream, .. } => {
                let cited = reasons_by_decision.get(&e.decision_id);
                let mentioned = cited.is_some_and(|reasons| {
                    reasons.iter().any(
                        |r| matches!(r, DecisionReason::Liveness { upstream: u, .. } if u == upstream),
                    )
                });
                if !mentioned {
                    problems.push(format!(
                        "liveness of {upstream} is not among the reasons {} recorded",
                        e.decision_id
                    ));
                }
            }
        }

        if !problems.is_empty() {
            let pass = tl.pass_of_action(e.action_id);
            f.violate(Violation {
                invariant: InvariantId::ActionJustified,
                seq: run.seq_of(i),
                seq_end: None,
                message: format!("{} was planned but {}", e.action_id, problems.join(", ")),
                chain: pass.map(chain_of).unwrap_or_default(),
                flow: None,
                phase: pass.and_then(|p| p.phase),
            });
        }
    }
}

/// An actor may write only what its action names.
///
/// Blast radius, not bookkeeping. The routing actor installs the rule it was asked for and
/// nothing else; no action deletes a link, because that is teardown's job alone; and the
/// resolver may add elements to a dynamic set and may not create, flush or remove one.
pub fn action_scope(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for (i, env) in run.events.iter().enumerate() {
        let Event::KernelWrite(w) = &env.event else { continue };
        match &w.scope {
            MutationScope::Action { action } => {
                let Some(planned) = tl.planned.get(action) else { continue };
                f.checked(InvariantId::ActionScope);
                if !planned.kind.allows(&w.op, &w.target) {
                    let pass = tl.pass_of_action(*action);
                    f.violate(Violation {
                        invariant: InvariantId::ActionScope,
                        seq: run.seq_of(i),
                        seq_end: None,
                        message: format!(
                            "{action} ({}) wrote {}, which is outside what it was allowed to touch",
                            planned.kind, w.target
                        ),
                        chain: pass.map(chain_of).unwrap_or_default(),
                        flow: None,
                        phase: tl.phase_at(i),
                    });
                }
            }
            MutationScope::Resolver { set } => {
                f.checked(InvariantId::ActionScope);
                let dynamic_here = tl
                    .plan_at(run, i)
                    .map(|p| {
                        p.firewall
                            .sets
                            .iter()
                            .filter(|s| matches!(s.kind, SetKindRecord::Dynamic))
                            .map(|s| s.name.clone())
                            .collect::<BTreeSet<_>>()
                    })
                    .unwrap_or_default();
                let touched = w.target.set_elements();
                let ok = touched.is_some_and(|name| dynamic_here.contains(name))
                    // The label a steered answer carries names its v4/v6 pair.
                    || set.split('+').any(|n| dynamic_here.contains(n));
                if !ok || touched.is_none() {
                    f.violate(Violation {
                        invariant: InvariantId::ActionScope,
                        seq: run.seq_of(i),
                        seq_end: None,
                        message: format!(
                            "the resolver wrote {}, but its authority covers only element \
                             additions to a dynamic set the plan declares",
                            w.target
                        ),
                        chain: CausalChain::default(),
                        flow: None,
                        phase: tl.phase_at(i),
                    });
                }
            }
            MutationScope::Teardown | MutationScope::Harness => {}
        }
    }
}

/// A successful action must achieve what its kind promises.
///
/// Not "erase every trace of the problem in one pass" — that would contradict incremental
/// convergence, where restoring a device legitimately leaves its peers to the same pass's later
/// actions, and re-dialling an endpoint that has not moved is a genuine no-op. Each kind
/// carries its own expectation; what is forbidden is reporting success and achieving nothing,
/// or leaving the very thing it was fixing worse than before.
pub fn action_effect(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for (i, env) in run.events.iter().enumerate() {
        let Event::ActionCompleted(done) = &env.event else { continue };
        let Some(planned) = tl.planned.get(&done.action_id) else { continue };
        let Some(pass) = tl.pass_of_action(done.action_id) else { continue };

        // A newer desired state supersedes the old target: the drift it was fixing is no
        // longer the question.
        let residual_at = pass.phase_at.unwrap_or(i);
        if tl.generation_changed_between(i, residual_at) {
            continue;
        }
        // Without an observation after the fact, nothing is known either way.
        if !pass.residual_seen {
            f.undecided(InvariantId::ActionEffect);
            continue;
        }
        f.checked(InvariantId::ActionEffect);

        let justifying: Vec<DriftId> = planned.justification.drift_ids().to_vec();
        let remaining: Vec<&DriftId> =
            justifying.iter().filter(|id| pass.residual_contains(id)).collect();

        let failure = match planned.kind.expected_effect() {
            ExpectedEffect::AllResolved if !remaining.is_empty() => Some(format!(
                "reported success, but {} of the {} problem(s) it was repairing are still there",
                remaining.len(),
                justifying.len()
            )),
            ExpectedEffect::PrimaryResolved(kind) => {
                let primary_left = remaining
                    .iter()
                    .filter(|id| run.drift.get(**id).is_some_and(|d| d.kind == kind))
                    .count();
                (primary_left > 0).then(|| {
                    format!("reported success, but {kind:?} is still outstanding")
                })
            }
            ExpectedEffect::Decreases if remaining.len() >= justifying.len().max(1) => {
                Some(format!(
                    "reported success, but all {} problem(s) it was repairing are still there",
                    justifying.len()
                ))
            }
            _ => None,
        };

        if let Some(message) = failure {
            f.violate(Violation {
                invariant: InvariantId::ActionEffect,
                seq: run.seq_of(i),
                seq_end: pass.phase_at.map(|x| run.seq_of(x)),
                message: format!("{} ({}) {message}", done.action_id, planned.kind),
                chain: chain_of(pass),
                flow: None,
                phase: pass.phase,
            });
            continue;
        }

        // Regression: the action made more of the very problem it was sent to fix.
        let started_with: BTreeSet<&DriftId> = pass.start_drift.iter().map(|d| &d.id).collect();
        let created: Vec<&str> = pass
            .residual_drift
            .iter()
            .filter(|d| planned.kind.repairs(d.kind) && !started_with.contains(&d.id))
            .map(|d| d.detail.as_str())
            .collect();
        if !created.is_empty() {
            f.violate(Violation {
                invariant: InvariantId::ActionEffect,
                seq: run.seq_of(i),
                seq_end: pass.phase_at.map(|x| run.seq_of(x)),
                message: format!(
                    "{} ({}) reported success and left new problems of the kind it repairs: {}",
                    done.action_id,
                    planned.kind,
                    created.join("; ")
                ),
                chain: chain_of(pass),
                flow: None,
                phase: pass.phase,
            });
        }
    }
}

/// Nothing changes the machine without authority, and every observed change is accounted for.
///
/// Two halves, because either alone is escapable. The first checks that recorded writes sit
/// inside the action they claim — a write attributed to an action that had already finished is
/// not that action's work. The second compares what the kernel actually looked like between one
/// observation and the next, so a change nobody recorded at all is caught even though, by
/// definition, it left no trace in the stream.
pub fn no_untraced_mutation(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    // --- writes must sit inside the action they name ---
    let mut window: BTreeMap<ActionId, (Option<usize>, Option<usize>)> = BTreeMap::new();
    for (i, env) in run.events.iter().enumerate() {
        match &env.event {
            Event::ActionStarted(e) => window.entry(e.action_id).or_default().0 = Some(i),
            Event::ActionCompleted(e) => window.entry(e.action_id).or_default().1 = Some(i),
            Event::ActionFailed(e) => window.entry(e.action_id).or_default().1 = Some(i),
            _ => {}
        }
    }
    for (i, env) in run.events.iter().enumerate() {
        let Event::KernelWrite(w) = &env.event else { continue };
        let MutationScope::Action { action } = &w.scope else { continue };
        f.checked(InvariantId::NoUntracedMutation);
        let (started, finished) = window.get(action).copied().unwrap_or((None, None));
        let inside = started.is_some_and(|s| i > s) && finished.is_none_or(|e| i < e);
        if !inside {
            let pass = tl.pass_of_action(*action);
            f.violate(Violation {
                invariant: InvariantId::NoUntracedMutation,
                seq: run.seq_of(i),
                seq_end: None,
                message: format!(
                    "a write claiming {action}'s authority happened outside that action's \
                     execution, so nothing licensed it"
                ),
                chain: pass.map(chain_of).unwrap_or_default(),
                flow: None,
                phase: tl.phase_at(i),
            });
        }
    }

    // --- observed changes must have someone to account for them ---
    let mut snapshots: Vec<(usize, crate::ids::SnapshotId)> = Vec::new();
    for (i, env) in run.events.iter().enumerate() {
        if let Event::KernelSnapshotObserved(e) = &env.event {
            snapshots.push((i, e.snapshot_id));
        }
    }

    for pair in snapshots.windows(2) {
        let (from_at, from_id) = pair[0];
        let (to_at, to_id) = pair[1];
        let (Some(a), Some(b)) = (run.snapshots.get(&from_id), run.snapshots.get(&to_id)) else {
            continue;
        };
        let Some(plan) = tl.plan_at(run, to_at) else { continue };

        let before = ManagedStateProjection::of(a, plan);
        let after = ManagedStateProjection::of(b, plan);
        let changes = before.changes(&after);
        if changes.is_empty() {
            f.checked(InvariantId::NoUntracedMutation);
            continue;
        }

        // Which actions completed in this window, and what they could account for.
        let completed: Vec<&ActionKind> = run.events[from_at..=to_at]
            .iter()
            .filter_map(|env| match &env.event {
                Event::ActionCompleted(e) => tl.planned.get(&e.action_id).map(|p| &p.kind),
                _ => None,
            })
            .collect();

        for change in changes {
            f.checked(InvariantId::NoUntracedMutation);
            if completed.iter().any(|k| k.covers(&change.subject)) {
                continue;
            }
            // A declared fault owns the damage it did. Without this, a deliberate break would
            // trip this invariant too, and a negative test could not show which one it proves.
            if area_of(&change.subject).is_some_and(|area| tl.fault_covers(to_at, area)) {
                continue;
            }
            f.violate(Violation {
                invariant: InvariantId::NoUntracedMutation,
                seq: run.seq_of(to_at),
                seq_end: None,
                message: format!(
                    "kernel state changed between {from_id} and {to_id} with no action or \
                     declared fault to account for it — {change}"
                ),
                chain: CausalChain {
                    snapshot_before: Some(from_id),
                    snapshot_after: Some(to_id),
                    ..CausalChain::default()
                },
                flow: None,
                phase: tl.phase_at(to_at),
            });
        }
    }
}

/// A static policy refresh must not erase live resolver-owned steering state.
///
/// The whole reason the firewall actor updates in place instead of re-rendering the table: a
/// reset would cascade away every address the resolver has learned, silently reverting cached
/// destinations to the default egress. That is a routing change nobody asked for.
pub fn dynamic_state_preserved(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for (i, env) in run.events.iter().enumerate() {
        let Event::KernelWrite(w) = &env.event else { continue };
        let MutationScope::Action { action } = &w.scope else { continue };
        let Some(planned) = tl.planned.get(action) else { continue };
        if !matches!(planned.kind, ActionKind::UpdateFirewallPolicy { .. }) {
            continue;
        }
        let WriteOp::NftApply { cmds } = &w.op else { continue };
        f.checked(InvariantId::DynamicStatePreserved);

        let wanted: BTreeSet<String> = tl
            .plan_at(run, i)
            .map(|p| {
                p.firewall
                    .sets
                    .iter()
                    .filter(|s| matches!(s.kind, SetKindRecord::Dynamic))
                    .map(|s| s.name.clone())
                    .collect()
            })
            .unwrap_or_default();

        for cmd in cmds {
            let destructive = matches!(cmd.cmd, NftCmdKind::Delete | NftCmdKind::Flush);
            if !destructive {
                continue;
            }
            let hits_dynamic = match cmd.object {
                NftObject::Set => wanted.contains(&cmd.name),
                // Resetting the whole table takes every dynamic set with it.
                NftObject::Table => !wanted.is_empty(),
                _ => false,
            };
            if hits_dynamic {
                let pass = tl.pass_of_action(*action);
                f.violate(Violation {
                    invariant: InvariantId::DynamicStatePreserved,
                    seq: run.seq_of(i),
                    seq_end: None,
                    message: format!(
                        "a static policy refresh issued {:?} {:?} {}, discarding resolver-learned \
                         steering the plan still wants",
                        cmd.cmd, cmd.object, cmd.name
                    ),
                    chain: pass.map(chain_of).unwrap_or_default(),
                    flow: None,
                    phase: tl.phase_at(i),
                });
            }
        }
    }
}

/// The controller's account of the kernel must match an independent look at it.
///
/// Every other control-plane invariant reasons from snapshots the controller produced. If those
/// were wrong — or invented — the rest would be checking a story against itself. This is the
/// one check that does not take the daemon's word for what is there.
pub fn snapshot_fidelity(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for (snapshot_id, readback) in &run.readbacks {
        let Some(observed) = run.snapshots.get(snapshot_id) else { continue };
        let at = run.snapshot_at.get(snapshot_id).copied().unwrap_or(0);
        let Some(plan) = tl.plan_at(run, at) else { continue };
        f.checked(InvariantId::SnapshotFidelity);

        let mine: BTreeSet<_> = observed
            .routing
            .rules
            .iter()
            .filter(|r| plan.owns_rule(r))
            .cloned()
            .collect();
        let theirs: BTreeSet<_> =
            readback.rules.iter().filter(|r| plan.owns_rule(r)).cloned().collect();
        let tables = plan.owned_tables();
        let my_routes: BTreeSet<_> = observed
            .routing
            .routes
            .iter()
            .filter(|r| tables.contains(&r.table))
            .cloned()
            .collect();
        let their_routes: BTreeSet<_> =
            readback.routes.iter().filter(|r| tables.contains(&r.table)).cloned().collect();

        let mut problems: Vec<String> = Vec::new();
        for r in mine.difference(&theirs) {
            problems.push(format!("claimed rule not present: {r}"));
        }
        for r in theirs.difference(&mine) {
            problems.push(format!("rule present but unreported: {r}"));
        }
        for r in my_routes.difference(&their_routes) {
            problems.push(format!("claimed route not present: {r}"));
        }
        for r in their_routes.difference(&my_routes) {
            problems.push(format!("route present but unreported: {r}"));
        }

        if !problems.is_empty() {
            f.violate(Violation {
                invariant: InvariantId::SnapshotFidelity,
                seq: run.seq_of(at),
                seq_end: None,
                message: format!(
                    "{snapshot_id} does not match an independent read of the kernel — {}",
                    problems.join("; ")
                ),
                chain: CausalChain {
                    snapshot_before: Some(*snapshot_id),
                    ..CausalChain::default()
                },
                flow: None,
                phase: tl.phase_at(at),
            });
        }
    }
}

/// Localized drift should not provoke wholesale rebuilds.
///
/// Reported, never fatal. Incremental reconciliation is a design property worth watching, but a
/// legitimate change of strategy must not invalidate every bundle ever stored — so this is
/// classified as architecture and kept out of the verdict.
pub fn action_minimality(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for (i, env) in run.events.iter().enumerate() {
        match &env.event {
            // A policy refresh that resets the table is not a refresh.
            Event::KernelWrite(w) => {
                let MutationScope::Action { action } = &w.scope else { continue };
                let Some(planned) = tl.planned.get(action) else { continue };
                if !matches!(planned.kind, ActionKind::UpdateFirewallPolicy { .. }) {
                    continue;
                }
                let WriteOp::NftApply { cmds } = &w.op else { continue };
                f.checked(InvariantId::ActionMinimality);
                if cmds.iter().any(|c| {
                    c.object == NftObject::Table
                        && matches!(c.cmd, NftCmdKind::Delete | NftCmdKind::Flush)
                }) {
                    f.violate(Violation {
                        invariant: InvariantId::ActionMinimality,
                        seq: run.seq_of(i),
                        seq_end: None,
                        message: "a static policy refresh reset the whole table".into(),
                        chain: tl.pass_of_action(*action).map(chain_of).unwrap_or_default(),
                        flow: None,
                        phase: tl.phase_at(i),
                    });
                }
            }
            // One missing object should not rebuild a subsystem.
            Event::ActionPlanned(e) => {
                let Some(pass) = tl.pass_of_action(e.action_id) else { continue };
                let localized = pass.start_drift.iter().filter(|d| !d.informational).all(|d| {
                    matches!(
                        d.kind,
                        DriftKind::PolicyRuleMissing
                            | DriftKind::PolicyRuleStale
                            | DriftKind::DefaultRouteMissing
                            | DriftKind::PeerMissing
                            | DriftKind::PeerStale
                            | DriftKind::PeerExtra
                    )
                });
                if !localized || pass.start_drift.is_empty() {
                    continue;
                }
                f.checked(InvariantId::ActionMinimality);
                if matches!(
                    e.kind,
                    ActionKind::InstallFirewallTable { .. } | ActionKind::RestoreDevice { .. }
                ) {
                    f.violate(Violation {
                        invariant: InvariantId::ActionMinimality,
                        seq: run.seq_of(i),
                        seq_end: None,
                        message: format!(
                            "{} rebuilds a subsystem for drift that was localized",
                            e.kind
                        ),
                        chain: chain_of(pass),
                        flow: None,
                        phase: pass.phase,
                    });
                }
            }
            _ => {}
        }
    }
}

/// A pass with no observation at all is worth noting even when nothing claims convergence.
pub fn observation_coverage(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for (i, env) in run.events.iter().enumerate() {
        if let Event::ObserveFailed(e) = &env.event {
            if e.purpose == SnapshotPurpose::PassResidual {
                let _ = i;
                let _ = run;
                let _ = tl;
                f.undecided(InvariantId::Generation);
            }
        }
    }
}
