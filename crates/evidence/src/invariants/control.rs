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
    NftCmdKind, NftObject, WriteOp, WriteTarget,
};
use crate::ids::{ActionId, DriftId, SnapshotId, StableKey};
use crate::invariant::InvariantId;
use crate::invariants::timeline::{Pass, Timeline};
use crate::reader::LoadedRun;
use crate::records::{
    DriftKind, FirewallSpecRecord, FirewallStateRecord, ManagedStateProjection, SetKindRecord,
};
use crate::report::{CausalChain, Findings, Violation};
use crate::schema::{Event, Phase};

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

/// Which subsystem a teardown write removed something from.
///
/// Coarser than an action's `covers`, deliberately: teardown removes a whole subsystem rather
/// than one named object, and demanding a per-object match would mean listing every consequence
/// of deleting a link — its addresses, its peers, its listen port — in a second place.
fn torn_area(target: &WriteTarget) -> Option<ActorKind> {
    match target {
        WriteTarget::NftTable { .. }
        | WriteTarget::NftSet { .. }
        | WriteTarget::NftSetElements { .. } => Some(ActorKind::Firewall),
        WriteTarget::Rule(_) | WriteTarget::Route(_) => Some(ActorKind::Routing),
        WriteTarget::Link { .. }
        | WriteTarget::Address { .. }
        | WriteTarget::WgDevice { .. }
        | WriteTarget::WgPeer { .. } => Some(ActorKind::Device),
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
    // Generations some pass has actually proved converged, so that a later pass may keep
    // publishing one without re-proving it.
    let mut proved: BTreeSet<u64> = BTreeSet::new();

    for pass in &tl.passes {
        let Some(at) = pass.phase_at else { continue };
        let claims_converged = pass.phase == Some(Phase::Converged)
            && pass.observed_generation == Some(pass.generation);
        if !claims_converged {
            // A pass that did not converge may still carry an observed generation forward, but
            // only one that was proved earlier. Publishing "the kernel looks like generation N"
            // out of a pass that never established it is the same false claim wearing a
            // different phase.
            if pass.generation > 0 && pass.observed_generation == Some(pass.generation) {
                f.checked(InvariantId::Generation);
                if !proved.contains(&pass.generation) {
                    f.violate(Violation {
                        invariant: InvariantId::Generation,
                        seq: run.seq_of(at),
                        seq_end: None,
                        message: format!(
                            "generation {} was published as observed in a pass that ended {}, \
                             and no earlier pass ever proved it",
                            pass.generation,
                            pass.phase.map(|p| p.to_string()).unwrap_or_else(|| "unknown".into())
                        ),
                        chain: chain_of(pass),
                        flow: None,
                        phase: pass.phase,
                    });
                }
            }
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
        // An observation taken before the actions it is supposed to be grading measures the
        // wrong moment. Position in the stream is the only ordering that means anything here.
        if let (Some(residual_at), Some(end)) = (pass.residual_at, pass.last_action_end) {
            if residual_at < end {
                problems.push(
                    "the observation it relied on was taken before its actions had finished"
                        .into(),
                );
            }
        }
        // "We looked and found nothing" is a report. An observation nobody compared against the
        // plan is not, and the two are the same empty list.
        if pass.residual_seen && !pass.residual_drift_reported {
            problems.push(
                "the observation after acting was never compared against the desired state".into(),
            );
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

        if problems.is_empty() {
            proved.insert(pass.generation);
            continue;
        }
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

    // `RunFinished.converged_at_end` is supplied by whatever produced the bundle, so it is a
    // claim about the run rather than evidence from it. Where a run that reconciled at all
    // claims to have ended converged without any published phase saying so, the question is not
    // settled — and an undecided run is not a pass.
    //
    // Scoped to runs with at least one pass on purpose. A data-plane harness that programs the
    // kernel itself and never starts a controller is not making this claim about a controller,
    // and grading it against phases it was never going to publish would say nothing.
    if !tl.passes.is_empty() && tl.claimed_converged_at_end == Some(true) && !tl.converged_at_end
    {
        f.undecided(InvariantId::Generation);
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

    // Which actions actually touched the kernel. A completed action that recorded no write at
    // all has, on its own evidence, changed nothing — so it cannot be what accounts for a
    // change. Without this, deleting the `KernelWrite` line from a bundle would leave the
    // remaining `ActionCompleted` covering the very state change the deleted write made.
    let mut wrote: BTreeSet<ActionId> = BTreeSet::new();
    for env in &run.events {
        if let Event::KernelWrite(w) = &env.event {
            if let MutationScope::Action { action } = &w.scope {
                wrote.insert(*action);
            }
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

        // Teardown is authority too, and it is the one that removes things. Its writes are
        // scoped `Teardown` rather than to an action — no reconciliation may delete the client
        // device, which is why `ActionKind::allows` refuses `LinkDel` outright — so without
        // this a clean shutdown reads as tampering. A daemon recording evidence and configured
        // to tear down on exit would have failed its own last pass, every time.
        let torn_down: BTreeSet<ActorKind> = run.events[from_at..=to_at]
            .iter()
            .filter_map(|env| match &env.event {
                Event::KernelWrite(w) if w.scope == MutationScope::Teardown => {
                    torn_area(&w.target)
                }
                _ => None,
            })
            .collect();

        // Which actions completed in this window, and what they could account for.
        let completed: Vec<&ActionKind> = run.events[from_at..=to_at]
            .iter()
            .filter_map(|env| match &env.event {
                Event::ActionCompleted(e) if wrote.contains(&e.action_id) => {
                    tl.planned.get(&e.action_id).map(|p| &p.kind)
                }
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
            let area = area_of(&change.subject);
            if area.is_some_and(|a| tl.fault_covers(to_at, a)) {
                continue;
            }
            // And a teardown owns what it removed.
            if area.is_some_and(|a| torn_down.contains(&a)) {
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

/// The controller's account of the kernel must match a second look at it.
///
/// Every other control-plane invariant reasons from snapshots the controller produced. If those
/// were wrong — or invented — the rest would be checking a story against itself. This is the one
/// check that does not take the daemon's word for what is there.
///
/// # Two claims, deliberately not one
///
/// What the comparison *proves* depends entirely on where the readback came from, so the
/// finding is filed under a different invariant depending on the run's provenance:
///
/// * [`InvariantId::SnapshotFidelity`] — the bundle came off a real kernel, where the readback
///   is an independent `ip -j rule` / `ip -j route` and the two sources can genuinely disagree.
/// * [`InvariantId::SnapshotConsistency`] — anywhere else. A fake kernel's `observe()` and
///   `readback()` are two views of one synthetic state, so agreement shows the observer does not
///   diverge from that state and nothing more. It catches an observer that fabricates from the
///   plan; it cannot corroborate that the state resembles a kernel.
///
/// Splitting them is what stops a fake-kernel bundle from presenting `INV-SNAPSHOT-FIDELITY:
/// holds` — a claim it is structurally unable to make.
pub fn snapshot_fidelity(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    let independent = run.source().is_real();
    let id = if independent {
        InvariantId::SnapshotFidelity
    } else {
        InvariantId::SnapshotConsistency
    };
    for (snapshot_id, readback) in &run.readbacks {
        let Some(observed) = run.snapshots.get(snapshot_id) else { continue };
        let at = run.snapshot_at.get(snapshot_id).copied().unwrap_or(0);
        let Some(plan) = tl.plan_at(run, at) else { continue };
        f.checked(id);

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
        // A readback is a raw dump, and the controller's `routes` are not: they hold only the
        // routes that are the ones the plan asked for, because a table pointing at some other
        // interface is a route the plan does not have and the controller reports as *missing*.
        // Comparing the raw list against that filtered one would turn every misrouted table into
        // a fidelity violation, when the controller's account of it is exactly right.
        let their_routes: BTreeSet<_> = readback
            .routes
            .iter()
            .filter(|r| plan.egress_for_table(r.table).is_some_and(|e| e.oif == r.oif))
            .cloned()
            .collect();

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
            let source = if independent {
                "an independent read of the kernel"
            } else {
                "the same model's own readback"
            };
            f.violate(Violation {
                invariant: id,
                seq: run.seq_of(at),
                seq_end: None,
                message: format!("{snapshot_id} does not match {source} — {}", problems.join("; ")),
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

/// Coming down must not open the window that coming up was careful to close.
///
/// The mirror of `INV-FIREWALL-FIRST`, and the ordering is inverted for the same reason. On the
/// way up the firewall goes in before anything can forward; on the way down the client interface
/// goes away before the firewall does. Remove the kill-switch first and there is an interval —
/// short, and entirely sufficient — where `wg0` is still up, still forwarding, and no longer
/// constrained.
///
/// Teardown scope only. A reconciliation never deletes the client device, which is why
/// `ActionKind::allows` refuses `LinkDel` outright; this is about the one path that does.
pub fn teardown_order(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    let mut device_gone: Option<usize> = None;
    let mut protection_gone: Option<(usize, String)> = None;

    for (i, env) in run.events.iter().enumerate() {
        let Event::KernelWrite(w) = &env.event else { continue };
        if w.scope != MutationScope::Teardown {
            continue;
        }
        let wg = tl.plan_at(run, i).map(|p| p.firewall.wg.clone());
        match (&w.op, &w.target) {
            (WriteOp::LinkDel, WriteTarget::Link { name })
                if wg.as_deref() == Some(name.as_str()) =>
            {
                if device_gone.is_none() {
                    device_gone = Some(i);
                }
            }
            (WriteOp::NftApply { cmds }, _)
                if cmds
                    .iter()
                    .any(|c| matches!(c.cmd, NftCmdKind::Delete | NftCmdKind::Flush)) =>
            {
                if protection_gone.is_none() {
                    protection_gone = Some((i, "the firewall".into()));
                }
            }
            (WriteOp::RuleDel, _) if protection_gone.is_none() => {
                protection_gone = Some((i, "a policy rule".into()));
            }
            _ => {}
        }
    }

    let Some((at, what)) = protection_gone else { return };
    f.checked(InvariantId::TeardownOrder);
    let ordered = device_gone.is_some_and(|d| d < at);
    if ordered {
        return;
    }
    let detail = match device_gone {
        Some(_) => "after".to_string(),
        None => "and the device was never removed at all".to_string(),
    };
    f.violate(Violation {
        invariant: InvariantId::TeardownOrder,
        seq: run.seq_of(at),
        seq_end: None,
        message: format!(
            "teardown removed {what} while the client interface was still up ({detail}) — for \
             that interval traffic could still enter and nothing was constraining where it went"
        ),
        chain: CausalChain::default(),
        flow: None,
        phase: tl.phase_at(at),
    });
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

/// A pass that acted must be able to see what it achieved.
///
/// The gap this closes is quiet and easy to miss: a pass whose post-action observation failed
/// reports nothing wrong, because it saw nothing at all. Every other control-plane invariant
/// then has nothing to object to, and the run comes out clean. Recording those passes as
/// *undecided* is what keeps "I could not look" from being scored the same as "I looked and it
/// was fine" — it is the difference between a pass and an inconclusive run.
///
/// Only the residual observation counts. A pass whose *first* observation failed never decided
/// anything and never acted, so there is no achievement to be blind to.
pub fn observation_coverage(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    let _ = run;
    for pass in &tl.passes {
        // A pass that never reached a decision did not act.
        if pass.decision.is_none() {
            continue;
        }
        if pass.residual_seen {
            f.checked(InvariantId::ObservationCoverage);
        } else if pass.observe_failed {
            f.undecided(InvariantId::ObservationCoverage);
        }
    }
}

/// Whether an observed firewall provides the fail-closed protection a plan asks for.
///
/// Narrow on purpose. This is not a second `diff()` and must never grow into one: it answers
/// exactly the safety question — is the client-facing path protected *right now*, for the policy
/// in force *right now* — and returns the first thing that is missing so a violation can say
/// which. A table existing is the least interesting part of the answer; a table with no
/// kill-switch chain, or one still carrying a previous generation's marks, is a table that
/// protects nothing.
pub fn effective_protection(
    observed: &FirewallStateRecord,
    plan: &FirewallSpecRecord,
) -> Result<(), String> {
    let Some(fw) = observed.present() else {
        return Err("the table is not there at all".into());
    };
    if plan.killswitch {
        if !fw.chains.contains("killswitch") {
            return Err("the kill-switch chain is missing".into());
        }
        if !fw.killswitch_rule {
            return Err("the kill-switch chain is there but its drop rule is not armed".into());
        }
    }
    if !fw.ct_save {
        return Err("conntrack mark saving is not installed, so pinned flows lose their egress"
            .into());
    }
    // Both demanded only of a plan that asked for them: `pin_default_flows` is absent from
    // pre-v4 plans and reads `false`, so older evidence keeps the verdict it was frozen with.
    // The invalid-state drop arrived in the same build, so the same flag dates it.
    if plan.pin_default_flows && !fw.ct_pin_default {
        return Err("established default-egress flows are not pinned, so a steering change can \
                    move one onto the uplink mid-flow"
            .into());
    }
    if plan.pin_default_flows && plan.killswitch && !fw.invalid_drop {
        return Err("invalid-state packets are not dropped, so they can leave un-NATed".into());
    }
    // As a set: nftables returns set elements ascending, whatever order they were installed
    // in, so an ordered comparison here would call a correct firewall ineffective.
    let same_marks = |a: &[u32], b: &[u32]| {
        let (mut a, mut b) = (a.to_vec(), b.to_vec());
        a.sort_unstable();
        b.sort_unstable();
        a == b
    };
    match &fw.ct_restore_marks {
        Some(marks) if same_marks(marks, &plan.known_marks) => {}
        Some(marks) => {
            return Err(format!(
                "the conntrack restore rule trusts {marks:?}, but this policy owns {:?}",
                plan.known_marks
            ))
        }
        None => return Err("no conntrack mark restore rule is installed".into()),
    }
    // Order is policy: every steering rule fires and the last write wins, so the comparison is
    // the whole sequence, name and mark together.
    let wanted: Vec<(&str, u32)> = plan
        .steer_order
        .iter()
        .filter_map(|n| plan.sets.iter().find(|s| &s.name == n).map(|s| (n.as_str(), s.mark)))
        .collect();
    let steering: Vec<(&str, u32)> =
        fw.premark_steering.iter().map(|s| (s.set.as_str(), s.mark)).collect();
    if steering != wanted {
        return Err(format!("steering evaluates {steering:?}, but this policy orders {wanted:?}"));
    }
    Ok(())
}

/// The controller's account of the WireGuard devices must match an independent read of them.
///
/// The sibling of `INV-SNAPSHOT-FIDELITY`, and the one with the better track record: both bugs
/// this project has found at the deployment tier were the controller *misreading* WireGuard
/// state rather than programming it wrongly — a private key compared in a representation the
/// kernel is free to change, and a zero pre-shared key not normalised to "absent". Each made the
/// controller see drift that was not there and repair it forever, and neither is visible from
/// inside a snapshot produced by the code being questioned.
///
/// Real kernels only, for the same reason fidelity is: `wg show dump` is an independent reader,
/// and a fake kernel has nothing to play that part.
///
/// Deliberately silent about handshake ages and byte counters. Those move on their own, and an
/// invariant that fired because a tunnel carried traffic between two reads would be noise.
pub fn device_fidelity(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    if !run.source().is_real() {
        return;
    }
    for (snapshot_id, readback) in &run.wg_readbacks {
        let Some(observed) = run.snapshots.get(snapshot_id) else { continue };
        let at = run.snapshot_at.get(snapshot_id).copied().unwrap_or(0);
        let Some(plan) = tl.plan_at(run, at) else { continue };
        f.checked(InvariantId::DeviceFidelity);

        let mut problems: Vec<String> = Vec::new();
        let iface = &plan.device.iface;
        match (observed.device.present(), readback.device(iface)) {
            (Some(mine), Some(theirs)) => {
                // The claim "the configured private key is installed" is checked against the
                // public key the kernel derived, which is the only part of a private key that
                // may be looked at. Both directions matter: claiming a match that is not there
                // hides a device nobody can talk to, and claiming a mismatch that is not there
                // is a repair that rewrites a correct key on every pass and never converges.
                if mine.private_key_matches != (theirs.public_key == plan.device.public_key) {
                    problems.push(format!(
                        "{iface} reported private_key_matches={}, and the kernel's public key \
                         {} the plan's",
                        mine.private_key_matches,
                        if theirs.public_key == plan.device.public_key {
                            "is"
                        } else {
                            "is not"
                        }
                    ));
                }
                if mine.listen_port != theirs.listen_port {
                    problems.push(format!(
                        "{iface} claims listen port {:?}, the kernel says {:?}",
                        mine.listen_port, theirs.listen_port
                    ));
                }
                let claimed: BTreeSet<&str> =
                    mine.peers.iter().map(|p| p.public_key.as_str()).collect();
                let actual: BTreeSet<&str> =
                    theirs.peers.iter().map(|p| p.public_key.as_str()).collect();
                for pk in claimed.difference(&actual) {
                    problems.push(format!("{iface} claims a peer {pk} the kernel does not have"));
                }
                for pk in actual.difference(&claimed) {
                    problems.push(format!("{iface} has a peer {pk} the controller did not report"));
                }
                for mine_peer in &mine.peers {
                    let Some(theirs_peer) =
                        theirs.peers.iter().find(|p| p.public_key == mine_peer.public_key)
                    else {
                        continue;
                    };
                    if mine_peer.allowed_ips != theirs_peer.allowed_ips {
                        problems.push(format!(
                            "peer {}: allowed ips reported {:?}, kernel has {:?}",
                            mine_peer.public_key, mine_peer.allowed_ips, theirs_peer.allowed_ips
                        ));
                    }
                    // The zero-key normalisation, checked rather than assumed: the kernel
                    // reports an all-zero pre-shared key for a peer that has none, and reading
                    // that as "a key is configured" is one of the two bugs this exists for.
                    if mine_peer.preshared_key != theirs_peer.preshared_key {
                        problems.push(format!(
                            "peer {}: reported preshared_key={}, kernel says {}",
                            mine_peer.public_key,
                            mine_peer.preshared_key,
                            theirs_peer.preshared_key
                        ));
                    }
                }
            }
            (Some(_), None) => {
                problems.push(format!("{iface} was reported present; the kernel has no such device"))
            }
            (None, Some(_)) => {
                problems.push(format!("{iface} was reported missing; the kernel has it"))
            }
            (None, None) => {}
        }

        for want in &plan.upstreams {
            let Some(mine) = observed.upstreams.iter().find(|u| u.name == want.name) else {
                continue;
            };
            let theirs = readback.device(&want.iface);
            if mine.present != theirs.is_some() {
                problems.push(format!(
                    "upstream {} was reported {}; the kernel says otherwise",
                    want.name,
                    if mine.present { "present" } else { "missing" }
                ));
                continue;
            }
            let Some(theirs) = theirs else { continue };
            if let Some(claimed) = mine.private_key_matches {
                if claimed != (theirs.public_key == want.public_key) {
                    problems.push(format!(
                        "upstream {} reported private_key_matches={claimed}, and the kernel's \
                         public key {} the plan's",
                        want.name,
                        if theirs.public_key == want.public_key { "is" } else { "is not" }
                    ));
                }
            }
            let peer = theirs.peers.first();
            if mine.peer_public_key.as_deref() != peer.map(|p| p.public_key.as_str()) {
                problems.push(format!(
                    "upstream {} claims peer {:?}, the kernel has {:?}",
                    want.name,
                    mine.peer_public_key,
                    peer.map(|p| &p.public_key)
                ));
            }
            if mine.endpoint.as_deref() != peer.and_then(|p| p.endpoint.as_deref()) {
                problems.push(format!(
                    "upstream {} claims endpoint {:?}, the kernel has {:?}",
                    want.name,
                    mine.endpoint,
                    peer.and_then(|p| p.endpoint.as_ref())
                ));
            }
            // Graded only when the producer reported it. A bundle that never carried the flag
            // says nothing about the upstream's pre-shared key, and reading its absence as
            // `false` would manufacture a disagreement out of a producer that predates the
            // field.
            if let (Some(claimed), Some(peer)) = (mine.preshared_key, peer) {
                if claimed != peer.preshared_key {
                    problems.push(format!(
                        "upstream {} reported preshared_key={claimed}, the kernel says {}",
                        want.name, peer.preshared_key
                    ));
                }
            }
        }

        if !problems.is_empty() {
            f.violate(Violation {
                invariant: InvariantId::DeviceFidelity,
                seq: run.seq_of(at),
                seq_end: None,
                message: format!(
                    "{snapshot_id} does not match an independent read of the WireGuard \
                     devices — {}",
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

/// Before client ingress becomes possible, effective fail-closed protection must be proven
/// present.
///
/// The property is about the *security state*, not about which action ran first. Creating the
/// client-facing WireGuard interface is the moment a client can start pushing packets at the
/// gateway; everything that decides where those packets may go has to be demonstrably in place
/// before that write, and demonstrated by an observation taken after the last firewall action —
/// not by the pass-start snapshot, which predates the work.
///
/// So "the table exists" satisfies nothing here. A table whose kill-switch chain is missing, or
/// whose conntrack marks belong to a policy two generations old, is exactly the shape of a
/// gateway that forwards a client's traffic into the open. [`effective_protection`] is the
/// predicate; this is where it has to hold.
///
/// A run that never brings the device up is `NotApplicable`: no ingress became possible, so
/// there was nothing to protect against.
pub fn firewall_first(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    // The write that makes client ingress possible.
    let activation = run.events.iter().enumerate().find_map(|(i, env)| {
        let Event::KernelWrite(w) = &env.event else { return None };
        if !matches!(w.op, WriteOp::LinkAdd | WriteOp::LinkSet) {
            return None;
        }
        let plan = tl.plan_at(run, i)?;
        let iface = w.target.iface()?;
        (iface == plan.firewall.wg).then(|| (i, iface.to_string()))
    });
    let Some((at, iface)) = activation else { return };
    f.checked(InvariantId::FirewallFirst);

    // Every firewall action that had already run: the protection has to be observed after the
    // last of them, or the observation is describing a firewall that has since been rewritten.
    let last_firewall_action = run.events[..at]
        .iter()
        .enumerate()
        .rev()
        .find_map(|(i, env)| {
            let id = match &env.event {
                Event::ActionCompleted(e) => e.action_id,
                Event::ActionFailed(e) => e.action_id,
                _ => return None,
            };
            tl.planned
                .get(&id)
                .filter(|p| p.actor == ActorKind::Firewall)
                .map(|_| i)
        });

    let mut rejected: Vec<String> = Vec::new();
    let mut proof: Option<SnapshotId> = None;
    for (i, env) in run.events[..at].iter().enumerate() {
        let Event::KernelSnapshotObserved(e) = &env.event else { continue };
        if last_firewall_action.is_some_and(|end| i < end) {
            continue; // taken before the firewall was last touched
        }
        let (Some(snapshot), Some(plan)) = (run.snapshots.get(&e.snapshot_id), tl.plan_at(run, i))
        else {
            continue;
        };
        if let Err(why) = effective_protection(&snapshot.firewall, &plan.firewall) {
            rejected.push(format!("{}: {why}", e.snapshot_id));
            continue;
        }
        // The controller's own comparison must agree: an observation the daemon itself read as
        // "firewall drift outstanding" is not proof that the firewall was safe.
        let reported = run.events.iter().find_map(|env| match &env.event {
            Event::DriftDetected(d) if d.snapshot_id == e.snapshot_id => Some(&d.drift),
            _ => None,
        });
        match reported {
            None => rejected.push(format!(
                "{}: nothing was ever reported about it, so it settles nothing",
                e.snapshot_id
            )),
            Some(drift) => {
                let outstanding: Vec<&str> = drift
                    .iter()
                    .filter(|d| !d.informational && area_of(&d.subject) == Some(ActorKind::Firewall))
                    .map(|d| d.detail.as_str())
                    .collect();
                if outstanding.is_empty() {
                    proof = Some(e.snapshot_id);
                    break;
                }
                rejected.push(format!(
                    "{}: firewall drift was still outstanding ({})",
                    e.snapshot_id,
                    outstanding.join("; ")
                ));
            }
        }
    }

    if proof.is_some() {
        return;
    }
    let detail = if rejected.is_empty() {
        "no observation of the firewall was taken between the last firewall action and that \
         write"
            .to_string()
    } else {
        rejected.join("; ")
    };
    f.violate(Violation {
        invariant: InvariantId::FirewallFirst,
        seq: run.seq_of(at),
        seq_end: None,
        message: format!(
            "{iface} was brought up — making client ingress possible — without evidence that \
             fail-closed protection was already in place: {detail}"
        ),
        chain: CausalChain::default(),
        flow: None,
        phase: tl.phase_at(at),
    });
}
