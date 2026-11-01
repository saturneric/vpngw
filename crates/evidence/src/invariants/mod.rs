//! The invariants, and the engine that runs them.
//!
//! Each invariant is a short, independently expressed statement about a property that must
//! hold. None of them re-derives a decision the daemon made: they consume the serialized plan,
//! the recorded decisions and the observations, and apply their own predicates to those. The
//! boundary is enforced by the crate graph — this crate cannot see `vpngw`, so a verifier that
//! wanted to call `diff()` could not.
//!
//! Running them is deliberately dull: a fixed list, each handed the same loaded run and
//! timeline, each appending to the same findings. Adding an invariant means adding a function
//! and a line here.

pub mod control;
pub mod dataplane;
pub mod timeline;

pub use timeline::{Flow, Pass, Timeline};

use std::path::Path;

use crate::dataplane::DispositionEvidence;
use crate::invariant::{InvariantCategory, InvariantId};
use crate::reader::LoadedRun;
use crate::report::{
    Coverage, Evaluation, Findings, Outcome, RunSummary, Statistics, Status, VerificationReport,
    Violation,
};
use crate::schema::{Event, RunOutcome};

/// Load a bundle and reach a verdict.
///
/// A bundle that cannot be read is [`Outcome::InvalidEvidence`], never a pass and never a fail:
/// a fail is a finding about the system under test, and an unreadable bundle is a finding about
/// the file.
pub fn verify_bundle(root: impl AsRef<Path>) -> VerificationReport {
    match LoadedRun::load(root) {
        Ok(run) => verify(&run),
        Err(e) => VerificationReport::invalid(e.to_string()),
    }
}

/// Reach a verdict about a run that has already been loaded.
pub fn verify(run: &LoadedRun) -> VerificationReport {
    let tl = Timeline::build(run);
    let mut f = Findings::default();

    control::generation(run, &tl, &mut f);
    control::observation_coverage(run, &tl, &mut f);
    control::failed_action_not_converged(run, &tl, &mut f);
    control::decision_causality(run, &tl, &mut f);
    control::action_justified(run, &tl, &mut f);
    control::action_scope(run, &tl, &mut f);
    control::action_effect(run, &tl, &mut f);
    control::no_untraced_mutation(run, &tl, &mut f);
    control::dynamic_state_preserved(run, &tl, &mut f);
    control::snapshot_fidelity(run, &tl, &mut f);
    control::device_fidelity(run, &tl, &mut f);
    control::firewall_first(run, &tl, &mut f);
    control::teardown_order(run, &tl, &mut f);
    control::action_minimality(run, &tl, &mut f);

    dataplane::egress_auth(run, &tl, &mut f);
    dataplane::no_failopen(run, &tl, &mut f);
    dataplane::uplink_direct_mark(run, &tl, &mut f);
    dataplane::steer_justified(run, &mut f);
    dataplane::stale_mark(run, &tl, &mut f);
    dataplane::ct_pin(run, &tl, &mut f);

    let expectations = dataplane::expectations(&tl);
    let invariants = f.evaluations();
    let statistics = statistics(run, &tl);

    // A violation of a fatal invariant fails the run. Otherwise the question is whether the
    // evidence actually settles anything — two ways it might not, and neither may be rounded up
    // to a pass:
    //
    //  * the run stopped early, so whatever it was set up to demonstrate never happened;
    //  * it never looked at a kernel or sent a packet, so "no violations" is a statement about
    //    an empty set rather than about a system. A plan on its own is well-formed or not; it
    //    is not a run.
    let fatal_violation = f
        .violations
        .iter()
        .any(|v| v.invariant.category() != InvariantCategory::Architecture);
    let undecided = invariants.iter().any(|e| e.status == Status::Inconclusive);
    // `Aborted` only. A rotated segment is *evidence-terminal, not process-terminal*: the file
    // ended because the operational recorder started a new one, and the daemon carried on. Its
    // events are complete and digest-sealed, so it reaches a verdict on its own merits. Reading
    // `Rotated` as "stopped early" would condemn every segment of a long-lived gateway to
    // `Inconclusive`, which is exactly the outcome rotation exists to avoid.
    let aborted = run.events.iter().any(|env| {
        matches!(&env.event, Event::RunFinished(e) if matches!(e.outcome, RunOutcome::Aborted { .. }))
    });
    let observed_nothing = run.snapshots.is_empty() && tl.flows.is_empty();
    let outcome = if fatal_violation {
        Outcome::Fail
    } else if undecided || aborted || observed_nothing {
        Outcome::Inconclusive
    } else {
        Outcome::Pass
    };

    let summary = summarize(&tl, &invariants, &f.violations);

    VerificationReport {
        outcome,
        run_id: run.meta.run_id.clone(),
        scenario_id: run.meta.scenario_id.clone(),
        seed: run.meta.seed,
        source: run.meta.source.clone(),
        invariants,
        violations: f.violations,
        expectations,
        statistics,
        summary,
        invalid_reason: None,
    }
}

/// What the run actually did, derived from the stream and nothing else.
///
/// Deliberately separate from the verdict, and deliberately not built from
/// `RunFinished.converged_at_end`: that flag is the producer's own account of its success, and a
/// verification report repeating it would be laundering a claim as a finding.
fn summarize(tl: &Timeline, invariants: &[Evaluation], violations: &[Violation]) -> RunSummary {
    let last = tl.last_published;
    let generation_sound = !violations.iter().any(|v| v.invariant == InvariantId::Generation);
    // Convergence counts as proven only when the controller published it, an observation after
    // acting stands behind it, and nothing about that claim was found wanting.
    let converged_proven_at_end = tl.converged_at_end
        && generation_sound
        && tl.last_pass().is_some_and(|p| p.residual_seen);

    let coverage = if invariants.iter().any(|e| {
        matches!(e.invariant, InvariantId::EgressAuth | InvariantId::NoFailopen) && e.checked > 0
    }) {
        Coverage::DataPlane
    } else {
        Coverage::ControlPlaneOnly
    };

    RunSummary {
        controller_phase_at_end: last.map(|p| p.phase),
        desired_generation: last
            .map(|p| p.desired_generation)
            .unwrap_or(tl.desired_generation_at_end)
            .max(tl.desired_generation_at_end),
        observed_generation: last.map(|p| p.observed_generation).unwrap_or(0),
        converged_proven_at_end,
        coverage,
    }
}

fn statistics(run: &LoadedRun, tl: &Timeline) -> Statistics {
    let mut s = Statistics {
        events: run.events.len() as u64,
        passes: tl.passes.len() as u64,
        decisions: run.decision_at.len() as u64,
        actions: run.action_at.len() as u64,
        flows_injected: tl.flows.len() as u64,
        converged_at_end: tl.converged_at_end,
        ..Statistics::default()
    };
    for env in &run.events {
        match &env.event {
            Event::ActionFailed(_) => s.failed_actions += 1,
            Event::ActionSkipped(_) => s.skipped_actions += 1,
            Event::KernelWrite(_) => s.kernel_writes += 1,
            Event::DriftDetected(e) if !e.drift.is_empty() => s.drift_episodes += 1,
            _ => {}
        }
    }
    for flow in &tl.flows {
        match flow.disposition() {
            DispositionEvidence::ProvedForwarded(_) => s.flows_proved_forwarded += 1,
            DispositionEvidence::ProvedDropped(_) => s.flows_proved_dropped += 1,
            DispositionEvidence::NotObserved => s.flows_not_observed += 1,
        }
    }
    s
}
