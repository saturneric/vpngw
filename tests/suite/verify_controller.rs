//! The real controller, an in-memory kernel, and a bundle verified offline.
//!
//! This is the first complete link in the chain the whole design rests on:
//!
//! ```text
//! real controller -> structured trace -> saved evidence -> independent verifier -> verdict
//! ```
//!
//! Nothing here is a stand-in for the controller — it is `Ctrl::pass`, the real executor, the
//! real diff. Only the kernel is fake, which bounds what these runs can prove: they establish
//! that the control plane reasons and reports honestly, and say nothing about packets. Bundles
//! produced here declare `FakeKernel` as their provenance so a report cannot be mistaken for
//! evidence about traffic.

use crate::common;

use std::sync::Arc;

use common::fake_kernel::{converged_snapshot, Behaviour, FakeKernel, InitialState};
use common::{example, plan_for};
use tempfile::TempDir;
use vpngw::controller;
use vpngw::controller::diff::Subsystem;
use vpngw::controller::state::{FirewallState, KernelSnapshot, WireGuardState};
use vpngw::net::plan::PolicyPlan;
use vpngw_evidence::ids::{RunId, ScenarioId, Seed};
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::reader::LoadedRun;
use vpngw_evidence::report::{Outcome, Status};
use vpngw_evidence::schema::{BuildInfo, Event, EvidenceSource, HostInfo, RunOutcome};
use vpngw_evidence::sink::TraceSink;
use vpngw_evidence::writer::{EvidenceWriter, StartOpts};

/// Run the real controller over a fake kernel and seal the bundle.
///
/// Returns whether the initial reconcile reported success; several behaviours here are supposed
/// to fail it, and the bundle is written either way — a run that did not converge still has to
/// explain itself.
async fn run(
    dir: &TempDir,
    scenario: &str,
    behaviour: Behaviour,
    damage: impl FnOnce(&mut KernelSnapshot),
) -> bool {
    let cfg = example();
    let plan = plan_for(&cfg);

    let writer = Arc::new(
        EvidenceWriter::start(
            dir.path(),
            StartOpts {
                run_id: RunId(format!("{:032x}", 0x5eed_u128 + scenario.len() as u128)),
                scenario_id: ScenarioId::new(scenario),
                seed: Seed(42),
                source: EvidenceSource::FakeKernel { name: format!("{behaviour:?}") },
                software: BuildInfo {
                    version: vpngw::VERSION.into(),
                    git_sha: vpngw::GIT_SHA.into(),
                },
                harness_rev: "verify_controller".into(),
                host: HostInfo { kernel: "n/a".into(), hostname: "test".into() },
                stream: "main".into(),
        segment: None,
            },
        )
        .expect("start bundle"),
    );

    let kernel = FakeKernel::new(&plan, InitialState::Converged).with_behaviour(behaviour);
    kernel.damage(damage);
    let kernel = Arc::new(kernel);
    let build: controller::PlanBuilder = {
        let plan = plan.clone();
        Arc::new(move |generation| Ok(PolicyPlan { generation, ..plan.clone() }))
    };

    let started =
        controller::start_traced(kernel, plan, build, writer.clone() as Arc<dyn TraceSink>).await;
    let converged = started.is_ok();
    writer.finish(RunOutcome::Completed, converged).expect("seal bundle");
    converged
}

fn dir() -> TempDir {
    TempDir::new().expect("tempdir")
}

// --- the healthy path ---------------------------------------------------------

#[tokio::test]
async fn a_healthy_reconcile_produces_evidence_that_verifies() {
    let d = dir();
    let converged = run(&d, "healthy", Behaviour::Honest, |s| {
        // One missing policy rule: the smallest real repair.
        s.routing.rules.remove(0);
    })
    .await;
    assert!(converged, "the controller should have converged");

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(report.violations.is_empty(), "{}", report.human());
    assert_eq!(report.statistics.actions, 1, "one missing rule, one action");
    assert!(report.statistics.converged_at_end);

    // The control-plane invariants were genuinely exercised, not vacuously satisfied.
    for id in [
        InvariantId::Generation,
        InvariantId::DecisionCausality,
        InvariantId::ActionJustified,
        InvariantId::ActionScope,
        InvariantId::ActionEffect,
        InvariantId::NoUntracedMutation,
    ] {
        let e = report.invariants.iter().find(|e| e.invariant == id).expect("evaluated");
        assert_eq!(e.status, Status::Holds, "{id}: {e:?}\n{}", report.human());
        assert!(e.checked > 0, "{id} was never exercised\n{}", report.human());
    }
}

#[tokio::test]
async fn the_whole_causal_chain_is_reconstructable_from_the_bundle() {
    let d = dir();
    run(&d, "chain", Behaviour::Honest, |s| {
        s.routing.rules.remove(0);
    })
    .await;

    let run = LoadedRun::load(d.path()).expect("bundle loads");

    // Desired state, both observations, the drift, the decision and the action are all present
    // and linked — no timestamps involved.
    assert_eq!(run.plans.len(), 1);
    assert_eq!(run.snapshots.len(), 2, "one observation before acting, one after");
    assert_eq!(run.decision_at.len(), 1);
    assert_eq!(run.action_at.len(), 1);

    let decision = run
        .events
        .iter()
        .find_map(|e| match &e.event {
            Event::DecisionComputed(d) => Some(d.clone()),
            _ => None,
        })
        .expect("a decision");
    let planned = run
        .events
        .iter()
        .find_map(|e| match &e.event {
            Event::ActionPlanned(a) => Some(a.clone()),
            _ => None,
        })
        .expect("an action");

    assert_eq!(planned.decision_id, decision.decision_id, "the action belongs to the decision");
    assert!(decision.actions.contains(&planned.action_id), "the decision selected it");
    assert!(!decision.reasons.is_empty(), "the decision cites why");
    assert!(
        run.snapshots.contains_key(&decision.observed_snapshot),
        "the decision names the observation it was drawn from"
    );

    // And the second observation says which decision's actions it is measuring.
    let residual = run
        .events
        .iter()
        .filter_map(|e| match &e.event {
            Event::KernelSnapshotObserved(s) => Some(s.clone()),
            _ => None,
        })
        .find(|s| s.caused_by.is_some())
        .expect("a post-action observation");
    assert_eq!(residual.caused_by, Some(decision.decision_id));
}

#[tokio::test]
async fn every_kernel_write_names_the_action_that_licensed_it() {
    let d = dir();
    run(&d, "writes", Behaviour::Honest, |s| {
        s.routing.rules.remove(0);
    })
    .await;

    let loaded = LoadedRun::load(d.path()).expect("bundle loads");
    let writes: Vec<_> = loaded
        .events
        .iter()
        .filter_map(|e| match &e.event {
            Event::KernelWrite(w) => Some(w.clone()),
            _ => None,
        })
        .collect();
    assert!(!writes.is_empty(), "the repair touched the kernel");
    for w in &writes {
        match &w.scope {
            vpngw_evidence::control::MutationScope::Action { action } => {
                assert!(
                    loaded.action_at.contains_key(action),
                    "a write claimed {action}, which was never planned"
                );
            }
            other => panic!("a reconciliation write claimed {other:?} rather than an action"),
        }
    }
}

// --- the controller lying, or being lied to -----------------------------------

#[tokio::test]
async fn an_action_that_changes_nothing_is_caught() {
    let d = dir();
    let converged = run(&d, "noop-perform", Behaviour::NoopPerform, |s| {
        s.routing.rules.remove(0);
    })
    .await;
    assert!(!converged, "nothing was actually repaired");

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::ActionEffect), "{}", report.human());
    // The controller was honest about not converging, so this must not also fire.
    assert!(!report.violated(InvariantId::Generation), "{}", report.human());
}

#[tokio::test]
async fn state_changing_with_nobody_responsible_is_caught() {
    let d = dir();
    run(&d, "unexplained", Behaviour::DamageBetweenObservations, |_| {}).await;

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

#[tokio::test]
async fn traffic_flowing_is_not_mistaken_for_tampering() {
    let d = dir();
    let converged = run(&d, "counters", Behaviour::TickCounters, |_| {}).await;
    assert!(converged);

    let report = verify_bundle(d.path());
    assert_eq!(
        report.outcome,
        Outcome::Pass,
        "counters and handshake ages change on their own: {}",
        report.human()
    );
}

#[tokio::test]
async fn a_failed_action_leaves_the_generation_unclaimed() {
    let d = dir();
    let converged = run(&d, "failing-actor", Behaviour::FailSubsystem(Subsystem::Routing), |s| {
        s.routing.rules.remove(0);
    })
    .await;
    assert!(!converged, "a failed repair is not convergence");

    let report = verify_bundle(d.path());
    // The controller behaved correctly: it failed, and said so.
    assert!(!report.violated(InvariantId::Generation), "{}", report.human());
    assert!(!report.violated(InvariantId::FailedActionNotConverged), "{}", report.human());
    assert_eq!(report.statistics.failed_actions, 1);
}

/// The bug this exists to prevent: a pass whose second observation failed used to publish
/// convergence anyway, advancing the observed generation on the strength of having seen
/// nothing. "I could not look" is not "I looked and it was fine".
#[tokio::test]
async fn a_pass_that_cannot_see_its_own_results_does_not_claim_convergence() {
    let d = dir();
    let converged = run(&d, "blind-pass", Behaviour::FailSecondObserve, |_| {}).await;
    assert!(!converged, "a pass that could not observe its results has verified nothing");

    let loaded = LoadedRun::load(d.path()).expect("bundle loads");
    let failures = loaded
        .events
        .iter()
        .filter(|e| matches!(e.event, Event::ObserveFailed(_)))
        .count();
    assert_eq!(failures, 1, "the failed observation is on the record");

    let phase = loaded
        .events
        .iter()
        .find_map(|e| match &e.event {
            Event::ControllerPhaseChanged(p) => Some(p.clone()),
            _ => None,
        })
        .expect("a published phase");
    assert_ne!(
        phase.phase,
        vpngw_evidence::schema::Phase::Converged,
        "a blind pass must not publish convergence"
    );
    assert_ne!(phase.observed_generation, phase.desired_generation);

    let report = verify_bundle(d.path());
    assert!(!report.violated(InvariantId::Generation), "{}", report.human());
}

// --- what the fake kernel cannot vouch for ------------------------------------

#[tokio::test]
async fn a_fake_kernel_run_never_claims_to_speak_for_packets() {
    let d = dir();
    run(&d, "provenance", Behaviour::Honest, |_| {}).await;

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(!report.source.is_real(), "this evidence came from an in-memory kernel");
    assert!(report.human().contains("fake kernel"), "{}", report.human());
    // Nothing was injected, so the data-plane invariants are honestly not applicable.
    for id in [InvariantId::EgressAuth, InvariantId::NoFailopen, InvariantId::CtPin] {
        let e = report.invariants.iter().find(|e| e.invariant == id).expect("evaluated");
        assert_eq!(e.status, Status::NotApplicable, "{id}: {e:?}");
    }
}

#[tokio::test]
async fn a_deleted_device_is_restored_with_its_peers_and_verifies() {
    let d = dir();
    let converged = run(&d, "device-restore", Behaviour::Honest, |s| {
        s.device = WireGuardState::Missing;
    })
    .await;
    assert!(converged, "the device and its peers should be back");

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    // Restoring the device left its peers to the same pass's later actions, which is
    // incremental convergence working rather than an action failing.
    assert!(!report.violated(InvariantId::ActionEffect), "{}", report.human());
}

#[tokio::test]
async fn a_wrecked_firewall_is_repaired_in_place() {
    let d = dir();
    let converged = run(&d, "firewall-repair", Behaviour::Honest, |s| {
        if let FirewallState::Present(p) = &mut s.firewall {
            p.ct_save = false;
            p.dns_redirect = false;
        }
    })
    .await;
    assert!(converged);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    // The resolver's dynamic sets survived, which is the whole reason the firewall actor
    // updates in place instead of re-rendering the table.
    assert!(!report.violated(InvariantId::DynamicStatePreserved), "{}", report.human());
    assert!(!report.violated(InvariantId::ActionMinimality), "{}", report.human());
    let _ = converged_snapshot;
}
