//! Sequences, not single passes.
//!
//! The E0 matrix asks what the controller does about one starting condition. This asks what it
//! does about a *series* of them — something breaking while it is still catching up, a new
//! desired state arriving before the last one converged, the same subsystem failing and
//! recovering three times over. Those are the situations a gateway is actually in, and none of
//! them is reachable from a single startup pass.
//!
//! Every step happens because the scenario said so, at a known point. Nothing here sleeps,
//! nothing waits on the resync timer, and a failure is reproducible from the step list alone —
//! which is the difference between a scenario suite and a flaky one.
//!
//! # What these can and cannot prove
//!
//! An in-memory kernel forwards no packets, so the two safety invariants are vacuous here and
//! are asserted only as "never violated". The value is in the control plane: that repair
//! converges however the damage is ordered, that a declared fault accounts for itself while an
//! undeclared one does not, and that no generation is ever published as observed before some
//! pass established it.

mod common;
#[path = "common/tier.rs"]
mod tier;

use common::fake_kernel::{Behaviour, Damage, FaultPoint, InitialState};
use common::matrix::{run_case, PlanChoice, Started, Step};
use tempfile::TempDir;
use vpngw::net::plan::Family;
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::report::{Outcome, VerificationReport};

/// Run one scenario over the in-memory kernel and verify the bundle it produced.
///
/// Recorded under the E0 tier: these need nothing the machine might not have, so the marker
/// only proves the binary ran — which is the failure a CI filter that stopped matching produces.
async fn scenario(
    name: &str,
    initial: InitialState,
    behaviour: Behaviour,
    faults: &[FaultPoint],
    steps: &[Step],
) -> (TempDir, VerificationReport) {
    let d = TempDir::new().expect("tempdir");
    tier::gate(tier::Tier::E0, name, || Ok(()));
    let started =
        run_case(d.path(), name, PlanChoice::WithPeers, &initial, behaviour, faults, steps).await;
    assert_ne!(started, Started::TimedOut, "{name}: the controller never returned");
    let report = verify_bundle(d.path());
    // Stated for every scenario, whatever else it is about. Vacuous over an in-memory kernel —
    // no packet exists to go astray — and written down because it is the property the whole
    // system exists to protect, and a scenario that quietly stopped asserting it would be the
    // easiest thing to miss.
    for id in [InvariantId::EgressAuth, InvariantId::NoFailopen] {
        assert!(!report.violated(id), "{name}: {id}\n{}", report.human());
    }
    (d, report)
}

const CONVERGE: Step = Step::TickUntilConverged { max: 5 };

/// Damage, repair, damage again — and the second repair is as good as the first.
///
/// A controller that converged once and then stopped being able to is a real failure mode, and
/// one a single-pass test cannot see: state left behind by the first repair is exactly what the
/// second one has to cope with.
#[tokio::test]
async fn repeated_faults_are_repaired_every_time() {
    let (_d, report) = scenario(
        "repeated-repair",
        InitialState::Converged,
        Behaviour::Honest,
        &[],
        &[
            Step::Fault("killswitch-unarmed", vec![Damage::KillswitchRule]),
            CONVERGE,
            Step::RecoverFault,
            Step::Fault("rule-gone", vec![Damage::PolicyRule(0)]),
            CONVERGE,
            Step::RecoverFault,
            Step::Fault("route-gone", vec![Damage::Route(Family::V4)]),
            CONVERGE,
            Step::RecoverFault,
        ],
    )
    .await;

    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(report.summary.converged_proven_at_end, "{}", report.human());
}

/// Several subsystems broken at once, repaired in one sweep.
///
/// Ordering is the whole question here: the firewall has to go in before anything can forward
/// and the device has to come last, so a half-converged gateway is fail-closed at every instant
/// rather than only at the end.
#[tokio::test]
async fn simultaneous_drift_across_subsystems_converges() {
    let (_d, report) = scenario(
        "multi-subsystem",
        InitialState::Converged,
        Behaviour::Honest,
        &[],
        &[
            Step::Fault(
                "everything-at-once",
                vec![
                    Damage::CtSave,
                    Damage::PolicyRule(0),
                    Damage::Route(Family::V4),
                    Damage::Upstream,
                    Damage::PeerMissing("bbb".into()),
                ],
            ),
            CONVERGE,
            Step::RecoverFault,
        ],
    )
    .await;

    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(report.summary.converged_proven_at_end, "{}", report.human());
    assert!(report.statistics.actions >= 4, "{}", report.human());
}

/// An upstream that goes away and comes back, three times.
///
/// Repetition is the point: a repair that works once and leaves the controller in a state where
/// the next one cannot is a bug that only a sequence finds.
#[tokio::test]
async fn an_upstream_that_flaps_is_restored_each_time() {
    let mut steps = Vec::new();
    for _ in 0..3 {
        steps.push(Step::Fault("upstream-gone", vec![Damage::Upstream]));
        steps.push(CONVERGE);
        steps.push(Step::RecoverFault);
    }
    let (_d, report) = scenario(
        "upstream-flap",
        InitialState::Converged,
        Behaviour::Honest,
        &[],
        &steps,
    )
    .await;

    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(report.summary.converged_proven_at_end, "{}", report.human());
}

/// The same damage, undeclared, is caught by comparing observations.
///
/// The pair with the scenarios above is what makes either meaningful: a declared fault accounts
/// for the state it wrecked, so the untraced-mutation check stays quiet and a negative test can
/// show which invariant it proves. Take the declaration away and nothing in the event stream
/// says it happened — which is precisely the case the snapshot comparison exists for.
#[tokio::test]
async fn damage_nobody_declared_is_still_noticed() {
    let (_d, report) = scenario(
        "undeclared",
        InitialState::Converged,
        Behaviour::Honest,
        &[],
        &[Step::Damage(vec![Damage::KillswitchRule]), Step::Tick, CONVERGE],
    )
    .await;

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
    // And it was repaired anyway: the finding is about the record, not about the gateway
    // being left broken.
    assert!(report.summary.converged_proven_at_end, "{}", report.human());
}

/// A new desired state arrives before the last one converged.
///
/// The first pass fails to install the rule it was asked for; a new policy arrives; the
/// controller must end up on the *new* generation without ever having claimed the old one. The
/// number under test is the one the API and `wait_converged` act on, so publishing it early is
/// not a cosmetic error.
#[tokio::test]
async fn a_policy_arriving_mid_repair_never_claims_the_generation_it_skipped() {
    // Starts converged so the controller is up, then: something breaks, the repair fails, and
    // a new policy arrives before anything has converged on the old one. `NthMutationFails(1)`
    // lands on that first repair, because a converged start performs nothing.
    let (d, report) = scenario(
        "policy-mid-repair",
        InitialState::Converged,
        Behaviour::Honest,
        &[FaultPoint::NthMutationFails(1)],
        &[
            Step::Fault("rule-gone", vec![Damage::PolicyRule(0)]),
            Step::Tick,
            Step::PlanChange(PlanChoice::TwoUpstream),
            CONVERGE,
            Step::RecoverFault,
        ],
    )
    .await;

    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert_eq!(report.summary.desired_generation, 2, "{}", report.human());

    // Every published observed generation was one some pass had actually established.
    let run = vpngw_evidence::reader::LoadedRun::load(d.path()).expect("bundle loads");
    let mut proved = std::collections::BTreeSet::new();
    for e in &run.events {
        let vpngw_evidence::schema::Event::ControllerPhaseChanged(p) = &e.event else { continue };
        if p.phase == vpngw_evidence::schema::Phase::Converged && p.residual_drift.is_empty() {
            proved.insert(p.desired_generation);
        }
        assert!(
            p.observed_generation == 0 || proved.contains(&p.observed_generation),
            "generation {} was published as observed before any pass proved it",
            p.observed_generation
        );
    }
}
