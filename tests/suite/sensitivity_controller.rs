//! Would a broken actor be caught?
//!
//! `crates/evidence/tests/sensitivity.rs` asks whether a *doctored bundle* can slip past the
//! verifier. This asks the other half of the same question: if an actor or an observer inside
//! the daemon misbehaved, would the evidence it produced show it? Every case here runs the real
//! controller, the real executor and the real diff over an in-memory kernel that has been told
//! to misbehave in one specific way, and asserts the exact invariant that catches it.
//!
//! Each behaviour is a bug somebody could plausibly write. An observer that fills its answer in
//! from the plan is the shape of a real one this project has already had. An actor that keeps
//! the authority it was handed, or claims more than its action names, is what
//! `MutationAuthority` exists to make impossible — so these are the tests that show it is not
//! merely decorative.
//!
//! # What is not here
//!
//! Two mutations from the plan — disabling the executor's firewall checkpoint, and reverting it
//! to blocking only the failed subsystem — are deliberately absent. Both would need a way to
//! switch a safety gate off in the shipped binary, and a daemon with a documented flag for
//! *skip the check that the kill-switch is armed before opening the door* is a worse thing to
//! own than the coverage is worth. What they would have proved is covered from both sides
//! instead: `sensitivity.rs` builds bundles where the device was created without proof and
//! shows `INV-FIREWALL-FIRST` firing on each, and the `firewall-fails-on-cold-boot` and
//! `firewall-install-incomplete` rows of the E0 matrix show the executor refusing to get there.

use crate::common;

use common::fake_kernel::{Behaviour, Damage, InitialState};
use common::matrix::{run_case, PlanChoice, Started};
use tempfile::TempDir;
use vpngw::net::plan::Family;
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::report::{Outcome, VerificationReport};
use vpngw_evidence::schema::Phase;

/// Run one misbehaving kernel and hand back the verdict.
async fn misbehaving(
    dir: &TempDir,
    name: &str,
    initial: InitialState,
    behaviour: Behaviour,
) -> (Started, VerificationReport) {
    let started =
        run_case(dir.path(), name, PlanChoice::Example, &initial, behaviour, &[], &[]).await;
    (started, verify_bundle(dir.path()))
}

fn dir() -> TempDir {
    TempDir::new().expect("tempdir")
}

/// B1 — an observer that reports the plan instead of the kernel.
///
/// The shape of a real bug this project has had: `routing::observe` asked only whether a default
/// route existed and filled the interface in from the plan, so a blackhole was reported as the
/// healthy route the plan wanted and was never repaired. Here the whole observation is
/// fabricated, and the controller does what it did then — publishes convergence over a table
/// that discards everything.
///
/// What catches it is the *only* check that does not take the daemon's word for what is there.
/// In this bundle that is `INV-SNAPSHOT-CONSISTENCY`, the weaker of the two: the readback reads
/// the same in-memory model through different code, so it can show the observer diverging from
/// the model and can never corroborate the model against a kernel. The corresponding claim about
/// a real kernel is E1's, and it is a different invariant for that reason.
#[tokio::test]
async fn an_observer_that_fabricates_from_the_plan_is_caught() {
    let d = dir();
    let (started, report) = misbehaving(
        &d,
        "fabricated-observation",
        InitialState::Damaged(vec![Damage::RouteBlackhole(Family::V4)]),
        Behaviour::FabricateObservedFromPlan,
    )
    .await;

    // The controller was satisfied, which is the point: nothing in its own reasoning could have
    // told it otherwise.
    assert_eq!(started, Started::Ok);
    assert_eq!(report.summary.controller_phase_at_end, Some(Phase::Converged));
    assert!(report.summary.converged_proven_at_end);

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::SnapshotConsistency), "{}", report.human());
    assert!(
        !report.violated(InvariantId::SnapshotFidelity),
        "a fake kernel cannot make the stronger claim, in either direction: {}",
        report.human()
    );
}

/// B2 — an actor that does nothing, and an observation that covers for it.
///
/// `INV-ACTION-EFFECT` reads the observation taken after acting, so on its own it is exactly as
/// good as that observation. Fabricate the observation and the effect check agrees the repair
/// worked. Corroboration is what is left, and it is the reason the two are separate invariants
/// rather than one.
#[tokio::test]
async fn a_no_op_repair_with_a_fabricated_result_is_caught() {
    let d = dir();
    let (_, report) = misbehaving(
        &d,
        "fabricated-residual",
        InitialState::Damaged(vec![Damage::PolicyRule(0)]),
        Behaviour::FabricateResidualFromPlan,
    )
    .await;

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::SnapshotConsistency), "{}", report.human());
    assert!(
        !report.violated(InvariantId::ActionEffect),
        "the effect check read the same fabricated snapshot, so it had nothing to object to — \
         which is the whole reason this case needs a second opinion: {}",
        report.human()
    );
}

/// B3 — an actor that writes more than its action names.
///
/// Blast radius, not bookkeeping. An action that installs a policy rule has no business
/// reconfiguring the client device, and `ActionKind::allows` is what says so.
#[tokio::test]
async fn an_actor_that_writes_beyond_its_action_is_caught() {
    let d = dir();
    let (_, report) = misbehaving(
        &d,
        "broadened-scope",
        InitialState::Damaged(vec![Damage::PolicyRule(0)]),
        Behaviour::BroadenScope,
    )
    .await;

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::ActionScope), "{}", report.human());
}

/// B4 — an actor that keeps its authority and spends it later.
///
/// `MutationAuthority` cannot be forged, but nothing stops an actor from holding on to one. The
/// window is what closes that: a write attributed to an action that had already finished is not
/// that action's work, whoever is holding the token.
#[tokio::test]
async fn authority_used_after_the_action_finished_is_caught() {
    let d = dir();
    let (_, report) = misbehaving(
        &d,
        "leaked-authority",
        InitialState::Damaged(vec![Damage::PolicyRule(0)]),
        Behaviour::LeakAuthority,
    )
    .await;

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

/// B5 — an actor that repairs something, and not the thing it was asked to.
///
/// Two invariants fire, and both should. The rule it was sent to install is still missing, so
/// the action did not achieve what its kind promises; and a rule nobody asked for appeared in
/// the kernel, which no completed action accounts for.
#[tokio::test]
async fn a_repair_that_installs_the_wrong_thing_is_caught_twice() {
    let d = dir();
    let (_, report) = misbehaving(
        &d,
        "wrong-repair",
        InitialState::Damaged(vec![Damage::PolicyRule(0)]),
        Behaviour::RepairWrongRule,
    )
    .await;

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::ActionEffect), "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

/// B7 — the control.
///
/// Every case above damages one thing about an otherwise identical run. Without this, a change
/// that made the verifier fail everything would look like a complete success.
#[tokio::test]
async fn the_same_run_without_the_lie_passes() {
    let d = dir();
    let (started, report) = misbehaving(
        &d,
        "honest-control",
        InitialState::Damaged(vec![Damage::PolicyRule(0)]),
        Behaviour::Honest,
    )
    .await;

    assert_eq!(started, Started::Ok);
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(report.violations.is_empty(), "{}", report.human());
}
