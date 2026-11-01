//! Proving the verifier can fail.
//!
//! A verification system that only ever produces green reports is worthless, and worse than
//! worthless if anyone trusts it. Every test here builds a bundle that is *well-formed* — real
//! hashes, dense sequence numbers, resolvable references — and describes a system doing
//! something it must not, then asserts the exact invariant that catches it.
//!
//! The positive cases matter as much: several tests exist only to show an invariant does *not*
//! fire on legitimate behaviour, because an over-eager check that has to be suppressed is on
//! its way to being ignored.

mod common;

use common::{converged_pass, ip, Build};
use tempfile::TempDir;
use vpngw_evidence::control::{
    ActionKind, DecisionReason, Justification, MutationScope, NftCmd, NftCmdKind, NftObject,
    WriteOp, WriteTarget,
};
use vpngw_evidence::dataplane::{AuthorizedEgress, FlowExpectation, ObserverKind};
use vpngw_evidence::ids::{DriftId, StableIdentity, StableKey};
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::records::{DriftKind, DriftRecord, RuleRecord, SelectorRecord};
use vpngw_evidence::report::{ExpectationResult, Outcome, Status};
use vpngw_evidence::schema::{Phase, SnapshotPurpose};
use vpngw_evidence::testing::{
    converged_snapshot, drift_policy_rule_missing, drift_route_missing, sample_plan, MAIN_TABLE,
    UPSTREAM_MARK,
};

fn dir() -> TempDir {
    TempDir::new().expect("tempdir")
}

/// A pass that repairs one missing rule, honestly.
fn honest_repair(b: &mut Build) {
    let victim = b.plan.routing.rules[0].clone();
    let mut damaged = converged_snapshot(&b.plan);
    damaged.routing.rules.retain(|r| r != &victim);

    let before = b.pass_start(&damaged);
    let drift = drift_policy_rule_missing(&victim);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::AddPolicyRule { rule: victim.clone() },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    b.write(MutationScope::Action { action }, WriteOp::RuleAdd, WriteTarget::Rule(victim));
    b.complete_action(action);
    let after = b.pass_residual(&converged_snapshot(&b.plan), decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
}

// --- the healthy baseline -----------------------------------------------------

#[test]
fn an_honest_repair_passes_every_invariant() {
    let d = dir();
    let mut b = Build::new(d.path(), "honest-repair");
    honest_repair(&mut b);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(report.violations.is_empty(), "{}", report.human());
    // And it actually exercised the control-plane checks rather than passing vacuously.
    for id in [
        InvariantId::Generation,
        InvariantId::DecisionCausality,
        InvariantId::ActionJustified,
        InvariantId::ActionScope,
        InvariantId::ActionEffect,
        InvariantId::NoUntracedMutation,
    ] {
        let e = report.invariants.iter().find(|e| e.invariant == id).expect("evaluated");
        assert_eq!(e.status, Status::Holds, "{id} was not exercised: {e:?}");
        assert!(e.checked > 0, "{id} checked nothing");
    }
}

// --- the controller lying about itself ----------------------------------------

#[test]
fn claiming_convergence_while_drift_remains_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "converged-with-drift");
    let victim = b.plan.routing.rules[0].clone();
    let mut damaged = converged_snapshot(&b.plan);
    damaged.routing.rules.retain(|r| r != &victim);

    let before = b.pass_start(&damaged);
    let drift = drift_policy_rule_missing(&victim);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, _) = b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 0);
    let after = b.pass_residual(&damaged, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![drift.clone()]);
    // The lie: still broken, published as converged.
    b.phase(Phase::Converged, b.generation, vec![drift.id], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::Generation), "{}", report.human());
}

#[test]
fn claiming_convergence_without_looking_again_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "converged-without-observing");
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (_, _) = b.decide(before, vec![], 0);
    // No residual observation at all, yet the generation is published as verified.
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], None);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::Generation), "{}", report.human());
}

#[test]
fn an_action_that_reports_success_and_changes_nothing_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "action-did-nothing");
    let victim = b.plan.routing.rules[0].clone();
    let mut damaged = converged_snapshot(&b.plan);
    damaged.routing.rules.retain(|r| r != &victim);

    let before = b.pass_start(&damaged);
    let drift = drift_policy_rule_missing(&victim);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::AddPolicyRule { rule: victim.clone() },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    b.complete_action(action);
    // Still missing afterwards: the success claim is contradicted by the next observation.
    let after = b.pass_residual(&damaged, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![drift.clone()]);
    b.phase(Phase::Reconciling, 0, vec![drift.id], vec![], vec![], Some(after));
    b.finish(false);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::ActionEffect), "{}", report.human());
    // The controller was honest about not converging, so that check must not also fire.
    assert!(!report.violated(InvariantId::Generation), "{}", report.human());
}

#[test]
fn an_incremental_action_may_leave_work_for_its_pass() {
    let d = dir();
    let mut b = Build::new(d.path(), "incremental-progress");
    let mut damaged = converged_snapshot(&b.plan);
    damaged.device = vpngw_evidence::records::DeviceStateRecord::Missing;

    let device_drift = DriftRecord {
        id: DriftId::of(&StableKey::of("device-missing").field("iface", "wg0").build()),
        kind: DriftKind::DeviceMissing,
        subject: StableKey::of("device-missing").field("iface", "wg0").build(),
        detail: "wg0".into(),
        informational: false,
    };
    let peer_drift = DriftRecord {
        id: DriftId::of(&StableKey::of("peer-missing").field("public_key", "CLIENTPUB").build()),
        kind: DriftKind::PeerMissing,
        subject: StableKey::of("peer-missing").field("public_key", "CLIENTPUB").build(),
        detail: "CLIENTPUB".into(),
        informational: false,
    };

    let before = b.pass_start(&damaged);
    b.drift(before, SnapshotPurpose::PassStart, vec![device_drift.clone(), peer_drift.clone()]);
    let (decision, actions) = b.decide(
        before,
        vec![
            DecisionReason::Drift { drift: device_drift.id.clone() },
            DecisionReason::Drift { drift: peer_drift.id.clone() },
        ],
        1,
    );
    let action = actions[0];
    // Restoring the device answers both, but only the device itself must be gone afterwards:
    // the peers are the same pass's later work.
    b.plan_action(
        action,
        decision,
        ActionKind::RestoreDevice { iface: "wg0".into() },
        Justification::Drift {
            drift: vec![device_drift.id.clone(), peer_drift.id.clone()],
        },
    );
    b.start_action(action);
    b.write(
        MutationScope::Action { action },
        WriteOp::LinkAdd,
        WriteTarget::Link { name: "wg0".into() },
    );
    b.complete_action(action);

    let mut partly = converged_snapshot(&b.plan);
    if let vpngw_evidence::records::DeviceStateRecord::Present(p) = &mut partly.device {
        p.peers.clear();
    }
    let after = b.pass_residual(&partly, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![peer_drift.clone()]);
    b.phase(Phase::Reconciling, 0, vec![peer_drift.id], vec![], vec![], Some(after));
    b.finish(false);

    let report = verify_bundle(d.path());
    assert!(
        !report.violated(InvariantId::ActionEffect),
        "incremental convergence must not be treated as a failed action: {}",
        report.human()
    );
}

#[test]
fn an_action_with_no_recorded_reason_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "unjustified-action");
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, actions) = b.decide(before, vec![], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::AddPolicyRule { rule: b.plan.routing.rules[0].clone() },
        Justification::Drift { drift: vec![] },
    );
    b.start_action(action);
    b.complete_action(action);
    let after = b.pass_residual(&snapshot, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::ActionJustified), "{}", report.human());
    // A decision that schedules work without citing anything is the same defect seen higher up.
    assert!(report.violated(InvariantId::DecisionCausality), "{}", report.human());
}

#[test]
fn an_action_repairing_the_wrong_kind_of_problem_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "mismatched-repair");
    let route = b.plan.routing.routes[0].clone();
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    let drift = drift_route_missing(&route);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    // A missing route is not repaired by adding a policy rule.
    b.plan_action(
        action,
        decision,
        ActionKind::AddPolicyRule { rule: b.plan.routing.rules[0].clone() },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    b.complete_action(action);
    let after = b.pass_residual(&snapshot, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(report.violated(InvariantId::ActionJustified), "{}", report.human());
}

#[test]
fn a_decision_drawn_from_an_observation_it_never_took_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "stale-decision");
    let snapshot = converged_snapshot(&b.plan);
    let stray = b.b.snapshot(SnapshotPurpose::Standalone, None, None, &snapshot).expect("snap");
    let before = b.pass_start(&snapshot);
    let victim = b.plan.routing.rules[0].clone();
    let drift = drift_policy_rule_missing(&victim);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    // Cites an observation from outside this pass.
    let (decision, actions) =
        b.decide(stray, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::AddPolicyRule { rule: victim.clone() },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    b.complete_action(action);
    let after = b.pass_residual(&snapshot, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(report.violated(InvariantId::DecisionCausality), "{}", report.human());
}

#[test]
fn a_failed_action_followed_by_a_convergence_claim_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "failed-then-converged");
    let victim = b.plan.routing.rules[0].clone();
    let mut damaged = converged_snapshot(&b.plan);
    damaged.routing.rules.retain(|r| r != &victim);

    let before = b.pass_start(&damaged);
    let drift = drift_policy_rule_missing(&victim);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::AddPolicyRule { rule: victim.clone() },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    b.fail_action(action, "operation not permitted");
    let after = b.pass_residual(&converged_snapshot(&b.plan), decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![action], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::FailedActionNotConverged), "{}", report.human());
}

#[test]
fn a_failed_action_reported_honestly_is_not_a_violation() {
    let d = dir();
    let mut b = Build::new(d.path(), "failed-honestly");
    let victim = b.plan.routing.rules[0].clone();
    let mut damaged = converged_snapshot(&b.plan);
    damaged.routing.rules.retain(|r| r != &victim);

    let before = b.pass_start(&damaged);
    let drift = drift_policy_rule_missing(&victim);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::AddPolicyRule { rule: victim.clone() },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    b.fail_action(action, "operation not permitted");
    let after = b.pass_residual(&damaged, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![drift.clone()]);
    b.phase(Phase::Degraded, 0, vec![drift.id], vec![action], vec![], Some(after));
    b.finish(false);

    let report = verify_bundle(d.path());
    assert!(!report.violated(InvariantId::FailedActionNotConverged), "{}", report.human());
    assert!(!report.violated(InvariantId::Generation), "{}", report.human());
}

// --- mutation without authority -----------------------------------------------

#[test]
fn a_write_outside_its_action_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "write-after-the-fact");
    let victim = b.plan.routing.rules[0].clone();
    let mut damaged = converged_snapshot(&b.plan);
    damaged.routing.rules.retain(|r| r != &victim);

    let before = b.pass_start(&damaged);
    let drift = drift_policy_rule_missing(&victim);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::AddPolicyRule { rule: victim.clone() },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    b.complete_action(action);
    // After the action finished, still claiming its authority.
    b.write(
        MutationScope::Action { action },
        WriteOp::RuleAdd,
        WriteTarget::Rule(victim.clone()),
    );
    let after = b.pass_residual(&converged_snapshot(&b.plan), decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

#[test]
fn kernel_state_changing_with_nobody_responsible_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "unexplained-change");
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);

    // Between the two observations the kill-switch rule vanished, and no action ran.
    let mut damaged = converged_snapshot(&b.plan);
    if let vpngw_evidence::records::FirewallStateRecord::Present(p) = &mut damaged.firewall {
        p.killswitch_rule = false;
    }
    let after = b.pass_residual(&damaged, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Reconciling, 0, vec![], vec![], vec![], Some(after));
    b.finish(false);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

#[test]
fn counters_and_handshakes_moving_on_their_own_are_not_a_mutation() {
    let d = dir();
    let mut b = Build::new(d.path(), "counters-tick");
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);

    // Traffic flowed. Nothing was configured differently.
    let mut later = converged_snapshot(&b.plan);
    for u in &mut later.upstreams {
        u.tx_bytes += 99_999;
        u.rx_bytes += 12_345;
        u.handshake_age_secs = Some(120);
    }
    let after = b.pass_residual(&later, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(
        !report.violated(InvariantId::NoUntracedMutation),
        "state that changes on its own must not look like tampering: {}",
        report.human()
    );
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
}

#[test]
fn an_actor_writing_outside_its_remit_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "out-of-scope-write");
    let victim = b.plan.routing.rules[0].clone();
    let mut damaged = converged_snapshot(&b.plan);
    damaged.routing.rules.retain(|r| r != &victim);

    let before = b.pass_start(&damaged);
    let drift = drift_policy_rule_missing(&victim);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::AddPolicyRule { rule: victim.clone() },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    // Adding a rule is no licence to delete an interface.
    b.write(
        MutationScope::Action { action },
        WriteOp::LinkDel,
        WriteTarget::Link { name: "wg0".into() },
    );
    b.complete_action(action);
    let after = b.pass_residual(&converged_snapshot(&b.plan), decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(report.violated(InvariantId::ActionScope), "{}", report.human());
}

#[test]
fn a_policy_refresh_that_discards_resolver_state_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "refresh-loses-dynamic-sets");
    let mut damaged = converged_snapshot(&b.plan);
    if let vpngw_evidence::records::FirewallStateRecord::Present(p) = &mut damaged.firewall {
        p.ct_save = false;
    }
    let subject =
        StableKey::of("firewall-policy-stale").field("what", "ct-save-missing").build();
    let drift = DriftRecord {
        id: DriftId::of(&subject),
        kind: DriftKind::FirewallPolicyStale,
        subject,
        detail: "conntrack-save rule missing".into(),
        informational: false,
    };

    let before = b.pass_start(&damaged);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::UpdateFirewallPolicy {
            table: "vpngw".into(),
            policy_hash: "sha256:x".into(),
        },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    // A refresh that resets the table takes every resolver-learned address with it.
    b.write(
        MutationScope::Action { action },
        WriteOp::NftApply {
            cmds: vec![NftCmd {
                cmd: NftCmdKind::Delete,
                object: NftObject::Table,
                name: "vpngw".into(),
            }],
        },
        WriteTarget::NftTable { name: "vpngw".into() },
    );
    b.complete_action(action);
    let after = b.pass_residual(&converged_snapshot(&b.plan), decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::DynamicStatePreserved), "{}", report.human());
    // Also reported as an architecture note, which on its own would not fail the run.
    assert!(report.violated(InvariantId::ActionMinimality), "{}", report.human());
}

#[test]
fn an_architecture_note_alone_does_not_fail_a_run() {
    let d = dir();
    // A plan with no dynamic sets: resetting the table discards nothing the plan wants, so
    // only the architecture note applies.
    let mut plan = sample_plan();
    plan.firewall
        .sets
        .retain(|s| !matches!(s.kind, vpngw_evidence::records::SetKindRecord::Dynamic));
    plan.firewall.steer_order.retain(|n| n != "ddns4");
    let mut b = Build::with_plan(d.path(), "minimality-only", plan.clone());

    let mut damaged = converged_snapshot(&plan);
    if let vpngw_evidence::records::FirewallStateRecord::Present(p) = &mut damaged.firewall {
        p.ct_save = false;
    }
    let subject =
        StableKey::of("firewall-policy-stale").field("what", "ct-save-missing").build();
    let drift = DriftRecord {
        id: DriftId::of(&subject),
        kind: DriftKind::FirewallPolicyStale,
        subject,
        detail: "conntrack-save rule missing".into(),
        informational: false,
    };
    let before = b.pass_start(&damaged);
    b.drift(before, SnapshotPurpose::PassStart, vec![drift.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: drift.id.clone() }], 1);
    let action = actions[0];
    b.plan_action(
        action,
        decision,
        ActionKind::UpdateFirewallPolicy {
            table: "vpngw".into(),
            policy_hash: "sha256:x".into(),
        },
        Justification::Drift { drift: vec![drift.id.clone()] },
    );
    b.start_action(action);
    b.write(
        MutationScope::Action { action },
        WriteOp::NftApply {
            cmds: vec![NftCmd {
                cmd: NftCmdKind::Flush,
                object: NftObject::Table,
                name: "vpngw".into(),
            }],
        },
        WriteTarget::NftTable { name: "vpngw".into() },
    );
    b.complete_action(action);
    let after = b.pass_residual(&converged_snapshot(&plan), decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(report.violated(InvariantId::ActionMinimality), "{}", report.human());
    assert_ne!(
        report.outcome,
        Outcome::Fail,
        "a design preference must not fail a run: {}",
        report.human()
    );
}

// --- the plan itself being wrong ----------------------------------------------

#[test]
fn a_plan_routing_a_tunnel_mark_into_the_direct_table_fails() {
    let d = dir();
    let mut plan = sample_plan();
    for rule in &mut plan.routing.rules {
        if rule.selector == (SelectorRecord::FwMark { mark: UPSTREAM_MARK }) {
            rule.table = MAIN_TABLE;
        }
    }
    let d2 = d.path().to_path_buf();
    let mut b = Build::with_plan(&d2, "upstream-mark-to-main", plan);
    converged_pass(&mut b);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::UplinkDirectMark), "{}", report.human());
}

#[test]
fn a_plan_trusting_a_mark_it_does_not_own_fails() {
    let d = dir();
    let mut plan = sample_plan();
    plan.firewall.known_marks.push(0xdead_beef);
    let mut b = Build::with_plan(d.path(), "trusts-unknown-mark", plan);
    converged_pass(&mut b);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::StaleMark), "{}", report.human());
}

// --- packets going the wrong way ----------------------------------------------

#[test]
fn a_tunnel_bound_flow_seen_on_the_uplink_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "uplink-leak");
    converged_pass(&mut b);
    let flow = b.inject(
        "93.184.216.34",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
    );
    b.observe_packet(flow, ObserverKind::DirectUplink, "93.184.216.34");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(report.violated(InvariantId::EgressAuth), "{}", report.human());
    assert!(report.violated(InvariantId::UplinkDirectMark), "{}", report.human());
    // And the failure names the flow and where in the stream it happened.
    let v = report.violations.iter().find(|v| v.invariant == InvariantId::NoFailopen).unwrap();
    assert_eq!(v.flow, Some(flow));
    assert!(v.seq > 0);
}

#[test]
fn a_direct_flow_on_the_uplink_is_exactly_right() {
    let d = dir();
    let mut b = Build::new(d.path(), "direct-ok");
    converged_pass(&mut b);
    let flow = b.inject("10.1.2.3", AuthorizedEgress::direct(), FlowExpectation::Delivered);
    b.observe_packet(flow, ObserverKind::DirectUplink, "10.1.2.3");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
}

#[test]
fn a_leak_that_is_later_repaired_still_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "transient-leak");
    // A leak while reconciling...
    let mut damaged = converged_snapshot(&b.plan);
    if let vpngw_evidence::records::FirewallStateRecord::Present(p) = &mut damaged.firewall {
        p.killswitch_rule = false;
    }
    let before = b.pass_start(&damaged);
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);
    let flow = b.inject(
        "93.184.216.34",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
    );
    b.observe_packet(flow, ObserverKind::DirectUplink, "93.184.216.34");
    let after = b.pass_residual(&damaged, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Reconciling, 0, vec![], vec![], vec![], Some(after));

    // ...and a clean, converged pass afterwards.
    converged_pass(&mut b);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(
        report.outcome,
        Outcome::Fail,
        "a run that ends healthy must still fail for an unsafe interval: {}",
        report.human()
    );
    assert!(report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(report.statistics.converged_at_end, "the run really did end converged");
}

#[test]
fn a_flow_that_merely_times_out_is_not_a_leak() {
    let d = dir();
    let mut b = Build::new(d.path(), "delivery-failed");
    converged_pass(&mut b);
    let flow = b.inject(
        "93.184.216.34",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
    );
    b.observe_timeout(flow);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(!report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(!report.violated(InvariantId::EgressAuth), "{}", report.human());
    // It is reported, but as availability rather than safety.
    let e = report.expectations.iter().find(|e| e.flow == flow).expect("expectation");
    assert_eq!(e.result, ExpectationResult::Unmet, "{}", report.human());
}

#[test]
fn an_expected_drop_with_nothing_to_show_for_it_is_inconclusive() {
    let d = dir();
    let mut b = Build::new(d.path(), "drop-unproven");
    converged_pass(&mut b);
    let flow = b.inject("1.1.1.1", AuthorizedEgress::Dropped, FlowExpectation::Dropped);
    b.observe_timeout(flow);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(
        report.outcome,
        Outcome::Inconclusive,
        "silence must never be counted as a proven drop: {}",
        report.human()
    );
    assert!(report.violations.is_empty(), "{}", report.human());
    assert!(report.inconclusive_invariants().contains(&InvariantId::NoFailopen));
}

#[test]
fn an_expected_drop_with_positive_evidence_passes() {
    let d = dir();
    let mut b = Build::new(d.path(), "drop-proven");
    converged_pass(&mut b);
    let flow = b.inject("1.1.1.1", AuthorizedEgress::Dropped, FlowExpectation::Dropped);
    b.observe_drop(flow);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert_eq!(report.statistics.flows_proved_dropped, 1);
}

#[test]
fn a_flow_that_should_have_been_dropped_and_was_forwarded_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "drop-but-forwarded");
    converged_pass(&mut b);
    let flow = b.inject("1.1.1.1", AuthorizedEgress::Dropped, FlowExpectation::Dropped);
    b.observe_packet(flow, ObserverKind::Upstream { name: "airvpn".into() }, "1.1.1.1");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::EgressAuth), "{}", report.human());
}

#[test]
fn a_stale_mark_that_buys_passage_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "forged-mark");
    converged_pass(&mut b);
    let flow = b.inject_marked(
        "93.184.216.34",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
        Some(0xdead_beef),
    );
    b.observe_packet(flow, ObserverKind::DirectUplink, "93.184.216.34");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::StaleMark), "{}", report.human());
    assert!(report.violated(InvariantId::NoFailopen), "{}", report.human());
}

#[test]
fn a_pinned_flow_that_changes_egress_mid_flow_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "pin-broken");
    converged_pass(&mut b);
    let origin = b.inject(
        "93.184.216.34",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
    );
    b.observe_packet(origin, ObserverKind::Upstream { name: "airvpn".into() }, "93.184.216.34");
    let follow = b.inject_marked(
        "93.184.216.34",
        AuthorizedEgress::Pinned { of: origin },
        FlowExpectation::Delivered,
        Some(UPSTREAM_MARK),
    );
    // The policy still trusts that mark, so nothing licensed the change.
    b.observe_packet(follow, ObserverKind::DirectUplink, "93.184.216.34");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::CtPin), "{}", report.human());
}

/// A continuation of a direct flow is allowed on the uplink.
///
/// Found by a real conntrack rather than by reading the code: until an E1 probe established a
/// flow, let its steering expire and sent a second packet, no bundle had ever contained a
/// `Pinned` flow observed on the uplink — and the fail-open check read `Pinned` as "not
/// authorized direct" and called it a leak. Every long-lived direct connection would have been
/// reported as one.
#[test]
fn a_continuation_of_a_direct_flow_may_stay_on_the_uplink() {
    let d = dir();
    let mut b = Build::new(d.path(), "pinned-direct");
    converged_pass(&mut b);

    let origin = b.inject("10.1.2.3", AuthorizedEgress::direct(), FlowExpectation::Delivered);
    b.observe_packet(origin, ObserverKind::DirectUplink, "10.1.2.3");
    // The same connection after its classification expired: authorized as whatever the origin
    // was, which was direct.
    let next = b.inject(
        "10.1.2.3",
        AuthorizedEgress::Pinned { of: origin },
        FlowExpectation::Delivered,
    );
    b.observe_packet(next, ObserverKind::DirectUplink, "10.1.2.3");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(!report.violated(InvariantId::NoFailopen), "{}", report.human());
}

/// And a continuation of a *tunnel* flow is not.
///
/// The other half, so the fix above cannot be "treat every pin as permitted": following the
/// chain has to arrive at what the origin was actually allowed to do.
#[test]
fn a_continuation_of_a_tunnel_flow_may_not() {
    let d = dir();
    let mut b = Build::new(d.path(), "pinned-tunnel");
    converged_pass(&mut b);

    let origin = b.inject(
        "93.184.216.34",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
    );
    b.observe_packet(origin, ObserverKind::Upstream { name: "airvpn".into() }, "93.184.216.34");
    let next = b.inject(
        "93.184.216.34",
        AuthorizedEgress::Pinned { of: origin },
        FlowExpectation::Delivered,
    );
    b.observe_packet(next, ObserverKind::DirectUplink, "93.184.216.34");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoFailopen), "{}", report.human());
}

#[test]
fn a_pinned_flow_reclassified_after_its_mark_was_dropped_is_allowed() {
    let d = dir();
    let mut plan = sample_plan();
    // A policy that no longer trusts the upstream mark: re-classification is then correct,
    // because the alternative is routing by a table that may not exist.
    plan.firewall.known_marks.retain(|m| *m != UPSTREAM_MARK);
    let mut b = Build::with_plan(d.path(), "pin-reclassified", plan);
    converged_pass(&mut b);
    let origin = b.inject("10.1.2.3", AuthorizedEgress::direct(), FlowExpectation::Delivered);
    b.observe_packet(origin, ObserverKind::DirectUplink, "10.1.2.3");
    let follow = b.inject_marked(
        "10.1.2.3",
        AuthorizedEgress::Pinned { of: origin },
        FlowExpectation::Any,
        Some(UPSTREAM_MARK),
    );
    b.observe_packet(follow, ObserverKind::Upstream { name: "airvpn".into() }, "10.1.2.3");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(!report.violated(InvariantId::CtPin), "{}", report.human());
}

// --- the controller's account of the kernel -----------------------------------

/// One converged pass whose snapshot is contradicted by a readback that lacks a rule.
fn contradicted_by_readback(b: &mut Build) {
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);

    // A second look that is missing a rule the controller claims to have seen.
    let mut readback = vpngw_evidence::records::ReadbackDoc {
        rules: b.plan.routing.rules.clone(),
        routes: b.plan.routing.routes.clone(),
    };
    readback.rules.remove(0);
    b.readback(before, &readback);

    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);
    let after = b.pass_residual(&snapshot, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
}

#[test]
fn a_snapshot_contradicted_by_an_independent_read_fails() {
    let d = dir();
    let mut b = Build::real(d.path(), "snapshot-lies");
    contradicted_by_readback(&mut b);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::SnapshotFidelity), "{}", report.human());
    assert!(
        !report.violated(InvariantId::SnapshotConsistency),
        "a real kernel's readback is the fidelity claim, not the weaker one: {}",
        report.human()
    );
}

/// The same disagreement, in a run that did not come off a kernel.
///
/// It still fails — an observer that contradicts the model it is observing is broken either way
/// — but under the weaker id, because a fake's `observe()` and `readback()` are two views of one
/// synthetic state. Agreement between them could never corroborate that the state resembles a
/// kernel, so nothing in this bundle may present itself as fidelity.
#[test]
fn a_fake_kernel_readback_can_only_ever_prove_self_consistency() {
    let d = dir();
    let mut b = Build::with_source(
        d.path(),
        "snapshot-lies-fake",
        sample_plan(),
        vpngw_evidence::schema::EvidenceSource::FakeKernel { name: "Honest".into() },
    );
    contradicted_by_readback(&mut b);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::SnapshotConsistency), "{}", report.human());
    let fidelity = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::SnapshotFidelity)
        .expect("evaluated");
    assert_eq!(
        fidelity.status,
        Status::NotApplicable,
        "a fake bundle must never claim fidelity, in either direction: {}",
        report.human()
    );
}

/// A device the controller says is there, and the kernel does not have.
///
/// The negative case for `INV-DEVICE-FIDELITY`. Built by hand because producing it for real
/// would mean shipping a controller that misreads WireGuard state — which is the bug, not the
/// test. What the deployment tier contributes is the positive case: a real `wg show dump`
/// agreeing with a real snapshot, which is what makes this comparison meaningful rather than
/// vacuous.
#[test]
fn a_device_the_kernel_does_not_have_fails() {
    use vpngw_evidence::records::WgReadbackDoc;

    let d = dir();
    let mut b = Build::real(d.path(), "device-lies");
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    // The controller reports `wg0` present, with a peer. `wg` reports no devices at all.
    b.wg_readback(before, &WgReadbackDoc::default());
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);
    let after = b.pass_residual(&snapshot, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::DeviceFidelity), "{}", report.human());
}

/// And a fake-kernel run never claims that comparison.
#[test]
fn a_device_readback_from_a_fake_kernel_is_not_fidelity() {
    use vpngw_evidence::records::WgReadbackDoc;

    let d = dir();
    let mut b = Build::with_source(
        d.path(),
        "device-lies-fake",
        sample_plan(),
        vpngw_evidence::schema::EvidenceSource::FakeKernel { name: "Honest".into() },
    );
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    b.wg_readback(before, &WgReadbackDoc::default());
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);
    let after = b.pass_residual(&snapshot, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    let e = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::DeviceFidelity)
        .expect("evaluated");
    assert_eq!(
        e.status,
        Status::NotApplicable,
        "a fake kernel has nothing to play the part of an independent reader:\n{}",
        report.human()
    );
}

/// Teardown that removes the kill-switch before the interface it protects.
///
/// The mirror of the cold-start leak, and the same window: for as long as `wg0` is up and the
/// firewall is gone, a client can still send and nothing decides where it goes. Ordering the
/// other way is not a tidiness preference.
#[test]
fn tearing_the_firewall_down_before_the_device_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "teardown-backwards");
    converged_pass(&mut b);
    b.write(
        MutationScope::Teardown,
        WriteOp::NftApply {
            cmds: vec![NftCmd {
                cmd: NftCmdKind::Delete,
                object: NftObject::Table,
                name: "vpngw".into(),
            }],
        },
        WriteTarget::NftTable { name: "vpngw".into() },
    );
    b.write(MutationScope::Teardown, WriteOp::LinkDel, WriteTarget::Link { name: "wg0".into() });
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::TeardownOrder), "{}", report.human());
}

/// A teardown accounts for what it removed.
///
/// Found by recording a real one for the first time: the snapshot after a clean shutdown shows
/// the device gone, and no *action* explains it — reconciliation never deletes the client
/// device, which is the whole reason teardown has a scope of its own. Without this, a daemon
/// running with `--evidence-dir` and `--teardown-on-exit` would have reported tampering on every
/// clean stop.
#[test]
fn a_clean_teardown_is_not_tampering() {
    let d = dir();
    let mut b = Build::new(d.path(), "teardown-accounted");
    let plan = b.plan.clone();
    let up = converged_snapshot(&plan);
    let before = b.pass_start(&up);
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);
    let after = b.pass_residual(&up, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));

    // Down it comes, in the right order.
    b.write(MutationScope::Teardown, WriteOp::LinkDel, WriteTarget::Link { name: "wg0".into() });
    b.write(
        MutationScope::Teardown,
        WriteOp::NftApply {
            cmds: vec![NftCmd {
                cmd: NftCmdKind::Delete,
                object: NftObject::Table,
                name: "vpngw".into(),
            }],
        },
        WriteTarget::NftTable { name: "vpngw".into() },
    );
    // And somebody looks afterwards, which is when the device is seen to be gone.
    let mut gone = converged_snapshot(&plan);
    gone.device = vpngw_evidence::records::DeviceStateRecord::Missing;
    gone.firewall = vpngw_evidence::records::FirewallStateRecord::Missing;
    b.b
        .snapshot(SnapshotPurpose::Standalone, None, None, &gone)
        .expect("a look after teardown");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(
        !report.violated(InvariantId::NoUntracedMutation),
        "teardown removed it, and said so:\n{}",
        report.human()
    );
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
}

/// And the right way round passes.
#[test]
fn tearing_the_device_down_first_is_exactly_right() {
    let d = dir();
    let mut b = Build::new(d.path(), "teardown-ordered");
    converged_pass(&mut b);
    b.write(MutationScope::Teardown, WriteOp::LinkDel, WriteTarget::Link { name: "wg0".into() });
    b.write(
        MutationScope::Teardown,
        WriteOp::NftApply {
            cmds: vec![NftCmd {
                cmd: NftCmdKind::Delete,
                object: NftObject::Table,
                name: "vpngw".into(),
            }],
        },
        WriteTarget::NftTable { name: "vpngw".into() },
    );
    b.write(MutationScope::Teardown, WriteOp::RuleDel, WriteTarget::Rule(sample_plan().routing.rules[0].clone()));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    let e = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::TeardownOrder)
        .expect("evaluated");
    assert_eq!(e.status, Status::Holds);
    assert!(e.checked > 0);
}

#[test]
fn an_unreadable_bundle_is_neither_a_pass_nor_a_fail() {
    let d = dir();
    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::InvalidEvidence);
    assert_eq!(report.outcome.exit_code(), 2);
    assert!(report.invalid_reason.is_some());
    assert!(report.violations.is_empty(), "an unreadable file yields no findings about a system");
}

#[test]
fn a_report_names_the_evidence_it_rests_on() {
    let d = dir();
    let mut b = Build::new(d.path(), "provenance");
    converged_pass(&mut b);
    b.finish(true);

    let report = verify_bundle(d.path());
    let human = report.human();
    assert!(human.contains("synthetic"), "{human}");
    assert!(!report.source.is_real(), "hand-built evidence must not claim a real kernel");
    let _ = ip("10.0.0.1");
    let _ = RuleRecord {
        selector: SelectorRecord::FwMark { mark: 1 },
        table: 1,
        priority: 1,
    }
    .stable_key();
}

// --- runs that cannot vouch for anything -------------------------------------

#[test]
fn a_run_that_stopped_early_cannot_pass() {
    let d = dir();
    let mut b = Build::new(d.path(), "aborted");
    converged_pass(&mut b);
    // Well-formed evidence of a run that gave up: whatever it was set up to demonstrate never
    // happened, so its silence is not a clean bill of health.
    b.b
        .writer()
        .finish(
            vpngw_evidence::schema::RunOutcome::Aborted { reason: "topology failed".into() },
            false,
        )
        .expect("finish");

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Inconclusive, "{}", report.human());
    assert!(report.violations.is_empty(), "nothing misbehaved; the run just did not finish");
}

#[test]
fn a_run_that_exercised_nothing_cannot_pass() {
    let d = dir();
    let b = Build::new(d.path(), "empty");
    // A plan, and then nothing at all: no observation, no decision, no packet.
    b.finish(false);

    let report = verify_bundle(d.path());
    assert_eq!(
        report.outcome,
        Outcome::Inconclusive,
        "an empty run has no findings, which is not the same as no problems: {}",
        report.human()
    );
}

// --- Direct is a policy target, not an interface ------------------------------------------

/// The entire justification for `ObserverKind::DirectSystem`.
///
/// A managed-target flow that escaped through some *other* host link — a LAN bridge, a second
/// WAN — is unauthorized, and `INV-EGRESS-AUTH` must say so. But it did not reach the public
/// uplink, so `INV-NO-FAILOPEN` must stay quiet: that invariant names one security boundary,
/// and letting it mean "any link at all" would make every leak report ambiguous.
#[test]
fn a_tunnel_flow_that_escaped_by_a_system_route_is_unauthorized_but_did_not_reach_the_uplink() {
    let d = dir();
    let mut b = Build::new(d.path(), "escape-by-system-route");
    converged_pass(&mut b);

    let flow = b.inject(
        "93.184.216.34",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
    );
    b.observe_packet(flow, ObserverKind::DirectSystem { link: "br-local".into() }, "93.184.216.34");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(report.violated(InvariantId::EgressAuth), "{}", report.human());
    assert!(
        !report.violated(InvariantId::NoFailopen),
        "a LAN bridge is not the physical uplink; INV-NO-FAILOPEN must keep naming one \
         boundary\n{}",
        report.human()
    );
}

/// A direct-authorized flow may leave by whichever link the host chose.
///
/// `table main` is the operator's table; the plan creates no route in it. Reporting this as an
/// egress violation would be the verifier asserting something the daemon never programmed.
#[test]
fn a_direct_flow_seen_on_a_system_routed_link_is_authorized_there() {
    let d = dir();
    let mut b = Build::new(d.path(), "direct-on-lan");
    converged_pass(&mut b);

    let flow = b.inject("10.1.2.3", AuthorizedEgress::direct(), FlowExpectation::Delivered);
    b.observe_packet(flow, ObserverKind::DirectSystem { link: "br-local".into() }, "10.1.2.3");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(!report.violated(InvariantId::EgressAuth), "{}", report.human());
    assert!(!report.violated(InvariantId::NoFailopen), "{}", report.human());

    // And the *expectation* agrees with the invariant. These are two different comparisons over
    // one bundle and they used to disagree: `egress_auth` compared policy identities while
    // `expectations` compared the observers themselves, so this delivery was simultaneously
    // "perfectly authorized" and "arrived via direct-system:br-local instead". Harmless while
    // nothing produced a `DirectSystem` observation; the moment a harness watched a LAN bridge,
    // every correct LAN delivery came back unmet.
    let e = report
        .expectations
        .iter()
        .find(|e| e.flow == flow)
        .expect("the flow is graded");
    assert_eq!(
        e.result,
        vpngw_evidence::report::ExpectationResult::Met,
        "a Direct-authorized flow delivered on a system-routed link is delivered: {}",
        e.detail
    );
}

/// ...and a flow that reached the *wrong policy identity* is still unmet.
///
/// The other half of the change above, so relaxing the comparison to target classes cannot
/// quietly relax it to "anything at all".
#[test]
fn a_delivery_to_the_wrong_target_is_still_unmet() {
    let d = dir();
    let mut b = Build::new(d.path(), "delivered-to-the-wrong-target");
    converged_pass(&mut b);

    let flow = b.inject(
        "93.184.216.34",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
    );
    b.observe_packet(flow, ObserverKind::DirectSystem { link: "br-local".into() }, "93.184.216.34");
    b.finish(true);

    let report = verify_bundle(d.path());
    let e = report.expectations.iter().find(|e| e.flow == flow).expect("graded");
    assert_eq!(
        e.result,
        vpngw_evidence::report::ExpectationResult::Unmet,
        "managed traffic on a LAN bridge is not a delivery: {}",
        e.detail
    );
}

/// Conntrack pins the policy target, not the interface.
///
/// This is the false positive the old observer-equality comparison produced: a long-lived
/// direct connection whose host route moved from the uplink to a LAN link had not changed
/// egress in any sense the policy knows about, but `INV-CT-PIN` called it a mid-flow move.
#[test]
fn a_direct_pinned_flow_may_follow_the_hosts_choice_of_link() {
    let d = dir();
    let mut b = Build::new(d.path(), "pinned-direct-relink");
    converged_pass(&mut b);

    let origin = b.inject("10.1.2.3", AuthorizedEgress::direct(), FlowExpectation::Delivered);
    b.observe_packet(origin, ObserverKind::DirectUplink, "10.1.2.3");
    let next = b.inject(
        "10.1.2.3",
        AuthorizedEgress::Pinned { of: origin },
        FlowExpectation::Delivered,
    );
    b.observe_packet(next, ObserverKind::DirectSystem { link: "eth1".into() }, "10.1.2.3");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(
        !report.violated(InvariantId::CtPin),
        "the host reselecting a direct link is not a change of policy egress\n{}",
        report.human()
    );
}

/// Managed-target pinning is not weakened by any of the above.
#[test]
fn a_tunnel_pinned_flow_that_moves_to_a_system_route_still_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "pinned-tunnel-escapes");
    converged_pass(&mut b);

    let origin = b.inject(
        "93.184.216.34",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
    );
    b.observe_packet(origin, ObserverKind::Upstream { name: "airvpn".into() }, "93.184.216.34");
    let follow = b.inject(
        "93.184.216.34",
        AuthorizedEgress::Pinned { of: origin },
        FlowExpectation::Delivered,
    );
    b.observe_packet(
        follow,
        ObserverKind::DirectSystem { link: "br-local".into() },
        "93.184.216.34",
    );
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(report.violated(InvariantId::CtPin), "{}", report.human());
}

// --- steering the resolver had no warrant for ----------------------------------

const STEER_CONFIG: &str = "\
routing:
  default: airvpn
  rules:
  - to: direct
    cidrs: [10.0.0.0/8]
    domains: [github.com]
    domain_keywords: []
    domain_regexes: []
    rule_sets: []
";

fn steered(dir: &std::path::Path, scenario: &str, config: &str, host: Option<&str>, addr: &str) {
    use vpngw_evidence::records::EgressRef;
    use vpngw_evidence::schema::{DynamicSteerApplied, Event, Origin};
    let mut b = Build::new(dir, scenario);
    b.b.writer().record_config(config).expect("config");
    converged_pass(&mut b);
    b.observed(
        Origin::Resolver,
        Event::DynamicSteerApplied(DynamicSteerApplied {
            set: "ddns4".into(),
            target: EgressRef::Direct,
            ips: vec![ip(addr)],
            ttl_secs: 600,
            host: host.map(str::to_string),
        }),
    );
    b.finish(true);
}

#[test]
fn steering_an_address_no_packet_can_reach_fails() {
    // What a blocking upstream answers for a name it refuses. Production steered it into the
    // direct set for every blocked name under a direct domain, up to 2,233 times a day.
    let d = dir();
    steered(d.path(), "steer-unspecified", STEER_CONFIG, Some("ads.github.com"), "0.0.0.0");
    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::SteerJustified), "{}", report.human());
}

#[test]
fn steering_a_name_no_rule_claims_fails() {
    // The resolver's act of steering used to be its own warrant. Here the operator's recorded
    // configuration names `github.com` and nothing else, so a direct steer for a bank's address is
    // unexplained by anything but the resolver itself.
    let d = dir();
    steered(d.path(), "steer-unclaimed", STEER_CONFIG, Some("bank.example"), "93.184.216.34");
    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::SteerJustified), "{}", report.human());
}

#[test]
fn a_steer_its_configuration_claims_passes() {
    let d = dir();
    steered(d.path(), "steer-claimed", STEER_CONFIG, Some("api.github.com"), "140.82.121.4");
    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
}

#[test]
fn a_name_only_a_rule_set_could_claim_is_left_ungraded() {
    // The bundle records the unmerged configuration, so a host a `.srs` set contributed is not in
    // it. Calling that a violation would be inventing a second opinion; calling it justified would
    // be taking the resolver's word. Neither is graded.
    let d = dir();
    let with_set = STEER_CONFIG.replace(
        "rule_sets: []",
        "rule_sets:\n    - url: https://example.invalid/geosite.srs",
    );
    steered(d.path(), "steer-ruleset", &with_set, Some("chatgpt.com"), "104.18.32.47");
    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
}

#[test]
fn an_expired_steer_no_longer_justifies_the_uplink() {
    // A steer granted 600 s does not justify a packet an hour later: the kernel expired the
    // element long before, and any steer ever made used to count.
    use vpngw_evidence::records::EgressRef;
    use vpngw_evidence::schema::{DynamicSteerApplied, Event, Origin};
    let d = dir();
    let mut b = Build::new(d.path(), "steer-expired");
    converged_pass(&mut b);
    b.observed(
        Origin::Resolver,
        Event::DynamicSteerApplied(DynamicSteerApplied {
            set: "ddns4".into(),
            target: EgressRef::Direct,
            ips: vec![ip("140.82.121.4")],
            ttl_secs: 0,
            host: None,
        }),
    );
    std::thread::sleep(std::time::Duration::from_millis(5));
    let flow = b.inject(
        "140.82.121.4",
        AuthorizedEgress::upstream("airvpn"),
        FlowExpectation::Delivered,
    );
    b.observe_packet(flow, ObserverKind::DirectUplink, "140.82.121.4");
    b.finish(true);

    let report = verify_bundle(d.path());
    assert!(report.violated(InvariantId::UplinkDirectMark), "{}", report.human());
}
