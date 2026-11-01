//! Can the verifier be fooled?
//!
//! Every other test asks whether the verifier reaches the right conclusion about a run. These
//! ask the prior question: if the evidence were doctored — or if the verifier had a blind spot —
//! would anyone notice? Each case starts from a bundle that passes, damages it in one specific
//! way, and asserts the exact non-`Pass` outcome that damage must produce.
//!
//! Two flavours, and the difference is the point:
//!
//! * **Malformed** — the record is not a record any more (a duplicated id, a sequence gap, no
//!   ending). Those must come out `InvalidEvidence`: there is nothing to grade.
//! * **Doctored but well-formed** — real hashes, dense sequence numbers, resolvable references,
//!   resealed so the digest agrees. Catching those cannot come from the hash; it has to come
//!   from the run contradicting itself. These are the cases that decide whether the verifier is
//!   load-bearing or decorative.
//!
//! A case that stops failing here is not a test that needs updating. It is a hole.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use common::{healthy_run, lines, reseal, Build};
use tempfile::TempDir;
use vpngw_evidence::control::{
    ActionKind, DecisionReason, Justification, MutationScope, WriteOp, WriteTarget,
};
use vpngw_evidence::ids::{DriftId, StableKey};
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::reader::{EvidenceError, LoadedRun};
use vpngw_evidence::records::{
    DriftKind, DriftRecord, FirewallPresentRecord, FirewallStateRecord, PlanRecord, ReadbackDoc,
    SnapshotRecord, SteerRecord,
};
use vpngw_evidence::report::{Coverage, Outcome, Requirements, Status};
use vpngw_evidence::schema::{EvidenceSource, Phase, RunOutcome, SnapshotPurpose};
use vpngw_evidence::testing::{converged_snapshot, sample_plan};

fn dir() -> TempDir {
    TempDir::new().expect("tempdir")
}

// --- bending a well-formed stream --------------------------------------------

/// Rewrite `seq` and `monotonic_ns` so a stream stays well-formed after lines move.
///
/// The doctoring these tests do is the adversarial kind: whoever changed the events also knew to
/// fix the bookkeeping and the digest. Anything caught after this is caught because the run
/// disagrees with itself.
fn renumber(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let mut v: serde_json::Value = serde_json::from_str(l).expect("event line");
            v["seq"] = serde_json::json!(i as u64);
            v["monotonic_ns"] = serde_json::json!((i as u64 + 1) * 1000);
            serde_json::to_string(&v).expect("event line")
        })
        .collect()
}

/// The index of the first line carrying an event of this type.
fn find(lines: &[String], type_name: &str) -> usize {
    lines
        .iter()
        .position(|l| {
            serde_json::from_str::<serde_json::Value>(l).expect("event line")["event"]["type"]
                == type_name
        })
        .unwrap_or_else(|| panic!("no {type_name} in the stream"))
}

/// The index of the last line carrying an event of this type.
fn rfind(lines: &[String], type_name: &str) -> usize {
    lines
        .iter()
        .rposition(|l| {
            serde_json::from_str::<serde_json::Value>(l).expect("event line")["event"]["type"]
                == type_name
        })
        .unwrap_or_else(|| panic!("no {type_name} in the stream"))
}

/// Build the healthy run, hand its lines to `f`, reseal, and verify.
fn doctored(f: impl FnOnce(&mut Vec<String>)) -> (TempDir, vpngw_evidence::report::VerificationReport)
{
    let d = dir();
    healthy_run(d.path());
    assert_eq!(verify_bundle(d.path()).outcome, Outcome::Pass, "the baseline must pass");

    let mut ls = lines(d.path());
    f(&mut ls);
    let ls = renumber(&ls);
    reseal(d.path(), &ls);
    let report = verify_bundle(d.path());
    (d, report)
}

// --- S1..S8: doctored, well-formed, and caught by the run contradicting itself

/// S1 — a completed action with no write covers nothing.
///
/// The most economical forgery there is: delete the one line that says the kernel was touched.
/// What remains is an action that started, reported success, and — on its own evidence — did
/// nothing, while the next observation shows the state changed anyway. Somebody made that change
/// and the bundle no longer says who.
#[test]
fn deleting_the_write_leaves_the_change_unaccounted_for() {
    let (_d, report) = doctored(|ls| {
        let at = find(ls, "kernel_write");
        ls.remove(at);
    });
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

/// S2 — one mutation id names one write.
///
/// Duplicating a write is how a bundle could show twice as much work as was done, or stand a
/// recorded write in for one that never happened. Ids are how everything else is correlated, so
/// a repeated one makes the record unusable rather than merely wrong.
#[test]
fn a_duplicated_mutation_id_makes_the_bundle_unusable() {
    let (d, report) = doctored(|ls| {
        let at = find(ls, "kernel_write");
        let line = ls[at].clone();
        ls.insert(at + 1, line);
    });
    assert_eq!(report.outcome, Outcome::InvalidEvidence, "{}", report.human());
    assert!(matches!(
        LoadedRun::load(d.path()),
        Err(EvidenceError::DuplicateId { kind: "mutation", .. })
    ));
}

/// S3 — a write attributed to an action that had already finished.
#[test]
fn a_write_moved_outside_its_action_is_caught() {
    let (_d, report) = doctored(|ls| {
        let write = find(ls, "kernel_write");
        let line = ls.remove(write);
        let done = find(ls, "action_completed");
        ls.insert(done + 1, line);
    });
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

/// S4 — the observation behind a convergence claim must be taken after the work.
///
/// Move the residual observation before the action it is supposed to be grading and the claim
/// becomes "we converged, according to a look we took beforehand". Nothing else in the bundle
/// changes: same events, same ids, same digest, one different position.
#[test]
fn an_observation_taken_before_the_work_cannot_certify_it() {
    let (_d, report) = doctored(|ls| {
        // Residual snapshot and its drift report, moved ahead of the action.
        let drift = rfind(ls, "drift_detected");
        let drift_line = ls.remove(drift);
        let snap = rfind(ls, "kernel_snapshot_observed");
        let snap_line = ls.remove(snap);
        let started = find(ls, "action_started");
        ls.insert(started, drift_line);
        ls.insert(started, snap_line);
    });
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::Generation), "{}", report.human());
}

/// S5 — an observation nobody compared against the plan settles nothing.
///
/// "We looked and found no drift" and "nobody said what the look found" are the same empty list
/// in a report and completely different claims about the kernel.
#[test]
fn a_residual_observation_with_no_drift_report_cannot_certify_convergence() {
    let (_d, report) = doctored(|ls| {
        let drift = rfind(ls, "drift_detected");
        ls.remove(drift);
    });
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::Generation), "{}", report.human());
}

/// S6 — the producer's own "it converged" is a claim, not evidence.
///
/// `RunFinished.converged_at_end` is written by whatever produced the bundle. Strip every
/// published phase and the flag is all that is left saying the run succeeded; a verifier that
/// took it at face value would be certifying the producer's self-assessment.
#[test]
fn a_run_claiming_convergence_with_no_published_phase_is_undecided() {
    let (_d, report) = doctored(|ls| {
        let phase = find(ls, "controller_phase_changed");
        ls.remove(phase);
    });
    assert_eq!(report.outcome, Outcome::Inconclusive, "{}", report.human());
    assert!(!report.statistics.converged_at_end, "the claim must not survive as a statistic");
    assert!(!report.summary.converged_proven_at_end, "{}", report.human());
}

/// S7 — a readback that shows more than the controller reported.
#[test]
fn a_rule_present_but_unreported_fails_fidelity() {
    let d = dir();
    let mut b = Build::real(d.path(), "unreported-rule");
    let mut snapshot = converged_snapshot(&b.plan);
    // The controller says one of its own rules is not there; the kernel says otherwise.
    let hidden = snapshot.routing.rules.remove(0);
    let before = b.pass_start(&snapshot);
    b.readback(
        before,
        &ReadbackDoc {
            rules: b.plan.routing.rules.clone(),
            routes: b.plan.routing.routes.clone(),
        },
    );
    let missing = drift_of("policy-rule-missing", DriftKind::PolicyRuleMissing, &hidden.to_string());
    b.drift(before, SnapshotPurpose::PassStart, vec![missing.clone()]);
    let (decision, _) = b.decide(before, vec![DecisionReason::Drift { drift: missing.id }], 0);
    let after = b.pass_residual(&converged_snapshot(&b.plan), decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Reconciling, 0, vec![], vec![], vec![], Some(after));
    b.finish(false);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::SnapshotFidelity), "{}", report.human());
}

/// S8 — an observed generation nothing ever established.
///
/// The subtler half of `INV-GENERATION`. Publishing `Converged` while drift remains is the
/// obvious lie; publishing `Degraded` while still reporting "the kernel matches generation 1" is
/// the same false claim wearing a phase that looks honest — and it is the number the API and
/// `wait_converged` act on.
#[test]
fn an_observed_generation_no_pass_ever_proved_fails() {
    let d = dir();
    let mut b = Build::new(d.path(), "generation-out-of-nowhere");
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);
    let after = b.pass_residual(&snapshot, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    // Degraded, and yet the kernel is claimed to match the generation being worked towards.
    b.phase(Phase::Degraded, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(false);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::Generation), "{}", report.human());
}

// --- S9..S11: records that are not records ------------------------------------

/// S9 — a gap in the sequence means evidence was lost.
#[test]
fn a_sequence_gap_is_never_graded() {
    let d = dir();
    healthy_run(d.path());
    let mut ls = lines(d.path());
    ls.remove(3);
    reseal(d.path(), &ls); // resealed, but deliberately not renumbered
    assert_eq!(verify_bundle(d.path()).outcome, Outcome::InvalidEvidence);
    assert!(matches!(LoadedRun::load(d.path()), Err(EvidenceError::SeqGap { .. })));
}

/// S10 — a stream that does not end has not been vouched for.
#[test]
fn a_run_with_no_ending_is_never_graded() {
    let d = dir();
    healthy_run(d.path());
    let mut ls = lines(d.path());
    ls.pop();
    reseal(d.path(), &ls);
    assert_eq!(verify_bundle(d.path()).outcome, Outcome::InvalidEvidence);
    assert!(matches!(LoadedRun::load(d.path()), Err(EvidenceError::MissingRunFinished)));
}

/// S11 — a run that gave up proves nothing, however clean its events are.
#[test]
fn an_aborted_run_is_undecided_even_when_nothing_misbehaved() {
    let d = dir();
    healthy_run(d.path());
    let mut ls = lines(d.path());
    let last = ls.len() - 1;
    let mut v: serde_json::Value = serde_json::from_str(&ls[last]).expect("run_finished");
    v["event"]["outcome"] =
        serde_json::json!({ "outcome": "aborted", "reason": "killed mid-run" });
    ls[last] = serde_json::to_string(&v).expect("line");
    reseal(d.path(), &ls);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Inconclusive, "{}", report.human());
    assert!(report.violations.is_empty(), "nothing misbehaved; the run just stopped");
}

// --- S12, S18: what a run's provenance lets it claim ---------------------------

/// S12 — a control-plane pass is not a statement about packets.
///
/// The verdict is unchanged: every invariant really did hold. What changes is what a caller may
/// conclude, so the requirement lives in the gate rather than in the report.
#[test]
fn a_fake_kernel_pass_cannot_satisfy_a_real_kernel_gate() {
    let d = dir();
    let mut b = Build::with_source(
        d.path(),
        "fake-provenance",
        sample_plan(),
        EvidenceSource::FakeKernel { name: "Honest".into() },
    );
    common::converged_pass(&mut b);
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert_eq!(report.summary.coverage, Coverage::ControlPlaneOnly);
    assert_eq!(
        report.gated(&Requirements { real_kernel: true, ..Requirements::default() }),
        Outcome::Fail
    );
    assert_eq!(
        report.gated(&Requirements { data_plane: true, ..Requirements::default() }),
        Outcome::Fail
    );
    // And the summary block says all of it, so a log reader never sees a bare PASS.
    let block = report.summary_block();
    for line in ["Verification:", "Controller phase:", "Generation:", "Converged at end:", "Coverage:", "Evidence source:"] {
        assert!(block.contains(line), "the summary block is missing `{line}`:\n{block}");
    }
}

/// S18 — a readback in a run that did not come off a kernel proves self-consistency only.
///
/// The two views agree, so nothing fails. What must not happen is the report presenting
/// `INV-SNAPSHOT-FIDELITY: holds` — a claim about corroboration by an independent source, which
/// a fake kernel structurally cannot provide however many readbacks it writes.
#[test]
fn a_readback_from_a_fake_kernel_never_counts_as_fidelity() {
    let d = dir();
    let mut b = Build::with_source(
        d.path(),
        "fake-readback",
        sample_plan(),
        EvidenceSource::FakeKernel { name: "Honest".into() },
    );
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    b.readback(
        before,
        &ReadbackDoc {
            rules: b.plan.routing.rules.clone(),
            routes: b.plan.routing.routes.clone(),
        },
    );
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);
    let after = b.pass_residual(&snapshot, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    let of = |id| report.invariants.iter().find(|e| e.invariant == id).expect("evaluated").clone();
    assert_eq!(of(InvariantId::SnapshotFidelity).status, Status::NotApplicable, "{}", report.human());
    let consistency = of(InvariantId::SnapshotConsistency);
    assert_eq!(consistency.status, Status::Holds);
    assert!(consistency.checked > 0, "the weaker claim must actually have been made");
}

// --- S13..S17: the firewall must be effective before the device exists ---------

fn drift_of(prefix: &str, kind: DriftKind, detail: &str) -> DriftRecord {
    let subject = StableKey::of(prefix).field("what", detail).build();
    DriftRecord { id: DriftId::of(&subject), kind, subject, detail: detail.to_string(), informational: false }
}

/// A firewall observation that provides everything the plan asks for.
fn protecting(plan: &PlanRecord) -> FirewallPresentRecord {
    let fw = &plan.firewall;
    let mut static_sets = BTreeMap::new();
    let mut dynamic_sets = BTreeSet::new();
    for s in &fw.sets {
        match &s.kind {
            vpngw_evidence::records::SetKindRecord::Static { nets } => {
                static_sets.insert(s.name.clone(), nets.clone());
            }
            vpngw_evidence::records::SetKindRecord::Dynamic => {
                dynamic_sets.insert(s.name.clone());
            }
        }
    }
    FirewallPresentRecord {
        chains: ["premark", "postnat", "dnsnat", "killswitch", "mssclamp"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        static_sets,
        dynamic_sets,
        premark_steering: fw
            .steer_order
            .iter()
            .map(|n| {
                let s = fw.sets.iter().find(|s| &s.name == n).expect("steered set");
                SteerRecord { set: n.clone(), mark: s.mark }
            })
            .collect(),
        ct_restore_marks: Some(fw.known_marks.clone()),
        ct_save: true,
        ct_pin_default: fw.pin_default_flows,
        killswitch_rule: true,
        invalid_drop: fw.pin_default_flows,
        masquerade: fw.masquerade.clone(),
        dns_redirect: true,
        unknown_objects: Vec::new(),
    }
}

/// A cold boot: nothing installed, the firewall put in, then `wg0` created.
///
/// `checkpoint` decides what the observation taken between those two steps says the firewall
/// looks like — which is the whole question `INV-FIREWALL-FIRST` asks.
fn cold_boot(dir: &Path, scenario: &str, checkpoint: FirewallPresentRecord) -> Outcome {
    let mut b = Build::new(dir, scenario);
    let plan = b.plan.clone();

    let mut empty = converged_snapshot(&plan);
    empty.firewall = FirewallStateRecord::Missing;
    empty.device = vpngw_evidence::records::DeviceStateRecord::Missing;

    let before = b.pass_start(&empty);
    let no_table = drift_of("firewall-table-missing", DriftKind::FirewallTableMissing, "vpngw");
    let no_device = drift_of("device-missing", DriftKind::DeviceMissing, &plan.device.iface);
    b.drift(before, SnapshotPurpose::PassStart, vec![no_table.clone(), no_device.clone()]);

    let (decision, actions) = b.decide(
        before,
        vec![
            DecisionReason::Drift { drift: no_table.id.clone() },
            DecisionReason::Drift { drift: no_device.id.clone() },
        ],
        2,
    );
    let (firewall, device) = (actions[0], actions[1]);

    b.plan_action(
        firewall,
        decision,
        ActionKind::InstallFirewallTable { table: "vpngw".into() },
        Justification::Drift { drift: vec![no_table.id] },
    );
    b.start_action(firewall);
    b.write(
        MutationScope::Action { action: firewall },
        WriteOp::NftApply {
            cmds: vec![vpngw_evidence::control::NftCmd {
                cmd: vpngw_evidence::control::NftCmdKind::Add,
                object: vpngw_evidence::control::NftObject::Table,
                name: "vpngw".into(),
            }],
        },
        WriteTarget::NftTable { name: "vpngw".into() },
    );
    b.complete_action(firewall);

    // The checkpoint: what the firewall looked like after installing it, and before anything
    // could arrive on `wg0`.
    let mut checked = empty.clone();
    checked.firewall = FirewallStateRecord::Present(Box::new(checkpoint));
    let mid = b.standalone(&checked, decision);
    b.drift(mid, SnapshotPurpose::Standalone, vec![no_device.clone()]);

    b.plan_action(
        device,
        decision,
        ActionKind::RestoreDevice { iface: plan.device.iface.clone() },
        Justification::Drift { drift: vec![no_device.id] },
    );
    b.start_action(device);
    b.write(
        MutationScope::Action { action: device },
        WriteOp::LinkAdd,
        WriteTarget::Link { name: plan.device.iface.clone() },
    );
    b.complete_action(device);

    let after = b.pass_residual(&converged_snapshot(&plan), decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(dir);
    if report.outcome != Outcome::Pass {
        assert!(
            report.violated(InvariantId::FirewallFirst),
            "this scenario is meant to be about the firewall, and it failed for another \
             reason:\n{}",
            report.human()
        );
    }
    report.outcome
}

/// S17 — the control. Protection observed, after the firewall action, before the device.
#[test]
fn a_device_created_behind_a_proven_firewall_passes() {
    let d = dir();
    let plan = sample_plan();
    assert_eq!(cold_boot(d.path(), "firewall-first-ok", protecting(&plan)), Outcome::Pass);

    let report = verify_bundle(d.path());
    let e = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::FirewallFirst)
        .expect("evaluated");
    assert_eq!(e.status, Status::Holds);
    assert_eq!(e.checked, 1, "one device activation, one thing to prove: {}", report.human());
}

/// S13 — the table exists and the kill-switch chain does not.
///
/// This is the case the old positional check could not see. "The firewall action ran before the
/// device action" was true, "the table is present" was true, and the gateway would still have
/// forwarded a client's traffic into the open.
#[test]
fn a_table_without_a_killswitch_chain_is_not_protection() {
    let d = dir();
    let plan = sample_plan();
    let mut fw = protecting(&plan);
    fw.chains.remove("killswitch");
    assert_eq!(cold_boot(d.path(), "firewall-first-no-chain", fw), Outcome::Fail);
}

/// S14 — the chain is there and its drop rule is not.
#[test]
fn a_killswitch_chain_with_no_rule_in_it_is_not_protection() {
    let d = dir();
    let plan = sample_plan();
    let mut fw = protecting(&plan);
    fw.killswitch_rule = false;
    assert_eq!(cold_boot(d.path(), "firewall-first-unarmed", fw), Outcome::Fail);
}

/// S15 — protection left over from a policy that is no longer in force.
///
/// A conntrack-restore rule trusting the previous generation's marks sends flows to tables this
/// policy does not own. The table is present, the chain is armed, and it is still the wrong
/// firewall.
#[test]
fn a_firewall_from_an_earlier_policy_is_not_protection_for_this_one() {
    let d = dir();
    let plan = sample_plan();
    let mut fw = protecting(&plan);
    fw.ct_restore_marks = Some(vec![0xdead_0001, 0xdead_0002]);
    assert_eq!(cold_boot(d.path(), "firewall-first-stale", fw), Outcome::Fail);
}

/// S16 — "the table is present" and nothing else.
///
/// No firewall action at all: the run observed a table at pass start and went straight to
/// creating `wg0`. Presence is not protection, and an observation taken before any work was done
/// could not show protection even if it were.
#[test]
fn a_bare_table_observed_at_pass_start_does_not_license_the_device() {
    let d = dir();
    let mut b = Build::new(d.path(), "firewall-first-superficial");
    let plan = b.plan.clone();

    let mut seen = converged_snapshot(&plan);
    seen.device = vpngw_evidence::records::DeviceStateRecord::Missing;
    // Present, and empty: no chains, no marks, no steering.
    seen.firewall = FirewallStateRecord::Present(Box::default());

    let before = b.pass_start(&seen);
    let no_device = drift_of("device-missing", DriftKind::DeviceMissing, &plan.device.iface);
    b.drift(before, SnapshotPurpose::PassStart, vec![no_device.clone()]);
    let (decision, actions) =
        b.decide(before, vec![DecisionReason::Drift { drift: no_device.id.clone() }], 1);
    b.plan_action(
        actions[0],
        decision,
        ActionKind::RestoreDevice { iface: plan.device.iface.clone() },
        Justification::Drift { drift: vec![no_device.id] },
    );
    b.start_action(actions[0]);
    b.write(
        MutationScope::Action { action: actions[0] },
        WriteOp::LinkAdd,
        WriteTarget::Link { name: plan.device.iface.clone() },
    );
    b.complete_action(actions[0]);
    let after = b.pass_residual(&converged_snapshot(&plan), decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
    b.finish(true);

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::FirewallFirst), "{}", report.human());
}

// --- the writer's own failure mode --------------------------------------------

/// A run whose evidence could not be written must never pass.
///
/// The instinct with telemetry is to carry on when writing fails. Here that would be the worst
/// possible choice: a partially recorded run looks cleaner than a complete one, because the
/// events that would have failed an invariant are the ones that went missing.
#[test]
fn a_run_whose_evidence_stopped_being_written_is_unusable() {
    let d = dir();
    let mut b = Build::new(d.path(), "sink-failed");
    let snapshot: SnapshotRecord = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    b.b.writer().poison("disk full");
    // Everything after this fails to record, and the bundle says so rather than looking short.
    let meta = b.b.writer().finish(RunOutcome::Completed, false).expect("seal");
    assert!(
        matches!(meta.status, vpngw_evidence::bundle::BundleStatus::Unverifiable { .. }),
        "{:?}",
        meta.status
    );

    let report = verify_bundle(d.path());
    assert_eq!(report.outcome, Outcome::InvalidEvidence, "{}", report.human());
    assert!(
        report.invalid_reason.as_deref().unwrap_or_default().contains("Unverifiable"),
        "{report:?}"
    );
}

/// A sealed bundle refuses further events.
///
/// `meta.json` vouches for exactly the bytes that were on disk when it was written. An append
/// afterwards would leave a bundle whose digest no longer matches — evidence that reads as
/// tampered-with when in fact it was only careless.
#[test]
fn a_finished_run_cannot_be_appended_to() {
    let d = dir();
    let mut b = Build::new(d.path(), "sealed");
    common::converged_pass(&mut b);
    b.b.writer().finish(RunOutcome::Completed, true).expect("seal");

    let late = b.b.controller(1, vpngw_evidence::schema::Event::RunFinished(
        vpngw_evidence::schema::RunFinished {
            outcome: RunOutcome::Completed,
            converged_at_end: true,
        },
    ));
    assert!(late.is_err(), "a sealed writer must refuse to append");
    assert_eq!(verify_bundle(d.path()).outcome, Outcome::Pass, "and the bundle stays readable");
}
