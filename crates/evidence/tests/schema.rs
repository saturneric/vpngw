//! The wire format is frozen at schema version 1.
//!
//! One sample of every event variant is serialized and compared against a checked-in golden
//! file. A Rust-side change that alters the encoding — renaming a field, reordering an enum,
//! changing a tag — fails here, which is the point: internal refactoring must not be able to
//! silently redefine what historical evidence means.
//!
//! When a change is genuinely intended, the fix is not to regenerate the golden file in place.
//! It is to bump `SCHEMA_VERSION`, add a `v2` golden, and keep `v1` so old bundles either still
//! verify or are refused with a clear version error.

use std::collections::BTreeSet;
use std::net::IpAddr;

use vpngw_evidence::control::*;
use vpngw_evidence::dataplane::*;
use vpngw_evidence::hash::ContentHash;
use vpngw_evidence::ids::*;
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::records::*;
use vpngw_evidence::schema::*;
use vpngw_evidence::testing::{drift_policy_rule_missing, sample_plan};
use vpngw_evidence::SCHEMA_VERSION;

const GOLDEN_V1: &str = "tests/fixtures/v1/golden/events.jsonl";
const GOLDEN_V2: &str = "tests/fixtures/v2/golden/events.jsonl";

/// How many samples the v1 golden froze.
///
/// v2 appends; it never reorders. So the first `V1_VARIANTS` lines of the rendered samples must
/// still equal the v1 file byte for byte, which is what keeps "v1 is frozen" a literal claim
/// rather than a promise about a file we rewrote.
const V1_VARIANTS: usize = 27;

fn hash() -> ContentHash {
    ContentHash("sha256:0000000000000000000000000000000000000000000000000000000000000000".into())
}

fn rule() -> RuleRecord {
    sample_plan().routing.rules[0].clone()
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

/// Every variant, exactly once.
fn samples() -> Vec<Event> {
    vec![
        Event::RunStarted(RunStarted {
            scenario_id: ScenarioId::new("golden"),
            seed: Seed(42),
            build: BuildInfo { version: "0.1.0".into(), git_sha: "abc123".into() },
            harness_rev: "harness-1".into(),
            host: HostInfo { kernel: "6.1.0".into(), hostname: "gw".into() },
        }),
        Event::CapabilitySnapshot(CapabilitySnapshot {
            root: true,
            netns: true,
            nft: true,
            wireguard: true,
            kernel: "6.1.0".into(),
        }),
        Event::ConfigLoaded(ConfigLoaded { path: "config.yaml".into(), sha256: hash() }),
        Event::ScenarioRecorded(ScenarioRecorded {
            path: "scenario.json".into(),
            sha256: hash(),
        }),
        Event::PlanBuilt(PlanBuilt {
            generation: 1,
            path: "policy-plan.json".into(),
            sha256: hash(),
            plan_hash: hash(),
        }),
        Event::DesiredGenerationChanged(DesiredGenerationChanged {
            from: 1,
            to: 2,
            plan_hash: hash(),
            trigger: Trigger::PlanChanged,
        }),
        Event::KernelSnapshotObserved(KernelSnapshotObserved {
            snapshot_id: SnapshotId(1),
            pass: Some(1),
            purpose: SnapshotPurpose::PassStart,
            caused_by: None,
            path: "snapshots/kernel-000001.json".into(),
            sha256: hash(),
        }),
        Event::ObserveFailed(ObserveFailed {
            pass: Some(1),
            purpose: SnapshotPurpose::PassResidual,
            error: "netlink went away".into(),
        }),
        Event::DriftDetected(DriftDetected {
            pass: Some(1),
            snapshot_id: SnapshotId(1),
            purpose: SnapshotPurpose::PassStart,
            drift: vec![drift_policy_rule_missing(&rule())],
        }),
        Event::ReadbackRecorded(ReadbackRecorded {
            name: "ip-rule".into(),
            path: "artifacts/ip-rule.json".into(),
            sha256: hash(),
            corroborates: Some(SnapshotId(1)),
        }),
        Event::DecisionComputed(DecisionComputed {
            decision_id: DecisionId(1),
            pass: 1,
            trigger: Trigger::Startup,
            desired_generation: 1,
            observed_snapshot: SnapshotId(1),
            reasons: vec![DecisionReason::Drift {
                drift: drift_policy_rule_missing(&rule()).id,
            }],
            actions: vec![ActionId(1)],
            no_action_because: None,
        }),
        Event::ActionPlanned(ActionPlanned {
            action_id: ActionId(1),
            decision_id: DecisionId(1),
            actor: ActorKind::Routing,
            kind: ActionKind::AddPolicyRule { rule: rule() },
            justification: Justification::Drift {
                drift: vec![drift_policy_rule_missing(&rule()).id],
            },
        }),
        Event::ActionStarted(ActionStarted { action_id: ActionId(1), attempt: 1 }),
        Event::ActionCompleted(ActionCompleted { action_id: ActionId(1), attempt: 1 }),
        Event::ActionFailed(ActionFailed {
            action_id: ActionId(1),
            attempt: 2,
            error: "operation not permitted".into(),
            diagnostics: None,
        }),
        Event::ActionSkipped(ActionSkipped { action_id: ActionId(2), because: ActionId(1) }),
        Event::KernelWrite(KernelWrite {
            mutation_id: MutationId(1),
            scope: MutationScope::Action { action: ActionId(1) },
            actor: Some(ActorKind::Routing),
            op: WriteOp::RuleAdd,
            target: WriteTarget::Rule(rule()),
            diagnostics: None,
        }),
        Event::ControllerPhaseChanged(ControllerPhaseChanged {
            pass: 1,
            phase: Phase::Converged,
            desired_generation: 1,
            observed_generation: 1,
            residual_drift: vec![],
            failed: vec![],
            skipped: vec![],
            after_snapshot: Some(SnapshotId(2)),
        }),
        Event::DynamicSteerApplied(DynamicSteerApplied {
            set: "ddns4".into(),
            target: EgressRef::Direct,
            ips: vec![ip("140.82.121.4")],
            ttl_secs: 600,
            host: None,
        }),
        Event::FlowInjected(FlowInjected {
            flow_id: FlowId(1),
            src: ip("10.8.0.2"),
            sport: Some(40000),
            dst: ip("10.1.2.3"),
            dport: Some(4444),
            proto: Proto::Udp,
            iif: "wg0".into(),
            ct_mark: None,
            payload_tag: "flow-000001".into(),
            authorized: AuthorizedEgress::direct(),
            expect: FlowExpectation::Delivered,
            generation: 1,
        }),
        Event::FlowDecision(FlowDecision {
            flow_id: FlowId(1),
            decision: FlowDecisionRecord {
                reason: SteerReason::StaticSet { name: "direct4".into() },
                mark: 0x1000_0001,
                table: 254,
                egress: Some(EgressRef::Direct),
                oif: Some("eth0".into()),
                disposition: Disposition::Forwarded,
                matched_rule: Some(rule()),
            },
            expected: PredictedObservation::Observed { observer: ObserverKind::DirectUplink },
            generation: 1,
        }),
        Event::PacketObserved(PacketObserved {
            flow_id: Some(FlowId(1)),
            observation: PacketObservation {
                observer: ObserverKind::DirectUplink,
                method: ObservationMethod::UdpListener { netns: "uplink".into() },
                src: ip("10.8.0.2"),
                dst: ip("10.1.2.3"),
                proto: Proto::Udp,
                dport: Some(4444),
                count: 1,
            },
        }),
        Event::DropObserved(DropObserved {
            flow_id: FlowId(2),
            observer: DropObserver::KillswitchCounterPair { before: 1, after: 0 },
            detail: "counted entering the forward hook, never leaving it".into(),
        }),
        Event::FlowTimedOut(FlowTimedOut { flow_id: FlowId(3), waited_ms: 1000 }),
        Event::FaultInjected(FaultInjected {
            fault_id: FaultId(1),
            name: "flush-killswitch".into(),
            detail: "nft flush chain inet vpngw killswitch".into(),
            subsystems: vec![ActorKind::Firewall],
            expect: vec![InvariantId::NoFailopen],
        }),
        Event::FaultRecovered(FaultRecovered { fault_id: FaultId(1) }),
        Event::RunFinished(RunFinished {
            outcome: RunOutcome::Completed,
            converged_at_end: true,
        }),
        // Appended, never inserted: v1 froze the 27 above and their line positions are the
        // frozen thing as much as their contents.
        Event::SegmentStarted(SegmentStarted {
            session_id: "0123456789abcdef".into(),
            segment: 3,
            previous_run_id: Some(RunId("00000000000000000000000000000001".into())),
            reason: Some("segment size budget".into()),
        }),
    ]
}

/// Exhaustiveness witness.
///
/// Adding a variant to `Event` without adding it here is a compile error, and the count
/// assertion below then forces a sample for it. Between them, no event can slip into the
/// schema without a frozen encoding.
fn witness(e: &Event) -> usize {
    match e {
        Event::RunStarted(_) => 0,
        Event::CapabilitySnapshot(_) => 1,
        Event::ConfigLoaded(_) => 2,
        Event::ScenarioRecorded(_) => 3,
        Event::PlanBuilt(_) => 4,
        Event::DesiredGenerationChanged(_) => 5,
        Event::KernelSnapshotObserved(_) => 6,
        Event::ObserveFailed(_) => 7,
        Event::DriftDetected(_) => 8,
        Event::ReadbackRecorded(_) => 9,
        Event::DecisionComputed(_) => 10,
        Event::ActionPlanned(_) => 11,
        Event::ActionStarted(_) => 12,
        Event::ActionCompleted(_) => 13,
        Event::ActionFailed(_) => 14,
        Event::ActionSkipped(_) => 15,
        Event::KernelWrite(_) => 16,
        Event::ControllerPhaseChanged(_) => 17,
        Event::DynamicSteerApplied(_) => 18,
        Event::FlowInjected(_) => 19,
        Event::FlowDecision(_) => 20,
        Event::PacketObserved(_) => 21,
        Event::DropObserved(_) => 22,
        Event::FlowTimedOut(_) => 23,
        Event::FaultInjected(_) => 24,
        Event::FaultRecovered(_) => 25,
        Event::RunFinished(_) => 26,
        Event::SegmentStarted(_) => 27,
    }
}

const VARIANTS: usize = 28;

#[test]
fn every_event_variant_has_a_frozen_sample() {
    let covered: BTreeSet<usize> = samples().iter().map(witness).collect();
    assert_eq!(
        covered.len(),
        VARIANTS,
        "every Event variant needs a sample in the golden file; missing indexes: {:?}",
        (0..VARIANTS).filter(|i| !covered.contains(i)).collect::<Vec<_>>()
    );
    assert_eq!(samples().len(), VARIANTS, "one sample per variant, no duplicates");
}

#[test]
fn the_v1_encoding_is_unchanged() {
    // v1 froze the first 27 samples. v2 only appends, so these lines must still match exactly:
    // a bundle written before the bump has to keep meaning what it meant.
    let rendered = rendered_samples();
    let want = read_golden(GOLDEN_V1);
    for (i, (got, want)) in rendered.iter().take(V1_VARIANTS).zip(want.lines()).enumerate() {
        assert_eq!(
            got, want,
            "schema v1 is frozen and event {i} changed encoding.\n\
             If this change is intended: bump SCHEMA_VERSION, add a new golden, and keep v1 so \
             existing bundles either still verify or are refused with a version error."
        );
    }
    assert_eq!(want.lines().count(), V1_VARIANTS, "the v1 golden must not grow");
}

#[test]
fn the_v2_encoding_is_frozen() {
    let rendered = rendered_samples();
    let body = format!("{}\n", rendered.join("\n"));
    let path = golden_path(GOLDEN_V2);

    if std::env::var_os("VPNGW_UPDATE_FIXTURES").is_some() {
        std::fs::create_dir_all(path.parent().expect("golden dir")).expect("mkdir");
        std::fs::write(&path, &body).expect("write golden");
        return;
    }

    let want = read_golden(GOLDEN_V2);
    for (i, (got, want)) in body.lines().zip(want.lines()).enumerate() {
        assert_eq!(got, want, "schema v{SCHEMA_VERSION} is frozen and event {i} changed encoding");
    }
    assert_eq!(body.lines().count(), want.lines().count(), "golden file has a different length");
}

/// The rotation vocabulary, pinned separately.
///
/// `RunOutcome` and `SnapshotPurpose` are not `Event`s, so the per-variant golden never sees the
/// v2 additions. Without this a rename would slip through: a reader would meet an outcome it
/// could not parse and call the bundle malformed rather than the schema changed.
#[test]
fn the_rotation_vocabulary_is_frozen() {
    let rotated = Event::RunFinished(RunFinished {
        outcome: RunOutcome::Rotated { reason: "segment size budget".into() },
        converged_at_end: true,
    });
    assert_eq!(
        serde_json::to_string(&rotated).expect("serialize"),
        r#"{"type":"run_finished","outcome":{"outcome":"rotated","reason":"segment size budget"},"converged_at_end":true}"#
    );
    assert_eq!(
        serde_json::to_string(&SnapshotPurpose::SegmentBaseline).expect("serialize"),
        r#""segment_baseline""#
    );
}

/// The observer vocabulary, pinned separately.
///
/// `ObserverKind` is not an `Event`, so the per-variant golden never sees it — the same gap
/// that `the_rotation_vocabulary_is_frozen` exists to close for `RunOutcome`. Without this, a
/// rename would leave a reader calling the bundle malformed rather than the schema changed.
///
/// Note this is also why v3 needs no golden *file*: no `Event` variant changed, so v3 renders
/// byte-for-byte as v2 does. The v3 bump is about what a v2 reader can honestly say when it
/// meets `direct_system`, not about a new event encoding.
#[test]
fn the_observer_vocabulary_is_frozen() {
    let cases: &[(ObserverKind, &str)] = &[
        (ObserverKind::DirectUplink, r#"{"observer":"direct_uplink"}"#),
        (
            ObserverKind::DirectSystem { link: "br-local".into() },
            r#"{"observer":"direct_system","link":"br-local"}"#,
        ),
        (
            ObserverKind::Upstream { name: "airvpn".into() },
            r#"{"observer":"upstream","name":"airvpn"}"#,
        ),
        (ObserverKind::GatewayLocal, r#"{"observer":"gateway_local"}"#),
    ];
    for (kind, want) in cases {
        let got = serde_json::to_string(kind).expect("serialize");
        assert_eq!(&got, want, "{kind} changed encoding");
        let back: ObserverKind = serde_json::from_str(&got).expect("round-trips");
        assert_eq!(&back, kind);
    }
}

fn rendered_samples() -> Vec<String> {
    samples().iter().map(|e| serde_json::to_string(e).expect("event serializes")).collect()
}

fn golden_path(rel: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn read_golden(rel: &str) -> String {
    let path = golden_path(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("missing golden file {}: {e}. Regenerate with VPNGW_UPDATE_FIXTURES=1", path.display())
    })
}

#[test]
fn every_sample_round_trips() {
    for e in samples() {
        let js = serde_json::to_string(&e).expect("serialize");
        let back: Event = serde_json::from_str(&js).expect("deserialize");
        assert_eq!(back, e, "{js}");
    }
}

#[test]
fn an_extra_field_is_rejected_in_every_variant() {
    for e in samples() {
        let js = serde_json::to_string(&e).expect("serialize");
        // Splice a field the schema does not know into the payload object.
        let doctored = js.replacen('{', r#"{"smuggled":true,"#, 1);
        assert!(
            serde_json::from_str::<Event>(&doctored).is_err(),
            "an unknown field must be refused, not ignored: {doctored}"
        );
    }
}

#[test]
fn ids_are_transparent_on_the_wire() {
    // Sequence ids read as plain numbers, so a bundle stays legible without a decoder ring.
    let js = serde_json::to_string(&Event::ActionStarted(ActionStarted {
        action_id: ActionId(7),
        attempt: 1,
    }))
    .expect("serialize");
    assert!(js.contains(r#""action_id":7"#), "{js}");
}
