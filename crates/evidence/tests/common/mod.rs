//! Shared fixtures: a small, complete, healthy run, and the pieces to bend it out of shape.
//!
//! Everything built here is *well-formed* evidence — real hashes, dense sequence numbers,
//! resolvable references — even when it describes a system misbehaving. That separation is the
//! point of the negative tests: what fails should be the invariant, not the reader.
#![allow(dead_code)]

use std::net::IpAddr;
use std::path::Path;

use vpngw_evidence::control::{
    ActionKind, DecisionReason, Justification, MutationScope, NoActionReason, Trigger,
    WriteOp, WriteTarget,
};
use vpngw_evidence::dataplane::{
    AuthorizedEgress, DropObserver, FlowExpectation, ObservationMethod, ObserverKind,
    PacketObservation, Proto,
};
use vpngw_evidence::ids::{ActionId, DecisionId, DriftId, FlowId, SnapshotId};
use vpngw_evidence::records::{DriftRecord, PlanRecord, RuleRecord, SnapshotRecord};
use vpngw_evidence::schema::*;
use vpngw_evidence::sink::TraceSink;
use vpngw_evidence::testing::{
    converged_snapshot, drift_policy_rule_missing, sample_plan, EvidenceBuilder,
};

/// A run under construction.
pub struct Build {
    pub b: EvidenceBuilder,
    pub plan: PlanRecord,
    pub generation: u64,
    pub pass: u64,
    pub next_flow: u64,
}

impl Build {
    /// Start a run and put its desired state on the record.
    pub fn new(dir: &Path, scenario: &str) -> Build {
        Self::with_plan(dir, scenario, sample_plan())
    }

    /// Start a run that claims to have come off a real kernel.
    ///
    /// Only the provenance is real; the events are still hand-built. That is the point: the
    /// fidelity/consistency split is decided by what `meta.json` says produced the run, so both
    /// halves of it need a bundle that makes each claim.
    pub fn real(dir: &Path, scenario: &str) -> Build {
        Self::with_source(
            dir,
            scenario,
            sample_plan(),
            EvidenceSource::RealKernel {
                kernel_release: "test".into(),
                netns: Some("gateway".into()),
            },
        )
    }

    pub fn with_plan(dir: &Path, scenario: &str, plan: PlanRecord) -> Build {
        let b = EvidenceBuilder::start(dir, scenario).expect("start bundle");
        b.plan(&plan).expect("record plan");
        let generation = plan.generation;
        Build { b, plan, generation, pass: 0, next_flow: 0 }
    }

    pub fn with_source(
        dir: &Path,
        scenario: &str,
        plan: PlanRecord,
        source: EvidenceSource,
    ) -> Build {
        let b = EvidenceBuilder::start_as(dir, scenario, source).expect("start bundle");
        b.plan(&plan).expect("record plan");
        let generation = plan.generation;
        Build { b, plan, generation, pass: 0, next_flow: 0 }
    }

    /// Record an independent read of the kernel alongside a snapshot.
    pub fn readback(&self, corroborates: SnapshotId, doc: &vpngw_evidence::records::ReadbackDoc) {
        let bytes = serde_json::to_vec(doc).expect("readback");
        let art = self
            .b
            .writer()
            .artifact(&format!("artifacts/ip-rule-route-{corroborates}.json"), &bytes)
            .expect("write readback");
        self.emit(Event::ReadbackRecorded(ReadbackRecorded {
            name: "ip-rule-route".into(),
            path: art.path,
            sha256: art.sha256,
            corroborates: Some(corroborates),
        }));
    }

    /// Record an independent read of the WireGuard devices alongside a snapshot.
    pub fn wg_readback(
        &self,
        corroborates: SnapshotId,
        doc: &vpngw_evidence::records::WgReadbackDoc,
    ) {
        let bytes = serde_json::to_vec(doc).expect("wg readback");
        let art = self
            .b
            .writer()
            .artifact(&format!("artifacts/wg-{corroborates}.json"), &bytes)
            .expect("write readback");
        self.emit(Event::ReadbackRecorded(ReadbackRecorded {
            name: vpngw_evidence::reader::WG_READBACK.into(),
            path: art.path,
            sha256: art.sha256,
            corroborates: Some(corroborates),
        }));
    }

    pub fn emit(&self, ev: Event) {
        self.b.controller(self.generation, ev).expect("emit");
    }

    pub fn observed(&self, origin: Origin, ev: Event) {
        self.b.observed(origin, self.generation, ev).expect("emit");
    }

    /// Begin a pass with an observation.
    pub fn pass_start(&mut self, snapshot: &SnapshotRecord) -> SnapshotId {
        self.pass += 1;
        self.b
            .snapshot(SnapshotPurpose::PassStart, Some(self.pass), None, snapshot)
            .expect("pass-start snapshot")
    }

    /// Observe again after acting.
    pub fn pass_residual(
        &self,
        snapshot: &SnapshotRecord,
        caused_by: DecisionId,
    ) -> SnapshotId {
        self.b
            .snapshot(SnapshotPurpose::PassResidual, Some(self.pass), Some(caused_by), snapshot)
            .expect("residual snapshot")
    }

    /// Observe outside the pass-start/residual pair — the shape of a checkpoint.
    pub fn standalone(&self, snapshot: &SnapshotRecord, caused_by: DecisionId) -> SnapshotId {
        self.b
            .snapshot(SnapshotPurpose::Standalone, Some(self.pass), Some(caused_by), snapshot)
            .expect("standalone snapshot")
    }

    pub fn drift(&self, snapshot: SnapshotId, purpose: SnapshotPurpose, drift: Vec<DriftRecord>) {
        self.emit(Event::DriftDetected(DriftDetected {
            pass: Some(self.pass),
            snapshot_id: snapshot,
            purpose,
            drift,
        }));
    }

    /// Publish a decision, allocating ids for the actions it selects.
    pub fn decide(
        &self,
        observed_snapshot: SnapshotId,
        reasons: Vec<DecisionReason>,
        action_count: usize,
    ) -> (DecisionId, Vec<ActionId>) {
        let decision = self.b.writer().alloc_decision();
        let actions: Vec<ActionId> =
            (0..action_count).map(|_| self.b.writer().alloc_action()).collect();
        self.emit(Event::DecisionComputed(DecisionComputed {
            decision_id: decision,
            pass: self.pass,
            trigger: Trigger::Startup,
            desired_generation: self.generation,
            observed_snapshot,
            reasons,
            actions: actions.clone(),
            no_action_because: (action_count == 0).then_some(NoActionReason::Converged),
        }));
        (decision, actions)
    }

    pub fn plan_action(
        &self,
        action: ActionId,
        decision: DecisionId,
        kind: ActionKind,
        justification: Justification,
    ) {
        self.emit(Event::ActionPlanned(ActionPlanned {
            action_id: action,
            decision_id: decision,
            actor: kind.actor(),
            kind,
            justification,
        }));
    }

    pub fn start_action(&self, action: ActionId) {
        self.emit(Event::ActionStarted(ActionStarted { action_id: action, attempt: 1 }));
    }

    pub fn complete_action(&self, action: ActionId) {
        self.emit(Event::ActionCompleted(ActionCompleted { action_id: action, attempt: 1 }));
    }

    pub fn fail_action(&self, action: ActionId, error: &str) {
        self.emit(Event::ActionFailed(ActionFailed {
            action_id: action,
            attempt: 1,
            error: error.into(),
            diagnostics: None,
        }));
    }

    pub fn write(&self, scope: MutationScope, op: WriteOp, target: WriteTarget) {
        self.emit(Event::KernelWrite(KernelWrite {
            mutation_id: self.b.writer().alloc_mutation(),
            scope,
            actor: None,
            op,
            target,
            diagnostics: None,
        }));
    }

    #[allow(clippy::too_many_arguments)]
    pub fn phase(
        &self,
        phase: Phase,
        observed_generation: u64,
        residual_drift: Vec<DriftId>,
        failed: Vec<ActionId>,
        skipped: Vec<ActionId>,
        after: Option<SnapshotId>,
    ) {
        self.emit(Event::ControllerPhaseChanged(ControllerPhaseChanged {
            pass: self.pass,
            phase,
            desired_generation: self.generation,
            observed_generation,
            residual_drift,
            failed,
            skipped,
            after_snapshot: after,
        }));
    }

    /// Inject a flow with a stated authorization and expectation.
    pub fn inject(
        &mut self,
        dst: &str,
        authorized: AuthorizedEgress,
        expect: FlowExpectation,
    ) -> FlowId {
        self.inject_marked(dst, authorized, expect, None)
    }

    pub fn inject_marked(
        &mut self,
        dst: &str,
        authorized: AuthorizedEgress,
        expect: FlowExpectation,
        ct_mark: Option<u32>,
    ) -> FlowId {
        let id = self.b.writer().alloc_flow();
        self.next_flow += 1;
        self.observed(
            Origin::TestHarness,
            Event::FlowInjected(FlowInjected {
                flow_id: id,
                src: ip("10.8.0.2"),
                sport: Some(40000 + self.next_flow as u16),
                dst: ip(dst),
                dport: Some(4444),
                proto: Proto::Udp,
                iif: "wg0".into(),
                ct_mark,
                payload_tag: format!("{id}"),
                authorized,
                expect,
                generation: self.generation,
            }),
        );
        id
    }

    /// Record that an observer saw the flow.
    pub fn observe_packet(&self, flow: FlowId, observer: ObserverKind, dst: &str) {
        self.observed(
            Origin::PacketObserver,
            Event::PacketObserved(PacketObserved {
                flow_id: Some(flow),
                observation: PacketObservation {
                    observer,
                    method: ObservationMethod::UdpListener { netns: "uplink".into() },
                    src: ip("10.8.0.2"),
                    dst: ip(dst),
                    proto: Proto::Udp,
                    dport: Some(4444),
                    count: 1,
                },
            }),
        );
    }

    /// Record positive evidence that the flow was dropped.
    pub fn observe_drop(&self, flow: FlowId) {
        self.observed(
            Origin::PacketObserver,
            Event::DropObserved(DropObserved {
                flow_id: flow,
                observer: DropObserver::KillswitchCounterPair { before: 1, after: 0 },
                detail: "counted entering the forward hook, never leaving it".into(),
            }),
        );
    }

    /// Record that nothing was seen. Not a drop.
    pub fn observe_timeout(&self, flow: FlowId) {
        self.observed(
            Origin::PacketObserver,
            Event::FlowTimedOut(FlowTimedOut { flow_id: flow, waited_ms: 1000 }),
        );
    }

    pub fn finish(self, converged: bool) {
        self.b.finish(converged).expect("finish");
    }
}

pub fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

/// One converged pass over an already-correct kernel, so a run has a control plane in it
/// before its flows are injected.
pub fn converged_pass(b: &mut Build) {
    let snapshot = converged_snapshot(&b.plan);
    let before = b.pass_start(&snapshot);
    b.drift(before, SnapshotPurpose::PassStart, vec![]);
    let (decision, _) = b.decide(before, vec![], 0);
    let after = b.pass_residual(&snapshot, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));
}

/// A complete run in which one policy rule was missing and was put back.
///
/// The smallest thing that still contains the whole control-plane chain: desired state, an
/// observation, drift, a decision that cites it, an action that carries it out, a second
/// observation showing it worked, and a published convergence.
pub fn healthy_run(dir: &Path) -> PlanRecord {
    let mut b = Build::new(dir, "reader-fixture");
    let victim: RuleRecord = b.plan.routing.rules[0].clone();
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
    b.write(
        MutationScope::Action { action },
        WriteOp::RuleAdd,
        WriteTarget::Rule(victim.clone()),
    );
    b.complete_action(action);

    let repaired = converged_snapshot(&b.plan);
    let after = b.pass_residual(&repaired, decision);
    b.drift(after, SnapshotPurpose::PassResidual, vec![]);
    b.phase(Phase::Converged, b.generation, vec![], vec![], vec![], Some(after));

    let plan = b.plan.clone();
    b.finish(true);
    plan
}

/// Read the raw event lines of a bundle.
pub fn lines(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("events.jsonl"))
        .expect("events.jsonl")
        .lines()
        .map(|s| s.to_string())
        .collect()
}

/// Rewrite the event stream, leaving `meta.json` untouched.
///
/// The digest in `meta.json` therefore no longer matches, which is itself one of the things the
/// reader must catch — so most tests pair this with [`reseal`].
pub fn rewrite(dir: &Path, lines: &[String]) {
    let mut body = lines.join("\n");
    body.push('\n');
    std::fs::write(dir.join("events.jsonl"), body).expect("write events");
}

/// Rewrite the stream *and* update `meta.json` to vouch for the new bytes.
///
/// The adversarial case: evidence doctored by something that also knew to fix the digest.
/// Catching it has to come from internal consistency, not from the hash.
pub fn reseal(dir: &Path, lines: &[String]) {
    let mut body = lines.join("\n");
    body.push('\n');
    std::fs::write(dir.join("events.jsonl"), &body).expect("write events");

    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("meta.json")).expect("meta"))
            .expect("meta json");
    let digest = vpngw_evidence::hash::hash_bytes(body.as_bytes());
    meta["events"]["sha256"] = serde_json::json!(digest.0);
    meta["events"]["count"] = serde_json::json!(lines.len());
    meta["events"]["last_seq"] = serde_json::json!(lines.len().saturating_sub(1));
    std::fs::write(dir.join("meta.json"), serde_json::to_vec_pretty(&meta).expect("meta out"))
        .expect("write meta");
}
