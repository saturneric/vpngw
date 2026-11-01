//! The trace schema: one versioned, append-only stream of typed events.
//!
//! # The envelope
//!
//! Every line carries the same metadata, so a single line is self-describing and a bundle stays
//! greppable. Two fields decide ordering, and only one of them is authoritative:
//! [`TraceEnvelope::seq`] is assigned centrally and is strictly increasing, and
//! [`TraceEnvelope::monotonic_ns`] measures elapsed time from the run's origin. Wall time is
//! recorded for diagnosis and is never used to order or correlate anything — clocks step, and
//! a verification verdict must not depend on ntp.
//!
//! # Strict where it matters, open where it does not
//!
//! Every semantic payload is `deny_unknown_fields`, and an unrecognised event type is an error:
//! evidence that this build does not fully understand must not silently verify. The one open
//! area is [`TraceEnvelope::extensions`] (and the per-event `diagnostics`), which the verifier
//! never reads — so adding debugging material never forces a schema version bump, and can never
//! change a verdict.
//!
//! # Forward references
//!
//! Exactly one relation points forward: [`DecisionComputed::actions`] lists actions whose
//! `ActionPlanned` events follow it. That ordering is deliberate — the decision is what selects
//! the actions, so it comes first — and the reader validates it as a resolvable reference
//! rather than a preceding one. Everything else refers backwards.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::control::{
    ActionKind, ActorKind, DecisionReason, Justification, MutationScope, NoActionReason, Trigger,
    WriteOp, WriteTarget,
};
use crate::dataplane::{
    AuthorizedEgress, DropObserver, FlowDecisionRecord, FlowExpectation, PacketObservation,
    PredictedObservation, Proto,
};
use crate::hash::ContentHash;
use crate::ids::{
    ActionId, DecisionId, DriftId, FaultId, FlowId, MutationId, RunId, ScenarioId, Seed, SnapshotId,
};
use crate::invariant::InvariantId;
use crate::records::{DriftRecord, EgressRef};

/// Common metadata on every event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceEnvelope {
    pub schema_version: u32,
    pub run_id: RunId,
    pub scenario_id: ScenarioId,
    /// Which stream within the run. Always `main` today; reserved so a multi-process bundle can
    /// add per-process streams, each with its own `seq`, without a schema change.
    pub stream: String,
    /// Strictly increasing from 0 within a stream, assigned by the writer. A gap means evidence
    /// was lost, which is a reason to distrust the bundle rather than to verify a subset of it.
    pub seq: u64,
    /// Nanoseconds since the run started. Authoritative for ordering and durations.
    pub monotonic_ns: u64,
    /// Diagnostic only.
    pub wall_time: Option<WallTime>,
    pub desired_generation: Option<u64>,
    pub source: EvidenceSource,
    pub origin: Origin,
    pub event: Event,
    /// Free-form diagnostics. Never read by the verifier, and never part of a verdict.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extensions: BTreeMap<String, serde_json::Value>,
}

/// A wall-clock reading, for correlating a bundle with other systems' logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WallTime {
    pub unix_secs: u64,
    pub nanos: u32,
}

/// What kind of system produced a run — the provenance of the whole bundle.
///
/// A safety conclusion drawn from a fake kernel proves the controller reasoned correctly, not
/// that packets behaved. Recording which it was keeps that distinction visible in the verdict
/// instead of leaving it to whoever remembers how the fixture was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum EvidenceSource {
    /// A real Linux kernel, in the named network namespace.
    RealKernel { kernel_release: String, netns: Option<String> },
    /// An in-memory kernel. Proves control-plane reasoning only.
    FakeKernel { name: String },
    /// Hand-built evidence, for testing the verifier itself.
    Synthetic { builder: String },
}

impl EvidenceSource {
    /// Whether observations in this run came from a real kernel.
    pub fn is_real(&self) -> bool {
        matches!(self, EvidenceSource::RealKernel { .. })
    }
}

impl fmt::Display for EvidenceSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvidenceSource::RealKernel { kernel_release, netns } => match netns {
                Some(ns) => write!(f, "real kernel {kernel_release} (netns {ns})"),
                None => write!(f, "real kernel {kernel_release}"),
            },
            EvidenceSource::FakeKernel { name } => write!(f, "fake kernel ({name})"),
            EvidenceSource::Synthetic { builder } => write!(f, "synthetic ({builder})"),
        }
    }
}

/// Which component emitted an event.
///
/// A daemon saying "I dropped that packet" is an explanation, not proof. Provenance is what
/// lets the verifier prefer an independent observation when the two disagree.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// The reconcile loop.
    Controller,
    /// The DNS resolver publishing steered answers.
    Resolver,
    /// A direct read of kernel state, independent of the controller's own observation.
    KernelReadback,
    /// Something that watched packets arrive.
    PacketObserver,
    /// The scenario runner.
    TestHarness,
}

/// Which observation within a reconcile pass a snapshot is.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotPurpose {
    /// Taken before deciding: this is what the decision was based on.
    PassStart,
    /// Taken after acting, so the published status reflects what the actions achieved rather
    /// than what they were hoped to achieve.
    PassResidual,
    /// Taken outside any reconcile pass, by a harness.
    Standalone,
    /// Re-recorded at the start of a rotated segment, carrying forward the last real
    /// observation so the segment can be verified on its own.
    ///
    /// Deliberately *not* `PassStart`: no pass began here. It carries `pass: None`, so it
    /// establishes the plan and observed state a segment starts from without inventing
    /// controller activity that never happened.
    SegmentBaseline,
}

/// Where the controller stands.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Converged,
    Reconciling,
    Degraded,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Phase::Converged => "converged",
            Phase::Reconciling => "reconciling",
            Phase::Degraded => "degraded",
        };
        f.write_str(s)
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RunOutcome {
    Completed,
    /// The run stopped early. Its evidence may be perfectly well-formed and still not answer
    /// the question it was set up to answer.
    Aborted { reason: String },
    /// This *segment* ended because the operational recorder rotated; the process kept running.
    ///
    /// Evidence-terminal, not process-terminal. `Completed` would claim the daemon finished and
    /// `Aborted` forces `Inconclusive` forever, so neither can describe a rotation honestly.
    /// There is deliberately no forward pointer to the successor: sealing an immutable segment
    /// with the id of a run a crash then prevents from existing would leave evidence permanently
    /// naming something that never was. Ordering comes from `Meta::session_id` + `Meta::segment`.
    Rotated { reason: String },
}

// --- events -------------------------------------------------------------------

/// One thing that happened.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    RunStarted(RunStarted),
    SegmentStarted(SegmentStarted),
    CapabilitySnapshot(CapabilitySnapshot),
    ConfigLoaded(ConfigLoaded),
    ScenarioRecorded(ScenarioRecorded),

    PlanBuilt(PlanBuilt),
    DesiredGenerationChanged(DesiredGenerationChanged),

    KernelSnapshotObserved(KernelSnapshotObserved),
    ObserveFailed(ObserveFailed),
    DriftDetected(DriftDetected),
    ReadbackRecorded(ReadbackRecorded),

    DecisionComputed(DecisionComputed),

    ActionPlanned(ActionPlanned),
    ActionStarted(ActionStarted),
    ActionCompleted(ActionCompleted),
    ActionFailed(ActionFailed),
    ActionSkipped(ActionSkipped),
    KernelWrite(KernelWrite),

    ControllerPhaseChanged(ControllerPhaseChanged),
    DynamicSteerApplied(DynamicSteerApplied),

    FlowInjected(FlowInjected),
    FlowDecision(FlowDecision),
    PacketObserved(PacketObserved),
    DropObserved(DropObserved),
    FlowTimedOut(FlowTimedOut),

    FaultInjected(FaultInjected),
    FaultRecovered(FaultRecovered),

    RunFinished(RunFinished),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildInfo {
    pub version: String,
    pub git_sha: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostInfo {
    pub kernel: String,
    pub hostname: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunStarted {
    pub scenario_id: ScenarioId,
    /// Everything random in the run derives from this, so a failure can be reproduced.
    pub seed: Seed,
    pub build: BuildInfo,
    /// Which revision of the harness produced this. Distinct from the daemon's build: a
    /// harness bug and a daemon bug are different diagnoses.
    pub harness_rev: String,
    pub host: HostInfo,
}

/// What the environment could actually do.
///
/// A run that could not create a network namespace proves much less than one that could, and
/// that has to be visible in the bundle rather than inferred from which tests were skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySnapshot {
    pub root: bool,
    pub netns: bool,
    pub nft: bool,
    pub wireguard: bool,
    pub kernel: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigLoaded {
    /// Path within the bundle.
    pub path: String,
    pub sha256: ContentHash,
}

/// The scenario's own description: its policy intent and per-flow expectations.
///
/// Recorded so a reader can see what the authorizations in this run were derived from, rather
/// than having to trust that the harness computed them correctly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioRecorded {
    pub path: String,
    pub sha256: ContentHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanBuilt {
    pub generation: u64,
    /// Path within the bundle to the full serialized plan.
    pub path: String,
    pub sha256: ContentHash,
    /// Identity of the *policy*, excluding the generation counter, so two generations carrying
    /// the same policy are visibly the same policy.
    pub plan_hash: ContentHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredGenerationChanged {
    pub from: u64,
    pub to: u64,
    pub plan_hash: ContentHash,
    pub trigger: Trigger,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelSnapshotObserved {
    pub snapshot_id: SnapshotId,
    /// Which reconcile pass this belongs to; `None` outside the controller.
    pub pass: Option<u64>,
    pub purpose: SnapshotPurpose,
    /// The decision whose actions this observation is measuring the effect of.
    pub caused_by: Option<DecisionId>,
    pub path: String,
    /// The snapshot file's digest. Nothing else about the observation is summarized here: a
    /// derived field the verifier ignored would look authoritative while proving nothing, and
    /// one it trusted could disagree with the file it claims to describe.
    pub sha256: ContentHash,
}

/// Observation itself failed.
///
/// Recorded as an event rather than swallowed, because "I could not see the kernel" and "the
/// kernel is fine" must never be indistinguishable: a pass that cannot observe its own results
/// has not verified anything and must not publish convergence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObserveFailed {
    pub pass: Option<u64>,
    pub purpose: SnapshotPurpose,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftDetected {
    pub pass: Option<u64>,
    pub snapshot_id: SnapshotId,
    pub purpose: SnapshotPurpose,
    pub drift: Vec<DriftRecord>,
}

/// An independent read of kernel state, not mediated by the controller's own observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadbackRecorded {
    /// What was read, e.g. `ip-rule` or `nft-table`.
    pub name: String,
    pub path: String,
    pub sha256: ContentHash,
    /// The controller snapshot this is meant to corroborate.
    pub corroborates: Option<SnapshotId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionComputed {
    pub decision_id: DecisionId,
    pub pass: u64,
    pub trigger: Trigger,
    pub desired_generation: u64,
    /// The observation this conclusion was drawn from.
    pub observed_snapshot: SnapshotId,
    pub reasons: Vec<DecisionReason>,
    /// Actions selected. These are introduced by the `ActionPlanned` events that follow — the
    /// one forward reference in the schema.
    pub actions: Vec<ActionId>,
    /// Why nothing was scheduled. Present exactly when `actions` is empty.
    pub no_action_because: Option<NoActionReason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionPlanned {
    pub action_id: ActionId,
    pub decision_id: DecisionId,
    pub actor: ActorKind,
    pub kind: ActionKind,
    pub justification: Justification,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionStarted {
    pub action_id: ActionId,
    /// Attempts are numbered from 1 and never overwrite one another, so a retry adds history
    /// rather than replacing it.
    pub attempt: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionCompleted {
    pub action_id: ActionId,
    pub attempt: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionFailed {
    pub action_id: ActionId,
    pub attempt: u32,
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<serde_json::Value>,
}

/// Planned, then not attempted because an earlier action in the same subsystem failed.
///
/// Recorded rather than dropped: an action that never ran is not an action that succeeded, and
/// the difference decides whether a generation may be called converged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionSkipped {
    pub action_id: ActionId,
    pub because: ActionId,
}

/// One kernel write, recorded by the authority that performed it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelWrite {
    pub mutation_id: MutationId,
    pub scope: MutationScope,
    pub actor: Option<ActorKind>,
    pub op: WriteOp,
    pub target: WriteTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerPhaseChanged {
    pub pass: u64,
    pub phase: Phase,
    pub desired_generation: u64,
    pub observed_generation: u64,
    pub residual_drift: Vec<DriftId>,
    pub failed: Vec<ActionId>,
    pub skipped: Vec<ActionId>,
    pub after_snapshot: Option<SnapshotId>,
}

/// The resolver published a steered answer into its own dynamic set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicSteerApplied {
    pub set: String,
    pub target: EgressRef,
    pub ips: Vec<IpAddr>,
    pub ttl_secs: u64,
    /// The queried name whose answer this was (schema v4).
    ///
    /// Without it the only thing vouching for a steered address was the resolver's own act of
    /// steering it: a verifier could see *that* an address was put in the direct set, never
    /// *why*, so a resolver steering the wrong name — or a blocking upstream's `0.0.0.0` — was
    /// indistinguishable from policy. With the name, the bundle's own configuration can be asked
    /// whether any rule claims it. Absent for steers no name caused (a test harness learning an
    /// address directly), and omitted when absent so earlier encodings are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowInjected {
    pub flow_id: FlowId,
    pub src: IpAddr,
    pub sport: Option<u16>,
    pub dst: IpAddr,
    pub dport: Option<u16>,
    pub proto: Proto,
    /// The interface the flow enters by.
    pub iif: String,
    /// A conntrack mark the flow arrives carrying, when a scenario forges one.
    pub ct_mark: Option<u32>,
    /// How an observer recognises this flow's packets.
    pub payload_tag: String,
    /// What the *configuration* permits. Derived from policy intent, not from the plan.
    pub authorized: AuthorizedEgress,
    /// What the scenario expects to happen, which is a separate question from what safety
    /// requires.
    pub expect: FlowExpectation,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowDecision {
    pub flow_id: FlowId,
    /// The daemon's prediction, stage by stage. Explanatory evidence.
    pub decision: FlowDecisionRecord,
    pub expected: PredictedObservation,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketObserved {
    /// `None` when an observer saw traffic it could not attribute — itself worth recording.
    pub flow_id: Option<FlowId>,
    /// Nested rather than flattened: `serde(flatten)` and `deny_unknown_fields` are mutually
    /// exclusive, and strictness matters more here than one level of nesting.
    pub observation: PacketObservation,
}

/// Positive evidence that a flow was dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DropObserved {
    pub flow_id: FlowId,
    pub observer: DropObserver,
    pub detail: String,
}

/// A flow was injected and nothing was seen within the window.
///
/// Not a drop. See [`crate::dataplane`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowTimedOut {
    pub flow_id: FlowId,
    pub waited_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultInjected {
    pub fault_id: FaultId,
    /// Scenario vocabulary, e.g. `flush-killswitch`.
    pub name: String,
    pub detail: String,
    /// Which subsystems this fault may account for changes in. A declared fault explains the
    /// kernel state it damaged; that is what keeps a deliberate break from also tripping the
    /// untraced-mutation check and muddying which invariant a negative test proves.
    pub subsystems: Vec<ActorKind>,
    /// Which invariants the scenario expects to be violated as a result.
    pub expect: Vec<InvariantId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaultRecovered {
    pub fault_id: FaultId,
}

/// A rotated segment announcing which session it belongs to and where in it.
///
/// Emitted immediately after `RunStarted` in every segment the operational recorder opens,
/// including the first, so "which segment am I holding" is answerable from the stream alone
/// and not only from `meta.json`. The link to the predecessor points *backwards*, to a run
/// that demonstrably exists, so no sealed segment ever names a successor that does not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SegmentStarted {
    /// Stable for the lifetime of one daemon process.
    pub session_id: String,
    /// Monotonically increasing within the session, starting at 0.
    pub segment: u32,
    /// The segment this one succeeded, or `None` for the first in a session.
    pub previous_run_id: Option<RunId>,
    /// Why the predecessor rotated, or `None` for the first segment.
    pub reason: Option<String>,
}

/// The end of the run.
///
/// Carries no statistics: every count in a report is derived from the stream, so there is
/// nothing here that could disagree with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunFinished {
    pub outcome: RunOutcome,
    pub converged_at_end: bool,
}

impl Event {
    /// The event's `type` tag, for reports and indexes.
    pub fn type_name(&self) -> &'static str {
        match self {
            Event::RunStarted(_) => "run_started",
            Event::SegmentStarted(_) => "segment_started",
            Event::CapabilitySnapshot(_) => "capability_snapshot",
            Event::ConfigLoaded(_) => "config_loaded",
            Event::ScenarioRecorded(_) => "scenario_recorded",
            Event::PlanBuilt(_) => "plan_built",
            Event::DesiredGenerationChanged(_) => "desired_generation_changed",
            Event::KernelSnapshotObserved(_) => "kernel_snapshot_observed",
            Event::ObserveFailed(_) => "observe_failed",
            Event::DriftDetected(_) => "drift_detected",
            Event::ReadbackRecorded(_) => "readback_recorded",
            Event::DecisionComputed(_) => "decision_computed",
            Event::ActionPlanned(_) => "action_planned",
            Event::ActionStarted(_) => "action_started",
            Event::ActionCompleted(_) => "action_completed",
            Event::ActionFailed(_) => "action_failed",
            Event::ActionSkipped(_) => "action_skipped",
            Event::KernelWrite(_) => "kernel_write",
            Event::ControllerPhaseChanged(_) => "controller_phase_changed",
            Event::DynamicSteerApplied(_) => "dynamic_steer_applied",
            Event::FlowInjected(_) => "flow_injected",
            Event::FlowDecision(_) => "flow_decision",
            Event::PacketObserved(_) => "packet_observed",
            Event::DropObserved(_) => "drop_observed",
            Event::FlowTimedOut(_) => "flow_timed_out",
            Event::FaultInjected(_) => "fault_injected",
            Event::FaultRecovered(_) => "fault_recovered",
            Event::RunFinished(_) => "run_finished",
        }
    }

    /// Whether the writer should flush after this event.
    ///
    /// The boundaries worth surviving a crash: anything that decides, mutates, changes published
    /// status, or observes a packet. A run killed mid-way should still explain how far it got.
    pub fn is_flush_boundary(&self) -> bool {
        matches!(
            self,
            Event::RunStarted(_)
                | Event::SegmentStarted(_)
                | Event::DecisionComputed(_)
                | Event::ActionPlanned(_)
                | Event::ActionStarted(_)
                | Event::ActionCompleted(_)
                | Event::ActionFailed(_)
                | Event::ActionSkipped(_)
                | Event::KernelWrite(_)
                | Event::ControllerPhaseChanged(_)
                | Event::PacketObserved(_)
                | Event::DropObserved(_)
                | Event::FlowTimedOut(_)
                | Event::FaultInjected(_)
                | Event::FaultRecovered(_)
                | Event::RunFinished(_)
        )
    }
}
