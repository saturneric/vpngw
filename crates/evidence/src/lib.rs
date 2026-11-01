//! Verification evidence for `vpngw`: a versioned, machine-checkable record of what the
//! control plane wanted, what it saw, what it decided, what it changed, and where packets
//! actually went.
//!
//! # Why this is a separate crate
//!
//! The dependency direction is the architecture. This crate does not depend on `vpngw`, so the
//! verifier physically cannot call `diff()`, the simulator, or any other production decision
//! code. A verifier that could ask the daemon's own planner what should have happened would be
//! checking that code against itself; instead it reads a saved bundle and applies independently
//! expressed safety predicates to it.
//!
//! `vpngw` owns every conversion into these types (see its `verify::convert`), which keeps the
//! projection — and the redaction that goes with it — on the side that knows the domain types.
//!
//! # The two causal chains
//!
//! Both are reconstructable offline from a saved bundle, by identity rather than by timestamp:
//!
//! ```text
//! Config -> PlanBuilt -> KernelSnapshotObserved -> DriftDetected -> DecisionComputed
//!        -> ActionPlanned -> ActionStarted -> KernelWrite* -> ActionCompleted|Failed
//!        -> KernelSnapshotObserved(residual) -> ControllerPhaseChanged
//!
//! FlowInjected -> FlowDecision -> (kernel forwarding) -> PacketObserved|DropObserved|FlowTimedOut
//!              -> invariant verdict
//! ```
//!
//! # The contract the invariants enforce
//!
//! ```text
//! Every kernel mutation has an explicit, traced MutationScope.
//! Every reconciliation mutation -> Action -> Decision -> observed/desired justification.
//! Every policy-relevant observation -> Flow -> authorization intent (config)
//!                                   -> implementation decision (plan/simulator)
//!                                   -> independent observation (kernel/receiver).
//!
//! Converged:              policy must be correctly implemented.
//! Reconciling / Degraded: availability may degrade; unauthorized forwarding must never occur.
//! Absence of evidence is not evidence of Drop.
//! ```

pub mod bundle;
pub mod control;
pub mod dataplane;
pub mod hash;
pub mod ids;
pub mod invariant;
pub mod invariants;
pub mod reader;
pub mod records;
pub mod report;
pub mod schema;
pub mod sink;
pub mod testing;
pub mod writer;

/// The evidence schema version.
///
/// Bumped only for a change that alters the meaning or shape of an existing semantic field.
/// Additive diagnostic material goes in the envelope's `extensions` map, which the verifier
/// never reads, precisely so ordinary debugging does not force a version bump.
///
/// A reader refuses any version it does not know: old evidence either verifies correctly or
/// fails with an explicit schema error, and never silently reinterprets.
/// v2 added `RunOutcome::Rotated`, the `SegmentStarted` event and
/// `SnapshotPurpose::SegmentBaseline`, so an operational recorder can rotate segments without
/// either claiming the process finished or condemning every segment to `Inconclusive`. A v1
/// reader meeting those encodings fails as malformed rather than with a clean version error,
/// which is why this is a version bump and not a silent addition.
///
/// v3 added `ObserverKind::DirectSystem`, which names a Direct-authorized flow whose concrete
/// attachment was chosen by host routing and is not the public uplink. Same argument as v2: a
/// v2 reader meeting `{"observer":"direct_system",...}` fails to parse an enum tag it does not
/// know, so without the bump a legitimate newer bundle would be indistinguishable from a
/// corrupt one. A version is what makes "I cannot read this" different from "this is broken".
///
/// v4 added the default-flow pinning and invalid-drop facts to the firewall records (plan and
/// observation), and the steering host to `DynamicSteerApplied`. All are optional and omitted
/// when absent, so v1–v3 bundles parse unchanged and keep their verdicts — but a v3 reader,
/// which denies unknown fields, would reject a v4 record as malformed rather than as newer.
pub const SCHEMA_VERSION: u32 = 4;

/// Versions this build can read.
///
/// v1 stays readable: every committed v1 bundle must keep drawing the verdict it was frozen
/// with. A bundle is a file, and a file does not get to stop being evidence because the
/// producer moved on.
pub const SUPPORTED_SCHEMAS: &[u32] = &[1, 2, 3, 4];
