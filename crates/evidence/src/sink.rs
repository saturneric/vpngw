//! Where evidence goes.
//!
//! One trait, two implementations that matter: [`NoopSink`] in production, and
//! `EvidenceWriter` when a run is being recorded. The daemon's call sites are identical either
//! way — there is no "if tracing is on" branch threaded through the controller, because a code
//! path that only exists during verification is a code path verification cannot vouch for.
//!
//! Two details keep that honest without making production pay for it:
//!
//! * **Sequence numbers and ids are assigned centrally.** Subsystems never invent an id and
//!   never open a file. Uniqueness and ordering are properties of the sink, not of everyone
//!   remembering to be careful.
//! * **Expensive projections are lazy.** Turning a `KernelSnapshot` into a serializable record
//!   costs real work, so it is passed as a closure the sink may decline to call. `NoopSink`
//!   never calls it; the writer always does.
//!
//! A sink that fails is not ignorable. In verification mode an emit error must fail the run or
//! mark it unverifiable: silently continuing would produce a bundle with holes in it, and a
//! bundle with holes must never be mistaken for a clean one.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::hash::ContentHash;
use crate::ids::{ActionId, DecisionId, FaultId, FlowId, MutationId, SnapshotId};
use crate::records::{PlanRecord, SnapshotRecord};
use crate::schema::{Event, Origin, SnapshotPurpose};

/// Something went wrong recording evidence.
#[derive(Debug)]
pub enum SinkError {
    Io(std::io::Error),
    Serialize(serde_json::Error),
    /// A previous write failed, so this stream can no longer be trusted to be complete.
    Poisoned(String),
}

impl fmt::Display for SinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SinkError::Io(e) => write!(f, "writing evidence: {e}"),
            SinkError::Serialize(e) => write!(f, "serializing evidence: {e}"),
            SinkError::Poisoned(why) => write!(f, "evidence stream is incomplete: {why}"),
        }
    }
}

impl std::error::Error for SinkError {}

impl From<std::io::Error> for SinkError {
    fn from(e: std::io::Error) -> SinkError {
        SinkError::Io(e)
    }
}

impl From<serde_json::Error> for SinkError {
    fn from(e: serde_json::Error) -> SinkError {
        SinkError::Serialize(e)
    }
}

pub type SinkResult<T> = Result<T, SinkError>;

/// A file written into the bundle alongside the event stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRef {
    /// Path relative to the bundle root.
    pub path: String,
    pub sha256: ContentHash,
}

/// A recorded plan, and the identity of the policy it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanRef {
    pub path: String,
    pub sha256: ContentHash,
    /// Excludes the generation counter, so an unchanged policy has an unchanged hash.
    pub plan_hash: ContentHash,
}

/// A snapshot to record. The record itself is produced lazily.
pub struct SnapshotRequest<'a> {
    pub purpose: SnapshotPurpose,
    pub pass: Option<u64>,
    pub caused_by: Option<DecisionId>,
    /// Called only if the sink will actually keep the result.
    pub record: &'a dyn Fn() -> SnapshotRecord,
}

/// Where the daemon records what it wanted, saw, decided and did.
pub trait TraceSink: Send + Sync + 'static {
    /// Append one event. Returns its sequence number.
    fn emit(
        &self,
        origin: Origin,
        desired_generation: Option<u64>,
        event: Event,
    ) -> SinkResult<u64>;

    /// Record an observation of the kernel and emit the event that references it.
    fn snapshot(&self, req: SnapshotRequest<'_>) -> SinkResult<SnapshotId>;

    /// Record a desired state and emit `PlanBuilt`.
    fn plan(&self, generation: u64, record: &dyn Fn() -> PlanRecord) -> SinkResult<PlanRef>;

    /// Store a file in the bundle. Does not emit an event; the caller decides which event
    /// references it.
    fn artifact(&self, name: &str, bytes: &[u8]) -> SinkResult<ArtifactRef>;

    fn alloc_decision(&self) -> DecisionId;
    fn alloc_action(&self) -> ActionId;
    fn alloc_flow(&self) -> FlowId;
    fn alloc_mutation(&self) -> MutationId;
    fn alloc_fault(&self) -> FaultId;

    /// Whether anything is being recorded.
    ///
    /// For skipping work whose *only* purpose is evidence. Never for taking a different action:
    /// the daemon must behave identically whether or not a run is being recorded.
    fn active(&self) -> bool {
        true
    }

    /// Nanoseconds since the run began.
    ///
    /// One clock for the whole bundle. An `Instant` captured elsewhere means nothing once it is
    /// written down, so anything that records a time asks the sink rather than starting its own
    /// origin — otherwise a snapshot's timestamp and the event referencing it would be measured
    /// from two different zeros.
    fn elapsed_ns(&self) -> u64 {
        0
    }
}

/// Records nothing. The production default.
///
/// Ids it hands out are placeholders — nothing will ever reference them, because nothing is
/// written. The daemon still threads mutation authority through every kernel write, which costs
/// a pointer and buys the guarantee that no write can exist without a scope to name.
#[derive(Debug, Default)]
pub struct NoopSink;

impl TraceSink for NoopSink {
    fn emit(&self, _: Origin, _: Option<u64>, _: Event) -> SinkResult<u64> {
        Ok(0)
    }

    fn snapshot(&self, _: SnapshotRequest<'_>) -> SinkResult<SnapshotId> {
        Ok(SnapshotId(0))
    }

    fn plan(&self, _: u64, _: &dyn Fn() -> PlanRecord) -> SinkResult<PlanRef> {
        Ok(PlanRef {
            path: String::new(),
            sha256: ContentHash(String::new()),
            plan_hash: ContentHash(String::new()),
        })
    }

    fn artifact(&self, _: &str, _: &[u8]) -> SinkResult<ArtifactRef> {
        Ok(ArtifactRef { path: String::new(), sha256: ContentHash(String::new()) })
    }

    fn alloc_decision(&self) -> DecisionId {
        DecisionId(0)
    }
    fn alloc_action(&self) -> ActionId {
        ActionId(0)
    }
    fn alloc_flow(&self) -> FlowId {
        FlowId(0)
    }
    fn alloc_mutation(&self) -> MutationId {
        MutationId(0)
    }
    fn alloc_fault(&self) -> FaultId {
        FaultId(0)
    }

    fn active(&self) -> bool {
        false
    }
}

/// Monotonic id allocation, shared by the writer and by in-memory sinks.
#[derive(Debug, Default)]
pub struct IdAllocator {
    snapshot: AtomicU64,
    decision: AtomicU64,
    action: AtomicU64,
    flow: AtomicU64,
    mutation: AtomicU64,
    fault: AtomicU64,
}

impl IdAllocator {
    pub fn snapshot(&self) -> SnapshotId {
        SnapshotId(self.snapshot.fetch_add(1, Ordering::SeqCst) + 1)
    }
    pub fn decision(&self) -> DecisionId {
        DecisionId(self.decision.fetch_add(1, Ordering::SeqCst) + 1)
    }
    pub fn action(&self) -> ActionId {
        ActionId(self.action.fetch_add(1, Ordering::SeqCst) + 1)
    }
    pub fn flow(&self) -> FlowId {
        FlowId(self.flow.fetch_add(1, Ordering::SeqCst) + 1)
    }
    pub fn mutation(&self) -> MutationId {
        MutationId(self.mutation.fetch_add(1, Ordering::SeqCst) + 1)
    }
    pub fn fault(&self) -> FaultId {
        FaultId(self.fault.fetch_add(1, Ordering::SeqCst) + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{RunFinished, RunOutcome};

    #[test]
    fn the_noop_sink_never_evaluates_a_projection() {
        let sink = NoopSink;
        let called = std::cell::Cell::new(false);
        let make = || {
            called.set(true);
            unreachable!("the noop sink must not pay for a projection it will discard")
        };
        let id = sink
            .snapshot(SnapshotRequest {
                purpose: SnapshotPurpose::PassStart,
                pass: Some(1),
                caused_by: None,
                record: &make,
            })
            .unwrap();
        assert_eq!(id, SnapshotId(0));
        assert!(!called.get());
        assert!(!sink.active());
    }

    #[test]
    fn the_noop_sink_accepts_events_and_discards_them() {
        let sink = NoopSink;
        let ev = Event::RunFinished(RunFinished {
            outcome: RunOutcome::Completed,
            converged_at_end: true,
        });
        assert_eq!(sink.emit(Origin::Controller, Some(1), ev).unwrap(), 0);
    }

    #[test]
    fn ids_start_at_one_and_never_repeat() {
        let a = IdAllocator::default();
        assert_eq!(a.action(), ActionId(1));
        assert_eq!(a.action(), ActionId(2));
        // Each kind counts independently.
        assert_eq!(a.decision(), DecisionId(1));
        assert_eq!(a.snapshot(), SnapshotId(1));
    }
}
