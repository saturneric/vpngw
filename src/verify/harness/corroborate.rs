//! A sink that records an independent-looking read beside every observation.
//!
//! Lived in `tests/common/matrix.rs`, where only E0 could reach it. E3 needs the same
//! corroboration on the fake backend, so it moves here unchanged.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use vpngw_evidence::schema::{Event, Origin, ReadbackRecorded};
use vpngw_evidence::sink::{SinkResult, SnapshotRequest, TraceSink};
use vpngw_evidence::ids::{ActionId, DecisionId, FaultId, FlowId, MutationId, SnapshotId};
use vpngw_evidence::records::PlanRecord;
use vpngw_evidence::sink::{ArtifactRef, PlanRef};

use super::fake_kernel::FakeKernel;

/// Records an independent-looking read beside every observation.
///
/// The daemon has no such thing: at E1 the readback comes from `ip -j rule` in a namespace, and
/// there is nothing equivalent for an in-memory kernel. This wraps the sink instead, so every
/// snapshot the controller takes is immediately paired with what the fake's own state says —
/// through a different code path from the one the observer used. An observer that fills its
/// answer in from the plan diverges from that immediately, which is the whole point.
pub struct CorroboratingSink {
    inner: Arc<dyn TraceSink>,
    kernel: Arc<FakeKernel>,
    n: AtomicU32,
}

impl CorroboratingSink {
    pub fn new(inner: Arc<dyn TraceSink>, kernel: Arc<FakeKernel>) -> CorroboratingSink {
        CorroboratingSink { inner, kernel, n: AtomicU32::new(0) }
    }
}

impl TraceSink for CorroboratingSink {
    fn emit(&self, origin: Origin, generation: Option<u64>, event: Event) -> SinkResult<u64> {
        self.inner.emit(origin, generation, event)
    }

    fn snapshot(&self, req: SnapshotRequest<'_>) -> SinkResult<SnapshotId> {
        let id = self.inner.snapshot(req)?;
        let doc = self.kernel.readback();
        let bytes = serde_json::to_vec(&doc)?;
        let n = self.n.fetch_add(1, Ordering::SeqCst) + 1;
        let art = self.inner.artifact(&format!("artifacts/readback-{n}.json"), &bytes)?;
        self.inner.emit(
            Origin::KernelReadback,
            None,
            Event::ReadbackRecorded(ReadbackRecorded {
                name: "ip-rule-route".into(),
                path: art.path,
                sha256: art.sha256,
                corroborates: Some(id),
            }),
        )?;
        Ok(id)
    }

    fn plan(&self, generation: u64, record: &dyn Fn() -> PlanRecord) -> SinkResult<PlanRef> {
        self.inner.plan(generation, record)
    }
    fn artifact(&self, name: &str, bytes: &[u8]) -> SinkResult<ArtifactRef> {
        self.inner.artifact(name, bytes)
    }
    fn alloc_decision(&self) -> DecisionId {
        self.inner.alloc_decision()
    }
    fn alloc_action(&self) -> ActionId {
        self.inner.alloc_action()
    }
    fn alloc_flow(&self) -> FlowId {
        self.inner.alloc_flow()
    }
    fn alloc_mutation(&self) -> MutationId {
        self.inner.alloc_mutation()
    }
    fn alloc_fault(&self) -> FaultId {
        self.inner.alloc_fault()
    }
    fn elapsed_ns(&self) -> u64 {
        self.inner.elapsed_ns()
    }
}
