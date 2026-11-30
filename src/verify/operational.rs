//! The daemon's own recorder: always on, bounded, and unable to stop the gateway.
//!
//! [`EvidenceWriter`] is deliberately strict. A write it could not make poisons the stream and
//! every later call fails, because a bundle with holes that still looks clean is worse than no
//! bundle at all. That is exactly right for `vpngw-test` and the verification tiers, where the
//! run exists in order to produce evidence and a lost record *is* the failure.
//!
//! It is wrong for a gateway. `Ctrl::reconcile` propagates a sink error with `?`, and the first
//! thing a pass does is `observe()` → `trace.snapshot(…)?` — so with the strict writer a full
//! disk aborts every pass *before the firewall phase runs*, drift goes unrepaired, and the daemon
//! reports `Degraded` while the kernel quietly rots. That is not strictness; it is recording
//! deciding whether the gateway gets to be a gateway.
//!
//! So this sink never returns `Err`. On the first failure it logs once, latches
//! [`Phase::Degraded`] and thereafter records nothing. Nothing is silently lost: the segment is
//! sealed `Unverifiable` or left `InProgress`, and `LoadedRun::load` refuses both, so no verdict
//! can be drawn from it. The guarantee CLAUDE.md actually states — a partially recorded run must
//! never look clean — is untouched. What changes is who pays for it.
//!
//! # Rotation
//!
//! A process that runs for months cannot write one bundle. Segments are sealed with
//! [`RunOutcome::Rotated`] and a new one opened, so every segment stays independently
//! verifiable and the recent past is always on disk.
//!
//! Two things make that safe, and both are easy to get subtly wrong:
//!
//! * **Rotation happens at a boundary, never on a threshold.** Crossing the size or age budget
//!   only *requests* rotation. The swap waits for a point where nothing is half-written — after
//!   a controller pass, or after a resolver operation, since `--dns-only` has no passes at all.
//! * **A boundary is not a lock.** The resolver emits `DynamicSteerApplied`, then does the kernel
//!   write and its `KernelWrite` events on a *later* blocking thread. Holding a mutex around each
//!   call makes each call atomic and does nothing for the sequence. So producers hold an
//!   [`OperationScope`] across the whole operation and rotation waits for the count to reach zero.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use tracing::{error, info, warn};

use vpngw_evidence::ids::{
    ActionId, DecisionId, FaultId, FlowId, MutationId, RunId, SnapshotId,
};
use vpngw_evidence::records::PlanRecord;
use vpngw_evidence::schema::{
    CapabilitySnapshot, Event, Phase as CtlPhase, RunOutcome, SnapshotPurpose,
};
use vpngw_evidence::sink::{
    ArtifactRef, OperationScope, PlanRef, SnapshotRequest, TraceSink,
};
use vpngw_evidence::writer::{EvidenceWriter, SegmentIdentity, StartOpts};

use super::segments::{self, Retention};

/// Everything a successor segment needs to open a bundle of its own.
#[derive(Clone)]
pub struct SegmentSeed {
    pub root: PathBuf,
    pub session_id: String,
    pub opts: StartOpts,
    pub capabilities: CapabilitySnapshot,
    pub config_yaml: String,
    pub retention: Retention,
    pub limits: Limits,
    /// Whether sealed segments are compressed in the background.
    ///
    /// An operator may reasonably want the raw directories — they are directly readable, and
    /// `vpngw-test verify` takes one without unpacking anything. Tests want it off because a
    /// worker that removes directories on its own schedule makes any assertion about what is on
    /// disk a race.
    pub compression: Compression,
}

/// Whether to archive sealed segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    Enabled,
    Disabled,
}

/// When to rotate.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub segment_bytes: u64,
    pub segment_age: Duration,
}

/// What the recorder is doing, for `/api/evidence`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Recording,
    Degraded,
    /// Also the default: a status built before anything opened is not recording.
    #[default]
    Disabled,
}

/// The baseline a successor segment re-records so it can be verified on its own.
///
/// Held in memory from when the plan was really built and the kernel really observed — never
/// re-read off disk, and never obtained by observing the kernel again just because a segment
/// rolled over. A rotation must not cause a kernel read that the policy did not ask for.
#[derive(Clone, Default)]
struct Baseline {
    plan: Option<(u64, PlanRecord)>,
    observation: Option<vpngw_evidence::records::SnapshotRecord>,
}

struct Active {
    writer: Arc<EvidenceWriter>,
    segment: u32,
    dir: PathBuf,
    started: Instant,
    /// Set when a budget is crossed; cleared by the swap that honours it.
    rotate_requested: Option<String>,
    /// Set once teardown begins. Rotation stops: the teardown sequence is the most
    /// safety-critical thing in a bundle and splitting it across two files would leave neither
    /// able to show the order the data plane came down in.
    final_segment: bool,
    baseline: Baseline,
    /// Whether the last pass recorded *in this segment* ended converged — what a rotation
    /// claims in `RunFinished`. False until a pass ends here: a segment with no pass of its own
    /// (a `--dns-only` one, or one rotated at a resolver boundary before any pass) has nothing
    /// to claim.
    last_pass_converged: bool,
}

enum State {
    Recording(Box<Active>),
    Degraded { reason: String, since: u64 },
    Disabled,
}

/// A live, rotating, fail-open recorder.
pub struct OperationalSink {
    seed: SegmentSeed,
    state: Mutex<State>,
    /// Producers inside an indivisible operation. Rotation waits for this to reach zero.
    ///
    /// Separate from the state mutex on purpose: dropping a scope must be cheap and must never
    /// contend with a write in progress.
    scopes: Arc<AtomicUsize>,
    /// One origin for the whole session, so timestamps never jump backwards across a rotation.
    t0: Instant,
    /// Sealed directories waiting to be compressed. The queue is the disk itself; this is only
    /// the nudge.
    compress: std::sync::mpsc::Sender<PathBuf>,
    rotations: AtomicUsize,
    /// The bundle being written right now, shared with the compressor so retention can never
    /// pick it.
    ///
    /// Its own mutex rather than a read of `state`: the compressor runs on its own thread and
    /// must not contend with a producer mid-write just to learn which directory to skip.
    live: Arc<Mutex<Option<PathBuf>>>,
    /// Ourselves, so an [`OperationScope`] can reach the sink when it drops without a raw
    /// pointer and without keeping the sink alive past its own lifetime.
    me: Weak<OperationalSink>,
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl OperationalSink {
    /// Open the first segment, recover whatever the last process left, and start the compressor.
    ///
    /// A failure here is not fatal: the gateway starts anyway, degraded, and says so. Refusing to
    /// boot because evidence could not be recorded would be the same mistake as refusing to
    /// reconcile.
    pub fn start(seed: SegmentSeed) -> Arc<OperationalSink> {
        let (tx, rx) = std::sync::mpsc::channel::<PathBuf>();
        let live = Arc::new(Mutex::new(None));
        let sink = Arc::new_cyclic(|me| OperationalSink {
            state: Mutex::new(State::Disabled),
            scopes: Arc::new(AtomicUsize::new(0)),
            t0: Instant::now(),
            compress: tx,
            rotations: AtomicUsize::new(0),
            live: live.clone(),
            me: me.clone(),
            seed,
        });

        // One worker, not a task per segment: compression must never become an unbounded fan-out
        // driven by how fast the gateway happens to be writing evidence.
        let retention = sink.seed.retention;
        let root = sink.seed.root.clone();
        let compression = sink.seed.compression;
        std::thread::Builder::new()
            .name("vpngw-evidence".into())
            .spawn(move || compressor(root, retention, compression, live, rx))
            .map_err(|e| warn!(error = %e, "no compression worker; segments will stay uncompressed"))
            .ok();

        match sink.open_first() {
            Ok(active) => {
                sink.set_live(Some(active.dir.clone()));
                *sink.state.lock().expect("state") = State::Recording(Box::new(active));
            }
            Err(e) => {
                error!(error = %e, "could not start evidence recording; the gateway is unaffected");
                *sink.state.lock().expect("state") =
                    State::Degraded { reason: e.to_string(), since: now_unix() };
            }
        }
        sink
    }

    fn open_first(&self) -> Result<Active> {
        std::fs::create_dir_all(&self.seed.root)
            .with_context(|| format!("creating {}", self.seed.root.display()))?;
        segments::restrict(&self.seed.root);

        // Before opening anything: work out what the last process left behind, hand any sealed
        // bundles to the compressor, and leave anything interrupted exactly as it is.
        match segments::recover(&self.seed.root) {
            Ok(rec) => {
                for dir in rec.to_compress {
                    let _ = self.compress.send(dir);
                }
            }
            Err(e) => warn!(error = %e, "could not classify existing evidence"),
        }
        self.open_segment(0, None, None, Baseline::default())
    }

    /// Create and bootstrap one segment.
    fn open_segment(
        &self,
        segment: u32,
        previous: Option<RunId>,
        reason: Option<String>,
        baseline: Baseline,
    ) -> Result<Active> {
        let run_id = RunId(format!("{:032x}", rand::random::<u128>()));
        let dir = self.seed.root.join(format!("seg-{segment:04}-{}", run_id.0));
        let mut opts = self.seed.opts.clone();
        opts.run_id = run_id;
        opts.segment = Some(SegmentIdentity {
            session_id: self.seed.session_id.clone(),
            segment,
            previous_run_id: previous,
            reason: reason.clone(),
        });

        let writer = EvidenceWriter::start(&dir, opts)?;
        segments::restrict(&dir);
        writer.record_capabilities(&self.seed.capabilities)?;
        writer.record_config(&self.seed.config_yaml)?;

        // Bootstrap. Without a plan, `INV-ACTION-SCOPE` has an empty dynamic-set vocabulary and
        // violates on every resolver write, and `INV-TEARDOWN-ORDER` cannot recognise the device
        // going away — a rotated segment would accuse the daemon of unsafe behaviour it never
        // committed. Without an observation the segment has nothing to be verified against and
        // reads as `observed_nothing`.
        if let Some((generation, plan)) = baseline.plan.clone() {
            writer.plan(generation, &|| plan.clone())?;
        }
        if let Some(obs) = baseline.observation.clone() {
            writer.snapshot(SnapshotRequest {
                purpose: SnapshotPurpose::SegmentBaseline,
                // No pass: nothing began here. Carrying a pass number would invent controller
                // activity to satisfy an invariant, which is the one thing a baseline must not do.
                pass: None,
                caused_by: None,
                record: &|| obs.clone(),
            })?;
        }

        info!(
            dir = %dir.display(),
            segment,
            session = %self.seed.session_id,
            "recording verification evidence"
        );
        Ok(Active {
            writer: Arc::new(writer),
            segment,
            dir,
            started: Instant::now(),
            rotate_requested: None,
            final_segment: false,
            baseline,
            last_pass_converged: false,
        })
    }

    /// Stop rotating: what follows is the teardown, and it belongs in one file.
    pub fn begin_final_segment(&self) {
        if let State::Recording(a) = &mut *self.state.lock().expect("state") {
            a.final_segment = true;
            a.rotate_requested = None;
        }
    }

    /// Seal the current segment for good.
    ///
    /// Deliberately does **not** hand the final segment to the compressor. The process is about
    /// to exit, and starting an archive we cannot finish would race the shutdown — leaving a
    /// `.partial` behind on every clean stop, and eating into a container's stop grace period to
    /// produce it. Startup recovery already treats a sealed, uncompressed bundle as backlog, so
    /// the next run compresses it with all the time it needs.
    pub fn finish(&self, outcome: RunOutcome, converged: bool) {
        let mut st = self.state.lock().expect("state");
        if let State::Recording(a) = &*st {
            if let Err(e) = a.writer.finish(outcome, converged) {
                warn!(error = %e, "could not seal the evidence bundle");
            }
            info!(dir = %a.dir.display(), "evidence segment sealed");
        }
        *st = State::Disabled;
        self.set_live(None);
    }

    /// The live bundle directory, if recording.
    pub fn bundle_dir(&self) -> Option<PathBuf> {
        match &*self.state.lock().expect("state") {
            State::Recording(a) => Some(a.dir.clone()),
            _ => None,
        }
    }

    /// Everything `/api/evidence` reports, read from the writer's own counters rather than from
    /// `meta.json` — which describes t=0 until the segment is sealed.
    pub fn status(&self) -> Status {
        let st = self.state.lock().expect("state");
        let rotations = self.rotations.load(Ordering::Relaxed);
        match &*st {
            State::Disabled => Status {
                phase: Phase::Disabled,
                detail: Some("not recording".into()),
                ..Status::default()
            },
            State::Degraded { reason, since } => Status {
                phase: Phase::Degraded,
                detail: Some(reason.clone()),
                degraded_since: Some(*since),
                rotations,
                root: Some(self.seed.root.display().to_string()),
                ..Status::default()
            },
            State::Recording(a) => {
                let s = a.writer.stats();
                Status {
                    phase: Phase::Recording,
                    detail: None,
                    session_id: Some(self.seed.session_id.clone()),
                    segment: Some(a.segment),
                    run_id: Some(s.run_id.0.clone()),
                    dir: Some(a.dir.display().to_string()),
                    root: Some(self.seed.root.display().to_string()),
                    events: s.events,
                    bytes: s.bytes,
                    artifacts: s.artifacts,
                    age_secs: a.started.elapsed().as_secs(),
                    segment_byte_limit: self.seed.limits.segment_bytes,
                    segment_age_limit_secs: self.seed.limits.segment_age.as_secs(),
                    max_total_bytes: self.seed.retention.max_total_bytes,
                    keep_segments: self.seed.retention.keep_segments,
                    rotations,
                    degraded_since: None,
                }
            }
        }
    }

    /// Whether a budget has been crossed. Only ever *requests* a rotation.
    fn budget_crossed(&self, a: &Active) -> Option<String> {
        if a.final_segment {
            return None;
        }
        let s = a.writer.stats();
        if s.bytes >= self.seed.limits.segment_bytes {
            return Some(format!("segment reached {} bytes", s.bytes));
        }
        if a.started.elapsed() >= self.seed.limits.segment_age {
            return Some(format!("segment reached {:?}", a.started.elapsed()));
        }
        None
    }

    /// Perform the swap, if one is due and nothing is mid-operation.
    ///
    /// Everything here is small-file I/O: seal, create, re-record the baseline. Compression,
    /// hashing and retention are the compressor's job precisely so that none of them can happen
    /// on whichever thread a producer finished on.
    fn try_rotate(&self, st: &mut State) {
        let State::Recording(a) = st else { return };
        let Some(reason) = a.rotate_requested.clone() else { return };
        if self.scopes.load(Ordering::SeqCst) != 0 {
            return; // an indivisible operation is still in flight
        }

        let previous = a.writer.run_id().clone();
        let next = a.segment + 1;
        let baseline = a.baseline.clone();
        let sealed = a.dir.clone();

        if let Err(e) =
            a.writer.finish(RunOutcome::Rotated { reason: reason.clone() }, a.last_pass_converged)
        {
            warn!(error = %e, "could not seal a rotated segment");
        }

        match self.open_segment(next, Some(previous), Some(reason.clone()), baseline) {
            Ok(active) => {
                info!(segment = next, reason = %reason, "rotated evidence segment");
                self.rotations.fetch_add(1, Ordering::Relaxed);
                // Before the sealed segment is handed over: the compressor prunes after every
                // archive, and must already know which directory is the new live one.
                self.set_live(Some(active.dir.clone()));
                *st = State::Recording(Box::new(active));
                let _ = self.compress.send(sealed);
            }
            Err(e) => {
                error!(error = %e, "could not open a successor segment; recording stops here");
                *st = State::Degraded { reason: e.to_string(), since: now_unix() };
                self.set_live(None);
                let _ = self.compress.send(sealed);
            }
        }
    }

    /// Latch the first failure and stop. Never propagated to the caller.
    fn degrade(&self, st: &mut State, e: &vpngw_evidence::sink::SinkError) {
        if let State::Recording(a) = st {
            error!(
                error = %e,
                bundle = %a.dir.display(),
                "evidence recording failed and has stopped; the gateway is unaffected"
            );
            // Best effort. A poisoned writer seals `Unverifiable`, which is the honest outcome:
            // the bundle exists, and says it cannot be trusted.
            let _ = a.writer.finish(
                RunOutcome::Aborted { reason: e.to_string() },
                false,
            );
            *st = State::Degraded { reason: e.to_string(), since: now_unix() };
            // Sealed `Aborted` above: history now, and retention may age it out like any other.
            self.set_live(None);
        }
    }

    fn set_live(&self, dir: Option<PathBuf>) {
        *self.live.lock().expect("live") = dir;
    }

    /// Run one writer call, swallowing failure. `None` once nothing is being recorded.
    fn with_writer<T>(&self, f: impl FnOnce(&EvidenceWriter) -> vpngw_evidence::sink::SinkResult<T>) -> Option<T> {
        let mut st = self.state.lock().expect("state");
        let State::Recording(a) = &*st else { return None };
        let writer = a.writer.clone();
        match f(&writer) {
            Ok(v) => Some(v),
            Err(e) => {
                self.degrade(&mut st, &e);
                None
            }
        }
    }
}

/// Live recording state, projected for the API.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Status {
    pub phase: Phase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// Path inside the daemon's own filesystem, which under Docker is not the host's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    pub events: u64,
    pub bytes: u64,
    pub artifacts: usize,
    pub age_secs: u64,
    pub segment_byte_limit: u64,
    pub segment_age_limit_secs: u64,
    pub max_total_bytes: u64,
    pub keep_segments: usize,
    pub rotations: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degraded_since: Option<u64>,
}

impl TraceSink for OperationalSink {
    fn emit(
        &self,
        origin: vpngw_evidence::schema::Origin,
        desired_generation: Option<u64>,
        event: Event,
    ) -> vpngw_evidence::sink::SinkResult<u64> {
        // A pass ends with `ControllerPhaseChanged`: the executor is awaited, both snapshots are
        // written, and no allocated id is left unreferenced. That is the controller's boundary.
        let boundary = matches!(event, Event::ControllerPhaseChanged(_));
        let converged = match &event {
            Event::ControllerPhaseChanged(e) => Some(e.phase == CtlPhase::Converged),
            _ => None,
        };
        let mut st = self.state.lock().expect("state");
        let State::Recording(a) = &*st else { return Ok(0) };
        let writer = a.writer.clone();
        match writer.emit(origin, desired_generation, event) {
            Ok(seq) => {
                if let State::Recording(a) = &mut *st {
                    if let Some(c) = converged {
                        a.last_pass_converged = c;
                    }
                    if a.rotate_requested.is_none() {
                        a.rotate_requested = self.budget_crossed(a);
                    }
                }
                if boundary {
                    self.try_rotate(&mut st);
                }
                Ok(seq)
            }
            Err(e) => {
                self.degrade(&mut st, &e);
                Ok(0)
            }
        }
    }

    fn snapshot(&self, req: SnapshotRequest<'_>) -> vpngw_evidence::sink::SinkResult<SnapshotId> {
        // A real observation is also the baseline a successor segment carries forward, so it is
        // projected once and kept. Rotation must never cause a kernel read of its own: the
        // baseline has to be something that actually happened, not something staged for it.
        let keep = matches!(req.purpose, SnapshotPurpose::PassStart | SnapshotPurpose::PassResidual);
        if !keep || !self.active() {
            return Ok(self.with_writer(|w| w.snapshot(req)).unwrap_or(SnapshotId(0)));
        }
        let record = (req.record)();
        {
            let mut st = self.state.lock().expect("state");
            if let State::Recording(a) = &mut *st {
                a.baseline.observation = Some(record.clone());
            }
        }
        let again = || record.clone();
        Ok(self
            .with_writer(|w| w.snapshot(SnapshotRequest { record: &again, ..req }))
            .unwrap_or(SnapshotId(0)))
    }

    fn plan(
        &self,
        generation: u64,
        record: &dyn Fn() -> PlanRecord,
    ) -> vpngw_evidence::sink::SinkResult<PlanRef> {
        let built = record();
        {
            let mut st = self.state.lock().expect("state");
            if let State::Recording(a) = &mut *st {
                a.baseline.plan = Some((generation, built.clone()));
            }
        }
        Ok(self
            .with_writer(|w| w.plan(generation, &|| built.clone()))
            .unwrap_or_else(|| PlanRef {
                path: String::new(),
                sha256: vpngw_evidence::hash::ContentHash(String::new()),
                plan_hash: vpngw_evidence::hash::ContentHash(String::new()),
            }))
    }

    fn artifact(&self, name: &str, bytes: &[u8]) -> vpngw_evidence::sink::SinkResult<ArtifactRef> {
        Ok(self.with_writer(|w| w.artifact(name, bytes)).unwrap_or_else(|| ArtifactRef {
            path: String::new(),
            sha256: vpngw_evidence::hash::ContentHash(String::new()),
        }))
    }

    // Ids come from the live writer, so they stay dense and monotonic *within* a segment, which
    // is the only scope in which the reader requires anything of them.
    fn alloc_decision(&self) -> DecisionId {
        self.with_writer(|w| Ok(w.alloc_decision())).unwrap_or(DecisionId(0))
    }
    fn alloc_action(&self) -> ActionId {
        self.with_writer(|w| Ok(w.alloc_action())).unwrap_or(ActionId(0))
    }
    fn alloc_flow(&self) -> FlowId {
        self.with_writer(|w| Ok(w.alloc_flow())).unwrap_or(FlowId(0))
    }
    fn alloc_mutation(&self) -> MutationId {
        self.with_writer(|w| Ok(w.alloc_mutation())).unwrap_or(MutationId(0))
    }
    fn alloc_fault(&self) -> FaultId {
        self.with_writer(|w| Ok(w.alloc_fault())).unwrap_or(FaultId(0))
    }

    fn active(&self) -> bool {
        matches!(&*self.state.lock().expect("state"), State::Recording(_))
    }

    fn elapsed_ns(&self) -> u64 {
        self.t0.elapsed().as_nanos() as u64
    }

    fn operation_scope(&self) -> OperationScope {
        self.scopes.fetch_add(1, Ordering::SeqCst);
        let scopes = self.scopes.clone();
        let me = self.me.clone();
        OperationScope::new(move || {
            // Cheap by construction: decrement, and if this was the last scope of a pending
            // rotation, perform the swap — small-file I/O only. Compression and retention are
            // the worker's, precisely so they never land on a producer's thread.
            //
            // A guard can outlive the sink (it is moved into a blocking task), so this is a
            // `Weak`: if the recorder is already gone there is nothing left to rotate.
            let left = scopes.fetch_sub(1, Ordering::SeqCst) - 1;
            if left == 0 {
                if let Some(sink) = me.upgrade() {
                    let mut st = sink.state.lock().expect("state");
                    sink.try_rotate(&mut st);
                }
            }
        })
    }
}

/// The single compression worker.
///
/// The durable queue is the set of sealed directories on disk; this channel is only a nudge, so a
/// missed message costs a delay and never a lost segment — the next startup finds it again.
fn compressor(
    root: PathBuf,
    retention: Retention,
    compression: Compression,
    live: Arc<Mutex<Option<PathBuf>>>,
    rx: std::sync::mpsc::Receiver<PathBuf>,
) {
    while let Ok(dir) = rx.recv() {
        if !dir.exists() {
            continue;
        }
        if compression == Compression::Enabled {
            match segments::compress(&dir) {
                Ok(archive) => info!(archive = %archive.display(), "compressed evidence segment"),
                Err(e) => {
                    // The raw bundle stays. A compression failure is an evidence-storage problem,
                    // and losing the evidence to tidy up after one is the worse outcome.
                    warn!(dir = %dir.display(), error = %e, "could not compress a segment; keeping it uncompressed");
                }
            }
        }
        match prune_around(&root, &live, retention) {
            Ok(p) if !p.removed.is_empty() => {
                info!(removed = p.removed.len(), freed = p.freed, "pruned old evidence")
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, "could not apply evidence retention"),
        }
    }
}

/// Retention, with the live bundle excluded.
///
/// The one path both the worker and [`OperationalSink::drain_for_test`] take. They used to differ
/// — the test helper passed the live directory and the worker passed `None` — so every test
/// passed while production deleted the bundle it was writing on the first rotation after a
/// restart, the moment a new session's `seg-0000` sorted ahead of the previous session's archives.
fn prune_around(root: &Path, live: &Mutex<Option<PathBuf>>, retention: Retention) -> Result<segments::Pruned> {
    // Cloned out so the lock is not held across directory walks and deletions.
    let active = live.lock().expect("live").clone();
    segments::prune(root, active.as_deref(), retention)
}

/// Where a segment directory lives, for tests and diagnostics.
pub fn segment_dir_name(segment: u32, run_id: &str) -> String {
    format!("seg-{segment:04}-{run_id}")
}

impl OperationalSink {
    /// Compress and prune synchronously. For tests, which must not race a worker thread.
    #[doc(hidden)]
    pub fn drain_for_test(&self, dir: &Path) -> Result<()> {
        segments::compress(dir)?;
        prune_around(&self.seed.root, &self.live, self.seed.retention)?;
        Ok(())
    }
}
