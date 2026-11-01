//! The one place evidence is written.
//!
//! Everything a run records goes through a single [`EvidenceWriter`]: sequence numbers come
//! from one counter, ids from one allocator, files land in one layout. No subsystem opens its
//! own trace file, so "is this stream complete and ordered" is a property of one small piece of
//! code rather than a hope about all of them.
//!
//! # Failing loudly
//!
//! A writer that cannot write is poisoned: every later call fails, and `finish` records the
//! bundle as [`BundleStatus::Unverifiable`]. This is the opposite of the usual instinct for
//! telemetry, and deliberately so — a partially recorded run that looks clean is worse than no
//! run at all, because a verdict drawn from it would be wrong rather than absent.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::bundle::{
    ArtifactMeta, BundleLayout, BundleStatus, EventsMeta, Meta, CAPABILITIES, CONFIG, SCENARIO,
};
use crate::hash::{hash_bytes, ContentHash};
use crate::ids::{
    ActionId, DecisionId, FaultId, FlowId, MutationId, RunId, ScenarioId, Seed, SnapshotId,
};
use crate::records::PlanRecord;
use crate::schema::{
    BuildInfo, CapabilitySnapshot, ConfigLoaded, Event, EvidenceSource, HostInfo,
    KernelSnapshotObserved, Origin, PlanBuilt, RunFinished, RunOutcome, RunStarted, SegmentStarted,
    ScenarioRecorded, TraceEnvelope, WallTime,
};
use crate::sink::{
    ArtifactRef, IdAllocator, PlanRef, SinkError, SinkResult, SnapshotRequest, TraceSink,
};
use crate::SCHEMA_VERSION;

/// How often to flush even when nothing interesting happened, so a killed run loses little.
const FLUSH_EVERY: usize = 64;

/// Everything a run needs to identify itself.
#[derive(Debug, Clone)]
pub struct StartOpts {
    /// Supplied rather than generated: fixtures need a fixed one, and this crate has no
    /// randomness of its own.
    pub run_id: RunId,
    pub scenario_id: ScenarioId,
    pub seed: Seed,
    pub source: EvidenceSource,
    pub software: BuildInfo,
    /// Which revision of the harness produced this, distinct from the daemon's build.
    pub harness_rev: String,
    pub host: HostInfo,
    /// Which stream within the run. `main` unless a producer has several.
    ///
    /// Note this is *not* the segment axis: `stream` is reserved for several producers writing
    /// one bundle concurrently, each with its own `seq`. Sequential segments of one process are
    /// `session_id` + `segment`.
    pub stream: String,
    /// Where this bundle sits in a rotating operational recording.
    ///
    /// `None` for a one-shot strict run, which is what keeps `--evidence-dir` byte-identical:
    /// no session, no `SegmentStarted`, nothing added to `meta.json`.
    pub segment: Option<SegmentIdentity>,
}

/// One segment's place in a session of rotating operational evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentIdentity {
    /// Stable for the lifetime of one daemon process.
    pub session_id: String,
    /// Position within that session, from 0.
    pub segment: u32,
    /// The segment this one succeeded. Points *backwards*, at a run that demonstrably exists,
    /// so a crash between sealing one segment and creating the next cannot leave evidence
    /// naming a successor that never was.
    pub previous_run_id: Option<RunId>,
    /// Why the predecessor rotated.
    pub reason: Option<String>,
}

impl StartOpts {
    pub fn new(
        run_id: RunId,
        scenario_id: ScenarioId,
        seed: Seed,
        source: EvidenceSource,
        software: BuildInfo,
    ) -> StartOpts {
        StartOpts {
            run_id,
            scenario_id,
            seed,
            source,
            software,
            harness_rev: String::new(),
            host: HostInfo { kernel: String::new(), hostname: String::new() },
            stream: "main".to_string(),
            segment: None,
        }
    }
}

struct WriterState {
    seq: u64,
    count: u64,
    out: BufWriter<File>,
    /// Running digest of exactly the bytes written to `events.jsonl`.
    digest: Sha256,
    since_flush: usize,
    poisoned: Option<String>,
    /// Bytes this writer has written: event lines plus artifact payloads. Counted as we go so
    /// reporting a live bundle's size never has to walk the directory.
    bytes: u64,
    /// Set by `finish`. Distinct from `poisoned`, which `finish` also sets — without it,
    /// "sealed cleanly" and "failed halfway" are the same observable state.
    sealed: bool,
    artifacts: Vec<ArtifactMeta>,
    config_sha256: Option<ContentHash>,
    plan_hash: Option<ContentHash>,
    last_plan: Option<(u64, PlanRecord)>,
}

/// Records one run into one bundle.
/// A point-in-time reading of a writer's own bookkeeping.
///
/// Deliberately not `Serialize`: this is internal accounting, and how it is presented to an API
/// is the daemon's business. Keeping it unserialized is what stops a transport DTO drifting into
/// this crate, which must stay unable to see `vpngw`.
#[derive(Debug, Clone)]
pub struct WriterStats {
    pub run_id: RunId,
    pub scenario_id: ScenarioId,
    pub session_id: Option<String>,
    pub segment: Option<u32>,
    pub started_wall: Option<WallTime>,
    pub elapsed_ns: u64,
    pub events: u64,
    pub last_seq: u64,
    pub artifacts: usize,
    pub bytes: u64,
    pub sealed: bool,
    pub poisoned: Option<String>,
}

pub struct EvidenceWriter {
    layout: BundleLayout,
    opts: StartOpts,
    /// The origin of monotonic time for this run.
    t0: Instant,
    started_wall: Option<WallTime>,
    ids: IdAllocator,
    state: Mutex<WriterState>,
}

impl EvidenceWriter {
    /// Create a bundle and record that the run has begun.
    ///
    /// The events file is created exclusively: pointing two runs at one directory is a mistake
    /// that would interleave two streams into something neither reader nor human can untangle,
    /// so it fails here rather than producing plausible nonsense.
    pub fn start(root: impl AsRef<Path>, opts: StartOpts) -> SinkResult<EvidenceWriter> {
        let layout = BundleLayout::new(root.as_ref());
        layout.create_dirs()?;
        let file = OpenOptions::new().write(true).create_new(true).open(layout.events())?;

        let writer = EvidenceWriter {
            layout,
            t0: Instant::now(),
            started_wall: now_wall(),
            ids: IdAllocator::default(),
            state: Mutex::new(WriterState {
                seq: 0,
                count: 0,
                out: BufWriter::new(file),
                digest: Sha256::new(),
                since_flush: 0,
                poisoned: None,
                artifacts: Vec::new(),
                config_sha256: None,
                plan_hash: None,
                last_plan: None,
                bytes: 0,
                sealed: false,
            }),
            opts,
        };

        // A meta file exists from the first moment, saying the run is still going. A bundle
        // whose process was killed therefore says so, rather than looking merely short.
        writer.write_meta(BundleStatus::InProgress, None)?;

        let started = Event::RunStarted(RunStarted {
            scenario_id: writer.opts.scenario_id.clone(),
            seed: writer.opts.seed,
            build: writer.opts.software.clone(),
            harness_rev: writer.opts.harness_rev.clone(),
            host: writer.opts.host.clone(),
        });
        writer.emit(Origin::TestHarness, None, started)?;

        // Immediately after `RunStarted`, so a segment can say which session it belongs to from
        // the stream alone. Only when this bundle *is* a segment: a one-shot strict run has no
        // session and emits nothing here, which keeps `--evidence-dir` byte-identical.
        if let Some(id) = writer.opts.segment.clone() {
            let seg = Event::SegmentStarted(SegmentStarted {
                session_id: id.session_id,
                segment: id.segment,
                previous_run_id: id.previous_run_id,
                reason: id.reason,
            });
            writer.emit(Origin::TestHarness, None, seg)?;
        }
        Ok(writer)
    }

    pub fn layout(&self) -> &BundleLayout {
        &self.layout
    }

    pub fn run_id(&self) -> &RunId {
        &self.opts.run_id
    }

    pub fn scenario_id(&self) -> &ScenarioId {
        &self.opts.scenario_id
    }

    pub fn seed(&self) -> Seed {
        self.opts.seed
    }

    /// Nanoseconds since the run began.
    pub fn elapsed_ns(&self) -> u64 {
        self.t0.elapsed().as_nanos() as u64
    }

    /// Record what the environment could do, and note it in the trace.
    pub fn record_capabilities(&self, caps: &CapabilitySnapshot) -> SinkResult<()> {
        let bytes = serde_json::to_vec_pretty(caps)?;
        self.artifact(CAPABILITIES, &bytes)?;
        self.emit(Origin::TestHarness, None, Event::CapabilitySnapshot(caps.clone()))?;
        Ok(())
    }

    /// Record the configuration this run was driven by.
    ///
    /// The caller passes already-rendered YAML, because redaction belongs to the config types
    /// themselves — keys render as `<redacted>` wherever they are serialized, so there is no
    /// separate "remember to strip secrets" step to forget here.
    pub fn record_config(&self, yaml: &str) -> SinkResult<()> {
        let art = self.artifact(CONFIG, yaml.as_bytes())?;
        {
            let mut st = self.state.lock().expect("evidence writer mutex");
            st.config_sha256 = Some(art.sha256.clone());
        }
        self.emit(
            Origin::TestHarness,
            None,
            Event::ConfigLoaded(ConfigLoaded { path: art.path, sha256: art.sha256 }),
        )?;
        Ok(())
    }

    /// Record the scenario's policy intent and per-flow expectations.
    pub fn record_scenario(&self, json: &[u8]) -> SinkResult<()> {
        let art = self.artifact(SCENARIO, json)?;
        self.emit(
            Origin::TestHarness,
            None,
            Event::ScenarioRecorded(ScenarioRecorded { path: art.path, sha256: art.sha256 }),
        )?;
        Ok(())
    }

    /// Finish the run: record the outcome, flush, and seal the metadata.
    pub fn finish(&self, outcome: RunOutcome, converged_at_end: bool) -> SinkResult<Meta> {
        let finished = Event::RunFinished(RunFinished { outcome, converged_at_end });
        let emit_err = self.emit(Origin::TestHarness, None, finished).err();

        let meta = {
            let mut st = self.state.lock().expect("evidence writer mutex");
            let flush_err = st.out.flush().err();
            let poisoned = st
                .poisoned
                .clone()
                .or_else(|| emit_err.as_ref().map(|e| e.to_string()))
                .or_else(|| flush_err.as_ref().map(|e| e.to_string()));
            let status = match poisoned {
                Some(reason) => BundleStatus::Unverifiable { reason },
                None => BundleStatus::Complete,
            };
            let meta = self.build_meta(&st, status, now_wall());
            // Sealed. The digest in `meta.json` now describes exactly the bytes on disk, and a
            // later append would silently invalidate it — so a later append fails instead.
            st.poisoned = Some("the run has already finished".to_string());
            st.sealed = true;
            meta
        };

        let bytes = serde_json::to_vec_pretty(&meta)?;
        std::fs::write(self.layout.meta(), bytes)?;
        Ok(meta)
    }

    /// Whether this writer has already failed to record something.
    pub fn poisoned(&self) -> Option<String> {
        self.state.lock().expect("evidence writer mutex").poisoned.clone()
    }

    /// Refuse to record anything further, and seal the bundle as unverifiable.
    ///
    /// The deliberate version of what an I/O error does by accident. A test that needs to prove
    /// "a run whose evidence could not be written must never pass" has to be able to cause that
    /// failure on purpose; without this it would have to fill a disk.
    pub fn poison(&self, reason: impl Into<String>) {
        let mut st = self.state.lock().expect("evidence writer mutex");
        if st.poisoned.is_none() {
            st.poisoned = Some(reason.into());
        }
    }

    /// What this writer can honestly say about itself mid-run.
    ///
    /// Read from the writer's own counters, never from `meta.json`: that file is written once at
    /// start and describes t=0 until `finish` replaces it, so anything reading it during a run
    /// reports a bundle that no longer exists.
    pub fn stats(&self) -> WriterStats {
        let st = self.state.lock().expect("evidence writer mutex");
        WriterStats {
            run_id: self.opts.run_id.clone(),
            scenario_id: self.opts.scenario_id.clone(),
            session_id: self.opts.segment.as_ref().map(|s| s.session_id.clone()),
            segment: self.opts.segment.as_ref().map(|s| s.segment),
            started_wall: self.started_wall,
            elapsed_ns: self.elapsed_ns(),
            events: st.count,
            last_seq: st.seq.saturating_sub(1),
            artifacts: st.artifacts.len(),
            bytes: st.bytes,
            sealed: st.sealed,
            poisoned: st.poisoned.clone(),
        }
    }

    /// Whether `finish` has sealed this writer. A sealed writer is also poisoned; only this
    /// distinguishes a clean seal from a write that failed.
    pub fn sealed(&self) -> bool {
        self.state.lock().expect("evidence writer mutex").sealed
    }

    /// The most recently recorded desired state, with its generation.
    ///
    /// This is what a successor segment re-records as its baseline, so it can be verified on its
    /// own without reading the predecessor — held in memory from when the plan was really built,
    /// never read back off disk.
    pub fn last_plan(&self) -> Option<(u64, PlanRecord)> {
        self.state.lock().expect("evidence writer mutex").last_plan.clone()
    }

    fn write_meta(
        &self,
        status: BundleStatus,
        finished: Option<WallTime>,
    ) -> SinkResult<()> {
        let meta = {
            let st = self.state.lock().expect("evidence writer mutex");
            self.build_meta(&st, status, finished)
        };
        std::fs::write(self.layout.meta(), serde_json::to_vec_pretty(&meta)?)?;
        Ok(())
    }

    fn build_meta(
        &self,
        st: &WriterState,
        status: BundleStatus,
        finished: Option<WallTime>,
    ) -> Meta {
        Meta {
            schema_version: SCHEMA_VERSION,
            run_id: self.opts.run_id.clone(),
            scenario_id: self.opts.scenario_id.clone(),
            seed: self.opts.seed,
            source: self.opts.source.clone(),
            software: self.opts.software.clone(),
            harness_rev: self.opts.harness_rev.clone(),
            host: self.opts.host.clone(),
            started_wall: self.started_wall,
            finished_wall: finished,
            config_sha256: st.config_sha256.clone(),
            plan_hash: st.plan_hash.clone(),
            producer: Some(crate::bundle::PRODUCER.to_string()),
            session_id: self.opts.segment.as_ref().map(|s| s.session_id.clone()),
            segment: self.opts.segment.as_ref().map(|s| s.segment),
            events: EventsMeta {
                count: st.count,
                last_seq: st.seq.saturating_sub(1),
                sha256: ContentHash(format!("sha256:{}", hex(&st.digest.clone().finalize()))),
            },
            artifacts: st.artifacts.clone(),
            status,
        }
    }
}

impl TraceSink for EvidenceWriter {
    fn emit(
        &self,
        origin: Origin,
        desired_generation: Option<u64>,
        event: Event,
    ) -> SinkResult<u64> {
        let monotonic_ns = self.elapsed_ns();
        let wall_time = now_wall();
        let mut st = self.state.lock().expect("evidence writer mutex");
        if let Some(reason) = &st.poisoned {
            return Err(SinkError::Poisoned(reason.clone()));
        }

        let seq = st.seq;
        let flush = event.is_flush_boundary();
        let envelope = TraceEnvelope {
            schema_version: SCHEMA_VERSION,
            run_id: self.opts.run_id.clone(),
            scenario_id: self.opts.scenario_id.clone(),
            stream: self.opts.stream.clone(),
            seq,
            monotonic_ns,
            wall_time,
            desired_generation,
            source: self.opts.source.clone(),
            origin,
            event,
            extensions: Default::default(),
        };

        let mut line = match serde_json::to_vec(&envelope) {
            Ok(v) => v,
            Err(e) => {
                st.poisoned = Some(e.to_string());
                return Err(SinkError::Serialize(e));
            }
        };
        line.push(b'\n');

        if let Err(e) = st.out.write_all(&line) {
            st.poisoned = Some(e.to_string());
            return Err(SinkError::Io(e));
        }
        st.digest.update(&line);
        st.bytes += line.len() as u64;
        st.seq += 1;
        st.count += 1;
        st.since_flush += 1;

        if flush || st.since_flush >= FLUSH_EVERY {
            if let Err(e) = st.out.flush() {
                st.poisoned = Some(e.to_string());
                return Err(SinkError::Io(e));
            }
            st.since_flush = 0;
        }
        Ok(seq)
    }

    fn snapshot(&self, req: SnapshotRequest<'_>) -> SinkResult<SnapshotId> {
        let id = self.ids.snapshot();
        let record = (req.record)();
        let path = BundleLayout::snapshot_rel(id);
        let bytes = serde_json::to_vec(&record)?;
        let art = self.artifact(&path, &bytes)?;
        self.emit(
            Origin::Controller,
            None,
            Event::KernelSnapshotObserved(KernelSnapshotObserved {
                snapshot_id: id,
                pass: req.pass,
                purpose: req.purpose,
                caused_by: req.caused_by,
                path: art.path,
                sha256: art.sha256,
            }),
        )?;
        Ok(id)
    }

    fn plan(&self, generation: u64, record: &dyn Fn() -> PlanRecord) -> SinkResult<PlanRef> {
        let record = record();
        let path = BundleLayout::plan_rel(generation);
        let bytes = serde_json::to_vec(&record)?;
        let art = self.artifact(&path, &bytes)?;

        // The policy's identity excludes the generation counter, so a refresh that changes
        // nothing is visibly the same policy under a new number.
        let mut policy = record.clone();
        policy.generation = 0;
        let plan_hash = crate::hash::content_hash(&policy)?;

        {
            let mut st = self.state.lock().expect("evidence writer mutex");
            st.plan_hash.get_or_insert_with(|| plan_hash.clone());
            st.last_plan = Some((generation, record));
        }

        self.emit(
            Origin::Controller,
            Some(generation),
            Event::PlanBuilt(PlanBuilt {
                generation,
                path: art.path.clone(),
                sha256: art.sha256.clone(),
                plan_hash: plan_hash.clone(),
            }),
        )?;
        Ok(PlanRef { path: art.path, sha256: art.sha256, plan_hash })
    }

    fn artifact(&self, name: &str, bytes: &[u8]) -> SinkResult<ArtifactRef> {
        let full = self.layout.resolve(name);
        // The events file is the bundle. If it has gone, something removed the bundle under us,
        // and `create_dir_all` below would quietly rebuild a directory holding artifacts and no
        // stream — while appends kept landing in an unlinked inode and the run still looked
        // healthy. Poison instead, so the loss is visible.
        let write = if !self.layout.events().exists() {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("{} was removed while the run was recording", self.layout.events().display()),
            ))
        } else {
            full.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| std::fs::write(&full, bytes))
        };
        let mut st = self.state.lock().expect("evidence writer mutex");
        if let Err(e) = write {
            st.poisoned = Some(e.to_string());
            return Err(SinkError::Io(e));
        }
        let art = ArtifactMeta { path: name.to_string(), sha256: hash_bytes(bytes) };
        st.bytes += bytes.len() as u64;
        st.artifacts.push(art.clone());
        Ok(ArtifactRef { path: art.path, sha256: art.sha256 })
    }

    fn alloc_decision(&self) -> DecisionId {
        self.ids.decision()
    }
    fn alloc_action(&self) -> ActionId {
        self.ids.action()
    }
    fn alloc_flow(&self) -> FlowId {
        self.ids.flow()
    }
    fn alloc_mutation(&self) -> MutationId {
        self.ids.mutation()
    }
    fn alloc_fault(&self) -> FaultId {
        self.ids.fault()
    }

    fn elapsed_ns(&self) -> u64 {
        EvidenceWriter::elapsed_ns(self)
    }
}

fn now_wall() -> Option<WallTime> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| WallTime { unix_secs: d.as_secs(), nanos: d.subsec_nanos() })
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}
