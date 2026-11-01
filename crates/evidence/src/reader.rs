//! Loading a bundle, strictly.
//!
//! The reader's job is to decide whether a bundle is *evidence* at all, before anyone asks what
//! it proves. It answers one question — "is this a complete, self-consistent, internally
//! well-formed record of one run?" — and any answer other than yes stops the pipeline with
//! [`EvidenceError`], which the verifier reports as `InvalidEvidence`.
//!
//! That separation is what keeps a corrupt bundle from accidentally passing. A truncated stream
//! has fewer violations in it than a complete one; a bundle whose snapshots do not match their
//! hashes could be made to say anything. Neither may be graded on the merits.
//!
//! # What is malformed, and what is merely wrong
//!
//! The line matters, because the negative tests depend on it. Malformed means the record cannot
//! be trusted as a record: a sequence gap, a dangling id, a completed action that never started,
//! a hash that does not match. *Wrong* means the record is trustworthy and describes a system
//! misbehaving: a mutation outside its action's window, a generation published while drift
//! remains, a packet on the wrong egress. The reader accepts the second kind without complaint —
//! those are exactly the findings the verifier exists to make.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use crate::bundle::{BundleLayout, BundleStatus, Meta};
use crate::hash::{hash_bytes, ContentHash};
use crate::ids::{ActionId, DecisionId, DriftId, FaultId, FlowId, MutationId, SnapshotId};
use crate::records::{DriftRecord, PlanRecord, ReadbackDoc, SnapshotRecord, WgReadbackDoc};
use crate::schema::{Event, EvidenceSource, TraceEnvelope};
use crate::SUPPORTED_SCHEMAS;

/// The `ReadbackRecorded::name` that carries a [`WgReadbackDoc`].
///
/// A constant rather than a string in two places: the producer and the reader have to agree, and
/// a typo would silently mean "no independent read of the devices" rather than an error.
pub const WG_READBACK: &str = "wg-dump";

/// Why a bundle is not usable as evidence.
#[derive(Debug)]
pub enum EvidenceError {
    Io { path: String, detail: String },
    MetaMalformed { detail: String },
    /// Written by a build whose schema this one does not know. Explicit, never a silent
    /// reinterpretation of fields that may have changed meaning.
    UnsupportedSchema { found: u32, supported: Vec<u32> },
    /// The run did not finish, or recording it failed.
    Incomplete { status: BundleStatus },
    /// A line that is not a well-formed event: bad JSON, an unknown event type, or an unknown
    /// field inside a known one.
    Malformed { line: usize, detail: String },
    /// The stream does not end with a newline, so the last line may be a partial write.
    Truncated { detail: String },
    /// Sequence numbers must be dense and increasing; a gap means evidence was lost.
    SeqGap { expected: u64, found: u64, line: usize },
    TimeWentBackwards { seq: u64, previous_ns: u64, ns: u64 },
    /// A line belongs to a different run, scenario or stream than the rest.
    Inconsistent { line: usize, field: &'static str, detail: String },
    MissingRunStarted,
    MissingRunFinished,
    /// A reference to something the stream never introduced.
    DanglingReference { seq: u64, kind: &'static str, id: String },
    /// An id introduced twice. Sequential ids identify one occurrence each.
    DuplicateId { kind: &'static str, id: String, seq: u64 },
    /// A reference that resolves, but to something later in the stream than it may be.
    OutOfOrderReference { seq: u64, kind: &'static str, id: String },
    /// An action lifecycle that could not have happened: completed without starting, two
    /// outcomes for one attempt, and so on.
    ActionLifecycle { seq: u64, detail: String },
    ArtifactMissing { path: String },
    HashMismatch { path: String, expected: ContentHash, found: ContentHash },
    EventsDigestMismatch { expected: ContentHash, found: ContentHash },
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EvidenceError::Io { path, detail } => write!(f, "reading {path}: {detail}"),
            EvidenceError::MetaMalformed { detail } => write!(f, "meta.json is unusable: {detail}"),
            EvidenceError::UnsupportedSchema { found, supported } => write!(
                f,
                "evidence schema v{found} is not readable by this build (supports {supported:?})"
            ),
            EvidenceError::Incomplete { status } => {
                write!(f, "the bundle is not complete: {status:?}")
            }
            EvidenceError::Malformed { line, detail } => {
                write!(f, "events.jsonl line {line}: {detail}")
            }
            EvidenceError::Truncated { detail } => write!(f, "events.jsonl is truncated: {detail}"),
            EvidenceError::SeqGap { expected, found, line } => write!(
                f,
                "events.jsonl line {line}: sequence jumped from {expected} to {found}; \
                 evidence is missing"
            ),
            EvidenceError::TimeWentBackwards { seq, previous_ns, ns } => write!(
                f,
                "seq {seq}: monotonic time went backwards ({previous_ns} -> {ns})"
            ),
            EvidenceError::Inconsistent { line, field, detail } => {
                write!(f, "events.jsonl line {line}: inconsistent {field}: {detail}")
            }
            EvidenceError::MissingRunStarted => f.write_str("the stream does not begin with a run"),
            EvidenceError::MissingRunFinished => {
                f.write_str("the stream does not end with a finished run")
            }
            EvidenceError::DanglingReference { seq, kind, id } => {
                write!(f, "seq {seq}: refers to {kind} {id}, which the stream never introduces")
            }
            EvidenceError::DuplicateId { kind, id, seq } => {
                write!(f, "seq {seq}: {kind} {id} was introduced twice")
            }
            EvidenceError::OutOfOrderReference { seq, kind, id } => {
                write!(f, "seq {seq}: refers to {kind} {id} before it exists")
            }
            EvidenceError::ActionLifecycle { seq, detail } => {
                write!(f, "seq {seq}: impossible action lifecycle: {detail}")
            }
            EvidenceError::ArtifactMissing { path } => {
                write!(f, "the bundle references {path}, which is not there")
            }
            EvidenceError::HashMismatch { path, expected, found } => {
                write!(f, "{path} does not match its recorded digest ({expected} vs {found})")
            }
            EvidenceError::EventsDigestMismatch { expected, found } => {
                write!(f, "events.jsonl does not match its digest ({expected} vs {found})")
            }
        }
    }
}

impl std::error::Error for EvidenceError {}

/// A validated bundle, with the indexes a verifier needs.
#[derive(Debug)]
pub struct LoadedRun {
    pub meta: Meta,
    pub events: Vec<TraceEnvelope>,
    /// Observed kernel state, by id.
    pub snapshots: BTreeMap<SnapshotId, SnapshotRecord>,
    /// Desired state, by generation.
    pub plans: BTreeMap<u64, PlanRecord>,
    /// Every distinct drift seen anywhere in the run. Content-derived ids mean the same problem
    /// observed in three passes appears once here.
    pub drift: BTreeMap<DriftId, DriftRecord>,
    /// Independent kernel readbacks, by the snapshot each was taken to corroborate.
    pub readbacks: BTreeMap<SnapshotId, ReadbackDoc>,
    /// Independent reads of the WireGuard devices, likewise.
    pub wg_readbacks: BTreeMap<SnapshotId, WgReadbackDoc>,
    /// Position in `events` of the event that introduced each id.
    pub snapshot_at: BTreeMap<SnapshotId, usize>,
    pub decision_at: BTreeMap<DecisionId, usize>,
    pub action_at: BTreeMap<ActionId, usize>,
    pub flow_at: BTreeMap<FlowId, usize>,
    pub fault_at: BTreeMap<FaultId, usize>,
    /// Position of each recorded kernel write.
    ///
    /// Indexed for the same reason as every other id: a mutation id names one write. Two lines
    /// sharing one is either a replay or a forgery, and a verifier that counted the same write
    /// twice would let a duplicated `KernelWrite` stand in for one that never happened.
    pub mutation_at: BTreeMap<MutationId, usize>,
    /// The recorded configuration, digest-checked, if the run recorded one. The authority a
    /// steered answer is judged against: the operator's own words, not the daemon's derivation.
    pub config_yaml: Option<String>,
}

impl LoadedRun {
    /// Load and validate a bundle.
    pub fn load(root: impl AsRef<Path>) -> Result<LoadedRun, EvidenceError> {
        let layout = BundleLayout::new(root.as_ref());
        let meta = read_meta(&layout)?;

        if !SUPPORTED_SCHEMAS.contains(&meta.schema_version) {
            return Err(EvidenceError::UnsupportedSchema {
                found: meta.schema_version,
                supported: SUPPORTED_SCHEMAS.to_vec(),
            });
        }
        if meta.status != BundleStatus::Complete {
            return Err(EvidenceError::Incomplete { status: meta.status.clone() });
        }

        let raw = read_file(&layout.events())?;
        let digest = hash_bytes(&raw);
        if digest != meta.events.sha256 {
            return Err(EvidenceError::EventsDigestMismatch {
                expected: meta.events.sha256.clone(),
                found: digest,
            });
        }
        if !raw.is_empty() && !raw.ends_with(b"\n") {
            return Err(EvidenceError::Truncated {
                detail: "the final line has no newline, so it may be a partial write".into(),
            });
        }

        let events = parse_events(&raw, &meta)?;
        check_bookends(&events)?;

        let mut run = LoadedRun {
            meta,
            events,
            snapshots: BTreeMap::new(),
            plans: BTreeMap::new(),
            drift: BTreeMap::new(),
            readbacks: BTreeMap::new(),
            wg_readbacks: BTreeMap::new(),
            snapshot_at: BTreeMap::new(),
            decision_at: BTreeMap::new(),
            action_at: BTreeMap::new(),
            flow_at: BTreeMap::new(),
            fault_at: BTreeMap::new(),
            mutation_at: BTreeMap::new(),
            config_yaml: None,
        };
        run.index_identities()?;
        run.check_references()?;
        run.check_action_lifecycles()?;
        run.load_artifacts(&layout)?;
        Ok(run)
    }

    /// Where in the stream an event sits, by sequence number.
    pub fn seq_of(&self, index: usize) -> u64 {
        self.events[index].seq
    }

    /// The provenance of the whole run.
    pub fn source(&self) -> &EvidenceSource {
        &self.meta.source
    }

    /// Introduce every id exactly once, and collect the drift vocabulary.
    fn index_identities(&mut self) -> Result<(), EvidenceError> {
        for (i, env) in self.events.iter().enumerate() {
            match &env.event {
                Event::KernelSnapshotObserved(e) => {
                    insert_unique(&mut self.snapshot_at, e.snapshot_id, i, "snapshot", env.seq)?;
                }
                Event::DecisionComputed(e) => {
                    insert_unique(&mut self.decision_at, e.decision_id, i, "decision", env.seq)?;
                }
                Event::ActionPlanned(e) => {
                    insert_unique(&mut self.action_at, e.action_id, i, "action", env.seq)?;
                }
                Event::FlowInjected(e) => {
                    insert_unique(&mut self.flow_at, e.flow_id, i, "flow", env.seq)?;
                }
                Event::FaultInjected(e) => {
                    insert_unique(&mut self.fault_at, e.fault_id, i, "fault", env.seq)?;
                }
                Event::KernelWrite(e) => {
                    insert_unique(&mut self.mutation_at, e.mutation_id, i, "mutation", env.seq)?;
                }
                Event::DriftDetected(e) => {
                    for d in &e.drift {
                        // Deliberately not unique: a content-derived id names a problem, and the
                        // same problem legitimately reappears in later observations.
                        self.drift.entry(d.id.clone()).or_insert_with(|| d.clone());
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Every referenced id must exist, and — with one deliberate exception — must already exist.
    fn check_references(&self) -> Result<(), EvidenceError> {
        for (i, env) in self.events.iter().enumerate() {
            for r in references(&env.event) {
                let (kind, id, introduced) = match &r.what {
                    Ref::Snapshot(id) => ("snapshot", id.to_string(), self.snapshot_at.get(id).copied()),
                    Ref::Decision(id) => ("decision", id.to_string(), self.decision_at.get(id).copied()),
                    Ref::Action(id) => ("action", id.to_string(), self.action_at.get(id).copied()),
                    Ref::Flow(id) => ("flow", id.to_string(), self.flow_at.get(id).copied()),
                    Ref::Fault(id) => ("fault", id.to_string(), self.fault_at.get(id).copied()),
                    Ref::Drift(id) => (
                        "drift",
                        id.to_string(),
                        self.drift.contains_key(id).then_some(0usize),
                    ),
                };
                let Some(at) = introduced else {
                    return Err(EvidenceError::DanglingReference { seq: env.seq, kind, id });
                };
                // Drift is content-addressed, so "already introduced" is checked by presence in
                // the run's vocabulary rather than by position.
                if r.must_precede && !matches!(r.what, Ref::Drift(_)) && at > i {
                    return Err(EvidenceError::OutOfOrderReference { seq: env.seq, kind, id });
                }
            }
        }
        Ok(())
    }

    /// An action's history must be a story that could have happened.
    fn check_action_lifecycles(&self) -> Result<(), EvidenceError> {
        let mut started: BTreeSet<(ActionId, u32)> = BTreeSet::new();
        let mut finished: BTreeSet<(ActionId, u32)> = BTreeSet::new();
        let mut terminal: BTreeSet<ActionId> = BTreeSet::new();

        for env in &self.events {
            match &env.event {
                Event::ActionStarted(e) => {
                    if !started.insert((e.action_id, e.attempt)) {
                        return Err(EvidenceError::ActionLifecycle {
                            seq: env.seq,
                            detail: format!("{} attempt {} started twice", e.action_id, e.attempt),
                        });
                    }
                }
                Event::ActionCompleted(e) => {
                    check_terminal(env.seq, e.action_id, e.attempt, &started, &mut finished)?;
                    terminal.insert(e.action_id);
                }
                Event::ActionFailed(e) => {
                    check_terminal(env.seq, e.action_id, e.attempt, &started, &mut finished)?;
                    terminal.insert(e.action_id);
                }
                Event::ActionSkipped(e) => {
                    // Skipped means never attempted. Having also started is a contradiction.
                    if started.iter().any(|(a, _)| *a == e.action_id) {
                        return Err(EvidenceError::ActionLifecycle {
                            seq: env.seq,
                            detail: format!("{} was skipped after starting", e.action_id),
                        });
                    }
                    if !terminal.insert(e.action_id) {
                        return Err(EvidenceError::ActionLifecycle {
                            seq: env.seq,
                            detail: format!("{} already had an outcome", e.action_id),
                        });
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Read every file the stream points at, and check it is the file that was recorded.
    fn load_artifacts(&mut self, layout: &BundleLayout) -> Result<(), EvidenceError> {
        for i in 0..self.events.len() {
            match self.events[i].event.clone() {
                Event::KernelSnapshotObserved(e) => {
                    let bytes = read_checked(layout, &e.path, &e.sha256)?;
                    let record: SnapshotRecord = parse_artifact(&e.path, &bytes)?;
                    self.snapshots.insert(e.snapshot_id, record);
                }
                Event::PlanBuilt(e) => {
                    let bytes = read_checked(layout, &e.path, &e.sha256)?;
                    let record: PlanRecord = parse_artifact(&e.path, &bytes)?;
                    self.plans.insert(e.generation, record);
                }
                Event::ConfigLoaded(e) => {
                    let bytes = read_checked(layout, &e.path, &e.sha256)?;
                    self.config_yaml = String::from_utf8(bytes).ok();
                }
                Event::ScenarioRecorded(e) => {
                    read_checked(layout, &e.path, &e.sha256)?;
                }
                Event::ReadbackRecorded(e) => {
                    let bytes = read_checked(layout, &e.path, &e.sha256)?;
                    // A readback in a shape this build understands becomes evidence the
                    // controller's account can be checked against; anything else is kept as a
                    // hashed artifact and left for a human. Which shape is decided by the
                    // readback's own `name` rather than by trying each in turn — a document
                    // that half-parses as the wrong type would otherwise be compared against
                    // the wrong half of a snapshot.
                    let Some(snapshot) = e.corroborates else { continue };
                    match e.name.as_str() {
                        WG_READBACK => {
                            if let Ok(doc) = serde_json::from_slice::<WgReadbackDoc>(&bytes) {
                                self.wg_readbacks.insert(snapshot, doc);
                            }
                        }
                        _ => {
                            if let Ok(doc) = serde_json::from_slice::<ReadbackDoc>(&bytes) {
                                self.readbacks.insert(snapshot, doc);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        // Anything meta.json vouches for must also still be what it says it is.
        for art in &self.meta.artifacts {
            read_checked(layout, &art.path, &art.sha256)?;
        }
        Ok(())
    }
}

fn check_terminal(
    seq: u64,
    action: ActionId,
    attempt: u32,
    started: &BTreeSet<(ActionId, u32)>,
    finished: &mut BTreeSet<(ActionId, u32)>,
) -> Result<(), EvidenceError> {
    if !started.contains(&(action, attempt)) {
        return Err(EvidenceError::ActionLifecycle {
            seq,
            detail: format!("{action} attempt {attempt} finished without starting"),
        });
    }
    if !finished.insert((action, attempt)) {
        return Err(EvidenceError::ActionLifecycle {
            seq,
            detail: format!("{action} attempt {attempt} finished twice"),
        });
    }
    Ok(())
}

fn insert_unique<K: Ord + fmt::Display + Copy>(
    map: &mut BTreeMap<K, usize>,
    key: K,
    index: usize,
    kind: &'static str,
    seq: u64,
) -> Result<(), EvidenceError> {
    if map.insert(key, index).is_some() {
        return Err(EvidenceError::DuplicateId { kind, id: key.to_string(), seq });
    }
    Ok(())
}

/// One id an event refers to.
struct Reference {
    what: Ref,
    /// Whether the referent must already exist at this point in the stream.
    must_precede: bool,
}

enum Ref {
    Snapshot(SnapshotId),
    Decision(DecisionId),
    Action(ActionId),
    Flow(FlowId),
    Fault(FaultId),
    Drift(DriftId),
}

fn r(what: Ref) -> Reference {
    Reference { what, must_precede: true }
}

/// Every id an event points at.
///
/// `DecisionComputed::actions` is the single forward reference in the schema: a decision names
/// the actions it selected, and those actions are introduced by the `ActionPlanned` events that
/// follow it. The ordering is the causality — the decision is what produced them.
fn references(ev: &Event) -> Vec<Reference> {
    match ev {
        Event::KernelSnapshotObserved(e) => {
            e.caused_by.map(|d| r(Ref::Decision(d))).into_iter().collect()
        }
        Event::DriftDetected(e) => vec![r(Ref::Snapshot(e.snapshot_id))],
        Event::ReadbackRecorded(e) => {
            e.corroborates.map(|s| r(Ref::Snapshot(s))).into_iter().collect()
        }
        Event::DecisionComputed(e) => {
            let mut out = vec![r(Ref::Snapshot(e.observed_snapshot))];
            for reason in &e.reasons {
                if let crate::control::DecisionReason::Drift { drift } = reason {
                    out.push(r(Ref::Drift(drift.clone())));
                }
            }
            out.extend(e.actions.iter().map(|a| Reference {
                what: Ref::Action(*a),
                must_precede: false,
            }));
            out
        }
        Event::ActionPlanned(e) => {
            let mut out = vec![r(Ref::Decision(e.decision_id))];
            out.extend(e.justification.drift_ids().iter().map(|d| r(Ref::Drift(d.clone()))));
            out
        }
        Event::ActionStarted(e) => vec![r(Ref::Action(e.action_id))],
        Event::ActionCompleted(e) => vec![r(Ref::Action(e.action_id))],
        Event::ActionFailed(e) => vec![r(Ref::Action(e.action_id))],
        Event::ActionSkipped(e) => {
            vec![r(Ref::Action(e.action_id)), r(Ref::Action(e.because))]
        }
        Event::KernelWrite(e) => match &e.scope {
            crate::control::MutationScope::Action { action } => vec![r(Ref::Action(*action))],
            _ => Vec::new(),
        },
        Event::ControllerPhaseChanged(e) => {
            let mut out: Vec<Reference> = Vec::new();
            out.extend(e.residual_drift.iter().map(|d| r(Ref::Drift(d.clone()))));
            out.extend(e.failed.iter().map(|a| r(Ref::Action(*a))));
            out.extend(e.skipped.iter().map(|a| r(Ref::Action(*a))));
            out.extend(e.after_snapshot.map(|s| r(Ref::Snapshot(s))));
            out
        }
        Event::FlowDecision(e) => vec![r(Ref::Flow(e.flow_id))],
        Event::PacketObserved(e) => e.flow_id.map(|f| r(Ref::Flow(f))).into_iter().collect(),
        Event::DropObserved(e) => vec![r(Ref::Flow(e.flow_id))],
        Event::FlowTimedOut(e) => vec![r(Ref::Flow(e.flow_id))],
        Event::FaultRecovered(e) => vec![r(Ref::Fault(e.fault_id))],
        Event::FlowInjected(e) => match &e.authorized {
            crate::dataplane::AuthorizedEgress::Pinned { of } => vec![r(Ref::Flow(*of))],
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn read_meta(layout: &BundleLayout) -> Result<Meta, EvidenceError> {
    let bytes = read_file(&layout.meta())?;
    serde_json::from_slice(&bytes)
        .map_err(|e| EvidenceError::MetaMalformed { detail: e.to_string() })
}

fn read_file(path: &Path) -> Result<Vec<u8>, EvidenceError> {
    std::fs::read(path).map_err(|e| EvidenceError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })
}

fn read_checked(
    layout: &BundleLayout,
    rel: &str,
    expected: &ContentHash,
) -> Result<Vec<u8>, EvidenceError> {
    let path = layout.resolve(rel);
    if !path.exists() {
        return Err(EvidenceError::ArtifactMissing { path: rel.to_string() });
    }
    let bytes = read_file(&path)?;
    let found = hash_bytes(&bytes);
    if &found != expected {
        return Err(EvidenceError::HashMismatch {
            path: rel.to_string(),
            expected: expected.clone(),
            found,
        });
    }
    Ok(bytes)
}

fn parse_artifact<T: serde::de::DeserializeOwned>(
    path: &str,
    bytes: &[u8],
) -> Result<T, EvidenceError> {
    serde_json::from_slice(bytes).map_err(|e| EvidenceError::Io {
        path: path.to_string(),
        detail: format!("not a valid record: {e}"),
    })
}

fn parse_events(raw: &[u8], meta: &Meta) -> Result<Vec<TraceEnvelope>, EvidenceError> {
    let text = std::str::from_utf8(raw)
        .map_err(|e| EvidenceError::Malformed { line: 0, detail: e.to_string() })?;

    let mut out: Vec<TraceEnvelope> = Vec::new();
    let mut previous_ns = 0u64;
    for (n, line) in text.lines().enumerate() {
        let lineno = n + 1;
        if line.trim().is_empty() {
            return Err(EvidenceError::Malformed {
                line: lineno,
                detail: "blank line in an append-only stream".into(),
            });
        }
        let env: TraceEnvelope = serde_json::from_str(line)
            .map_err(|e| EvidenceError::Malformed { line: lineno, detail: e.to_string() })?;

        if env.schema_version != meta.schema_version {
            return Err(EvidenceError::UnsupportedSchema {
                found: env.schema_version,
                supported: SUPPORTED_SCHEMAS.to_vec(),
            });
        }
        check_same(lineno, "run_id", &env.run_id, &meta.run_id)?;
        check_same(lineno, "scenario_id", &env.scenario_id, &meta.scenario_id)?;
        check_same(lineno, "source", &env.source, &meta.source)?;
        if let Some(first) = out.first() {
            check_same(lineno, "stream", &env.stream, &first.stream)?;
        }

        let expected = n as u64;
        if env.seq != expected {
            return Err(EvidenceError::SeqGap { expected, found: env.seq, line: lineno });
        }
        if env.monotonic_ns < previous_ns {
            return Err(EvidenceError::TimeWentBackwards {
                seq: env.seq,
                previous_ns,
                ns: env.monotonic_ns,
            });
        }
        previous_ns = env.monotonic_ns;
        out.push(env);
    }
    Ok(out)
}

fn check_same<T: PartialEq + fmt::Debug>(
    line: usize,
    field: &'static str,
    found: &T,
    want: &T,
) -> Result<(), EvidenceError> {
    if found != want {
        return Err(EvidenceError::Inconsistent {
            line,
            field,
            detail: format!("{found:?} does not match {want:?}"),
        });
    }
    Ok(())
}

fn check_bookends(events: &[TraceEnvelope]) -> Result<(), EvidenceError> {
    match events.first().map(|e| &e.event) {
        Some(Event::RunStarted(_)) => {}
        _ => return Err(EvidenceError::MissingRunStarted),
    }
    match events.last().map(|e| &e.event) {
        Some(Event::RunFinished(_)) => {}
        _ => return Err(EvidenceError::MissingRunFinished),
    }
    Ok(())
}
