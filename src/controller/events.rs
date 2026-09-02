//! Recent controller activity, in the shape an operator reads rather than the shape a verifier
//! reads.
//!
//! Evidence answers "can this be proved afterwards". This answers "what has the controller been
//! doing, and why does the gateway look like this" — the question somebody actually has open in
//! a browser tab. The two have different audiences and different lifetimes: evidence is a
//! durable forensic record, this is a bounded in-memory ring that is gone at restart.
//!
//! # Fed from the same place, so the two cannot disagree
//!
//! The ring is a [`TraceSink`] decorator wrapping whatever the daemon is really recording into.
//! Every controller and executor event already funnels through `emit`, so the ring sees exactly
//! what the writer sees. Maintaining a second list beside the emit sites would reintroduce the
//! failure this codebase already warns about for drift and actions — two independent records of
//! one thing, free to drift apart.
//!
//! It sits *above* the writer, which is what keeps controller history working when evidence
//! recording is disabled, degraded, or failing to compress. Losing the ability to write a bundle
//! should not also cost the operator the ability to see what the controller is doing.
//!
//! # A trace event is not a controller event
//!
//! Most of the trace stream is not worth an operator's attention: snapshots, plan records,
//! artifact bookkeeping, individual kernel reads. [`to_controller_event`] keeps only what
//! explains a change — a pass, meaningful drift, an action and how it went, a phase transition,
//! an upstream going suspect — and drops the rest. The result should read like Kubernetes
//! events: short, bounded, and about causes.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use serde::Serialize;
use vpngw_evidence::control::ActorKind;
use vpngw_evidence::ids::{ActionId, DecisionId, FaultId, FlowId, MutationId, SnapshotId};
use vpngw_evidence::records::PlanRecord;
use vpngw_evidence::schema::{Event, Origin};
use vpngw_evidence::sink::{
    ArtifactRef, OperationScope, PlanRef, SinkResult, SnapshotRequest, TraceSink,
};

/// How many events to keep. Enough to cover several minutes of a busy gateway; small enough that
/// it is never the reason a daemon is using memory.
const MAX_EVENTS: usize = 512;

/// How an action turned out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Result_ {
    Started,
    Succeeded,
    Failed,
    Skipped,
    Info,
    Warning,
}

/// One thing worth telling an operator about.
#[derive(Debug, Clone, Serialize)]
pub struct ControllerEvent {
    /// Monotonic within a process, so a client can tell what it has already seen.
    pub seq: u64,
    /// Unix seconds.
    pub timestamp: u64,
    /// Which subsystem, when the event belongs to one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    /// A short machine-readable label, e.g. `action`, `drift`, `phase`.
    pub kind: &'static str,
    /// Why it happened, in words.
    pub reason: String,
    /// What was done, when there was an action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub result: Result_,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// Free text for the detail an operator wants when the summary is not enough.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A bounded ring of recent controller events.
///
/// Shape copied from `trace::dns`: a `Mutex` inside the shared struct, `&self` methods that lock
/// internally, a named cap with its eviction policy stated, and an owned `Vec` handed back
/// newest-last.
#[derive(Debug, Default)]
pub struct EventRing {
    inner: Mutex<Ring>,
}

#[derive(Debug, Default)]
struct Ring {
    seq: u64,
    events: VecDeque<ControllerEvent>,
    /// `ActionPlanned` carries the actor and what the action is; the started/completed/failed
    /// events that follow carry only the id. Remembering the planning lets a completion say
    /// which actor did what instead of printing a bare number.
    actions: HashMap<u64, (String, String)>,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl EventRing {
    pub fn new() -> EventRing {
        EventRing::default()
    }

    /// Recent events, oldest first.
    pub fn recent(&self, limit: usize) -> Vec<ControllerEvent> {
        let r = self.inner.lock().expect("event ring");
        let skip = r.events.len().saturating_sub(limit);
        r.events.iter().skip(skip).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("event ring").events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn push(&self, mut ev: ControllerEvent) {
        let mut r = self.inner.lock().expect("event ring");
        r.seq += 1;
        ev.seq = r.seq;
        if r.events.len() == MAX_EVENTS {
            r.events.pop_front();
        }
        r.events.push_back(ev);
    }

    /// Translate one trace event, keeping only what an operator can act on.
    fn observe(&self, generation: Option<u64>, event: &Event) {
        let mut r = self.inner.lock().expect("event ring");
        // Remember planned actions so later lifecycle events can name them.
        if let Event::ActionPlanned(p) = event {
            r.actions.insert(p.action_id.0, (p.actor.to_string(), format!("{:?}", p.kind)));
            if r.actions.len() > MAX_EVENTS * 2 {
                r.actions.clear(); // ids are per-bundle; a bounded map beats an exact one
            }
        }
        let known = r.actions.clone();
        drop(r);

        if let Some(ev) = to_controller_event(generation, event, &known) {
            self.push(ev);
        }
    }
}

/// The projection from evidence vocabulary into operator vocabulary.
///
/// `None` for everything an operator would scroll past. Exhaustive over the variants that matter
/// and explicitly silent about the rest, so adding a trace event does not silently start
/// flooding the System tab.
fn to_controller_event(
    generation: Option<u64>,
    event: &Event,
    actions: &HashMap<u64, (String, String)>,
) -> Option<ControllerEvent> {
    let base = |kind: &'static str, actor: Option<String>, reason: String, result: Result_| {
        ControllerEvent {
            seq: 0,
            timestamp: now_secs(),
            actor,
            kind,
            reason,
            action: None,
            result,
            generation,
            detail: None,
        }
    };
    let named = |id: &ActionId| actions.get(&id.0).cloned();

    match event {
        Event::DriftDetected(d) if !d.drift.is_empty() => {
            let kinds: Vec<String> = d.drift.iter().map(|x| format!("{:?}", x.kind)).collect();
            let mut ev = base(
                "drift",
                None,
                format!("{} drift item(s) found", d.drift.len()),
                Result_::Warning,
            );
            ev.detail = Some(kinds.join(", "));
            Some(ev)
        }
        Event::ActionPlanned(p) => {
            let mut ev = base(
                "action",
                Some(p.actor.to_string()),
                "planned".into(),
                Result_::Started,
            );
            ev.action = Some(format!("{:?}", p.kind));
            Some(ev)
        }
        Event::ActionCompleted(a) => {
            let (actor, action) = named(&a.action_id).unzip();
            let mut ev = base("action", actor, "completed".into(), Result_::Succeeded);
            ev.action = action;
            Some(ev)
        }
        Event::ActionFailed(a) => {
            let (actor, action) = named(&a.action_id).unzip();
            let mut ev = base("action", actor, a.error.clone(), Result_::Failed);
            ev.action = action;
            Some(ev)
        }
        Event::ActionSkipped(a) => {
            let (actor, action) = named(&a.action_id).unzip();
            let mut ev = base(
                "action",
                actor,
                "skipped after an earlier action in the same pass failed".into(),
                Result_::Skipped,
            );
            ev.action = action;
            Some(ev)
        }
        Event::ControllerPhaseChanged(p) => {
            let result = match p.phase {
                vpngw_evidence::schema::Phase::Converged => Result_::Succeeded,
                vpngw_evidence::schema::Phase::Reconciling => Result_::Info,
                vpngw_evidence::schema::Phase::Degraded => Result_::Failed,
            };
            let mut ev = base(
                "phase",
                None,
                format!("pass {} ended {}", p.pass, p.phase),
                result,
            );
            ev.detail = Some(format!(
                "desired g{}, observed g{}",
                p.desired_generation, p.observed_generation
            ));
            Some(ev)
        }
        Event::DesiredGenerationChanged(g) => Some(base(
            "generation",
            None,
            format!("desired state changed from g{} to g{}", g.from, g.to),
            Result_::Info,
        )),
        Event::ObserveFailed(o) => {
            Some(base("observe", None, o.error.clone(), Result_::Failed))
        }
        // Deliberately not surfaced: snapshots, plan records, config and capability bookkeeping,
        // individual kernel writes, flows and faults. All are in the evidence bundle; none of
        // them is what an operator is looking for when they ask why the gateway changed.
        _ => None,
    }
}

/// A [`TraceSink`] that feeds an [`EventRing`] on the way through to another sink.
pub struct RingSink {
    inner: std::sync::Arc<dyn TraceSink>,
    ring: std::sync::Arc<EventRing>,
}

impl RingSink {
    pub fn new(
        inner: std::sync::Arc<dyn TraceSink>,
        ring: std::sync::Arc<EventRing>,
    ) -> RingSink {
        RingSink { inner, ring }
    }
}

impl TraceSink for RingSink {
    fn emit(
        &self,
        origin: Origin,
        desired_generation: Option<u64>,
        event: Event,
    ) -> SinkResult<u64> {
        // The ring first, and unconditionally. Controller history must survive recording being
        // off, degraded, or unable to write — those are evidence problems, not reasons an
        // operator should stop being able to see what the controller did.
        self.ring.observe(desired_generation, &event);
        self.inner.emit(origin, desired_generation, event)
    }

    fn snapshot(&self, req: SnapshotRequest<'_>) -> SinkResult<SnapshotId> {
        self.inner.snapshot(req)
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
    fn active(&self) -> bool {
        self.inner.active()
    }
    fn elapsed_ns(&self) -> u64 {
        self.inner.elapsed_ns()
    }
    fn operation_scope(&self) -> OperationScope {
        self.inner.operation_scope()
    }
}

/// `ActorKind` renders as the lowercase subsystem name the UI groups by.
pub fn actor_name(a: ActorKind) -> String {
    a.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpngw_evidence::schema::{ControllerPhaseChanged, Phase};

    fn phase_event(pass: u64) -> Event {
        Event::ControllerPhaseChanged(ControllerPhaseChanged {
            pass,
            phase: Phase::Converged,
            desired_generation: 1,
            observed_generation: 1,
            residual_drift: Vec::new(),
            failed: Vec::new(),
            skipped: Vec::new(),
            after_snapshot: None,
        })
    }

    #[test]
    fn the_ring_is_bounded_and_drops_oldest() {
        let ring = EventRing::new();
        for pass in 0..(MAX_EVENTS as u64 + 20) {
            ring.observe(Some(1), &phase_event(pass));
        }
        assert_eq!(ring.len(), MAX_EVENTS);
        let all = ring.recent(MAX_EVENTS);
        assert!(all[0].reason.contains("pass 20"), "oldest evicted first: {}", all[0].reason);
        assert!(all.last().expect("last").reason.contains(&format!("pass {}", MAX_EVENTS + 19)));
    }

    #[test]
    fn sequence_numbers_are_stable_and_monotonic() {
        let ring = EventRing::new();
        for pass in 0..5 {
            ring.observe(Some(1), &phase_event(pass));
        }
        let seqs: Vec<u64> = ring.recent(10).iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4, 5]);
    }

    /// The ring is a summary, not a mirror. A bundle records far more than an operator wants to
    /// read, and forwarding all of it would bury the events that explain a change.
    #[test]
    fn bookkeeping_events_are_not_operator_events() {
        let ring = EventRing::new();
        ring.observe(
            Some(1),
            &Event::ConfigLoaded(vpngw_evidence::schema::ConfigLoaded {
                path: "c".into(),
                sha256: vpngw_evidence::hash::ContentHash("x".into()),
            }),
        );
        assert!(ring.is_empty(), "config bookkeeping is not controller history");

        ring.observe(Some(1), &phase_event(1));
        assert_eq!(ring.len(), 1, "a phase change is");
    }
}
