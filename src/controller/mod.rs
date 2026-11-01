//! The controller: desired state in, converged kernel out.
//!
//! One loop drives everything. It holds the desired state ([`PolicyPlan`]), observes the
//! kernel through the actors, diffs the two, orders the resulting actions, performs them, and
//! publishes what it found. Startup, drift repair, a peer being added and a rule-set refresh
//! are all the same code path — the only difference is what woke the loop up.
//!
//! ```text
//! Config + peers  ──►  PolicyPlan  (desired, generation N)
//!                          │
//! Kernel  ──► actors ──► KernelSnapshot  (observed)
//!                          │
//!                    diff(desired, observed)  ──►  Vec<Action>
//!                          │
//!                    ordered, performed by actors ──► Kernel
//!                          │
//!                    ControllerStatus ──► /api/health, /api/controller, logs
//! ```
//!
//! **Generations** separate two things that used to be conflated: *the configuration was
//! accepted* (`desired_generation` moved) and *the kernel actually looks like that*
//! (`observed_generation` caught up). Only a pass that ends with an empty diff advances the
//! observed generation, so "converged" is a verified claim rather than an assumption.
//!
//! **Fail-closed during convergence.** Actions are applied firewall → routing → upstream →
//! device, always. A partially-converged gateway therefore has its kill-switch before it has
//! anything that can forward, so temporary drift costs availability, never confidentiality.
//! Startup uses this same ordering because startup is just the first pass.
//!
//! **Events, not just a timer.** The 60-second tick is the eventual-consistency safety net.
//! Anything that knows the state changed — a peer mutation, a rule-set refresh, the liveness
//! watcher — sends an [`Event`] and the pass happens immediately.

pub mod diff;
pub mod events;
pub mod executor;
pub mod state;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};

use vpngw_evidence::control::{DecisionReason, Justification, NoActionReason, Trigger};
use vpngw_evidence::ids::{DriftId, SnapshotId, StableIdentity};
use vpngw_evidence::records::DriftRecord;
// Aliased: this module already has an `Event` — the controller's own wake-up reasons — and the
// two are unrelated vocabularies that would be confusing to conflate.
use vpngw_evidence::schema::{
    ControllerPhaseChanged, DesiredGenerationChanged, DriftDetected, Event as TraceEvent,
    ObserveFailed, Origin, SnapshotPurpose,
};
use vpngw_evidence::sink::{NoopSink, SnapshotRequest, TraceSink};

use crate::actors::Kernel;
use crate::controller::executor::{Executor, Proposal};
use crate::net::authority::MutationAuthority;
use crate::verify::convert;
use crate::controller::diff::{diff, Action};
use crate::controller::state::{
    ControllerStatus, Drift, KernelSnapshot, Phase, Planes, UpstreamHealth,
};
use crate::net::plan::PolicyPlan;

/// The periodic safety net. Events cover everything the daemon knows about; this catches what
/// it doesn't — an operator flushing `nft`, a link deleted out from under it.
pub const RESYNC_INTERVAL: Duration = Duration::from_secs(60);

/// A tunnel must look dead this many consecutive passes before it is re-dialled.
///
/// A suspect pass is already strong evidence — traffic offered, nothing back, and a handshake
/// past WireGuard's own 180 s reject threshold — so the second look exists to rule out a blip,
/// not to accumulate certainty. It was three passes on the 60 s tick, and both production
/// outages (Oct 10 and Oct 12) were re-dialled at handshake ages of 318 s and 305 s: three
/// minutes of every default-egress flow dropped by the kill-switch after the tunnel was
/// provably dead.
pub const SUSPECT_PASSES: u32 = 2;

/// How soon to look again once a pass found an upstream suspect, instead of waiting out
/// [`RESYNC_INTERVAL`]. With [`SUSPECT_PASSES`] at two, the worst case from the first suspect
/// observation to the re-dial is this long.
pub const SUSPECT_RECHECK: Duration = Duration::from_secs(15);

/// A handshake older than this, *combined with* outbound traffic and no inbound, suggests the
/// tunnel is not passing traffic. On its own it means nothing: an idle tunnel rekeys only when
/// there is something to carry.
pub const HANDSHAKE_STALE: Duration = Duration::from_secs(180);

/// Something happened that may have changed desired or observed state.
#[derive(Debug)]
pub enum Event {
    /// New desired state (startup, a rule-set refresh, a config-derived change).
    PlanChanged(Box<PolicyPlan>),
    /// The peer store changed; rebuild the device half of the plan.
    PeersChanged,
    /// The periodic safety-net tick.
    Periodic,
    /// Asked for explicitly. Used by scenarios that need one pass to happen at a known point,
    /// rather than waiting out a timer that would make a test depend on wall time.
    Manual,
}

/// Handle used by the rest of the daemon to nudge the controller and read its status.
#[derive(Clone)]
pub struct Handle {
    events: mpsc::Sender<Event>,
    status: watch::Receiver<ControllerStatus>,
    /// Teardown runs after the event loop is gone, so it needs its own way in.
    teardown: Arc<TeardownFn>,
}

/// Erased `kernel.teardown(&plan)`, captured at start-up.
type TeardownFn = dyn Fn() -> futures::future::BoxFuture<'static, Result<()>> + Send + Sync;

impl Handle {
    /// Nudge the controller. Never blocks: a full queue already means a pass is imminent.
    pub fn notify(&self, ev: Event) {
        if let Err(e) = self.events.try_send(ev) {
            match e {
                mpsc::error::TrySendError::Full(_) => {} // a pass is already queued
                mpsc::error::TrySendError::Closed(_) => warn!("controller has stopped"),
            }
        }
    }

    /// The controller's last published status — or `Phase::Stopped`, if there is no longer a
    /// controller to publish one.
    ///
    /// The event receiver lives in the run task and nowhere else, so a closed channel means the
    /// loop has exited. The watch channel cannot say this itself: its sender died with the task,
    /// leaving `borrow()` returning the last healthy status forever, which is how a panicked
    /// controller kept `/api/health` at 200 and the container HEALTHCHECK green.
    pub fn status(&self) -> ControllerStatus {
        let mut status = self.status.borrow().clone();
        if self.events.is_closed() {
            status.phase = Phase::Stopped;
        }
        status
    }

    /// Run exactly one pass and return the status it published.
    ///
    /// For step-driven scenarios: a pass happens because the step said so, at a known point,
    /// with no sleeping and no dependence on the resync timer. Every pass ends in exactly one
    /// `publish`, so one status change is one pass — which is what makes this a step rather than
    /// a poll.
    pub async fn tick(&self, timeout: Duration) -> Result<ControllerStatus> {
        let mut rx = self.status.clone();
        rx.borrow_and_update();
        self.notify(Event::Manual);
        match tokio::time::timeout(timeout, rx.changed()).await {
            Ok(Ok(())) => Ok(rx.borrow().clone()),
            Ok(Err(_)) => anyhow::bail!("the controller has stopped"),
            Err(_) => anyhow::bail!("no pass completed within {timeout:?}"),
        }
    }

    /// Remove everything the daemon installed, in the order that never opens a leak: the
    /// device first, so nothing can enter while the kill-switch and policy rules come down.
    pub async fn teardown(&self) -> Result<()> {
        (self.teardown)().await
    }

    /// Wait for the controller to converge on at least `generation`, up to `timeout`.
    ///
    /// Used by API mutations so the response can honestly say whether the change reached the
    /// kernel, instead of reporting success the moment the database row was written.
    ///
    /// Three outcomes, and the third used not to exist: converged, the deadline passed, or
    /// there is no controller left to converge. A closed watch channel makes `changed()` return
    /// immediately and forever, and only an *elapsed* timeout was treated as a reason to stop —
    /// so once the event loop was gone this spun a runtime worker at full tilt and never
    /// answered, taking the request that called it with it. It cannot converge without a
    /// controller, so say so.
    pub async fn wait_converged(&self, generation: u64, timeout: Duration) -> bool {
        let mut rx = self.status.clone();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            {
                let s = rx.borrow_and_update();
                if s.observed_generation >= generation && s.phase == Phase::Converged {
                    return true;
                }
            }
            match tokio::time::timeout_at(deadline, rx.changed()).await {
                Ok(Ok(())) => {}            // a new status; look again
                Ok(Err(_)) => return false, // the controller is gone
                Err(_) => return false,     // the deadline passed
            }
        }
    }
}

/// How a fresh plan is produced when the peer store changes.
///
/// The controller owns the desired state, so it must be able to rebuild it; but it must not
/// know about `Config` or the store. This closure is the seam.
///
/// **It may block, and the controller always calls it on a blocking thread.** The daemon's
/// builder reads a rusqlite store behind a `tokio::sync::Mutex`, so it is synchronous work by
/// nature; called inline from the event loop it did what `blocking_lock` inside a runtime
/// always does — panicked, killing the loop for the life of the process while `/api/health`
/// went on serving the last status the dead task published. The contract is therefore stated
/// here and honoured at the one call site: a builder is free to block, and free to panic
/// without taking reconciliation down with it.
pub type PlanBuilder = Arc<dyn Fn(u64) -> Result<PolicyPlan> + Send + Sync>;

struct Ctrl<K: Kernel> {
    kernel: Arc<K>,
    plan: PolicyPlan,
    build_plan: PlanBuilder,
    status_tx: watch::Sender<ControllerStatus>,
    /// Per-upstream liveness evidence, keyed by name.
    liveness: HashMap<String, Window>,
    /// How many consecutive passes have ended with drift still present.
    stuck_passes: u32,
    /// Where evidence goes. `NoopSink` in production; an `EvidenceWriter` when recording.
    trace: Arc<dyn TraceSink>,
    executor: Executor,
    /// Counts reconcile passes, so every event can say which one it belongs to.
    pass_no: u64,
    /// When the pass currently running began, so its duration can be published.
    pass_started: Option<Instant>,
    last_pass_ms: Option<u64>,
    last_pass_at: Option<u64>,
    last_converged_at: Option<u64>,
    /// What prompted the next pass.
    next_trigger: Trigger,
}

/// Rolling evidence for one upstream's liveness.
#[derive(Default, Clone)]
struct Window {
    last_tx: u64,
    last_rx: u64,
    suspect_passes: u32,
    seeded: bool,
}

impl Window {
    /// Fold one observation in; `true` when the upstream should be re-dialled now.
    ///
    /// A pass is *suspect* only when we sent bytes, received none, and the handshake is stale.
    /// All three together mean traffic was offered and nothing came back. A tunnel with no
    /// outbound traffic is idle, not broken, however old its handshake — which is why handshake
    /// age alone never triggers anything here.
    fn observe(&mut self, present: bool, tx: u64, rx: u64, handshake_age: Option<Duration>) -> bool {
        let d_tx = tx.saturating_sub(self.last_tx);
        let d_rx = rx.saturating_sub(self.last_rx);
        let stale = handshake_age.is_none_or(|a| a > HANDSHAKE_STALE);

        // The first observation has no previous counters to compare against.
        let suspect = self.seeded && present && d_tx > 0 && d_rx == 0 && stale;

        self.last_tx = tx;
        self.last_rx = rx;
        self.seeded = true;
        self.suspect_passes = if suspect { self.suspect_passes + 1 } else { 0 };

        if self.suspect_passes >= SUSPECT_PASSES {
            self.suspect_passes = 0; // re-arm; don't re-dial every pass
            return true;
        }
        false
    }
}

/// Start the controller and run the first pass to convergence.
///
/// Returns once the initial desired state is in the kernel, so the caller can treat a failure
/// here as a fatal startup error — the same fail-fast contract the sequential startup had.
pub async fn start<K: Kernel>(
    kernel: Arc<K>,
    plan: PolicyPlan,
    build_plan: PlanBuilder,
) -> Result<Handle> {
    start_traced(kernel, plan, build_plan, Arc::new(NoopSink)).await
}

/// As [`start`], recording everything the controller wants, sees, decides and does.
///
/// The daemon takes exactly the same path either way — the sink is the only difference, and a
/// no-op sink discards. A reconcile that behaved differently when it was being watched would
/// be a reconcile the evidence could not vouch for.
pub async fn start_traced<K: Kernel>(
    kernel: Arc<K>,
    plan: PolicyPlan,
    build_plan: PlanBuilder,
    trace: Arc<dyn TraceSink>,
) -> Result<Handle> {
    let (events_tx, events_rx) = mpsc::channel(32);
    let (status_tx, status_rx) = watch::channel(ControllerStatus::initial());

    // The desired state is on the record before anything is done about it.
    trace.plan(plan.generation, &|| convert::plan(&plan))?;

    let mut ctrl = Ctrl {
        kernel,
        plan,
        build_plan,
        status_tx,
        liveness: HashMap::new(),
        stuck_passes: 0,
        executor: Executor::new(trace.clone()),
        trace,
        pass_no: 0,
        pass_started: None,
        last_pass_ms: None,
        last_pass_at: None,
        last_converged_at: None,
        next_trigger: Trigger::Startup,
    };

    // First pass, awaited: this is startup. Ordering inside the pass is what closes the
    // cold-start leak window — the kill-switch is installed before `wg0` can exist.
    ctrl.pass().await;
    let status = ctrl.status_tx.borrow().clone();
    if status.observed_generation < status.desired_generation {
        anyhow::bail!(
            "initial reconcile did not converge: {} unresolved ({:?})",
            status.drift.len(),
            status.drift
        );
    }
    info!(generation = status.desired_generation, "kernel converged on the initial policy");

    // Capture teardown before the controller moves into its task.
    let kernel = ctrl.kernel.clone();
    let plan = Arc::new(ctrl.plan.clone());
    let sink = ctrl.trace.clone();
    let teardown: Arc<TeardownFn> = Arc::new(move || {
        let (kernel, plan, sink) = (kernel.clone(), plan.clone(), sink.clone());
        Box::pin(async move {
            let auth = MutationAuthority::teardown(sink);
            kernel.teardown(&auth, &plan).await
        })
    });

    let handle = Handle { events: events_tx.clone(), status: status_rx, teardown };
    tokio::spawn(run(ctrl, events_rx, events_tx));
    Ok(handle)
}

/// The event loop: react to events, with a periodic tick as the safety net.
async fn run<K: Kernel>(
    mut ctrl: Ctrl<K>,
    mut events: mpsc::Receiver<Event>,
    self_tx: mpsc::Sender<Event>,
) {
    let mut ticker = tokio::time::interval(RESYNC_INTERVAL);
    ticker.tick().await; // fires immediately; `start` already ran a pass
    loop {
        let ev = tokio::select! {
            _ = ticker.tick() => Event::Periodic,
            ev = events.recv() => match ev {
                Some(ev) => ev,
                None => return, // every sender dropped
            },
        };

        ctrl.next_trigger = match &ev {
            Event::PlanChanged(_) => Trigger::PlanChanged,
            Event::PeersChanged => Trigger::PeersChanged,
            Event::Periodic => Trigger::Periodic,
            Event::Manual => Trigger::Manual,
        };
        match ev {
            Event::PlanChanged(p) => ctrl.set_plan(*p),
            Event::PeersChanged => {
                // Off the runtime: the builder reads the store, and blocking a worker thread
                // from inside the runtime is a panic, not a stall.
                let (build, next) = (ctrl.build_plan.clone(), ctrl.plan.generation + 1);
                match tokio::task::spawn_blocking(move || build(next)).await {
                    Ok(Ok(p)) => ctrl.set_plan(p),
                    Ok(Err(e)) => {
                        warn!(error = %e, "could not rebuild the plan after a peer change")
                    }
                    // A panicking builder costs one generation, not the controller.
                    Err(e) => {
                        warn!(error = %e, "the plan builder panicked; desired state unchanged")
                    }
                }
            }
            Event::Periodic | Event::Manual => {}
        }

        // Coalesce anything that arrived while we were deciding: one pass, not one per event.
        while let Ok(ev) = events.try_recv() {
            if let Event::PlanChanged(p) = ev {
                ctrl.next_trigger = Trigger::PlanChanged;
                ctrl.set_plan(*p);
            }
        }

        ctrl.pass().await;

        // If the pass did not converge, come back promptly rather than waiting out the full
        // resync interval — repair should not be gated on a 60-second timer.
        let follow_up = if !ctrl.status_tx.borrow().healthy_enough() {
            Some(Duration::from_secs(5))
        } else if ctrl.liveness_suspect() {
            // A converged pass can still have seen a tunnel go quiet. Waiting out the full
            // interval for the confirming look is what made outage repair take five minutes.
            Some(SUSPECT_RECHECK)
        } else {
            None
        };
        if let Some(after) = follow_up {
            let tx = self_tx.clone();
            ctrl.next_trigger = Trigger::FollowUp;
            tokio::spawn(async move {
                tokio::time::sleep(after).await;
                let _ = tx.try_send(Event::Periodic);
            });
        }
    }
}

impl<K: Kernel> Ctrl<K> {
    /// Adopt new desired state, if it actually differs.
    fn set_plan(&mut self, plan: PolicyPlan) {
        if plan.fingerprint() == self.plan.fingerprint() {
            return; // same desired state; no need to bump the generation
        }
        info!(
            from = self.plan.generation,
            to = plan.generation,
            "desired state changed"
        );
        let (from, to) = (self.plan.generation, plan.generation);
        // Record the new desired state before adopting it, so a later observation can always be
        // compared against the policy that was actually in force at the time.
        match self.trace.plan(to, &|| convert::plan(&plan)) {
            Ok(recorded) => {
                let _ = self.trace.emit(
                    Origin::Controller,
                    Some(to),
                    TraceEvent::DesiredGenerationChanged(DesiredGenerationChanged {
                        from,
                        to,
                        plan_hash: recorded.plan_hash,
                        trigger: self.next_trigger,
                    }),
                );
            }
            Err(e) => warn!(error = %e, "could not record the new desired state"),
        }
        self.plan = plan;
    }

    /// One full reconcile: observe, diff, decide, act, observe again, publish.
    async fn pass(&mut self) {
        if let Err(e) = self.reconcile().await {
            // Evidence is not optional in a recorded run. A pass whose record could not be
            // written has not been verified by anyone, so it is reported as degraded rather
            // than quietly treated as a success nobody can check.
            warn!(error = %e, "could not record this pass; the run is no longer verifiable");
            self.publish(None, Vec::new(), vec![format!("evidence: {e}")], Phase::Degraded);
        }
    }

    async fn reconcile(&mut self) -> Result<()> {
        self.pass_no += 1;
        let started = Instant::now();
        self.pass_started = Some(started);
        let pass = self.pass_no;
        let generation = self.plan.generation;
        let trigger = self.next_trigger;
        self.next_trigger = Trigger::Periodic;

        let Some((observed, before)) =
            self.observe(pass, SnapshotPurpose::PassStart, None).await?
        else {
            return Ok(());
        };

        let d = diff(&self.plan, &observed);

        // Liveness is judged from the observation, not the diff: a quiet tunnel is structurally
        // perfect, so it can never show up as drift. It is assessed here, before the decision,
        // so a re-dial is justified by a recorded reason like everything else.
        let redials = self.assess_liveness(&observed);

        let mut drift: Vec<DriftRecord> = d.drift.iter().map(convert::drift).collect();
        let mut proposals: Vec<Proposal> = Vec::new();
        for (i, action) in d.actions.iter().enumerate() {
            let ids: Vec<DriftId> =
                d.targets_of(i).map(|x| DriftId::of(&x.stable_key())).collect();
            proposals.push(Proposal {
                action: action.clone(),
                justification: Justification::Drift { drift: ids },
            });
        }
        for name in &redials {
            // The diff may already have proposed a re-dial for an upstream with no endpoint;
            // one is enough.
            if d.actions.iter().any(|a| matches!(a, Action::RedialUpstream(n) if n == name)) {
                continue;
            }
            warn!(upstream = %name, "no return traffic for several passes; re-dialing");
            // `SUSPECT_PASSES`, not the window's current value: `assess_liveness` re-arms the
            // counter to zero when it decides to re-dial, so the threshold it reached is the
            // honest number to record.
            drift.push(convert::drift(&Drift::UpstreamNotPassingTraffic {
                name: name.clone(),
                suspect_passes: SUSPECT_PASSES,
            }));
            proposals.push(Proposal {
                action: Action::RedialUpstream(name.clone()),
                justification: Justification::Liveness {
                    upstream: name.clone(),
                    suspect_passes: SUSPECT_PASSES,
                },
            });
        }

        self.trace.emit(
            Origin::Controller,
            Some(generation),
            TraceEvent::DriftDetected(DriftDetected {
                pass: Some(pass),
                snapshot_id: before,
                purpose: SnapshotPurpose::PassStart,
                drift,
            }),
        )?;

        if !d.is_empty() {
            warn!(
                actions = d.actions.len(),
                drift = ?d.drift,
                "kernel has drifted from the desired policy; repairing"
            );
        }

        let reasons = reasons_for(&proposals);
        // Nothing to do has two meanings, and they are not the same claim. Everything matched,
        // or the only differences are ones we report and deliberately never repair.
        let no_action_because = proposals.is_empty().then_some(if d.drift.is_empty() {
            NoActionReason::Converged
        } else {
            NoActionReason::OnlyInformationalDrift
        });

        let round = self.executor.decide(
            pass,
            trigger,
            generation,
            before,
            reasons,
            proposals,
            no_action_because,
            &self.plan,
        )?;
        let outcome =
            self.executor.run(self.kernel.as_ref(), &round, pass, generation, &self.plan).await?;

        // Re-observe so the published status reflects what the actions achieved, not what we
        // hoped they would. This is what makes `observed_generation` a verified claim.
        let after = self
            .observe(pass, SnapshotPurpose::PassResidual, Some(round.decision))
            .await?;

        let (residual, after_snapshot, seen) = match after {
            Some((state, id)) => {
                let residual = diff(&self.plan, &state);
                self.trace.emit(
                    Origin::Controller,
                    Some(generation),
                    TraceEvent::DriftDetected(DriftDetected {
                        pass: Some(pass),
                        snapshot_id: id,
                        purpose: SnapshotPurpose::PassResidual,
                        drift: residual.drift.iter().map(convert::drift).collect(),
                    }),
                )?;
                (residual, Some(id), Some(state))
            }
            // Observation failed after acting. We do not know what the kernel looks like, and
            // "I could not look" must never be worth the same as "I looked and it was fine" —
            // publishing convergence here would advance the observed generation on no evidence
            // at all.
            None => (diff::Diff::default(), None, None),
        };
        let observe_failed = after_snapshot.is_none();

        let phase = if !outcome.failed.is_empty() || observe_failed {
            Phase::Degraded
        } else if residual.is_empty() {
            self.stuck_passes = 0;
            Phase::Converged
        } else {
            self.stuck_passes += 1;
            // Drift that survives repeated repair is not transient: report it as degraded so
            // it shows up in health rather than looking like normal churn.
            if self.stuck_passes >= SUSPECT_PASSES {
                Phase::Degraded
            } else {
                Phase::Reconciling
            }
        };

        let mut failed = outcome.failed.clone();
        if observe_failed {
            failed.push("could not observe the kernel after acting".to_string());
        }
        let residual_ids: Vec<DriftId> =
            residual.drift.iter().map(|x| DriftId::of(&x.stable_key())).collect();

        // Timing, captured before publishing so the status a poller reads describes the pass
        // that just ended rather than the one before it.
        let now = unix_secs();
        self.last_pass_ms = Some(started.elapsed().as_millis() as u64);
        self.last_pass_at = Some(now);
        if phase == Phase::Converged {
            self.last_converged_at = Some(now);
        }
        let status = self.publish(seen.as_ref(), residual.drift, failed, phase);

        self.trace.emit(
            Origin::Controller,
            Some(generation),
            TraceEvent::ControllerPhaseChanged(ControllerPhaseChanged {
                pass,
                phase: convert::phase(phase),
                desired_generation: status.desired_generation,
                observed_generation: status.observed_generation,
                residual_drift: residual_ids,
                failed: outcome.failed_ids,
                skipped: outcome.skipped_ids,
                after_snapshot,
            }),
        )?;
        Ok(())
    }

    /// Observe the kernel and record what was seen.
    ///
    /// `Ok(None)` means observation itself failed, which is recorded and is never the same as
    /// having seen nothing wrong.
    async fn observe(
        &mut self,
        pass: u64,
        purpose: SnapshotPurpose,
        caused_by: Option<vpngw_evidence::ids::DecisionId>,
    ) -> Result<Option<(KernelSnapshot, SnapshotId)>> {
        let generation = self.plan.generation;
        match self.kernel.observe(&self.plan, purpose).await {
            Ok(state) => {
                // One clock for the whole bundle: the sink's.
                let now_ns = self.trace.elapsed_ns();
                let taken_ns = now_ns.saturating_sub(state.taken_at.elapsed().as_nanos() as u64);
                let id = self.trace.snapshot(SnapshotRequest {
                    purpose,
                    pass: Some(pass),
                    caused_by,
                    record: &|| convert::snapshot(&state, taken_ns),
                })?;
                Ok(Some((state, id)))
            }
            Err(e) => {
                warn!(error = %e, "could not observe kernel state");
                self.trace.emit(
                    Origin::Controller,
                    Some(generation),
                    TraceEvent::ObserveFailed(ObserveFailed {
                        pass: Some(pass),
                        purpose,
                        error: e.to_string(),
                    }),
                )?;
                if purpose == SnapshotPurpose::PassStart {
                    self.publish(
                        None,
                        Vec::new(),
                        vec![format!("observe failed: {e}")],
                        Phase::Degraded,
                    );
                }
                Ok(None)
            }
        }
    }

    /// Update each upstream's liveness window and return those needing a re-dial.
    /// See [`Window::observe`] for what counts as evidence.
    fn assess_liveness(&mut self, seen: &KernelSnapshot) -> Vec<String> {
        let mut redial = Vec::new();
        for up in &seen.upstreams {
            let w = self.liveness.entry(up.name.clone()).or_default();
            if w.observe(up.present, up.tx_bytes, up.rx_bytes, up.handshake_age) {
                redial.push(up.name.clone());
            }
        }
        redial
    }

    /// Whether some upstream is part-way to a re-dial, so the next look should come sooner.
    fn liveness_suspect(&self) -> bool {
        self.liveness.values().any(|w| w.suspect_passes > 0)
    }

    fn publish(
        &self,
        seen: Option<&KernelSnapshot>,
        drift: Vec<Drift>,
        failed: Vec<String>,
        phase: Phase,
    ) -> ControllerStatus {
        let desired = self.plan.generation;
        let observed = if phase == Phase::Converged { desired } else {
            self.status_tx.borrow().observed_generation
        };

        let upstreams: Vec<UpstreamHealth> = self
            .plan
            .upstreams
            .iter()
            .map(|spec| {
                let live = seen.and_then(|s| s.upstream(&spec.name));
                let w = self.liveness.get(&spec.name).cloned().unwrap_or_default();
                let structural_ok = live.is_some_and(|u| {
                    u.present && u.peer_public_key.is_some() && u.endpoint.is_some()
                });
                let suspect = w.suspect_passes > 0;
                UpstreamHealth {
                    name: spec.name.clone(),
                    structural_ok,
                    suspect,
                    last_handshake_age_secs: live
                        .and_then(|u| u.handshake_age)
                        .map(|d| d.as_secs()),
                    suspect_passes: w.suspect_passes,
                    evidence: if !structural_ok {
                        "interface, peer or endpoint missing".to_string()
                    } else if suspect {
                        format!(
                            "sent traffic with no reply for {} of {SUSPECT_PASSES} passes",
                            w.suspect_passes
                        )
                    } else {
                        "structurally correct; no evidence of failure".to_string()
                    },
                }
            })
            .collect();

        let planes = Planes {
            device: seen.is_some_and(|s| s.device.present().is_some()),
            traffic: upstreams.iter().all(|u| u.structural_ok),
            routing: !drift.iter().any(|d| {
                matches!(d, Drift::PolicyRuleMissing(_) | Drift::DefaultRouteMissing(_))
            }),
            firewall: seen.is_some_and(|s| s.firewall.present().is_some()),
            resolver: seen.is_some_and(|s| s.resolver_listening),
        };

        let now = unix_secs();
        let status = ControllerStatus {
            desired_generation: desired,
            observed_generation: observed,
            last_observed_secs: seen.map(|s| s.taken_at.elapsed().as_secs()),
            last_observed_at: seen.map(|s| now.saturating_sub(s.taken_at.elapsed().as_secs())),
            last_pass_at: self.last_pass_at,
            last_converged_at: self.last_converged_at,
            last_pass_ms: self.last_pass_ms,
            pass: self.pass_no,
            consecutive_non_converged_passes: self.stuck_passes,
            phase,
            drift,
            failed,
            planes,
            upstreams,
        };
        let _ = self.status_tx.send(status.clone());
        status
    }
}

/// Wall-clock seconds, for timestamps a client can turn into an age itself.
fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The reasons behind a decision, drawn from the actions it selected.
///
/// Derived from the proposals rather than assembled separately, so a decision cannot cite a
/// reason no action acted on, nor schedule an action whose reason it failed to mention.
fn reasons_for(proposals: &[Proposal]) -> Vec<DecisionReason> {
    let mut out: Vec<DecisionReason> = Vec::new();
    for p in proposals {
        match &p.justification {
            Justification::Drift { drift } => {
                for id in drift {
                    let reason = DecisionReason::Drift { drift: id.clone() };
                    if !out.contains(&reason) {
                        out.push(reason);
                    }
                }
            }
            Justification::Liveness { upstream, suspect_passes } => {
                let reason = DecisionReason::Liveness {
                    upstream: upstream.clone(),
                    suspect_passes: *suspect_passes,
                };
                if !out.contains(&reason) {
                    out.push(reason);
                }
            }
        }
    }
    out
}

impl ControllerStatus {
    /// Whether a follow-up pass would be pointless. Used only to decide whether to schedule
    /// one sooner than the periodic tick.
    fn healthy_enough(&self) -> bool {
        self.phase == Phase::Converged
    }
}

/// Bridge for `Instant`-free status: seconds since observation, for serialization.
pub fn secs_since(t: Instant) -> u64 {
    t.elapsed().as_secs()
}

#[cfg(test)]
mod liveness_tests {
    use super::*;

    const STALE: Option<Duration> = Some(Duration::from_secs(240));

    #[test]
    fn two_suspect_passes_redial_and_one_does_not() {
        let mut w = Window::default();
        assert!(!w.observe(true, 1000, 500, STALE), "first look only seeds the counters");
        assert!(!w.observe(true, 2000, 500, STALE), "one suspect pass is not enough");
        assert!(w.observe(true, 3000, 500, STALE), "the confirming look re-dials");
        assert_eq!(w.suspect_passes, 0, "and re-arms rather than re-dialling every pass");
    }

    #[test]
    fn idle_or_answering_tunnels_are_never_suspect() {
        let mut w = Window::default();
        w.observe(true, 1000, 500, STALE);
        // Nothing offered: idle, however old the handshake.
        assert!(!w.observe(true, 1000, 500, Some(Duration::from_secs(86_400))));
        assert!(!w.observe(true, 1000, 500, Some(Duration::from_secs(86_400))));
        // Offered and answered.
        assert!(!w.observe(true, 2000, 600, STALE));
        // Offered, unanswered, but the handshake is fresh: a slow peer, not a dead one.
        assert!(!w.observe(true, 3000, 600, Some(Duration::from_secs(30))));
        assert!(!w.observe(true, 4000, 600, Some(Duration::from_secs(30))));
    }

    #[test]
    fn a_single_answer_resets_the_count() {
        let mut w = Window::default();
        w.observe(true, 1000, 500, STALE);
        assert!(!w.observe(true, 2000, 500, STALE));
        assert!(!w.observe(true, 3000, 501, STALE), "something came back");
        assert!(!w.observe(true, 4000, 501, STALE), "so the count starts again");
        assert!(w.observe(true, 5000, 501, STALE));
    }
}
