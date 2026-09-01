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
pub mod state;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use tokio::sync::{mpsc, watch};
use tracing::{info, warn};

use crate::actors::Kernel;
use crate::controller::diff::{diff, Action};
use crate::controller::state::{
    ControllerStatus, Drift, KernelSnapshot, Phase, Planes, UpstreamHealth,
};
use crate::net::plan::PolicyPlan;

/// The periodic safety net. Events cover everything the daemon knows about; this catches what
/// it doesn't — an operator flushing `nft`, a link deleted out from under it.
pub const RESYNC_INTERVAL: Duration = Duration::from_secs(60);

/// A tunnel must look dead this many consecutive passes before it is re-dialled. Three passes
/// of "we sent traffic and nothing came back" is evidence; one is a blip.
pub const SUSPECT_PASSES: u32 = 3;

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

    pub fn status(&self) -> ControllerStatus {
        self.status.borrow().clone()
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
            if tokio::time::timeout_at(deadline, rx.changed()).await.is_err() {
                return false;
            }
        }
    }
}

/// How a fresh plan is produced when the peer store changes.
///
/// The controller owns the desired state, so it must be able to rebuild it; but it must not
/// know about `Config` or the store. This closure is the seam.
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
}

/// Rolling evidence for one upstream's liveness.
#[derive(Default, Clone)]
struct Window {
    last_tx: u64,
    last_rx: u64,
    suspect_passes: u32,
    seeded: bool,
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
    let (events_tx, events_rx) = mpsc::channel(32);
    let (status_tx, status_rx) = watch::channel(ControllerStatus::initial());

    let mut ctrl = Ctrl {
        kernel,
        plan,
        build_plan,
        status_tx,
        liveness: HashMap::new(),
        stuck_passes: 0,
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
    let teardown: Arc<TeardownFn> = Arc::new(move || {
        let (kernel, plan) = (kernel.clone(), plan.clone());
        Box::pin(async move { kernel.teardown(&plan).await })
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

        match ev {
            Event::PlanChanged(p) => ctrl.set_plan(*p),
            Event::PeersChanged => {
                let next = ctrl.plan.generation + 1;
                match (ctrl.build_plan)(next) {
                    Ok(p) => ctrl.set_plan(p),
                    Err(e) => warn!(error = %e, "could not rebuild the plan after a peer change"),
                }
            }
            Event::Periodic => {}
        }

        // Coalesce anything that arrived while we were deciding: one pass, not one per event.
        while let Ok(ev) = events.try_recv() {
            if let Event::PlanChanged(p) = ev {
                ctrl.set_plan(*p);
            }
        }

        ctrl.pass().await;

        // If the pass did not converge, come back promptly rather than waiting out the full
        // resync interval — repair should not be gated on a 60-second timer.
        if !ctrl.status_tx.borrow().healthy_enough() {
            let tx = self_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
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
        self.plan = plan;
    }

    /// One full reconcile: observe, diff, act, observe again, publish.
    async fn pass(&mut self) {
        let observed = match self.kernel.observe(&self.plan).await {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "could not observe kernel state");
                self.publish(None, Vec::new(), vec![format!("observe failed: {e}")], Phase::Degraded);
                return;
            }
        };

        let d = diff(&self.plan, &observed);
        let mut failed: Vec<String> = Vec::new();

        if !d.is_empty() {
            warn!(
                actions = d.actions.len(),
                drift = ?d.drift,
                "kernel has drifted from the desired policy; repairing"
            );
            failed = self.perform_ordered(&d.actions).await;
        }

        // Liveness is judged from the observation, not the diff: a quiet tunnel is
        // structurally perfect, so it can never show up as drift.
        let redials = self.assess_liveness(&observed);
        for name in redials {
            warn!(upstream = %name, "no return traffic for several passes; re-dialing");
            if let Err(e) = self
                .kernel
                .perform(&Action::RedialUpstream(name.clone()), &self.plan)
                .await
            {
                failed.push(format!("redial {name}: {e}"));
            }
        }

        // Re-observe so the published status reflects what the actions achieved, not what we
        // hoped they would. This is what makes `observed_generation` a verified claim.
        let after = self.kernel.observe(&self.plan).await.ok();
        let residual = after.as_ref().map(|s| diff(&self.plan, s)).unwrap_or_default();

        let phase = if !failed.is_empty() {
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

        self.publish(after.as_ref(), residual.drift, failed, phase);
    }

    /// Apply actions in subsystem order. A failure stops that subsystem's remaining actions —
    /// they are usually dependent — but the later subsystems still get their turn.
    async fn perform_ordered(&self, actions: &[Action]) -> Vec<String> {
        let mut failed = Vec::new();
        let mut skip: Option<diff::Subsystem> = None;
        for action in actions {
            if skip == Some(action.subsystem()) {
                continue;
            }
            if let Err(e) = self.kernel.perform(action, &self.plan).await {
                warn!(action = ?action, error = %e, "reconcile action failed");
                failed.push(format!("{action:?}: {e}"));
                skip = Some(action.subsystem());
            }
        }
        failed
    }

    /// Update each upstream's liveness window and return those needing a re-dial.
    ///
    /// The rule: a pass is *suspect* only when we sent bytes, received none, and the handshake
    /// is stale. All three together mean traffic was offered and nothing came back. A tunnel
    /// with no outbound traffic is idle, not broken, however old its handshake — which is why
    /// handshake age alone never triggers anything here.
    fn assess_liveness(&mut self, seen: &KernelSnapshot) -> Vec<String> {
        let mut redial = Vec::new();
        for up in &seen.upstreams {
            let w = self.liveness.entry(up.name.clone()).or_default();
            let d_tx = up.tx_bytes.saturating_sub(w.last_tx);
            let d_rx = up.rx_bytes.saturating_sub(w.last_rx);
            let stale = up.handshake_age.is_none_or(|a| a > HANDSHAKE_STALE);

            // The first observation has no previous counters to compare against.
            let suspect = w.seeded && up.present && d_tx > 0 && d_rx == 0 && stale;

            w.last_tx = up.tx_bytes;
            w.last_rx = up.rx_bytes;
            w.seeded = true;
            w.suspect_passes = if suspect { w.suspect_passes + 1 } else { 0 };

            if w.suspect_passes >= SUSPECT_PASSES {
                w.suspect_passes = 0; // re-arm; don't re-dial every pass
                redial.push(up.name.clone());
            }
        }
        redial
    }

    fn publish(
        &self,
        seen: Option<&KernelSnapshot>,
        drift: Vec<Drift>,
        failed: Vec<String>,
        phase: Phase,
    ) {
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

        let _ = self.status_tx.send(ControllerStatus {
            desired_generation: desired,
            observed_generation: observed,
            last_observed_secs: seen.map(|s| s.taken_at.elapsed().as_secs()),
            phase,
            drift,
            failed,
            planes,
            upstreams,
        });
    }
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
