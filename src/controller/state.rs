//! Observed state: the controller's view of what the kernel actually looks like.
//!
//! Deliberately separate from mutation. An actor's `observe` reads; its `perform` writes; the
//! two never happen in the same call. That separation is what lets the diff be a pure function
//! of (desired, observed) and lets the tests drive convergence against an in-memory kernel.
//!
//! These types describe *only* what the daemon needs in order to decide whether it has
//! converged. They are not a general model of the kernel — anything outside the plan's
//! ownership is either omitted or recorded as "unknown, left alone" (see
//! [`FirewallState::unknown_objects`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use serde::Serialize;

use crate::net::plan::RouteSpec;
use crate::net::routing::PolicyRule;

/// What the `inet vpngw` nftables table currently looks like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallState {
    /// The table is not installed at all.
    Missing,
    Present(Box<FirewallPresent>),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FirewallPresent {
    /// Base chains present in the table.
    pub chains: BTreeSet<String>,
    /// Static (interval) sets and their contents.
    pub static_sets: BTreeMap<String, BTreeSet<IpNet>>,
    /// Names of dynamic (timeout) sets. Contents are resolver state, not desired state, so
    /// they are deliberately not compared — only the set's existence is.
    pub dynamic_sets: BTreeSet<String>,
    /// `premark` steering rules, as `(set name, mark)` in emission order. Order is the policy
    /// (direct last wins), so a reordering is drift.
    pub premark_steering: Vec<(String, u32)>,
    /// Whether the conntrack-restore rule is present, and which marks it trusts.
    pub ct_restore_marks: Option<Vec<u32>>,
    /// Whether the `ct mark set meta mark` save rule is present.
    pub ct_save: bool,
    /// Whether the kill-switch drop rule is present.
    pub killswitch_rule: bool,
    /// Interfaces the `postnat` chain masquerades out of.
    pub masquerade: Vec<String>,
    /// Whether both DNS redirect rules (udp + tcp) are present.
    pub dns_redirect: bool,
    /// Objects inside our table that the plan cannot account for. **Reported, never removed**:
    /// an operator may have added a counter for debugging, and reconciliation is not a licence
    /// to make the whole machine equal our snapshot.
    pub unknown_objects: Vec<String>,
}

impl FirewallState {
    pub fn present(&self) -> Option<&FirewallPresent> {
        match self {
            FirewallState::Present(p) => Some(p),
            FirewallState::Missing => None,
        }
    }
}

/// Policy rules and per-egress default routes as the kernel holds them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RoutingState {
    /// Every policy rule the kernel reports. Ownership is decided in the diff, not here, so
    /// observation stays a plain read.
    pub rules: Vec<PolicyRule>,
    /// Default routes found in the tables the plan owns.
    pub routes: Vec<RouteSpec>,
}

/// One peer as the kernel holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedPeer {
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub allowed_ips: BTreeSet<(IpAddr, u8)>,
}

/// The `wg0` server device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireGuardState {
    Missing,
    Present(Box<WireGuardPresent>),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WireGuardPresent {
    pub listen_port: Option<u16>,
    /// Whether the device's private key matches the desired one. The key itself is never
    /// copied into observed state.
    pub private_key_matches: bool,
    pub addrs: BTreeSet<IpNet>,
    pub peers: Vec<ObservedPeer>,
}

impl WireGuardState {
    pub fn present(&self) -> Option<&WireGuardPresent> {
        match self {
            WireGuardState::Present(p) => Some(p),
            WireGuardState::Missing => None,
        }
    }
}

/// One upstream tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamState {
    pub name: String,
    pub present: bool,
    pub addrs: BTreeSet<IpNet>,
    /// The configured provider peer, if the kernel has one with the expected public key.
    pub peer_public_key: Option<String>,
    /// The endpoint the kernel is currently dialling.
    pub endpoint: Option<std::net::SocketAddr>,
    /// Time since the last completed handshake, if there has ever been one.
    pub handshake_age: Option<Duration>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// The controller's complete view of the machine at one instant.
#[derive(Debug, Clone)]
pub struct KernelSnapshot {
    pub taken_at: Instant,
    pub firewall: FirewallState,
    pub routing: RoutingState,
    pub device: WireGuardState,
    pub upstreams: Vec<UpstreamState>,
    /// Published by the resolver task once its sockets are bound, rather than probed. Probing
    /// it opened a fresh TCP connection on every health check for no added information.
    pub resolver_listening: bool,
}

impl KernelSnapshot {
    pub fn upstream(&self, name: &str) -> Option<&UpstreamState> {
        self.upstreams.iter().find(|u| u.name == name)
    }
}

/// One way the kernel differs from the desired state. Human-facing: this is what the logs and
/// `/api/controller` show, while [`crate::controller::diff::Action`] is what gets executed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "detail")]
pub enum Drift {
    FirewallTableMissing,
    FirewallPolicyStale(String),
    /// Objects in our table that the plan doesn't describe. Reported so an operator can see
    /// them; never removed automatically.
    FirewallUnknownObjects(Vec<String>),
    PolicyRuleMissing(String),
    PolicyRuleStale(String),
    DefaultRouteMissing(String),
    DeviceMissing(String),
    DeviceSettingStale(String),
    PeerMissing(String),
    PeerStale(String),
    PeerExtra(String),
    UpstreamMissing(String),
    UpstreamEndpointStale(String),
    /// Structurally fine, but not passing traffic — see the upstream liveness rules.
    UpstreamNotPassingTraffic(String),
}

/// Where the controller currently stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// The kernel matches the desired state.
    Converged,
    /// Drift was found and actions are being applied.
    Reconciling,
    /// Actions failed, or the same drift has survived several passes.
    Degraded,
}

/// Per-upstream health, with the evidence behind the verdict.
#[derive(Debug, Clone, Serialize)]
pub struct UpstreamHealth {
    pub name: String,
    /// Link, peer, endpoint, default route and policy rule all present.
    pub structural_ok: bool,
    /// Traffic was offered and nothing came back, for several consecutive observations.
    pub suspect: bool,
    pub last_handshake_age_secs: Option<u64>,
    /// Why `suspect` is what it is, in words — so a red health check explains itself.
    pub evidence: String,
}

/// Liveness of each plane, as the API reports it.
#[derive(Debug, Clone, Serialize)]
pub struct Planes {
    pub device: bool,
    /// Every upstream is structurally correct. Liveness is reported separately via
    /// [`UpstreamHealth::suspect`], since a quiet tunnel is not a broken one.
    pub traffic: bool,
    pub routing: bool,
    pub firewall: bool,
    pub resolver: bool,
}

/// The controller's published status. `/api/health` and `/api/controller` read this instead of
/// inspecting the kernel themselves, so there is exactly one place that decides what "healthy"
/// means.
#[derive(Debug, Clone, Serialize)]
pub struct ControllerStatus {
    /// Bumped whenever the desired state changes.
    pub desired_generation: u64,
    /// The newest generation actually verified present in the kernel.
    pub observed_generation: u64,
    /// Seconds since the last observation, or `None` before the first pass.
    pub last_observed_secs: Option<u64>,
    pub phase: Phase,
    pub drift: Vec<Drift>,
    /// Actions that failed on the last pass, with their error text.
    pub failed: Vec<String>,
    pub planes: Planes,
    pub upstreams: Vec<UpstreamHealth>,
}

impl ControllerStatus {
    /// Before the first observation: nothing verified, nothing known.
    pub fn initial() -> ControllerStatus {
        ControllerStatus {
            desired_generation: 0,
            observed_generation: 0,
            last_observed_secs: None,
            phase: Phase::Reconciling,
            drift: Vec::new(),
            failed: Vec::new(),
            planes: Planes {
                device: false,
                traffic: false,
                routing: false,
                firewall: false,
                resolver: false,
            },
            upstreams: Vec::new(),
        }
    }

    /// Overall health: converged on the current desired state, with every plane up.
    pub fn healthy(&self) -> bool {
        self.phase == Phase::Converged
            && self.observed_generation == self.desired_generation
            && self.planes.device
            && self.planes.traffic
            && self.planes.routing
            && self.planes.firewall
            && self.planes.resolver
    }
}
