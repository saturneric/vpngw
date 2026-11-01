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
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use vpngw_evidence::ids::{StableIdentity, StableKey};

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
    /// Whether the rule keeping established default-egress (`ct mark 0`) flows from being
    /// re-classified is present.
    pub ct_pin_default: bool,
    /// Whether the kill-switch drop rule is present. Only the mark-gated drop counts: the
    /// invalid-state drop shares the chain and must never be mistaken for it.
    pub killswitch_rule: bool,
    /// Whether the `ct state invalid drop` rule is present in the kill-switch chain.
    pub invalid_drop: bool,
    /// Interfaces the `postnat` chain masquerades out of.
    pub masquerade: Vec<String>,
    /// Whether both DNS redirect rules (udp + tcp) are present.
    pub dns_redirect: bool,
    /// Whether both redirect rules leave queries addressed to the gateway itself un-NATed.
    pub dns_redirect_skips_local: bool,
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
    /// Whether the interface's own private key is the one the plan configures, compared
    /// through the public key it derives — never through the stored bytes, which the kernel
    /// clamps. `wg0` has always been checked this way; the tunnel had nobody looking at all.
    pub private_key_matches: bool,
    pub addrs: BTreeSet<IpNet>,
    /// The configured provider peer, if the kernel has one with the expected public key.
    pub peer_public_key: Option<String>,
    /// Whether that peer holds a pre-shared key. The flag, never the key: a tunnel's secret has
    /// no business in observed state, and presence is the whole of what the diff can act on.
    pub preshared_key: bool,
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

/// One way the kernel differs from the desired state.
///
/// Typed, not prose. `/api/controller` still renders each variant as `{kind, detail}` where
/// `detail` is the [`Display`] text (see the hand-written [`Serialize`] impl below), so the
/// wire shape operators and the UI see is unchanged — but verification joins on
/// [`StableIdentity`], never on that text. A future rewording of a message must not be able to
/// break a safety check.
///
/// [`crate::controller::diff::Action`] is what actually gets executed; this is what justifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    FirewallTableMissing,
    FirewallPolicyStale(FirewallStale),
    /// Objects in our table that the plan doesn't describe. Reported so an operator can see
    /// them; never removed automatically, and never a reason to act.
    FirewallUnknownObjects(Vec<String>),
    PolicyRuleMissing(PolicyRule),
    PolicyRuleStale(PolicyRule),
    DefaultRouteMissing(RouteSpec),
    DeviceMissing(String),
    DeviceSettingStale(DeviceSetting),
    PeerMissing(String),
    PeerStale(String),
    PeerExtra(String),
    UpstreamMissing(String),
    UpstreamEndpointStale(String),
    /// Structurally fine, but not passing traffic — see the upstream liveness rules.
    UpstreamNotPassingTraffic {
        name: String,
        /// How many consecutive passes offered traffic and saw nothing back. Diagnostic only:
        /// deliberately absent from the stable key, so a climbing counter stays *one* drift
        /// rather than minting a new identity on every pass.
        suspect_passes: u32,
    },
}

/// Which part of the static firewall policy no longer matches the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallStale {
    ChainMissing(String),
    ChainUnexpected(String),
    StaticSetMissing(String),
    StaticSetDiffers(String),
    DynamicSetMissing(String),
    /// A set matching our naming scheme that the plan no longer wants.
    SetUnwanted(String),
    /// `premark` steering rules differ. Order *is* the policy (direct last wins), so a
    /// reordering is as much a defect as a missing rule.
    SteeringOrder,
    /// The conntrack-restore rule trusts a different set of marks than the plan owns.
    CtRestoreMarks,
    CtSaveMissing,
    /// The rule keeping established default-egress flows pinned differs from the plan.
    DefaultFlowPinning,
    /// The kill-switch chain's `ct state invalid drop` differs from the plan.
    InvalidDrop,
    KillswitchPresence {
        want: bool,
    },
    Masquerade,
    DnsRedirect,
}

/// A `wg0` device setting that drifted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceSetting {
    PrivateKey,
    ListenPort(u16),
    Address(IpNet),
}

impl fmt::Display for FirewallStale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FirewallStale::ChainMissing(c) => write!(f, "chain {c} missing"),
            FirewallStale::ChainUnexpected(c) => write!(f, "chain {c} should not exist"),
            FirewallStale::StaticSetMissing(n) => write!(f, "static set {n} missing"),
            FirewallStale::StaticSetDiffers(n) => write!(f, "static set {n} contents differ"),
            FirewallStale::DynamicSetMissing(n) => write!(f, "dynamic set {n} missing"),
            FirewallStale::SetUnwanted(n) => {
                write!(f, "set {n} is ours but no longer wanted")
            }
            FirewallStale::SteeringOrder => {
                write!(f, "premark steering rules differ (order is the policy)")
            }
            FirewallStale::CtRestoreMarks => write!(f, "conntrack-restore rule differs"),
            FirewallStale::CtSaveMissing => write!(f, "conntrack-save rule missing"),
            FirewallStale::DefaultFlowPinning => write!(f, "default-flow pinning rule differs"),
            FirewallStale::InvalidDrop => write!(f, "invalid-state drop rule differs"),
            FirewallStale::KillswitchPresence { .. } => {
                write!(f, "kill-switch rule presence differs")
            }
            FirewallStale::Masquerade => write!(f, "masquerade rules differ"),
            FirewallStale::DnsRedirect => write!(f, "DNS redirect rules missing"),
        }
    }
}

impl fmt::Display for DeviceSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeviceSetting::PrivateKey => write!(f, "private key"),
            DeviceSetting::ListenPort(p) => write!(f, "listen port {p}"),
            DeviceSetting::Address(a) => write!(f, "address {a}"),
        }
    }
}

impl fmt::Display for Drift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Drift::FirewallTableMissing => write!(f, "firewall table missing"),
            Drift::FirewallPolicyStale(s) => write!(f, "{s}"),
            Drift::FirewallUnknownObjects(o) => write!(f, "{}", o.join(", ")),
            Drift::PolicyRuleMissing(r) | Drift::PolicyRuleStale(r) => write!(f, "{r}"),
            Drift::DefaultRouteMissing(r) => write!(f, "{r}"),
            Drift::DeviceMissing(i) => write!(f, "{i}"),
            Drift::DeviceSettingStale(s) => write!(f, "{s}"),
            Drift::PeerMissing(k) | Drift::PeerStale(k) | Drift::PeerExtra(k) => write!(f, "{k}"),
            Drift::UpstreamMissing(n) | Drift::UpstreamEndpointStale(n) => write!(f, "{n}"),
            Drift::UpstreamNotPassingTraffic { name, suspect_passes } => {
                write!(f, "{name}: no return traffic for {suspect_passes} passes")
            }
        }
    }
}

impl Drift {
    /// The variant name, as `/api/controller` has always reported it.
    pub fn kind_name(&self) -> &'static str {
        match self {
            Drift::FirewallTableMissing => "FirewallTableMissing",
            Drift::FirewallPolicyStale(_) => "FirewallPolicyStale",
            Drift::FirewallUnknownObjects(_) => "FirewallUnknownObjects",
            Drift::PolicyRuleMissing(_) => "PolicyRuleMissing",
            Drift::PolicyRuleStale(_) => "PolicyRuleStale",
            Drift::DefaultRouteMissing(_) => "DefaultRouteMissing",
            Drift::DeviceMissing(_) => "DeviceMissing",
            Drift::DeviceSettingStale(_) => "DeviceSettingStale",
            Drift::PeerMissing(_) => "PeerMissing",
            Drift::PeerStale(_) => "PeerStale",
            Drift::PeerExtra(_) => "PeerExtra",
            Drift::UpstreamMissing(_) => "UpstreamMissing",
            Drift::UpstreamEndpointStale(_) => "UpstreamEndpointStale",
            Drift::UpstreamNotPassingTraffic { .. } => "UpstreamNotPassingTraffic",
        }
    }

    /// Whether this is reported for an operator's benefit but is not a reason to act.
    ///
    /// Only unknown objects inside our table qualify: reconciliation is not a licence to make
    /// the machine equal our snapshot, so they are surfaced and left alone. The distinction is
    /// load-bearing for `INV-GENERATION`, which must not treat them as unfinished work.
    pub fn informational(&self) -> bool {
        matches!(self, Drift::FirewallUnknownObjects(_))
    }
}

/// Hand-written to freeze the `/api/controller` wire shape.
///
/// Reproduces exactly what `#[serde(tag = "kind", content = "detail")]` produced when the
/// payloads were plain strings: a unit variant is `{"kind": "..."}`, everything else carries a
/// `detail` — the [`Display`] text, except `FirewallUnknownObjects`, which keeps its array.
/// Verification never reads this rendering; it exists so the typed refactor is invisible to the
/// UI and to anything scripting the API.
impl Drift {
    /// Which subsystem owns this drift.
    ///
    /// The same `Subsystem` the executor orders actions by, so a per-actor view and the
    /// fail-closed ordering cannot disagree. Attributed here rather than in the client for one
    /// reason: this `match` is exhaustive, so a fifteenth variant will not compile until somebody
    /// decides which actor owns it, whereas a mapping duplicated in TypeScript would simply
    /// start returning "unknown" and nothing would fail.
    pub fn subsystem(&self) -> crate::controller::diff::Subsystem {
        use crate::controller::diff::Subsystem;
        match self {
            Drift::FirewallTableMissing
            | Drift::FirewallPolicyStale(_)
            | Drift::FirewallUnknownObjects(_) => Subsystem::Firewall,
            Drift::PolicyRuleMissing(_) | Drift::PolicyRuleStale(_) => Subsystem::Routing,
            // Performed by the routing actor, but ordered after the upstream exists — a default
            // route cannot point at an interface that has not been created yet.
            Drift::DefaultRouteMissing(_) => Subsystem::EgressRoutes,
            Drift::UpstreamMissing(_)
            | Drift::UpstreamEndpointStale(_)
            | Drift::UpstreamNotPassingTraffic { .. } => Subsystem::Upstream,
            Drift::DeviceMissing(_)
            | Drift::DeviceSettingStale(_)
            | Drift::PeerMissing(_)
            | Drift::PeerStale(_)
            | Drift::PeerExtra(_) => Subsystem::Device,
        }
    }
}

impl Serialize for Drift {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // `kind` and `detail` are the stable part of this contract; `subsystem` was added
        // afterwards. Keys may be added, and existing readers keep working because they read
        // named fields rather than comparing whole objects.
        let subsystem = self.subsystem();
        match self {
            Drift::FirewallTableMissing => {
                let mut m = s.serialize_map(Some(2))?;
                m.serialize_entry("kind", self.kind_name())?;
                m.serialize_entry("subsystem", &subsystem)?;
                m.end()
            }
            Drift::FirewallUnknownObjects(objects) => {
                let mut m = s.serialize_map(Some(3))?;
                m.serialize_entry("kind", self.kind_name())?;
                m.serialize_entry("detail", objects)?;
                m.serialize_entry("subsystem", &subsystem)?;
                m.end()
            }
            _ => {
                let mut m = s.serialize_map(Some(3))?;
                m.serialize_entry("kind", self.kind_name())?;
                m.serialize_entry("detail", &self.to_string())?;
                m.serialize_entry("subsystem", &subsystem)?;
                m.end()
            }
        }
    }
}

impl StableIdentity for Drift {
    fn stable_key(&self) -> StableKey {
        match self {
            Drift::FirewallTableMissing => StableKey::of("firewall-table-missing").build(),
            Drift::FirewallPolicyStale(s) => {
                let k = StableKey::of("firewall-policy-stale");
                match s {
                    FirewallStale::ChainMissing(n) => k.field("what", "chain-missing").field("name", n),
                    FirewallStale::ChainUnexpected(n) => {
                        k.field("what", "chain-unexpected").field("name", n)
                    }
                    FirewallStale::StaticSetMissing(n) => {
                        k.field("what", "static-set-missing").field("name", n)
                    }
                    FirewallStale::StaticSetDiffers(n) => {
                        k.field("what", "static-set-differs").field("name", n)
                    }
                    FirewallStale::DynamicSetMissing(n) => {
                        k.field("what", "dynamic-set-missing").field("name", n)
                    }
                    FirewallStale::SetUnwanted(n) => k.field("what", "set-unwanted").field("name", n),
                    FirewallStale::SteeringOrder => k.field("what", "steering-order"),
                    FirewallStale::CtRestoreMarks => k.field("what", "ct-restore-marks"),
                    FirewallStale::CtSaveMissing => k.field("what", "ct-save-missing"),
                    FirewallStale::DefaultFlowPinning => k.field("what", "default-flow-pinning"),
                    FirewallStale::InvalidDrop => k.field("what", "invalid-drop"),
                    FirewallStale::KillswitchPresence { want } => {
                        k.field("what", "killswitch-presence").field("want", want)
                    }
                    FirewallStale::Masquerade => k.field("what", "masquerade"),
                    FirewallStale::DnsRedirect => k.field("what", "dns-redirect"),
                }
                .build()
            }
            // Sorted, so the identity of "these objects are unaccounted for" does not depend on
            // the order nft happened to list them in.
            Drift::FirewallUnknownObjects(objects) => {
                let mut o = objects.clone();
                o.sort();
                StableKey::of("firewall-unknown-objects").field("objects", o.join(",")).build()
            }
            Drift::PolicyRuleMissing(r) => {
                StableKey::of("policy-rule-missing").field("rule", r.stable_key()).build()
            }
            Drift::PolicyRuleStale(r) => {
                StableKey::of("policy-rule-stale").field("rule", r.stable_key()).build()
            }
            Drift::DefaultRouteMissing(r) => {
                StableKey::of("default-route-missing").field("route", r.stable_key()).build()
            }
            Drift::DeviceMissing(iface) => {
                StableKey::of("device-missing").field("iface", iface).build()
            }
            Drift::DeviceSettingStale(s) => {
                let k = StableKey::of("device-setting-stale");
                match s {
                    DeviceSetting::PrivateKey => k.field("setting", "private-key"),
                    DeviceSetting::ListenPort(p) => {
                        k.field("setting", "listen-port").field("port", p)
                    }
                    DeviceSetting::Address(a) => k.field("setting", "address").field("addr", a),
                }
                .build()
            }
            Drift::PeerMissing(pk) => StableKey::of("peer-missing").field("public_key", pk).build(),
            Drift::PeerStale(pk) => StableKey::of("peer-stale").field("public_key", pk).build(),
            Drift::PeerExtra(pk) => StableKey::of("peer-extra").field("public_key", pk).build(),
            Drift::UpstreamMissing(n) => StableKey::of("upstream-missing").field("name", n).build(),
            Drift::UpstreamEndpointStale(n) => {
                StableKey::of("upstream-endpoint-stale").field("name", n).build()
            }
            Drift::UpstreamNotPassingTraffic { name, .. } => {
                StableKey::of("upstream-not-passing-traffic").field("name", name).build()
            }
        }
    }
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
    /// The event loop is gone: nothing is reconciling, and nothing will be.
    ///
    /// Never *published* — the controller cannot report its own death, and the watch channel
    /// freezes at whatever it last said. [`crate::controller::Handle::status`] substitutes this
    /// when the event channel has closed, which happens only when the receiver went with the
    /// task. Without it a dead controller reads as the healthy one it used to be.
    Stopped,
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
    /// Consecutive passes that offered traffic and saw nothing back.
    pub suspect_passes: u32,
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
    /// Unix seconds when the last observation was taken.
    ///
    /// Published alongside the relative form, and preferred by anything that polls: a
    /// `*_secs_ago` value is computed when the status is published and then frozen until the
    /// next pass, so a UI refreshing every five seconds against a sixty-second tick would show
    /// an age that is wrong for most of the interval.
    pub last_observed_at: Option<u64>,
    /// Unix seconds when the last pass finished.
    pub last_pass_at: Option<u64>,
    /// Unix seconds when the controller last reached `Converged`.
    pub last_converged_at: Option<u64>,
    /// How long the last pass took.
    pub last_pass_ms: Option<u64>,
    /// Passes run since the process started.
    pub pass: u64,
    /// Consecutive passes that ended with drift still outstanding.
    ///
    /// Named for what it counts. It was `stuck_passes`, which reads as a verdict the controller
    /// is not in a position to reach: a subsystem repeatedly repairing real drift is busy, not
    /// stuck, and telling those apart needs a progress detector that does not exist yet.
    pub consecutive_non_converged_passes: u32,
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
            last_observed_at: None,
            last_pass_at: None,
            last_converged_at: None,
            last_pass_ms: None,
            pass: 0,
            consecutive_non_converged_passes: 0,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::plan::Family;
    use crate::net::routing::Selector;

    fn rule() -> PolicyRule {
        PolicyRule { selector: Selector::FwMark(0x1000_0001), table: 254, priority: 100 }
    }

    /// The `/api/controller` rendering is a public contract: the web UI and anything scripting
    /// the API read `{kind, detail}`, and `subsystem` since the per-actor view was added.
    ///
    /// `kind` and `detail` are the frozen part. Keys may be added — every reader looks up named
    /// fields rather than comparing whole objects — but neither of those two may change spelling
    /// or meaning. Drift became typed underneath; this pins the fact that
    /// nothing observable changed, including the one variant whose detail is an array.
    #[test]
    fn the_api_rendering_of_drift_is_unchanged_by_the_typed_refactor() {
        let cases: Vec<(Drift, &str)> = vec![
            (Drift::FirewallTableMissing, r#"{"kind":"FirewallTableMissing","subsystem":"firewall"}"#),
            (
                Drift::FirewallPolicyStale(FirewallStale::ChainMissing("premark".into())),
                r#"{"kind":"FirewallPolicyStale","detail":"chain premark missing","subsystem":"firewall"}"#,
            ),
            (
                Drift::FirewallPolicyStale(FirewallStale::SteeringOrder),
                r#"{"kind":"FirewallPolicyStale","detail":"premark steering rules differ (order is the policy)","subsystem":"firewall"}"#,
            ),
            (
                Drift::FirewallUnknownObjects(vec!["rule in premark".into()]),
                r#"{"kind":"FirewallUnknownObjects","detail":["rule in premark"],"subsystem":"firewall"}"#,
            ),
            (
                Drift::PolicyRuleMissing(rule()),
                r#"{"kind":"PolicyRuleMissing","detail":"fwmark 0x10000001 -> table 254 prio 100","subsystem":"routing"}"#,
            ),
            (
                Drift::PolicyRuleStale(PolicyRule {
                    selector: Selector::Iif("wg0".into()),
                    table: 7,
                    priority: 200,
                }),
                r#"{"kind":"PolicyRuleStale","detail":"iif wg0 -> table 7 prio 200","subsystem":"routing"}"#,
            ),
            (
                Drift::DefaultRouteMissing(RouteSpec {
                    table: 7,
                    oif: "wgvpn0".into(),
                    family: Family::V4,
                }),
                r#"{"kind":"DefaultRouteMissing","detail":"table 7 dev wgvpn0 (V4)","subsystem":"egress_routes"}"#,
            ),
            (Drift::DeviceMissing("wg0".into()), r#"{"kind":"DeviceMissing","detail":"wg0","subsystem":"device"}"#),
            (
                Drift::DeviceSettingStale(DeviceSetting::PrivateKey),
                r#"{"kind":"DeviceSettingStale","detail":"private key","subsystem":"device"}"#,
            ),
            (
                Drift::DeviceSettingStale(DeviceSetting::ListenPort(51820)),
                r#"{"kind":"DeviceSettingStale","detail":"listen port 51820","subsystem":"device"}"#,
            ),
            (
                Drift::DeviceSettingStale(DeviceSetting::Address("10.8.0.1/24".parse().unwrap())),
                r#"{"kind":"DeviceSettingStale","detail":"address 10.8.0.1/24","subsystem":"device"}"#,
            ),
            (Drift::PeerMissing("PK".into()), r#"{"kind":"PeerMissing","detail":"PK","subsystem":"device"}"#),
            (Drift::PeerStale("PK".into()), r#"{"kind":"PeerStale","detail":"PK","subsystem":"device"}"#),
            (Drift::PeerExtra("PK".into()), r#"{"kind":"PeerExtra","detail":"PK","subsystem":"device"}"#),
            (
                Drift::UpstreamMissing("airvpn".into()),
                r#"{"kind":"UpstreamMissing","detail":"airvpn","subsystem":"upstream"}"#,
            ),
            (
                Drift::UpstreamEndpointStale("airvpn".into()),
                r#"{"kind":"UpstreamEndpointStale","detail":"airvpn","subsystem":"upstream"}"#,
            ),
            (
                Drift::UpstreamNotPassingTraffic { name: "airvpn".into(), suspect_passes: 3 },
                r#"{"kind":"UpstreamNotPassingTraffic","detail":"airvpn: no return traffic for 3 passes","subsystem":"upstream"}"#,
            ),
        ];
        for (drift, want) in cases {
            assert_eq!(serde_json::to_string(&drift).unwrap(), want, "for {drift:?}");
        }
    }

    /// The same problem observed twice is one drift, so an action claiming to have repaired it
    /// can be checked against the next observation.
    #[test]
    fn drift_identity_is_stable_across_observations() {
        assert_eq!(
            Drift::PolicyRuleMissing(rule()).stable_key(),
            Drift::PolicyRuleMissing(rule()).stable_key()
        );
        // A climbing suspect counter is diagnostic, not a new problem.
        let a = Drift::UpstreamNotPassingTraffic { name: "us".into(), suspect_passes: 1 };
        let b = Drift::UpstreamNotPassingTraffic { name: "us".into(), suspect_passes: 9 };
        assert_eq!(a.stable_key(), b.stable_key());
    }

    #[test]
    fn different_problems_have_different_identities() {
        let missing = Drift::PolicyRuleMissing(rule());
        let stale = Drift::PolicyRuleStale(rule());
        let other_table =
            Drift::PolicyRuleMissing(PolicyRule { table: 7, ..rule() });
        assert_ne!(missing.stable_key(), stale.stable_key());
        assert_ne!(missing.stable_key(), other_table.stable_key());
        // Unknown-object order is nft's, not policy: the same set of objects is one drift.
        let x = Drift::FirewallUnknownObjects(vec!["a".into(), "b".into()]);
        let y = Drift::FirewallUnknownObjects(vec!["b".into(), "a".into()]);
        assert_eq!(x.stable_key(), y.stable_key());
    }

    #[test]
    fn only_unknown_objects_are_informational() {
        assert!(Drift::FirewallUnknownObjects(vec![]).informational());
        assert!(!Drift::FirewallTableMissing.informational());
        assert!(!Drift::PolicyRuleMissing(rule()).informational());
    }
}
