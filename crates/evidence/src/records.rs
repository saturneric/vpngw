//! Projections of the daemon's own types into evidence.
//!
//! These are deliberately *not* the daemon's types. Three reasons:
//!
//! 1. **Redaction by construction.** [`PlanRecord`] has no field that could hold a private key.
//!    A future key added to the plan cannot leak into a bundle by defaulting to "serialize it";
//!    it has to be given a home here first, and there is nowhere to put it.
//! 2. **A frozen wire format.** The daemon's structs are free to evolve; these change only with
//!    a schema version bump, which is what makes frozen fixtures meaningful.
//! 3. **No shared code path.** The verifier reads these; the controller writes them. Neither
//!    can reach the other's logic.
//!
//! `vpngw`'s `verify::convert` owns every conversion into these records.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ids::{DriftId, StableIdentity, StableKey};

/// An address with a prefix length, rendered as `10.0.0.0/8`.
///
/// A string on the wire rather than a two-field object: a merged rule-set can put tens of
/// thousands of these in one snapshot, and the compact form keeps a bundle readable as well as
/// small. Host bits are preserved rather than truncated — a peer's `10.8.0.2/32` is what the
/// kernel was actually told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn new(addr: IpAddr, prefix: u8) -> Cidr {
        Cidr { addr, prefix }
    }

    /// Whether an address falls inside this prefix.
    ///
    /// Used by the verifier to answer "was this destination authorized for direct egress?" from
    /// the serialized plan alone. It is prefix arithmetic, not routing policy: deciding *which*
    /// egress a flow should take stays with the scenario's intent and the daemon's simulator.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix > 32 {
                    return false;
                }
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix > 128 {
                    return false;
                }
                let mask =
                    if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Cidr, D::Error> {
        let s = String::deserialize(d)?;
        let (addr, prefix) = s
            .split_once('/')
            .ok_or_else(|| serde::de::Error::custom(format!("not a cidr: {s:?}")))?;
        Ok(Cidr {
            addr: IpAddr::from_str(addr).map_err(serde::de::Error::custom)?,
            prefix: prefix.parse().map_err(serde::de::Error::custom)?,
        })
    }
}

/// Which address family a set or route belongs to.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    V4,
    V6,
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Family::V4 => f.write_str("v4"),
            Family::V6 => f.write_str("v6"),
        }
    }
}

/// Where traffic leaves by: the physical uplink, or a named provider tunnel.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EgressRef {
    Direct,
    Upstream { name: String },
}

impl EgressRef {
    pub fn upstream(name: impl Into<String>) -> EgressRef {
        EgressRef::Upstream { name: name.into() }
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, EgressRef::Direct)
    }
}

impl fmt::Display for EgressRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EgressRef::Direct => f.write_str("direct"),
            EgressRef::Upstream { name } => f.write_str(name),
        }
    }
}

// --- policy rules and routes --------------------------------------------------

/// What a policy rule matches on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SelectorRecord {
    FwMark { mark: u32 },
    Iif { iface: String },
}

/// One `ip rule`: what it selects on, and which table it sends matches to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRecord {
    pub selector: SelectorRecord,
    pub table: u32,
    pub priority: u32,
}

impl StableIdentity for RuleRecord {
    fn stable_key(&self) -> StableKey {
        let k = StableKey::of("policy-rule");
        let k = match &self.selector {
            SelectorRecord::FwMark { mark } => {
                k.field("selector", "fwmark").mark("fwmark", *mark)
            }
            SelectorRecord::Iif { iface } => k.field("selector", "iif").field("iif", iface),
        };
        k.field("table", self.table).field("priority", self.priority).build()
    }
}

impl fmt::Display for RuleRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.selector {
            SelectorRecord::FwMark { mark } => {
                write!(f, "fwmark {mark:#x} -> table {} prio {}", self.table, self.priority)
            }
            SelectorRecord::Iif { iface } => {
                write!(f, "iif {iface} -> table {} prio {}", self.table, self.priority)
            }
        }
    }
}

/// A default route in one of the plan's tables.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteRecord {
    pub table: u32,
    pub oif: String,
    pub family: Family,
}

impl StableIdentity for RouteRecord {
    fn stable_key(&self) -> StableKey {
        StableKey::of("default-route")
            .field("table", self.table)
            .field("oif", &self.oif)
            .field("family", self.family)
            .build()
    }
}

impl fmt::Display for RouteRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "table {} dev {} ({})", self.table, self.oif, self.family)
    }
}

// --- the desired state --------------------------------------------------------

/// How a steering set is populated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SetKindRecord {
    /// Prefixes owned by the plan, compared exactly.
    Static { nets: BTreeSet<Cidr> },
    /// Populated by the resolver at query time. The plan owns the set's *existence*; its
    /// contents are resolver state and are never desired state.
    Dynamic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSpecRecord {
    pub name: String,
    pub family: Family,
    pub kind: SetKindRecord,
    pub target: EgressRef,
    pub mark: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallSpecRecord {
    pub wg: String,
    pub uplink: String,
    pub masquerade: Vec<String>,
    pub dns_port: u16,
    pub direct_mark: u32,
    pub killswitch: bool,
    pub mss_clamp: bool,
    pub sets: Vec<SetSpecRecord>,
    /// `premark` evaluation order. Order is policy: every match fires and the last write wins,
    /// which is how "a destination in both a direct and an upstream carve-out goes direct" is
    /// implemented.
    pub steer_order: Vec<String>,
    /// The marks the conntrack-restore rule trusts. Matching a *set* rather than "non-zero" is
    /// what stops a flow pinned to a since-removed upstream from being routed to a table that
    /// no longer exists.
    pub known_marks: Vec<u32>,
    /// Whether the plan pins established flows that matched no steering set (schema v4).
    ///
    /// Absent before v4 and read as `false`, so a verifier never demands of an older plan a rule
    /// that plan did not ask for. Omitted when false so v1–v3 encodings stay byte-identical.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pin_default_flows: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerRecord {
    pub public_key: String,
    /// Whether a pre-shared key is configured. Never the key itself.
    pub preshared_key: bool,
    pub allowed_ips: BTreeSet<Cidr>,
}

impl StableIdentity for PeerRecord {
    fn stable_key(&self) -> StableKey {
        StableKey::of("peer").field("public_key", &self.public_key).build()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRecord {
    pub iface: String,
    /// Derived from the private key the plan carries. The private key itself has no home here.
    pub public_key: String,
    pub listen_port: u16,
    pub addrs: Vec<Cidr>,
    pub mtu: Option<u32>,
    pub peers: Vec<PeerRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamRecord {
    pub name: String,
    pub iface: String,
    /// Derived from this upstream's private key.
    pub public_key: String,
    pub peer_public_key: String,
    pub preshared_key: bool,
    /// As configured, before resolution — a hostname here is the point of a re-dial.
    pub endpoint: String,
    pub keepalive: Option<u16>,
    pub addrs: Vec<Cidr>,
    pub mtu: Option<u32>,
    pub mark: u32,
    pub table: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRecord {
    pub target: EgressRef,
    pub mark: u32,
    pub table: u32,
    pub oif: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingSpecRecord {
    pub rules: Vec<RuleRecord>,
    pub routes: Vec<RouteRecord>,
}

/// The desired state of the traffic-control plane, as evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRecord {
    pub generation: u64,
    pub firewall: FirewallSpecRecord,
    pub routing: RoutingSpecRecord,
    pub device: DeviceRecord,
    pub upstreams: Vec<UpstreamRecord>,
    pub egresses: Vec<EgressRecord>,
    pub local_addrs: Vec<IpAddr>,
    pub default_egress: EgressRef,
}

impl PlanRecord {
    /// The egress that owns a routing table, if the plan owns it at all.
    pub fn egress_for_table(&self, table: u32) -> Option<&EgressRecord> {
        self.egresses.iter().find(|e| e.table == table)
    }

    /// The egress that owns a mark.
    pub fn egress_for_mark(&self, mark: u32) -> Option<&EgressRecord> {
        self.egresses.iter().find(|e| e.mark == mark)
    }

    /// Whether the plan itself claims this destination for direct egress: a static direct set
    /// contains it, or direct is simply the default.
    ///
    /// Deliberately narrow. Resolver-learned steering lives in dynamic sets, whose contents are
    /// not desired state, so a caller that needs those must consult the recorded
    /// `DynamicSteerApplied` events as well.
    pub fn statically_direct(&self, dst: IpAddr) -> bool {
        self.default_egress.is_direct()
            || self.direct_sets().any(|s| match &s.kind {
                SetKindRecord::Static { nets } => nets.iter().any(|n| n.contains(dst)),
                SetKindRecord::Dynamic => false,
            })
    }

    /// Sets that steer to direct egress.
    pub fn direct_sets(&self) -> impl Iterator<Item = &SetSpecRecord> {
        self.sets_for(&EgressRef::Direct)
    }

    pub fn sets_for<'a>(
        &'a self,
        target: &'a EgressRef,
    ) -> impl Iterator<Item = &'a SetSpecRecord> {
        self.firewall.sets.iter().filter(move |s| &s.target == target)
    }

    /// Tables the plan owns, so a route or rule in someone else's table is visibly not ours.
    pub fn owned_tables(&self) -> BTreeSet<u32> {
        self.egresses.iter().map(|e| e.table).collect()
    }

    /// Marks the plan owns.
    pub fn owned_marks(&self) -> BTreeSet<u32> {
        self.egresses.iter().map(|e| e.mark).collect()
    }

    /// Whether a rule is one the plan would ever remove: it selects on a mark or interface the
    /// plan owns. Mirrors the daemon's ownership rule in shape, but is expressed over the
    /// serialized plan rather than sharing its code.
    pub fn owns_rule(&self, rule: &RuleRecord) -> bool {
        match &rule.selector {
            SelectorRecord::FwMark { mark } => self.owned_marks().contains(mark),
            SelectorRecord::Iif { iface } => *iface == self.firewall.wg,
        }
    }
}

// --- the observed state -------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SteerRecord {
    pub set: String,
    pub mark: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirewallPresentRecord {
    pub chains: BTreeSet<String>,
    pub static_sets: BTreeMap<String, BTreeSet<Cidr>>,
    /// Names only. Contents are resolver state; see [`SetKindRecord::Dynamic`].
    pub dynamic_sets: BTreeSet<String>,
    pub premark_steering: Vec<SteerRecord>,
    pub ct_restore_marks: Option<Vec<u32>>,
    pub ct_save: bool,
    /// Default-egress flow pinning rule observed (schema v4; absent reads as `false`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ct_pin_default: bool,
    pub killswitch_rule: bool,
    /// `ct state invalid drop` observed in the kill-switch chain (schema v4; absent is `false`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invalid_drop: bool,
    pub masquerade: Vec<String>,
    pub dns_redirect: bool,
    /// Objects inside our table the plan cannot account for. Reported, never removed.
    pub unknown_objects: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum FirewallStateRecord {
    Missing,
    Present(Box<FirewallPresentRecord>),
}

impl FirewallStateRecord {
    pub fn present(&self) -> Option<&FirewallPresentRecord> {
        match self {
            FirewallStateRecord::Present(p) => Some(p),
            FirewallStateRecord::Missing => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingStateRecord {
    pub rules: Vec<RuleRecord>,
    pub routes: Vec<RouteRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedPeerRecord {
    pub public_key: String,
    pub preshared_key: bool,
    pub allowed_ips: BTreeSet<Cidr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePresentRecord {
    pub listen_port: Option<u16>,
    /// Whether the kernel's key matches the desired one. The key is never copied here.
    pub private_key_matches: bool,
    pub addrs: BTreeSet<Cidr>,
    pub peers: Vec<ObservedPeerRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum DeviceStateRecord {
    Missing,
    Present(Box<DevicePresentRecord>),
}

impl DeviceStateRecord {
    pub fn present(&self) -> Option<&DevicePresentRecord> {
        match self {
            DeviceStateRecord::Present(p) => Some(p),
            DeviceStateRecord::Missing => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamStateRecord {
    pub name: String,
    pub present: bool,
    /// Whether the interface's own private key is the configured one, by public key. `None`
    /// means the producer did not report it — see `preshared_key` below.
    #[serde(default)]
    pub private_key_matches: Option<bool>,
    pub addrs: BTreeSet<Cidr>,
    pub peer_public_key: Option<String>,
    /// Whether the provider peer holds a pre-shared key — the flag, never the key.
    ///
    /// `None` means the producer did not report it, not that there is none. Bundles written
    /// before the upstream PSK was observed at all are exactly that case, and a checker must
    /// leave them undecided rather than read the absence as a negative.
    #[serde(default)]
    pub preshared_key: Option<bool>,
    pub endpoint: Option<String>,
    /// Seconds since the last completed handshake. Ephemeral: excluded from the managed-state
    /// projection, since it changes on its own without anyone mutating anything.
    pub handshake_age_secs: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// The controller's complete view of the machine at one instant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRecord {
    /// Nanoseconds since the run started. Monotonic, so durations are meaningful even if the
    /// wall clock steps.
    pub taken_monotonic_ns: u64,
    pub firewall: FirewallStateRecord,
    pub routing: RoutingStateRecord,
    pub device: DeviceStateRecord,
    pub upstreams: Vec<UpstreamStateRecord>,
    pub resolver_listening: bool,
}

// --- drift --------------------------------------------------------------------

/// The kinds of difference the controller distinguishes.
///
/// A closed enum, not a string: an invariant that reasons about "was this action allowed to
/// address that difference" must not be one typo away from silently matching nothing. The
/// *subject* — which rule, which set, which peer — lives in the record's [`StableKey`], so this
/// stays a small, stable vocabulary.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    FirewallTableMissing,
    FirewallPolicyStale,
    FirewallUnknownObjects,
    PolicyRuleMissing,
    PolicyRuleStale,
    DefaultRouteMissing,
    DeviceMissing,
    DeviceSettingStale,
    PeerMissing,
    PeerStale,
    PeerExtra,
    UpstreamMissing,
    UpstreamEndpointStale,
    UpstreamNotPassingTraffic,
}

/// One observed difference between desired and observed state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftRecord {
    /// Derived from `subject`, and therefore equal for the same problem across observations.
    pub id: DriftId,
    pub kind: DriftKind,
    /// The canonical identity of what drifted.
    pub subject: StableKey,
    /// Human text. Never parsed by the verifier — it exists so a failure is legible.
    pub detail: String,
    /// Reported for an operator, but not a reason to act, and not unfinished work.
    pub informational: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cidr_round_trips_through_its_compact_text_form() {
        for s in ["10.0.0.0/8", "10.8.0.2/32", "fc00::/7", "::/0"] {
            let json = format!("\"{s}\"");
            let c: Cidr = serde_json::from_str(&json).unwrap();
            assert_eq!(serde_json::to_string(&c).unwrap(), json);
            assert_eq!(c.to_string(), s);
        }
    }

    #[test]
    fn cidr_containment_is_family_aware() {
        let v4: Cidr = serde_json::from_str(r#""10.0.0.0/8""#).unwrap();
        assert!(v4.contains("10.1.2.3".parse().unwrap()));
        assert!(!v4.contains("11.1.2.3".parse().unwrap()));
        // A v6 address is not inside a v4 prefix, whatever the bit pattern.
        assert!(!v4.contains("::a01:203".parse().unwrap()));

        let v6: Cidr = serde_json::from_str(r#""fc00::/7""#).unwrap();
        assert!(v6.contains("fd00:8::1".parse().unwrap()));
        assert!(!v6.contains("2001:db8::1".parse().unwrap()));

        let all: Cidr = serde_json::from_str(r#""0.0.0.0/0""#).unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn a_malformed_cidr_is_an_error_not_a_panic() {
        for bad in [r#""10.0.0.0""#, r#""10.0.0.0/x""#, r#""nonsense/8""#, "17"] {
            assert!(serde_json::from_str::<Cidr>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_rules_identity_covers_selector_table_and_priority() {
        let base = RuleRecord {
            selector: SelectorRecord::FwMark { mark: 0x1000_0001 },
            table: 254,
            priority: 100,
        };
        let other_table = RuleRecord { table: 7, ..base.clone() };
        let other_prio = RuleRecord { priority: 200, ..base.clone() };
        assert_eq!(base.stable_key(), base.clone().stable_key());
        assert_ne!(base.stable_key(), other_table.stable_key());
        assert_ne!(base.stable_key(), other_prio.stable_key());
    }
}

/// An independent read of kernel routing state.
///
/// Written by a harness straight from `ip -j rule` / `ip -j route`, never through the
/// controller's own observation path. `INV-SNAPSHOT-FIDELITY` compares the two: a daemon that
/// misreports what it sees would otherwise be able to satisfy every other control-plane
/// invariant while describing a kernel that does not exist.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadbackDoc {
    pub rules: Vec<RuleRecord>,
    pub routes: Vec<RouteRecord>,
}

/// One WireGuard device, read straight from `wg show <dev> dump`.
///
/// Never through the controller's own observation path, which is the point: the two bugs this
/// tier has already found were both the controller *misreading* WireGuard state — a private key
/// compared in an unstable representation, and a zero pre-shared key not normalised to absent.
/// Neither is visible from inside a snapshot that was produced by the code being questioned.
///
/// # Nothing secret reaches this struct
///
/// `wg show dump` prints the device's private key and each peer's pre-shared key in full. They
/// are reduced to booleans by the parser, before anything is constructed here, so there is no
/// field for a key to land in and no ordering of operations that could leak one into a bundle.
/// The same structural redaction `PlanRecord` relies on, applied at the point of reading.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WgDeviceReadback {
    pub name: String,
    pub listen_port: Option<u16>,
    pub public_key: String,
    /// Whether the kernel holds a private key at all. Never which one.
    pub private_key_present: bool,
    pub peers: Vec<WgPeerReadback>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WgPeerReadback {
    pub public_key: String,
    pub endpoint: Option<String>,
    pub allowed_ips: BTreeSet<Cidr>,
    /// Whether a pre-shared key is configured. Never the key.
    pub preshared_key: bool,
}

/// An independent read of the WireGuard devices, for `INV-DEVICE-FIDELITY`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WgReadbackDoc {
    pub devices: Vec<WgDeviceReadback>,
}

impl WgReadbackDoc {
    pub fn device(&self, name: &str) -> Option<&WgDeviceReadback> {
        self.devices.iter().find(|d| d.name == name)
    }
}

// --- managed state ------------------------------------------------------------

/// The persistent configuration this daemon owns, and nothing else.
///
/// `INV-NO-UNTRACED-MUTATION` asks whether kernel state changed without anyone being entitled
/// to change it. Asking that of a whole [`SnapshotRecord`] would be useless: byte counters
/// climb, handshakes age, timeouts tick down, and none of that is anybody mutating anything.
/// Comparing whole snapshots would either drown the check in noise or force it to be so
/// forgiving that it stopped catching real tampering.
///
/// So the comparison is over an explicit projection: state that is *configured*, that this
/// daemon *owns*, and that therefore should only ever change because somebody with authority
/// changed it. Deliberately excluded:
///
/// * traffic counters, handshake ages, conntrack state — they change on their own;
/// * `unknown_objects` — reported, never owned;
/// * `resolver_listening` — a liveness flag, not configuration;
/// * dynamic set *contents* — resolver-owned by design, and covered instead by the resolver's
///   own mutation scope;
/// * anything in a table or rule the plan does not own — a foreign tool's routing rule is not
///   ours to be surprised by.
///
/// Each entry is keyed by the same [`StableKey`] an action's `covers` uses, so "which action
/// could account for this change" is a lookup rather than a guess.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManagedStateProjection {
    entries: BTreeMap<StableKey, String>,
}

/// One difference between two projections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedChange {
    pub subject: StableKey,
    pub before: Option<String>,
    pub after: Option<String>,
}

impl fmt::Display for ManagedChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (&self.before, &self.after) {
            (Some(b), Some(a)) => write!(f, "{}: {b} -> {a}", self.subject),
            (None, Some(a)) => write!(f, "{}: appeared ({a})", self.subject),
            (Some(b), None) => write!(f, "{}: vanished (was {b})", self.subject),
            (None, None) => write!(f, "{}: unchanged", self.subject),
        }
    }
}

fn join<T: fmt::Display>(items: impl IntoIterator<Item = T>) -> String {
    items.into_iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",")
}

impl ManagedStateProjection {
    /// Project an observation, keeping only what the plan owns.
    pub fn of(snapshot: &SnapshotRecord, plan: &PlanRecord) -> ManagedStateProjection {
        let mut e: BTreeMap<StableKey, String> = BTreeMap::new();
        let fw_key = |what: &str| StableKey::of("firewall").field("what", what).build();

        // --- firewall ---
        match snapshot.firewall.present() {
            None => {
                e.insert(fw_key("table"), "missing".into());
            }
            Some(p) => {
                e.insert(fw_key("table"), "present".into());
                e.insert(fw_key("chains"), join(&p.chains));
                for (name, nets) in &p.static_sets {
                    e.insert(
                        StableKey::of("firewall")
                            .field("what", "static-set")
                            .field("name", name)
                            .build(),
                        join(nets),
                    );
                }
                // Names only: contents are the resolver's, and change without reconciliation.
                e.insert(fw_key("dynamic-sets"), join(&p.dynamic_sets));
                e.insert(
                    fw_key("steering"),
                    join(p.premark_steering.iter().map(|s| format!("{}:{:#x}", s.set, s.mark))),
                );
                e.insert(
                    fw_key("ct-restore-marks"),
                    match &p.ct_restore_marks {
                        Some(m) => join(m.iter().map(|x| format!("{x:#x}"))),
                        None => "none".into(),
                    },
                );
                e.insert(fw_key("ct-save"), p.ct_save.to_string());
                e.insert(fw_key("ct-pin-default"), p.ct_pin_default.to_string());
                e.insert(fw_key("killswitch"), p.killswitch_rule.to_string());
                e.insert(fw_key("invalid-drop"), p.invalid_drop.to_string());
                e.insert(fw_key("masquerade"), join(&p.masquerade));
                e.insert(fw_key("dns-redirect"), p.dns_redirect.to_string());
            }
        }

        // --- routing: only rules and tables the plan owns ---
        let tables = plan.owned_tables();
        for rule in &snapshot.routing.rules {
            if plan.owns_rule(rule) {
                e.insert(rule.stable_key(), "present".into());
            }
        }
        for route in &snapshot.routing.routes {
            if tables.contains(&route.table) {
                e.insert(route.stable_key(), "present".into());
            }
        }

        // --- device ---
        let iface = &plan.device.iface;
        let dev_key = |setting: &str| {
            StableKey::of("device").field("iface", iface).field("setting", setting).build()
        };
        match snapshot.device.present() {
            None => {
                e.insert(dev_key("present"), "false".into());
            }
            Some(d) => {
                e.insert(dev_key("present"), "true".into());
                e.insert(
                    dev_key("listen-port"),
                    d.listen_port.map(|p| p.to_string()).unwrap_or_else(|| "none".into()),
                );
                e.insert(dev_key("private-key"), d.private_key_matches.to_string());
                e.insert(dev_key("addrs"), join(&d.addrs));
                for peer in &d.peers {
                    e.insert(
                        StableKey::of("peer").field("public_key", &peer.public_key).build(),
                        format!("allowed={};psk={}", join(&peer.allowed_ips), peer.preshared_key),
                    );
                }
            }
        }

        // --- upstreams ---
        for u in &snapshot.upstreams {
            e.insert(
                StableKey::of("upstream").field("name", &u.name).build(),
                format!(
                    "present={};addrs={};peer={};endpoint={}",
                    u.present,
                    join(&u.addrs),
                    u.peer_public_key.as_deref().unwrap_or("none"),
                    u.endpoint.as_deref().unwrap_or("none"),
                ),
            );
        }

        ManagedStateProjection { entries: e }
    }

    /// Everything that differs between two projections.
    pub fn changes(&self, next: &ManagedStateProjection) -> Vec<ManagedChange> {
        let mut out = Vec::new();
        for (k, before) in &self.entries {
            match next.entries.get(k) {
                Some(after) if after == before => {}
                after => out.push(ManagedChange {
                    subject: k.clone(),
                    before: Some(before.clone()),
                    after: after.cloned(),
                }),
            }
        }
        for (k, after) in &next.entries {
            if !self.entries.contains_key(k) {
                out.push(ManagedChange {
                    subject: k.clone(),
                    before: None,
                    after: Some(after.clone()),
                });
            }
        }
        out.sort_by(|a, b| a.subject.cmp(&b.subject));
        out
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
