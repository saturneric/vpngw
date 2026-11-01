//! Static configuration model for `vpngw`.
//!
//! This is the single source of truth loaded from `/etc/vpngw/config.yaml`.
//! Mutable device (peer) state lives separately in the SQLite store under
//! `state_dir`, managed via the API/UI — not here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// The kernel's `main` routing table id — the DIRECT egress path.
pub const TABLE_MAIN: u32 = 254;

/// Top-level configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    /// One or more upstream provider tunnels. Client traffic egresses the `default`
    /// upstream unless steered elsewhere by `routing.rules`.
    pub upstreams: Vec<UpstreamConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
    pub dns: DnsConfig,
    #[serde(default)]
    pub ui: UiConfig,
    /// Kernel performance/tuning knobs (currently just the MSS clamp). All fields have
    /// sensible defaults, so the whole block is optional.
    #[serde(default)]
    pub performance: PerfConfig,
    /// Directory for mutable state (peer DB, generated keys).
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
}

/// Kernel-feature tuning. Correctness-critical forwarding sysctls (IP forwarding,
/// reverse-path filtering) and any throughput knobs are set out-of-band by Docker's compose
/// `sysctls:` block, not the daemon; this block only carries tuning the daemon itself applies.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PerfConfig {
    /// Clamp TCP MSS on forwarded SYNs to the path MTU (`tcp option maxseg size set rt
    /// mtu`). Eliminates PMTU black-holes through the double-WireGuard path (client→wg0,
    /// gateway→upstream) that otherwise hang TCP to hosts filtering ICMP. On by default.
    #[serde(default = "default_true")]
    pub mss_clamp: bool,
}

impl Default for PerfConfig {
    fn default() -> Self {
        PerfConfig {
            mss_clamp: default_true(),
        }
    }
}

/// The WireGuard interface that serves the user's devices.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub wg: WgServer,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WgServer {
    #[serde(default = "default_wg_iface")]
    pub interface: String,
    /// IPv4 client subnet as a CIDR range, e.g. `10.8.0.0/24`. The gateway always takes the
    /// `.1` host in this range; peers are allocated the rest. (Host bits are ignored, so
    /// `10.8.0.1/24` is accepted and means the same thing.)
    pub address: String,
    /// Optional IPv6 ULA client subnet as a CIDR range, e.g. `fd00:8::/64`. The gateway
    /// takes `::1`.
    #[serde(default)]
    pub address6: Option<String>,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    /// Server private key. `Key::Auto` generates+persists one under `state_dir`.
    #[serde(default)]
    pub private_key: Key,
    /// Public host/endpoint advertised to clients in generated peer configs
    /// (DNS name or IP the devices dial). Falls back to `address` host if unset.
    #[serde(default)]
    pub public_endpoint: Option<String>,
    /// Optional MTU for the wg0 link. Unset leaves the kernel WireGuard default (1420).
    /// The MSS clamp (see [`PerfConfig::mss_clamp`]) is the primary, self-tuning fix for
    /// TCP path-MTU issues; set this only to also right-size UDP/QUIC.
    #[serde(default)]
    pub mtu: Option<u32>,
}

/// A WireGuard client tunnel to an upstream provider (e.g. AirVPN). Each upstream owns its
/// own interface and routing table. Both the fwmark that steers flows into that table and
/// the table id itself are auto-allocated at runtime (see [`crate::net::marks`] and
/// [`crate::net::tables`]), not configured here.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamConfig {
    /// Stable identifier referenced by `routing.default` and `routing.rules[].to`.
    /// Restricted to `[a-z0-9_]` (used verbatim as an nftables set-name component).
    pub name: String,
    /// The client interface name for this tunnel, e.g. `wgvpn0`. Must be unique.
    pub interface: String,
    /// Our private key for the provider tunnel.
    pub private_key: Key,
    /// The provider server's public key.
    pub peer_public_key: String,
    /// Optional pre-shared key.
    #[serde(default)]
    pub preshared_key: Option<Secret>,
    /// Concrete provider endpoint `ip:port` (AirVPN gives no auto-discovery here).
    pub endpoint: String,
    /// Provider-assigned tunnel address(es), e.g. `10.168.50.171/32`.
    pub address: String,
    #[serde(default)]
    pub address6: Option<String>,
    #[serde(default = "default_keepalive")]
    pub persistent_keepalive: u16,
    /// Optional MTU for this upstream's `wgvpnN` link. Unset leaves the kernel WireGuard
    /// default (1420).
    #[serde(default)]
    pub mtu: Option<u32>,
}

/// Split-routing policy. Unmatched client traffic takes the `default` egress; each
/// `rules` entry carves out specific destinations to a chosen egress — `direct` (bypass
/// the VPN) or a named upstream tunnel.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingConfig {
    /// Default egress for unmatched client traffic: a named upstream or `direct`.
    /// When unset, defaults to the first configured upstream. The kill-switch is armed
    /// only when this resolves to an upstream (not `direct`).
    #[serde(default)]
    pub default: Option<EgressTarget>,
    /// Destination carve-outs: send matching traffic to a specific egress instead of the
    /// `default`. Each rule names its egress (`direct` or an upstream) and the CIDRs /
    /// domain suffixes it applies to. If a destination matches both a `direct` rule and
    /// an upstream rule, `direct` wins.
    #[serde(default)]
    pub rules: Vec<Rule>,
    /// Physical uplink interface used for direct egress (masquerade). Auto-detected
    /// from the default route when unset.
    #[serde(default)]
    pub uplink: Option<String>,
    /// How long (seconds) a domain-steered IP stays pinned to its egress in the dynamic
    /// nftables set, as a *floor* independent of the DNS record's TTL. Domain membership
    /// ("this IP belongs to a `direct` domain") outlives the short DNS TTL a CDN hands out,
    /// and a client that cached the answer keeps hitting that IP; a longer element lifetime
    /// keeps *new* connections landing on the right egress. Established flows are already
    /// pinned by conntrack, so this only governs fresh connections to a cached IP. A longer
    /// record TTL is still honored (`max`). Default 7200.
    #[serde(default = "default_steer_ttl_secs")]
    pub steer_ttl_secs: u32,
}

/// A routing carve-out: steer the listed destinations to egress `to`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The egress these destinations take: `direct` or an upstream `name`.
    pub to: EgressTarget,
    /// Destination CIDRs (v4/v6) matched at the packet layer.
    #[serde(default)]
    pub cidrs: Vec<String>,
    /// Domain suffixes whose resolved IPs are matched (resolver-populated at query time).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Domain-keyword substrings: a query whose name *contains* one is steered here.
    #[serde(default)]
    pub domain_keywords: Vec<String>,
    /// Domain regexes: a query whose (lowercased) name matches one is steered here.
    #[serde(default)]
    pub domain_regexes: Vec<String>,
    /// External sing-box `.srs` rule-sets whose domains/keywords/regexes/CIDRs are merged
    /// into this rule at startup and refreshed periodically. See [`crate::ruleset`].
    #[serde(default)]
    pub rule_sets: Vec<RuleSetRef>,
}

/// A reference to an external sing-box binary rule-set (`.srs`). Its `domain`/`domain_suffix`
/// entries become domain suffixes and its `ip_cidr` ranges become CIDRs on the owning rule.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetRef {
    /// `https://…/name.srs` URL of a sing-box binary rule-set.
    pub url: String,
    /// Re-download + hot-reload cadence, in hours. Defaults to 24.
    #[serde(default = "default_ruleset_refresh_hours")]
    pub refresh_hours: u64,
}

impl Default for RoutingConfig {
    /// Hand-written (not derived) so an omitted `routing:` block still gets the real
    /// `steer_ttl_secs` default rather than a derived `0` — serde only applies the
    /// per-field `#[serde(default = ...)]` when the block is present but the field is absent.
    fn default() -> Self {
        Self {
            default: None,
            rules: Vec::new(),
            uplink: None,
            steer_ttl_secs: default_steer_ttl_secs(),
        }
    }
}

impl RoutingConfig {
    /// CIDRs carved out to egress `target`, in config order.
    pub fn cidrs_to(&self, target: EgressTarget) -> impl Iterator<Item = &String> {
        self.rules.iter().filter(move |r| r.to == target).flat_map(|r| r.cidrs.iter())
    }

    /// Domain suffixes carved out to egress `target`, in config order.
    pub fn domains_to(&self, target: EgressTarget) -> impl Iterator<Item = &String> {
        self.rules.iter().filter(move |r| r.to == target).flat_map(|r| r.domains.iter())
    }

    /// Domain-keyword substrings carved out to egress `target`, in config order.
    pub fn keywords_to(&self, target: EgressTarget) -> impl Iterator<Item = &String> {
        self.rules.iter().filter(move |r| r.to == target).flat_map(|r| r.domain_keywords.iter())
    }

    /// Domain regexes carved out to egress `target`, in config order.
    pub fn regexes_to(&self, target: EgressTarget) -> impl Iterator<Item = &String> {
        self.rules.iter().filter(move |r| r.to == target).flat_map(|r| r.domain_regexes.iter())
    }
}

/// An egress target: a named upstream tunnel, or the direct (non-VPN) path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EgressTarget {
    Direct,
    Upstream(String),
}

impl Serialize for EgressTarget {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for EgressTarget {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let s = String::deserialize(de)?;
        Ok(EgressTarget::from(s.as_str()))
    }
}

impl From<&str> for EgressTarget {
    fn from(s: &str) -> Self {
        if s.eq_ignore_ascii_case("direct") {
            EgressTarget::Direct
        } else {
            EgressTarget::Upstream(s.to_string())
        }
    }
}

impl EgressTarget {
    /// The name used in logs and the `via`/`default` config spellings.
    pub fn as_str(&self) -> &str {
        match self {
            EgressTarget::Direct => "direct",
            EgressTarget::Upstream(name) => name,
        }
    }
}

/// DNS resolver plane.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// Port the resolver binds on the wg0 gateway addresses (both v4 and v6). The IP is not
    /// configured here — it's always the gateway itself, taken from `server.wg.address(6)`.
    /// Defaults to 53.
    #[serde(default = "default_dns_port")]
    pub port: u16,
    /// Upstream resolvers. Each is either a `https://<host>/dns-query` DoH URL or a plain
    /// `<host>[:port]` Do53 target (default port 53), e.g. a local AdGuard Home / Pi-hole.
    pub upstreams: Vec<String>,
}

/// Management API + embedded web UI.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UiConfig {
    #[serde(default = "default_ui_listen")]
    pub listen: SocketAddr,
    /// No longer used. The API is unauthenticated by design — it is reached only from the
    /// user's own devices over the tunnel — so `ui.listen` must stay off untrusted networks.
    ///
    /// Still accepted, so a config written when this was a bearer token keeps booting under
    /// `deny_unknown_fields`; startup warns that it is ignored. Never serialized, so the old
    /// value does not reach `/api/config` and an apply drops it from the file.
    #[serde(default, skip_serializing)]
    pub token: Option<serde_yaml::Value>,
    /// Opt-in passkey login. Unset, the API is open. Set, the UI offers to register a passkey,
    /// and once one exists every `/api/*` route except health and the login flow needs a
    /// session.
    ///
    /// WebAuthn needs HTTPS and a domain name, so this assumes a TLS reverse proxy in front of
    /// `ui.listen`: `origin` is the URL the browser shows, and `rp_id` its host (or a parent
    /// domain of it). Plain `http://<wg0 address>` cannot use passkeys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkey: Option<PasskeyConfig>,
}

/// Where the passkey ceremonies happen, as the browser sees it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyConfig {
    /// The relying-party id: the origin's host, or a registrable parent of it. Credentials are
    /// bound to it, so changing it later strands every registered passkey.
    pub rp_id: String,
    /// The exact origin the UI is served from, e.g. `https://vpngw.example.com`.
    pub origin: String,
}

impl Default for UiConfig {
    fn default() -> Self {
        UiConfig { listen: default_ui_listen(), token: None, passkey: None }
    }
}

/// A WireGuard key source: auto-generated, a literal base64 key, or a file path.
///
/// Accepts several friendly YAML spellings (see the custom `Deserialize`):
///   * `auto`                       -> `Auto`
///   * `"<base64>"`                 -> `Literal`
///   * `{ literal: "<base64>" }`    -> `Literal`
///   * `{ file: /path/to/key }`     -> `File`
#[derive(Debug, Clone, Default)]
pub enum Key {
    /// Generate on first boot and persist under `state_dir`.
    #[default]
    Auto,
    /// Literal base64-encoded 32-byte key.
    Literal(String),
    /// Read the base64 key from this file path.
    File(PathBuf),
}

/// Serializes as `"<redacted>"`, never as the key material.
///
/// `Key` is reachable from `Config` through `server.wg.private_key` and every
/// `upstreams[].private_key`. Nothing serializes a whole `Config` today, but
/// the API does hand back hand-picked slices of it, and a future `json!(cfg)` or a debug
/// endpoint would otherwise leak every secret the daemon holds. Redacting at the type makes
/// that impossible by construction rather than by remembering.
impl Serialize for Key {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Key::Auto => s.serialize_str("auto"),
            Key::Literal(_) | Key::File(_) => s.serialize_str(REDACTED),
        }
    }
}

/// A configured secret held as a plain string (pre-shared keys). Deserializes transparently
/// and serializes as `"<redacted>"`, for the same reason as [`Key`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(REDACTED)
    }
}

impl From<String> for Secret {
    fn from(s: String) -> Secret {
        Secret(s)
    }
}

/// Put back every secret the caller was never shown, in the document rather than the value.
///
/// This has to work on YAML rather than on a parsed [`Config`], and the reason is worth stating
/// because it is not obvious: `Key` and `Secret` serialize as `"<redacted>"` *by construction*,
/// so a `Config` cannot write its own secrets back out. Re-serializing a parsed value would put
/// the sentinel on disk just as surely as writing the submitted document verbatim would. The
/// only representation that can hold both the operator's edit and the real key material is the
/// document itself.
///
/// The rule: a field still holding the sentinel means "unchanged, I was never shown it", so it
/// is taken from `current`. Anything else is taken at face value — that is how a key gets
/// rotated, and how a pre-shared key gets removed by setting it to null.
///
/// Upstreams are matched by name, never by position, so reordering them cannot hand one provider
/// another's key.
pub fn merge_secrets(submitted: &str, current: &str) -> anyhow::Result<String> {
    use serde_yaml::Value;

    let mut next: Value = serde_yaml::from_str(submitted)
        .map_err(|e| anyhow::anyhow!("this is not a valid configuration document: {e}"))?;
    let prev: Value = serde_yaml::from_str(current)
        .map_err(|e| anyhow::anyhow!("the configuration on disk does not parse: {e}"))?;

    fn at<'v>(v: &'v Value, path: &[&str]) -> Option<&'v Value> {
        path.iter().try_fold(v, |acc, k| acc.get(k))
    }

    /// Replace a redacted field from `from`, or explain why it cannot be.
    fn restore(
        target: &mut Value,
        path: &[&str],
        from: Option<&Value>,
        what: &str,
    ) -> anyhow::Result<()> {
        let Some(slot) = path.iter().try_fold(target, |acc, k| acc.get_mut(k)) else {
            return Ok(()); // the field is simply absent, which is a legitimate edit
        };
        if slot.as_str() != Some(REDACTED) {
            return Ok(());
        }
        match from {
            // A previous document that itself holds the sentinel is not a source of truth: it
            // is the fingerprint of an earlier broken round trip. Copying it forward would keep
            // a gateway that already cannot handshake in exactly that state, and silently.
            Some(existing) if existing.as_str() == Some(REDACTED) => anyhow::bail!(
                "{what} is {REDACTED:?} in the configuration on disk as well, so there is no \
                 real value to keep — supply the key, or `auto` to have one generated"
            ),
            Some(existing) => {
                *slot = existing.clone();
                Ok(())
            }
            // Writing the sentinel through as a literal key is the exact failure this exists to
            // prevent — the gateway would come up and fail every handshake — so refuse instead.
            None => anyhow::bail!(
                "{what} is still {REDACTED:?} but there is no existing value to keep — supply \
                 the key, or `auto` to have one generated"
            ),
        }
    }

    restore(
        &mut next,
        &["server", "wg", "private_key"],
        at(&prev, &["server", "wg", "private_key"]),
        "server.wg.private_key",
    )?;

    // Upstreams are a sequence, so they need the name-keyed pass the paths above do not.
    let previous_upstreams: Vec<Value> = prev
        .get("upstreams")
        .and_then(|u| u.as_sequence())
        .cloned()
        .unwrap_or_default();
    let find = |name: &str| -> Option<&Value> {
        previous_upstreams.iter().find(|u| u.get("name").and_then(|n| n.as_str()) == Some(name))
    };

    if let Some(list) = next.get_mut("upstreams").and_then(|u| u.as_sequence_mut()) {
        for up in list.iter_mut() {
            let name = up
                .get("name")
                .and_then(|n| n.as_str())
                .ok_or_else(|| anyhow::anyhow!("every upstream needs a `name`"))?
                .to_string();
            let existing = find(&name).cloned();
            restore(
                up,
                &["private_key"],
                existing.as_ref().and_then(|e| e.get("private_key")),
                &format!("upstreams[{name}].private_key"),
            )?;
            restore(
                up,
                &["preshared_key"],
                existing.as_ref().and_then(|e| e.get("preshared_key")),
                &format!("upstreams[{name}].preshared_key"),
            )?;
        }
    }

    serde_yaml::to_string(&next).map_err(|e| anyhow::anyhow!("re-serializing the configuration: {e}"))
}

/// The configuration the daemon was started from, as it appears on disk.
///
/// Deliberately the *unmerged* config: what `config.yaml` contains, before `ruleset::resolve_into`
/// folds in every `.srs` rule-set. That is what an operator edits and what gets written back —
/// serving the merged form would hand them tens of thousands of generated CIDRs to scroll past
/// and, if they saved it, bake a snapshot of a remote rule-set into their own file.
///
/// `RwLock<Arc<_>>` for the same reason `RulesHandle` is: a reader clones an `Arc` and lets go,
/// so applying a change never blocks a request for longer than a pointer copy.
#[derive(Clone)]
pub struct ConfigHandle(std::sync::Arc<std::sync::RwLock<std::sync::Arc<Config>>>);

impl ConfigHandle {
    pub fn new(initial: std::sync::Arc<Config>) -> ConfigHandle {
        ConfigHandle(std::sync::Arc::new(std::sync::RwLock::new(initial)))
    }

    pub fn current(&self) -> std::sync::Arc<Config> {
        // A poisoned lock is recovered rather than propagated: what it guards is an immutable
        // `Arc` that a panicking reader cannot have left half-written.
        match self.0.read() {
            Ok(g) => g.clone(),
            Err(p) => p.into_inner().clone(),
        }
    }

    pub fn publish(&self, next: std::sync::Arc<Config>) {
        match self.0.write() {
            Ok(mut g) => *g = next,
            Err(p) => *p.into_inner() = next,
        }
    }
}

/// What a redacted secret serializes to. Tests assert no response body contains real key
/// material; this is what they see instead.
pub const REDACTED: &str = "<redacted>";

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D>(de: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Str(String),
            Map {
                #[serde(default)]
                literal: Option<String>,
                #[serde(default)]
                file: Option<PathBuf>,
            },
        }
        match Raw::deserialize(de)? {
            Raw::Str(s) if s.eq_ignore_ascii_case("auto") => Ok(Key::Auto),
            Raw::Str(s) => Ok(Key::Literal(s)),
            Raw::Map { literal: Some(k), .. } => Ok(Key::Literal(k)),
            Raw::Map { file: Some(p), .. } => Ok(Key::File(p)),
            Raw::Map { .. } => Err(serde::de::Error::custom(
                "key map must have a `literal` or `file` field",
            )),
        }
    }
}

/// Materialize a non-`auto` key source (upstream keys can't be auto-generated —
/// they're issued by the provider). `Auto` is an error here; the server key's `auto`
/// path is handled by the state store instead.
pub fn key_material(key: &Key) -> anyhow::Result<String> {
    match key {
        Key::Literal(k) => Ok(k.trim().to_string()),
        Key::File(p) => Ok(std::fs::read_to_string(p)?.trim().to_string()),
        Key::Auto => anyhow::bail!("this key must be provided (not 'auto')"),
    }
}

// --- serde defaults ---
fn default_state_dir() -> PathBuf { PathBuf::from("/var/lib/vpngw") }
fn default_wg_iface() -> String { "wg0".into() }
fn default_listen_port() -> u16 { 51820 }
fn default_keepalive() -> u16 { 25 }
fn default_ui_listen() -> SocketAddr { "0.0.0.0:51821".parse().unwrap() }
fn default_dns_port() -> u16 { 53 }
fn default_true() -> bool { true }
fn default_ruleset_refresh_hours() -> u64 { 24 }
fn default_steer_ttl_secs() -> u32 { 7200 }

/// The gateway host — always `.1` of an IPv4 CIDR `range` — paired with the range's prefix.
/// Host bits in the input are ignored, so `10.8.0.0/24` and `10.8.0.1/24` both yield
/// `10.8.0.1`. `None` if `range` isn't a valid IPv4 CIDR.
fn gateway_host_v4(range: &str) -> Option<(Ipv4Addr, u8)> {
    match range.parse::<IpNet>().ok()? {
        IpNet::V4(net) => Some((Ipv4Addr::from(u32::from(net.network()) + 1), net.prefix_len())),
        IpNet::V6(_) => None,
    }
}

/// The gateway host — always `::1` of an IPv6 CIDR `range` — paired with the range's prefix.
/// `None` if `range` isn't a valid IPv6 CIDR.
fn gateway_host_v6(range: &str) -> Option<(Ipv6Addr, u8)> {
    match range.parse::<IpNet>().ok()? {
        IpNet::V6(net) => Some((Ipv6Addr::from(u128::from(net.network()) + 1), net.prefix_len())),
        IpNet::V4(_) => None,
    }
}

impl Config {
    /// Load and parse the YAML config at `path`.
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading config {}: {e}", path.display()))?;
        let cfg: Config = serde_yaml::from_str(&raw)
            .map_err(|e| anyhow::anyhow!("parsing config {}: {e}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Fields a running process cannot adopt, and which of them this change touches.
    ///
    /// The controller converges the *kernel* on a new desired state, which covers routing,
    /// upstreams, the firewall and the client device. It has no way to move a listening socket
    /// or reopen the state store, so those changes are written to disk and take effect at the
    /// next start. Saying so is the whole point: an operator who edits `ui.listen` and sees
    /// "applied" would reasonably conclude the port had moved.
    pub fn restart_required(&self, next: &Config) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.state_dir != next.state_dir {
            out.push("state_dir");
        }
        if self.ui.listen != next.ui.listen {
            out.push("ui.listen");
        }
        if self.ui.passkey != next.ui.passkey {
            out.push("ui.passkey");
        }
        if self.dns.port != next.dns.port {
            out.push("dns.port");
        }
        if self.dns.upstreams != next.dns.upstreams {
            // The resolver builds its upstream pool once at spawn; there is no hot-swap for it,
            // unlike the domain steering table.
            out.push("dns.upstreams");
        }
        if self.server.wg.interface != next.server.wg.interface {
            // Reconciliation never deletes the client device — `ActionKind::allows` refuses
            // `LinkDel` outright — so a renamed interface would leave the old one up.
            out.push("server.wg.interface");
        }
        out
    }

    /// Look up an upstream by its `name`.
    pub fn upstream(&self, name: &str) -> Option<&UpstreamConfig> {
        self.upstreams.iter().find(|u| u.name == name)
    }

    /// The resolved default egress: the configured `routing.default`, or the first
    /// upstream when unset.
    pub fn default_egress(&self) -> EgressTarget {
        self.routing.default.clone().unwrap_or_else(|| {
            EgressTarget::Upstream(self.upstreams[0].name.clone())
        })
    }

    /// True when the default egress is a VPN tunnel (kill-switch is armed).
    pub fn killswitch_armed(&self) -> bool {
        matches!(self.default_egress(), EgressTarget::Upstream(_))
    }

    /// The gateway's own IPv4 address — always `.1` of the `server.wg.address` range — with
    /// the range's prefix length. This is the wg0 interface address, the DNS server clients
    /// are pointed at, and the base for peer allocation.
    pub fn gateway4(&self) -> (Ipv4Addr, u8) {
        gateway_host_v4(&self.server.wg.address).expect("server.wg.address validated at load")
    }

    /// The gateway's own IPv6 address — always `::1` of the `server.wg.address6` range — with
    /// its prefix, or `None` when no IPv6 range is configured.
    pub fn gateway6(&self) -> Option<(Ipv6Addr, u8)> {
        self.server
            .wg
            .address6
            .as_deref()
            .map(|r| gateway_host_v6(r).expect("server.wg.address6 validated at load"))
    }

    /// The resolver's IPv4 listen/advertise socket: the gateway IPv4 on `dns.port`. This is
    /// the address handed to clients as their DNS server, and the firewall force-redirects
    /// all client port-53 traffic to it.
    pub fn dns_listen(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.gateway4().0), self.dns.port)
    }

    /// The resolver's IPv6 listen socket — the gateway IPv6 on `dns.port` — or `None` when
    /// no `server.wg.address6` is configured.
    pub fn dns_listen6(&self) -> Option<SocketAddr> {
        self.gateway6().map(|(ip, _)| SocketAddr::new(IpAddr::V6(ip), self.dns.port))
    }

    /// Cheap sanity checks that fail fast with actionable messages.
    pub fn validate(&self) -> anyhow::Result<()> {
        if let Some(p) = &self.ui.passkey {
            crate::api::auth::relying_party(p)?;
        }
        if self.dns.upstreams.is_empty() {
            anyhow::bail!(
                "dns.upstreams must list at least one upstream (a https://<host>/dns-query DoH URL, or a plain <host>[:port] Do53 target)"
            );
        }
        // The gateway (`.1` of these ranges) backs the wg interface address, peer
        // allocation and the resolver sockets — parse them now so the accessors can't panic.
        if gateway_host_v4(&self.server.wg.address).is_none() {
            anyhow::bail!(
                "server.wg.address must be an IPv4 CIDR range, e.g. 10.8.0.0/24 (got {:?})",
                self.server.wg.address
            );
        }
        if let Some(a6) = &self.server.wg.address6 {
            if gateway_host_v6(a6).is_none() {
                anyhow::bail!(
                    "server.wg.address6 must be an IPv6 CIDR range, e.g. fd00:8::/64 (got {a6:?})"
                );
            }
        }
        if self.upstreams.is_empty() {
            anyhow::bail!("at least one upstream must be configured");
        }

        // Upstream names and interfaces must be unique; names must be identifier-safe.
        // (Routing table ids and fwmarks are auto-allocated, so nothing to check here.)
        let mut names = std::collections::HashSet::new();
        let mut ifaces = std::collections::HashSet::new();
        for up in &self.upstreams {
            if up.name.is_empty()
                || !up.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                anyhow::bail!("upstream name {:?} must be non-empty [a-z0-9_]", up.name);
            }
            if !names.insert(&up.name) {
                anyhow::bail!("duplicate upstream name {:?}", up.name);
            }
            if !ifaces.insert(&up.interface) {
                anyhow::bail!("duplicate upstream interface {:?}", up.interface);
            }
            if up.endpoint.parse::<SocketAddr>().is_err() && !up.endpoint.contains(':') {
                anyhow::bail!(
                    "upstream {:?} endpoint must be host:port (got {:?})",
                    up.name, up.endpoint
                );
            }
        }

        // Every named reference (default + via) must resolve to a real upstream.
        if let Some(EgressTarget::Upstream(name)) = &self.routing.default {
            if self.upstream(name).is_none() {
                anyhow::bail!("routing.default references unknown upstream {name:?}");
            }
        }
        for rule in &self.routing.rules {
            if let EgressTarget::Upstream(name) = &rule.to {
                if self.upstream(name).is_none() {
                    anyhow::bail!("routing.rules references unknown upstream {name:?}");
                }
            }
            for rs in &rule.rule_sets {
                if !rs.url.starts_with("https://") {
                    anyhow::bail!("routing rule-set url must be https:// (got {:?})", rs.url);
                }
                if rs.refresh_hours == 0 {
                    anyhow::bail!("routing rule-set refresh_hours must be > 0 (url {:?})", rs.url);
                }
            }
            // Hand-written regexes are checked here so a typo fails at load, not at runtime.
            // (Rule-set regexes are compiled — and individually skipped on error — later.)
            for re in &rule.domain_regexes {
                if let Err(e) = regex::Regex::new(re) {
                    anyhow::bail!("invalid domain_regex {re:?}: {e}");
                }
            }
            // CIDRs go into nftables sets verbatim. An unparseable one used to degrade to a
            // plain string element and only blow up when `nft` rejected the whole ruleset —
            // at which point the firewall (kill-switch included) fails to apply. Catch it at
            // load instead, where the message can name the offending entry.
            for c in &rule.cidrs {
                if c.parse::<IpNet>().is_err() {
                    anyhow::bail!(
                        "routing rule to {:?} has an invalid cidr {c:?} (expected e.g. 10.0.0.0/8 or fc00::/7)",
                        rule.to.as_str()
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal single-upstream config that passes validation. Tests mutate a parsed
    /// copy of this to exercise individual failure branches in isolation.
    const BASE: &str = r#"
server:
  wg:
    address: 10.8.0.1/24
upstreams:
  - name: airvpn
    interface: wgvpn0
    private_key: { literal: "AAAA" }
    peer_public_key: "BBBB"
    endpoint: "1.2.3.4:1637"
    address: 10.168.0.2/32
dns:
  upstreams:
    - https://dns.example/dns-query
"#;

    fn parse(yaml: &str) -> Config {
        serde_yaml::from_str(yaml).expect("yaml must parse")
    }

    fn base() -> Config {
        parse(BASE)
    }

    #[test]
    fn steer_ttl_defaults_and_honors_override() {
        // Absent from YAML → the default (not the derived-Default 0).
        assert_eq!(base().routing.steer_ttl_secs, default_steer_ttl_secs());

        // Explicit value under `routing` is honored.
        let cfg = parse(&format!("{BASE}\nrouting:\n  steer_ttl_secs: 900\n"));
        assert_eq!(cfg.routing.steer_ttl_secs, 900);
    }

    // --- gateway (.1 of the range) & dns listen -----------------------------

    #[test]
    fn gateway_is_dot_one_of_range() {
        // Network form: gateway is .1 of the /24.
        let mut cfg = base();
        cfg.server.wg.address = "10.8.0.0/24".into();
        assert_eq!(cfg.gateway4(), ("10.8.0.1".parse().unwrap(), 24));
        // dns.port defaults to 53 and binds the gateway.
        assert_eq!(cfg.dns_listen(), "10.8.0.1:53".parse().unwrap());

        // Host form is accepted and means the same thing — host bits are ignored.
        cfg.server.wg.address = "10.8.0.1/24".into();
        assert_eq!(cfg.gateway4().0, "10.8.0.1".parse::<std::net::Ipv4Addr>().unwrap());
        cfg.server.wg.address = "10.8.0.99/24".into();
        assert_eq!(cfg.gateway4().0, "10.8.0.1".parse::<std::net::Ipv4Addr>().unwrap());
    }

    #[test]
    fn gateway6_is_colon_one_of_range() {
        let mut cfg = base();
        cfg.server.wg.address6 = Some("fd00:8::/64".into());
        assert_eq!(cfg.gateway6(), Some(("fd00:8::1".parse().unwrap(), 64)));
        assert_eq!(cfg.dns_listen6(), Some("[fd00:8::1]:53".parse().unwrap()));

        cfg.server.wg.address6 = None;
        assert_eq!(cfg.gateway6(), None);
        assert_eq!(cfg.dns_listen6(), None);
    }

    /// The failure this guards against is not subtle: `Key`'s deserializer reads the redaction
    /// sentinel as a *literal key*, so a document that has been out to a client and back would
    /// replace the server's private key with the string `<redacted>`.
    #[test]
    fn a_redacted_round_trip_keeps_every_secret() {
        let mut cfg = base();
        cfg.server.wg.private_key = Key::Literal("SERVERKEY".into());
        cfg.upstreams[0].private_key = Key::Literal("UPKEY".into());
        cfg.upstreams[0].preshared_key = Some(Secret::from("UPPSK".to_string()));

        // What is actually on disk still holds the keys; what the client is shown does not.
        let on_disk = disk_document(&cfg);
        let shown = serde_yaml::to_string(&cfg).expect("serializes");
        assert!(shown.contains(REDACTED), "the client is shown the sentinel");
        assert!(!shown.contains("SERVERKEY"));

        // Returned untouched, it must come back holding the real keys — and, crucially, the
        // merged *document* must too, because that is what gets written.
        let merged = merge_secrets(&shown, &on_disk).expect("merges");
        assert!(!merged.contains(REDACTED), "no sentinel may reach the file: {merged}");
        let back: Config = serde_yaml::from_str(&merged).expect("parses");
        assert!(matches!(&back.server.wg.private_key, Key::Literal(k) if k == "SERVERKEY"));
        assert!(matches!(&back.upstreams[0].private_key, Key::Literal(k) if k == "UPKEY"));
        assert_eq!(back.upstreams[0].preshared_key.as_ref().map(|s| s.as_str()), Some("UPPSK"));
    }

    /// Restoring must not stand in the way of actually rotating a key.
    #[test]
    fn a_supplied_secret_replaces_the_old_one() {
        let mut cfg = base();
        cfg.server.wg.private_key = Key::Literal("OLD".into());
        let on_disk = disk_document(&cfg);

        let mut edited: serde_yaml::Value = serde_yaml::from_str(&on_disk).expect("parses");
        edited["server"]["wg"]["private_key"] = "NEW".into();
        let merged =
            merge_secrets(&serde_yaml::to_string(&edited).unwrap(), &on_disk).expect("merges");
        let back: Config = serde_yaml::from_str(&merged).expect("parses");
        assert!(matches!(&back.server.wg.private_key, Key::Literal(k) if k == "NEW"));

        // `auto` is a real choice too, not a missing value.
        edited["server"]["wg"]["private_key"] = "auto".into();
        let merged =
            merge_secrets(&serde_yaml::to_string(&edited).unwrap(), &on_disk).expect("merges");
        let back: Config = serde_yaml::from_str(&merged).expect("parses");
        assert!(matches!(back.server.wg.private_key, Key::Auto));
    }

    /// Removing a pre-shared key must mean removing it.
    #[test]
    fn a_cleared_preshared_key_is_not_resurrected() {
        let mut cfg = base();
        cfg.upstreams[0].preshared_key = Some(Secret::from("PSK".to_string()));
        let on_disk = disk_document(&cfg);

        let mut edited: serde_yaml::Value = serde_yaml::from_str(&on_disk).expect("parses");
        edited["upstreams"][0]["preshared_key"] = serde_yaml::Value::Null;
        let merged =
            merge_secrets(&serde_yaml::to_string(&edited).unwrap(), &on_disk).expect("merges");
        let back: Config = serde_yaml::from_str(&merged).expect("parses");
        assert!(back.upstreams[0].preshared_key.is_none());
    }

    /// A new upstream has nothing to restore from, so the sentinel must be refused rather than
    /// written through as a literal key that would never complete a handshake.
    #[test]
    fn a_sentinel_with_nothing_behind_it_is_refused() {
        let cfg = base();
        let on_disk = disk_document(&cfg);

        let mut edited: serde_yaml::Value = serde_yaml::from_str(&on_disk).expect("parses");
        let mut added = edited["upstreams"][0].clone();
        added["name"] = "brand-new".into();
        added["interface"] = "wgvpn9".into();
        added["private_key"] = REDACTED.into();
        edited["upstreams"].as_sequence_mut().unwrap().push(added);

        let err = merge_secrets(&serde_yaml::to_string(&edited).unwrap(), &on_disk)
            .expect_err("must refuse");
        let msg = format!("{err}");
        assert!(msg.contains("brand-new"), "{msg}");
        assert!(msg.contains("no existing value"), "{msg}");
    }

    /// A file that already holds the sentinel is the fingerprint of an earlier broken round
    /// trip, not a source of truth. Copying it forward would keep a gateway that cannot
    /// handshake in exactly that state, silently and indefinitely.
    #[test]
    fn a_sentinel_already_on_disk_is_not_a_secret_to_keep() {
        let cfg = base();
        let damaged = serde_yaml::to_string(&cfg).expect("serializes"); // redacted throughout
        let err = merge_secrets(&damaged, &damaged).expect_err("must refuse");
        let msg = format!("{err}");
        assert!(msg.contains("on disk as well"), "{msg}");
    }

    /// Upstreams are matched by name, so reordering them cannot hand one provider another's key.
    #[test]
    fn reordering_upstreams_does_not_cross_their_keys_over() {
        let mut cfg = base();
        let mut second = cfg.upstreams[0].clone();
        second.name = "second".into();
        second.interface = "wgvpn1".into();
        second.private_key = Key::Literal("SECOND".into());
        cfg.upstreams[0].private_key = Key::Literal("FIRST".into());
        cfg.upstreams.push(second);
        let on_disk = disk_document(&cfg);

        let shown = serde_yaml::to_string(&cfg).expect("serializes");
        let mut edited: serde_yaml::Value = serde_yaml::from_str(&shown).expect("parses");
        edited["upstreams"].as_sequence_mut().unwrap().reverse();

        let merged =
            merge_secrets(&serde_yaml::to_string(&edited).unwrap(), &on_disk).expect("merges");
        let back: Config = serde_yaml::from_str(&merged).expect("parses");
        for up in &back.upstreams {
            let want = if up.name == "second" { "SECOND" } else { "FIRST" };
            assert!(
                matches!(&up.private_key, Key::Literal(k) if k == want),
                "{} got the wrong key",
                up.name
            );
        }
    }

    /// The document as it exists on disk: real secrets, not the redacted rendering.
    ///
    /// `Config` cannot produce this — that is the whole reason the merge works on documents —
    /// so the test writes the key material back in the way a real file has it.
    fn disk_document(cfg: &Config) -> String {
        let mut doc: serde_yaml::Value =
            serde_yaml::from_str(&serde_yaml::to_string(cfg).expect("serializes")).expect("parses");
        fn put(doc: &mut serde_yaml::Value, path: &[&str], key: &Key) {
            let Some(slot) = path.iter().try_fold(doc, |acc, k| acc.get_mut(k)) else { return };
            *slot = match key {
                Key::Auto => "auto".into(),
                Key::Literal(k) => k.as_str().into(),
                Key::File(p) => serde_yaml::from_str(&format!("{{ file: {} }}", p.display()))
                    .expect("file key"),
            };
        }
        put(&mut doc, &["server", "wg", "private_key"], &cfg.server.wg.private_key);
        for (i, up) in cfg.upstreams.iter().enumerate() {
            let list = doc["upstreams"].as_sequence_mut().expect("sequence");
            let entry = &mut list[i];
            entry["private_key"] = match &up.private_key {
                Key::Auto => "auto".into(),
                Key::Literal(k) => k.as_str().into(),
                Key::File(p) => p.display().to_string().into(),
            };
            entry["preshared_key"] = match &up.preshared_key {
                Some(s) => s.as_str().into(),
                None => serde_yaml::Value::Null,
            };
        }
        serde_yaml::to_string(&doc).expect("serializes")
    }

    #[test]
    fn changes_a_running_process_cannot_adopt_are_named() {
        let cfg = base();
        let mut next = cfg.clone();
        assert!(cfg.restart_required(&next).is_empty(), "an identical config needs nothing");

        next.ui.listen = "127.0.0.1:9999".parse().expect("addr");
        next.dns.port = 5354;
        next.server.wg.interface = "wg1".into();
        let need = cfg.restart_required(&next);
        assert!(need.contains(&"ui.listen"), "{need:?}");
        assert!(need.contains(&"dns.port"), "{need:?}");
        assert!(need.contains(&"server.wg.interface"), "{need:?}");

        // Routing is the controller's job, and must not be reported as needing a restart.
        let mut routed = cfg.clone();
        routed.routing.default = Some(EgressTarget::Direct);
        assert!(cfg.restart_required(&routed).is_empty());
    }

    #[test]
    fn validate_rejects_non_cidr_gateway_ranges() {
        let mut cfg = base();
        cfg.server.wg.address = "10.8.0.1".into(); // no prefix
        assert!(cfg.validate().is_err());

        let mut cfg = base();
        cfg.server.wg.address6 = Some("10.8.0.0/24".into()); // v4 in the v6 slot
        assert!(cfg.validate().is_err());
    }

    // --- defaults & serde spellings -----------------------------------------

    /// `ui.token` was once the API's bearer token. A config that still sets it must boot rather
    /// than fail `deny_unknown_fields`, and the obsolete value must not be echoed back.
    #[test]
    fn a_legacy_ui_token_is_accepted_and_never_serialized() {
        for spelling in ["auto", "\"literal-token\"", "{ file: /run/secrets/token }"] {
            let mut doc: serde_yaml::Value =
                serde_yaml::from_str(&disk_document(&base())).expect("parses");
            doc["ui"] = serde_yaml::from_str(&format!("{{ token: {spelling} }}")).expect("ui");
            let cfg: Config =
                serde_yaml::from_value(doc).unwrap_or_else(|e| panic!("{spelling}: {e}"));
            assert!(cfg.ui.token.is_some(), "{spelling}");
            let shown = serde_yaml::to_string(&cfg).expect("serializes");
            assert!(!shown.contains("token"), "{spelling} was echoed back: {shown}");
        }
    }

    #[test]
    fn applies_serde_defaults() {
        let cfg = base();
        assert_eq!(cfg.server.wg.interface, "wg0");
        assert_eq!(cfg.server.wg.listen_port, 51820);
        assert_eq!(cfg.upstreams[0].persistent_keepalive, 25);
        assert_eq!(cfg.state_dir, PathBuf::from("/var/lib/vpngw"));
        assert_eq!(cfg.ui.listen, "0.0.0.0:51821".parse().unwrap());
        assert!(cfg.ui.token.is_none());
        assert!(cfg.routing.rules.is_empty());
        // Performance block is optional and defaults with MSS clamp on, no MTU override.
        assert!(cfg.performance.mss_clamp);
        assert!(cfg.server.wg.mtu.is_none());
        assert!(cfg.upstreams[0].mtu.is_none());
    }

    #[test]
    fn rejects_unknown_fields() {
        // `deny_unknown_fields` guards against silent typos in the hand-edited YAML.
        let yaml = BASE.replace("state_dir", "");
        let bad = format!("{yaml}\nnonsense_key: true\n");
        assert!(serde_yaml::from_str::<Config>(&bad).is_err());
    }

    #[test]
    fn base_config_is_valid() {
        base().validate().expect("base config must validate");
    }

    // --- Key deserialization ------------------------------------------------

    fn key_of(yaml_value: &str) -> Key {
        #[derive(Deserialize)]
        struct Holder {
            k: Key,
        }
        serde_yaml::from_str::<Holder>(&format!("k: {yaml_value}")).unwrap().k
    }

    #[test]
    fn key_auto_spelling() {
        assert!(matches!(key_of("auto"), Key::Auto));
        assert!(matches!(key_of("AUTO"), Key::Auto)); // case-insensitive
    }

    #[test]
    fn key_literal_spellings() {
        assert!(matches!(key_of("\"abc123\""), Key::Literal(k) if k == "abc123"));
        assert!(matches!(key_of("{ literal: \"xyz\" }"), Key::Literal(k) if k == "xyz"));
    }

    #[test]
    fn key_file_spelling() {
        assert!(matches!(key_of("{ file: /etc/wg.key }"), Key::File(p) if p == std::path::Path::new("/etc/wg.key")));
    }

    #[test]
    fn key_empty_map_is_error() {
        #[derive(Deserialize)]
        struct Holder {
            #[allow(dead_code)]
            k: Key,
        }
        assert!(serde_yaml::from_str::<Holder>("k: {}").is_err());
    }

    #[test]
    fn key_material_reads_literal_and_file() {
        assert_eq!(key_material(&Key::Literal("  base64==  ".into())).unwrap(), "base64==");
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), "filekey==\n").unwrap();
        assert_eq!(key_material(&Key::File(f.path().to_path_buf())).unwrap(), "filekey==");
        assert!(key_material(&Key::Auto).is_err());
        assert!(key_material(&Key::File("/no/such/file".into())).is_err());
    }

    // --- EgressTarget -------------------------------------------------------

    #[test]
    fn egress_target_from_and_as_str() {
        assert_eq!(EgressTarget::from("direct"), EgressTarget::Direct);
        assert_eq!(EgressTarget::from("DIRECT"), EgressTarget::Direct); // case-insensitive
        assert_eq!(EgressTarget::from("us"), EgressTarget::Upstream("us".into()));
        assert_eq!(EgressTarget::Direct.as_str(), "direct");
        assert_eq!(EgressTarget::Upstream("us".into()).as_str(), "us");
    }

    #[test]
    fn egress_target_serde_roundtrip() {
        for t in [EgressTarget::Direct, EgressTarget::Upstream("us".into())] {
            let s = serde_yaml::to_string(&t).unwrap();
            let back: EgressTarget = serde_yaml::from_str(&s).unwrap();
            assert_eq!(t, back);
        }
    }

    // --- resolution helpers -------------------------------------------------

    #[test]
    fn default_egress_explicit_and_implicit() {
        let mut cfg = base();
        // Implicit: unset default falls back to the first upstream.
        cfg.routing.default = None;
        assert_eq!(cfg.default_egress(), EgressTarget::Upstream("airvpn".into()));
        // Explicit direct.
        cfg.routing.default = Some(EgressTarget::Direct);
        assert_eq!(cfg.default_egress(), EgressTarget::Direct);
    }

    #[test]
    fn killswitch_armed_only_for_upstream_default() {
        let mut cfg = base();
        cfg.routing.default = Some(EgressTarget::Upstream("airvpn".into()));
        assert!(cfg.killswitch_armed());
        cfg.routing.default = Some(EgressTarget::Direct);
        assert!(!cfg.killswitch_armed());
        // Implicit default (first upstream) also arms it.
        cfg.routing.default = None;
        assert!(cfg.killswitch_armed());
    }

    #[test]
    fn upstream_lookup() {
        let cfg = base();
        assert!(cfg.upstream("airvpn").is_some());
        assert!(cfg.upstream("nope").is_none());
    }

    #[test]
    fn cidrs_and_domains_to_filter_and_order() {
        let mut cfg = base();
        cfg.routing.rules = vec![
            Rule { to: EgressTarget::Direct, cidrs: vec!["10.0.0.0/8".into()], domains: vec!["a.com".into()], domain_keywords: vec![], domain_regexes: vec![], rule_sets: vec![] },
            Rule { to: EgressTarget::Upstream("airvpn".into()), cidrs: vec!["1.1.1.0/24".into()], domains: vec!["b.com".into()], domain_keywords: vec![], domain_regexes: vec![], rule_sets: vec![] },
            Rule { to: EgressTarget::Direct, cidrs: vec!["192.168.0.0/16".into()], domains: vec![], domain_keywords: vec![], domain_regexes: vec![], rule_sets: vec![] },
        ];
        let direct_cidrs: Vec<_> = cfg.routing.cidrs_to(EgressTarget::Direct).collect();
        assert_eq!(direct_cidrs, ["10.0.0.0/8", "192.168.0.0/16"]); // config order preserved
        let direct_domains: Vec<_> = cfg.routing.domains_to(EgressTarget::Direct).collect();
        assert_eq!(direct_domains, ["a.com"]);
        let up_cidrs: Vec<_> = cfg.routing.cidrs_to(EgressTarget::Upstream("airvpn".into())).collect();
        assert_eq!(up_cidrs, ["1.1.1.0/24"]);
    }

    // --- validation failure branches ----------------------------------------

    fn expect_invalid(mutate: impl FnOnce(&mut Config)) {
        let mut cfg = base();
        mutate(&mut cfg);
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn rejects_invalid_rule_cidrs() {
        // CIDRs are spliced into nftables sets verbatim. A malformed one used to become a
        // bogus set element and fail only when `nft` rejected the whole ruleset — which
        // takes the kill-switch down with it. It must fail at load instead.
        for bad in ["10.0.0.0/33", "10.0.0.0/notnum", "not-an-ip", "10.0.0.0/", "fc00::/129"] {
            let mut cfg = base();
            cfg.routing.rules.push(Rule {
                to: EgressTarget::Direct,
                cidrs: vec![bad.to_string()],
                domains: vec![],
                domain_keywords: vec![],
                domain_regexes: vec![],
                rule_sets: vec![],
            });
            let err = cfg.validate().unwrap_err().to_string();
            assert!(err.contains(bad), "error should name the bad cidr {bad:?}: {err}");
        }
    }

    #[test]
    fn accepts_valid_rule_cidrs_in_both_families() {
        let mut cfg = base();
        cfg.routing.rules.push(Rule {
            to: EgressTarget::Direct,
            cidrs: vec![
                "10.0.0.0/8".into(),
                "192.168.1.0/24".into(),
                "fc00::/7".into(),
                "2001:db8::/32".into(),
            ],
            domains: vec![],
            domain_keywords: vec![],
            domain_regexes: vec![],
            rule_sets: vec![],
        });
        cfg.validate().expect("well-formed CIDRs must validate");
    }

    #[test]
    fn rejects_empty_dns_upstreams() {
        expect_invalid(|c| c.dns.upstreams.clear());
    }

    #[test]
    fn rejects_empty_upstreams() {
        expect_invalid(|c| c.upstreams.clear());
    }

    #[test]
    fn rejects_bad_upstream_names() {
        for bad in ["", "AirVPN", "air-vpn", "air vpn", "airⓥpn"] {
            expect_invalid(|c| c.upstreams[0].name = bad.to_string());
        }
    }

    #[test]
    fn accepts_identifier_safe_names() {
        let mut cfg = base();
        cfg.upstreams[0].name = "us_east_2".into();
        cfg.routing.default = Some(EgressTarget::Upstream("us_east_2".into()));
        cfg.validate().expect("[a-z0-9_] name must be accepted");
    }

    #[test]
    fn rejects_duplicate_name_and_iface() {
        let second = |name: &str, iface: &str| {
            let mut u = base().upstreams[0].clone();
            u.name = name.into();
            u.interface = iface.into();
            u
        };
        // duplicate name
        expect_invalid(|c| c.upstreams.push(second("airvpn", "wgvpn1")));
        // duplicate interface
        expect_invalid(|c| c.upstreams.push(second("us", "wgvpn0")));
    }

    #[test]
    fn rejects_endpoint_without_port() {
        expect_invalid(|c| c.upstreams[0].endpoint = "no-port-here".into());
    }

    #[test]
    fn accepts_hostname_endpoint_with_port() {
        let mut cfg = base();
        cfg.upstreams[0].endpoint = "us.airvpn.example:1637".into();
        cfg.validate().expect("host:port endpoint must be accepted");
    }

    #[test]
    fn rejects_unknown_default_reference() {
        expect_invalid(|c| c.routing.default = Some(EgressTarget::Upstream("ghost".into())));
    }

    #[test]
    fn rejects_unknown_rule_reference() {
        expect_invalid(|c| {
            c.routing.rules = vec![Rule {
                to: EgressTarget::Upstream("ghost".into()),
                cidrs: vec![],
                domains: vec![],
                domain_keywords: vec![],
                domain_regexes: vec![],
                rule_sets: vec![],
            }]
        });
    }

    #[test]
    fn direct_default_and_rules_need_no_upstream_ref() {
        let mut cfg = base();
        cfg.routing.default = Some(EgressTarget::Direct);
        cfg.routing.rules = vec![Rule {
            to: EgressTarget::Direct,
            cidrs: vec!["10.0.0.0/8".into()],
            domains: vec![],
            domain_keywords: vec![],
            domain_regexes: vec![],
            rule_sets: vec![],
        }];
        cfg.validate().expect("direct references never dangle");
    }

    #[test]
    fn example_config_loads_and_validates() {
        let cfg = Config::load(std::path::Path::new("config.example.yaml")).unwrap();
        assert_eq!(cfg.default_egress(), EgressTarget::Upstream("airvpn".into()));
        assert!(cfg.killswitch_armed());
        // The example carves out both domains and CIDRs to direct. Asserted by shape, not
        // by count: the example config is documentation and its contents change.
        assert!(cfg.routing.domains_to(EgressTarget::Direct).next().is_some());
        assert!(cfg.routing.cidrs_to(EgressTarget::Direct).next().is_some());
        // Both families are represented, so the v4/v6 split in the ruleset is exercised.
        let direct: Vec<&String> = cfg.routing.cidrs_to(EgressTarget::Direct).collect();
        assert!(direct.iter().any(|c| !c.contains(':')), "a v4 direct CIDR: {direct:?}");
        assert!(direct.iter().any(|c| c.contains(':')), "a v6 direct CIDR: {direct:?}");
    }
}
