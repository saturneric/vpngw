//! `PolicyPlan` — the desired state of the traffic-control plane.
//!
//! Everything the daemon programs into the kernel derives from this one value: the nftables
//! ruleset, the `ip rule` policy rules, the per-egress default routes, the `wg0` device and
//! its peers, and each upstream tunnel. Subsystems do not re-read [`Config`]; they read their
//! slice of the plan. That is what makes the controller's job tractable — desired state is a
//! single comparable, hashable value, so "has the kernel converged?" is a diff and not a pile
//! of subsystem-specific guesses.
//!
//! The plan is also what the simulator ([`crate::net::sim`]) replays, so the thing that
//! predicts where a packet goes and the thing that programs the kernel cannot disagree
//! about the policy: there is only one policy.
//!
//! Two properties are load-bearing:
//!
//! * **Hashable.** A refresh compares plan hashes to decide whether the kernel needs
//!   touching at all.
//! * **Ordered.** `steer_order` fixes the `premark` evaluation order (upstream sets first,
//!   direct sets last, so "direct wins"), and the renderer must not reorder it.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, Result};
use ipnet::IpNet;
use vpngw_evidence::ids::{StableIdentity, StableKey};
use vpngw_evidence::records::RouteRecord;

use crate::config::{Config, EgressTarget, TABLE_MAIN};
use crate::net::marks::Marks;
use crate::net::tables::Tables;
use crate::wg::Peer;

/// Which address family a set or route belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(ip: IpAddr) -> Family {
        if ip.is_ipv4() {
            Family::V4
        } else {
            Family::V6
        }
    }

    /// The nftables payload protocol keyword for a destination-address match.
    pub fn nft_proto(&self) -> &'static str {
        match self {
            Family::V4 => "ip",
            Family::V6 => "ip6",
        }
    }
}

/// How a steering set is populated.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SetKind {
    /// Static prefixes from config and merged rule-sets. Owned by the plan: the controller
    /// may flush and rewrite these freely.
    Static(Vec<IpNet>),
    /// Populated at runtime by the resolver as it answers steered queries. **Not** described
    /// by the plan — the plan only says the set must exist. Its contents are dynamic state
    /// and must survive a policy update (see `firewall::static_update`).
    Dynamic,
}

/// One nftables set in the `inet vpngw` table.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SetSpec {
    pub name: String,
    pub family: Family,
    pub kind: SetKind,
    /// The egress a destination in this set is steered to.
    pub target: EgressTarget,
    /// The fwmark stamped on packets matching this set.
    pub mark: u32,
}

impl SetSpec {
    pub fn is_dynamic(&self) -> bool {
        matches!(self.kind, SetKind::Dynamic)
    }
}

/// One egress: its mark, the routing table holding its default route, and the interface that
/// table sends packets out of.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Egress {
    pub target: EgressTarget,
    pub mark: u32,
    pub table: u32,
    pub oif: String,
}

/// The nftables half of the desired state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FirewallSpec {
    /// Client-facing interface; every steering and kill-switch rule is gated on it.
    pub wg: String,
    /// Physical uplink; the kill-switch and the direct masquerade key off it.
    pub uplink: String,
    /// Interfaces to masquerade out of, in emission order (upstream tunnels, then uplink).
    ///
    /// NAT configuration, *not* authorization. Do not derive security decisions from this —
    /// see [`FirewallSpec::managed_egress_interfaces`].
    pub masquerade: Vec<String>,
    /// Every interface that is an authorized managed policy attachment, sorted.
    ///
    /// Sorted for the same reason `known_marks` is: `FirewallSpec` derives `PartialEq`/`Hash`
    /// and feeds `fingerprint()`, so an order that varied with config order would make the plan
    /// compare unequal to itself.
    pub tunnels: Vec<String>,
    /// Port the resolver listens on; client port-53 traffic is redirected here.
    pub dns_port: u16,
    pub direct_mark: u32,
    /// Whether the kill-switch chain is armed (the default egress is a tunnel).
    pub killswitch: bool,
    pub mss_clamp: bool,
    /// Every set in the table, in creation order.
    pub sets: Vec<SetSpec>,
    /// `premark` steering-rule order: set names, upstream sets first and direct sets last, so
    /// a destination in both ends up direct (last write wins).
    pub steer_order: Vec<String>,
    /// Marks the conntrack-restore rule is allowed to trust. A pinned flow carrying a mark
    /// outside this set — an upstream removed by a refresh, or a mark from another tool — is
    /// re-classified instead of being routed to a table that may no longer exist.
    pub known_marks: Vec<u32>,
    /// Whether an established flow that matched no steering set stays on the default egress
    /// for its whole life. Always set by this build; a field so the evidence can say so, and so
    /// a verifier reading an older plan does not demand a rule that plan never asked for.
    pub pin_default_flows: bool,
}

impl FirewallSpec {
    /// Every interface that is an authorized managed policy attachment.
    ///
    /// The kill-switch drops client traffic leaving by anything that is not one of these and is
    /// not the client interface itself. Deliberately *not* `masquerade`: NAT configuration and
    /// security authorization are different concepts and will diverge — a managed target that
    /// needs no masquerade, or an interface that needs masquerade but is not a policy target.
    /// Routing the renderer through this seam is what keeps that divergence from silently
    /// becoming a fail-open.
    pub fn managed_egress_interfaces(&self) -> &[String] {
        &self.tunnels
    }
}

/// A default route in one of our per-egress tables.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RouteSpec {
    pub table: u32,
    pub oif: String,
    pub family: Family,
}

/// The policy-routing half of the desired state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutingSpec {
    pub rules: Vec<crate::net::routing::PolicyRule>,
    pub routes: Vec<RouteSpec>,
}

/// One client device as it should appear on `wg0`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PeerSpec {
    pub public_key: String,
    pub preshared_key: Option<String>,
    /// `(address, prefix)` pairs: the peer's v4 `/32` and optional v6 `/128`.
    pub allowed_ips: BTreeSet<(IpAddr, u8)>,
}

/// The `wg0` server device as it should be.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DeviceSpec {
    pub iface: String,
    pub private_key: String,
    pub listen_port: u16,
    pub addrs: Vec<IpNet>,
    pub mtu: Option<u32>,
    /// Enabled peers only. A disabled peer is absent from the desired state, which is what
    /// makes "remove it from the kernel" fall out of the diff rather than needing a rule.
    pub peers: Vec<PeerSpec>,
}

/// One upstream tunnel as it should be.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpstreamSpec {
    pub name: String,
    pub iface: String,
    pub private_key: String,
    pub peer_public_key: String,
    pub preshared_key: Option<String>,
    /// The configured endpoint, unresolved. Resolution happens at perform time so a provider
    /// that rotates the address behind a hostname can be re-dialed without a new plan.
    pub endpoint: String,
    pub keepalive: u16,
    pub addrs: Vec<IpNet>,
    pub mtu: Option<u32>,
    pub mark: u32,
    pub table: u32,
}

impl std::fmt::Display for RouteSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "table {} dev {} ({:?})", self.table, self.oif, self.family)
    }
}

impl RouteSpec {
    /// This route as evidence.
    pub fn record(&self) -> RouteRecord {
        RouteRecord {
            table: self.table,
            oif: self.oif.clone(),
            family: self.family.record(),
        }
    }
}

/// A route's identity. Delegated to the evidence record, so the daemon and the verifier cannot
/// end up with two spellings of the same thing.
impl StableIdentity for RouteSpec {
    fn stable_key(&self) -> StableKey {
        self.record().stable_key()
    }
}

impl Family {
    /// This family as evidence.
    pub fn record(&self) -> vpngw_evidence::records::Family {
        match self {
            Family::V4 => vpngw_evidence::records::Family::V4,
            Family::V6 => vpngw_evidence::records::Family::V6,
        }
    }
}

/// The complete desired state of the traffic-control plane.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PolicyPlan {
    /// Bumped every time the desired state changes. The controller reports convergence by
    /// comparing this against the generation it has actually verified in the kernel.
    pub generation: u64,
    pub firewall: FirewallSpec,
    pub routing: RoutingSpec,
    pub device: DeviceSpec,
    pub upstreams: Vec<UpstreamSpec>,
    pub egresses: Vec<Egress>,
    /// The gateway's own addresses. Traffic to these is delivered locally, not forwarded, so
    /// the simulator must not run it through the steering or kill-switch logic.
    pub local_addrs: Vec<IpAddr>,
    /// The default egress for traffic matching no steering rule.
    pub default_egress: EgressTarget,
}

impl PolicyPlan {
    /// Derive the desired state from config, resolved marks/tables, and the peer store's
    /// contents.
    ///
    /// Fails if an upstream has no resolved mark or table. That used to silently fall back to
    /// the direct mark and the `main` table, which routed VPN-intended traffic out the uplink
    /// wearing the direct mark — past the kill-switch, which by design cannot tell it from
    /// genuinely-direct traffic.
    pub fn from_config(
        cfg: &Config,
        uplink: &str,
        marks: &Marks,
        tables: &Tables,
        server_key: &str,
        peers: &[Peer],
        generation: u64,
    ) -> Result<PolicyPlan> {
        let wg = cfg.server.wg.interface.clone();
        let direct_mark = marks.direct();

        // --- egresses -------------------------------------------------------------
        let mut egresses = vec![Egress {
            target: EgressTarget::Direct,
            mark: direct_mark,
            table: TABLE_MAIN,
            oif: uplink.to_string(),
        }];
        for up in &cfg.upstreams {
            let mark = marks
                .upstream(&up.name)
                .ok_or_else(|| anyhow::anyhow!("no fwmark resolved for upstream {:?}", up.name))?;
            let table = tables.upstream(&up.name).ok_or_else(|| {
                anyhow::anyhow!("no routing table resolved for upstream {:?}", up.name)
            })?;
            egresses.push(Egress {
                target: EgressTarget::Upstream(up.name.clone()),
                mark,
                table,
                oif: up.interface.clone(),
            });
        }

        // --- firewall sets and premark order --------------------------------------
        //
        // Upstream sets first, direct sets last: `premark` lets every matching rule fire and
        // takes the last write, so emitting direct afterwards is what implements "a
        // destination in both a direct and an upstream carve-out egresses direct".
        let mut sets: Vec<SetSpec> = Vec::new();
        let mut steer_order: Vec<String> = Vec::new();

        for up in &cfg.upstreams {
            let target = EgressTarget::Upstream(up.name.clone());
            let mark = marks.upstream(&up.name).expect("checked above");
            let (v4, v6) = split_cidrs(cfg, &target)?;
            // A dynamic set is needed if *any* resolver-driven matcher feeds this upstream.
            let dynamic = cfg.routing.domains_to(target.clone()).next().is_some()
                || cfg.routing.keywords_to(target.clone()).next().is_some()
                || cfg.routing.regexes_to(target.clone()).next().is_some();

            for (fam, nets) in [(Family::V4, v4), (Family::V6, v6)] {
                if nets.is_empty() {
                    continue;
                }
                let name = set_name("via", &up.name, fam);
                steer_order.push(name.clone());
                sets.push(SetSpec {
                    name,
                    family: fam,
                    kind: SetKind::Static(nets),
                    target: target.clone(),
                    mark,
                });
            }
            if dynamic {
                for fam in [Family::V4, Family::V6] {
                    let name = set_name("dom", &up.name, fam);
                    steer_order.push(name.clone());
                    sets.push(SetSpec {
                        name,
                        family: fam,
                        kind: SetKind::Dynamic,
                        target: target.clone(),
                        mark,
                    });
                }
            }
        }

        // Direct sets always exist: `direct4/6` for static carve-outs and `ddns4/6` for
        // resolver-steered direct domains, which can appear at any time.
        let (d4, d6) = split_cidrs(cfg, &EgressTarget::Direct)?;
        for (fam, nets) in [(Family::V4, d4), (Family::V6, d6)] {
            let name = format!("direct{}", fam_suffix(fam));
            steer_order.push(name.clone());
            sets.push(SetSpec {
                name,
                family: fam,
                kind: SetKind::Static(nets),
                target: EgressTarget::Direct,
                mark: direct_mark,
            });
        }
        for fam in [Family::V4, Family::V6] {
            let name = format!("ddns{}", fam_suffix(fam));
            steer_order.push(name.clone());
            sets.push(SetSpec {
                name,
                family: fam,
                kind: SetKind::Dynamic,
                target: EgressTarget::Direct,
                mark: direct_mark,
            });
        }

        let masquerade: Vec<String> = cfg
            .upstreams
            .iter()
            .map(|u| u.interface.clone())
            .chain(std::iter::once(uplink.to_string()))
            .collect();

        // Authorization, not NAT: the managed attachments the kill-switch must exempt. Sorted,
        // so the plan compares equal to itself regardless of config order.
        let mut tunnels: Vec<String> =
            cfg.upstreams.iter().map(|u| u.interface.clone()).collect();
        tunnels.sort();
        tunnels.dedup();

        let firewall = FirewallSpec {
            wg: wg.clone(),
            uplink: uplink.to_string(),
            masquerade,
            tunnels,
            dns_port: cfg.dns.port,
            direct_mark,
            killswitch: cfg.killswitch_armed(),
            mss_clamp: cfg.performance.mss_clamp,
            sets,
            steer_order,
            // Sorted, because this is a *set* that gets compared to one the kernel gives
            // back. nftables normalises set elements into ascending order, so an unsorted
            // `known_marks` compares unequal to its own readback the moment the direct mark
            // is not the smallest — which is a coin flip, since real marks are allocated at
            // random. The result was a firewall reported permanently stale, a repair that
            // rewrote exactly what was already there, and a cold boot that never converged
            // and so never created `wg0`. Every test missed it because `Marks::preview`
            // hands out the direct mark first and lowest, which is already sorted.
            known_marks: {
                let mut m: Vec<u32> = egresses.iter().map(|e| e.mark).collect();
                m.sort_unstable();
                m
            },
            pin_default_flows: true,
        };

        // --- policy rules and default routes --------------------------------------
        let mut rules = Vec::new();
        let mut routes = Vec::new();
        for e in &egresses {
            if e.target == EgressTarget::Direct {
                // `main` already holds the host's default route; we neither create nor own it.
                rules.push(crate::net::routing::PolicyRule::fwmark(e.mark, e.table));
                continue;
            }
            rules.push(crate::net::routing::PolicyRule::fwmark(e.mark, e.table));
            for family in [Family::V4, Family::V6] {
                routes.push(RouteSpec { table: e.table, oif: e.oif.clone(), family });
            }
        }
        let default_egress = cfg.default_egress();
        let default_table = egresses
            .iter()
            .find(|e| e.target == default_egress)
            .map(|e| e.table)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no routing table resolved for default egress {:?}",
                    default_egress.as_str()
                )
            })?;
        rules.push(crate::net::routing::PolicyRule::iif(&wg, default_table));

        // --- device ---------------------------------------------------------------
        let mut addrs = vec![host_net(cfg.gateway4().0.into(), cfg.gateway4().1)];
        if let Some((ip6, p6)) = cfg.gateway6() {
            addrs.push(host_net(ip6.into(), p6));
        }
        let device = DeviceSpec {
            iface: wg,
            private_key: server_key.to_string(),
            listen_port: cfg.server.wg.listen_port,
            addrs,
            mtu: cfg.server.wg.mtu,
            peers: peers.iter().filter(|p| p.enabled).filter_map(peer_spec).collect(),
        };

        // --- upstreams ------------------------------------------------------------
        let mut upstream_specs = Vec::new();
        for up in &cfg.upstreams {
            let e = egresses
                .iter()
                .find(|e| e.target == EgressTarget::Upstream(up.name.clone()))
                .expect("built above");
            let mut ua = vec![up.address.parse::<IpNet>().with_context(|| {
                format!("upstream {:?} address {:?}", up.name, up.address)
            })?];
            if let Some(a6) = &up.address6 {
                ua.push(
                    a6.parse::<IpNet>()
                        .with_context(|| format!("upstream {:?} address6 {a6:?}", up.name))?,
                );
            }
            upstream_specs.push(UpstreamSpec {
                name: up.name.clone(),
                iface: up.interface.clone(),
                private_key: crate::config::key_material(&up.private_key)
                    .with_context(|| format!("upstream {:?} private_key", up.name))?,
                peer_public_key: up.peer_public_key.clone(),
                // An empty string is *no* pre-shared key, not a key that happens to be empty.
                // `preshared_key: ""` is how the shipped example config spells "this provider
                // does not use one", and carried through as `Some("")` it made `parse_key`
                // fail: `RestoreUpstream` errored on every pass, the upstream never came up,
                // the run never converged and the daemon refused to start — from the config
                // file the README tells people to copy.
                preshared_key: up
                    .preshared_key
                    .as_ref()
                    .map(|s| s.as_str().trim().to_string())
                    .filter(|s| !s.is_empty()),
                endpoint: up.endpoint.clone(),
                keepalive: up.persistent_keepalive,
                addrs: ua,
                mtu: up.mtu,
                mark: e.mark,
                table: e.table,
            });
        }

        let mut local_addrs = vec![IpAddr::from(cfg.gateway4().0)];
        if let Some((ip6, _)) = cfg.gateway6() {
            local_addrs.push(IpAddr::from(ip6));
        }

        Ok(PolicyPlan {
            generation,
            firewall,
            routing: RoutingSpec { rules, routes },
            device,
            upstreams: upstream_specs,
            egresses,
            local_addrs,
            default_egress,
        })
    }

    /// The egress a fwmark routes to, if the plan knows that mark.
    pub fn egress_for_mark(&self, mark: u32) -> Option<&Egress> {
        self.egresses.iter().find(|e| e.mark == mark)
    }

    /// The egress owning a routing table id, if any.
    pub fn egress_for_table(&self, table: u32) -> Option<&Egress> {
        self.egresses.iter().find(|e| e.table == table)
    }

    pub fn egress_for_target(&self, target: &EgressTarget) -> Option<&Egress> {
        self.egresses.iter().find(|e| &e.target == target)
    }

    pub fn set(&self, name: &str) -> Option<&SetSpec> {
        self.firewall.sets.iter().find(|s| s.name == name)
    }

    /// A stable fingerprint of the desired state, used to skip work when nothing changed.
    pub fn fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        // Deliberately excludes `generation`: two plans with the same content are the same
        // desired state even if they were built at different times.
        self.firewall.hash(&mut h);
        self.routing.hash(&mut h);
        self.device.hash(&mut h);
        self.upstreams.hash(&mut h);
        self.egresses.hash(&mut h);
        h.finish()
    }
}

/// The `(v4, v6)` static prefixes carved out to `target`, parsed.
///
/// Config CIDRs are validated at load and rule-set CIDRs are sanitized on merge, so an
/// unparseable entry here means one of those guards was bypassed — fail rather than emit a
/// set element `nft` will reject, which would take the whole ruleset (kill-switch included)
/// down with it.
/// Split a target's CIDRs by family, in the exact form the kernel will hold them.
///
/// **Truncated to the network address, and deduplicated afterwards.** nftables stores an
/// interval-set element as a range, so `10.0.0.1/8` goes in and `10.0.0.0/8` comes back; the
/// plan holding the un-truncated prefix meant `static_sets` never equalled what was written.
/// That is the whole nft-set-ordering failure again in a different collection: firewall
/// permanently stale, `UpdateStaticFirewallPolicy` rewriting exactly what was already there
/// every pass, the generation never converging, and therefore no `wg0` at all. A prefix with
/// host bits set is an ordinary typo (`192.168.1.1/24` for a LAN), and `.srs` rule-sets fetched
/// from the network are not ours to police, so the plan normalises rather than rejects.
///
/// Truncation loses nothing: matching is `IpNet::contains`, which masks anyway. It can however
/// make two entries collide, so the result is deduplicated — writing one element twice is an
/// error to nft, not a no-op.
fn split_cidrs(cfg: &Config, target: &EgressTarget) -> Result<(Vec<IpNet>, Vec<IpNet>)> {
    let (mut v4, mut v6) = (Vec::new(), Vec::new());
    for c in cfg.routing.cidrs_to(target.clone()) {
        let net: IpNet = c
            .parse()
            .with_context(|| format!("routing rule to {:?} has invalid cidr {c:?}", target.as_str()))?;
        let net = net.trunc();
        match net {
            IpNet::V4(_) => v4.push(net),
            IpNet::V6(_) => v6.push(net),
        }
    }
    Ok((flatten(v4), flatten(v6)))
}

/// Drop every prefix another prefix in the same set already covers.
///
/// nftables stores an interval set as ranges and **refuses** two that overlap:
/// `add element … { 192.168.0.0/16, 192.168.1.0/24 }` is `Error: conflicting intervals
/// specified`, and it fails the whole transaction — which for `RestoreFirewallTable` means the
/// kill-switch does not go in, and with the firewall phase leading the ordering, nothing else
/// does either. The daemon stops with nothing programmed, which is the safe outcome and a
/// terrible one to debug.
///
/// Merging is the right answer rather than rejecting at load, because the offending list is
/// usually not the operator's: a `.srs` rule-set fetched from the network is merged into its
/// routing rule at startup and again on every refresh, long after `validate()` ran, and lists
/// like those routinely carry a prefix inside another. Dropping the contained one changes
/// nothing about which packets match — `IpNet::contains` is the only question ever asked of
/// these — and it is precisely what nft's own auto-merge would do.
///
/// Prefix ranges are laminar: two of them are nested or disjoint, never partially overlapping.
/// So after sorting by (network, prefix length) the only possible container of an element is
/// the last one kept, and one pass is exact.
fn flatten(mut nets: Vec<IpNet>) -> Vec<IpNet> {
    nets.sort_by_key(|n| (n.network(), n.prefix_len()));
    let mut out: Vec<IpNet> = Vec::with_capacity(nets.len());
    for n in nets {
        if out.last().is_some_and(|k| k.contains(&n)) {
            continue;
        }
        out.push(n);
    }
    out
}

fn fam_suffix(f: Family) -> &'static str {
    match f {
        Family::V4 => "4",
        Family::V6 => "6",
    }
}

/// nftables set names are `<prefix>_<upstream><family>`, e.g. `via_us4`. The upstream name is
/// spliced verbatim, which is why config validation restricts it to `[a-z0-9_]`.
fn set_name(prefix: &str, upstream: &str, fam: Family) -> String {
    format!("{prefix}_{upstream}{}", fam_suffix(fam))
}

fn host_net(ip: IpAddr, prefix: u8) -> IpNet {
    IpNet::new(ip, prefix).expect("gateway prefix validated at config load")
}

/// A stored peer as desired kernel state, or `None` if its address doesn't parse (already
/// warned about elsewhere; a peer we can't address is better skipped than fatal).
fn peer_spec(p: &Peer) -> Option<PeerSpec> {
    let v4: IpAddr = p.address.parse().ok()?;
    let mut allowed = BTreeSet::new();
    allowed.insert((v4, if v4.is_ipv4() { 32 } else { 128 }));
    if let Some(a6) = &p.address6 {
        if let Ok(ip6) = a6.parse::<IpAddr>() {
            allowed.insert((ip6, 128));
        }
    }
    Some(PeerSpec {
        public_key: p.public_key.clone(),
        // Same normalisation as an upstream's: an empty string is no key, not a key that
        // happens to be empty. The daemon generates a peer's PSK so this cannot arise from the
        // API, but a hand-edited or migrated `state.db` can supply one, and `parse_key("")`
        // fails — which would make `AddPeer` error on every pass and the run never converge.
        preshared_key: p
            .preshared_key
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        allowed_ips: allowed,
    })
}

/// Resolve an upstream endpoint string to a socket address. Done at perform time, not plan
/// time, so a provider rotating the IP behind its hostname is a re-dial rather than a new
/// desired state.
pub fn resolve_endpoint(endpoint: &str) -> Result<SocketAddr> {
    use std::net::ToSocketAddrs;
    endpoint
        .to_socket_addrs()
        .with_context(|| format!("resolving upstream endpoint {endpoint}"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("upstream endpoint {endpoint} resolved to nothing"))
}
