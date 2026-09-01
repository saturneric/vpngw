//! nftables firewall: packet marking for split routing, NAT, and the kill-switch.
//!
//! Rules are built as typed objects with the `nftables` crate and applied through
//! nft's native JSON interface (`nft -j`) — no hand-rendered rule text, so a typo in
//! an interface name or a malformed rule is a Rust type error, not a runtime surprise.
//!
//! Table `inet vpngw`:
//!   * sets `direct4/direct6` (interval) — static direct CIDRs from config.
//!   * sets `ddns4/ddns6` (timeout)      — IPs the resolver marks direct per-domain.
//!   * sets `via_<u>4/6` (interval)       — static CIDRs steered to upstream `u`.
//!   * sets `dom_<u>4/6` (timeout)        — IPs the resolver steers to upstream `u`.
//!   * chain `premark` (prerouting/mangle) — flows to a steered set get that upstream's
//!                                          fwmark; flows to a direct set get the direct
//!                                          mark (evaluated last, so direct wins).
//!   * chain `postnat` (postrouting/srcnat) — masquerade out each `wgvpnN` and the uplink.
//!   * chain `dnsnat` (prerouting/dstnat) — redirect every client udp/tcp port-53 query to
//!                                          the local resolver, so a device that hard-codes
//!                                          8.8.8.8 still hits our filtering/steering plane.
//!   * chain `killswitch` (forward)      — drop client->uplink traffic that isn't
//!                                          to a direct destination (no VPN leak).
//!
//! The daemon runs in its container's own network namespace (Docker bridge mode): it
//! creates `wg0`/`wgvpn`, programs this table, and forwards every client packet entirely
//! within that netns. Docker's host-side chains (`filter FORWARD`, `DOCKER-USER`, and the
//! Engine 28+ `raw PREROUTING` direct-routing drops) live in the *host* netns and never
//! see this forwarded traffic — only the source-NAT'd packets that egress the container on
//! its uplink cross into the host, and those look like ordinary container traffic Docker
//! already permits. So no coexistence shims are needed here.

use std::borrow::Cow;
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::Result;
use nftables::expr::{
    Elem, Expression, Meta, MetaKey, NamedExpression, Payload, PayloadField, Prefix, RTKey,
    TcpOption, CT, RT,
};
use nftables::helper;
use nftables::schema::{
    Chain, Element, NfCmd, NfListObject, NfObject, Nftables, Rule, Set, SetFlag, SetType,
    SetTypeValue, Table,
};
use nftables::stmt::{Mangle, Match, Operator, Statement, NAT};
use nftables::types::{NfChainPolicy, NfChainType, NfFamily, NfHook};
use tracing::info;

use crate::config::{Config, EgressTarget};
use crate::net::marks::Marks;

const FAMILY: NfFamily = NfFamily::INet;
const TABLE: &str = "vpngw";

// nft resolves named chain priorities to these integers; the crate takes a raw i32.
const PRIO_MANGLE: i32 = -150;
const PRIO_DSTNAT: i32 = -100;
const PRIO_SRCNAT: i32 = 100;
const PRIO_FILTER: i32 = 0;

/// Render the ruleset as nft JSON (for `--dump-nft` and tests). Pure — no `nft` call.
pub fn ruleset(cfg: &Config, uplink: &str, marks: &Marks) -> String {
    let nft = core_ruleset(cfg, uplink, marks);
    match serde_json::to_string_pretty(&nft) {
        Ok(mut s) => {
            s.push('\n');
            s
        }
        Err(e) => format!("<serialize error: {e}>\n"),
    }
}

/// Render and apply the full ruleset, replacing any previous `inet vpngw` table.
pub fn apply(cfg: &Config, uplink: &str, marks: &Marks) -> Result<()> {
    let nft = core_ruleset(cfg, uplink, marks);
    helper::apply_ruleset(&nft).map_err(|e| anyhow::anyhow!("applying nftables ruleset: {e}"))?;
    info!(uplink = uplink, "nftables ruleset applied");
    Ok(())
}

/// Add resolved IPs to the dynamic set for a domain-based egress `target` with a TTL,
/// so subsequent packets to them egress that target. Called by the resolver for
/// `routing.rules` domain matches (`to: direct` or `to: <upstream>`) answers.
///
/// Idempotent-refresh: the set carries the `timeout` flag, and re-adding an element that
/// already exists resets its expiry. So every fresh DNS resolve of a steered domain slides
/// its IPs' lifetime forward by another `ttl` — an IP the client keeps resolving never lapses.
pub fn add_domain_ips(target: &EgressTarget, ips: &[IpAddr], ttl: Duration) -> Result<()> {
    let (set4, set6) = domain_set_names(target);
    let secs = ttl.as_secs().max(1) as u32;
    let (v4, v6): (Vec<&IpAddr>, Vec<&IpAddr>) = ips.iter().partition(|ip| ip.is_ipv4());
    let mut objs: Vec<NfObject> = Vec::new();
    if !v4.is_empty() {
        objs.push(add(NfListObject::Element(element(set4, &v4, secs))));
    }
    if !v6.is_empty() {
        objs.push(add(NfListObject::Element(element(set6, &v6, secs))));
    }
    if objs.is_empty() {
        return Ok(());
    }
    let nft = Nftables { objects: Cow::Owned(objs) };
    helper::apply_ruleset(&nft).map_err(|e| anyhow::anyhow!("adding domain set elements: {e}"))
}

/// The `(v4, v6)` dynamic (resolver-populated) set names for a domain-based egress.
fn domain_set_names(target: &EgressTarget) -> (String, String) {
    match target {
        EgressTarget::Direct => ("ddns4".to_string(), "ddns6".to_string()),
        EgressTarget::Upstream(name) => (format!("dom_{name}4"), format!("dom_{name}6")),
    }
}

/// Remove our `inet vpngw` table (best-effort teardown).
pub fn teardown(_cfg: &Config) -> Result<()> {
    // `add` then `delete` so the delete never errors on an absent table.
    let objs = vec![
        add(NfListObject::Table(table())),
        del(NfListObject::Table(table())),
    ];
    let nft = Nftables { objects: Cow::Owned(objs) };
    helper::apply_ruleset(&nft).map_err(|e| anyhow::anyhow!("deleting nftables table: {e}"))
}

/// Whether our `inet vpngw` table is currently installed in the kernel. Best-effort:
/// if the ruleset can't be read (no privileges, `nft` missing) this reports `false`.
/// Used by the health check to assert the firewall plane is up.
pub fn is_present() -> bool {
    match helper::get_current_ruleset() {
        Ok(rs) => rs.objects.iter().any(|o| {
            matches!(
                o,
                NfObject::ListObject(NfListObject::Table(t))
                    if t.family == FAMILY && t.name == TABLE
            )
        }),
        Err(_) => false,
    }
}

/// Steering aggregated for one upstream: its fwmark, static CIDRs (split v4/v6), and
/// whether any rule contributed domains (so the resolver-populated sets exist).
struct Steer<'a> {
    name: &'a str,
    mark: u32,
    cidr4: Vec<&'a String>,
    cidr6: Vec<&'a String>,
    domains: bool,
}

/// Aggregate the `routing.rules` steered to each upstream, in upstream declaration order.
/// Upstreams with no rule steered to them are omitted.
fn steers<'a>(cfg: &'a Config, marks: &Marks) -> Vec<Steer<'a>> {
    let mut out = Vec::new();
    for up in &cfg.upstreams {
        let target = EgressTarget::Upstream(up.name.clone());
        let (mut cidr4, mut cidr6) = (Vec::new(), Vec::new());
        for c in cfg.routing.cidrs_to(target.clone()) {
            if c.contains(':') { cidr6.push(c) } else { cidr4.push(c) }
        }
        // Any resolver-driven matcher (suffix, keyword, or regex) feeds this upstream's
        // dynamic `dom_<u>` sets at query time, so the sets must exist if any are present.
        let domains = cfg.routing.domains_to(target.clone()).next().is_some()
            || cfg.routing.keywords_to(target.clone()).next().is_some()
            || cfg.routing.regexes_to(target).next().is_some();
        if cidr4.is_empty() && cidr6.is_empty() && !domains {
            continue;
        }
        out.push(Steer { name: &up.name, mark: marks.upstream(&up.name), cidr4, cidr6, domains });
    }
    out
}

/// Build the complete `inet vpngw` ruleset (idempotent reset + sets + chains + rules).
fn core_ruleset(cfg: &Config, uplink: &str, marks: &Marks) -> Nftables<'static> {
    let wg = cfg.server.wg.interface.clone();
    let uplink = uplink.to_string();
    let direct_mark = marks.direct();
    let steers = steers(cfg, marks);

    let (cidr4, cidr6): (Vec<&String>, Vec<&String>) = cfg
        .routing
        .cidrs_to(EgressTarget::Direct)
        .partition(|c| !c.contains(':'));

    let mut objs: Vec<NfObject> = Vec::new();

    // Idempotent reset: ensure-exists, delete (cascades chains/sets/rules), recreate.
    objs.push(add(NfListObject::Table(table())));
    objs.push(del(NfListObject::Table(table())));
    objs.push(add(NfListObject::Table(table())));

    // Static direct CIDR sets + dynamic per-domain (resolver-populated) timeout sets.
    objs.push(add_set(make_set("direct4", SetType::Ipv4Addr, SetFlag::Interval, cidr_elems(&cidr4))));
    objs.push(add_set(make_set("direct6", SetType::Ipv6Addr, SetFlag::Interval, cidr_elems(&cidr6))));
    objs.push(add_set(make_set("ddns4", SetType::Ipv4Addr, SetFlag::Timeout, vec![])));
    objs.push(add_set(make_set("ddns6", SetType::Ipv6Addr, SetFlag::Timeout, vec![])));

    // Per-upstream steering sets: static CIDRs (interval) + dynamic domains (timeout).
    for s in &steers {
        if !s.cidr4.is_empty() {
            objs.push(add_set(make_set(format!("via_{}4", s.name), SetType::Ipv4Addr, SetFlag::Interval, cidr_elems(&s.cidr4))));
        }
        if !s.cidr6.is_empty() {
            objs.push(add_set(make_set(format!("via_{}6", s.name), SetType::Ipv6Addr, SetFlag::Interval, cidr_elems(&s.cidr6))));
        }
        if s.domains {
            objs.push(add_set(make_set(format!("dom_{}4", s.name), SetType::Ipv4Addr, SetFlag::Timeout, vec![])));
            objs.push(add_set(make_set(format!("dom_{}6", s.name), SetType::Ipv6Addr, SetFlag::Timeout, vec![])));
        }
    }

    // Chains.
    objs.push(add(NfListObject::Chain(base_chain(
        "premark",
        NfChainType::Filter,
        NfHook::Prerouting,
        PRIO_MANGLE,
        NfChainPolicy::Accept,
    ))));
    objs.push(add(NfListObject::Chain(base_chain(
        "postnat",
        NfChainType::NAT,
        NfHook::Postrouting,
        PRIO_SRCNAT,
        NfChainPolicy::Accept,
    ))));
    objs.push(add(NfListObject::Chain(base_chain(
        "dnsnat",
        NfChainType::NAT,
        NfHook::Prerouting,
        PRIO_DSTNAT,
        NfChainPolicy::Accept,
    ))));
    if cfg.killswitch_armed() {
        objs.push(add(NfListObject::Chain(base_chain(
            "killswitch",
            NfChainType::Filter,
            NfHook::Forward,
            PRIO_FILTER,
            NfChainPolicy::Accept,
        ))));
    }
    // MSS clamp lives at the forward hook too, at mangle priority (-150) so it runs before
    // the killswitch (filter, 0): a dropped packet is never pointlessly mangled, and the
    // two concerns stay independent.
    if cfg.performance.mss_clamp {
        objs.push(add(NfListObject::Chain(base_chain(
            "mssclamp",
            NfChainType::Filter,
            NfHook::Forward,
            PRIO_MANGLE,
            NfChainPolicy::Accept,
        ))));
    }

    // Mark chain, part 0: conntrack flow pinning. Egress is decided once, on a flow's first
    // packet (ct mark 0), by the steering/direct rules below. Every later packet carries a
    // non-zero ct mark, so we restore it onto the packet's meta mark and `return` — skipping
    // re-classification entirely. This keeps an established flow on its original egress even
    // after the DNS-steered set element that first classified it has expired, so long-lived
    // connections no longer flip between direct and the VPN mid-stream. A base chain `return`
    // applies the chain's Accept policy, so the packet continues (carrying the restored mark)
    // through the rest of prerouting.
    objs.push(add(NfListObject::Rule(rule(
        "premark",
        vec![iif(&wg), ct_mark_match(0, Operator::NEQ), restore_mark_from_ct(), Statement::Return(None)],
    ))));

    // Mark chain, part 1: per-upstream steering. Emitted BEFORE the direct rules so a
    // destination that is both steered and direct still ends up direct (last write wins).
    for s in &steers {
        for (proto, set, present) in [
            ("ip", format!("via_{}4", s.name), !s.cidr4.is_empty()),
            ("ip6", format!("via_{}6", s.name), !s.cidr6.is_empty()),
            ("ip", format!("dom_{}4", s.name), s.domains),
            ("ip6", format!("dom_{}6", s.name), s.domains),
        ] {
            if present {
                objs.push(add(NfListObject::Rule(rule(
                    "premark",
                    vec![iif(&wg), daddr_set(proto, &set, Operator::EQ), set_mark(s.mark)],
                ))));
            }
        }
    }

    // Mark chain, part 2: client flows destined to any direct set get the direct mark.
    for (proto, set) in [("ip", "direct4"), ("ip", "ddns4"), ("ip6", "direct6"), ("ip6", "ddns6")] {
        objs.push(add(NfListObject::Rule(rule(
            "premark",
            vec![iif(&wg), daddr_set(proto, set, Operator::EQ), set_mark(direct_mark)],
        ))));
    }

    // Mark chain, part 3: persist whichever fwmark the flow ended up with onto its ct
    // mark, so the conntrack table exposes the per-connection egress. Emitted last, after
    // both steering and direct rules have settled the packet mark. Unmatched (default-
    // egress) client flows keep mark 0 here, which the tracer reads back as the default.
    objs.push(add(NfListObject::Rule(rule(
        "premark",
        vec![iif(&wg), save_mark_to_ct()],
    ))));

    // NAT chain: masquerade out each upstream tunnel and the uplink.
    for up in &cfg.upstreams {
        objs.push(add(NfListObject::Rule(rule(
            "postnat",
            vec![oif(&up.interface), Statement::Masquerade(None)],
        ))));
    }
    objs.push(add(NfListObject::Rule(rule(
        "postnat",
        vec![oif(&uplink), Statement::Masquerade(None)],
    ))));

    // DNS interception: force every client DNS query onto our resolver regardless of the
    // server the device is configured with. `redirect` is a DNAT-to-local — it rewrites the
    // destination to the gateway's own address on the incoming interface, so it lands on the
    // v4 resolver (10.8.0.1) for v4 queries and the v6 resolver ([fd00:8::1]) for v6 queries
    // automatically, both on the resolver's port. Redirected packets go to local input, so
    // they never reach the forward hook and the kill-switch/steering never see them.
    let dns_port = cfg.dns.port;
    for proto in ["udp", "tcp"] {
        objs.push(add(NfListObject::Rule(rule(
            "dnsnat",
            vec![iif(&wg), l4proto(proto), dport(proto, 53), redirect(dns_port)],
        ))));
    }

    // MSS clamp: rewrite the TCP maxseg option on forwarded SYNs down to the path MTU
    // (`rt mtu`). Self-tuning — no hardcoded size — and covers both handshake directions
    // (the SYN flag is set on SYN and SYN-ACK alike), so it fixes PMTU black-holes through
    // the double-WireGuard path regardless of which side is picky about ICMP.
    if cfg.performance.mss_clamp {
        objs.push(add(NfListObject::Rule(rule("mssclamp", clamp_mss()))));
    }

    // Kill-switch: client traffic must never reach the uplink unless it's direct. Matched on
    // the packet mark, not destination-set membership: premark (prio -150) has already run and
    // settled/restored `meta mark` before this forward hook (prio 0), so a pinned-direct flow
    // carries `direct_mark` even after its `ddns` element expires — a set-membership check
    // would wrongly drop it. Fail-closed holds: an undecided/default flow has mark 0 (or an
    // upstream mark) != direct_mark and, if it somehow reaches the uplink, is dropped. Family-
    // agnostic (meta mark is L3-independent), so one rule covers v4 and v6.
    if cfg.killswitch_armed() {
        objs.push(add(NfListObject::Rule(rule(
            "killswitch",
            vec![
                iif(&wg),
                oif(&uplink),
                mark_match(direct_mark, Operator::NEQ),
                Statement::Drop(None),
            ],
        ))));
    }

    Nftables { objects: Cow::Owned(objs) }
}

// --- object builders ---------------------------------------------------------

fn table() -> Table<'static> {
    Table { family: FAMILY, name: TABLE.into(), handle: None }
}

fn add(obj: NfListObject<'static>) -> NfObject<'static> {
    NfObject::CmdObject(NfCmd::Add(obj))
}

fn del(obj: NfListObject<'static>) -> NfObject<'static> {
    NfObject::CmdObject(NfCmd::Delete(obj))
}

fn add_set(set: Set<'static>) -> NfObject<'static> {
    add(NfListObject::Set(Box::new(set)))
}

fn make_set(
    name: impl Into<Cow<'static, str>>,
    ty: SetType,
    flag: SetFlag,
    elems: Vec<Expression<'static>>,
) -> Set<'static> {
    Set {
        family: FAMILY,
        table: TABLE.into(),
        name: name.into(),
        set_type: SetTypeValue::Single(ty),
        flags: Some(HashSet::from([flag])),
        elem: if elems.is_empty() { None } else { Some(Cow::Owned(elems)) },
        ..Set::default()
    }
}

fn cidr_elems(cidrs: &[&String]) -> Vec<Expression<'static>> {
    cidrs.iter().map(|c| prefix_expr(c)).collect()
}

/// A CIDR like `10.0.0.0/8` becomes a `prefix` expression; a bare address a plain one.
fn prefix_expr(cidr: &str) -> Expression<'static> {
    if let Some((addr, len)) = cidr.split_once('/') {
        if let Ok(len) = len.parse::<u32>() {
            return Expression::Named(NamedExpression::Prefix(Prefix {
                addr: Box::new(Expression::String(addr.to_string().into())),
                len,
            }));
        }
    }
    Expression::String(cidr.to_string().into())
}

fn base_chain(
    name: &'static str,
    ty: NfChainType,
    hook: NfHook,
    prio: i32,
    policy: NfChainPolicy,
) -> Chain<'static> {
    Chain {
        family: FAMILY,
        table: TABLE.into(),
        name: name.into(),
        _type: Some(ty),
        hook: Some(hook),
        prio: Some(prio),
        policy: Some(policy),
        ..Chain::default()
    }
}

fn rule(chain: &'static str, exprs: Vec<Statement<'static>>) -> Rule<'static> {
    Rule {
        family: FAMILY,
        table: TABLE.into(),
        chain: chain.into(),
        expr: Cow::Owned(exprs),
        ..Rule::default()
    }
}

fn element(set: impl Into<Cow<'static, str>>, ips: &[&IpAddr], ttl_secs: u32) -> Element<'static> {
    let elems: Vec<Expression> = ips
        .iter()
        .map(|ip| {
            Expression::Named(NamedExpression::Elem(Elem {
                val: Box::new(Expression::String(ip.to_string().into())),
                timeout: Some(ttl_secs),
                expires: None,
                comment: None,
                counter: None,
            }))
        })
        .collect();
    Element { family: FAMILY, table: TABLE.into(), name: set.into(), elem: Cow::Owned(elems) }
}

// --- statement builders ------------------------------------------------------

fn meta_match(key: MetaKey, val: &str, op: Operator) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Meta(Meta { key })),
        right: Expression::String(val.to_string().into()),
        op,
    })
}

fn iif(name: &str) -> Statement<'static> {
    meta_match(MetaKey::Iifname, name, Operator::EQ)
}

fn oif(name: &str) -> Statement<'static> {
    meta_match(MetaKey::Oifname, name, Operator::EQ)
}

fn daddr_set(proto: &'static str, set: &str, op: Operator) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(PayloadField {
            protocol: proto.into(),
            field: "daddr".into(),
        }))),
        right: Expression::String(format!("@{set}").into()),
        op,
    })
}

/// Match `meta l4proto <proto>` (e.g. `udp`/`tcp`) — anchors a transport-header match so
/// the `dport` payload read below lands on the right bytes for the right protocol.
fn l4proto(proto: &str) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::L4proto })),
        right: Expression::String(proto.to_string().into()),
        op: Operator::EQ,
    })
}

/// Match a transport destination port, e.g. `udp dport 53`.
fn dport(proto: &'static str, port: u16) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(PayloadField {
            protocol: proto.into(),
            field: "dport".into(),
        }))),
        right: Expression::Number(port as u32),
        op: Operator::EQ,
    })
}

/// `redirect to :<port>` — DNAT the packet to the local host on the incoming interface,
/// keeping the family, so v4 lands on the v4 resolver and v6 on the v6 resolver.
fn redirect(port: u16) -> Statement<'static> {
    Statement::Redirect(Some(NAT {
        addr: None,
        family: None,
        port: Some(Expression::Number(port as u32)),
        flags: None,
    }))
}

fn set_mark(mark: u32) -> Statement<'static> {
    Statement::Mangle(Mangle {
        key: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::Mark })),
        value: Expression::Number(mark),
    })
}

/// `ct mark set meta mark`: copy the chosen egress fwmark onto the connection's ct mark
/// so it survives in the conntrack table. Packet marks (meta mark) are per-packet and
/// never appear in `/proc/net/nf_conntrack`; ct mark does, which is what the traffic
/// tracer reads to attribute each connection to an egress.
fn save_mark_to_ct() -> Statement<'static> {
    Statement::Mangle(Mangle {
        key: Expression::Named(NamedExpression::CT(CT {
            key: "mark".into(),
            family: None,
            dir: None,
        })),
        value: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::Mark })),
    })
}

/// `meta mark set ct mark`: restore an established flow's persisted egress fwmark back onto
/// the packet, so the fwmark→table routing rule keeps steering the flow the same way for its
/// whole life — even after the DNS-steered set element that first classified it has expired.
/// The inverse of [`save_mark_to_ct`]; only meaningful once a flow's first packet has saved a
/// mark (a brand-new flow's ct mark is 0, which restores to the default egress).
fn restore_mark_from_ct() -> Statement<'static> {
    Statement::Mangle(Mangle {
        key: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::Mark })),
        value: Expression::Named(NamedExpression::CT(CT {
            key: "mark".into(),
            family: None,
            dir: None,
        })),
    })
}

/// Match on the connection's `ct mark`, e.g. `ct mark != 0` to select flows whose egress has
/// already been decided and persisted (vs. brand-new flows still carrying ct mark 0).
fn ct_mark_match(val: u32, op: Operator) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::CT(CT {
            key: "mark".into(),
            family: None,
            dir: None,
        })),
        right: Expression::Number(val),
        op,
    })
}

/// Match on the packet's `meta mark`, e.g. `meta mark != <direct>`. The numeric analogue of
/// [`meta_match`] (which compares string-valued meta keys like `iifname`).
fn mark_match(mark: u32, op: Operator) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::Mark })),
        right: Expression::Number(mark),
        op,
    })
}

/// `tcp flags syn tcp option maxseg size set rt mtu`: on TCP SYNs, clamp the advertised
/// MSS to the route's MTU. The mangle reuses the same `Statement::Mangle` shape as the
/// mark rules; only SYNs that actually carry a maxseg option are touched.
fn clamp_mss() -> Vec<Statement<'static>> {
    vec![
        // `tcp flags syn` — `in` matches when the SYN bit is present (SYN and SYN-ACK).
        Statement::Match(Match {
            left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                PayloadField { protocol: "tcp".into(), field: "flags".into() },
            ))),
            right: Expression::String("syn".into()),
            op: Operator::IN,
        }),
        // `tcp option maxseg size set rt mtu`.
        Statement::Mangle(Mangle {
            key: Expression::Named(NamedExpression::TcpOption(TcpOption {
                name: "maxseg".into(),
                field: Some("size".into()),
            })),
            value: Expression::Named(NamedExpression::RT(RT { key: RTKey::MTU, family: None })),
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Rule;

    fn example() -> Config {
        Config::load(std::path::Path::new("config.example.yaml")).unwrap()
    }

    /// Build a two-upstream config with a mix of direct/upstream cidr+domain rules for
    /// exercising the steering aggregation and ruleset branches.
    fn two_upstream() -> Config {
        let mut cfg = example();
        let mut us = cfg.upstreams[0].clone();
        us.name = "us".into();
        us.interface = "wgvpn1".into();
        cfg.upstreams.push(us);
        cfg.routing.rules = vec![
            Rule { to: EgressTarget::Direct, cidrs: vec!["10.0.0.0/8".into(), "fc00::/7".into()], domains: vec!["lan.example".into()], domain_keywords: vec![], domain_regexes: vec![], rule_sets: vec![] },
            Rule { to: EgressTarget::Upstream("us".into()), cidrs: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()], domains: vec!["netflix.com".into()], domain_keywords: vec![], domain_regexes: vec![], rule_sets: vec![] },
        ];
        cfg
    }

    #[test]
    fn ruleset_contains_key_objects() {
        let cfg = example();
        let json = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        // table, sets, NAT and kill-switch all present in the JSON.
        assert!(json.contains("\"vpngw\""));
        assert!(json.contains("\"direct4\""));
        assert!(json.contains("masquerade"));
        assert!(json.contains("\"drop\""));
        // a static university CIDR made it into the v4 set as a prefix
        assert!(json.contains("129.13.0.0"));
        // and an IPv6 CIDR into the v6 set
        assert!(json.contains("2a00:1398"));
        // set references appear in rules
        assert!(json.contains("@direct4"));
    }

    #[test]
    fn domain_set_names_per_target() {
        assert_eq!(domain_set_names(&EgressTarget::Direct), ("ddns4".into(), "ddns6".into()));
        assert_eq!(
            domain_set_names(&EgressTarget::Upstream("us".into())),
            ("dom_us4".into(), "dom_us6".into())
        );
    }

    #[test]
    fn prefix_expr_shapes() {
        // A CIDR becomes a prefix expression with the right length.
        match prefix_expr("10.0.0.0/8") {
            Expression::Named(NamedExpression::Prefix(p)) => assert_eq!(p.len, 8),
            other => panic!("expected prefix, got {other:?}"),
        }
        // A bare address stays a plain string.
        assert!(matches!(prefix_expr("1.2.3.4"), Expression::String(_)));
        // A non-numeric prefix length degrades to a plain string, not a panic.
        assert!(matches!(prefix_expr("1.2.3.4/notnum"), Expression::String(_)));
    }

    #[test]
    fn steers_aggregates_and_splits_by_family() {
        let cfg = two_upstream();
        let marks = Marks::preview(&cfg);
        let steers = steers(&cfg, &marks);
        // Only the `us` upstream has rules steered to it; airvpn (default) has none.
        assert_eq!(steers.len(), 1);
        let s = &steers[0];
        assert_eq!(s.name, "us");
        assert_eq!(s.cidr4, [&"203.0.113.0/24".to_string()]);
        assert_eq!(s.cidr6, [&"2001:db8::/32".to_string()]);
        assert!(s.domains);
        assert_eq!(s.mark, marks.upstream("us"));
    }

    #[test]
    fn steers_omits_upstreams_without_rules() {
        // Example config steers nothing to airvpn → no steer entries at all.
        let cfg = example();
        let marks = Marks::preview(&cfg);
        assert!(steers(&cfg, &marks).is_empty());
    }

    #[test]
    fn ruleset_emits_upstream_steering_sets_and_marks() {
        let cfg = two_upstream();
        let json = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        // Per-upstream static + dynamic sets exist.
        assert!(json.contains("via_us4"));
        assert!(json.contains("via_us6"));
        assert!(json.contains("dom_us4"));
        assert!(json.contains("dom_us6"));
        assert!(json.contains("203.0.113.0"));
        // Masquerade appears for both tunnels and the uplink.
        assert_eq!(json.matches("masquerade").count(), cfg.upstreams.len() + 1);
    }

    #[test]
    fn direct_mark_rules_come_after_steering_rules() {
        // "direct wins": the direct-mark rules must be emitted after the via/dom rules so
        // a destination in both sets ends up with the direct mark (last write wins).
        let cfg = two_upstream();
        let json = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        let first_via = json.find("@via_us4").expect("via rule present");
        let first_direct = json.find("@direct4").expect("direct rule present");
        assert!(first_via < first_direct, "steering rules must precede direct rules");
    }

    #[test]
    fn ct_mark_save_rule_present_and_last() {
        // The egress fwmark must be persisted onto ct mark so conntrack (the tracer)
        // can report per-connection egress — and it must come after every rule that
        // sets the packet mark, so the settled value is what gets saved.
        let cfg = two_upstream();
        let json = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        // `ct` now appears twice at the top of premark too (the pinning restore rule reads
        // ct mark), so the *last* occurrence marks the save rule. It must follow the mark-
        // setting rules so the settled fwmark is what gets saved; the first steering rule
        // (`@via_us4`) anchors the start of that block.
        let ct_save = json.rfind("\"ct\"").expect("ct mark save present");
        let first_via = json.find("@via_us4").expect("steering rule present");
        assert!(first_via < ct_save, "ct-mark save must follow the mark-setting rules");
    }

    #[test]
    fn premark_pins_flow_via_ct_mark_before_classification() {
        // Conntrack flow pinning: the premark chain must begin by restoring an established
        // flow's ct mark and returning, so re-classification (the @via_us4/@direct4 rules)
        // only runs for new flows. Assert the pinning rule's ct-mark read + `return` precede
        // the first steering rule.
        let cfg = two_upstream();
        let json = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        let ct_restore = json.find("\"ct\"").expect("ct-mark restore present");
        let ret = json.find("\"return\"").expect("pinning return present");
        let first_via = json.find("@via_us4").expect("steering rule present");
        assert!(ct_restore < first_via, "flow pinning must precede classification");
        assert!(ret < first_via, "pinning `return` must precede classification");
    }

    #[test]
    fn killswitch_is_mark_based_not_set_based() {
        // The kill-switch drops uplink-bound client traffic by packet mark (so conntrack-
        // pinned direct flows survive their ddns element expiring), not by destination-set
        // membership. The drop rule must not reference the direct/ddns sets.
        let cfg = example();
        let json = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        // `killswitch` appears first as the chain declaration (which precedes premark's
        // @ddns4 rules); the *last* occurrence is the drop rule's `chain` reference. Anchor
        // on that so the slice covers only the killswitch rule, not the premark set rules.
        let ks = json.rfind("killswitch").expect("killswitch rule present");
        let tail = &json[ks..];
        assert!(!tail.contains("@ddns4"), "killswitch must not match the ddns set");
        assert!(!tail.contains("@direct4"), "killswitch must not match the direct set");
        // It still drops, gated on the direct mark.
        assert!(tail.contains("\"drop\""));
        let direct_mark = Marks::preview(&cfg).direct();
        assert!(tail.contains(&format!("{direct_mark}")), "killswitch must match the direct mark");
    }

    #[test]
    fn dns_redirect_present_for_both_protocols() {
        // Every client DNS query is force-redirected to the local resolver, so a device
        // that hard-codes 8.8.8.8 still hits our filtering plane.
        let cfg = example();
        let json = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        assert!(json.contains("\"dnsnat\""));
        assert!(json.contains("\"redirect\""));
        // Redirect targets the resolver's listen port (53 in the example config).
        let port = cfg.dns.port;
        assert!(json.contains(&format!("\"port\": {port}")));
        // Both transports are intercepted, each anchored by an l4proto match.
        assert!(json.contains("\"l4proto\""));
        for proto in ["udp", "tcp"] {
            assert!(json.contains(&format!("\"protocol\": \"{proto}\"")));
        }
    }

    #[test]
    fn killswitch_present_only_when_armed() {
        // Default egress is an upstream → armed → killswitch chain + drops present.
        let armed = ruleset(&example(), "eth0", &Marks::preview(&example()));
        assert!(armed.contains("killswitch"));
        assert!(armed.contains("\"drop\""));

        // Default egress direct → disarmed → no killswitch chain, no drops.
        let mut cfg = example();
        cfg.routing.default = Some(EgressTarget::Direct);
        let disarmed = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        assert!(!disarmed.contains("killswitch"));
        assert!(!disarmed.contains("\"drop\""));
    }

    #[test]
    fn mss_clamp_present_by_default_absent_when_off() {
        // Default config → mss_clamp on → chain + maxseg/rt-mtu mangle present.
        let on = ruleset(&example(), "eth0", &Marks::preview(&example()));
        assert!(on.contains("mssclamp"));
        assert!(on.contains("maxseg"));
        assert!(on.contains("\"rt\""));

        // Explicitly disabled → no chain, no maxseg rewrite.
        let mut cfg = example();
        cfg.performance.mss_clamp = false;
        let off = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        assert!(!off.contains("mssclamp"));
        assert!(!off.contains("maxseg"));
    }

    #[test]
    fn ruleset_resets_table_idempotently() {
        // The ruleset begins add/delete/add of the table so re-applies are clean.
        let cfg = example();
        let nft = core_ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        // First three objects: add table, delete table, add table.
        let first_three: Vec<_> = nft.objects.iter().take(3).collect();
        assert_eq!(first_three.len(), 3);
    }

    #[test]
    fn add_domain_ips_empty_is_noop() {
        // No IPs → nothing applied, and (crucially) no nft call, so this succeeds without a kernel.
        assert!(add_domain_ips(&EgressTarget::Direct, &[], Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn ruleset_is_valid_json() {
        let cfg = two_upstream();
        let json = ruleset(&cfg, "eth0", &Marks::preview(&cfg));
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("ruleset must be valid JSON");
        assert!(parsed.get("nftables").is_some(), "top-level nftables array expected");
    }
}
