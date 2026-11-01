//! The egress oracle: given the desired policy, answer *where does this packet actually go?*
//!
//! The kernel decides a flow's egress across four layers — the nftables `premark` chain picks
//! an fwmark, an `ip rule` maps that mark to a routing table, the table holds one default
//! route, and a forward-hook kill-switch drops what shouldn't reach the uplink. No single
//! place stated the combined result, so nothing could assert it.
//!
//! This module is that statement. It reads [`PolicyPlan`] — the same desired state the
//! renderers program into the kernel — rather than interpreting emitted nftables objects.
//! That distinction matters: replaying an nft AST would mean maintaining a second, partial
//! nftables implementation with its own semantic bugs. Here there is one policy, expressed
//! once, and two consumers of it. `tests/suite/plan_audit.rs` closes the loop from the other side by
//! mapping every emitted nft object back onto a plan element and failing on anything it
//! cannot account for.
//!
//! Pure and kernel-free, so it drives the flow matrix and `--explain-route` alike;
//! `tests/kernel/kernel_routing.rs` and `tests/kernel/kernel_packets.rs` check its predictions against Linux.

use std::collections::HashMap;
use std::net::IpAddr;

use anyhow::Result;
use ipnet::IpNet;

use crate::config::{Config, EgressTarget, TABLE_MAIN};
use crate::net::marks::Marks;
use crate::net::plan::{PolicyPlan, SetKind};
use crate::net::routing::{PolicyRule, Selector};
use crate::net::tables::Tables;
use crate::net::routing;

/// What ultimately happens to a packet.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum Disposition {
    /// Forwarded out of an interface towards its egress.
    Forwarded,
    /// DNAT'd to the local resolver by the `dnsnat` chain. Terminates on the gateway, so it
    /// never reaches the forward hook and is never kill-switched.
    Redirected,
    /// Dropped by the kill-switch: client traffic heading for the uplink without the direct
    /// mark.
    Dropped,
    /// Addressed to the gateway itself — delivered locally, not forwarded.
    Local,
    /// The kernel would not forward this at all (loopback, link-local, multicast). Not a
    /// policy outcome; listed so the matrix can assert these never reach the policy path.
    Unroutable,
}

/// Why the classification stage settled on the mark it did.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
// Adjacently tagged, not internally: `tag = "reason"` alone cannot represent a newtype
// variant holding a string or a number, so serializing `StaticSet("direct4")` failed outright
// — and `/api/rules/lookup?ip=` answered 500 for every address that matched any set, which is
// to say every address anyone would want to ask about.
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum Reason {
    /// An established flow whose mark the plan recognises: restored, not re-classified.
    CtPinned(u32),
    /// An established flow that matched no steering set: kept on the default egress rather
    /// than re-classified, so a later steering change cannot move it mid-flow.
    CtPinnedDefault,
    /// Matched a static CIDR set (named).
    StaticSet(String),
    /// Matched a resolver-populated set (named).
    DynamicSet(String),
    /// Matched nothing; takes the default egress via the `iif` fallthrough rule.
    Unmatched,
    /// Carried a non-zero conntrack mark the plan does not recognise — an upstream removed by
    /// a refresh, or another tool's mark. Deliberately *not* trusted: it is re-classified from
    /// scratch, because routing it to a table that may no longer exist would black-hole it.
    StaleMark(u32),
    /// Destination is one of the gateway's own addresses.
    LocalAddress,
    /// Destination the kernel never forwards.
    Martian,
    /// Client DNS, intercepted before classification.
    DnsIntercept,
}

/// One steering set that contains a destination.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SetHit {
    /// Position in `steer_order`. The highest-ordered hit wins, because the last write does.
    pub order: usize,
    pub set: String,
    /// Resolver-learned rather than configured.
    pub dynamic: bool,
    /// The prefix that contained the address.
    pub prefix: String,
    pub target: crate::config::EgressTarget,
    pub mark: u32,
}

/// The full staged result of classifying one packet.
///
/// Every stage is exposed rather than collapsed into a verdict, because the interesting
/// question in production is usually not "where did it go" but "which stage sent it there".
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Decision {
    pub reason: Reason,
    /// The fwmark `premark` settled on. `0` means unmarked.
    pub mark: u32,
    /// The routing table the policy rules selected.
    pub table: u32,
    /// The egress that table belongs to, if the plan owns it.
    pub egress: Option<EgressTarget>,
    /// The interface the packet leaves by.
    pub oif: Option<String>,
    pub disposition: Disposition,
    /// Which policy rule matched, for diagnostics.
    pub matched_rule: Option<PolicyRule>,
}

impl Decision {
    /// The egress name as it appears in config and logs.
    pub fn egress_name(&self) -> &str {
        match (&self.disposition, &self.egress) {
            (Disposition::Dropped, _) => "dropped",
            (Disposition::Redirected, _) => "local-resolver",
            (Disposition::Local, _) => "local",
            (Disposition::Unroutable, _) => "unroutable",
            (_, Some(EgressTarget::Direct)) => "direct",
            (_, Some(EgressTarget::Upstream(n))) => n,
            (_, None) => "unknown",
        }
    }
}

/// A coarse projection of [`Decision`], convenient for table-driven assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Direct,
    Upstream(String),
    LocalResolver,
    Local,
    Unroutable,
    Dropped,
}

impl From<&Decision> for Verdict {
    fn from(d: &Decision) -> Verdict {
        match (&d.disposition, &d.egress) {
            (Disposition::Dropped, _) => Verdict::Dropped,
            (Disposition::Redirected, _) => Verdict::LocalResolver,
            (Disposition::Local, _) => Verdict::Local,
            (Disposition::Unroutable, _) => Verdict::Unroutable,
            (_, Some(EgressTarget::Direct)) => Verdict::Direct,
            (_, Some(EgressTarget::Upstream(n))) => Verdict::Upstream(n.clone()),
            // No egress owns the selected table: the packet falls to `main`, i.e. the
            // uplink, which is the direct path.
            (_, None) => Verdict::Direct,
        }
    }
}

/// Transport protocol, for the DNS-interception check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Other(u8),
}

/// One packet to classify.
#[derive(Debug, Clone)]
pub struct Flow {
    /// Incoming interface. Only client traffic is steered or kill-switched.
    pub iif: String,
    pub daddr: IpAddr,
    /// The connection's persisted `ct mark`. `0` is a brand-new flow, or — when `established`
    /// — one that was classified onto the default egress.
    pub ct_mark: u32,
    /// Whether conntrack has seen the reply direction (`ct state established`).
    pub established: bool,
    /// Transport and destination port, when known.
    pub l4: Option<(Proto, u16)>,
}

impl Flow {
    /// A new (unpinned) flow from the client interface to `daddr`.
    pub fn new(iif: impl Into<String>, daddr: IpAddr) -> Flow {
        Flow { iif: iif.into(), daddr, ct_mark: 0, established: false, l4: None }
    }

    /// The same flow, already established and pinned to `mark` by an earlier packet.
    pub fn pinned(mut self, mark: u32) -> Flow {
        self.ct_mark = mark;
        self.established = true;
        self
    }

    /// The same flow, already established on the default egress (`ct mark 0`).
    pub fn established_default(mut self) -> Flow {
        self.ct_mark = 0;
        self.established = true;
        self
    }

    /// The same flow carrying a transport header.
    pub fn l4(mut self, proto: Proto, dport: u16) -> Flow {
        self.l4 = Some((proto, dport));
        self
    }
}

/// Replays a [`PolicyPlan`] against individual packets.
///
/// Holds the plan plus the resolver-populated set contents, which the plan deliberately does
/// not describe: the plan says a dynamic set must exist, the resolver decides what is in it.
pub struct Simulator {
    plan: PolicyPlan,
    dynamic: HashMap<String, Vec<IpNet>>,
    /// Policy rules as the kernel would have them. Normally the plan's; emptied by
    /// [`Simulator::without_policy_rules`] to model them being absent.
    rules: Vec<PolicyRule>,
}

impl Simulator {
    pub fn new(plan: PolicyPlan) -> Simulator {
        let rules = plan.routing.rules.clone();
        Simulator { plan, dynamic: HashMap::new(), rules }
    }

    /// Build from a config using preview marks and tables — for `--explain-route` and tests,
    /// where only the structure of the decision matters, not the specific numbers.
    pub fn preview(cfg: &Config, uplink: &str) -> Result<Simulator> {
        let plan = PolicyPlan::from_config(
            cfg,
            uplink,
            &Marks::preview(cfg),
            &Tables::preview(cfg),
            "PREVIEW",
            &[],
            0,
        )?;
        Ok(Simulator::new(plan))
    }

    pub fn plan(&self) -> &PolicyPlan {
        &self.plan
    }

    /// Swap in a new desired state, keeping resolver-learned addresses.
    ///
    /// Models what a policy refresh does to a *running* gateway: the static sets and rules
    /// change, but the dynamic sets keep their contents (see `firewall::static_update`).
    /// Entries whose set no longer exists are dropped, exactly as `delete set` would.
    pub fn refresh(&mut self, plan: PolicyPlan) {
        self.dynamic.retain(|name, _| plan.set(name).is_some());
        self.rules = plan.routing.rules.clone();
        self.plan = plan;
    }

    /// Remove every policy rule, modelling the kernel state where our `ip rule`s are absent —
    /// the window inside `routing::apply` between purging a previous generation and re-adding
    /// it, or an operator running `ip rule flush`. Client traffic then falls through to the
    /// main table and heads for the uplink, which is exactly the case the kill-switch exists
    /// to catch.
    pub fn without_policy_rules(mut self) -> Simulator {
        self.rules.clear();
        self
    }

    /// Record an address the resolver has steered to `target`, as `add_domain_ips` would.
    ///
    /// A no-op when the target's set is not in the plan — which is the real kernel failure
    /// mode when a refresh adds domains for an upstream that previously had none: the set was
    /// never created, so every steered query errors. Modelling it as a no-op makes the matrix
    /// observe the same wrong outcome the kernel would produce, rather than hiding it.
    pub fn steer_ip(&mut self, target: &EgressTarget, ip: IpAddr) {
        // Same normalisation the resolver applies, so the simulator lands mapped addresses in
        // the same set the kernel would.
        let ip = crate::dns::server::normalize(ip);
        let name = match (target, ip.is_ipv4()) {
            (EgressTarget::Direct, true) => "ddns4".to_string(),
            (EgressTarget::Direct, false) => "ddns6".to_string(),
            (EgressTarget::Upstream(u), true) => format!("dom_{u}4"),
            (EgressTarget::Upstream(u), false) => format!("dom_{u}6"),
        };
        if self.plan.set(&name).is_none() {
            return;
        }
        self.dynamic.entry(name).or_default().push(IpNet::from(ip));
    }

    /// Classify one packet, replaying the kernel's evaluation order stage by stage.
    pub fn decide(&self, flow: &Flow) -> Decision {
        let fw = &self.plan.firewall;
        let from_client = flow.iif == fw.wg;

        // Stage 0 — traffic that never reaches the forwarding path at all.
        if self.plan.local_addrs.contains(&flow.daddr) {
            return Decision {
                reason: Reason::LocalAddress,
                mark: 0,
                table: 0,
                egress: None,
                oif: None,
                disposition: Disposition::Local,
                matched_rule: None,
            };
        }
        if is_martian(flow.daddr) {
            return Decision {
                reason: Reason::Martian,
                mark: 0,
                table: 0,
                egress: None,
                oif: None,
                disposition: Disposition::Unroutable,
                matched_rule: None,
            };
        }

        // Stage 1 — `dnsnat` (prerouting/dstnat) redirects client port-53 traffic to the local
        // resolver. Redirected packets go to local input, so the kill-switch and the steering
        // rules never see them. Only udp/tcp are matched: the rules carry an `meta l4proto`
        // anchor, so ICMP or SCTP to port 53 is ordinary forwarded traffic.
        if from_client && is_intercepted_dns(flow) {
            return Decision {
                reason: Reason::DnsIntercept,
                mark: 0,
                table: 0,
                egress: None,
                oif: None,
                disposition: Disposition::Redirected,
                matched_rule: None,
            };
        }

        // Stage 2 — `premark` classification.
        let (mark, reason) = self.classify(flow, from_client);

        // Stage 3 — policy rules (`ip rule`), lowest priority number first, first match wins.
        let (table, matched_rule) = self.lookup(mark, &flow.iif);

        // Stage 4 — the table's default route names the output interface.
        let egress = self.plan.egress_for_table(table);
        let oif = egress.map(|e| e.oif.clone()).or_else(|| {
            // No egress owns this table. In practice that is `main`, whose default route is
            // the host's own — the direct path out the uplink.
            (table == TABLE_MAIN).then(|| fw.uplink.clone())
        });

        // Stage 5 — the forward hook. Client traffic without the direct mark is dropped unless
        // it is leaving by an authorized managed attachment (or hairpinning back out `wg`).
        // Gated on the mark rather than set membership, so a conntrack-pinned direct flow
        // survives its steering element expiring.
        //
        // Note this makes stage 4's `TABLE_MAIN` guess benign. That stage guesses `oif =
        // uplink` because the host's own default route is not in the plan; under the old
        // uplink-only rule a wrong guess meant a wrong disposition, but whatever `main` really
        // resolves to is by construction neither a managed attachment nor `wg`, so the
        // disposition is the same either way.
        let exempt = |o: &str| o == fw.wg || fw.managed_egress_interfaces().iter().any(|t| t == o);
        let disposition = if from_client
            && fw.killswitch
            && mark != fw.direct_mark
            && !oif.as_deref().is_some_and(exempt)
        {
            Disposition::Dropped
        } else {
            Disposition::Forwarded
        };

        Decision {
            reason,
            mark,
            table,
            egress: egress.map(|e| e.target.clone()).or_else(|| {
                (table == TABLE_MAIN).then_some(EgressTarget::Direct)
            }),
            oif,
            disposition,
            matched_rule,
        }
    }

    /// Convenience projection for table-driven tests.
    pub fn verdict(&self, flow: &Flow) -> Verdict {
        Verdict::from(&self.decide(flow))
    }

    /// The `premark` outcome: the settled fwmark and why.
    fn classify(&self, flow: &Flow, from_client: bool) -> (u32, Reason) {
        if !from_client {
            return (0, Reason::Unmatched);
        }
        // Flow pinning, but only for marks this plan owns. A mark left over from an upstream
        // a refresh removed has no table behind it any more; trusting it would black-hole the
        // flow, so it is re-classified instead.
        if flow.ct_mark != 0 {
            if self.plan.firewall.known_marks.contains(&flow.ct_mark) {
                return (flow.ct_mark, Reason::CtPinned(flow.ct_mark));
            }
            let (mark, _) = self.reclassify(flow.daddr);
            return (mark, Reason::StaleMark(flow.ct_mark));
        }
        if flow.established && self.plan.firewall.pin_default_flows {
            return (0, Reason::CtPinnedDefault);
        }
        self.reclassify(flow.daddr)
    }

    /// Run the destination through `steer_order`. Every matching rule fires and the last write
    /// wins, which is how "direct beats upstream steering" is implemented.
    /// Every steering set that contains `daddr`, in the order the kernel evaluates them.
    ///
    /// The *last* entry is the winner: `premark` lets every matching rule fire and takes the
    /// last write, which is how "direct beats upstream steering" is implemented. That is the
    /// opposite of the domain table's first-match-wins, so an explanation that does not say
    /// which rule it is applying is not much of an explanation.
    ///
    /// Note there is no longest-prefix-match here and none is implied: within a set, membership
    /// is membership, and the prefix that matched is not recorded by the kernel or by us.
    pub fn steering_hits(&self, daddr: IpAddr) -> Vec<SetHit> {
        let mut hits = Vec::new();
        for (order, name) in self.plan.firewall.steer_order.iter().enumerate() {
            let Some(spec) = self.plan.set(name) else { continue };
            let matched = match &spec.kind {
                SetKind::Static(nets) => nets.iter().find(|n| n.contains(&daddr)).copied(),
                SetKind::Dynamic => self
                    .dynamic
                    .get(name)
                    .and_then(|nets| nets.iter().find(|n| n.contains(&daddr)).copied()),
            };
            if let Some(prefix) = matched {
                hits.push(SetHit {
                    order,
                    set: name.clone(),
                    dynamic: matches!(spec.kind, SetKind::Dynamic),
                    prefix: prefix.to_string(),
                    target: spec.target.clone(),
                    mark: spec.mark,
                });
            }
        }
        hits
    }

    fn reclassify(&self, daddr: IpAddr) -> (u32, Reason) {
        let mut out = (0, Reason::Unmatched);
        for name in &self.plan.firewall.steer_order {
            let Some(spec) = self.plan.set(name) else { continue };
            let hit = match &spec.kind {
                SetKind::Static(nets) => nets.iter().any(|n| n.contains(&daddr)),
                SetKind::Dynamic => self
                    .dynamic
                    .get(name)
                    .is_some_and(|nets| nets.iter().any(|n| n.contains(&daddr))),
            };
            if hit {
                out = match spec.kind {
                    SetKind::Static(_) => (spec.mark, Reason::StaticSet(name.clone())),
                    SetKind::Dynamic => (spec.mark, Reason::DynamicSet(name.clone())),
                };
            }
        }
        out
    }

    /// Resolve a mark to a routing table via the policy rules.
    ///
    /// With no rule matching, the kernel falls through to `main` — the host's ordinary default
    /// route. Note this is *not* the configured default egress: traffic reaches that only via
    /// the `iif` fallthrough rule, which is itself one of these policy rules. So if the rules
    /// are missing, client traffic heads for the uplink and only the kill-switch stops it.
    fn lookup(&self, mark: u32, iif: &str) -> (u32, Option<PolicyRule>) {
        let mut rules: Vec<&PolicyRule> = self.rules.iter().collect();
        rules.sort_by_key(|r| r.priority);
        for rule in rules {
            let hit = match &rule.selector {
                Selector::FwMark(m) => mark != 0 && *m == mark,
                Selector::Iif(name) => name == iif,
            };
            if hit {
                return (rule.table, Some(rule.clone()));
            }
        }
        (TABLE_MAIN, None)
    }
}

/// Destinations the kernel will not forward regardless of policy: loopback, link-local and
/// multicast. Asserted in the flow matrix so these can never be reported as `Forwarded` or as
/// a kill-switch `Dropped` — neither would be true of the real kernel.
/// A destination the kernel never forwards: unspecified, loopback, link-local, multicast or
/// broadcast.
///
/// Public because the resolver asks the same question before steering an answer: a blocking
/// upstream answers `0.0.0.0`/`::` for every name it refuses, and a set element for an address no
/// packet can be forwarded to is pure clutter.
pub fn is_martian(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                // fe80::/10 — link-local unicast.
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Whether the `dnsnat` chain would redirect this flow. Only udp/tcp destination port 53; the
/// rules carry an `meta l4proto` anchor, so other protocols pass through to normal policy.
fn is_intercepted_dns(flow: &Flow) -> bool {
    matches!(flow.l4, Some((Proto::Udp | Proto::Tcp, 53)))
}

/// Human-readable answer for `--explain-route`: every stage of the decision, in order.
pub fn explain(cfg: &Config, daddr: IpAddr, pinned: u32, port: Option<u16>) -> Result<String> {
    let uplink = routing::uplink(cfg).unwrap_or_else(|_| "eth0".to_string());
    let sim = Simulator::preview(cfg, &uplink)?;

    let mut flow = Flow::new(&cfg.server.wg.interface, daddr);
    if pinned != 0 {
        flow = flow.pinned(pinned);
    }
    if let Some(p) = port {
        flow = flow.l4(Proto::Udp, p);
    }
    let d = sim.decide(&flow);

    let mut out = String::new();
    out.push_str(&format!("{daddr} from {}\n", cfg.server.wg.interface));
    out.push_str(&format!("  classify : {}\n", describe_reason(&d.reason)));
    out.push_str(&format!(
        "  mark     : {}\n",
        if d.mark == 0 { "0 (unmarked)".to_string() } else { format!("{:#x}", d.mark) }
    ));
    out.push_str(&format!(
        "  rule     : {}\n",
        match &d.matched_rule {
            Some(r) => format!("{} -> table {}", describe_selector(&r.selector), r.table),
            None => "none matched (falls through to main)".to_string(),
        }
    ));
    out.push_str(&format!("  table    : {}\n", d.table));
    out.push_str(&format!(
        "  egress   : {}\n",
        d.egress.as_ref().map(|e| e.as_str().to_string()).unwrap_or_else(|| "-".into())
    ));
    out.push_str(&format!("  oif      : {}\n", d.oif.as_deref().unwrap_or("-")));
    out.push_str(&format!("  result   : {}\n", describe_disposition(&d)));
    Ok(out)
}

fn describe_reason(r: &Reason) -> String {
    match r {
        Reason::CtPinned(m) => format!("established flow pinned to mark {m:#x}"),
        Reason::CtPinnedDefault => {
            "established flow pinned to the default egress (not re-classified)".to_string()
        }
        Reason::StaticSet(s) => format!("matched static set @{s}"),
        Reason::DynamicSet(s) => format!("matched resolver-populated set @{s}"),
        Reason::Unmatched => "no steering rule matched".to_string(),
        Reason::StaleMark(m) => {
            format!("ct mark {m:#x} is not a known egress; re-classified from scratch")
        }
        Reason::LocalAddress => "destination is the gateway itself".to_string(),
        Reason::Martian => "destination is not forwardable (loopback/link-local/multicast)"
            .to_string(),
        Reason::DnsIntercept => "client DNS, redirected to the local resolver".to_string(),
    }
}

fn describe_selector(s: &Selector) -> String {
    match s {
        Selector::FwMark(m) => format!("fwmark {m:#x}"),
        Selector::Iif(i) => format!("iif {i}"),
    }
}

fn describe_disposition(d: &Decision) -> String {
    match d.disposition {
        Disposition::Forwarded => {
            format!("FORWARDED via {} (out {})", d.egress_name(), d.oif.as_deref().unwrap_or("?"))
        }
        Disposition::Redirected => "REDIRECTED to the local resolver".to_string(),
        Disposition::Dropped => "DROPPED by the kill-switch".to_string(),
        Disposition::Local => "delivered LOCALLY to the gateway".to_string(),
        Disposition::Unroutable => "NOT FORWARDED (unroutable destination)".to_string(),
    }
}
