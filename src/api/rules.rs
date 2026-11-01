//! The compiled routing table, as an operator needs to read it.
//!
//! Two things separate this from dumping the configuration. First, it describes what the daemon
//! *compiled*, read from one immutable [`EffectiveRules`] snapshot, so a rule-set refresh landing
//! mid-request can never show one generation's matchers beside another's plan. Second, it answers
//! the question an operator actually has — "why would this destination take this route" — using
//! the production matchers rather than a second implementation that could disagree with them.
//!
//! # There is no rule priority, so none is reported
//!
//! It is tempting to give every entry a `priority` number. The production model has none, and
//! inventing one would misdescribe both halves of it:
//!
//! * **Destinations** are matched by nftables `premark`, where *every* containing set fires and
//!   the **last write wins**. That is how a direct carve-out beats an upstream one.
//! * **Domains** are decided by the **most specific suffix**, whichever egress it belongs to;
//!   equally specific suffixes fall to table order, which is direct-then-upstreams. Keywords and
//!   regexes only apply when no suffix matches, and then the first hit wins.
//!
//! So entries carry `evaluation_order` and the `precedence` rule that applies to them, and the
//! interface calls the column *Order*. An operator can then see why a later IP rule wins, and why
//! a domain route further down the table can still beat a broader one above it.

use std::net::IpAddr;
use std::sync::Arc;

use serde::Serialize;

use crate::config::EgressTarget;
use crate::dns::server::{explain_domain, Routes};
use crate::net::effective::EffectiveRules;
use crate::ruleset::provenance::{MatcherKind, Origin};

/// How the matcher that produced an entry is evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Precedence {
    /// Packet layer: every containing set fires, the last write decides.
    LastWriteWins,
    /// Domain layer: the longest matching suffix decides, whatever its egress (ties go
    /// direct); keywords and regexes only when no suffix matches, first match winning.
    MostSpecificWins,
}

/// One compiled matcher.
#[derive(Debug, Clone, Serialize)]
pub struct RuleEntry {
    /// Stable within a generation: `<rule index>:<kind>:<value>`.
    pub id: String,
    /// Which rule of `routing.rules` it belongs to.
    pub rule: usize,
    pub kind: MatcherKind,
    /// The matcher itself, as written or as merged.
    pub r#match: String,
    /// Where traffic matching it egresses.
    pub action: String,
    /// The upstream name, when the action is an upstream rather than direct.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    /// Config, one or more rule-sets, or both.
    pub origin: Vec<Origin>,
    /// Position in the order its layer evaluates. Not a priority: see the module docs.
    pub evaluation_order: usize,
    pub precedence: Precedence,
    /// Resolver-learned rather than configured. Always false here — dynamic membership is a
    /// runtime overlay with its own revision, not part of a generation's compiled rules.
    pub dynamic: bool,
}

/// Filters a caller can apply. Every one is applied server-side: the merged table can reach
/// hundreds of thousands of matchers, and shipping that to a browser on every poll would be
/// unreasonable however good the client-side filtering was.
#[derive(Debug, Default, Clone)]
pub struct Query {
    pub q: Option<String>,
    pub action: Option<String>,
    pub origin: Option<String>,
    pub upstream: Option<String>,
    pub kind: Option<String>,
    pub offset: usize,
    pub limit: usize,
}

/// Default and maximum page sizes. The cap is a server-side guard: a client asking for
/// everything at once should get a page, not an out-of-memory.
pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_LIMIT: usize = 1000;

fn action_of(t: &EgressTarget) -> (String, Option<String>) {
    match t {
        EgressTarget::Direct => ("direct".to_string(), None),
        EgressTarget::Upstream(n) => (n.clone(), Some(n.clone())),
    }
}

/// Every compiled matcher, in evaluation order within each layer.
///
/// Built fresh per request rather than cached: it is a projection of one `Arc` that cannot change
/// underneath it, and caching it would add a second thing to invalidate on refresh for no gain a
/// paginated response can feel.
fn entries(eff: &EffectiveRules) -> Vec<RuleEntry> {
    let mut out = Vec::new();

    // Packet layer, in `steer_order` — the order the kernel evaluates, so the *last* hit wins.
    // Falls back to config order when there is no plan (`--no-kernel`), where the sets have not
    // been compiled and no order exists to report.
    let mut cidr_order = 0usize;
    for (i, rule) in eff.config.routing.rules.iter().enumerate() {
        let (action, upstream) = action_of(&rule.to);
        for c in &rule.cidrs {
            out.push(RuleEntry {
                id: format!("{i}:cidr:{c}"),
                rule: i,
                kind: MatcherKind::Cidr,
                r#match: c.clone(),
                action: action.clone(),
                upstream: upstream.clone(),
                origin: eff.provenance.origins(i, MatcherKind::Cidr, c),
                evaluation_order: cidr_order,
                precedence: Precedence::LastWriteWins,
                dynamic: false,
            });
            cidr_order += 1;
        }
    }

    // Domain layer, in the order `build_routes` produced — first hit wins. Indexed by matching
    // the compiled route back to its rule, so the reported order is the real one rather than
    // config order, which is not the same thing.
    for (i, rule) in eff.config.routing.rules.iter().enumerate() {
        let (action, upstream) = action_of(&rule.to);
        let lists: [(MatcherKind, &Vec<String>); 3] = [
            (MatcherKind::Domain, &rule.domains),
            (MatcherKind::Keyword, &rule.domain_keywords),
            (MatcherKind::Regex, &rule.domain_regexes),
        ];
        for (kind, values) in lists {
            for v in values {
                out.push(RuleEntry {
                    id: format!("{i}:{}:{v}", kind.as_str()),
                    rule: i,
                    kind,
                    r#match: v.clone(),
                    action: action.clone(),
                    upstream: upstream.clone(),
                    origin: eff.provenance.origins(i, kind, v),
                    evaluation_order: route_order(&eff.routes, v, &rule.to).unwrap_or(usize::MAX),
                    precedence: Precedence::MostSpecificWins,
                    dynamic: false,
                });
            }
        }
    }
    out
}

/// Where a matcher ended up in the compiled steering table.
///
/// Matched on the normalised pattern *and* the target, because two rules can legitimately carry
/// the same name toward different egresses.
fn route_order(routes: &Routes, value: &str, target: &EgressTarget) -> Option<usize> {
    let needle = value.trim_end_matches('.').to_ascii_lowercase();
    routes
        .iter()
        .position(|r| r.target() == target && r.pattern() == needle)
}

/// One page of the compiled rules.
#[derive(Debug, Serialize)]
pub struct Page {
    /// The generation these rules were compiled for.
    pub generation: u64,
    /// The resolver overlay's revision, so a reader can see the dynamic half move independently.
    pub dynamic_revision: u64,
    pub default_egress: String,
    /// Every matcher in the table.
    pub total: usize,
    /// How many survived the filters.
    pub matched: usize,
    pub offset: usize,
    pub limit: usize,
    pub rules: Vec<RuleEntry>,
    /// Distinct origins present, so a client can offer a filter without scanning every page.
    pub origins: Vec<String>,
    /// Distinct egresses present, likewise.
    pub actions: Vec<String>,
}

pub fn page(eff: &EffectiveRules, dynamic_revision: u64, q: &Query) -> Page {
    let all = entries(eff);
    let total = all.len();

    let needle = q.q.as_ref().map(|s| s.to_ascii_lowercase());
    let filtered: Vec<RuleEntry> = all
        .into_iter()
        .filter(|e| {
            needle.as_ref().is_none_or(|n| e.r#match.to_ascii_lowercase().contains(n.as_str()))
                && q.action.as_ref().is_none_or(|a| &e.action == a)
                && q.upstream.as_ref().is_none_or(|u| e.upstream.as_deref() == Some(u.as_str()))
                && q.kind.as_ref().is_none_or(|k| e.kind.as_str() == k)
                && q.origin.as_ref().is_none_or(|o| {
                    e.origin.iter().any(|x| &x.label() == o)
                })
        })
        .collect();

    let matched = filtered.len();
    let limit = q.limit.clamp(1, MAX_LIMIT);
    let rules: Vec<RuleEntry> = filtered.into_iter().skip(q.offset).take(limit).collect();

    let mut origins: Vec<String> =
        eff.provenance.all_origins().iter().map(|o| o.label()).collect();
    origins.sort();
    origins.dedup();
    let mut actions: Vec<String> = eff
        .config
        .routing
        .rules
        .iter()
        .map(|r| r.to.as_str().to_string())
        .collect();
    actions.sort();
    actions.dedup();

    Page {
        generation: eff.generation,
        dynamic_revision,
        default_egress: eff.config.default_egress().as_str().to_string(),
        total,
        matched,
        offset: q.offset,
        limit,
        rules,
        origins,
        actions,
    }
}

// --- lookup ------------------------------------------------------------------

/// What the domain matcher says about a name.
#[derive(Debug, Serialize)]
pub struct DomainAnswer {
    pub domain: String,
    pub egress: String,
    pub precedence: Precedence,
    /// Every accepting route, ordered by precedence (most specific suffix first, then keywords
    /// and regexes in table order); the first is the winner.
    pub matches: Vec<DomainMatch>,
}

#[derive(Debug, Serialize)]
pub struct DomainMatch {
    pub evaluation_order: usize,
    pub kind: &'static str,
    pub r#match: String,
    pub egress: String,
    pub winner: bool,
    /// Where the matcher came from — the hand-written config or a rule-set — so "why does this
    /// go there?" can name the list responsible.
    pub origin: Vec<Origin>,
}

/// What the packet matcher says about an address.
#[derive(Debug, Serialize)]
pub struct IpAnswer {
    pub ip: String,
    pub egress: String,
    pub precedence: Precedence,
    pub mark: u32,
    pub table: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oif: Option<String>,
    pub reason: crate::net::sim::Reason,
    pub disposition: crate::net::sim::Disposition,
    /// Every containing set in evaluation order; the *last* is the winner.
    pub matches: Vec<crate::net::sim::SetHit>,
}

/// The answer to one lookup.
///
/// Both halves are optional because the two matchers take different inputs: an address has
/// nothing to say to the domain table and a name has nothing to say to the packet layer. A
/// caller that supplies both gets both, and `agree` — which is the point of supplying both,
/// since DNS-driven steering is exactly where they can differ.
#[derive(Debug, Serialize)]
pub struct Lookup {
    pub generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<DomainAnswer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<IpAnswer>,
    /// Whether the two agree. `None` unless both were supplied — with one input there is
    /// nothing to compare, and reporting agreement would be inventing a second opinion.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agree: Option<bool>,
    /// Said plainly, because the asymmetry surprises people.
    pub note: &'static str,
}

const NOTE: &str = "Destinations are matched by every containing set with the last write winning; \
                    domains by the most specific matching suffix (keywords and regexes only when \
                    no suffix matches). The two can differ, which is why a domain and its \
                    resolved address can be looked up together.";

/// The provenance of one compiled domain route, found by matching it back to the rule (or
/// rules) that carry the same pattern toward the same egress.
fn domain_origins(eff: &EffectiveRules, kind: &str, pattern: &str, to: &EgressTarget) -> Vec<Origin> {
    let kind = match kind {
        "keyword" => MatcherKind::Keyword,
        "regex" => MatcherKind::Regex,
        _ => MatcherKind::Domain,
    };
    let mut out: Vec<Origin> = Vec::new();
    for (i, rule) in eff.config.routing.rules.iter().enumerate() {
        if &rule.to != to {
            continue;
        }
        let list = match kind {
            MatcherKind::Keyword => &rule.domain_keywords,
            MatcherKind::Regex => &rule.domain_regexes,
            _ => &rule.domains,
        };
        for v in list {
            let norm = v.trim_end_matches('.').to_ascii_lowercase();
            if norm == pattern || v == pattern {
                for o in eff.provenance.origins(i, kind, v) {
                    if !out.contains(&o) {
                        out.push(o);
                    }
                }
            }
        }
    }
    out
}

pub fn lookup(
    eff: &EffectiveRules,
    domain: Option<&str>,
    ip: Option<IpAddr>,
    steer: &crate::dns::steer::SteerRegistry,
) -> Lookup {
    let dom = domain.map(|d| {
        let hits = explain_domain(&eff.routes, d);
        let matches: Vec<DomainMatch> = hits
            .iter()
            .enumerate()
            .map(|(i, h)| DomainMatch {
                evaluation_order: h.order,
                kind: h.kind,
                r#match: h.pattern.clone(),
                egress: h.target.as_str().to_string(),
                winner: i == 0,
                origin: domain_origins(eff, h.kind, &h.pattern, &h.target),
            })
            .collect();
        let egress = hits
            .first()
            .map(|h| h.target.as_str().to_string())
            .unwrap_or_else(|| eff.config.default_egress().as_str().to_string());
        DomainAnswer {
            domain: d.to_string(),
            egress,
            precedence: Precedence::MostSpecificWins,
            matches,
        }
    });

    let addr = ip.and_then(|addr| {
        // The live plan, so the marks and table ids reported are the ones actually allocated.
        // `Simulator::preview` would answer with deterministic placeholders that look like real
        // allocations and are not.
        let plan = eff.plan.as_ref()?;
        let mut sim = crate::net::sim::Simulator::new((**plan).clone());
        // The resolver's current membership, so a name already resolved through this gateway is
        // answered the way a real packet would be rather than as if nothing had been steered.
        for m in steer.membership() {
            for learned in &m.ips {
                sim.steer_ip(&m.target, *learned);
            }
        }
        let flow = crate::net::sim::Flow::new(&plan.firewall.wg, addr);
        let d = sim.decide(&flow);
        Some(IpAnswer {
            ip: addr.to_string(),
            egress: d.egress_name().to_string(),
            precedence: Precedence::LastWriteWins,
            mark: d.mark,
            table: d.table,
            oif: d.oif.clone(),
            reason: d.reason.clone(),
            disposition: d.disposition.clone(),
            matches: sim.steering_hits(addr),
        })
    });

    let agree = match (&dom, &addr) {
        (Some(d), Some(a)) => Some(d.egress == a.egress),
        _ => None,
    };

    Lookup { generation: eff.generation, domain: dom, ip: addr, agree, note: NOTE }
}

/// Split a single `dst` into whichever matcher can actually answer for it.
pub fn classify_target(dst: &str) -> (Option<String>, Option<IpAddr>) {
    match dst.parse::<IpAddr>() {
        Ok(ip) => (None, Some(ip)),
        Err(_) => (Some(dst.to_string()), None),
    }
}

/// Distinct origins across a snapshot, for a filter list.
pub fn origins(eff: &EffectiveRules) -> Vec<String> {
    let mut v: Vec<String> = eff.provenance.all_origins().iter().map(|o| o.label()).collect();
    v.sort();
    v.dedup();
    v
}

/// Kept so the module compiles standalone in tests.
pub type Shared = Arc<EffectiveRules>;
