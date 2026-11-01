//! The compiled-rules view, and the one property that matters about it: it must agree with the
//! matchers the daemon actually routes with.
//!
//! Operators will treat this tab as authoritative — it is the thing you check when a destination
//! goes the wrong way — so a second implementation that quietly disagrees with production would
//! be worse than no view at all.

use std::net::IpAddr;
use std::sync::Arc;

use vpngw::api::rules::{self, Precedence, Query};
use vpngw::config::{Config, EgressTarget, Rule};
use vpngw::dns::server::{build_routes, match_route};
use vpngw::dns::steer::SteerRegistry;
use vpngw::net::effective::EffectiveRules;
use vpngw::net::plan::PolicyPlan;
use vpngw::ruleset::provenance::Provenance;

const BASE: &str = "\
server:
  wg:
    interface: wg0
    address: 10.8.0.0/24
    listen_port: 51820
    private_key: auto
    public_endpoint: vpn.example
upstreams:
  - name: vpna
    interface: wgvpn0
    private_key: { literal: \"aFakeKeyaFakeKeyaFakeKeyaFakeKeyaFakeKeyaA=\" }
    peer_public_key: \"bFakeKeybFakeKeybFakeKeybFakeKeybFakeKeybB=\"
    endpoint: \"a.example:51820\"
    address: 10.16.1.1/32
routing:
  default: vpna
dns:
  upstreams: [\"https://1.1.1.1/dns-query\"]
";

fn config(rules: Vec<Rule>) -> Arc<Config> {
    let mut cfg: Config = serde_yaml::from_str(BASE).expect("config parses");
    cfg.routing.rules = rules;
    Arc::new(cfg)
}

fn direct(cidrs: &[&str], domains: &[&str]) -> Rule {
    Rule {
        to: EgressTarget::Direct,
        cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
        domains: domains.iter().map(|s| s.to_string()).collect(),
        domain_keywords: vec![],
        domain_regexes: vec![],
        rule_sets: vec![],
    }
}

fn via(name: &str, cidrs: &[&str], domains: &[&str]) -> Rule {
    Rule {
        to: EgressTarget::Upstream(name.into()),
        cidrs: cidrs.iter().map(|s| s.to_string()).collect(),
        domains: domains.iter().map(|s| s.to_string()).collect(),
        domain_keywords: vec![],
        domain_regexes: vec![],
        rule_sets: vec![],
    }
}

fn effective(cfg: Arc<Config>) -> EffectiveRules {
    let plan = PolicyPlan::from_config(
        &cfg,
        "eth0",
        &vpngw::net::marks::Marks::preview(&cfg),
        &vpngw::net::tables::Tables::preview(&cfg),
        "PREVIEW",
        &[],
        1,
    )
    .expect("plan builds");
    EffectiveRules {
        generation: 1,
        routes: Arc::new(build_routes(&cfg)),
        provenance: Arc::new(Provenance::with_rules(cfg.routing.rules.len())),
        plan: Some(Arc::new(plan)),
        config: cfg,
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

// --- the listing --------------------------------------------------------------

#[test]
fn every_matcher_appears_once_and_paginates() {
    let cfg = config(vec![
        direct(&["10.0.0.0/8", "192.168.0.0/16"], &["bank.example"]),
        via("vpna", &["203.0.113.0/24"], &["stream.example"]),
    ]);
    let eff = effective(cfg);

    let all = rules::page(&eff, 0, &Query { limit: 100, ..Query::default() });
    assert_eq!(all.total, 5, "2+1 direct and 1+1 via");
    assert_eq!(all.matched, 5);
    assert_eq!(all.rules.len(), 5);

    // Paging covers the set exactly once, with no overlap and nothing dropped.
    let mut seen: Vec<String> = Vec::new();
    for offset in (0..all.total).step_by(2) {
        let p = rules::page(&eff, 0, &Query { offset, limit: 2, ..Query::default() });
        assert!(p.rules.len() <= 2);
        seen.extend(p.rules.iter().map(|r| r.id.clone()));
    }
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), all.total, "paging is a partition, not a sample: {seen:?}");
}

#[test]
fn filters_narrow_the_listing_server_side() {
    let cfg = config(vec![
        direct(&["10.0.0.0/8"], &["bank.example"]),
        via("vpna", &[], &["stream.example"]),
    ]);
    let eff = effective(cfg);

    let q = |f: Query| rules::page(&eff, 0, &f).matched;
    assert_eq!(q(Query { q: Some("bank".into()), limit: 100, ..Query::default() }), 1);
    assert_eq!(q(Query { action: Some("direct".into()), limit: 100, ..Query::default() }), 2);
    assert_eq!(q(Query { upstream: Some("vpna".into()), limit: 100, ..Query::default() }), 1);
    assert_eq!(q(Query { kind: Some("cidr".into()), limit: 100, ..Query::default() }), 1);
    // A filter that matches nothing narrows to nothing rather than falling back to everything.
    assert_eq!(q(Query { q: Some("nothing".into()), limit: 100, ..Query::default() }), 0);
}

/// The two layers really do evaluate differently, and the listing says which applies to what.
/// Reporting a single invented `priority` would misdescribe both.
#[test]
fn each_matcher_carries_the_precedence_its_layer_actually_uses() {
    let cfg = config(vec![direct(&["10.0.0.0/8"], &["bank.example"])]);
    let eff = effective(cfg);
    let page = rules::page(&eff, 0, &Query { limit: 100, ..Query::default() });
    for e in &page.rules {
        let want = match e.kind {
            vpngw::ruleset::provenance::MatcherKind::Cidr => Precedence::LastWriteWins,
            _ => Precedence::MostSpecificWins,
        };
        assert_eq!(e.precedence, want, "{:?} {}", e.kind, e.r#match);
    }
}

// --- lookup agrees with production -------------------------------------------

/// The headline property. For every representative destination the API's answer must be the one
/// the daemon's own matcher gives.
#[test]
fn a_domain_lookup_matches_the_production_matcher() {
    let cfg = config(vec![
        direct(&[], &["bank.example", "campus.example"]),
        via("vpna", &[], &["stream.example"]),
    ]);
    let routes = build_routes(&cfg);
    let eff = effective(cfg.clone());
    let steer = SteerRegistry::new();

    for name in [
        "bank.example",
        "sub.bank.example",
        "campus.example",
        "stream.example",
        "unmatched.example",
        "notbank.example",
    ] {
        let answer = rules::lookup(&eff, Some(name), None, &steer);
        let got = answer.domain.expect("a name gets a domain answer").egress;
        let want = match_route(&routes, name)
            .map(|t| t.as_str().to_string())
            .unwrap_or_else(|| cfg.default_egress().as_str().to_string());
        assert_eq!(got, want, "{name}: the API and the resolver must agree");
    }
}

/// Likewise at the packet layer, against the simulator that backs `--explain-route`.
#[test]
fn an_ip_lookup_matches_the_production_simulator() {
    let cfg = config(vec![
        direct(&["10.0.0.0/8", "192.168.1.0/24"], &[]),
        via("vpna", &["203.0.113.0/24"], &[]),
    ]);
    let eff = effective(cfg.clone());
    let plan = eff.plan.clone().expect("plan");
    let steer = SteerRegistry::new();

    for addr in ["10.1.2.3", "192.168.1.7", "203.0.113.9", "8.8.8.8"] {
        let answer = rules::lookup(&eff, None, Some(ip(addr)), &steer);
        let got = answer.ip.expect("an address gets an ip answer");

        let sim = vpngw::net::sim::Simulator::new((*plan).clone());
        let want = sim.decide(&vpngw::net::sim::Flow::new(&plan.firewall.wg, ip(addr)));
        assert_eq!(got.egress, want.egress_name(), "{addr}");
        assert_eq!(got.mark, want.mark, "{addr}");
        assert_eq!(got.table, want.table, "{addr}");
    }
}

/// Membership, not longest prefix. An address in two carve-outs is decided by the *last* set to
/// fire, which is how direct beats an upstream — not by which prefix is narrower.
#[test]
fn overlapping_prefixes_are_decided_by_evaluation_order() {
    let cfg = config(vec![
        // The upstream's range is narrower, and loses anyway: direct is written last.
        direct(&["10.0.0.0/8"], &[]),
        via("vpna", &["10.1.2.0/24"], &[]),
    ]);
    let eff = effective(cfg);
    let answer = rules::lookup(&eff, None, Some(ip("10.1.2.3")), &SteerRegistry::new());
    let got = answer.ip.expect("ip answer");

    assert_eq!(got.egress, "direct", "the last write wins, not the longest prefix");
    assert!(got.matches.len() >= 2, "both containing sets are shown: {:?}", got.matches);
    let last = got.matches.last().expect("a winner");
    assert_eq!(last.target, EgressTarget::Direct, "and the winner is the last one listed");
}

/// The interesting question, and the only form in which it can honestly be asked: a name and an
/// address together. One `dst` cannot answer it — an address has nothing to say to the domain
/// table and a name has nothing to say to the packet layer.
#[test]
fn a_domain_and_an_ip_can_be_compared_and_can_disagree() {
    let cfg = config(vec![
        // The name says direct; the address it resolves to is in the upstream's range.
        direct(&[], &["bank.example"]),
        via("vpna", &["203.0.113.0/24"], &[]),
    ]);
    let eff = effective(cfg);
    let steer = SteerRegistry::new();

    let both = rules::lookup(&eff, Some("bank.example"), Some(ip("203.0.113.5")), &steer);
    assert_eq!(both.domain.as_ref().expect("domain").egress, "direct");
    assert_eq!(both.ip.as_ref().expect("ip").egress, "vpna");
    assert_eq!(both.agree, Some(false), "and the disagreement is reported, not hidden");

    // With one input there is nothing to compare, and claiming agreement would be inventing a
    // second opinion.
    let one = rules::lookup(&eff, Some("bank.example"), None, &steer);
    assert_eq!(one.agree, None);
    assert!(one.ip.is_none());
}

/// Once the resolver has steered a name, the packet-layer answer must reflect it — otherwise the
/// view would contradict what the gateway does with the very next connection.
#[test]
fn a_lookup_accounts_for_what_the_resolver_has_already_steered() {
    let cfg = config(vec![direct(&[], &["bank.example"])]);
    let eff = effective(cfg);
    let steer = SteerRegistry::new();

    let before = rules::lookup(&eff, None, Some(ip("198.51.100.7")), &steer);
    assert_eq!(before.ip.expect("ip").egress, "vpna", "unmatched takes the default egress");

    steer.record(
        "bank.example",
        &EgressTarget::Direct,
        &[ip("198.51.100.7")],
        std::time::Duration::from_secs(600),
    );
    let after = rules::lookup(&eff, None, Some(ip("198.51.100.7")), &steer);
    // Serialized as the API serves it: the reason for a steered address carries the set's name,
    // and that variant is the one serde could not encode under an internal tag.
    let json = serde_json::to_value(&after).expect("a steered lookup must serialize");
    assert_eq!(json["ip"]["reason"]["reason"], "dynamic_set");
    assert_eq!(json["ip"]["reason"]["detail"], "ddns4");
    assert_eq!(
        after.ip.expect("ip").egress,
        "direct",
        "the resolver's live steering decides where the next packet goes"
    );
}

/// `--no-kernel` builds no plan, so there are no marks or table ids. The view must say nothing
/// rather than answer with preview placeholders that look like real allocations.
#[test]
fn without_a_plan_an_ip_lookup_declines_rather_than_inventing_one() {
    let cfg = config(vec![direct(&["10.0.0.0/8"], &["bank.example"])]);
    let eff = EffectiveRules {
        generation: 0,
        routes: Arc::new(build_routes(&cfg)),
        provenance: Arc::new(Provenance::with_rules(cfg.routing.rules.len())),
        plan: None,
        config: cfg,
    };
    let answer = rules::lookup(&eff, Some("bank.example"), Some(ip("10.1.1.1")), &SteerRegistry::new());
    assert!(answer.domain.is_some(), "the domain table exists without a kernel");
    assert!(answer.ip.is_none(), "the packet layer does not");
    assert_eq!(answer.agree, None);
}

/// A domain answer names the list each match came from, so "why does this go there?" can point
/// at a rule-set rather than only at an egress.
#[test]
fn a_domain_lookup_names_where_each_match_came_from() {
    use vpngw::ruleset::provenance::{MatcherKind, Origin};
    let cfg = config(vec![
        direct(&[], &["icloud.com"]),
        via("vpna", &[], &["mask.icloud.com"]),
    ]);
    let mut eff = effective(cfg.clone());
    let mut prov = Provenance::with_rules(cfg.routing.rules.len());
    let apple = Origin::RuleSet { url: "https://example.test/geosite-apple.srs".into() };
    prov.rule_mut(0).note(MatcherKind::Domain, "icloud.com", apple.clone());
    prov.rule_mut(1).note(MatcherKind::Domain, "mask.icloud.com", Origin::Config);
    eff.provenance = Arc::new(prov);

    let answer = rules::lookup(&eff, Some("mask.icloud.com"), None, &SteerRegistry::new());
    let d = answer.domain.expect("a domain answer");
    assert_eq!(d.egress, "vpna", "the most specific suffix wins");
    let winner = d.matches.iter().find(|m| m.winner).expect("a winner");
    assert_eq!(winner.r#match, "mask.icloud.com");
    assert_eq!(winner.origin, vec![Origin::Config]);
    let beaten = d.matches.iter().find(|m| !m.winner).expect("the shadowed match");
    assert_eq!(beaten.origin, vec![apple]);
}
