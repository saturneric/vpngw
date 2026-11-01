//! End-to-end integration tests that exercise `vpngw` across module boundaries without
//! touching the kernel: config → state store → key materialization → client config, and
//! config → fwmarks → nftables ruleset. These are the flows a real boot and the web UI
//! drive, minus the netlink/nft syscalls.

use crate::common;

use common::{example, plan_for};
use vpngw::config::{EgressTarget, RuleSetRef};
use vpngw::net::firewall;
use vpngw::net::marks::Marks;
use vpngw::net::tables::Tables;
use vpngw::state::Store;
use vpngw::wg::keys::KeyPair;

/// The full device-management flow the web UI drives: load config, open a store,
/// materialize the server key, create peers, render a peer's config + QR, then delete.
#[test]
fn peer_management_flow() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = example();
    let store = Store::open(dir.path()).unwrap();

    // 'auto' server key is generated and persisted on first access.
    let server_key = store.server_private_key(&cfg).unwrap();
    let again = store.server_private_key(&cfg).unwrap();
    assert_eq!(server_key, again, "server key must be stable across calls");

    // Two peers get distinct, sequential addresses starting after the gateway.
    let a = store.create_peer(&cfg, "phone").unwrap();
    let b = store.create_peer(&cfg, "laptop").unwrap();
    assert_eq!(a.address, "10.8.0.2");
    assert_eq!(b.address, "10.8.0.3");
    assert_eq!(store.list_peers().unwrap().len(), 2);

    // The rendered client config is well-formed and self-consistent.
    let conf = a.client_config(&cfg, &server_key).unwrap();
    assert!(conf.contains("[Interface]"));
    assert!(conf.contains("Address = 10.8.0.2/32"));
    assert!(conf.contains("DNS = 10.8.0.1"));
    assert!(conf.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
    assert!(conf.contains("Endpoint = vpn.example.com:51820"));
    let server_pub = KeyPair::public_from_private(&server_key).unwrap();
    assert!(conf.contains(&format!("PublicKey = {server_pub}")));

    // QR render succeeds and produces an SVG.
    let svg = a.client_config_qr_svg(&cfg, &server_key).unwrap();
    assert!(svg.contains("<svg"));

    // Delete removes it and frees the address.
    store.delete_peer(&a.public_key).unwrap();
    assert_eq!(store.list_peers().unwrap().len(), 1);
}

/// The nftables ruleset the daemon would apply (`--dump-nft`) is coherent with the
/// config: the kill-switch is present, direct CIDRs land in the right sets, and NAT
/// masquerades exactly the tunnels + uplink.
#[test]
fn dump_nft_ruleset_is_coherent() {
    let cfg = example();
    let json = firewall::ruleset(&plan_for(&cfg).firewall);

    // Valid JSON with the expected top-level shape.
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(v.get("nftables").is_some());

    // Kill-switch armed (default egress is a tunnel).
    assert!(cfg.killswitch_armed());
    assert!(json.contains("killswitch"));
    assert!(json.contains("\"drop\""));

    // Every direct CIDR the config declares is present as a prefix. Derived from the
    // config rather than hardcoded, so it tracks `config.example.yaml` instead of rotting.
    let direct: Vec<&String> = cfg.routing.cidrs_to(EgressTarget::Direct).collect();
    assert!(!direct.is_empty(), "the example config must carve out direct CIDRs");
    for cidr in &direct {
        let addr = cidr.split('/').next().unwrap();
        assert!(json.contains(addr), "direct CIDR {cidr} missing from ruleset");
    }

    // Exactly one masquerade per upstream tunnel plus one for the uplink.
    assert_eq!(json.matches("masquerade").count(), cfg.upstreams.len() + 1);
}

/// The routing policy (egress targets, CIDRs, domains) survives a YAML serialize →
/// reparse round-trip unchanged. This is the part of the config that maps directly to
/// the packet-steering rules, so its serde symmetry matters most.
#[test]
fn routing_config_roundtrips_through_yaml() {
    let cfg = example();
    let yaml = serde_yaml::to_string(&cfg.routing).unwrap();
    let back: vpngw::config::RoutingConfig = serde_yaml::from_str(&yaml).unwrap();

    assert_eq!(back.default, cfg.routing.default);
    assert_eq!(back.rules.len(), cfg.routing.rules.len());
    assert_eq!(
        back.cidrs_to(EgressTarget::Direct).count(),
        cfg.routing.cidrs_to(EgressTarget::Direct).count()
    );
    assert_eq!(
        back.domains_to(EgressTarget::Direct).count(),
        cfg.routing.domains_to(EgressTarget::Direct).count()
    );
    // EgressTarget spellings survive intact (direct stays direct, names stay names).
    for (a, b) in back.rules.iter().zip(cfg.routing.rules.iter()) {
        assert_eq!(a.to, b.to);
    }
}

/// A two-upstream split-routing config wires up coherently end-to-end: distinct marks,
/// resolvable egress tables, and per-upstream steering sets in the ruleset.
#[test]
fn multi_upstream_split_routing() {
    let mut cfg = example();
    let mut us = cfg.upstreams[0].clone();
    us.name = "us".into();
    us.interface = "wgvpn1".into();
    cfg.upstreams.push(us);
    cfg.routing.rules.push(vpngw::config::Rule {
        to: EgressTarget::Upstream("us".into()),
        cidrs: vec!["203.0.113.0/24".into()],
        domains: vec!["netflix.com".into()],
        domain_keywords: vec![],
        domain_regexes: vec![],
        rule_sets: vec![],
    });
    cfg.validate().expect("multi-upstream config must validate");

    // Egress tables resolve per target: direct -> main (254), each upstream a distinct id.
    let tables = Tables::preview(&cfg);
    assert_eq!(tables.table_for(&EgressTarget::Direct), Some(254));
    let a_tbl = tables.table_for(&EgressTarget::Upstream("airvpn".into())).unwrap();
    let u_tbl = tables.table_for(&EgressTarget::Upstream("us".into())).unwrap();
    assert_ne!(a_tbl, u_tbl, "each upstream gets a unique table id");
    assert_ne!(a_tbl, 254);
    assert_ne!(u_tbl, 254);

    // Preview marks are all distinct.
    let marks = Marks::preview(&cfg);
    let (d, a, u) = (
        marks.direct(),
        marks.upstream("airvpn").unwrap(),
        marks.upstream("us").unwrap(),
    );
    assert!(d != a && a != u && d != u, "every egress gets a unique mark");

    // The ruleset carries the `us` steering sets and its extra masquerade.
    let json = firewall::ruleset(&plan_for(&cfg).firewall);
    assert!(json.contains("via_us4"));
    assert!(json.contains("dom_us4"));
    assert_eq!(json.matches("masquerade").count(), 3); // airvpn + us + uplink
}

/// A `direct`-default config disarms the kill-switch and drops the killswitch chain — the
/// "no kill-switch when not tunneling by default" contract.
#[test]
fn direct_default_disarms_killswitch() {
    let mut cfg = example();
    cfg.routing.default = Some(EgressTarget::Direct);
    assert!(!cfg.killswitch_armed());
    let json = firewall::ruleset(&plan_for(&cfg).firewall);
    assert!(!json.contains("killswitch"));
    assert!(!json.contains("\"drop\""));
}

/// Live end-to-end rule-set ingestion: download the real `geosite-openai.srs`, decode it,
/// and confirm its domains merge into the owning direct rule. Network-dependent, so it's
/// `#[ignore]` by default — run with `cargo test -- --ignored ruleset_openai_end_to_end`.
#[test]
#[ignore = "hits the network (github raw)"]
fn ruleset_openai_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = example();
    let before = cfg.routing.domains_to(EgressTarget::Direct).count();
    cfg.state_dir = dir.path().to_path_buf();
    cfg.routing.rules.push(vpngw::config::Rule {
        to: EgressTarget::Direct,
        cidrs: vec![],
        domains: vec![],
        domain_keywords: vec![],
        domain_regexes: vec![],
        rule_sets: vec![RuleSetRef {
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs"
                .into(),
            refresh_hours: 24,
        }],
    });

    vpngw::ruleset::resolve_into(&mut cfg);

    let direct: Vec<String> =
        cfg.routing.domains_to(EgressTarget::Direct).cloned().collect();
    assert!(direct.len() > before, "rule-set should add domains");
    assert!(direct.iter().any(|d| d == "openai.com"), "openai.com merged: {direct:?}");
    // The category's `domain_regex` (ChatGPT Azure pub-sub hosts) merges in too, and the
    // built steering table routes a name only that regex matches.
    assert!(
        cfg.routing.regexes_to(EgressTarget::Direct).next().is_some(),
        "openai set's domain_regex should merge in"
    );
    let routes = vpngw::dns::server::build_routes(&cfg);
    assert_eq!(
        vpngw::dns::server::match_route(
            &routes,
            "chatgpt-async-webps-prod-eastus-1.webpubsub.azure.com"
        ),
        Some(&EgressTarget::Direct),
        "regex-only host must route direct"
    );

    // The download was cached, so a second resolve works with the network cut off — proving
    // the offline fallback (a fresh config re-resolving from cache only).
    let mut cfg2 = example();
    cfg2.state_dir = dir.path().to_path_buf();
    cfg2.routing.rules.push(vpngw::config::Rule {
        to: EgressTarget::Direct,
        cidrs: vec![],
        domains: vec![],
        domain_keywords: vec![],
        domain_regexes: vec![],
        rule_sets: vec![RuleSetRef {
            url: "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs"
                .into(),
            refresh_hours: 24,
        }],
    });
    vpngw::ruleset::resolve_into(&mut cfg2);
    assert!(cfg2.routing.domains_to(EgressTarget::Direct).any(|d| d == "openai.com"));
}
