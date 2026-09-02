//! Shared test fixtures.
//!
//! Every test module used to re-declare its own `Config::load("config.example.yaml")`
//! helper — which made the whole suite depend on the current working directory — and the
//! "add a second upstream" builder was written out verbatim in four places. Both live here
//! now, resolved through `CARGO_MANIFEST_DIR` so tests run from anywhere.

#![allow(dead_code)]

pub mod fake_kernel; // each test binary uses a different subset
pub mod matrix;

use std::path::PathBuf;

use vpngw::config::{Config, EgressTarget, Rule};
use vpngw::net::marks::Marks;
use vpngw::net::plan::PolicyPlan;
use vpngw::net::tables::Tables;
use vpngw::net::sim::Simulator;
use vpngw::wg::Peer;

/// Absolute path to a file in the repo root, independent of the test's cwd.
pub fn repo_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel)
}

/// The shipped example config — the single-upstream, VPN-by-default baseline.
pub fn example() -> Config {
    Config::load(&repo_path("config.example.yaml")).expect("example config must load")
}

/// The example config plus a second upstream `us` (interface `wgvpn1`), with a rule
/// steering both a CIDR block and a domain to it. Exercises the multi-egress steering
/// paths: per-upstream `via_*`/`dom_*` sets, distinct marks, and distinct tables.
pub fn two_upstream() -> Config {
    let mut cfg = example();
    let mut us = cfg.upstreams[0].clone();
    us.name = "us".into();
    us.interface = "wgvpn1".into();
    cfg.upstreams.push(us);
    cfg.routing.rules.push(Rule {
        to: EgressTarget::Upstream("us".into()),
        cidrs: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
        domains: vec!["netflix.com".into()],
        domain_keywords: vec![],
        domain_regexes: vec![],
        rule_sets: vec![],
    });
    cfg.validate().expect("two-upstream fixture must validate");
    cfg
}

/// The example config with a `direct` default egress — the "no kill-switch when not
/// tunneling by default" contract.
pub fn direct_default() -> Config {
    let mut cfg = example();
    cfg.routing.default = Some(EgressTarget::Direct);
    cfg.validate().expect("direct-default fixture must validate");
    cfg
}

/// The uplink name every fixture uses.
pub const UPLINK: &str = "eth0";

/// The desired state for a config, with preview marks and table ids.
///
/// Preview values are deterministic placeholders — only the *structure* of the plan matters
/// for anything that doesn't touch a real kernel, and using them keeps the fixtures free of a
/// store.
pub fn plan_for(cfg: &Config) -> PolicyPlan {
    plan_with_peers(cfg, &[])
}

/// As [`plan_for`], with a peer set — for the device half of the plan.
pub fn plan_with_peers(cfg: &Config, peers: &[Peer]) -> PolicyPlan {
    PolicyPlan::from_config(
        cfg,
        UPLINK,
        &Marks::preview(cfg),
        &Tables::preview(cfg),
        "TESTKEY",
        peers,
        1,
    )
    .expect("fixture config must produce a plan")
}

/// One client device, for the device half of a plan.
pub fn peer(pubkey: &str, addr: &str) -> Peer {
    Peer {
        public_key: pubkey.to_string(),
        name: pubkey.to_string(),
        private_key: Some("priv".into()),
        preshared_key: None,
        address: addr.to_string(),
        address6: None,
        enabled: true,
        created_at: 0,
    }
}

/// A simulator over a config's desired state.
pub fn sim_for(cfg: &Config) -> Simulator {
    Simulator::new(plan_for(cfg))
}
