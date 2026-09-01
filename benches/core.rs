//! Benchmarks for `vpngw`'s core control-plane functions.
//!
//! These cover the hot / user-facing paths that run per boot, per peer, and per DNS
//! query: config parsing+validation, nftables ruleset generation, WireGuard key
//! operations, client-config rendering, peer address allocation, and domain-steering
//! suffix matching.
//!
//! Run with `cargo bench`. Each group uses `black_box` on inputs so the optimizer
//! can't fold the work away.

use std::hint::black_box;
use std::net::IpAddr;
use std::path::Path;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

use vpngw::config::{Config, EgressTarget};
use vpngw::dns::server::{build_routes, match_route};
use vpngw::net::firewall;
use vpngw::net::marks::Marks;
use vpngw::state::Store;
use vpngw::wg::keys::{self, KeyPair};
use vpngw::wg::Peer;

const EXAMPLE: &str = "config.example.yaml";

fn load_cfg() -> Config {
    Config::load(Path::new(EXAMPLE)).expect("example config must load")
}

/// Config parse + validate: runs once at boot but exercises all the validation logic.
fn bench_config_load(c: &mut Criterion) {
    let raw = std::fs::read_to_string(EXAMPLE).unwrap();
    let mut g = c.benchmark_group("config");
    g.throughput(Throughput::Bytes(raw.len() as u64));
    g.bench_function("load_and_validate", |b| {
        b.iter(|| Config::load(black_box(Path::new(EXAMPLE))).unwrap())
    });
    g.finish();
}

/// Desired-state derivation: runs on every config load and every rule-set refresh.
fn bench_policy_plan(c: &mut Criterion) {
    let cfg = load_cfg();
    let marks = Marks::preview(&cfg);
    let tables = vpngw::net::tables::Tables::preview(&cfg);
    c.bench_function("policy_plan", |b| {
        b.iter(|| {
            vpngw::net::plan::PolicyPlan::from_config(
                black_box(&cfg),
                black_box("eth0"),
                black_box(&marks),
                black_box(&tables),
                black_box("KEY"),
                black_box(&[]),
                1,
            )
            .unwrap()
        })
    });
}

/// nftables ruleset generation: pure JSON build, re-run on every firewall apply.
fn bench_firewall_ruleset(c: &mut Criterion) {
    let cfg = load_cfg();
    let plan = vpngw::net::plan::PolicyPlan::from_config(
        &cfg,
        "eth0",
        &Marks::preview(&cfg),
        &vpngw::net::tables::Tables::preview(&cfg),
        "KEY",
        &[],
        1,
    )
    .unwrap();
    c.bench_function("firewall_ruleset", |b| {
        b.iter(|| firewall::ruleset(black_box(&plan.firewall)))
    });
}

/// The egress oracle: one decision per `--explain-route` and per flow-matrix case.
fn bench_simulator_decide(c: &mut Criterion) {
    let cfg = load_cfg();
    let sim = vpngw::net::sim::Simulator::preview(&cfg, "eth0").unwrap();
    let flow = vpngw::net::sim::Flow::new("wg0", "1.1.1.1".parse().unwrap());
    c.bench_function("simulator_decide", |b| b.iter(|| sim.decide(black_box(&flow))));
}

/// WireGuard key operations: one keypair + PSK per new peer; pubkey derivation per config render.
fn bench_keys(c: &mut Criterion) {
    let kp = KeyPair::generate();
    let mut g = c.benchmark_group("keys");
    g.bench_function("generate_keypair", |b| b.iter(KeyPair::generate));
    g.bench_function("generate_preshared", |b| b.iter(keys::generate_preshared));
    g.bench_function("public_from_private", |b| {
        b.iter(|| KeyPair::public_from_private(black_box(&kp.private)).unwrap())
    });
    g.finish();
}

/// Client `.conf` rendering: run whenever the UI shows a peer's config or QR.
fn bench_client_config(c: &mut Criterion) {
    let cfg = load_cfg();
    let server_key = KeyPair::generate().private;
    let peer = Peer {
        public_key: "cGlw1Yma2VlcnBleXZWZXJwdWJVycHViZXV5BlrtMDA=".into(),
        name: "bench".into(),
        private_key: Some(KeyPair::generate().private),
        preshared_key: Some(keys::generate_preshared()),
        address: "10.8.0.2".into(),
        address6: Some("fd00:8::2".into()),
        enabled: true,
        created_at: 0,
    };
    c.bench_function("client_config_render", |b| {
        b.iter(|| peer.client_config(black_box(&cfg), black_box(&server_key)).unwrap())
    });
}

/// Peer address allocation scales with the number of already-assigned addresses, since
/// each allocation scans the used set. Measure at a few table sizes.
fn bench_peer_allocation(c: &mut Criterion) {
    let cfg = load_cfg();
    let mut g = c.benchmark_group("peer_allocate");
    for n in [1usize, 32, 200] {
        g.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, &n| {
            b.iter_batched(
                || {
                    // Fresh store with `n` peers already present.
                    let dir = tempfile::tempdir().unwrap();
                    let store = Store::open(dir.path()).unwrap();
                    for _ in 0..n {
                        store.create_peer(&cfg, "seed").unwrap();
                    }
                    (dir, store)
                },
                |(_dir, store)| {
                    black_box(store.create_peer(black_box(&cfg), "next").unwrap());
                },
                criterion::BatchSize::SmallInput,
            )
        });
    }
    g.finish();
}

/// Domain-steering suffix match: runs on every DNS answer for a steered domain. The
/// example config has ~25 direct domains; matching cost grows with the table and with
/// how deep the miss scans.
fn bench_match_route(c: &mut Criterion) {
    let cfg = load_cfg();
    // The exact steering table the DNS handler uses (suffixes/keywords/regexes).
    let routes = build_routes(&cfg);
    // Hit strings drawn from the config's direct domains (first entry, and a subdomain of
    // the last), plus a guaranteed miss.
    let direct: Vec<String> =
        cfg.routing.domains_to(EgressTarget::Direct).map(|d| d.to_ascii_lowercase()).collect();

    let mut g = c.benchmark_group("match_route");
    let hit_first = direct.first().cloned().unwrap_or_default();
    let hit_sub = format!("cdn.assets.{}", direct.last().cloned().unwrap_or_default());
    g.bench_function("hit_first", |b| {
        b.iter(|| match_route(black_box(&routes), black_box(&hit_first)))
    });
    g.bench_function("hit_subdomain_last", |b| {
        b.iter(|| match_route(black_box(&routes), black_box(&hit_sub)))
    });
    g.bench_function("miss", |b| {
        b.iter(|| match_route(black_box(&routes), black_box("no-such-domain.example.net")))
    });
    g.finish();
}

/// The DNS handler feeds resolved IPs into nftables sets. Building those element objects
/// happens per steered answer; here we exercise the serialization-free build path proxy
/// via key decode (representative small hot op).
fn bench_decode_key(c: &mut Criterion) {
    let kp = KeyPair::generate();
    c.bench_function("decode_key", |b| {
        b.iter(|| keys::decode_key(black_box(&kp.private)).unwrap())
    });
    // Keep the IpAddr import meaningful: parse a representative answer IP.
    c.bench_function("parse_ip", |b| {
        b.iter(|| black_box("63.16.14.32").parse::<IpAddr>().unwrap())
    });
}

criterion_group!(
    benches,
    bench_config_load,
    bench_policy_plan,
    bench_firewall_ruleset,
    bench_simulator_decide,
    bench_keys,
    bench_client_config,
    bench_peer_allocation,
    bench_match_route,
    bench_decode_key,
);
criterion_main!(benches);
