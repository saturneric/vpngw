//! Changing the configuration through the API, and the controller converging on it.
//!
//! Two properties matter here and they pull in opposite directions. A configuration must be
//! editable at runtime — otherwise every routing change is a restart. And a configuration must
//! never be *damaged* by being edited: the secrets are redacted on the way out and read back as
//! literal keys, so the naive round trip replaces the server's private key with the six-character
//! string `<redacted>` and the gateway fails every handshake after the next restart.

use crate::common;

use std::sync::Arc;

use vpngw::api::config::{self, ApplyCtx};
use vpngw::config::{Config, ConfigHandle};
use vpngw::controller::{self, Handle};
use vpngw::net::effective::{EffectiveRules, RulesHandle};
use vpngw::net::plan::PolicyPlan;
use vpngw::state::Store;
use vpngw::verify::harness::fake_kernel::{FakeKernel, InitialState};

/// The configuration as it exists on disk: real key material, which `serde_yaml::to_string`
/// cannot produce because `Key` and `Secret` redact themselves.
fn disk_config(cfg: &Config) -> String {
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(&serde_yaml::to_string(cfg).unwrap()).unwrap();
    doc["server"]["wg"]["private_key"] = "cHJpdmF0ZUtleVNlbnRpbmVsMDAwMDAwMDAwMDAwMDA=".into();
    if let Some(list) = doc["upstreams"].as_sequence_mut() {
        for up in list.iter_mut() {
            up["private_key"] = "dXBzdHJlYW1LZXkwMDAwMDAwMDAwMDAwMDAwMDAwMDA=".into();
            up["preshared_key"] = serde_yaml::Value::Null;
        }
    }
    serde_yaml::to_string(&doc).unwrap()
}

struct Env {
    dir: tempfile::TempDir,
    path: std::path::PathBuf,
    base: ConfigHandle,
    rules: RulesHandle,
    store: Arc<tokio::sync::Mutex<Store>>,
    ctrl: Option<Handle>,
    plan: PolicyPlan,
}

async fn env(with_controller: bool) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = common::example();
    cfg.state_dir = dir.path().to_path_buf();
    // Pinned to the uplink the seeded plan below is built with. Left to detection, the apply path
    // reads this machine's /proc/net/route, and a host whose default route is not on `eth0`
    // compiles a different plan from a domain-only edit and waits on a convergence.
    cfg.routing.uplink = Some("eth0".into());
    let cfg = Arc::new(cfg);

    // Write the file first, then parse the running configuration back *out of it*. In
    // production those are the same document; a test where they differ would quietly pass edits
    // the real daemon would reject, and fail ones it would accept.
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, disk_config(&cfg)).unwrap();
    let cfg = Arc::new(Config::load(&path).expect("the written config loads"));

    let store = Store::open(&cfg.state_dir).unwrap();
    let plan = PolicyPlan::from_config(
        &cfg,
        "eth0",
        &vpngw::net::marks::Marks::preview(&cfg),
        &vpngw::net::tables::Tables::preview(&cfg),
        "cHJpdmF0ZUtleVNlbnRpbmVsMDAwMDAwMDAwMDAwMDA=",
        &[],
        1,
    )
    .expect("plan builds");

    // Persist the marks and tables the preview handed out, so the apply path's `resolve` adopts
    // them instead of allocating new ones — the same thing a real boot would have left behind.
    for (name, mark) in [("direct", 0x1000_0000u32)]
        .into_iter()
        .chain(cfg.upstreams.iter().enumerate().map(|(i, u)| {
            (u.name.as_str(), 0x1000_0001 + i as u32)
        }))
    {
        store.set_fwmark(name, mark).unwrap();
    }
    for (i, u) in cfg.upstreams.iter().enumerate() {
        store.set_table(&u.name, 0x2000_0000 + i as u32).unwrap();
    }

    // The marks and table ids the daemon would have resolved at startup, adopted from the store
    // rather than allocated afresh — exactly what a second boot over this state dir does.
    let marks = vpngw::net::marks::Marks::resolve(&cfg, &store).await.expect("marks resolve");
    let tables = vpngw::net::tables::Tables::resolve(&cfg, &store).await.expect("tables resolve");
    let store = Arc::new(tokio::sync::Mutex::new(store));

    let ctrl = if with_controller {
        let kernel = Arc::new(FakeKernel::new(&plan, InitialState::Converged));
        // The daemon's own builder, not a stand-in: every test builder in this tree is a
        // closure over a pre-made plan, which is why nothing caught the store-reading one
        // panicking the moment a peer was added to a live gateway.
        let build =
            vpngw::net::desired::builder(cfg.clone(), "eth0".into(), marks, tables, store.clone());
        Some(controller::start(kernel, plan.clone(), build).await.expect("controller starts"))
    } else {
        None
    };

    Env {
        rules: RulesHandle::new(EffectiveRules {
            generation: 1,
            config: cfg.clone(),
            plan: Some(Arc::new(plan.clone())),
            routes: Arc::new(vpngw::dns::build_routes(&cfg)),
            provenance: Arc::new(Default::default()),
        }),
        base: ConfigHandle::new(cfg),
        store,
        ctrl,
        plan,
        path,
        dir,
    }
}

impl Env {
    fn ctx(&self, commit: bool) -> ApplyCtx<'_> {
        ApplyCtx {
            path: &self.path,
            base: &self.base,
            rules: &self.rules,
            store: &self.store,
            ctrl: self.ctrl.as_ref(),
            commit,
        }
    }

    /// What a client is shown: the current configuration, redacted.
    fn shown(&self) -> String {
        serde_yaml::to_string(&*self.base.current()).unwrap()
    }
}

/// The whole point: an edit is applied, and the gateway converges on it without a restart.
///
/// The edit is a CIDR rather than a domain, deliberately. CIDRs are compiled into the nftables
/// steering sets and so change the plan; domains steer at the resolver and do not (see below).
#[tokio::test]
async fn an_applied_change_becomes_a_new_generation_the_controller_converges_on() {
    let env = env(true).await;
    let ctrl = env.ctrl.as_ref().expect("controller");
    let before = ctrl.status().desired_generation;

    let mut doc: serde_yaml::Value = serde_yaml::from_str(&env.shown()).unwrap();
    doc["routing"]["rules"][0]["cidrs"]
        .as_sequence_mut()
        .expect("cidrs")
        .push("198.51.100.0/24".into());

    let out = config::apply(env.ctx(true), &serde_yaml::to_string(&doc).unwrap())
        .await
        .expect("applies");

    assert!(out.applied, "{out:?}");
    assert_eq!(out.generation, Some(before + 1), "a change is a new generation");
    assert_eq!(out.converged, Some(true), "and the controller reaches it: {}", out.detail);
    assert!(out.restart_required.is_empty(), "routing is the controller's job to adopt");

    // The published view moved with it, so the Rules tab shows what was just added rather than
    // the generation it replaced.
    let eff = env.rules.current();
    assert_eq!(eff.generation, before + 1);
    assert!(eff.config.routing.rules[0].cidrs.iter().any(|c| c == "198.51.100.0/24"));
}

/// Not every configuration change is a kernel change.
///
/// Domains steer at the resolver: they rebuild the DNS table and never enter the plan, so the
/// controller sees an identical desired state and correctly does nothing. Waiting for a
/// generation it will never adopt would report a timeout for a change that took effect at once.
#[tokio::test]
async fn a_resolver_only_change_does_not_wait_for_a_reconciliation() {
    let env = env(true).await;

    let mut doc: serde_yaml::Value = serde_yaml::from_str(&env.shown()).unwrap();
    doc["routing"]["rules"][0]["domains"]
        .as_sequence_mut()
        .expect("domains")
        .push("added.example".into());

    let started = std::time::Instant::now();
    let out = config::apply(env.ctx(true), &serde_yaml::to_string(&doc).unwrap())
        .await
        .expect("applies");

    assert!(out.applied, "{out:?}");
    assert_eq!(out.converged, None, "there was nothing for the kernel to converge on");
    assert!(out.detail.contains("resolver steering"), "{}", out.detail);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "and it must not have waited out the convergence deadline"
    );

    // It still took effect: the steering table published with it carries the new name.
    let eff = env.rules.current();
    assert!(eff.config.routing.rules[0].domains.iter().any(|d| d == "added.example"));
}

/// The hazard the design turns on. A document that has been out to a client and back carries the
/// redaction sentinel where the keys were; writing it verbatim would break every handshake.
#[tokio::test]
async fn an_unedited_round_trip_leaves_the_keys_on_disk_intact() {
    let env = env(true).await;
    let before = std::fs::read_to_string(&env.path).unwrap();
    assert!(before.contains("cHJpdmF0ZUtleVNlbnRpbmVs"), "the file starts with a real key");

    let shown = env.shown();
    assert!(shown.contains("<redacted>"), "and the client is shown the sentinel");

    config::apply(env.ctx(true), &shown).await.expect("applies");

    let after = std::fs::read_to_string(&env.path).unwrap();
    assert!(!after.contains("<redacted>"), "no sentinel may reach the file: {after}");
    assert!(after.contains("cHJpdmF0ZUtleVNlbnRpbmVs"), "the server key survived");
    assert!(after.contains("dXBzdHJlYW1LZXk"), "so did the upstream's");
    Config::load(&env.path).expect("and the result still loads");
}

/// A configuration that cannot compile into a plan must never reach the file, because the next
/// start reads that file — a daemon that refuses to boot is worse than a change that was refused.
#[tokio::test]
async fn a_config_that_does_not_compile_is_never_written() {
    let env = env(true).await;
    let before = std::fs::read_to_string(&env.path).unwrap();

    let mut doc: serde_yaml::Value = serde_yaml::from_str(&env.shown()).unwrap();
    // A range with no room for the gateway address: parses, fails validation.
    doc["server"]["wg"]["address"] = "10.8.0.1".into();

    let err = config::apply(env.ctx(true), &serde_yaml::to_string(&doc).unwrap())
        .await
        .expect_err("must refuse");
    assert!(!format!("{err:#}").is_empty());
    assert_eq!(std::fs::read_to_string(&env.path).unwrap(), before, "the file is untouched");
}

/// A dry run checks everything — including that a plan compiles — and writes nothing.
#[tokio::test]
async fn validating_compiles_a_plan_but_changes_nothing() {
    let env = env(true).await;
    let before = std::fs::read_to_string(&env.path).unwrap();
    let generation = env.ctrl.as_ref().unwrap().status().desired_generation;

    let out = config::apply(env.ctx(false), &env.shown()).await.expect("validates");
    assert!(out.ok && !out.applied, "{out:?}");
    assert_eq!(out.generation, Some(generation + 1), "it compiled the plan it would have used");
    assert_eq!(std::fs::read_to_string(&env.path).unwrap(), before);
    assert_eq!(
        env.ctrl.as_ref().unwrap().status().desired_generation,
        generation,
        "and the controller was never told about it"
    );
}

/// Adding an upstream must work. The rule-set refresh path uses `from_store`, which fails
/// outright for an upstream with no persisted mark; the apply path allocates instead.
#[tokio::test]
async fn adding_an_upstream_allocates_its_mark_rather_than_failing() {
    let env = env(true).await;
    let mut doc: serde_yaml::Value = serde_yaml::from_str(&env.shown()).unwrap();
    let mut added = doc["upstreams"][0].clone();
    added["name"] = "second".into();
    added["interface"] = "wgvpn1".into();
    // A new upstream has no stored secret to keep, so it must carry its own.
    added["private_key"] = "c2Vjb25kVXBzdHJlYW1LZXkwMDAwMDAwMDAwMDAwMDA=".into();
    added["preshared_key"] = serde_yaml::Value::Null;
    doc["upstreams"].as_sequence_mut().unwrap().push(added);

    let out = config::apply(env.ctx(true), &serde_yaml::to_string(&doc).unwrap())
        .await
        .expect("applies");
    assert!(out.applied, "{out:?}");

    let store = env.store.lock().await;
    assert!(store.get_fwmark("second").unwrap().is_some(), "a mark was allocated and persisted");
    assert!(store.get_table("second").unwrap().is_some(), "and a routing table");
}

/// Changes the running process cannot adopt are reported, not silently claimed as done.
#[tokio::test]
async fn a_restart_only_change_is_written_and_reported() {
    let env = env(true).await;
    let mut doc: serde_yaml::Value = serde_yaml::from_str(&env.shown()).unwrap();
    doc["dns"]["port"] = 5354u32.into();

    let out = config::apply(env.ctx(true), &serde_yaml::to_string(&doc).unwrap())
        .await
        .expect("applies");
    assert!(out.applied);
    assert!(out.restart_required.contains(&"dns.port"), "{out:?}");
    assert!(
        out.detail.contains("next start"),
        "and the operator is told why it is not live: {}",
        out.detail
    );
    // Written all the same: it takes effect when the daemon restarts.
    assert!(std::fs::read_to_string(&env.path).unwrap().contains("5354"));
}

/// Without kernel planes there is nothing to converge, and the answer says so rather than
/// claiming success it cannot observe.
#[tokio::test]
async fn without_a_controller_the_change_is_written_and_honestly_described() {
    let env = env(false).await;
    let out = config::apply(env.ctx(true), &env.shown()).await.expect("applies");
    assert!(out.applied);
    assert_eq!(out.converged, None, "nothing to converge");
    assert_eq!(out.generation, None);
    assert!(out.detail.contains("next start"), "{}", out.detail);
    let _ = &env.dir;
    let _ = &env.plan;
}

/// Adding a device must not kill the controller.
///
/// `Event::PeersChanged` is sent from exactly one place in the daemon — `api::resync`, after the
/// store row is committed — and the controller answers it by calling the plan builder. The
/// daemon's builder reads the store behind a `tokio::sync::Mutex`, so calling it inline on a
/// runtime worker panicked the event loop on the first peer ever added to a live gateway: the
/// data plane stayed up, nothing reconciled again for the life of the process, and `/api/health`
/// went on serving the last status the dead task had published.
///
/// So this asserts both halves: the generation advances and converges, and the controller is
/// still there afterwards to say so.
///
/// Multi-threaded on purpose, because that is the runtime the daemon has and the two runtimes
/// fail differently: on a multi-thread worker the builder's `blocking_lock` panics, exactly as
/// the gateway did; on the single-threaded runtime `#[tokio::test]` gives by default it simply
/// blocks the only thread there is, and this test hangs forever instead of failing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn adding_a_peer_rebuilds_the_plan_without_killing_the_controller() {
    let env = env(true).await;
    let ctrl = env.ctrl.as_ref().expect("controller");
    let before = ctrl.status().desired_generation;

    // The store row first, exactly as the API commits it before notifying.
    let created = {
        let store = env.store.lock().await;
        store.create_peer(&env.base.current(), "laptop").expect("peer created")
    };
    ctrl.notify(controller::Event::PeersChanged);

    assert!(
        ctrl.wait_converged(before + 1, std::time::Duration::from_secs(5)).await,
        "the peer should reach the kernel: {:?}",
        ctrl.status()
    );
    assert_ne!(
        ctrl.status().phase,
        vpngw::controller::state::Phase::Stopped,
        "the controller is still running"
    );
    assert!(!created.public_key.is_empty());
}
