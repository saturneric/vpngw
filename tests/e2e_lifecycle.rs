//! The daemon as a process: starting, restarting, and stopping.
//!
//! Every other tier drives the controller in-process. That answers "does reconciliation work",
//! which is not the same question as "does the program work". Three decisions live in
//! `main.rs` and nowhere else:
//!
//! * a **SIGTERM** is a restart or an upgrade, so the kernel data plane stays up and traffic
//!   keeps flowing until the incoming process converges over it;
//! * an **interactive stop** (or `--teardown-on-exit`) means the operator is really going away,
//!   so the data plane comes down — client interface first;
//! * the **second start** has to find the first start's work and leave it alone, rather than
//!   rebuilding a gateway that is already correct.
//!
//! Each of those is a real operational moment, each had never been executed by a test, and the
//! first two differ only in which signal arrived. Needs root, `nft`, `wg` and the WireGuard
//! module, so it is `#[ignore]`d and skips itself when any of those is missing.

#[path = "common/tier.rs"]
mod tier;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tier::{Skip, Tier};
use vpngw::verify::harness::deployment::{self, Keys, PROVIDER_ADDR, PROVIDER_PORT};
use vpngw::verify::harness::topology::{self, sh, NS_GW};
use vpngw_evidence::control::{MutationScope, WriteOp, WriteTarget};
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::reader::LoadedRun;
use vpngw_evidence::report::{Outcome, Status};
use vpngw_evidence::schema::Event;

fn probe() -> Result<(), Skip> {
    let (root, netns, nft) = topology::capabilities();
    if !(root && netns) {
        return Err(Skip::Capability(format!(
            "needs root and namespaces (root={root} netns={netns})"
        )));
    }
    if !nft {
        return Err(Skip::Infra("`nft` is not installed".into()));
    }
    if sh("command -v wg >/dev/null 2>&1").is_err() {
        return Err(Skip::Infra("the `wg` tool is not installed".into()));
    }
    if !deployment::wireguard_available() {
        return Err(Skip::Capability("this kernel cannot create WireGuard interfaces".into()));
    }
    Ok(())
}

/// A gateway namespace with the underlay built and a configuration the daemon can boot from.
struct Env {
    _dir: TempDir,
    config: PathBuf,
}

impl Env {
    /// Build the namespaces, the provider, and a config file pointing at them.
    ///
    /// The keys go in files rather than inline: `Key::File` is the shape a real deployment
    /// uses, and it also keeps key material out of the configuration the daemon copies into
    /// its own evidence bundle.
    fn build() -> Env {
        let dir = TempDir::new().expect("tempdir");
        let keys = Keys::generate();
        let p = dir.path();
        std::fs::write(p.join("server.key"), &keys.server.private).expect("server key");
        std::fs::write(p.join("upstream.key"), &keys.first_target().upstream.private).expect("upstream key");
        std::fs::create_dir_all(p.join("state")).expect("state dir");

        let config = p.join("vpngw.yaml");
        std::fs::write(
            &config,
            format!(
                "state_dir: {state}\n\
                 server:\n\
                 \x20 wg:\n\
                 \x20   interface: wg0\n\
                 \x20   address: 10.8.0.0/24\n\
                 \x20   address6: fd00:8::/64\n\
                 \x20   listen_port: 51820\n\
                 \x20   private_key: {{ file: {p}/server.key }}\n\
                 \x20   public_endpoint: 10.99.0.1\n\
                 upstreams:\n\
                 \x20 - name: airvpn\n\
                 \x20   interface: wgvpn0\n\
                 \x20   private_key: {{ file: {p}/upstream.key }}\n\
                 \x20   peer_public_key: \"{prov}\"\n\
                 \x20   endpoint: \"{PROVIDER_ADDR}:{PROVIDER_PORT}\"\n\
                 \x20   address: 10.16.1.1/32\n\
                 \x20   address6: fd00:8::1/128\n\
                 \x20   persistent_keepalive: 25\n\
                 routing:\n\
                 \x20 default: airvpn\n\
                 \x20 uplink: eth0\n\
                 \x20 rules:\n\
                 \x20   - to: direct\n\
                 \x20     cidrs: [10.0.0.0/8, 192.168.0.0/16, 'fc00::/7']\n\
                 dns:\n\
                 \x20 upstreams: ['192.0.2.53']\n\
                 ui:\n\
                 \x20 listen: 127.0.0.1:51821\n\
                 \x20 token: {{ literal: lifecycle }}\n",
                state = p.join("state").display(),
                p = p.display(),
                prov = keys.first_target().provider.public,
            ),
        )
        .expect("config");

        let cfg = vpngw::config::Config::load(&config).expect("the written config parses");
        let plan = deployment::build_plan(&cfg, &keys).expect("plan");
        deployment::build_underlay(&keys, &plan).expect("underlay");
        Env { _dir: dir, config }
    }

    /// Start the real binary inside the gateway namespace, recording evidence.
    fn start(&self, evidence: &Path, teardown_on_exit: bool) -> Daemon {
        let mut cmd = Command::new("ip");
        cmd.args(["netns", "exec", NS_GW, env!("CARGO_BIN_EXE_vpngw")])
            .arg("--config")
            .arg(&self.config)
            .arg("--evidence-dir")
            .arg(evidence);
        if teardown_on_exit {
            cmd.arg("--teardown-on-exit");
        }
        // The log is kept, not discarded: a daemon that refuses to start says why exactly once,
        // and a test that throws that away turns a one-line diagnosis into a bisect.
        let log = evidence.with_extension("log");
        let child = cmd
            .env("VPNGW_LOG", "debug")
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&log).expect("log file")))
            .spawn()
            .expect("spawning the daemon");
        Daemon { child, evidence: evidence.to_path_buf(), log }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        topology::Topology::teardown();
    }
}

struct Daemon {
    child: Child,
    evidence: PathBuf,
    log: PathBuf,
}

impl Daemon {
    /// What the daemon said, for a failure message worth reading.
    fn said(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_else(|e| format!("(no log: {e})"))
    }

    /// Wait until the client interface exists, which is the last thing a converged pass creates.
    fn wait_until_up(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!("the daemon exited before converging: {status}\n{}", self.said());
            }
            if sh(&format!("ip -n {NS_GW} link show wg0")).is_ok() {
                // The device is created last, but the pass is not sealed until the residual
                // observation has been taken; give it that much.
                std::thread::sleep(Duration::from_millis(500));
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        panic!("the daemon never brought wg0 up:\n{}", self.said());
    }

    /// Send a signal and wait for the process to go, then load what it wrote.
    fn stop(mut self, signal: &str) -> LoadedRun {
        sh(&format!("kill -{signal} {}", self.child.id())).expect("signalling the daemon");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match self.child.try_wait().expect("waiting for the daemon") {
                Some(_) => break,
                None if Instant::now() > deadline => {
                    let _ = self.child.kill();
                    panic!("the daemon did not exit on SIG{signal}");
                }
                None => std::thread::sleep(Duration::from_millis(100)),
            }
        }
        LoadedRun::load(&self.evidence).expect("the daemon sealed a readable bundle")
    }
}

/// Is this piece of the data plane still in the kernel?
fn present(what: &str) -> bool {
    match what {
        "wg0" => sh(&format!("ip -n {NS_GW} link show wg0")).is_ok(),
        "table" => sh(&format!("ip netns exec {NS_GW} nft list table inet vpngw")).is_ok(),
        "rules" => sh(&format!("ip -n {NS_GW} rule show"))
            .map(|s| s.contains("fwmark"))
            .unwrap_or(false),
        other => panic!("no such thing to look for: {other}"),
    }
}

/// Every action the run planned, by name, in order.
/// Whether any observation found something actionable to do.
///
/// The other half of a repair: a run that planned actions without ever reporting drift is one
/// that acted on something it never saw.
fn drift_reported(run: &LoadedRun) -> bool {
    run.events.iter().any(|e| match &e.event {
        Event::DriftDetected(d) => d.drift.iter().any(|x| !x.informational),
        _ => false,
    })
}

fn planned(run: &LoadedRun) -> Vec<String> {
    run.events
        .iter()
        .filter_map(|e| match &e.event {
            Event::ActionPlanned(a) => Some(format!("{:?}", a.kind)),
            _ => None,
        })
        .collect()
}

#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn a_sigterm_leaves_the_data_plane_up_and_the_next_start_finds_nothing_to_do() {
    require_tier!(Tier::E2eLifecycle, probe);
    let env = Env::build();
    let dir = TempDir::new().expect("tempdir");

    // First boot: an empty namespace becomes a gateway.
    let mut first = env.start(&dir.path().join("boot"), false);
    first.wait_until_up();
    let boot = first.stop("TERM");
    assert!(!planned(&boot).is_empty(), "a cold boot has work to do");

    // A restart or an upgrade must not take the data plane with it. Traffic already flowing
    // through this gateway keeps flowing while the new process starts.
    assert!(present("wg0"), "SIGTERM must leave the client interface up");
    assert!(present("table"), "SIGTERM must leave the kill-switch installed");
    assert!(present("rules"), "SIGTERM must leave the policy rules in place");
    assert!(
        !boot.events.iter().any(
            |e| matches!(&e.event, Event::KernelWrite(w) if w.scope == MutationScope::Teardown)
        ),
        "a SIGTERM shutdown must record no teardown writes"
    );

    // Second boot over its own work. Startup is just another reconcile pass, so a gateway that
    // is already correct is a pass with nothing in it — and if this ever plans an action, the
    // daemon is rebuilding on every restart and the diff has stopped being exact.
    let mut second = env.start(&dir.path().join("restart"), false);
    second.wait_until_up();
    let restart = second.stop("TERM");
    assert!(
        planned(&restart).is_empty(),
        "a restart over a converged gateway should plan nothing, planned: {:?}",
        planned(&restart)
    );

    let report = verify_bundle(dir.path().join("restart"));
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(report.summary.converged_proven_at_end, "{}", report.human());
}

#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn a_restart_over_a_half_removed_gateway_repairs_only_what_is_missing() {
    require_tier!(Tier::E2eLifecycle, probe);
    let env = Env::build();
    let dir = TempDir::new().expect("tempdir");

    let mut first = env.start(&dir.path().join("boot"), false);
    first.wait_until_up();
    let _ = first.stop("TERM");

    // Something removed the client interface while the daemon was not running — the shape a
    // crash mid-upgrade, or an operator with `ip link del`, leaves behind.
    sh(&format!("ip -n {NS_GW} link del wg0")).expect("removing wg0");
    assert!(!present("wg0"));

    let mut second = env.start(&dir.path().join("repair"), false);
    second.wait_until_up();
    let repair = second.stop("TERM");

    let actions = planned(&repair);
    assert!(!actions.is_empty(), "the missing device is drift and must be repaired");
    assert!(
        drift_reported(&repair),
        "a daemon that repaired the device without ever reporting it as drift repaired \
         something it never saw"
    );
    // Narrow, not a rebuild: the firewall and the routing are still correct, and touching them
    // would mean the daemon cannot tell "this is missing" from "this is all new".
    for a in &actions {
        assert!(
            a.starts_with("RestoreDevice")
                || a.starts_with("AddPeer")
                || a.starts_with("EnsureDeviceAddress")
                || a.starts_with("SetDevice")
                || a.starts_with("SetListenPort"),
            "a restart over a missing device should not touch anything else, planned: {actions:?}"
        );
    }
    assert!(present("wg0"), "the device is back");

    let report = verify_bundle(dir.path().join("repair"));
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(
        report.summary.converged_proven_at_end,
        "the repair has to end converged, not merely attempted:\n{}",
        report.human()
    );
}

#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn an_explicit_stop_takes_the_client_interface_down_before_its_protection() {
    require_tier!(Tier::E2eLifecycle, probe);
    let env = Env::build();
    let dir = TempDir::new().expect("tempdir");
    let bundle = dir.path().join("stop");

    let mut d = env.start(&bundle, true);
    d.wait_until_up();
    assert!(present("wg0") && present("table"));
    let run = d.stop("TERM");

    // Coming down is the mirror of coming up: the interface that lets packets in goes first,
    // and only then what was stopping them. Backwards, there is an interval where the gateway
    // forwards with no kill-switch — which is the same window the cold-start ordering exists
    // to close, walked through in the other direction.
    let mut removed_device: Option<usize> = None;
    let mut removed_protection: Option<usize> = None;
    for (i, e) in run.events.iter().enumerate() {
        let Event::KernelWrite(w) = &e.event else { continue };
        if w.scope != MutationScope::Teardown {
            continue;
        }
        match (&w.op, &w.target) {
            (WriteOp::LinkDel, WriteTarget::Link { name }) if name == "wg0" => {
                removed_device.get_or_insert(i);
            }
            (WriteOp::NftApply { .. }, _) | (WriteOp::RuleDel, _) => {
                removed_protection.get_or_insert(i);
            }
            _ => {}
        }
    }
    let device = removed_device.expect("--teardown-on-exit must remove the client interface");
    let protection =
        removed_protection.expect("--teardown-on-exit must remove the firewall and the rules");
    assert!(
        device < protection,
        "the device must go before what protects it (device at {device}, protection at {protection})"
    );

    assert!(!present("wg0"), "the client interface is gone");
    assert!(!present("table"), "the firewall table is gone");

    // And the verifier agrees, from the bundle alone — this is the ordering invariant reading
    // the daemon's own shutdown rather than a harness imitation of it.
    let report = verify_bundle(&bundle);
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    let order = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::TeardownOrder)
        .expect("the invariant was evaluated");
    assert_eq!(order.status, Status::Holds, "{}", report.human());
    assert!(order.checked > 0, "the ordering was actually checked: {}", report.human());
}
