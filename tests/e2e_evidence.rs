//! The full deployment shape: the real controller, creating real WireGuard devices.
//!
//! The gateway namespace starts empty — no `wg0`, no upstream tunnel. The controller builds
//! both, in the order that never opens a leak, and the whole thing is recorded as evidence and
//! verified afterwards with nothing running:
//!
//! ```text
//! real controller + real kernel -> structured trace -> saved bundle -> verifier -> verdict
//! ```
//!
//! This is the tier that exercises `RestoreDevice` and `RestoreUpstream` against a kernel that
//! will actually refuse a mistake. Needs root, `ip`, `nft`, `wg` and the WireGuard module, so it
//! is `#[ignore]`d and skips itself when any of those is missing.

#[path = "common/tier.rs"]
mod tier;

use std::path::PathBuf;

use tempfile::TempDir;
use tier::{Skip, Tier};
use vpngw::verify::harness::deployment::{self, Options};
use vpngw::verify::harness::topology;
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::reader::LoadedRun;
use vpngw_evidence::report::{Outcome, Status};
use vpngw_evidence::schema::Event;

/// The harness re-executes this binary inside namespaces to listen and to send.
fn helper_binary() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().and_then(|p| p.parent()).map(|p| p.join("vpngw-test")))
        .expect("the vpngw-test binary")
}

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
    // `wireguard-tools` is a package: an image that was supposed to carry it and does not is a
    // broken pipeline, and this tier reporting success without running is how it stayed broken.
    if topology::sh("command -v wg >/dev/null 2>&1").is_err() {
        return Err(Skip::Infra("the `wg` tool is not installed".into()));
    }
    // Whether the kernel has WireGuard is a property of the machine.
    if !deployment::wireguard_available() {
        return Err(Skip::Capability("this kernel cannot create WireGuard interfaces".into()));
    }
    if !helper_binary().exists() {
        return Err(Skip::Infra(
            "build the vpngw-test binary first (cargo build --bin vpngw-test)".into(),
        ));
    }
    Ok(())
}

fn run(scenario: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    let out = dir.path().join("bundle");
    deployment::run(Options {
        out: out.clone(),
        config: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml"),
        scenario: scenario.to_string(),
        seed: 42,
        exe: helper_binary(),
    })
    .expect("the run should produce a bundle even if the controller struggled");
    (dir, out)
}

#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn the_controller_builds_the_whole_data_plane_from_nothing() {
    require_tier!(Tier::E2eEvidence, probe);
    let (_d, out) = run("deployment");

    let report = verify_bundle(&out);
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(report.source.is_real(), "this evidence came from a real kernel");
    assert!(report.statistics.converged_at_end, "{}", report.human());
    assert!(
        report.statistics.flows_injected > 0,
        "the deployment tier should send traffic through what it built: {}",
        report.human()
    );

    // It really did create the interfaces rather than finding them already there.
    let loaded = LoadedRun::load(&out).expect("bundle loads");
    let created: Vec<String> = loaded
        .events
        .iter()
        .filter_map(|e| match &e.event {
            Event::KernelWrite(w) => match (&w.op, &w.target) {
                (
                    vpngw_evidence::control::WriteOp::LinkAdd,
                    vpngw_evidence::control::WriteTarget::Link { name },
                ) => Some(name.clone()),
                _ => None,
            },
            _ => None,
        })
        .collect();
    assert!(created.contains(&"wg0".to_string()), "wg0 should have been created: {created:?}");
    assert!(
        created.iter().any(|n| n.starts_with("wgvpn")),
        "the upstream tunnel should have been created: {created:?}"
    );

    // And every one of those writes was licensed by a planned action. The harness's own
    // observation table is the one legitimate exception, and it has to stay one: if a
    // controller write could be waved through as `Harness`, this assertion would prove
    // nothing. So the exception is named rather than tolerated.
    use vpngw_evidence::control::{MutationScope, WriteTarget};
    let mut by_action = 0usize;
    for env in &loaded.events {
        let Event::KernelWrite(w) = &env.event else { continue };
        match &w.scope {
            MutationScope::Action { action } => {
                assert!(
                    loaded.action_at.contains_key(action),
                    "a write claimed {action}, which was never planned"
                );
                by_action += 1;
            }
            MutationScope::Harness => {
                let observation = matches!(
                    &w.target,
                    WriteTarget::NftTable { name } if name == topology::OBSERVE_TABLE
                );
                assert!(
                    observation,
                    "the harness wrote {:?}, which is not its observation table",
                    w.target
                );
            }
            other => panic!("the controller made a write scoped {other:?}"),
        }
    }
    assert!(by_action > 0, "the controller should have written something under an action");
}

#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn the_cold_start_ordering_puts_the_firewall_in_before_the_device_exists() {
    require_tier!(Tier::E2eEvidence, probe);
    let (_d, out) = run("cold-start-order");
    let loaded = LoadedRun::load(&out).expect("bundle loads");

    // The kill-switch has to be installed before anything can forward, and `wg0` created last —
    // that ordering is what closes the cold-start leak window, and it is visible in the trace.
    let mut firewall_at: Option<usize> = None;
    let mut device_at: Option<usize> = None;
    for (i, env) in loaded.events.iter().enumerate() {
        if let Event::ActionPlanned(a) = &env.event {
            use vpngw_evidence::control::ActionKind as K;
            match a.kind {
                K::InstallFirewallTable { .. } if firewall_at.is_none() => firewall_at = Some(i),
                K::RestoreDevice { .. } if device_at.is_none() => device_at = Some(i),
                _ => {}
            }
        }
    }
    let (fw, dev) = (
        firewall_at.expect("the firewall table was installed"),
        device_at.expect("the device was created"),
    );
    assert!(fw < dev, "the firewall must be in place before the device that lets packets in");

    let report = verify_bundle(&out);
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
}

#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn the_deployment_bundle_verifies_from_the_command_line() {
    require_tier!(Tier::E2eEvidence, probe);
    let (_d, out) = run("deployment-cli");

    let status = std::process::Command::new(helper_binary())
        .args(["verify", out.to_str().expect("path"), "--require-real", "--strict"])
        .status()
        .expect("run vpngw-test verify");
    assert_eq!(
        status.code(),
        Some(0),
        "a real deployment run should pass even under --strict --require-real"
    );

    // The control-plane invariants were exercised by a real kernel, not merely declared.
    let report = verify_bundle(&out);
    for id in [
        InvariantId::Generation,
        InvariantId::ActionJustified,
        InvariantId::ActionScope,
        InvariantId::ActionEffect,
        InvariantId::NoUntracedMutation,
    ] {
        let e = report.invariants.iter().find(|e| e.invariant == id).expect("evaluated");
        assert_eq!(e.status, Status::Holds, "{id}: {e:?}\n{}", report.human());
        assert!(e.checked > 0, "{id} was never exercised\n{}", report.human());
    }
}
