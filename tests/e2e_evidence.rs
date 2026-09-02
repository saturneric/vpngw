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

use std::collections::BTreeSet;
use std::path::PathBuf;

use tempfile::TempDir;
use tier::{Skip, Tier};
use vpngw::verify::harness::deployment::{self, Damage, Options};
use vpngw::verify::harness::topology;
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::reader::LoadedRun;
use vpngw_evidence::report::{Outcome, Status};
use vpngw_evidence::ids::DriftId;
use vpngw_evidence::schema::{Event, TraceEnvelope};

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
    run_with(scenario, None, false)
}

fn run_with(scenario: &str, damage: Option<Damage>, teardown: bool) -> (TempDir, PathBuf) {
    let dir = TempDir::new().expect("tempdir");
    let out = dir.path().join("bundle");
    deployment::run(Options {
        out: out.clone(),
        config: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml"),
        scenario: scenario.to_string(),
        seed: 42,
        exe: helper_binary(),
        damage,
        teardown,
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

/// The controller's account of the WireGuard devices, checked against `wg` itself.
///
/// This tier's two known bugs were both misreadings: a private key compared in a representation
/// the kernel is free to change, and a zero pre-shared key not normalised to "absent". Each made
/// the controller see drift that was not there. Neither is visible from inside a snapshot the
/// same code produced, which is why the comparison has to come from a different tool.
#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn the_controllers_account_of_the_devices_matches_wg_itself() {
    require_tier!(Tier::E2eEvidence, probe);
    let (_d, out) = run("device-fidelity");
    let report = verify_bundle(&out);

    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    let e = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::DeviceFidelity)
        .expect("evaluated");
    assert_eq!(e.status, Status::Holds, "{}", report.human());
    assert!(
        e.checked > 0,
        "no independent read of the devices corroborated a snapshot, so the invariant that \
         catches a misreading has still never seen one:\n{}",
        report.human()
    );
}

/// And no key reaches the bundle, however much `wg show dump` prints.
///
/// The readback's source line contains the device's private key and every peer's pre-shared
/// key. They are reduced to booleans in the parser, before a record exists to hold them — but
/// bundles are committed, so the bytes on disk are what gets checked rather than the types.
#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn a_device_readback_carries_no_key_material() {
    require_tier!(Tier::E2eEvidence, probe);
    let (_d, out) = run("device-redaction");

    let mut checked = 0usize;
    for entry in std::fs::read_dir(out.join("artifacts")).expect("artifacts") {
        let path = entry.expect("entry").path();
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        if !text.contains("private_key_present") {
            continue;
        }
        checked += 1;
        // The two secret-bearing names, which in this document are booleans and nothing else.
        // Public keys are deliberately not flagged: they identify a peer and are not secret,
        // and a check that could not tell them apart would be one nobody could act on.
        for line in text.lines() {
            for field in ["private_key_present", "preshared_key"] {
                if !line.contains(field) {
                    continue;
                }
                let value =
                    line.split(':').nth(1).unwrap_or("").trim().trim_matches(|c: char| {
                        c == '"' || c == ',' || c.is_whitespace()
                    });
                assert!(
                    value == "true" || value == "false",
                    "{}: `{field}` is {value:?}, not a boolean — a key reached the bundle",
                    path.display()
                );
            }
        }
    }
    assert!(checked > 0, "no device readback was found, so this proved nothing");
}

/// Damage a converged gateway and watch the controller put it back.
///
/// A cold boot exercises building; this exercises *noticing*, which is a different code path and
/// the one where both of this tier's known bugs lived. The device is deleted with `ip` and the
/// peer with `wg`, from outside the controller — a repair driven by the same code that caused
/// the change would prove nothing.
///
/// What each row has to demonstrate is the whole chain, and by default all four links of it:
/// the damage was **observed** as drift, an **action** was planned citing that drift, the run
/// **converged** afterwards, and the drift the fault caused is **gone** from the final report.
/// Any weaker assertion passes for a controller that never looked. "Some action happened after
/// the fault" is the weakest of all — a resync tick that repairs something else entirely
/// satisfies it — which is why the action must name a drift id that first appeared after the
/// damage, and why the last drift report is checked to no longer contain those ids.
#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn drift_in_the_real_devices_is_noticed_and_repaired() {
    require_tier!(Tier::E2eEvidence, probe);
    // Not every change to a converged gateway is drift, and the difference is the interesting
    // part. `Repaired` is the default and demands the full chain. `LeftAlone` is the deliberate
    // exception: the controller is right to do nothing, a test that demanded a repair would be
    // pinning a bug, and the row still has to say what must *not* happen.
    enum Expect {
        Repaired,
        /// No `ActionPlanned` whose kind starts with this prefix, and no drift at all traceable
        /// to the damage. Restraint is a claim about what is absent, so it is stated as one.
        LeftAlone(&'static str),
    }
    for (damage, expect) in [
        (Damage::Device, Expect::Repaired),
        (Damage::Upstream, Expect::Repaired),
        (Damage::Peer, Expect::Repaired),
        // A peer endpoint that exists but points elsewhere is *not* diff-level drift, and
        // deliberately so: kernel WireGuard rewrites a peer's endpoint itself to the source of
        // the last authenticated packet, which is how a roaming provider keeps working. A
        // controller that compared the observed endpoint to the configured one would undo that
        // on every pass and fight the kernel for the rest of the run. Deciding a tunnel is
        // actually dead needs evidence across several observations, which is what
        // `controller::liveness` is for. So what this row pins is the restraint: no structural
        // rebuild of an upstream whose endpoint merely moved.
        (Damage::Endpoint, Expect::LeftAlone("RestoreUpstream")),
        // The three that are about key material rather than about a link existing. Two of this
        // tier's known bugs were in exactly this comparison — a private key read back in a
        // representation the kernel is free to change, and an absent pre-shared key reported as
        // thirty-two zeroes — so the repairs have to be driven from a real `wg`, not from a
        // fake that echoes whatever it was told.
        (Damage::PrivateKey, Expect::Repaired),
        (Damage::Psk, Expect::Repaired),
        // The provider peer's key, which until the comparison existed was the one damage on
        // this list that nothing could see: a tunnel keyed differently at the two ends is
        // structurally perfect and carries nothing, and the controller called it converged.
        (Damage::UpstreamPsk, Expect::Repaired),
        // And the tunnel's own identity, the other facet of an upstream nothing was reading.
        (Damage::UpstreamKey, Expect::Repaired),
    ] {
        let (_d, out) = run_with(&format!("repair-{damage:?}"), Some(damage), false);
        let report = verify_bundle(&out);

        assert_eq!(report.outcome, Outcome::Pass, "{damage:?}:\n{}", report.human());
        assert!(
            report.summary.converged_proven_at_end,
            "{damage:?}: the repair has to end converged, not merely attempted:\n{}",
            report.human()
        );
        // And the account of what was repaired matches what `wg` says is there now.
        let e = report
            .invariants
            .iter()
            .find(|e| e.invariant == InvariantId::DeviceFidelity)
            .expect("evaluated");
        assert_eq!(e.status, Status::Holds, "{damage:?}:\n{}", report.human());

        // The damage is declared, so the fault event is where "after" starts.
        let loaded = LoadedRun::load(&out).expect("bundle loads");
        let broke_at = loaded
            .events
            .iter()
            .position(|e| matches!(&e.event, Event::FaultInjected(_)))
            .unwrap_or_else(|| panic!("{damage:?}: the damage should be declared"));
        let after = &loaded.events[broke_at..];

        // Drift the damage introduced. The gateway was converged when the fault was injected —
        // the harness will not damage anything until it is — so its last drift report before
        // the fault is empty, and everything actionable reported afterwards is the damage.
        //
        // The baseline is that *last* report and not the union of every earlier one, which
        // would have been wrong in a way worth stating: a drift id is content-derived, so the
        // `PeerMissing` a cold boot reports and the `PeerMissing` a `wg set … remove` causes
        // are deliberately the same id — that is what makes "did the repair work?" a set
        // difference. Subtracting the whole history would therefore have cancelled out exactly
        // the rows that damage something the cold boot also had to build.
        let actionable = |e: &Event| match e {
            Event::DriftDetected(d) => Some(
                d.drift
                    .iter()
                    .filter(|x| !x.informational)
                    .map(|x| x.id.clone())
                    .collect::<BTreeSet<DriftId>>(),
            ),
            _ => None,
        };
        let before: BTreeSet<DriftId> = loaded.events[..broke_at]
            .iter()
            .rev()
            .find_map(|e: &TraceEnvelope| actionable(&e.event))
            .unwrap_or_default();
        assert!(
            before.is_empty(),
            "{damage:?}: the gateway was damaged while it still had drift outstanding, so this \
             row cannot say what the damage caused: {before:?}"
        );
        let caused: BTreeSet<DriftId> = after
            .iter()
            .filter_map(|e| actionable(&e.event))
            .flatten()
            .filter(|id| !before.contains(id))
            .collect();

        // Actions planned after the fault, and the drift each one cites.
        let repairs: Vec<(String, BTreeSet<DriftId>)> = after
            .iter()
            .filter_map(|e| match &e.event {
                Event::ActionPlanned(a) => Some((
                    format!("{:?}", a.kind),
                    a.justification.drift_ids().iter().cloned().collect(),
                )),
                _ => None,
            })
            .collect();

        match expect {
            Expect::Repaired => {
                assert!(
                    !caused.is_empty(),
                    "{damage:?}: nothing new was ever reported as drift, so the controller \
                     never saw the damage:\n{}",
                    report.human()
                );
                let cited: Vec<&String> = repairs
                    .iter()
                    .filter(|(_, d)| !d.is_disjoint(&caused))
                    .map(|(k, _)| k)
                    .collect();
                assert!(
                    !cited.is_empty(),
                    "{damage:?}: drift was reported but nothing was planned to repair it — \
                     actions after the fault were {:?}:\n{}",
                    repairs.iter().map(|(k, _)| k).collect::<Vec<_>>(),
                    report.human()
                );
                // Repaired, not merely attempted: the last thing the run said about drift no
                // longer mentions any of it. A repair that runs every pass and changes nothing
                // converges on paper and fails here.
                let last = after
                    .iter()
                    .rev()
                    .find_map(|e| actionable(&e.event))
                    .expect("a residual drift report");
                let left: Vec<&DriftId> =
                    last.iter().filter(|id| caused.contains(id)).collect();
                assert!(
                    left.is_empty(),
                    "{damage:?}: {cited:?} claimed to repair the damage and it is still being \
                     reported as drift: {left:?}\n{}",
                    report.human()
                );
            }
            Expect::LeftAlone(forbidden) => {
                assert!(
                    caused.is_empty(),
                    "{damage:?}: this change is not drift, and something reported it as drift \
                     anyway: {caused:?}\n{}",
                    report.human()
                );
                assert!(
                    !repairs.iter().any(|(k, _)| k.starts_with(forbidden)),
                    "{damage:?}: the controller ran {forbidden} over a change it should have \
                     left alone: {:?}\n{}",
                    repairs.iter().map(|(k, _)| k).collect::<Vec<_>>(),
                    report.human()
                );
            }
        }
    }
}

/// Coming down in the order that never opens a window.
///
/// The mirror of the cold-start fix. `wg0` goes first, so nothing can enter while the
/// kill-switch and the policy rules are removed behind it — and the ordering is *observed* in
/// the write record rather than asserted about the source.
#[test]
#[ignore = "needs root, nft and the wireguard module; run via scripts/test-kernel.sh"]
fn teardown_removes_the_client_interface_before_what_protects_it() {
    require_tier!(Tier::E2eEvidence, probe);
    let (_d, out) = run_with("teardown", None, true);
    let report = verify_bundle(&out);

    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    let e = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::TeardownOrder)
        .expect("evaluated");
    assert_eq!(e.status, Status::Holds, "{}", report.human());
    assert!(
        e.checked > 0,
        "no teardown was recorded, so the ordering that closes the window on the way down has \
         still never been observed:\n{}",
        report.human()
    );

    // And it really came down: the interface is gone from the kernel, not just from the record.
    let left = std::process::Command::new("sh")
        .args(["-c", "ip -n vpngw-e2e-gw link show wg0 2>/dev/null"])
        .output()
        .expect("shell");
    assert!(
        !left.status.success(),
        "wg0 is still there after teardown, so the record describes something that did not happen"
    );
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
