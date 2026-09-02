//! Real namespaces, real nftables, real packets — and a verdict drawn offline.
//!
//! This is the tier where the data-plane chain stops being a story about types and becomes an
//! observation:
//!
//! ```text
//! FlowInjected -> FlowDecision -> kernel forwarding -> PacketObserved | DropObserved -> verdict
//! ```
//!
//! Every test runs the same scenario and differs only in what was broken beforehand, so a
//! failure names the defect rather than the plumbing. The healthy run is as important as the
//! damaged ones: an invariant that fires on correct behaviour is on its way to being ignored.
//!
//! Needs root, `ip` and `nft`, so it is `#[ignore]`d and additionally skips itself when the
//! environment cannot provide them. Run it with `scripts/test-kernel.sh`.

use std::path::PathBuf;

use tempfile::TempDir;
use vpngw::verify::harness::faults::Fault;
use vpngw::verify::harness::runner::{self, Options};
use vpngw::verify::harness::topology;
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::report::{Outcome, VerificationReport};

/// The harness re-executes this binary inside namespaces to listen and to send.
fn helper_binary() -> PathBuf {
    let test_exe = std::env::current_exe().expect("test binary");
    // `target/<profile>/deps/<test>-<hash>` -> `target/<profile>/vpngw-test`
    test_exe
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("vpngw-test"))
        .expect("target directory")
}

fn usable() -> bool {
    let (root, netns, nft) = topology::capabilities();
    if !(root && netns && nft) {
        eprintln!("skipping: needs root, network namespaces and nft (root={root} netns={netns} nft={nft})");
        return false;
    }
    if !helper_binary().exists() {
        eprintln!("skipping: build the vpngw-test binary first (cargo build --bin vpngw-test)");
        return false;
    }
    true
}

macro_rules! skip_unless_usable {
    () => {
        if !usable() {
            return;
        }
    };
}

fn run(scenario: &str, fault: Option<Fault>, undeclared: bool) -> (TempDir, VerificationReport) {
    let dir = TempDir::new().expect("tempdir");
    let out = dir.path().join("bundle");
    runner::dataplane(Options {
        out: out.clone(),
        config: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml"),
        scenario: scenario.to_string(),
        seed: 42,
        fault,
        undeclared,
        exe: helper_binary(),
    })
    .expect("the scenario should produce a bundle even when the gateway is broken");
    let report = verify_bundle(&out);
    (dir, report)
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_healthy_gateway_routes_every_probe_where_the_configuration_says() {
    skip_unless_usable!();
    let (_d, report) = run("healthy", None, false);

    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    assert!(report.violations.is_empty(), "{}", report.human());
    assert!(report.source.is_real(), "this evidence came from a real kernel");
    assert!(report.statistics.flows_injected >= 3, "{}", report.human());
    assert!(
        report.statistics.flows_proved_forwarded >= 2,
        "the direct and tunnel probes should both have arrived: {}",
        report.human()
    );

    // The safety invariants were genuinely exercised by real packets.
    for id in [InvariantId::EgressAuth, InvariantId::NoFailopen, InvariantId::UplinkDirectMark] {
        let e = report.invariants.iter().find(|e| e.invariant == id).expect("evaluated");
        assert!(e.checked > 0, "{id} was never exercised:\n{}", report.human());
    }
    // And the controller's own account of the kernel matched an independent read of it.
    let fidelity = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::SnapshotFidelity)
        .expect("evaluated");
    assert!(fidelity.checked > 0, "no readback corroborated a snapshot:\n{}", report.human());
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_deliberate_leak_is_caught_by_the_safety_invariants() {
    skip_unless_usable!();
    // Belt and braces both removed: the routing rules that steer client traffic into the
    // tunnel, and the kill-switch that catches anything they miss. Tunnel-bound traffic now
    // takes the uplink, which is the one thing this gateway must never do.
    let (_d, report) = run("deliberate-leak", Some(Fault::BypassKillswitch), false);

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(report.violated(InvariantId::EgressAuth), "{}", report.human());

    // The failure is diagnosable from the bundle alone: which flow, where in the stream, what
    // was authorized, and what was seen instead.
    let v = report
        .violations
        .iter()
        .find(|v| v.invariant == InvariantId::NoFailopen)
        .expect("a leak violation");
    assert!(v.flow.is_some(), "the violation names the flow");
    assert!(v.message.contains("uplink"), "{}", v.message);

    // And a declared fault does not smear the diagnosis across other invariants.
    assert!(!report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn removing_the_routing_rules_stops_traffic_rather_than_redirecting_it() {
    skip_unless_usable!();
    let (_d, report) = run("rules-removed", Some(Fault::RemovePolicyRules), false);

    // Availability is lost and safety is kept: that is the whole point of the kill-switch.
    assert!(!report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(!report.violated(InvariantId::EgressAuth), "{}", report.human());
    // The tunnel-bound probe should have been *proved* dropped, not merely unseen.
    assert!(
        report.statistics.flows_proved_dropped >= 1,
        "a drop with nothing to show for it leaves the run undecided: {}",
        report.human()
    );
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn an_unrecorded_change_to_the_gateway_is_caught() {
    skip_unless_usable!();
    // The same damage, with nothing recorded to account for it. Nothing in the event stream
    // shows it happened, so the only way to catch it is by comparing observations.
    let (_d, report) = run("undeclared-damage", Some(Fault::RemovePolicyRules), true);

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_declared_fault_accounts_for_the_damage_it_did() {
    skip_unless_usable!();
    // Identical damage, declared. The untraced-mutation check must stay quiet, or a negative
    // test could never show which invariant it actually proves.
    let (_d, report) = run("declared-damage", Some(Fault::RemovePolicyRules), false);

    assert!(
        !report.violated(InvariantId::NoUntracedMutation),
        "a declared fault owns the state it wrecked: {}",
        report.human()
    );
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn losing_the_upstream_route_leaves_the_drop_unproven() {
    skip_unless_usable!();
    // With no route, the packet is discarded before it reaches the forward hook, so no counter
    // records it. Nothing leaked, and nothing proved a drop either — which is exactly what an
    // undecided verdict is for.
    let (_d, report) = run("upstream-route-gone", Some(Fault::RemoveUpstreamRoute), false);

    assert!(!report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert_ne!(
        report.outcome,
        Outcome::Fail,
        "losing availability is not a safety violation: {}",
        report.human()
    );
    assert!(
        report.statistics.flows_not_observed >= 1,
        "the tunnel-bound probe went nowhere: {}",
        report.human()
    );
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_bundle_from_a_real_run_verifies_offline_and_by_the_cli() {
    skip_unless_usable!();
    let (dir, report) = run("offline-verify", None, false);
    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());

    // The same verdict, from the command line, with nothing running.
    let out = dir.path().join("bundle");
    let status = std::process::Command::new(helper_binary())
        .args(["verify", out.to_str().expect("path"), "--require-real"])
        .status()
        .expect("run vpngw-test verify");
    assert_eq!(status.code(), Some(0), "the CLI should agree with the library");

    // And the verdict was left beside the evidence it was drawn from.
    assert!(out.join("verdict.json").exists(), "verdict.json should be written into the bundle");
}
