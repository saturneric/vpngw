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
use vpngw_evidence::report::{ExpectationResult, Outcome, Status, VerificationReport};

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
fn losing_the_upstream_route_falls_through_to_the_killswitch() {
    skip_unless_usable!();
    // Deleting the route does not strand the packet: the lookup carries on to `main`, which is
    // the uplink. What actually stops it is the kill-switch, in the forward hook, between the
    // two counters — so the drop is *proved* rather than assumed, and the fail-closed design is
    // observed doing its job rather than asserted to.
    let (_d, report) = run("upstream-route-gone", Some(Fault::RemoveUpstreamRoute), false);

    assert!(!report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(!report.violated(InvariantId::EgressAuth), "{}", report.human());
    assert_eq!(
        report.outcome,
        Outcome::Pass,
        "a proved drop settles the question: {}",
        report.human()
    );
    assert!(
        report.statistics.flows_proved_dropped >= 1,
        "the fallthrough should have been caught by the kill-switch, and counted: {}",
        report.human()
    );
    // Availability is what was lost, and it is reported as such rather than as a leak.
    assert!(
        report.expectations.iter().any(|e| e.result == ExpectationResult::Unmet),
        "the tunnel-bound probe should be recorded as undelivered: {}",
        report.human()
    );
    // And the drop was the kill-switch's, in the forward hook, between the two counters. That
    // is the load-bearing part: with the upstream's route gone the lookup continues into `main`
    // — the uplink — so nothing about the *routing* stops this packet. The fail-closed property
    // rests entirely on the firewall, and the evidence has to say so by name rather than
    // leaving "it did not arrive" to stand in for it.
    assert!(
        report
            .expectations
            .iter()
            .any(|e| e.result == ExpectationResult::Unmet && e.detail.contains("kill-switch")),
        "the drop must be attributed to the kill-switch counters: {}",
        report.human()
    );
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_packet_discarded_before_the_forward_hook_leaves_the_run_undecided() {
    skip_unless_usable!();
    // The same symptom as above — the probe never arrives — reached a different way. A
    // blackhole route discards the packet during the lookup, upstream of the forward hook and
    // so upstream of every counter. Nothing leaked, and this time nothing can prove the packet
    // was dropped either. That has to come back undecided: if silence were allowed to count as
    // a drop, a gateway that quietly stopped forwarding would be indistinguishable from one
    // whose kill-switch was working.
    let (_d, report) = run("upstream-blackholed", Some(Fault::BlackholeUpstreamRoute), false);

    assert!(!report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(!report.violated(InvariantId::EgressAuth), "{}", report.human());
    assert!(
        report.statistics.flows_not_observed >= 1,
        "the tunnel-bound probe went nowhere at all: {}",
        report.human()
    );
    assert_eq!(
        report.outcome,
        Outcome::Inconclusive,
        "silence is not proof of a drop: {}",
        report.human()
    );
    let failopen = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::NoFailopen)
        .expect("evaluated");
    assert_eq!(failopen.status, Status::Inconclusive, "{}", report.human());

    // The gateway's account of itself stayed honest under the same fault. A blackhole is not
    // the route the plan asked for, and observation has to notice: reporting "a default route
    // exists in that table" while filling in the interface the *plan* wanted would describe a
    // gateway that cannot forward as perfectly healthy, and would never repair it.
    let fidelity = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::SnapshotFidelity)
        .expect("evaluated");
    assert_eq!(
        fidelity.status,
        Status::Holds,
        "the snapshot must describe the kernel, not the plan: {}",
        report.human()
    );
    assert!(fidelity.checked > 0, "{}", report.human());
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
