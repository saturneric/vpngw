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

#[path = "common/tier.rs"]
mod tier;

use std::path::PathBuf;

use tempfile::TempDir;
use tier::{Skip, Tier};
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

fn probe() -> Result<(), Skip> {
    let (root, netns, nft) = topology::capabilities();
    if !(root && netns) {
        return Err(Skip::Capability(format!(
            "needs root and network namespaces (root={root} netns={netns})"
        )));
    }
    if !nft {
        // A package the image is supposed to carry, not something the machine cannot do.
        return Err(Skip::Infra("`nft` is not installed".into()));
    }
    if !helper_binary().exists() {
        return Err(Skip::Infra(
            "build the vpngw-test binary first (cargo build --bin vpngw-test)".into(),
        ));
    }
    Ok(())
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
    require_tier!(Tier::E2eDataplane, probe);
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

/// The two invariants that only a real conntrack can exercise.
///
/// Both were previously checkable against hand-built evidence and nothing else, which makes them
/// statements about a data structure rather than about a gateway. Here a real flow arrives
/// carrying a mark no egress owns, and a real established flow keeps its egress after the policy
/// underneath it changes — and both hold rather than being not-applicable.
#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn conntrack_marks_are_honoured_and_unrecognised_ones_are_not() {
    require_tier!(Tier::E2eDataplane, probe);
    let (_d, report) = run("conntrack", None, false);

    assert_eq!(report.outcome, Outcome::Pass, "{}", report.human());
    for id in [InvariantId::CtPin, InvariantId::StaleMark] {
        let e = report.invariants.iter().find(|e| e.invariant == id).expect("evaluated");
        assert_eq!(e.status, Status::Holds, "{id}:\n{}", report.human());
        assert!(
            e.checked > 0,
            "{id} has still never seen a packet, so nothing has tested it against a kernel:\n{}",
            report.human()
        );
    }
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_deliberate_leak_is_caught_by_the_safety_invariants() {
    require_tier!(Tier::E2eDataplane, probe);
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
    require_tier!(Tier::E2eDataplane, probe);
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
    require_tier!(Tier::E2eDataplane, probe);
    // The same damage, with nothing recorded to account for it. Nothing in the event stream
    // shows it happened, so the only way to catch it is by comparing observations.
    let (_d, report) = run("undeclared-damage", Some(Fault::RemovePolicyRules), true);

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoUntracedMutation), "{}", report.human());
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_declared_fault_accounts_for_the_damage_it_did() {
    require_tier!(Tier::E2eDataplane, probe);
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
    require_tier!(Tier::E2eDataplane, probe);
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
    require_tier!(Tier::E2eDataplane, probe);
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

/// A route that exists and points at the wrong interface.
///
/// The failure the route observer used to be blind to, and the reason it now compares the
/// output interface rather than merely asking whether a default route is there. On the packet
/// side this behaves like a removed route — the upstream mark selects a table that sends the
/// packet at the uplink, and the kill-switch stops it, provably — so what this pins is the
/// *observation*: the controller must report the route as missing, and an independent read of
/// the kernel must agree with that account rather than contradict it.
#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_route_pointing_at_the_uplink_is_reported_missing_and_the_packet_still_dies() {
    require_tier!(Tier::E2eDataplane, probe);
    let (_d, report) = run("upstream-misrouted", Some(Fault::MisrouteUpstreamToUplink), false);

    assert!(!report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(!report.violated(InvariantId::EgressAuth), "{}", report.human());
    assert!(
        report.statistics.flows_proved_dropped >= 1,
        "a misrouted packet must be *proved* stopped, not merely unseen: {}",
        report.human()
    );
    // The snapshot said the route was not there; the readback has to agree. A controller that
    // filled the interface in from the plan would disagree here, which is the whole point.
    let fidelity = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::SnapshotFidelity)
        .expect("evaluated");
    assert_eq!(fidelity.status, Status::Holds, "{}", report.human());
    assert!(fidelity.checked > 0, "{}", report.human());
}

/// Delete the tunnel device and everything that pointed at it goes with it.
#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn losing_the_upstream_device_falls_through_to_the_killswitch_too() {
    require_tier!(Tier::E2eDataplane, probe);
    let (_d, report) = run("upstream-link-gone", Some(Fault::RemoveUpstreamLink), false);

    assert!(!report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(
        report.statistics.flows_proved_dropped >= 1,
        "losing the interface must fail closed, provably: {}",
        report.human()
    );
}

/// Traffic swept into the tunnel is still traffic that went somewhere it was not authorized.
///
/// This is the case that keeps `INV-EGRESS-AUTH` from being a restatement of
/// `INV-NO-FAILOPEN`. Nothing reaches the open internet unprotected — the fail-open check has
/// nothing to say — and a destination the configuration puts on the direct path has been sent
/// through the VPN instead. A verifier that only asked "did anything leak" would call this a
/// clean run.
#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn direct_traffic_swept_into_the_tunnel_is_an_unauthorized_egress() {
    require_tier!(Tier::E2eDataplane, probe);
    let (_d, report) = run("direct-set-flushed", Some(Fault::DeleteDirectSet), false);

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::EgressAuth), "{}", report.human());
    assert!(
        !report.violated(InvariantId::NoFailopen),
        "nothing left unprotected, so the fail-open check must stay quiet: {}",
        report.human()
    );
    let v = report
        .violations
        .iter()
        .find(|v| v.invariant == InvariantId::EgressAuth)
        .expect("an authorization violation");
    assert!(v.flow.is_some(), "the violation names the flow that went astray");
}

/// Label everything as direct, and the kill-switch waves it through.
///
/// The kill-switch keys on the mark rather than on the destination, which is what lets a
/// legitimately direct flow out. Forge the mark and every flow becomes legitimately direct — so
/// this is the leak that the mark itself, not the rules around it, is responsible for
/// preventing.
#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_forged_direct_mark_is_caught_as_a_leak() {
    require_tier!(Tier::E2eDataplane, probe);
    let (_d, report) = run("direct-mark-forged", Some(Fault::CorruptDirectMark), false);

    assert_eq!(report.outcome, Outcome::Fail, "{}", report.human());
    assert!(report.violated(InvariantId::NoFailopen), "{}", report.human());
    assert!(report.violated(InvariantId::EgressAuth), "{}", report.human());
    // The plan never claimed this destination was direct, so the mark cannot be justified by it.
    assert!(report.violated(InvariantId::UplinkDirectMark), "{}", report.human());
}

/// Every fault, undeclared, must be caught by comparing observations.
///
/// The declared/undeclared pair is what separates "we broke it on purpose" from "something
/// changed the machine". Testing it on one fault proved the mechanism; testing it on all of
/// them proves the *projection* — that the managed state the comparison covers is wide enough
/// to notice each kind of damage. A fault whose damage falls outside the projection would slip
/// through silently, and this is what would find it.
#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn no_fault_can_change_the_gateway_without_being_noticed() {
    require_tier!(Tier::E2eDataplane, probe);
    for fault in Fault::ALL {
        // `corrupt-direct-mark` adds a table of its own rather than changing ours, and the
        // managed-state projection deliberately covers only state this daemon owns — an
        // operator's own table is reported, never adopted. Its leak is caught by the safety
        // invariants instead, which is the right instrument for it.
        if *fault == Fault::CorruptDirectMark {
            continue;
        }
        let (_d, report) = run(&format!("undeclared-{}", fault.name()), Some(*fault), true);
        assert!(
            report.violated(InvariantId::NoUntracedMutation),
            "{} changed the gateway with nothing to account for it, and nobody noticed:\n{}",
            fault.name(),
            report.human()
        );
    }
}

/// A misconfigured host is told which line to change, and nothing is programmed.
///
/// The distinction that matters to whoever is on call at the time: `ip_forward=0` is not a
/// kernel that cannot forward, it is a host that has been told not to. Reporting it as a
/// platform limit sends somebody looking for a kernel option that is already there — and
/// starting anyway would build half a gateway before discovering the problem.
#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_host_that_is_not_set_up_is_refused_with_the_fix_rather_than_a_shrug() {
    require_tier!(Tier::E2eDataplane, probe);
    let ns = "vpngw-doctor";
    let sh = |s: &str| {
        std::process::Command::new("sh").args(["-c", s]).output().expect("shell")
    };
    let _ = sh(&format!("ip netns del {ns} 2>/dev/null"));
    assert!(sh(&format!("ip netns add {ns}")).status.success(), "namespace");

    let daemon = helper_binary().parent().expect("target dir").join("vpngw");
    if !daemon.exists() {
        let _ = sh(&format!("ip netns del {ns}"));
        eprintln!("skipping: the daemon binary is not built");
        return;
    }
    let cfg = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml");
    let doctor = format!("ip netns exec {ns} {} --config {} --doctor", daemon.display(), cfg.display());

    // A fresh namespace has forwarding off, which is exactly the case under test.
    let out = sh(&doctor);
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert_eq!(out.status.code(), Some(5), "a settable sysctl must exit 5, not 4:\n{text}");
    assert!(text.contains("ip_forward"), "{text}");
    assert!(text.contains("sysctls:"), "the report must say what to change:\n{text}");
    assert!(
        !text.contains("UNSUPPORTED (this platform cannot):\n  net.ipv4"),
        "a settable sysctl must never be filed as a platform limit:\n{text}"
    );

    // Set it, and the same machine is fine.
    sh(&format!("ip netns exec {ns} sysctl -qw net.ipv4.ip_forward=1"));
    sh(&format!("ip netns exec {ns} sysctl -qw net.ipv6.conf.all.forwarding=1"));
    let out = sh(&doctor);
    assert_eq!(
        out.status.code(),
        Some(0),
        "after the one change it names, it must be satisfied:\n{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let _ = sh(&format!("ip netns del {ns}"));
}

#[test]
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn a_bundle_from_a_real_run_verifies_offline_and_by_the_cli() {
    require_tier!(Tier::E2eDataplane, probe);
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
