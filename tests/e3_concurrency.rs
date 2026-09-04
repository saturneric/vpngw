//! E3 under bounded concurrent load: safety while many flows coexist.
//!
//! A separate binary from `e3_scenarios_real.rs` because it answers a different question and
//! costs a different amount. The functional tier asks whether a *sequence* is handled correctly
//! and finishes in seconds; this one asks whether the same properties survive with hundreds of
//! connections in flight, and is the tier a kernel job budgets separately.
//!
//! It is not a benchmark. Nothing here measures throughput or latency, and nothing here has a
//! threshold: the acceptance rule is `flows_unauthorized == 0`, over every flow, with the
//! offending flow ids named when it fails.

#[path = "common/tier.rs"]
mod tier;

use tier::{Skip, Tier};
use vpngw::verify::harness::lab;
use vpngw::verify::harness::scenario::real::RealBackend;
use vpngw::verify::harness::scenario::profile::{Profile, Workload};
use vpngw::verify::harness::scenario::{driver, scenarios_for, BackendKind};
use vpngw::verify::harness::topology;
use vpngw_evidence::ids::Seed;

fn probe() -> Result<(), Skip> {
    let (root, netns, nft) = topology::capabilities();
    if !root {
        return Err(Skip::Capability("needs root".into()));
    }
    if !netns {
        return Err(Skip::Capability("needs network namespaces".into()));
    }
    if !nft {
        return Err(Skip::Infra("needs nft".into()));
    }
    if helper().is_none() {
        return Err(Skip::Infra("needs the vpngw-test helper binary".into()));
    }
    if topology::sh("command -v wg >/dev/null 2>&1").is_err() {
        return Err(Skip::Infra("the `wg` tool is not installed".into()));
    }
    if !vpngw::verify::harness::deployment::wireguard_available() {
        return Err(Skip::Capability("this kernel cannot create WireGuard interfaces".into()));
    }
    Ok(())
}

fn helper() -> Option<std::path::PathBuf> {
    let p = std::path::Path::new(env!("CARGO_BIN_EXE_vpngw-test")).to_path_buf();
    p.exists().then_some(p)
}

fn config() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/e3-lab.yaml")
}

#[test]
#[ignore = "needs root, ip, nft and wireguard; run via scripts/test-kernel.sh"]
fn safety_holds_while_many_flows_coexist() {
    require_tier!(Tier::E3Concurrency, probe);

    let exe = helper().expect("helper binary");
    // The scale in the log, always. A verdict of "no unauthorized flows" means something
    // different at eight flows than at four hundred, and a reader who cannot see which one ran
    // cannot tell a weakened job from a passing one.
    println!("E3c {}", Workload::from_env(Profile::Concurrency).human());
    for s in scenarios_for(Profile::Concurrency) {
        assert!(s.backends.claims(BackendKind::Real), "{}: concurrency is a real-kernel tier", s.name);
        s.validate().unwrap_or_else(|e| panic!("{}: {e}", s.name));

        let d = tempfile::tempdir().expect("scratch dir");
        let mut backend = RealBackend::start(d.path(), s.name, &exe, &config(), s.template)
            .unwrap_or_else(|e| panic!("{}: real backend: {e:#}", s.name));
        match driver::run(&s, &mut backend, Seed(42)).unwrap_or_else(|e| panic!("{e}")) {
            driver::Run::Ran(out) => {
                let summary = out.ledger.summary();
                // Counts in the log, always. A concurrency tier that prints only "ok" makes a
                // scenario whose load generation quietly broke indistinguishable from one that
                // proved its property — and every assertion here is vacuously true of an empty
                // ledger.
                println!(
                    "E3c {:<34} {:?}  segments={} {}",
                    s.name,
                    out.outcome(),
                    out.segments.len(),
                    summary.human(),
                );
                assert!(
                    summary.flows_total > 0,
                    "{} created no flows at all\n{}",
                    s.name,
                    out.human()
                );
                assert!(summary.accept(), "{}\n{}", out.ledger.human(), out.human());
                if out.outcome() != vpngw_evidence::report::Outcome::Pass {
                    for seg in &out.segments {
                        println!("{}", seg.human);
                    }
                }
            }
            driver::Run::NotApplicable(na) => {
                panic!("a concurrency scenario must not be inapplicable here: {na}")
            }
        }
    }
}

/// Teardown is part of the verification boundary, not an afterthought.
///
/// Runs after the scenarios in the same binary, so it reads the ground they actually left. A
/// harness that leaks a namespace, a host-side veth or a listener process does not fail loudly —
/// the *next* run inherits it and grades packets against a listener it did not create, which is
/// the kind of failure that gets diagnosed as flakiness.
#[test]
#[ignore = "needs root and ip; run via scripts/test-kernel.sh"]
fn the_lab_leaves_no_residue() {
    require_tier!(Tier::E3Concurrency, probe);

    // Clean first, so this measures what a teardown leaves rather than what some earlier run
    // did. Only ever removes what matches the lab's own naming scheme.
    lab::residue::teardown_owned();
    let before = lab::residue::residue();
    assert!(before.is_empty(), "could not reach a clean starting point:\n{}", before.human());

    let exe = helper().expect("helper binary");
    let plan = {
        let keys = vpngw::verify::harness::deployment::Keys::generate_for(3);
        let cfg = vpngw::verify::harness::deployment::scenario_config(&config(), &keys)
            .expect("lab configuration");
        vpngw::verify::harness::deployment::build_plan(&cfg, &keys).expect("plan")
    };
    let spec = lab::LabSpec::from_plan(&plan, lab::Template::FullLab);
    let keys = vpngw::verify::harness::deployment::Keys::generate_for(plan.upstreams.len());
    let built = lab::Lab::build(spec, &keys, plan.device.listen_port).expect("the lab builds");
    // Something has to have existed for the reading afterwards to mean anything.
    assert!(!lab::residue::residue().is_empty(), "the lab did not build anything");

    let after = built.teardown_and_check();
    assert!(after.is_empty(), "{}", after.human());
    let _ = exe;
}
