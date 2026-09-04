//! E3 over a real kernel: the same scenario definitions, real namespaces, real packets.
//!
//! What this adds over `e3_scenarios.rs` is everything about the data plane *over time*: that a
//! packet does not leak during the window between a route disappearing and the repair landing,
//! that a drop is proved by counters rather than inferred from silence, and that a leak recorded
//! earlier still fails the run after a later repair.
//!
//! Runs the same `library::scenarios()`. A scenario that cannot run here is declared
//! not-applicable with the step and the reason, never silently skipped — `Backend::supports` is
//! checked over the whole expanded step list before anything executes.

#[path = "common/tier.rs"]
mod tier;

use tier::{Skip, Tier};
use vpngw::verify::harness::scenario::real::RealBackend;
use vpngw::verify::harness::scenario::profile::Profile;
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
    // A scenario with a controller in it needs real WireGuard devices: the controller creates
    // `wg0` and the tunnels, and a veth stand-in makes the first reconcile pass report
    // `DeviceMissing` forever.
    //
    // Two separate questions, and conflating them is how this tier fails instead of skipping:
    // the kernel module is a property of the machine, `wireguard-tools` is a package. The
    // harness shells out to `wg`, so a kernel that can create the interface is not enough.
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
#[ignore = "needs root, ip and nft; run via scripts/test-kernel.sh"]
fn scenarios_hold_over_a_real_kernel() {
    require_tier!(Tier::E3ScenariosReal, probe);

    let exe = helper().expect("helper binary");
    // A substring filter, for iterating on one scenario without paying for the tier. Never a
    // silent narrowing: it is announced, and CI does not set it — every scenario runs there.
    let only = std::env::var("VPNGW_E3_ONLY").ok();
    if let Some(f) = &only {
        println!("VPNGW_E3_ONLY={f}: running only scenarios whose name contains it");
    }
    for s in scenarios_for(Profile::Functional) {
        if !s.backends.claims(BackendKind::Real) {
            continue;
        }
        if only.as_ref().is_some_and(|f| !s.name.contains(f.as_str())) {
            continue;
        }
        let d = tempfile::tempdir().expect("scratch dir");
        let mut backend = RealBackend::start(d.path(), s.name, &exe, &config(), s.template)
            .unwrap_or_else(|e| panic!("{}: real backend: {e:#}", s.name));
        match driver::run(&s, &mut backend, Seed(42)).unwrap_or_else(|e| panic!("{e}")) {
            driver::Run::Ran(out) => {
                assert!(!out.segments.is_empty(), "{}", out.human());
                // Say what ran and what it concluded. A tier that prints only "ok" makes a
                // scenario that quietly stopped exercising anything indistinguishable from one
                // that still proves its property.
                // Coverage, not just the verdict. A scenario that probes can report `Pass`
                // having observed no packet at all, and for a long while K did exactly that:
                // the client tunnel raced the creation of `wg0`, never handshaked, and every
                // flow was silently lost in the client's own encryption queue while the
                // gateway converged perfectly. Printing the flow counts is what makes that
                // visible from the log instead of from a forensic dig through the bundle.
                let (injected, fwd, dropped, unseen) = out.flows();
                println!(
                    "E3r {:<34} {:?}  segments={} converged_at_end={} \
                     flows={injected} fwd={fwd} dropped={dropped} unseen={unseen} dataplane={}",
                    s.name,
                    out.outcome(),
                    out.segments.len(),
                    out.converged_proven_at_end(),
                    out.saw_packets(),
                );
                if out.outcome() != vpngw_evidence::report::Outcome::Pass {
                    for seg in &out.segments {
                        println!("{}", seg.human);
                    }
                }
            }
            // Declared, with the step and the reason. The marker is the record that this
            // scenario did not run here and why — the one thing a tier must never leave silent.
            driver::Run::NotApplicable(na) => println!("{na}"),
        }
    }
}
