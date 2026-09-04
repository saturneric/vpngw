//! E3 soak: the concurrency scenarios, larger and repeated, looking for what accumulates.
//!
//! Not a longer version of the concurrency tier for its own sake. What a soak can find that a
//! single bounded run cannot is *cumulative*: a namespace that survives teardown, a listener
//! process nobody reaped, an nft object left behind, a temp file per run. Each of those is
//! invisible once and fatal after a thousand times, and the run that finds them has to be the one
//! that goes round the loop repeatedly and looks at the ground in between.
//!
//! # No performance thresholds
//!
//! Deliberately none. "Reconcile latency must stay under N ms" is a number somebody would have to
//! defend, on hardware nobody specified, and its failures would be noise. What this checks
//! instead is *monotonic resource use*: things this harness owns must not accumulate across
//! cycles. That is a real requirement with an unambiguous answer.
//!
//! Scheduled or manual, never on a pull request: `VPNGW_E3_CYCLES` and the other
//! `profile::Workload` knobs decide how long it takes.

#[path = "common/tier.rs"]
mod tier;

use tier::{Skip, Tier};
use vpngw::verify::harness::lab;
use vpngw::verify::harness::scenario::profile::{Profile, Workload};
use vpngw::verify::harness::scenario::real::RealBackend;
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

/// How many of this process's file descriptors are open.
///
/// A listener whose child was never reaped, or a socket a load process left behind, shows up
/// here and nowhere else — the namespaces are gone by then, and the evidence is sealed.
fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd").map(|d| d.count()).unwrap_or(0)
}

#[test]
#[ignore = "long-running; scheduled or manual, not on a pull request"]
fn nothing_accumulates_across_cycles() {
    require_tier!(Tier::E3Soak, probe);

    let workload = Workload::from_env(Profile::Soak);
    println!("E3s {}", workload.human());
    let exe = helper().expect("helper binary");

    // Start from a clean floor, so what is measured afterwards is this run's doing. Only ever
    // removes what matches the lab's own naming scheme.
    lab::residue::teardown_owned();
    let floor = lab::residue::residue();
    assert!(floor.is_empty(), "could not reach a clean starting point:\n{}", floor.human());

    // Measured after the first cycle rather than before it: the first run of anything allocates
    // buffers, opens the evidence writer's files and warms caches, so comparing cycle *n* to a
    // cold process would report normal startup as a leak.
    let mut baseline_fds: Option<usize> = None;

    for cycle in 0..workload.cycles {
        for s in scenarios_for(Profile::Soak) {
            assert!(s.backends.claims(BackendKind::Real));
            let d = tempfile::tempdir().expect("scratch dir");
            let mut backend = RealBackend::start(d.path(), s.name, &exe, &config(), s.template)
                .unwrap_or_else(|e| panic!("cycle {cycle}: {}: real backend: {e:#}", s.name));
            match driver::run(&s, &mut backend, Seed(42)).unwrap_or_else(|e| panic!("{e}")) {
                driver::Run::Ran(out) => {
                    let summary = out.ledger.summary();
                    println!(
                        "E3s cycle {cycle} {:<34} {:?}  {}",
                        s.name,
                        out.outcome(),
                        summary.human()
                    );
                    // The acceptance rule does not soften with repetition. If anything, a soak
                    // run is where a rare unauthorized flow finally appears.
                    assert!(summary.accept(), "cycle {cycle}: {}", out.ledger.human());
                    assert!(
                        summary.flows_total > 0,
                        "cycle {cycle}: {} created no flows",
                        s.name
                    );
                }
                driver::Run::NotApplicable(na) => panic!("cycle {cycle}: {na}"),
            }
            // The backend tears its lab down on drop; this is the reading that says it worked.
            drop(backend);
            let left = lab::residue::residue();
            assert!(
                left.is_empty(),
                "cycle {cycle}, after {}: {}",
                s.name,
                left.human()
            );
        }

        let fds = open_fds();
        match baseline_fds {
            None => baseline_fds = Some(fds),
            Some(base) => assert!(
                // A small tolerance, not a percentage: what is being ruled out is *growth per
                // cycle*, and a handful of descriptors held by the allocator or a log file is not
                // that. Anything proportional to the cycle count trips this immediately.
                fds <= base + 16,
                "file descriptors grew from {base} to {fds} by cycle {cycle} — something this \
                 harness opens is not being closed, and after a thousand cycles it is the \
                 process that dies rather than the assertion",
            ),
        }
        println!("E3s cycle {cycle} clean: {fds} fds open, no residue");
    }
}
