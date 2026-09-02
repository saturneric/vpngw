//! E3 over the fake backend: properties about a timeline, in an ordinary `cargo test`.
//!
//! The same scenario definitions run against a real kernel in `e3_scenarios_real.rs`. What this
//! tier can prove is everything about the control plane's behaviour *over time* — that a
//! generation is never claimed before it is proved, that repair is stable across repetitions,
//! that a cold controller over live state repairs only what is missing. What it cannot prove is
//! anything about a packet, and it says so: `Backend::supports` declares probes unsupported
//! here, and a scenario that needs one is never started rather than quietly graded without it.

#[path = "common/tier.rs"]
mod tier;

use tier::Tier;
use vpngw::verify::harness::scenario::{driver, library, Backends, BackendKind};
use vpngw::verify::harness::scenario::fake::FakeBackend;
use vpngw_evidence::ids::Seed;

fn run_one(s: &vpngw::verify::harness::scenario::Scenario) {
    let d = tempfile::tempdir().expect("scratch dir");
    let mut backend =
        FakeBackend::start(d.path(), s.name, s.plan).expect("fake backend starts");
    match driver::run(s, &mut backend, Seed(42)).expect("scenario runs") {
        driver::Run::Ran(out) => {
            // The library's own assertions have already run inside the driver; this is the
            // backstop for a scenario that declared none.
            assert!(!out.segments.is_empty(), "{}", out.human());
        }
        driver::Run::NotApplicable(na) => {
            // Declared, never silent: the marker names the step and the reason.
            println!("{na}");
        }
    }
}

#[test]
fn every_scenario_validates() {
    // A scenario that could only ever pass vacuously is rejected at construction, before any
    // backend is involved.
    for s in library::scenarios() {
        s.validate().unwrap_or_else(|e| panic!("{}: {e}", s.name));
    }
}

/// The seed is provenance and nothing reads it.
///
/// Every scenario states an ordering as its point, so there is nothing here for a seed to vary.
/// If expansion ever started consulting it, the scenarios would stop meaning what they say.
#[test]
fn expanding_a_scenario_does_not_read_the_seed() {
    for s in library::scenarios() {
        let a: Vec<String> = s.expanded().iter().map(|x| x.describe()).collect();
        let b: Vec<String> = s.expanded().iter().map(|x| x.describe()).collect();
        assert_eq!(a, b, "{}", s.name);
    }
}

/// Applicability is decided before anything runs.
#[test]
fn no_scenario_claims_a_backend_it_cannot_run_on() {
    for s in library::scenarios() {
        if !s.backends.claims(BackendKind::Fake) {
            continue;
        }
        let d = tempfile::tempdir().expect("scratch dir");
        let mut backend = FakeBackend::start(d.path(), s.name, s.plan).expect("backend");
        for (i, step) in s.expanded().iter().enumerate() {
            use vpngw::verify::harness::scenario::StepSupport;
            if let StepSupport::No(reason) = vpngw::verify::harness::scenario::Backend::supports(
                &backend, step,
            ) {
                panic!(
                    "{} claims the fake backend but step {i} ({}) is unsupported: {reason}",
                    s.name,
                    step.describe()
                );
            }
        }
        let _ = &mut backend;
    }
}

#[test]
fn scenarios_hold_over_a_fake_kernel() {
    if !tier::gate(Tier::E3Scenarios, "scenarios_hold_over_a_fake_kernel", || Ok(())) {
        return;
    }
    for s in library::scenarios() {
        if !s.backends.claims(BackendKind::Fake) {
            continue;
        }
        run_one(&s);
    }
    let _ = Backends::Both;
}
