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

/// Every concurrency scenario is well formed, checked without a kernel.
///
/// The concurrency tier is privileged and slow, so a scenario with a malformed step list would
/// otherwise only be found there — in a job most people never run locally. `validate` is pure,
/// and it is what rejects the shapes that could only ever pass vacuously: a batch expecting a
/// drop it cannot prove, a group of zero flows, a recovery naming a fault nobody injected.
#[test]
fn every_concurrency_scenario_validates() {
    use vpngw::verify::harness::scenario::concurrency;
    let all = concurrency::scenarios();
    assert!(!all.is_empty(), "the concurrency library must not be empty");
    for s in &all {
        s.validate().unwrap_or_else(|e| panic!("{}: {e}", s.name));
        assert!(
            s.backends.claims(BackendKind::Real),
            "{}: a concurrency claim needs real packets",
            s.name
        );
        // Every one of them must actually create flows and then assert about them. A scenario
        // that only asserted would be vacuously true, and one that only created flows would
        // prove nothing at all.
        let steps = s.expanded();
        use vpngw::verify::harness::scenario::Step;
        assert!(
            steps.iter().any(|st| matches!(st, Step::OpenFlows(_) | Step::BurstFlows(_))),
            "{}: creates no flows",
            s.name
        );
        assert!(
            steps.iter().any(|st| matches!(st, Step::AssertFlows(_))),
            "{}: asserts nothing about its flows",
            s.name
        );
    }
}

/// A batch that expects a drop is rejected at construction.
///
/// The rule this pins: `DropWitness` argues from counters straddling the forward hook around one
/// packet, and with hundreds in flight a counter delta cannot say which flow it counted. An
/// expectation that could only ever come back `Inconclusive` is a scenario that will one day be
/// read as having proved something.
#[test]
fn a_batch_may_not_claim_a_drop_it_cannot_prove() {
    use vpngw::verify::harness::flows::FlowGroup;
    use vpngw::verify::harness::lab::Template;
    use vpngw::verify::harness::scenario::{
        Backends, FlowsSpec, PlanVariant, Scenario, Step, StepGroup,
    };
    let s = Scenario {
        name: "test-batch-expecting-a-drop",
        why: "must be rejected",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: vpngw::verify::harness::scenario::profile::Profile::Concurrency,
        template: Template::ManagedTargets,
        groups: vec![StepGroup::One(Step::BurstFlows(
            FlowsSpec::to(
                FlowGroup("bulk"),
                10,
                "93.184.216.34".parse().expect("literal"),
                "expects a drop it cannot prove",
            )
            .expect(vpngw_evidence::dataplane::FlowExpectation::Dropped),
        ))],
        extra: None,
    };
    let err = s.validate().expect_err("a batch must not claim a drop");
    let msg = format!("{err}");
    assert!(msg.contains("no batch can prove"), "{msg}");
    assert!(msg.contains("single Probe"), "the message must say what to do instead: {msg}");
}

/// A persisted scenario definition carries no key or pre-shared-key material.
///
/// Bundles are committed as fixtures and uploaded as CI artifacts, so anything written beside one
/// is published. The definition is built from names, addresses and step descriptions and has no
/// route to a key — `deployment::Keys` has no `Serialize` at all — but "cannot happen by
/// construction" is a claim worth a test, because the construction is exactly what a later change
/// might alter.
#[test]
fn a_scenario_definition_carries_no_secret_material() {
    use vpngw::verify::harness::lab::{LabSpec, Template};
    use vpngw::verify::harness::scenario::BackendKind;
    use vpngw::verify::harness::{deployment, plans};

    // A real plan with real generated key material, so the test is looking for something that
    // genuinely exists rather than for the absence of a placeholder.
    let keys = deployment::Keys::generate_for(2);
    let plan = plans::plan_for(&plans::two_upstream());
    let lab = serde_json::to_value(LabSpec::from_plan(&plan, Template::FullLab)).expect("lab");

    let mut secrets: Vec<String> = vec![plan.device.private_key.clone()];
    for u in &plan.upstreams {
        secrets.push(u.private_key.clone());
    }
    for t in &keys.targets {
        secrets.push(t.upstream.private.clone());
        secrets.push(t.provider.private.clone());
    }
    secrets.push(keys.server.private.clone());
    secrets.push(keys.client.private.clone());

    for s in library::scenarios() {
        let json = serde_json::to_string(&s.definition(BackendKind::Real, 42, Some(lab.clone())))
            .expect("the definition serializes");
        for secret in secrets.iter().filter(|s| s.len() > 8) {
            assert!(
                !json.contains(secret.as_str()),
                "{}: the persisted definition carries key material",
                s.name
            );
        }
        // And it says enough to be worth persisting at all.
        assert!(json.contains(s.name), "{}: the definition must name its scenario", s.name);
        assert!(json.contains("\"steps\""), "{}: the expanded steps are the point", s.name);
    }
}
