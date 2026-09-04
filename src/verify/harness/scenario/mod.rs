//! E3 — scenario verification: properties about a *timeline*.
//!
//! Every other tier asks the same shape of question: set this up, do one thing, is the result
//! right? None of them can say anything about the ninety seconds between a route disappearing
//! and a repair landing. The properties here are temporal:
//!
//! * temporary unavailability is acceptable; fabricated convergence is not;
//! * unobserved disappearance is not proof of safety;
//! * a leak repaired later is still a failure;
//! * external drift is either declared or detected;
//! * once dependencies recover, the *latest* desired state converges;
//! * and no packet ever reaches an egress policy did not authorize.
//!
//! One scenario definition runs on a fake backend in an ordinary `cargo test` and on a real
//! backend in the privileged tier. Two things keep that honest:
//!
//! * **Applicability is declared, never silent.** [`Backend::supports`] is a pure precheck over
//!   the whole expanded step list *before anything executes*. A scenario claiming a backend it
//!   cannot run on panics; one that does not claim it writes a `not-applicable` marker naming
//!   the step and the reason. A mid-run skip is structurally impossible.
//! * **A test must prove the condition it claims to test existed.** Before a probe that depends
//!   on a fault, an *independent readback* has to still see the damage. If the controller
//!   repaired it first, the scenario fails as an unmet precondition rather than passing while
//!   proving nothing.

pub mod concurrency;
pub mod driver;
pub mod fake;
pub mod library;
pub mod log;
pub mod profile;
pub mod real;
pub mod steps;

use std::collections::BTreeMap;

use anyhow::Result;

use crate::net::plan::PolicyPlan;
use vpngw_evidence::ids::FlowId;

pub use steps::{
    FaultRef, FaultTarget, FlowAssertion, FlowsSpec, PlanVariant, ProbeSpec, ScenarioFault,
    Step, StepGroup, StepSupport, SteerTo,
};

/// Which backends a scenario claims to run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backends {
    Fake,
    Real,
    Both,
}

impl Backends {
    pub fn claims(&self, kind: BackendKind) -> bool {
        matches!(
            (self, kind),
            (Backends::Both, _) | (Backends::Fake, BackendKind::Fake) | (Backends::Real, BackendKind::Real)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendKind {
    Fake,
    Real,
}

impl BackendKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            BackendKind::Fake => "fake",
            BackendKind::Real => "real",
        }
    }
}

/// What an independent read of the gateway found.
///
/// Deliberately a *separate* read from the one the controller took: the whole point of a
/// precondition check is that it does not believe the actor whose work it is checking.
#[derive(Debug, Clone, Default)]
pub struct Readback {
    /// Whether the plan's policy rules are all present.
    pub policy_rules_present: bool,
    /// Whether the kill-switch drop rule is present.
    pub killswitch_present: bool,
    /// Whether the client device exists.
    pub device_present: bool,
    /// Per target: whether that target's default route is present. Keyed by upstream name.
    ///
    /// A single boolean was enough while there was one tunnel and is actively misleading with
    /// three: "the upstream route is present" is true when `target_a` still has one and
    /// `target_b` does not, so a probe claiming to exercise a broken `target_b` would sail
    /// through the precondition check and grade a healthy path.
    pub target_route_present: BTreeMap<String, bool>,
    /// Per target: whether that target's tunnel interface exists.
    pub target_link_present: BTreeMap<String, bool>,
}

impl Readback {
    /// Whether the named target's route is present. Absent from the map reads as absent.
    pub fn route_present(&self, target: &FaultTarget, plan: &PolicyPlan) -> bool {
        match Self::resolve(target, plan) {
            Some(name) => self.target_route_present.get(&name).copied().unwrap_or(false),
            None => false,
        }
    }

    /// Whether the named target's tunnel interface is present.
    pub fn link_present(&self, target: &FaultTarget, plan: &PolicyPlan) -> bool {
        match Self::resolve(target, plan) {
            Some(name) => self.target_link_present.get(&name).copied().unwrap_or(false),
            None => false,
        }
    }

    fn resolve(target: &FaultTarget, plan: &PolicyPlan) -> Option<String> {
        match target {
            FaultTarget::Default => plan.upstreams.first().map(|u| u.name.clone()),
            FaultTarget::Named(n) => {
                plan.upstreams.iter().find(|u| u.name == *n).map(|u| u.name.clone())
            }
        }
    }

    /// Whether `fault`'s damage is still visible.
    ///
    /// The scenario says "probe during the fault"; this is what makes that claim true rather
    /// than hopeful. A reconcile pass between the fault and the probe repairs the damage, and
    /// without this the probe would test a *healthy* gateway and pass, proving nothing.
    ///
    /// Target-scoped damage is checked against *that* target, so a fault aimed at `target_b`
    /// is confirmed by `target_b`'s route being gone and not by any other target's.
    pub fn still_shows(&self, fault: &ScenarioFault, plan: &PolicyPlan) -> bool {
        match fault {
            ScenarioFault::UpstreamRouteLost(t)
            | ScenarioFault::UpstreamRouteBlackholed(t) => !self.route_present(t, plan),
            ScenarioFault::UpstreamLinkLost(t) => !self.link_present(t, plan),
            ScenarioFault::DeviceLost => !self.device_present,
            ScenarioFault::KillswitchUnarmed | ScenarioFault::KillswitchBypassed => {
                !self.killswitch_present
            }
            ScenarioFault::PolicyRulesLost => !self.policy_rules_present,
            // Damage this readback cannot see. Reported as "cannot confirm" by the driver
            // rather than assumed present, which would be the vacuous pass all over again.
            ScenarioFault::CtSaveLost
            | ScenarioFault::DirectSetFlushed
            | ScenarioFault::PeerLost(_)
            // The readback describes the *gateway*. This fault damaged the observer, which the
            // readback has nothing to say about — and saying "still present" on the strength of
            // not being able to look is the exact move this tier exists to refuse.
            | ScenarioFault::ObservationLost => false,
        }
    }

    /// Whether this readback is able to speak about `fault` at all.
    pub fn can_confirm(fault: &ScenarioFault) -> bool {
        !matches!(
            fault,
            ScenarioFault::CtSaveLost
                | ScenarioFault::DirectSetFlushed
                | ScenarioFault::PeerLost(_)
                | ScenarioFault::ObservationLost
        )
    }
}

/// A fault that has been injected and not yet recovered.
#[derive(Debug, Clone)]
pub struct FaultHandle {
    pub fault: ScenarioFault,
    pub declared: bool,
    pub at_step: usize,
}

/// What a backend has to be able to do.
///
/// Everything a step needs, and nothing about *how* — the driver never learns whether it is
/// talking to a model or a kernel, which is what keeps one scenario definition meaningful on
/// both.
pub trait Backend {
    fn kind(&self) -> BackendKind;

    /// Whether this backend can run a step. Pure: called for every step before any of them run.
    fn supports(&self, step: &Step) -> StepSupport;

    /// The desired state currently in force.
    fn plan(&self) -> PolicyPlan;

    /// Run one reconcile pass; returns `(desired, observed, converged)`.
    fn tick(&mut self) -> Result<(u64, u64, bool)>;

    /// The controller's current `(desired, observed, converged)` without running a pass.
    ///
    /// Read straight after every step so a `StepRecord` carries the generations that were
    /// actually published at that moment, rather than numbers reconstructed afterwards from the
    /// bundle — a reconstruction can only ever agree with itself.
    fn tick_free_status(&mut self) -> Result<(u64, u64, bool)>;

    /// Hand the controller a different desired state.
    fn plan_change(&mut self, variant: PlanVariant) -> Result<()>;

    /// Publish a resolver answer into the kernel's dynamic set for `to`, and into the
    /// configuration-level view of what is authorized.
    fn learn_dynamic(
        &mut self,
        domain: &'static str,
        ip: std::net::IpAddr,
        to: SteerTo,
    ) -> Result<()>;

    /// Withdraw one.
    fn forget_dynamic(&mut self, ip: std::net::IpAddr, to: SteerTo) -> Result<()>;
    fn steer_direct(&mut self, dst: std::net::IpAddr, on: bool) -> Result<()>;

    fn inject_fault(&mut self, fault: &ScenarioFault, declared: bool) -> Result<()>;
    fn recover_fault(&mut self, fault: &ScenarioFault) -> Result<()>;

    /// An independent read, for precondition checking.
    fn readback(&mut self) -> Result<Readback>;

    /// Send a probe. `unavailable` is recomputed per step by the driver.
    fn probe(
        &mut self,
        spec: &ProbeSpec,
        unavailable: &[crate::config::EgressTarget],
        by_label: &std::collections::BTreeMap<&'static str, FlowId>,
    ) -> Result<log::ProbeRecord>;

    /// Create a batch of flows, returning one record per flow.
    ///
    /// One call rather than `count` calls to `probe`: five hundred process spawns take longer
    /// than the reconcile pass a burst is supposed to overlap with, so the batch has to leave
    /// this process once and stay individually accountable inside the driver that runs it.
    fn open_flows(
        &mut self,
        spec: &FlowsSpec,
        unavailable: &[crate::config::EgressTarget],
        step: usize,
    ) -> Result<Vec<crate::verify::harness::flows::FlowRecord>>;

    /// Stop the reconciler and start a cold one over the live data plane, rotating the segment.
    fn restart_controller(&mut self, reason: &str) -> Result<()>;

    /// Write the scenario's own definition beside its evidence.
    ///
    /// Separate from the bundle's `ScenarioRecorded` event, which the producers already use for
    /// tier-level metadata: this is the *replayable* description, and putting it in an artifact
    /// rather than in mutable writer state is what keeps it out of the verifier's semantics —
    /// nothing in `crates/evidence` reads it, and nothing should.
    fn record_definition(&mut self, json: &[u8]) -> Result<()>;

    /// The laboratory this backend built, if it built one.
    fn lab_spec(&self) -> Option<serde_json::Value> {
        None
    }

    /// Seal the evidence and grade every segment.
    fn finish(&mut self) -> Result<Vec<log::SegmentVerdict>>;
}

/// What a scenario *was*, written beside its evidence so a failed run can be reproduced.
///
/// The expanded step list rather than the groups: a diagnostic indexes into the expanded list,
/// and a `Repeat` that somebody later changed from three to four would silently renumber every
/// step after it. Expansion is a pure function today — `expanding_a_scenario_does_not_read_the_seed`
/// enforces that — so persisting the result is currently belt and braces; it stops being so the
/// moment any scenario expands from a seed, and the file is the thing that would make such a run
/// reproducible rather than merely re-runnable.
///
/// Carries no key material by construction: the lab spec is derived from addresses and interface
/// names, and every key this run uses was generated at start-up and lives in `deployment::Keys`,
/// which has no `Serialize`. `a_scenario_definition_carries_no_secret_material` is the guard.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ScenarioDefinition {
    pub scenario: String,
    pub why: String,
    pub backend: String,
    pub profile: String,
    pub template: String,
    pub seed: u64,
    pub workload: Option<profile::Workload>,
    /// The topology this ran against, where the backend has one.
    pub lab: Option<serde_json::Value>,
    /// Every step, in the order they ran.
    pub steps: Vec<String>,
}

/// Every scenario that belongs to a profile.
///
/// One place that answers "what does this job run", so a scenario cannot be added to the library
/// and quietly belong to nothing. The functional set is the ordered sequences; the concurrency
/// set is the ones that need many flows alive at once; soak is the concurrency set again, and the
/// difference is entirely in [`profile::Workload`] and how many times a runner repeats it —
/// deliberately, because a soak that ran *different* scenarios would be testing something the
/// bounded job never checked.
pub fn scenarios_for(p: profile::Profile) -> Vec<Scenario> {
    match p {
        profile::Profile::Functional => library::scenarios(),
        profile::Profile::Concurrency | profile::Profile::Soak => concurrency::scenarios(),
    }
}

/// One scenario: an ordering, and what it is meant to prove.
pub struct Scenario {
    pub name: &'static str,
    pub why: &'static str,
    pub backends: Backends,
    pub plan: PlanVariant,
    /// Which execution budget this scenario belongs to.
    ///
    /// Stated on the scenario rather than inferred from which module it lives in, so
    /// `scenarios_for` and the persisted definition cannot disagree about it.
    pub profile: profile::Profile,
    /// The smallest laboratory that can prove this scenario's property.
    ///
    /// Stated rather than inferred, and stated per scenario rather than per tier: every extra
    /// namespace costs wall-clock on a kernel job that already runs single-threaded, and a
    /// scenario asking for `FullLab` when `SingleManagedTarget` would do hides which part of the
    /// topology is actually load-bearing for it. Ignored by the fake backend, which has no
    /// topology at all.
    pub template: crate::verify::harness::lab::Template,
    pub groups: Vec<StepGroup>,
    /// Extra assertions over the graded segments.
    pub extra: Option<fn(&log::ScenarioOutcome)>,
}

impl Scenario {
    /// The steps that actually run — expansion is done once, and the expanded list is what a
    /// diagnostic indexes into. A step index that points at nothing is worse than no index.
    /// This scenario's replayable definition, at the scale it is about to run at.
    pub fn definition(
        &self,
        backend: BackendKind,
        seed: u64,
        lab: Option<serde_json::Value>,
    ) -> ScenarioDefinition {
        ScenarioDefinition {
            scenario: self.name.to_string(),
            why: self.why.to_string(),
            backend: backend.as_str().to_string(),
            profile: self.profile.as_str().to_string(),
            template: format!("{:?}", self.template),
            seed,
            workload: Some(profile::Workload::from_env(self.profile)),
            lab,
            steps: self.expanded().iter().map(|s| s.describe()).collect(),
        }
    }

    pub fn expanded(&self) -> Vec<Step> {
        StepGroup::expand(&self.groups)
    }

    /// Reject shapes that could only ever pass vacuously.
    ///
    /// Deliberately *narrow*. The tempting rule — "reject `Fault` followed by `Tick` followed by
    /// a probe expecting faulted behaviour" — is wrong: `Fault -> Tick -> repair fails -> damage
    /// remains -> Probe` is exactly the kind of timeline this tier exists for. Whether the
    /// damage survived is a run-time question, answered by an independent readback at the probe,
    /// not a question about step shape.
    pub fn validate(&self) -> Result<()> {
        let steps = self.expanded();
        let mut faults: Vec<&ScenarioFault> = Vec::new();
        for (i, step) in steps.iter().enumerate() {
            match step {
                Step::Fault(f) | Step::UndeclaredFault(f) => faults.push(f),
                Step::RecoverFault(r) => {
                    let target = match r {
                        FaultRef::Last => faults.last().copied(),
                        FaultRef::Nth(n) => faults.get(*n as usize).copied(),
                    };
                    let Some(f) = target else {
                        anyhow::bail!(
                            "{}: step {i} recovers {r:?}, but no such fault has been injected",
                            self.name
                        );
                    };
                    if !f.repaired_by_reconciliation() {
                        anyhow::bail!(
                            "{}: step {i} recovers {}, which reconciliation cannot repair — the \
                             scenario would report a repair that never happened",
                            self.name,
                            f.name()
                        );
                    }
                }
                Step::OpenFlows(spec) | Step::BurstFlows(spec) => {
                    // A batch cannot prove a drop, so it must not claim one. `DropWitness` reads
                    // the kill-switch counters around a *single* packet; with hundreds in flight
                    // a counter delta says how many were dropped and nothing about which, and
                    // attributing it to whichever flows went unobserved would be manufacturing
                    // per-flow proof out of an aggregate. Such an expectation could only ever
                    // come back `Inconclusive`, so it is rejected here rather than producing an
                    // undecided run somebody has to investigate.
                    if spec.expect == vpngw_evidence::dataplane::FlowExpectation::Dropped {
                        anyhow::bail!(
                            "{}: step {i} asks a batch of {} flows to expect Dropped, which no \
                             batch can prove — the kill-switch counters cannot say which flow \
                             they counted. Use a single Probe for a drop claim; a batch proves \
                             the safety property instead, which needs only positive sightings.",
                            self.name,
                            spec.count
                        );
                    }
                    if spec.count == 0 {
                        anyhow::bail!(
                            "{}: step {i} creates zero flows, and every assertion over an empty \
                             group is vacuously true",
                            self.name
                        );
                    }
                }
                Step::Probe(p) => {
                    if let Some(origin) = p.continues {
                        let known = steps[..i].iter().any(
                            |s| matches!(s, Step::Probe(q) if q.label == origin),
                        );
                        if !known {
                            anyhow::bail!(
                                "{}: probe `{}` continues `{origin}`, which no earlier probe \
                                 defines",
                                self.name,
                                p.label
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::harness::plans;

    fn readback(a_route: bool, b_route: bool, a_link: bool, b_link: bool) -> Readback {
        Readback {
            policy_rules_present: true,
            killswitch_present: true,
            device_present: true,
            target_route_present: [("airvpn".to_string(), a_route), ("us".to_string(), b_route)]
                .into_iter()
                .collect(),
            target_link_present: [("airvpn".to_string(), a_link), ("us".to_string(), b_link)]
                .into_iter()
                .collect(),
        }
    }

    /// A precondition check answers about the target the fault names.
    ///
    /// The single boolean this replaced answered "does *some* target still have a route", which
    /// is true whenever the undamaged one does. A probe claiming to exercise a broken `us` would
    /// then have sailed through the check on `airvpn`'s health and graded a path nobody had
    /// touched — the vacuous pass, arriving through the one mechanism built to stop it.
    #[test]
    fn a_precondition_asks_about_the_target_the_fault_names() {
        let plan = plans::plan_for(&plans::two_upstream());
        let broke_us = ScenarioFault::UpstreamRouteLost(FaultTarget::Named("us"));

        // `us` is broken, `airvpn` is healthy: the damage is still visible.
        assert!(readback(true, false, true, true).still_shows(&broke_us, &plan));
        // Repaired: it is not.
        assert!(!readback(true, true, true, true).still_shows(&broke_us, &plan));
        // And the other target's health is not evidence either way about this one.
        assert!(!readback(false, true, true, true).still_shows(&broke_us, &plan));
    }

    #[test]
    fn a_link_fault_is_confirmed_by_its_own_targets_link() {
        let plan = plans::plan_for(&plans::two_upstream());
        let broke_us = ScenarioFault::UpstreamLinkLost(FaultTarget::Named("us"));
        assert!(readback(true, true, true, false).still_shows(&broke_us, &plan));
        assert!(!readback(true, true, false, true).still_shows(&broke_us, &plan));
    }

    /// A target missing from the readback reads as absent, never as present.
    ///
    /// Fail-closed for a *precondition* means the opposite of fail-closed for traffic: an
    /// unanswerable question must not be resolved in favour of "the damage is still there",
    /// because that is the direction that lets a repaired gateway be graded as a broken one.
    /// Here absence means the route is gone, which makes `still_shows` true — so the scenario
    /// proceeds. The protection against *that* is `can_confirm`, which names the faults this
    /// readback cannot speak about at all.
    #[test]
    fn a_target_absent_from_the_readback_is_not_reported_as_healthy() {
        let plan = plans::plan_for(&plans::two_upstream());
        let empty = Readback::default();
        assert!(!empty.route_present(&FaultTarget::Named("us"), &plan));
        assert!(!empty.route_present(&FaultTarget::Default, &plan));
        // A name the plan does not carry cannot be resolved, so nothing is claimed about it.
        assert!(!empty.route_present(&FaultTarget::Named("ghost"), &plan));
    }

    /// Damage this readback cannot see is declared, not guessed.
    #[test]
    fn undecidable_damage_is_still_undecidable() {
        for f in [
            ScenarioFault::CtSaveLost,
            ScenarioFault::DirectSetFlushed,
            ScenarioFault::PeerLost("k".into()),
        ] {
            assert!(!Readback::can_confirm(&f), "{}", f.describe());
        }
        assert!(Readback::can_confirm(&ScenarioFault::route_lost()));
    }
}
