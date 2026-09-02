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

pub mod driver;
pub mod fake;
pub mod library;
pub mod log;
pub mod real;
pub mod steps;

use anyhow::Result;

use crate::net::plan::PolicyPlan;
use vpngw_evidence::ids::FlowId;

pub use steps::{
    FaultRef, PlanVariant, ProbeSpec, ScenarioFault, Step, StepGroup, StepSupport,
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
    /// Whether each upstream's default route is present.
    pub upstream_route_present: bool,
    /// Whether the client device exists.
    pub device_present: bool,
    /// Whether the upstream tunnel device exists.
    pub upstream_link_present: bool,
}

impl Readback {
    /// Whether `fault`'s damage is still visible.
    ///
    /// The scenario says "probe during the fault"; this is what makes that claim true rather
    /// than hopeful. A reconcile pass between the fault and the probe repairs the damage, and
    /// without this the probe would test a *healthy* gateway and pass, proving nothing.
    pub fn still_shows(&self, fault: &ScenarioFault) -> bool {
        match fault {
            ScenarioFault::UpstreamRouteLost | ScenarioFault::UpstreamRouteBlackholed => {
                !self.upstream_route_present
            }
            ScenarioFault::UpstreamLinkLost => !self.upstream_link_present,
            ScenarioFault::DeviceLost => !self.device_present,
            ScenarioFault::KillswitchUnarmed | ScenarioFault::KillswitchBypassed => {
                !self.killswitch_present
            }
            ScenarioFault::PolicyRulesLost => !self.policy_rules_present,
            // Damage this readback cannot see. Reported as "cannot confirm" by the driver
            // rather than assumed present, which would be the vacuous pass all over again.
            ScenarioFault::CtSaveLost
            | ScenarioFault::DirectSetFlushed
            | ScenarioFault::PeerLost(_) => false,
        }
    }

    /// Whether this readback is able to speak about `fault` at all.
    pub fn can_confirm(fault: &ScenarioFault) -> bool {
        !matches!(
            fault,
            ScenarioFault::CtSaveLost
                | ScenarioFault::DirectSetFlushed
                | ScenarioFault::PeerLost(_)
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

    fn learn_dynamic(&mut self, domain: &'static str, ip: std::net::IpAddr) -> Result<()>;
    fn forget_dynamic(&mut self, ip: std::net::IpAddr) -> Result<()>;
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

    /// Stop the reconciler and start a cold one over the live data plane, rotating the segment.
    fn restart_controller(&mut self, reason: &str) -> Result<()>;

    /// Seal the evidence and grade every segment.
    fn finish(&mut self) -> Result<Vec<log::SegmentVerdict>>;
}

/// One scenario: an ordering, and what it is meant to prove.
pub struct Scenario {
    pub name: &'static str,
    pub why: &'static str,
    pub backends: Backends,
    pub plan: PlanVariant,
    pub groups: Vec<StepGroup>,
    /// Extra assertions over the graded segments.
    pub extra: Option<fn(&log::ScenarioOutcome)>,
}

impl Scenario {
    /// The steps that actually run — expansion is done once, and the expanded list is what a
    /// diagnostic indexes into. A step index that points at nothing is worse than no index.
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
