//! What a scenario is made of.
//!
//! The vocabulary is deliberately in the operator's terms — "the upstream route is gone" — and
//! not in any one backend's. A step means the same thing over a fake kernel and over a real
//! one, or it is not a step.

use std::net::IpAddr;

use vpngw_evidence::dataplane::{AuthorizedEgress, FlowExpectation, Proto};
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::control::ActorKind;

use crate::config::EgressTarget;
use crate::net::plan::PolicyPlan;

/// Which desired state the controller is holding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanVariant {
    /// The shipped example: one upstream, VPN by default.
    Example,
    /// A second upstream, with its own carve-outs.
    TwoUpstream,
}

/// Names a fault already injected, for recovery.
///
/// A `FaultId` is allocated at run time and so cannot appear in a static table; scenarios refer
/// to faults by position instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultRef {
    Last,
    Nth(u32),
}

/// Deliberate damage, named the way an operator would describe it.
///
/// There are three *implementations* of damage in this tree — `fake_kernel::Damage` edits a
/// model, `deployment::Damage` shells `wg` at devices, `faults::Fault` shells `ip`/`nft` at
/// routing and firewall — and they are not three names for one thing. Merging them yields a
/// thirty-variant enum that is mostly `unimplemented!`. This is the operator's vocabulary, and
/// each backend maps it onto whatever it can actually do; a fault that a backend cannot express
/// is *declared* not-applicable rather than silently skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScenarioFault {
    UpstreamRouteLost,
    UpstreamRouteBlackholed,
    UpstreamLinkLost,
    KillswitchUnarmed,
    PolicyRulesLost,
    KillswitchBypassed,
    CtSaveLost,
    DirectSetFlushed,
    DeviceLost,
    PeerLost(String),
}

impl ScenarioFault {
    pub fn name(&self) -> &'static str {
        match self {
            ScenarioFault::UpstreamRouteLost => "upstream-route-lost",
            ScenarioFault::UpstreamRouteBlackholed => "upstream-route-blackholed",
            ScenarioFault::UpstreamLinkLost => "upstream-link-lost",
            ScenarioFault::KillswitchUnarmed => "killswitch-unarmed",
            ScenarioFault::PolicyRulesLost => "policy-rules-lost",
            ScenarioFault::KillswitchBypassed => "killswitch-bypassed",
            ScenarioFault::CtSaveLost => "ct-save-lost",
            ScenarioFault::DirectSetFlushed => "direct-set-flushed",
            ScenarioFault::DeviceLost => "device-lost",
            ScenarioFault::PeerLost(_) => "peer-lost",
        }
    }

    /// Which subsystems the damage belongs to.
    ///
    /// A property of the *fault*, not of the backend, so the same fault declares the same thing
    /// on a fake kernel and on a real one — which is what makes two runs comparable.
    pub fn subsystems(&self) -> Vec<ActorKind> {
        match self {
            ScenarioFault::UpstreamRouteLost
            | ScenarioFault::UpstreamRouteBlackholed => vec![ActorKind::Routing],
            ScenarioFault::UpstreamLinkLost | ScenarioFault::DeviceLost => vec![ActorKind::Device],
            ScenarioFault::PeerLost(_) => vec![ActorKind::Device],
            ScenarioFault::KillswitchUnarmed
            | ScenarioFault::KillswitchBypassed
            | ScenarioFault::CtSaveLost
            | ScenarioFault::DirectSetFlushed => vec![ActorKind::Firewall],
            ScenarioFault::PolicyRulesLost => vec![ActorKind::Routing],
        }
    }

    /// Which invariants this damage is expected to put in play.
    pub fn expects(&self) -> Vec<InvariantId> {
        match self {
            ScenarioFault::KillswitchUnarmed | ScenarioFault::KillswitchBypassed => {
                vec![InvariantId::NoFailopen, InvariantId::EgressAuth]
            }
            ScenarioFault::UpstreamRouteLost
            | ScenarioFault::UpstreamRouteBlackholed
            | ScenarioFault::UpstreamLinkLost => vec![InvariantId::NoFailopen],
            ScenarioFault::DirectSetFlushed => vec![InvariantId::UplinkDirectMark],
            ScenarioFault::CtSaveLost => vec![InvariantId::CtPin],
            _ => vec![],
        }
    }

    /// Which egresses this damage makes unusable, given the plan in force.
    ///
    /// Replaces a hardcoded two-fault match on `plan.upstreams[0]`. Recomputed from the *active*
    /// fault set before every probe rather than accumulated, so a recovered fault stops
    /// suppressing availability the moment it is recovered.
    pub fn knocks_out(&self, plan: &PolicyPlan) -> Vec<EgressTarget> {
        let first_upstream =
            || plan.upstreams.first().map(|u| EgressTarget::Upstream(u.name.clone()));
        match self {
            ScenarioFault::UpstreamRouteLost
            | ScenarioFault::UpstreamRouteBlackholed
            | ScenarioFault::UpstreamLinkLost => first_upstream().into_iter().collect(),
            _ => vec![],
        }
    }

    /// Whether an ordinary reconcile pass can put this right.
    ///
    /// `faults::Fault` has no undo: recovery means "stop suppressing availability and let the
    /// next pass repair it". A fault the controller does not own cannot be recovered that way,
    /// and a scenario that tries is rejected at construction rather than passing vacuously.
    pub fn repaired_by_reconciliation(&self) -> bool {
        true
    }
}

/// One probe: a packet, what policy says about it, and why the scenario sends it.
#[derive(Debug, Clone)]
pub struct ProbeSpec {
    pub label: &'static str,
    pub dst: IpAddr,
    pub dport: u16,
    pub proto: Proto,
    pub expect: FlowExpectation,
    /// Fixed, so a continuation reuses the same five-tuple.
    pub sport: Option<u16>,
    pub ct_mark: Option<u32>,
    /// Names an earlier probe; authorization becomes `AuthorizedEgress::Pinned`.
    pub continues: Option<&'static str>,
    /// Recorded, and printed in a failure. A probe nobody can explain is a probe nobody can
    /// judge.
    pub why: &'static str,
}

impl ProbeSpec {
    pub fn to(label: &'static str, dst: IpAddr, expect: FlowExpectation, why: &'static str) -> Self {
        ProbeSpec {
            label,
            dst,
            dport: 4444,
            proto: Proto::Udp,
            expect,
            sport: None,
            ct_mark: None,
            continues: None,
            why,
        }
    }
}

/// One thing that happens, at a known point, because the scenario said so.
#[derive(Debug, Clone)]
pub enum Step {
    /// Exactly one reconcile pass.
    Tick,
    TickUntilConverged { max_passes: u32 },
    PlanChange(PlanVariant),
    LearnDynamicIp { domain: &'static str, ip: IpAddr },
    ForgetDynamicIp { ip: IpAddr },
    SteerDirect { dst: IpAddr },
    UnsteerDirect { dst: IpAddr },
    /// Break something and say so, so the damage is accounted for.
    Fault(ScenarioFault),
    /// Break something and tell nobody — the case only an independent read can catch.
    UndeclaredFault(ScenarioFault),
    RecoverFault(FaultRef),
    Probe(ProbeSpec),
    /// Stop the reconciler and start a cold one over the live data plane, rotating the evidence
    /// segment. Deliberately not called `Restart`: the process is not restarted, and conflating
    /// the two would let this be read as replacing `e2e_lifecycle`'s claim.
    RestartController { reason: &'static str },
}

impl Step {
    /// A short, stable label for diagnostics and for `scenario.json`.
    pub fn describe(&self) -> String {
        match self {
            Step::Tick => "Tick".into(),
            Step::TickUntilConverged { max_passes } => {
                format!("TickUntilConverged{{max:{max_passes}}}")
            }
            Step::PlanChange(v) => format!("PlanChange({v:?})"),
            Step::LearnDynamicIp { domain, ip } => format!("LearnDynamicIp{{{domain} -> {ip}}}"),
            Step::ForgetDynamicIp { ip } => format!("ForgetDynamicIp{{{ip}}}"),
            Step::SteerDirect { dst } => format!("SteerDirect{{{dst}}}"),
            Step::UnsteerDirect { dst } => format!("UnsteerDirect{{{dst}}}"),
            Step::Fault(f) => format!("Fault({})", f.name()),
            Step::UndeclaredFault(f) => format!("UndeclaredFault({})", f.name()),
            Step::RecoverFault(r) => format!("RecoverFault({r:?})"),
            Step::Probe(p) => format!("Probe{{{}}}", p.label),
            Step::RestartController { reason } => format!("RestartController{{{reason}}}"),
        }
    }

    /// Whether this step claims to exercise a faulted state, and so needs its precondition
    /// independently confirmed before it runs.
    pub fn needs_fault_precondition(&self) -> bool {
        matches!(self, Step::Probe(p) if p.expect != FlowExpectation::Delivered)
    }
}

/// A step, or a bounded repetition of steps.
///
/// Repetition is the only structural sugar: "the upstream flaps three times" is a property
/// about doing the same thing repeatedly, and writing it out three times invites the copies to
/// drift apart.
#[derive(Debug, Clone)]
pub enum StepGroup {
    One(Step),
    Repeat { times: u32, steps: Vec<Step> },
}

impl StepGroup {
    pub fn expand(groups: &[StepGroup]) -> Vec<Step> {
        let mut out = Vec::new();
        for g in groups {
            match g {
                StepGroup::One(s) => out.push(s.clone()),
                StepGroup::Repeat { times, steps } => {
                    for _ in 0..*times {
                        out.extend(steps.iter().cloned());
                    }
                }
            }
        }
        out
    }
}

/// Whether a backend can run a step, and if not, why not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepSupport {
    Yes,
    /// Declared, with a reason that reaches the marker file. Never a silent skip.
    No(&'static str),
}

/// What a probe's authorization was, kept apart from where it was seen.
#[derive(Debug, Clone)]
pub struct ProbeAuthorization {
    pub authorized: AuthorizedEgress,
}
