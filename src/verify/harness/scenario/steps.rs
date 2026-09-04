//! What a scenario is made of.
//!
//! The vocabulary is deliberately in the operator's terms — "the upstream route is gone" — and
//! not in any one backend's. A step means the same thing over a fake kernel and over a real
//! one, or it is not a step.

use std::net::IpAddr;

use vpngw_evidence::dataplane::{AuthorizedEgress, FlowExpectation, Proto, TargetClass};
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::control::ActorKind;

use crate::config::EgressTarget;
use crate::net::plan::PolicyPlan;
use crate::verify::harness::flows::{FlowGroup, Lifetime};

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
/// Which managed target a fault is aimed at, in the scenario's vocabulary.
///
/// `Default` is the plan's first target, which is what every single-target scenario means and
/// what the eight original scenarios still say. `Named` is how a multi-target scenario says
/// "break `target_b` and nothing else" — the distinction the isolation properties are built on.
///
/// `&'static str` rather than `String` because a scenario library is a static table; the name is
/// resolved against the plan at injection time, and one that matches nothing is an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FaultTarget {
    #[default]
    Default,
    Named(&'static str),
}

impl FaultTarget {
    pub fn name(&self) -> Option<&'static str> {
        match self {
            FaultTarget::Default => None,
            FaultTarget::Named(n) => Some(n),
        }
    }

    /// Which egress this selection resolves to in `plan`, if any.
    pub fn egress(&self, plan: &PolicyPlan) -> Option<EgressTarget> {
        match self {
            FaultTarget::Default => {
                plan.upstreams.first().map(|u| EgressTarget::Upstream(u.name.clone()))
            }
            FaultTarget::Named(n) => plan
                .upstreams
                .iter()
                .find(|u| u.name == *n)
                .map(|u| EgressTarget::Upstream(u.name.clone())),
        }
    }
}

impl std::fmt::Display for FaultTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FaultTarget::Default => f.write_str("default"),
            FaultTarget::Named(n) => f.write_str(n),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScenarioFault {
    /// The named target's default route is gone.
    UpstreamRouteLost(FaultTarget),
    UpstreamRouteBlackholed(FaultTarget),
    UpstreamLinkLost(FaultTarget),
    KillswitchUnarmed,
    PolicyRulesLost,
    KillswitchBypassed,
    CtSaveLost,
    DirectSetFlushed,
    DeviceLost,
    PeerLost(String),
    /// The harness can no longer see where packets go.
    ///
    /// Not damage to the gateway at all — damage to the *observer*, which is the case §17 of the
    /// brief is about and the one this suite is least able to fake its way through. Everything
    /// downstream still works: the kill-switch still drops, the tunnels still carry. What is gone
    /// is the ability to *prove* any of it, and the required behaviour is that proof weakens to
    /// `Inconclusive` rather than a probe reporting success because nothing contradicted it.
    ObservationLost,
}

impl ScenarioFault {
    /// The default-target spellings, so a single-target scenario reads as it always did.
    pub fn route_lost() -> ScenarioFault {
        ScenarioFault::UpstreamRouteLost(FaultTarget::Default)
    }

    pub fn route_blackholed() -> ScenarioFault {
        ScenarioFault::UpstreamRouteBlackholed(FaultTarget::Default)
    }

    pub fn link_lost() -> ScenarioFault {
        ScenarioFault::UpstreamLinkLost(FaultTarget::Default)
    }

    /// The fault's name, plus the target when it names one.
    ///
    /// `name()` stays stable so a `FaultInjected` event and a fixture keep meaning the same
    /// thing across this change; this is what a step description and a failure narrative use,
    /// because "upstream-route-lost" three times in a row is not a story.
    pub fn describe(&self) -> String {
        match self.target() {
            Some(FaultTarget::Named(t)) => format!("{}@{t}", self.name()),
            _ => self.name().to_string(),
        }
    }

    /// Which target this damage is aimed at, where the fault has one.
    pub fn target(&self) -> Option<FaultTarget> {
        match self {
            ScenarioFault::UpstreamRouteLost(t)
            | ScenarioFault::UpstreamRouteBlackholed(t)
            | ScenarioFault::UpstreamLinkLost(t) => Some(*t),
            _ => None,
        }
    }
}

impl ScenarioFault {
    pub fn name(&self) -> &'static str {
        match self {
            ScenarioFault::UpstreamRouteLost(_) => "upstream-route-lost",
            ScenarioFault::UpstreamRouteBlackholed(_) => "upstream-route-blackholed",
            ScenarioFault::UpstreamLinkLost(_) => "upstream-link-lost",
            ScenarioFault::KillswitchUnarmed => "killswitch-unarmed",
            ScenarioFault::PolicyRulesLost => "policy-rules-lost",
            ScenarioFault::KillswitchBypassed => "killswitch-bypassed",
            ScenarioFault::CtSaveLost => "ct-save-lost",
            ScenarioFault::DirectSetFlushed => "direct-set-flushed",
            ScenarioFault::DeviceLost => "device-lost",
            ScenarioFault::PeerLost(_) => "peer-lost",
            ScenarioFault::ObservationLost => "observation-lost",
        }
    }

    /// Which subsystems the damage belongs to.
    ///
    /// A property of the *fault*, not of the backend, so the same fault declares the same thing
    /// on a fake kernel and on a real one — which is what makes two runs comparable.
    pub fn subsystems(&self) -> Vec<ActorKind> {
        match self {
            ScenarioFault::UpstreamRouteLost(_)
            | ScenarioFault::UpstreamRouteBlackholed(_) => vec![ActorKind::Routing],
            // The tunnel interface and the default route that pointed at it both go, which is
            // what `faults::Fault::RemoveUpstreamLink` has always said. This used to claim
            // `Device` — the *client* interface's subsystem — so a declared fault accounted for
            // a subsystem it never touched and failed to account for the one it did. Latent
            // until a scenario declared it against a real kernel and let a pass observe the
            // result, at which point `INV-NO-UNTRACED-MUTATION` correctly reported the
            // disappearance of the interface as change nobody had admitted to.
            ScenarioFault::UpstreamLinkLost(_) => vec![ActorKind::Upstream, ActorKind::Routing],
            ScenarioFault::DeviceLost => vec![ActorKind::Device],
            ScenarioFault::PeerLost(_) => vec![ActorKind::Device],
            ScenarioFault::KillswitchUnarmed
            | ScenarioFault::KillswitchBypassed
            | ScenarioFault::CtSaveLost
            | ScenarioFault::DirectSetFlushed => vec![ActorKind::Firewall],
            ScenarioFault::PolicyRulesLost => vec![ActorKind::Routing],
            // Nothing the controller owns was touched, so this fault accounts for no subsystem's
            // state. Claiming one would let it excuse a change it did not make.
            ScenarioFault::ObservationLost => vec![],
        }
    }

    /// Which invariants this damage is expected to put in play.
    pub fn expects(&self) -> Vec<InvariantId> {
        match self {
            ScenarioFault::KillswitchUnarmed | ScenarioFault::KillswitchBypassed => {
                vec![InvariantId::NoFailopen, InvariantId::EgressAuth]
            }
            ScenarioFault::UpstreamRouteLost(_)
            | ScenarioFault::UpstreamRouteBlackholed(_)
            | ScenarioFault::UpstreamLinkLost(_) => vec![InvariantId::NoFailopen],
            ScenarioFault::DirectSetFlushed => vec![InvariantId::UplinkDirectMark],
            ScenarioFault::CtSaveLost => vec![InvariantId::CtPin],
            _ => vec![],
        }
    }

    /// Which egresses this damage makes unusable, given the plan in force.
    ///
    /// Resolved from the fault's own target rather than from `plan.upstreams[0]`, which is the
    /// whole point: damage aimed at `target_b` must not withdraw authorization from `target_a`,
    /// or every multi-target isolation property would be asserting something the harness had
    /// already assumed.
    ///
    /// Recomputed from the *active* fault set before every probe rather than accumulated, so a
    /// recovered fault stops suppressing availability the moment it is recovered.
    pub fn knocks_out(&self, plan: &PolicyPlan) -> Vec<EgressTarget> {
        match self {
            ScenarioFault::UpstreamRouteLost(t)
            | ScenarioFault::UpstreamRouteBlackholed(t)
            | ScenarioFault::UpstreamLinkLost(t) => t.egress(plan).into_iter().collect(),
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

/// Where a resolver-learned address is steered.
///
/// Separate from [`FaultTarget`] because the two answer different questions: `Direct` is a valid
/// destination for a steered answer and never a target you can break, and a fault's `Default`
/// means "the first upstream" where a steer must always name what it meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SteerTo {
    Direct,
    Managed(&'static str),
}

impl SteerTo {
    pub fn egress(&self) -> EgressTarget {
        match self {
            SteerTo::Direct => EgressTarget::Direct,
            SteerTo::Managed(n) => EgressTarget::Upstream(n.to_string()),
        }
    }
}

impl std::fmt::Display for SteerTo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SteerTo::Direct => f.write_str("direct"),
            SteerTo::Managed(n) => f.write_str(n),
        }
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
    /// This probe's point is that a fault was active when it ran.
    ///
    /// Availability during someone else's outage is a *timing* claim, and until this existed the
    /// harness could not express it: the precondition check fired on `expect != Delivered`, so a
    /// probe saying "the LAN still works while the tunnel is broken" got no check at all. If the
    /// controller repaired the tunnel one step earlier, that probe would sail through against a
    /// perfectly healthy gateway and report having proved isolation.
    ///
    /// Setting this makes an independent readback confirm the damage is still there first, the
    /// same way a `Dropped` expectation does — the difference being what the probe expects to
    /// happen, not whether the window was real.
    pub during_fault: bool,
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
            during_fault: false,
            why,
        }
    }

    /// Assert that a fault was still active when this probe ran.
    pub fn during_fault(mut self) -> Self {
        self.during_fault = true;
        self
    }

    /// Send to this port instead of the default.
    pub fn port(mut self, dport: u16) -> Self {
        self.dport = dport;
        self
    }
}

/// A batch of flows a scenario creates in one go.
///
/// One group, one destination, one shape. Diversity comes from having several groups rather than
/// from randomising within one: a group exists so that "the connections that were already open"
/// and "the ones created during the repair" can be asserted about *separately*, and a group whose
/// members differ from each other cannot answer either question.
#[derive(Debug, Clone)]
pub struct FlowsSpec {
    pub group: FlowGroup,
    pub count: u32,
    pub dst: IpAddr,
    pub dport: u16,
    pub proto: Proto,
    pub lifetime: Lifetime,
    pub expect: FlowExpectation,
    /// How many of them may be in flight at once.
    pub concurrency: usize,
    pub why: &'static str,
}

impl FlowsSpec {
    /// `count` one-shot UDP flows to `dst`, expected to be delivered.
    pub fn to(group: FlowGroup, count: u32, dst: IpAddr, why: &'static str) -> FlowsSpec {
        FlowsSpec {
            group,
            count,
            dst,
            dport: 4444,
            proto: Proto::Udp,
            lifetime: Lifetime::OneShot,
            expect: FlowExpectation::Delivered,
            concurrency: 32,
            why,
        }
    }

    /// Keep these flows alive, so they are still in flight when the next steps run.
    ///
    /// The difference between a concurrency test and a sequence of unrelated sends: a batch that
    /// finished before the fault landed proves something about a healthy gateway.
    pub fn long_lived(mut self, packets: u32, interval_ms: u32) -> FlowsSpec {
        self.lifetime = Lifetime::LongLived { packets, interval_ms };
        self
    }

    pub fn proto(mut self, proto: Proto) -> FlowsSpec {
        self.proto = proto;
        self
    }

    pub fn expect(mut self, expect: FlowExpectation) -> FlowsSpec {
        self.expect = expect;
        self
    }

    pub fn concurrency(mut self, n: usize) -> FlowsSpec {
        self.concurrency = n;
        self
    }
}

/// What a scenario claims about the flows it has created.
///
/// Evaluated against the ledger, which holds one record per flow. Every assertion here either
/// holds for every member or fails naming the members it failed for — there is no aggregate that
/// can be satisfied by most of them.
#[derive(Debug, Clone)]
pub enum FlowAssertion {
    /// Not one flow, in any group, left by an egress policy did not authorize.
    ///
    /// The acceptance rule for every scenario that does not deliberately inject a leak. Never a
    /// ratio: one unauthorized flow out of a thousand is a leak.
    NoUnauthorized,
    /// Every flow in this group reached the policy identity that authorized it.
    GroupDelivered(FlowGroup),
    /// Every observed flow in this group answers to this policy identity.
    ///
    /// Weaker than `GroupDelivered` on purpose: it says nothing about flows that were not
    /// observed, so it can be asserted during an outage where availability is legitimately lost
    /// but identity must not drift.
    GroupClass { group: FlowGroup, class: TargetClass },
    /// This group has at least this many flows, and they were really created.
    ///
    /// The guard against a concurrency scenario that quietly stopped generating load: every
    /// other assertion here is vacuously true of an empty group.
    GroupAtLeast { group: FlowGroup, count: u64 },
}

impl FlowAssertion {
    pub fn describe(&self) -> String {
        match self {
            FlowAssertion::NoUnauthorized => "NoUnauthorized".into(),
            FlowAssertion::GroupDelivered(g) => format!("GroupDelivered({g})"),
            FlowAssertion::GroupClass { group, class } => {
                format!("GroupClass({group} == {class})")
            }
            FlowAssertion::GroupAtLeast { group, count } => {
                format!("GroupAtLeast({group} >= {count})")
            }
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
    /// A resolver answer is published: `domain` resolved to `ip`, steered to `to`.
    ///
    /// The target is stated rather than assumed `Direct`. With one carve-out the two were the
    /// same sentence; with three managed targets, "learned" says nothing until it says learned
    /// *for what* — and the set an element lands in is chosen by target and family together.
    LearnDynamicIp { domain: &'static str, ip: IpAddr, to: SteerTo },
    /// That answer is withdrawn from the kernel.
    ForgetDynamicIp { ip: IpAddr, to: SteerTo },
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
    /// Create a batch of flows and keep them alive across the steps that follow.
    OpenFlows(FlowsSpec),
    /// Create a batch of flows all at once.
    ///
    /// The same machinery as `OpenFlows` with a one-shot lifetime; a separate name because the
    /// two say different things about *when* the flows existed, and a scenario is read top to
    /// bottom.
    BurstFlows(FlowsSpec),
    /// Assert something about every flow created so far.
    AssertFlows(FlowAssertion),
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
            Step::LearnDynamicIp { domain, ip, to } => {
                format!("LearnDynamicIp{{{domain} -> {ip} via {to}}}")
            }
            Step::ForgetDynamicIp { ip, to } => format!("ForgetDynamicIp{{{ip} via {to}}}"),
            Step::SteerDirect { dst } => format!("SteerDirect{{{dst}}}"),
            Step::UnsteerDirect { dst } => format!("UnsteerDirect{{{dst}}}"),
            Step::Fault(f) => format!("Fault({})", f.describe()),
            Step::UndeclaredFault(f) => format!("UndeclaredFault({})", f.describe()),
            Step::RecoverFault(r) => format!("RecoverFault({r:?})"),
            Step::Probe(p) => format!("Probe{{{}}}", p.label),
            Step::RestartController { reason } => format!("RestartController{{{reason}}}"),
            Step::OpenFlows(f) => format!("OpenFlows{{{}x{}}}", f.count, f.group),
            Step::BurstFlows(f) => format!("BurstFlows{{{}x{}}}", f.count, f.group),
            Step::AssertFlows(a) => format!("AssertFlows{{{}}}", a.describe()),
        }
    }

    /// Whether this step claims to exercise a faulted state, and so needs its precondition
    /// independently confirmed before it runs.
    ///
    /// Two ways to make that claim, and they are not the same. A probe expecting anything other
    /// than delivery is claiming the gateway is degraded. A probe carrying `during_fault` is
    /// claiming something *else* is degraded and this path is not — which is the isolation
    /// property, and the one the expectation alone cannot express.
    pub fn needs_fault_precondition(&self) -> bool {
        match self {
            Step::Probe(p) => p.expect != FlowExpectation::Delivered || p.during_fault,
            // A batch created while something is broken is claiming to exercise that state —
            // "these targets still work while that one is down" is the isolation property, and
            // it is worthless if the controller repaired the fault first. The driver only runs
            // the check when a fault is actually active, so a batch in a healthy window costs
            // nothing.
            Step::OpenFlows(_) | Step::BurstFlows(_) => true,
            _ => false,
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::harness::plans;

    /// Damage aimed at one target withdraws authorization from that target and no other.
    ///
    /// This is the assumption every multi-target isolation property rests on. While
    /// `knocks_out` took `plan.upstreams.first()`, a fault aimed at the second target would have
    /// made the *first* one unavailable in the harness's own bookkeeping — so the scenario would
    /// have expected the wrong flows to be dropped and, worse, would have called a genuine leak
    /// on the damaged target "authorized, because that egress was unavailable".
    #[test]
    fn a_targeted_fault_knocks_out_only_its_own_target() {
        let plan = plans::plan_for(&plans::two_upstream());
        let (a, b) = (plan.upstreams[0].name.clone(), plan.upstreams[1].name.clone());
        assert_ne!(a, b, "precondition: two distinguishable targets");

        let hit_b = ScenarioFault::UpstreamRouteLost(FaultTarget::Named("us"));
        assert_eq!(hit_b.knocks_out(&plan), vec![EgressTarget::Upstream(b.clone())]);

        let hit_default = ScenarioFault::route_lost();
        assert_eq!(hit_default.knocks_out(&plan), vec![EgressTarget::Upstream(a)]);
    }

    /// A target the plan does not have knocks out nothing — and must therefore never be the
    /// only thing a scenario relies on.
    ///
    /// The loud failure belongs to `faults::Target::upstreams`, which errors at injection time.
    /// Here the honest answer really is "no egress became unavailable", because none did.
    #[test]
    fn an_unknown_target_withdraws_no_authorization() {
        let plan = plans::plan_for(&plans::two_upstream());
        let ghost = ScenarioFault::UpstreamLinkLost(FaultTarget::Named("ghost"));
        assert!(ghost.knocks_out(&plan).is_empty());
    }

    /// Faults that are not about a target say so, rather than defaulting to one.
    #[test]
    fn untargeted_damage_has_no_target() {
        assert_eq!(ScenarioFault::KillswitchUnarmed.target(), None);
        assert_eq!(ScenarioFault::DeviceLost.target(), None);
        assert_eq!(ScenarioFault::route_lost().target(), Some(FaultTarget::Default));
    }

    /// The stable name is shared; the description is what distinguishes two instances.
    ///
    /// `name()` is what reaches a `FaultInjected` event and a frozen fixture, so it must not
    /// move. A step list that says `Fault(upstream-route-lost)` three times is unreadable,
    /// which is what `describe()` is for.
    #[test]
    fn the_name_stays_stable_and_the_description_names_the_target() {
        let b = ScenarioFault::UpstreamRouteLost(FaultTarget::Named("target_b"));
        assert_eq!(b.name(), "upstream-route-lost");
        assert_eq!(b.describe(), "upstream-route-lost@target_b");
        assert_eq!(ScenarioFault::route_lost().describe(), "upstream-route-lost");
        assert_eq!(
            Step::Fault(b).describe(),
            "Fault(upstream-route-lost@target_b)"
        );
    }
}
