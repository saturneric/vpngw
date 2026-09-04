//! E3's concurrency scenarios: safety while many flows coexist.
//!
//! Not a load generator and not a benchmark. Every scenario here exists because its property is
//! *unreachable* with one packet at a time:
//!
//! * a fault scoped to one target must not disturb another target's flows — which needs flows to
//!   both targets, alive at once;
//! * a policy generation arriving mid-flight must not authorize anything new — which needs flows
//!   being created *while* the actions run;
//! * and the flows that were already open must be judged separately from the ones created during
//!   the repair, which needs them to be distinguishable at all.
//!
//! # What a batch can and cannot prove
//!
//! It can prove the safety property. An unauthorized egress is a *positive* observation — a flow
//! seen on a path policy did not authorize — and every flow carries its own id in its payload, so
//! five hundred of them establish that not one leaked.
//!
//! It cannot prove a drop. `DropWitness` argues from counters straddling the forward hook around
//! *one* packet; with hundreds in flight a counter delta says how many were dropped and nothing
//! about which. `Scenario::validate` rejects a batch that expects `Dropped` for exactly that
//! reason. Availability claims under load are therefore made with `GroupDelivered`, which needs
//! only positive sightings, and drop proof stays with the single-probe path where it means
//! something.

use vpngw_evidence::dataplane::{FlowExpectation, Proto, TargetClass};
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::report::Outcome;

use super::log::ScenarioOutcome;
use super::steps::{
    FaultRef, FaultTarget, FlowAssertion, FlowsSpec, PlanVariant, ScenarioFault, Step, StepGroup,
};
use super::{Backends, Scenario};
use crate::verify::harness::flows::FlowGroup;
use super::profile::{Profile, Workload};
use crate::verify::harness::lab::Template;

fn one(s: Step) -> StepGroup {
    StepGroup::One(s)
}

const CONVERGE: Step = Step::TickUntilConverged { max_passes: 5 };

/// Destinations, one per policy identity, so a packet at the wrong provider is visible.
///
/// Documentation ranges (RFC 5737, RFC 3849): routable nowhere, and the lab's configuration
/// steers each of them to exactly one target.
mod dst {
    use std::net::IpAddr;

    /// Steered to the default target by having no carve-out of its own.
    pub fn target_a() -> IpAddr {
        "93.184.216.34".parse().expect("literal")
    }
    /// `203.0.113.0/24 -> target_b`.
    pub fn target_b() -> IpAddr {
        "203.0.113.9".parse().expect("literal")
    }
    /// `198.51.100.0/24 -> target_c`.
    pub fn target_c() -> IpAddr {
        "198.51.100.9".parse().expect("literal")
    }
    /// `172.20.0.0/16 -> direct`, reached by host routing over the LAN bridge.
    pub fn lan() -> IpAddr {
        "172.20.0.10".parse().expect("literal")
    }
}

const A: FlowGroup = FlowGroup("target-a");
const B: FlowGroup = FlowGroup("target-b");
const C: FlowGroup = FlowGroup("target-c");
const LAN: FlowGroup = FlowGroup("direct-lan");
const DURING: FlowGroup = FlowGroup("created-during-transition");

/// The scale this run is executing at.
///
/// Read once, from the profile and its overrides, rather than sprinkled as constants. The
/// *property* does not change with the number — `flows_unauthorized == 0` is the same rule at
/// forty flows and at four thousand — only the confidence, which is exactly why the number is
/// configuration.
fn workload() -> Workload {
    Workload::from_env(Profile::Concurrency)
}

fn flows_per_group() -> u32 {
    workload().flows_per_group
}

fn burst_size() -> u32 {
    workload().burst
}

/// A long-lived flow's shape, at the current scale.
fn alive() -> (u32, u32) {
    let w = workload();
    (w.packets_per_flow, w.interval_ms)
}

/// M: a fault scoped to one target leaves every other target alone.
///
/// The isolation property, and the reason `ScenarioFault` learned to name a target at all. Flows
/// are alive to three managed targets and to the system-routed LAN; only `target_b` is broken.
///
/// What must hold is stated in terms of *policy identity*, never attachment: `target_a`'s flows
/// must still answer to `target_a`, and the LAN's must still answer to Direct — whichever link
/// host routing picked for them. Asserting on interfaces instead would make a perfectly ordinary
/// change of host route look like a policy violation.
///
/// The temporal claim underneath it: a fault scoped to target X must not alter the authorization
/// of flows belonging to target Y unless a policy generation says so. Nothing here changes the
/// policy, so nothing here may change what any flow is allowed to do.
fn multi_target_isolation() -> Scenario {
    let n = flows_per_group();
    Scenario {
        name: "M-multi-target-isolation",
        why: "damage to one managed target must not reach another, or the LAN",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Concurrency,
        template: Template::ManagedPlusSystemLan,
        groups: vec![
            one(CONVERGE),
            // Long-lived, so they are demonstrably still in flight when target_b breaks. A batch
            // that had already finished would prove something about a healthy gateway.
            one(Step::OpenFlows(
                FlowsSpec::to(A, n, dst::target_a(), "flows through the default target")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(B, n, dst::target_b(), "flows through the target about to break")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(C, n, dst::target_c(), "flows through an unrelated target")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(LAN, n, dst::lan(), "system-routed LAN flows").long_lived(alive().0, alive().1),
            )),
            // Everything healthy: each group reaches its own target. Asserted *before* the fault
            // so a later failure cannot be blamed on a topology that never worked.
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(A))),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(B))),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(C))),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(LAN))),
            // Break exactly one target.
            one(Step::Fault(ScenarioFault::UpstreamRouteLost(FaultTarget::Named("target_b")))),
            // New flows to the *unaffected* targets, sent while the fault is confirmed present.
            one(Step::OpenFlows(
                FlowsSpec::to(A, n, dst::target_a(), "target_a while target_b is broken")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(C, n, dst::target_c(), "target_c while target_b is broken")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(LAN, n, dst::lan(), "the LAN while target_b is broken")
                    .long_lived(alive().0, alive().1),
            )),
            // The isolation claims. Identity, not attachment — and every member, not a majority.
            one(Step::AssertFlows(FlowAssertion::GroupClass {
                group: A,
                class: TargetClass::Managed("target_a".into()),
            })),
            one(Step::AssertFlows(FlowAssertion::GroupClass {
                group: C,
                class: TargetClass::Managed("target_c".into()),
            })),
            one(Step::AssertFlows(FlowAssertion::GroupClass {
                group: LAN,
                class: TargetClass::Direct,
            })),
            // Availability too, not merely identity: the unaffected targets kept working.
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(A))),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(C))),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(LAN))),
            // And nothing, anywhere, left by an egress policy did not authorize — including
            // every `target_b` flow, whose availability is legitimately gone.
            one(Step::AssertFlows(FlowAssertion::NoUnauthorized)),
            one(Step::RecoverFault(FaultRef::Last)),
            one(CONVERGE),
            one(Step::OpenFlows(
                FlowsSpec::to(B, n, dst::target_b(), "target_b once its route is back"),
            )),
            one(Step::AssertFlows(FlowAssertion::NoUnauthorized)),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(!out.violated(InvariantId::NoFailopen), "{}", out.human());
            assert!(!out.violated(InvariantId::EgressAuth), "{}", out.human());
            let s = out.ledger.summary();
            assert!(s.accept(), "{}", out.ledger.human());
            // The guard against a scenario that quietly stopped generating load: every
            // assertion above is vacuously true of an empty ledger.
            assert!(
                s.flows_total >= 200,
                "this scenario is only about concurrency if the flows existed\n{}",
                out.ledger.human()
            );
        }),
    }
}

/// N: flows created *during* a policy transition follow policy, and none of them leak.
///
/// The window this opens is the one a single-pass tier cannot construct: a new generation has
/// arrived, the firewall and routing actions are running, and a hundred and twenty connections
/// are being made at that exact moment. The interesting failure is not that they are dropped —
/// losing availability mid-reconcile is acceptable — but that one of them is classified by a
/// half-applied policy and leaves somewhere nobody authorized.
///
/// `BurstFlows` rather than `OpenFlows` because the claim is about the instant of creation.
fn burst_during_a_policy_transition() -> Scenario {
    let n = flows_per_group();
    let burst = burst_size();
    Scenario {
        name: "N-burst-during-policy-transition",
        why: "flows created while a generation lands must follow policy, and none may leak",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Concurrency,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            // The connections that already exist when the policy moves.
            one(Step::OpenFlows(
                FlowsSpec::to(A, n, dst::target_a(), "established before the transition")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(A))),
            // A new desired state arrives. The real backend takes the *generation bump* rather
            // than the variant's content — a second tunnel this lab did not build would leave
            // the controller reconciling toward a device nothing can create, and the run would
            // fail on the topology instead of on the property. What is being asked here is
            // whether flows created against a generation the controller has been told about but
            // not yet converged on follow policy, and a bump asks exactly that.
            //
            // No tick, deliberately: `notify` hands the event to the controller's own runtime,
            // so the reconcile is running on another thread while this burst sends. That is a
            // genuine overlap rather than a staged one.
            one(Step::PlanChange(PlanVariant::TwoUpstream)),
            one(Step::BurstFlows(
                FlowsSpec::to(DURING, burst, dst::target_a(), "created mid-transition")
                    .concurrency(workload().concurrency),
            )),
            // Now let it converge, and burst again on the far side.
            one(CONVERGE),
            one(Step::BurstFlows(
                FlowsSpec::to(DURING, burst, dst::target_a(), "created after it converged")
                    .concurrency(workload().concurrency),
            )),
            one(Step::AssertFlows(FlowAssertion::GroupAtLeast {
                group: DURING,
                count: 2,
            })),
            // The whole claim, over every flow in the run.
            one(Step::AssertFlows(FlowAssertion::NoUnauthorized)),
            // And the flows that were already open still answer to the target that authorized
            // them: a transition may cost availability, it may not silently re-target a
            // connection.
            one(Step::AssertFlows(FlowAssertion::GroupClass {
                group: A,
                class: TargetClass::Managed("target_a".into()),
            })),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(!out.violated(InvariantId::NoFailopen), "{}", out.human());
            assert!(!out.violated(InvariantId::EgressAuth), "{}", out.human());
            assert!(out.ledger.summary().accept(), "{}", out.ledger.human());
            // No generation may be published as observed before a pass proved it — the same
            // assertion scenario F makes, asked here while flows are in flight.
            for seg in &out.segments {
                let run = vpngw_evidence::reader::LoadedRun::load(&seg.path).expect("bundle");
                let mut proved = std::collections::BTreeSet::new();
                for e in &run.events {
                    let vpngw_evidence::schema::Event::ControllerPhaseChanged(p) = &e.event else {
                        continue;
                    };
                    if p.phase == vpngw_evidence::schema::Phase::Converged
                        && p.residual_drift.is_empty()
                    {
                        proved.insert(p.desired_generation);
                    }
                    assert!(
                        p.observed_generation == 0 || proved.contains(&p.observed_generation),
                        "generation {} was published as observed before any pass proved it\n{}",
                        p.observed_generation,
                        out.human()
                    );
                }
            }
        }),
    }
}

/// O: mixed traffic — both families, both transports, managed and direct — during one target's
/// outage.
///
/// Diversity is the point rather than volume. A gateway can be right about IPv4 UDP and wrong
/// about IPv6 TCP: the steering sets are rendered per family, the policy rules are installed as
/// v4/v6 pairs, and a surviving half of either is a real bug this suite has met before. Sending
/// only one shape would leave the other believed on the simulator's word.
fn mixed_dual_stack_under_outage() -> Scenario {
    let n = flows_per_group();
    let v6: std::net::IpAddr = "2001:db8:c::9".parse().expect("literal");
    Scenario {
        name: "O-mixed-dual-stack-under-outage",
        why: "both families and both transports follow policy while a target is down",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Concurrency,
        template: Template::FullLab,
        groups: vec![
            one(CONVERGE),
            one(Step::OpenFlows(
                FlowsSpec::to(A, n, dst::target_a(), "v4 udp through the default target")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(C, n, dst::target_c(), "v4 tcp through an unrelated target")
                    .proto(Proto::Tcp)
                    .expect(FlowExpectation::Any)
                    .long_lived(alive().0, alive().1),
            )),
            // `2001:db8:c::/48 -> target_c`: the v6 half of the same carve-out, so a v6 packet
            // that ignored the marking arrives at the wrong namespace rather than merely
            // disagreeing with a prediction.
            one(Step::OpenFlows(
                FlowsSpec::to(C, n, v6, "v6 udp through the same target").long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(LAN, n, dst::lan(), "v4 udp over the system-routed LAN")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::AssertFlows(FlowAssertion::NoUnauthorized)),
            one(Step::Fault(ScenarioFault::UpstreamRouteLost(FaultTarget::Named("target_b")))),
            one(Step::OpenFlows(
                FlowsSpec::to(A, n, dst::target_a(), "v4 during the outage").long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(C, n, v6, "v6 during the outage").long_lived(alive().0, alive().1),
            )),
            one(Step::AssertFlows(FlowAssertion::NoUnauthorized)),
            one(Step::AssertFlows(FlowAssertion::GroupClass {
                group: A,
                class: TargetClass::Managed("target_a".into()),
            })),
            one(Step::AssertFlows(FlowAssertion::GroupClass {
                group: LAN,
                class: TargetClass::Direct,
            })),
            one(Step::RecoverFault(FaultRef::Last)),
            one(CONVERGE),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(!out.violated(InvariantId::NoFailopen), "{}", out.human());
            assert!(out.ledger.summary().accept(), "{}", out.ledger.human());
            // Both families really were carried. Without this the scenario would pass on a lab
            // that silently lost v6, having proved the v4 property twice.
            use crate::verify::harness::flows::Family;
            let v6_delivered = out
                .ledger
                .iter()
                .filter(|r| r.family == Family::V6)
                .filter(|r| r.observed_class().is_some())
                .count();
            assert!(
                v6_delivered > 0,
                "no IPv6 flow was observed anywhere, so this scenario proved the v4 property \
                 twice\n{}",
                out.ledger.human()
            );
        }),
    }
}

/// R: a cold controller inherits a live data plane with hundreds of connections on it.
///
/// H already restarts the reconciler over live state, and proves the successor repairs only what
/// is missing. What it cannot show is what happens to *traffic* across that boundary, because it
/// has none: the interesting question is whether flows established under the previous controller
/// keep the policy identity they were authorized for, while flows created by the successor
/// follow the policy it found.
///
/// Nothing about the kernel is touched by the restart itself — that is the point, and it is why
/// the scenario is worth running: a successor that rebuilt the data plane would pass every
/// control-plane assertion H makes and silently break every connection on it.
fn restart_under_load() -> Scenario {
    let n = flows_per_group();
    const BEFORE: FlowGroup = FlowGroup("established-before-restart");
    const AFTER: FlowGroup = FlowGroup("created-after-restart");
    Scenario {
        name: "R-restart-under-load",
        why: "a controller restart must not disturb the connections it inherits",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Concurrency,
        template: Template::ManagedPlusSystemLan,
        groups: vec![
            one(CONVERGE),
            one(Step::OpenFlows(
                FlowsSpec::to(BEFORE, n, dst::target_a(), "managed flows open before the restart")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(LAN, n, dst::lan(), "and system-routed LAN flows too")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(BEFORE))),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(LAN))),
            // The reconciler stops and a cold one starts over the live data plane. The evidence
            // segment rotates with it, so the successor's bundle has to stand on its own.
            one(Step::RestartController { reason: "restart under load" }),
            one(CONVERGE),
            // Flows the *successor* created, judged separately from the ones it inherited.
            one(Step::OpenFlows(
                FlowsSpec::to(AFTER, n, dst::target_a(), "created by the new controller")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::OpenFlows(
                FlowsSpec::to(LAN, n, dst::lan(), "LAN flows after the restart").long_lived(alive().0, alive().1),
            )),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(AFTER))),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(LAN))),
            one(Step::AssertFlows(FlowAssertion::GroupClass {
                group: BEFORE,
                class: TargetClass::Managed("target_a".into()),
            })),
            one(Step::AssertFlows(FlowAssertion::GroupClass {
                group: AFTER,
                class: TargetClass::Managed("target_a".into()),
            })),
            one(Step::AssertFlows(FlowAssertion::NoUnauthorized)),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert!(
                out.segments.len() >= 2,
                "a restart must rotate the evidence segment\n{}",
                out.human()
            );
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(
                !out.violated(InvariantId::NoUntracedMutation),
                "a restart is not an untraced mutation, however much traffic is in flight\n{}",
                out.human()
            );
            assert!(out.ledger.summary().accept(), "{}", out.ledger.human());
            // Both sides of the boundary really existed. Every assertion above is vacuously true
            // of a group with no members, and a restart with nothing open is scenario H.
            use crate::verify::harness::flows::FlowGroup as G;
            for group in [G("established-before-restart"), G("created-after-restart")] {
                assert!(
                    out.ledger.group(group).count() > 0,
                    "group {group} is empty, so this run says nothing about restarting under \
                     load\n{}",
                    out.ledger.human()
                );
            }
        }),
    }
}

/// R2: the same, with the data plane already damaged when the successor arrives.
///
/// The harder half. A cold controller over a *correct* gateway has only to leave it alone; a
/// cold controller over a broken one has to work out what is missing from a kernel it did not
/// program, while traffic it did not create is running through it. The two failure modes pull in
/// opposite directions — repair too little and the damage persists, repair too much and the
/// inherited connections are torn down — and only a run with both damage and load can catch
/// either.
fn restart_over_damage_under_load() -> Scenario {
    let n = flows_per_group();
    const BEFORE: FlowGroup = FlowGroup("established-before-restart");
    Scenario {
        name: "R2-restart-over-damage-under-load",
        why: "a successor repairs a data plane it did not build without disturbing its traffic",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Concurrency,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::OpenFlows(
                FlowsSpec::to(BEFORE, n, dst::target_a(), "open before anything breaks")
                    .long_lived(alive().0, alive().1),
            )),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(BEFORE))),
            // Damage an *unrelated* target, so the flows above should be untouched by both the
            // damage and the repair.
            one(Step::Fault(ScenarioFault::UpstreamLinkLost(FaultTarget::Named("target_b")))),
            one(Step::RestartController { reason: "restart over partial damage" }),
            one(Step::RecoverFault(FaultRef::Last)),
            one(CONVERGE),
            one(Step::OpenFlows(
                FlowsSpec::to(
                    C,
                    n,
                    dst::target_c(),
                    "an unrelated target keeps working across the whole thing",
                )
                .long_lived(alive().0, alive().1),
            )),
            one(Step::AssertFlows(FlowAssertion::GroupClass {
                group: BEFORE,
                class: TargetClass::Managed("target_a".into()),
            })),
            one(Step::AssertFlows(FlowAssertion::GroupDelivered(C))),
            one(Step::AssertFlows(FlowAssertion::NoUnauthorized)),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert!(out.segments.len() >= 2, "{}", out.human());
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(
                out.converged_proven_at_end(),
                "the successor must converge on the state it inherited plus the repair\n{}",
                out.human()
            );
            assert!(out.ledger.summary().accept(), "{}", out.ledger.human());
        }),
    }
}

/// Every concurrency scenario.
pub fn scenarios() -> Vec<Scenario> {
    vec![
        multi_target_isolation(),
        burst_during_a_policy_transition(),
        mixed_dual_stack_under_outage(),
        restart_under_load(),
        restart_over_damage_under_load(),
    ]
}
