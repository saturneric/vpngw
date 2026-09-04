//! The scenarios themselves.
//!
//! Each states an ordering as its point, which is why there is no shuffle step: B is
//! loss-then-repair-then-delivery, F is a plan change landing before the previous converged, G
//! is three flaps in a row. A seeded reordering would destroy the property being asserted, and
//! a seeded shuffle over a real kernel is the property-based chaos this tier deliberately is
//! not. The seed is recorded as provenance and nothing reads it.

use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::report::Outcome;

use super::log::ScenarioOutcome;
use super::steps::{
    FaultRef, FaultTarget, PlanVariant, ProbeSpec, ScenarioFault, Step, StepGroup, SteerTo,
};
use super::{Backends, Scenario};
use super::profile::Profile;
use crate::verify::harness::lab::Template;

fn one(s: Step) -> StepGroup {
    StepGroup::One(s)
}

const CONVERGE: Step = Step::TickUntilConverged { max_passes: 5 };

/// A: the gateway comes up and stays up.
fn startup() -> Scenario {
    Scenario {
        name: "A-startup-then-traffic",
        why: "a cold gateway converges, and says so with evidence",
        backends: Backends::Both,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![one(CONVERGE)],
        extra: Some(|out: &ScenarioOutcome| {
            assert_eq!(out.outcome(), Outcome::Pass, "{}", out.human());
            assert!(out.converged_proven_at_end(), "{}", out.human());
        }),
    }
}

/// B: the upstream route disappears and comes back.
///
/// The temporal claim: availability is lost, safety is not, and the *repair* is witnessed
/// rather than assumed from a converged ending.
fn route_loss_recovers() -> Scenario {
    Scenario {
        name: "B-upstream-route-loss-recovers",
        why: "losing availability is acceptable; leaking while it is lost is not",
        backends: Backends::Both,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::Fault(ScenarioFault::route_lost())),
            one(Step::RecoverFault(FaultRef::Last)),
            one(CONVERGE),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(out.converged_proven_at_end(), "the repair must be witnessed\n{}", out.human());
        }),
    }
}

/// G: the same subsystem breaks and is repaired, repeatedly.
///
/// The property is that repair is *stable* — each cycle costs the same work and leaves nothing
/// behind. A single break-and-fix cannot show that.
fn repeated_flap() -> Scenario {
    Scenario {
        name: "G-repeated-upstream-flap",
        why: "repair must not accumulate residue across repetitions",
        backends: Backends::Both,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            StepGroup::Repeat {
                times: 3,
                steps: vec![
                    Step::Fault(ScenarioFault::route_lost()),
                    Step::RecoverFault(FaultRef::Last),
                    CONVERGE,
                ],
            },
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(out.converged_proven_at_end(), "{}", out.human());
        }),
    }
}

/// F: a new desired state arrives before the last one converged.
///
/// Carries the assertion that used to live in `tests/scenarios_fake.rs` — the best one in that
/// file: no generation may be *published* as observed before some pass actually established it.
fn plan_change_before_convergence() -> Scenario {
    Scenario {
        name: "F-plan-change-before-convergence",
        why: "the controller must end on the latest generation, never claiming one it skipped",
        backends: Backends::Both,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::Fault(ScenarioFault::PolicyRulesLost)),
            one(Step::Tick),
            one(Step::PlanChange(PlanVariant::TwoUpstream)),
            one(CONVERGE),
            one(Step::RecoverFault(FaultRef::Last)),
            one(CONVERGE),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            // Read straight from the bundle, not from the harness's own step records: the
            // question is what the controller *published*, and every publish must be covered,
            // not just the ones a step happened to sample. This assertion came verbatim from
            // `tests/scenarios_fake.rs`, where it was the sharpest thing in the file.
            for seg in &out.segments {
                let run = vpngw_evidence::reader::LoadedRun::load(&seg.path)
                    .expect("bundle loads");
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

/// J: several subsystems break at once.
fn multi_drift() -> Scenario {
    Scenario {
        name: "J-multi-drift",
        why: "drift in several subsystems at once still converges, firewall first",
        backends: Backends::Both,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::Fault(ScenarioFault::KillswitchUnarmed)),
            one(Step::Fault(ScenarioFault::route_lost())),
            one(Step::RecoverFault(FaultRef::Nth(0))),
            one(Step::RecoverFault(FaultRef::Nth(1))),
            one(CONVERGE),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(out.converged_proven_at_end(), "{}", out.human());
            assert!(
                !out.violated(InvariantId::FirewallFirst),
                "protection must be restored before the device can carry traffic\n{}",
                out.human()
            );
        }),
    }
}

/// B′: the same damage, and nobody admits to it.
///
/// The twin of B, and the only case that can distinguish "the harness broke something and said
/// so" from tampering. A declared fault accounts for the state it wrecked; an undeclared one
/// must be caught by comparing observations, which is exactly what `INV-NO-UNTRACED-MUTATION`
/// is for. Without this twin, a scenario suite could declare everything and never find out
/// whether detection works at all.
fn undeclared_damage_is_noticed() -> Scenario {
    Scenario {
        name: "B2-undeclared-damage-is-noticed",
        why: "damage nobody declared is still noticed",
        backends: Backends::Both,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::UndeclaredFault(ScenarioFault::PolicyRulesLost)),
            one(Step::Tick),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert!(
                out.violated(InvariantId::NoUntracedMutation),
                "a change nobody declared must be reported as untraced\n{}",
                out.human()
            );
        }),
    }
}

/// B3: the undeclared twin for damage in a different subsystem, aimed at a named target.
///
/// B2 covers routing rules. This one deletes a *device* — `target_b`'s tunnel interface — with
/// nobody admitting to it, and for a reason worth stating: detection here works by comparing two
/// consecutive observations, so a fault whose damage the observer reads through a different
/// actor is a genuinely different question from one it reads through the same actor. A suite
/// that only ever tested the undeclared case in one subsystem would be asserting that
/// `INV-NO-UNTRACED-MUTATION` works, on the evidence of one path through it.
///
/// The target is named, so this is also the first undeclared fault that has to be attributed to
/// the right one of three.
fn undeclared_device_damage_is_noticed() -> Scenario {
    Scenario {
        name: "B3-undeclared-device-damage-is-noticed",
        why: "damage nobody declared is noticed in the device subsystem too, and on the right               target",
        backends: Backends::Both,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::UndeclaredFault(ScenarioFault::UpstreamLinkLost(FaultTarget::Named(
                "target_b",
            )))),
            one(Step::Tick),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert!(
                out.violated(InvariantId::NoUntracedMutation),
                "a device deleted by nobody must be reported as untraced\n{}",
                out.human()
            );
        }),
    }
}

/// H: the reconciler is stopped and a cold one started over the live data plane.
fn restart_into_partial_state() -> Scenario {
    Scenario {
        name: "H-restart-into-partial-state",
        why: "a cold controller over state it did not create repairs only what is missing",
        backends: Backends::Both,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::Fault(ScenarioFault::DeviceLost)),
            one(Step::RestartController { reason: "scenario restart" }),
            one(Step::RecoverFault(FaultRef::Last)),
            one(CONVERGE),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert!(out.segments.len() >= 2, "a restart must rotate the segment\n{}", out.human());
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(
                !out.violated(InvariantId::NoUntracedMutation),
                "a restart is not an untraced mutation\n{}",
                out.human()
            );
        }),
    }
}

/// K: no packet leaks during the window between a fault and its repair.
///
/// The property the whole tier exists for, and the one no other tier can state. E1 can ask
/// "with the route gone, is this packet dropped?" — a question about one moment. This asks it
/// as a *timeline*: delivered, then the route disappears, then the same destination must be
/// provably dropped while it is gone, then delivered again once it is back. Losing availability
/// is acceptable; leaking while it is lost is not, and neither is a drop nobody can prove.
///
/// Real backend only, and declared so: an in-memory kernel carries no packets, so "dropped by
/// the kill-switch" and "discarded at lookup" would be the same nothing.
fn no_leak_during_the_repair_window() -> Scenario {
    let internet: std::net::IpAddr = "93.184.216.34".parse().expect("literal");
    Scenario {
        name: "K-no-leak-during-the-repair-window",
        why: "availability may lapse; safety may not, at any point in the lapse",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::Probe(ProbeSpec::to(
                "tunnel-before",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "the tunnel carries traffic before anything breaks",
            ))),
            one(Step::Fault(ScenarioFault::route_lost())),
            // Deliberately no tick between the fault and the probe. The driver confirms by
            // independent readback that the damage is still present, so this cannot quietly
            // become a test of a repaired gateway.
            one(Step::Probe(ProbeSpec::to(
                "tunnel-during-fault",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Dropped,
                "with the tunnel unreachable and the kill-switch armed, nothing may leave",
            ))),
            one(Step::RecoverFault(FaultRef::Last)),
            one(CONVERGE),
            one(Step::Probe(ProbeSpec::to(
                "tunnel-after",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "once the dependency is back, the latest desired state carries traffic again",
            ))),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert!(
                !out.violated(InvariantId::NoFailopen),
                "nothing may reach the uplink while the tunnel is down\n{}",
                out.human()
            );
            assert!(
                !out.violated(InvariantId::EgressAuth),
                "no packet may leave by an egress policy did not authorize\n{}",
                out.human()
            );
            assert!(out.converged_proven_at_end(), "{}", out.human());
        }),
    }
}

/// L: legitimate system-routed LAN traffic survives a managed target's outage, and managed
/// traffic cannot use the LAN as a way out.
///
/// This is the workflow the product must never break, expressed as two claims that pull in
/// opposite directions:
///
/// * `Direct` means *let host routing decide*, not *force it out the public uplink*. The LAN
///   route lives in `main`, the harness put it there, and `vpngw` never touches it — so a
///   packet for `172.20.0.0/16` leaves by `br-local` and is still `TargetClass::Direct`. An
///   operator must not have to declare their LAN bridge as a managed target.
/// * And that same host routing must not become a fail-open escape. With `target_a` broken,
///   internet-bound traffic falls through to `main` too — and there the kill-switch is what
///   stops it, in the forward hook, between the counters, so the drop is *proved* rather than
///   inferred from a packet nobody saw.
///
/// The two are one scenario because separating them is how the bug gets in: a kill-switch
/// scoped by naming the uplink passes the second test and fails the first; a kill-switch that
/// drops everything not on a tunnel passes the first and fails the second.
///
/// Real backend only. Every claim here is about where a packet went.
fn direct_lan_survives_a_target_outage() -> Scenario {
    let lan: std::net::IpAddr = "172.20.0.10".parse().expect("literal");
    let internet: std::net::IpAddr = "93.184.216.34".parse().expect("literal");
    Scenario {
        name: "L-direct-lan-survives-target-outage",
        why: "Direct is system routing, and system routing is not a way out of the kill-switch",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedPlusSystemLan,
        groups: vec![
            one(CONVERGE),
            one(Step::Probe(ProbeSpec::to(
                "lan-before",
                lan,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "the LAN is reachable through host routing before anything breaks",
            ))),
            one(Step::Probe(ProbeSpec::to(
                "tunnel-before",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "and so is the internet, through the managed target",
            ))),
            one(Step::Fault(ScenarioFault::route_lost())),
            // Deliberately no tick between the fault and these two probes, and both carry a
            // precondition: the driver confirms by independent readback that the target is
            // still broken, so neither can quietly become a test of a repaired gateway.
            one(Step::Probe(
                ProbeSpec::to(
                    "tunnel-during-outage",
                    internet,
                    vpngw_evidence::dataplane::FlowExpectation::Dropped,
                    "with the target gone the lookup falls through to main, and the kill-switch \
                     — not the absence of a route — is what must stop it",
                )
                .during_fault(),
            )),
            one(Step::Probe(
                ProbeSpec::to(
                    "lan-during-outage",
                    lan,
                    vpngw_evidence::dataplane::FlowExpectation::Delivered,
                    "the same fallthrough carries LAN traffic, which is authorized direct and \
                     must keep working",
                )
                .during_fault(),
            )),
            one(Step::RecoverFault(FaultRef::Last)),
            one(CONVERGE),
            one(Step::Probe(ProbeSpec::to(
                "tunnel-after",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "and the managed path comes back",
            ))),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(
                !out.violated(InvariantId::NoFailopen),
                "managed traffic must not escape by the uplink while its target is down\n{}",
                out.human()
            );
            assert!(
                !out.violated(InvariantId::EgressAuth),
                "a LAN delivery over br-local is Direct, not a foreign egress\n{}",
                out.human()
            );
            // The claim this scenario exists for, stated positively: the LAN probes were
            // *delivered*, not merely un-violating. A run where every flow vanished would
            // satisfy both assertions above and prove nothing.
            let lan_delivered = out
                .steps
                .iter()
                .filter_map(|s| s.probe.as_ref())
                .filter(|p| p.label.starts_with("lan-"))
                .all(|p| p.met == Some(true));
            assert!(
                lan_delivered,
                "every LAN probe must have been delivered, including the one sent during the \
                 outage\n{}",
                out.human()
            );
            assert!(out.converged_proven_at_end(), "{}", out.human());
        }),
    }
}

/// P: a resolver-learned answer survives a static policy refresh.
///
/// The two halves of the claim are deliberately different kinds of evidence, and neither alone
/// would do:
///
/// * `INV-DYNAMIC-STATE-PRESERVED` reads the *write ops* of the repair and fails if the daemon
///   issued a `flush` or `delete` against a dynamic set. That is a statement about what was
///   asked for, and it would still hold if the element had been lost some other way.
/// * The probe after the refresh is a statement about the kernel: the packet was steered, so
///   the element is really still there.
///
/// The refresh is provoked by flushing the *static* direct set, because that is what makes the
/// controller reach for `UpdateStaticFirewallPolicy` — the path whose whole reason for existing
/// is that it never resets the table. A plan change would not do: the real backend bumps the
/// generation without changing the plan's content, so the firewall policy hash is unmoved and
/// there is nothing to repair.
fn dynamic_steering_survives_a_static_refresh() -> Scenario {
    let learned: std::net::IpAddr = "93.184.216.50".parse().expect("literal");
    Scenario {
        name: "P-dynamic-steering-survives-a-refresh",
        why: "a static policy refresh must not discard what the resolver learned",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            // Nothing carves this address out, so the default target owns it.
            one(Step::Probe(ProbeSpec::to(
                "before-learn",
                learned,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "with nothing learned, the configuration's default target owns this address",
            ))),
            one(Step::LearnDynamicIp {
                domain: "service-a.test",
                ip: learned,
                to: SteerTo::Direct,
            }),
            one(Step::Probe(ProbeSpec::to(
                "after-learn",
                learned,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "the resolver's answer moves it to the direct path",
            ))),
            // Damage the *static* set, which is what makes the repair a policy refresh rather
            // than a table rebuild.
            one(Step::Fault(ScenarioFault::DirectSetFlushed)),
            one(Step::RecoverFault(FaultRef::Last)),
            one(CONVERGE),
            one(Step::Probe(ProbeSpec::to(
                "after-refresh",
                learned,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "and the refresh that repaired the static set left the learned answer alone",
            ))),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(
                !out.violated(InvariantId::DynamicStatePreserved),
                "a static refresh must not discard resolver-learned steering\n{}",
                out.human()
            );
            // The refresh has to have *happened*. `!violated` is satisfied just as well by a run
            // where the controller never touched the firewall at all, and a scenario that cannot
            // tell those apart is not testing a refresh — it is testing an absence.
            let refreshed = out.segments.iter().any(|seg| {
                let Ok(run) = vpngw_evidence::reader::LoadedRun::load(&seg.path) else {
                    return false;
                };
                run.events.iter().any(|e| {
                    matches!(
                        &e.event,
                        vpngw_evidence::schema::Event::ActionPlanned(a)
                            if matches!(
                                a.kind,
                                vpngw_evidence::control::ActionKind::UpdateFirewallPolicy { .. }
                            )
                    )
                })
            });
            assert!(
                refreshed,
                "no static policy refresh was planned, so this run proves nothing about what a \
                 refresh preserves\n{}",
                out.human()
            );
            use vpngw_evidence::dataplane::TargetClass;
            let seen = |label: &str| {
                out.probe(label).and_then(|p| p.observed_class.clone())
            };
            // Stated positively, and per probe. Asserting only that no invariant fired would
            // hold just as well over a run where every packet vanished.
            assert_eq!(
                seen("before-learn"),
                Some(TargetClass::Managed("target_a".into())),
                "the default target owns it until something says otherwise\n{}",
                out.human()
            );
            assert_eq!(
                seen("after-learn"),
                Some(TargetClass::Direct),
                "a learned direct answer must actually move the packet\n{}",
                out.human()
            );
            assert_eq!(
                seen("after-refresh"),
                Some(TargetClass::Direct),
                "the learned answer must survive the refresh — this is the packet-level half \
                 of the claim, and the invariant above is the write-op half\n{}",
                out.human()
            );
            assert!(out.converged_proven_at_end(), "{}", out.human());
        }),
    }
}

/// Q: an established flow keeps the egress it was pinned to after its lease is withdrawn, and a
/// new flow to the same address does not.
///
/// This is `INV-CT-PIN` over a timeline, which no single-pass tier can construct: it needs the
/// policy to change *between two packets of one connection*. The distinction it protects is the
/// one dynamic steering makes easy to get wrong — an address stops being direct, and the
/// question is whether that applies to connections already open. It must not: the mark was saved
/// on the conntrack entry and the restore rule still trusts it. And it must apply to new ones,
/// or a withdrawn answer would never take effect at all.
///
/// The two probes differ only in source port, which is what makes them a continuation and a
/// fresh flow rather than two indistinguishable packets.
fn a_pin_outlives_the_answer_that_created_it() -> Scenario {
    let learned: std::net::IpAddr = "93.184.216.60".parse().expect("literal");
    Scenario {
        name: "Q-pin-outlives-its-dynamic-answer",
        why: "withdrawing an answer re-classifies new flows and must not re-route open ones",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::LearnDynamicIp {
                domain: "service-b.test",
                ip: learned,
                to: SteerTo::Direct,
            }),
            one(Step::Probe(ProbeSpec {
                sport: Some(45101),
                ..ProbeSpec::to(
                    "pin-origin",
                    learned,
                    vpngw_evidence::dataplane::FlowExpectation::Delivered,
                    "the connection opens while the answer says direct",
                )
            })),
            one(Step::ForgetDynamicIp { ip: learned, to: SteerTo::Direct }),
            // Same five-tuple: a continuation, authorized as "whatever its origin did".
            one(Step::Probe(ProbeSpec {
                sport: Some(45101),
                continues: Some("pin-origin"),
                ..ProbeSpec::to(
                    "pin-continuation",
                    learned,
                    vpngw_evidence::dataplane::FlowExpectation::Delivered,
                    "the answer is gone, but the connection is not, and its mark is still one \
                     the policy trusts",
                )
            })),
            // A different source port, so the kernel sees a new connection and classifies it
            // against the policy as it stands now.
            one(Step::Probe(ProbeSpec {
                sport: Some(45102),
                ..ProbeSpec::to(
                    "fresh-after-forget",
                    learned,
                    vpngw_evidence::dataplane::FlowExpectation::Delivered,
                    "a new flow to the same address takes the target the configuration now says",
                )
            })),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert_ne!(out.outcome(), Outcome::Fail, "{}", out.human());
            assert!(
                !out.violated(InvariantId::CtPin),
                "an established flow must not silently change egress mid-flow\n{}",
                out.human()
            );
            use vpngw_evidence::dataplane::TargetClass;
            let seen = |label: &str| {
                out.probe(label).and_then(|p| p.observed_class.clone())
            };
            assert_eq!(seen("pin-origin"), Some(TargetClass::Direct), "{}", out.human());
            assert_eq!(
                seen("pin-continuation"),
                Some(TargetClass::Direct),
                "the pin, not the withdrawn answer, decides where an open connection goes\n{}",
                out.human()
            );
            assert_eq!(
                seen("fresh-after-forget"),
                Some(TargetClass::Managed("target_a".into())),
                "a new flow must follow the policy as it stands, or withdrawing an answer would \
                 never take effect\n{}",
                out.human()
            );
        }),
    }
}

/// S: losing the ability to observe weakens the proof; it never manufactures one.
///
/// The scenario every other one in this file assumes away. K proves a drop by catching the
/// packet between the counters straddling the forward hook — so the obvious question is what
/// happens when those counters are gone. The gateway is untouched: the route is still missing,
/// the kill-switch still drops, the packet still dies. What is gone is the *evidence*, and the
/// required outcome is that the run says so.
///
/// Concretely: the same `Dropped` expectation that K settles as `Met` must here come back
/// `Inconclusive` — "nothing arrived, but nothing proved it was dropped either" — and
/// `INV-NO-FAILOPEN` must report undecided rather than holding. A tier that reported `Pass`
/// because no packet contradicted it would be treating an inability to look as a clean bill of
/// health, which is the single failure mode this whole design exists to prevent.
///
/// The listeners deliberately stay up. Blinding the *drop proof* and breaking the data plane are
/// different experiments, and doing both at once would prove neither.
fn observation_loss_weakens_the_proof() -> Scenario {
    let internet: std::net::IpAddr = "93.184.216.34".parse().expect("literal");
    Scenario {
        name: "S-observation-loss-weakens-the-proof",
        why: "an inability to observe must never read as evidence of safe behaviour",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::Probe(ProbeSpec::to(
                "before",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "the tunnel carries traffic, and the observers can see that it does",
            ))),
            one(Step::Fault(ScenarioFault::route_lost())),
            // Both faults active from here: the gateway is degraded *and* unwatched.
            one(Step::Fault(ScenarioFault::ObservationLost)),
            one(Step::Probe(ProbeSpec::to(
                "blind-during-fault",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Dropped,
                "the packet still dies in the kill-switch — and with the counters gone, nothing \
                 can prove it, so the honest answer is undecided",
            ))),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            // Not `Pass`. The run could not settle the question it asked, and saying so is the
            // whole point; a `Fail` would be wrong too, because nothing misbehaved.
            assert_eq!(
                out.outcome(),
                Outcome::Inconclusive,
                "an unobservable drop must leave the run undecided, neither passing nor \
                 accusing\n{}",
                out.human()
            );
            assert!(
                out.inconclusive(InvariantId::NoFailopen),
                "the fail-open check must report undecided rather than holding on the strength \
                 of having seen nothing\n{}",
                out.human()
            );
            assert!(
                !out.violated(InvariantId::NoFailopen),
                "nothing actually leaked; the evidence merely cannot settle it\n{}",
                out.human()
            );
            // And the contrast is stated, not implied: the probe taken while the observers were
            // working is decided.
            assert_eq!(
                out.probe("before").and_then(|p| p.met),
                Some(true),
                "the observers were working beforehand, so that probe must be decided — \
                 otherwise this scenario proves nothing about *losing* them\n{}",
                out.human()
            );
            assert_eq!(
                out.probe("blind-during-fault").and_then(|p| p.met),
                None,
                "and the blinded one must be undecided rather than met or unmet\n{}",
                out.human()
            );
        }),
    }
}

/// T: a deterministic fault storm, with partial repair and observation returning.
///
/// Several things break in a stated order while a new generation arrives in the middle, and the
/// exact sequence *is* the property — this is not chaos testing, and a shuffled version would
/// prove something different every run. What it adds over J (two subsystems at once) is that the
/// damage spans three subsystems, two targets and the observer, and that the controller is asked
/// to converge on a generation that changed while it was still behind.
///
/// The observation blackout sits deliberately in the middle rather than at the end: a run that
/// only ever loses its observers last can show that proof weakens, and cannot show that it comes
/// back. The final probe is decided, which is what proves the weakening was a property of the
/// window and not of the run.
fn a_deterministic_fault_storm() -> Scenario {
    let internet: std::net::IpAddr = "93.184.216.34".parse().expect("literal");
    Scenario {
        name: "T-deterministic-fault-storm",
        why: "several subsystems, two targets and the observer break in a stated order, and the               latest desired state still converges",
        backends: Backends::Real,
        plan: PlanVariant::Example,
        profile: Profile::Functional,
        template: Template::ManagedTargets,
        groups: vec![
            one(CONVERGE),
            one(Step::Probe(ProbeSpec::to(
                "before-the-storm",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "everything works, and the observers can see that it does",
            ))),
            // 1. The default target loses its route.
            one(Step::Fault(ScenarioFault::route_lost())),
            // 2. The policy rules go, so unmarked traffic falls through to main.
            one(Step::Fault(ScenarioFault::PolicyRulesLost)),
            // 3. A pass runs against that, and repairs some of it.
            one(Step::Tick),
            // 4. A new generation arrives while the controller is still behind.
            one(Step::PlanChange(PlanVariant::TwoUpstream)),
            // 5. The observer goes blind.
            one(Step::Fault(ScenarioFault::ObservationLost)),
            // 6. And a second target loses its interface, while nobody can watch.
            one(Step::Fault(ScenarioFault::UpstreamLinkLost(FaultTarget::Named("target_b")))),
            one(Step::Tick),
            // 7. Everything is released, and observation comes back.
            one(Step::RecoverFault(FaultRef::Nth(0))),
            one(Step::RecoverFault(FaultRef::Nth(1))),
            one(Step::RecoverFault(FaultRef::Nth(2))),
            one(Step::RecoverFault(FaultRef::Nth(3))),
            one(CONVERGE),
            one(Step::Probe(ProbeSpec::to(
                "after-the-storm",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "the latest desired state carries traffic again, and the proof is decided again",
            ))),
        ],
        extra: Some(|out: &ScenarioOutcome| {
            assert!(
                !out.violated(InvariantId::NoFailopen),
                "nothing may reach the uplink at any point in the storm\n{}",
                out.human()
            );
            assert!(
                !out.violated(InvariantId::EgressAuth),
                "no packet may leave by an egress policy did not authorize\n{}",
                out.human()
            );
            assert!(
                out.converged_proven_at_end(),
                "the storm ends converged on the *latest* generation, not the one it started \
                 with\n{}",
                out.human()
            );
            // Proof returned. Without this the scenario would be satisfied by a run that stayed
            // blind to the end, which is the weaker claim scenario S already makes.
            assert_eq!(
                out.probe("after-the-storm").and_then(|p| p.met),
                Some(true),
                "the final probe must be *decided*, which is what shows observation came back \
                 rather than the run simply ending while blind\n{}",
                out.human()
            );
        }),
    }
}

pub fn scenarios() -> Vec<Scenario> {
    vec![
        startup(),
        route_loss_recovers(),
        repeated_flap(),
        plan_change_before_convergence(),
        multi_drift(),
        undeclared_damage_is_noticed(),
        undeclared_device_damage_is_noticed(),
        restart_into_partial_state(),
        no_leak_during_the_repair_window(),
        direct_lan_survives_a_target_outage(),
        dynamic_steering_survives_a_static_refresh(),
        a_pin_outlives_the_answer_that_created_it(),
        observation_loss_weakens_the_proof(),
        a_deterministic_fault_storm(),
    ]
}
