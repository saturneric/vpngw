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
use super::steps::{FaultRef, PlanVariant, ProbeSpec, ScenarioFault, Step, StepGroup};
use super::{Backends, Scenario};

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
        groups: vec![
            one(CONVERGE),
            one(Step::Fault(ScenarioFault::UpstreamRouteLost)),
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
        groups: vec![
            one(CONVERGE),
            StepGroup::Repeat {
                times: 3,
                steps: vec![
                    Step::Fault(ScenarioFault::UpstreamRouteLost),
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
        groups: vec![
            one(CONVERGE),
            one(Step::Fault(ScenarioFault::KillswitchUnarmed)),
            one(Step::Fault(ScenarioFault::UpstreamRouteLost)),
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

/// H: the reconciler is stopped and a cold one started over the live data plane.
fn restart_into_partial_state() -> Scenario {
    Scenario {
        name: "H-restart-into-partial-state",
        why: "a cold controller over state it did not create repairs only what is missing",
        backends: Backends::Both,
        plan: PlanVariant::Example,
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
        groups: vec![
            one(CONVERGE),
            one(Step::Probe(ProbeSpec::to(
                "tunnel-before",
                internet,
                vpngw_evidence::dataplane::FlowExpectation::Delivered,
                "the tunnel carries traffic before anything breaks",
            ))),
            one(Step::Fault(ScenarioFault::UpstreamRouteLost)),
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

pub fn scenarios() -> Vec<Scenario> {
    vec![
        startup(),
        route_loss_recovers(),
        repeated_flap(),
        plan_change_before_convergence(),
        multi_drift(),
        undeclared_damage_is_noticed(),
        restart_into_partial_state(),
        no_leak_during_the_repair_window(),
    ]
}
