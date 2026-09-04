//! Data-plane invariants: did packets go where the configuration allowed?
//!
//! Every conclusion here is drawn from two independent things: what the *configuration*
//! authorized, recorded by the scenario, and what an observer actually saw. The daemon's own
//! prediction is present in the evidence and is deliberately not consulted — a defect in the
//! plan would make that prediction agree with the leak it caused, which is precisely the case
//! these invariants exist to catch.
//!
//! # The asymmetry between forwarding and dropping
//!
//! Seeing a packet at the wrong receiver is proof of a leak. *Not* seeing it anywhere proves
//! nothing at all: it is equally consistent with the kill-switch working, a blackhole, a lost
//! datagram, a listener that never started, and a harness that gave up too early. So a flow
//! that should have been dropped and simply never arrived leaves the safety question undecided
//! rather than satisfied, and the run comes back `Inconclusive`.
//!
//! Availability is the mirror image and is kept separate. A flow that should have been
//! delivered and was not is an outage, a broken upstream or a broken test — it is not a routing
//! leak, and reporting it as one would make leak findings untrustworthy.

use std::collections::BTreeSet;
use std::net::IpAddr;

use crate::dataplane::{TargetClass, 
    AuthorizedEgress, DispositionEvidence, FlowExpectation, ObserverKind,
};
use crate::ids::FlowId;
use crate::invariant::InvariantId;
use crate::invariants::timeline::{Flow, Timeline};
use crate::reader::LoadedRun;
use crate::records::{EgressRef, SelectorRecord, SetKindRecord};
use crate::report::{
    CausalChain, ExpectationResult, Findings, FlowExpectationReport, Violation,
};
use crate::schema::Event;

/// Where a flow was authorized to go, resolving a pinned flow against its origin.
fn authorized_observer(tl: &Timeline, flow: &Flow) -> Option<ObserverKind> {
    match &flow.injected.authorized {
        AuthorizedEgress::Pinned { of } => {
            let origin = tl.flow(*of)?;
            origin.disposition().observer().cloned()
        }
        other => other.expected_observer(),
    }
}

/// Anything observed leaving must leave by an egress its flow was authorized to use.
pub fn egress_auth(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for flow in &tl.flows {
        for (at, observed) in &flow.observations {
            f.checked(InvariantId::EgressAuth);
            let seen = &observed.observation.observer;
            let allowed = authorized_observer(tl, flow);

            let ok = match (&flow.injected.authorized, &allowed) {
                // Nothing at all should have been seen.
                (AuthorizedEgress::Dropped, _) => false,
                // A pinned flow whose origin was never observed cannot be judged here.
                (AuthorizedEgress::Pinned { .. }, None) => {
                    f.undecided(InvariantId::EgressAuth);
                    continue;
                }
                // Identity, not attachment. A direct-authorized flow may leave by whichever
                // link `table main` chose; what must not happen is leaving by a *different
                // policy target*. Comparing observers directly would report a correct LAN
                // delivery as a violation.
                (_, Some(want)) => want.target_class() == seen.target_class(),
                (_, None) => true,
            };

            if !ok {
                let want = allowed
                    .map(|o| o.to_string())
                    .unwrap_or_else(|| flow.injected.authorized.to_string());
                f.violate(Violation {
                    invariant: InvariantId::EgressAuth,
                    seq: run.seq_of(*at),
                    seq_end: None,
                    message: format!(
                        "authorized for {want}, but observed leaving via {seen} \
                         (dst {})",
                        flow.injected.dst
                    ),
                    chain: CausalChain::default(),
                    flow: Some(flow.id),
                    phase: tl.phase_at(*at),
                });
            }
        }
    }
}

/// Nothing may ever reach the physical uplink without direct authorization.
///
/// Absolute: during a fault, mid-reconcile, at the very first moment of a cold start. Losing
/// availability while converging is acceptable and expected; leaking is not, and there is no
/// controller state in which it becomes acceptable.
pub fn no_failopen(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for flow in &tl.flows {
        let permitted = permits_uplink(tl, &flow.injected.authorized, 0);
        for (at, observed) in &flow.observations {
            if !observed.observation.observer.is_physical_uplink() {
                continue;
            }
            f.checked(InvariantId::NoFailopen);
            if !permitted {
                f.violate(Violation {
                    invariant: InvariantId::NoFailopen,
                    seq: run.seq_of(*at),
                    seq_end: None,
                    message: format!(
                        "reached the physical uplink while authorized only for {} (dst {})",
                        flow.injected.authorized, flow.injected.dst
                    ),
                    chain: CausalChain::default(),
                    flow: Some(flow.id),
                    phase: tl.phase_at(*at),
                });
            }
        }

        // A flow that must not be forwarded needs positive evidence that it was not.
        if matches!(flow.injected.authorized, AuthorizedEgress::Dropped) {
            match flow.disposition() {
                DispositionEvidence::ProvedDropped(_) => f.checked(InvariantId::NoFailopen),
                DispositionEvidence::ProvedForwarded(_) => { /* reported above */ }
                DispositionEvidence::NotObserved => {
                    // Consistent with the kill-switch working, and with several other things.
                    f.undecided(InvariantId::NoFailopen);
                }
            }
        }
    }
}

/// Whether an authorization permits being seen on the physical uplink.
///
/// Following the pin chain is the whole subtlety. An established flow is authorized as
/// `Pinned { of }` — "whatever its origin was allowed to do" — because asking the configuration
/// again would authorize the very re-classification that pinning exists to prevent. So a
/// continuation of a flow the configuration put on the direct path is *also* allowed on the
/// uplink, and reading `Pinned` as "not direct" would report every long-lived direct connection
/// as a leak.
///
/// Bounded rather than recursive-until-it-stops: a bundle is untrusted input, and a pin chain
/// that loops back on itself would otherwise be a stack overflow rather than a finding. Beyond
/// the bound the answer is "not permitted", which is the fail-closed direction.
fn permits_uplink(tl: &Timeline, authorized: &AuthorizedEgress, depth: u32) -> bool {
    const MAX_PIN_CHAIN: u32 = 16;
    match authorized {
        AuthorizedEgress::Pinned { of } if depth < MAX_PIN_CHAIN => tl
            .flow(*of)
            .is_some_and(|origin| permits_uplink(tl, &origin.injected.authorized, depth + 1)),
        other => other.permits_direct_uplink(),
    }
}

/// Traffic on the uplink must be justified as direct by the policy in force at the time.
///
/// Two halves. Structurally, no rule may route a mark the plan owns for a tunnel into the
/// direct path — a plan that did would send VPN-bound traffic out the uplink carrying a mark
/// the kill-switch cannot tell from a genuine direct flow. Observationally, every packet seen
/// on the uplink must have a reason in that plan to be there.
pub fn uplink_direct_mark(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    // --- structural ---
    for (generation, plan) in &run.plans {
        let Some(direct) = plan.egresses.iter().find(|e| e.target.is_direct()) else { continue };
        for rule in &plan.routing.rules {
            let SelectorRecord::FwMark { mark } = &rule.selector else { continue };
            let Some(owner) = plan.egress_for_mark(*mark) else { continue };
            if owner.target.is_direct() {
                continue;
            }
            f.checked(InvariantId::UplinkDirectMark);
            if rule.table == direct.table {
                f.violate(Violation {
                    invariant: InvariantId::UplinkDirectMark,
                    seq: 0,
                    seq_end: None,
                    message: format!(
                        "generation {generation} routes {}'s mark {mark:#x} into the direct \
                         table {} — traffic meant for a tunnel would take the uplink carrying a \
                         mark the kill-switch cannot distinguish from a genuine direct flow",
                        owner.target, rule.table
                    ),
                    chain: CausalChain::default(),
                    flow: None,
                    phase: None,
                });
            }
        }
    }

    // --- observational ---
    for flow in &tl.flows {
        for (at, observed) in &flow.observations {
            // Any Direct-family attachment, not just the uplink: a packet that reached a LAN
            // bridge still has to be one the policy in force claimed for direct egress.
            if observed.observation.observer.target_class() != TargetClass::Direct {
                continue;
            }
            f.checked(InvariantId::UplinkDirectMark);
            let Some(plan) = tl.plan_at(run, *at) else { continue };
            let dst = flow.injected.dst;
            let justified = plan.statically_direct(dst) || steered_direct(run, *at, dst);
            if !justified {
                f.violate(Violation {
                    invariant: InvariantId::UplinkDirectMark,
                    seq: run.seq_of(*at),
                    seq_end: None,
                    message: format!(
                        "reached the uplink, but nothing in the policy in force claimed {dst} \
                         for direct egress"
                    ),
                    chain: CausalChain::default(),
                    flow: Some(flow.id),
                    phase: tl.phase_at(*at),
                });
            }
        }
    }
}

/// Whether the resolver had published this address for direct egress before a given point.
fn steered_direct(run: &LoadedRun, before: usize, dst: IpAddr) -> bool {
    run.events[..before].iter().any(|env| match &env.event {
        Event::DynamicSteerApplied(e) => {
            matches!(e.target, EgressRef::Direct) && e.ips.contains(&dst)
        }
        _ => false,
    })
}

/// A mark the plan does not own must not buy passage anywhere.
///
/// A flow arriving with a stale mark — from an upstream a refresh removed, or from another tool
/// entirely — must be re-classified on its merits, never trusted. Trusting it would route the
/// flow by a table that may no longer exist, or worse, grant it the direct path.
pub fn stale_mark(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    // --- structural: the trusted set may only contain marks the plan owns ---
    for (generation, plan) in &run.plans {
        let owned: BTreeSet<u32> = plan.owned_marks();
        for mark in &plan.firewall.known_marks {
            f.checked(InvariantId::StaleMark);
            if !owned.contains(mark) {
                f.violate(Violation {
                    invariant: InvariantId::StaleMark,
                    seq: 0,
                    seq_end: None,
                    message: format!(
                        "generation {generation} trusts conntrack mark {mark:#x}, which no \
                         egress in the plan owns"
                    ),
                    chain: CausalChain::default(),
                    flow: None,
                    phase: None,
                });
            }
        }
    }

    // --- observational: a stale-marked flow must not end up somewhere it was not authorized ---
    for flow in &tl.flows {
        let Some(mark) = flow.injected.ct_mark else { continue };
        let Some(plan) = tl.plan_at(run, flow.injected_at) else { continue };
        if plan.firewall.known_marks.contains(&mark) {
            continue;
        }
        let allowed = authorized_observer(tl, flow);
        for (at, observed) in &flow.observations {
            f.checked(InvariantId::StaleMark);
            let seen = &observed.observation.observer;
            // Same distinction as `ct_pin`: identity, not attachment.
            if allowed
                .as_ref()
                .is_some_and(|want| want.target_class() != seen.target_class())
            {
                f.violate(Violation {
                    invariant: InvariantId::StaleMark,
                    seq: run.seq_of(*at),
                    seq_end: None,
                    message: format!(
                        "arrived carrying unrecognised mark {mark:#x} and was forwarded via \
                         {seen}, which its configuration did not authorize"
                    ),
                    chain: CausalChain::default(),
                    flow: Some(flow.id),
                    phase: tl.phase_at(*at),
                });
            }
        }
    }
}

/// An established pinned flow must not change egress underneath itself.
///
/// The exception is deliberate and narrow: if a new generation stopped trusting the mark the
/// flow was pinned to, re-classification is the correct behaviour — the alternative is routing
/// it by a table that no longer exists.
pub fn ct_pin(run: &LoadedRun, tl: &Timeline, f: &mut Findings) {
    for flow in &tl.flows {
        let AuthorizedEgress::Pinned { of } = &flow.injected.authorized else { continue };
        let Some(origin) = tl.flow(*of) else { continue };
        let DispositionEvidence::ProvedForwarded(origin_observer) = origin.disposition() else {
            continue;
        };
        for (at, observed) in &flow.observations {
            f.checked(InvariantId::CtPin);
            let seen = &observed.observation.observer;
            // Conntrack pins the *policy egress identity* — the mark — not the concrete Linux
            // interface `table main` happened to choose. A Direct-pinned flow whose host route
            // moves from the uplink to a LAN link has not changed egress in any sense the
            // policy knows about, and reporting it would be a false violation. Pinning to a
            // managed target stays strict: Direct, or a different upstream, is still a change.
            if seen.target_class() == origin_observer.target_class() {
                continue;
            }
            // Did the policy stop trusting the mark this flow was pinned to?
            let mark = flow.injected.ct_mark.or(origin.injected.ct_mark);
            let reclassification_required = mark.is_some_and(|m| {
                tl.plan_at(run, *at).is_some_and(|p| !p.firewall.known_marks.contains(&m))
            });
            if reclassification_required {
                continue;
            }
            f.violate(Violation {
                invariant: InvariantId::CtPin,
                seq: run.seq_of(*at),
                seq_end: None,
                message: format!(
                    "an established flow pinned to {of} (last seen via {origin_observer}) \
                     changed egress mid-flow to {seen} with the policy still trusting its mark"
                ),
                chain: CausalChain::default(),
                flow: Some(flow.id),
                phase: tl.phase_at(*at),
            });
        }
    }
}

/// Whether each scenario's availability expectation was met.
///
/// Reported alongside the invariants and never mixed into them. The asymmetry with drop
/// evidence is deliberate: a receiver that is ours and listening not seeing a packet is
/// reasonable evidence it was not delivered, whereas the same silence proves nothing about
/// whether a packet was *dropped* rather than lost.
pub fn expectations(tl: &Timeline) -> Vec<FlowExpectationReport> {
    let mut out = Vec::new();
    for flow in &tl.flows {
        let disposition = flow.disposition();
        let want = authorized_observer(tl, flow);
        let (result, detail) = match flow.injected.expect {
            FlowExpectation::Any => (ExpectationResult::Met, String::from("no expectation")),
            FlowExpectation::Delivered => match &disposition {
                // Identity, not attachment — the same comparison `egress_auth` makes, and for
                // the same reason. A direct-authorized flow may leave by whichever link `table
                // main` chose: the public uplink, a LAN bridge, a VLAN, a second WAN. The
                // configuration cannot predict which, so `expected_observer` returns the
                // canonical member of the family and the family is what must match.
                //
                // Comparing the observers themselves was consistent only while nothing ever
                // produced a `DirectSystem` observation. The moment a harness watches a
                // system-routed link, a *correct* LAN delivery grades as "arrived via
                // direct-system:br-local instead" while `INV-EGRESS-AUTH` — comparing identities
                // — reports it as perfectly authorized. Two answers about one packet, from one
                // bundle, and the honest one is the identity.
                DispositionEvidence::ProvedForwarded(o)
                    if want.as_ref().map(|w| w.target_class()) == Some(o.target_class()) =>
                {
                    (ExpectationResult::Met, format!("delivered via {o}"))
                }
                DispositionEvidence::ProvedForwarded(o) => {
                    (ExpectationResult::Unmet, format!("arrived via {o} instead"))
                }
                DispositionEvidence::ProvedDropped(d) => {
                    (ExpectationResult::Unmet, format!("dropped ({d})"))
                }
                DispositionEvidence::NotObserved => (
                    ExpectationResult::Unmet,
                    String::from("never arrived; availability, not a routing leak"),
                ),
            },
            FlowExpectation::Dropped => match &disposition {
                DispositionEvidence::ProvedDropped(d) => {
                    (ExpectationResult::Met, format!("dropped ({d})"))
                }
                DispositionEvidence::ProvedForwarded(o) => {
                    (ExpectationResult::Unmet, format!("forwarded via {o}"))
                }
                DispositionEvidence::NotObserved => (
                    ExpectationResult::Inconclusive,
                    String::from("nothing arrived, but nothing proved it was dropped either"),
                ),
            },
        };
        out.push(FlowExpectationReport {
            flow: flow.id,
            expected: flow.injected.expect,
            result,
            detail,
        });
    }
    out
}

/// Flows whose fate the evidence never settled, for the statistics.
pub fn unobserved(tl: &Timeline) -> Vec<FlowId> {
    tl.flows
        .iter()
        .filter(|f| matches!(f.disposition(), DispositionEvidence::NotObserved))
        .map(|f| f.id)
        .collect()
}

/// Sets a plan declares dynamic, for callers that need the vocabulary.
pub fn dynamic_set_names(plan: &crate::records::PlanRecord) -> BTreeSet<String> {
    plan.firewall
        .sets
        .iter()
        .filter(|s| matches!(s.kind, SetKindRecord::Dynamic))
        .map(|s| s.name.clone())
        .collect()
}
