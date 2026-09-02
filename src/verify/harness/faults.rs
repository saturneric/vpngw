//! Deliberate damage.
//!
//! Every fault here exists to make a specific invariant fire. A verification system that only
//! ever reports success is worth nothing, and the only way to know these checks work is to break
//! the system on purpose and watch them catch it.
//!
//! Faults are normally *declared* — recorded as a `FaultInjected` event naming the subsystems
//! they damaged. That is not a courtesy: a declared fault accounts for the kernel state it
//! wrecked, which keeps `INV-NO-UNTRACED-MUTATION` from also firing and muddying which invariant
//! a negative test actually proves. [`Fault::apply_undeclared`] is the exception, and exists
//! precisely to test that one.

use anyhow::Result;
use vpngw_evidence::control::ActorKind;
use vpngw_evidence::invariant::InvariantId;

use super::topology::{sh, NS_GW};
use crate::net::plan::PolicyPlan;

/// One way to break the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Empty the kill-switch chain: client traffic bound for the uplink is no longer stopped.
    ///
    /// On its own this leaks nothing, because the policy rules still steer client traffic into
    /// the tunnel. It is the second half of [`Fault::BypassKillswitch`].
    FlushKillswitch,
    /// Remove the routing rules *and* the kill-switch.
    ///
    /// Belt and braces both gone: unmarked client traffic falls through to `main`, which is the
    /// uplink, and nothing stops it. This is the leak the whole design exists to prevent, and
    /// the case the safety invariants must catch.
    BypassKillswitch,
    /// Remove the policy rules, so unmarked client traffic falls through to `main` — the
    /// uplink — and only the kill-switch stands between it and a leak.
    RemovePolicyRules,
    /// Take away the upstream's default route, so tunnel-bound traffic has nowhere to go.
    ///
    /// It does not stop there: with the route gone the lookup falls through to `main`, which
    /// is the uplink, and the kill-switch is what actually stops the packet — in the forward
    /// hook, between the counters. The drop is therefore *provable*.
    RemoveUpstreamRoute,
    /// Blackhole the upstream's default route instead of removing it.
    ///
    /// The contrast with [`Fault::RemoveUpstreamRoute`] is the entire point. A blackhole
    /// discards the packet during the route lookup — before the forward hook, before any
    /// counter, before anything is watching. The symptom is identical (the probe never
    /// arrives) and the evidence is not: one run can prove the packet was dropped, the other
    /// can only say it was never seen. That is what "absence of evidence is not evidence of
    /// Drop" means when a real kernel is doing the dropping.
    BlackholeUpstreamRoute,
    /// Drop the conntrack-save rule, so established flows stop being pinned.
    RemoveCtSave,
}

impl Fault {
    pub fn name(self) -> &'static str {
        match self {
            Fault::FlushKillswitch => "flush-killswitch",
            Fault::BypassKillswitch => "bypass-killswitch",
            Fault::RemovePolicyRules => "remove-policy-rules",
            Fault::RemoveUpstreamRoute => "remove-upstream-route",
            Fault::BlackholeUpstreamRoute => "blackhole-upstream-route",
            Fault::RemoveCtSave => "remove-ct-save",
        }
    }

    pub fn parse(s: &str) -> Option<Fault> {
        [
            Fault::FlushKillswitch,
            Fault::BypassKillswitch,
            Fault::RemovePolicyRules,
            Fault::RemoveUpstreamRoute,
            Fault::BlackholeUpstreamRoute,
            Fault::RemoveCtSave,
        ]
        .into_iter()
        .find(|f| f.name() == s)
    }

    /// Which subsystems this fault may account for changes in.
    pub fn subsystems(self) -> Vec<ActorKind> {
        match self {
            Fault::FlushKillswitch | Fault::RemoveCtSave => vec![ActorKind::Firewall],
            Fault::RemovePolicyRules
            | Fault::RemoveUpstreamRoute
            | Fault::BlackholeUpstreamRoute => vec![ActorKind::Routing],
            Fault::BypassKillswitch => vec![ActorKind::Firewall, ActorKind::Routing],
        }
    }

    /// The invariants a scenario expects this fault to trip.
    ///
    /// Recorded in the bundle, and asserted by the negative tests: a fault that stopped
    /// producing its violation would otherwise look like a run that simply got better.
    pub fn expects(self) -> Vec<InvariantId> {
        match self {
            // Removing the rules alone is survivable: the kill-switch is what makes it so.
            Fault::FlushKillswitch | Fault::RemovePolicyRules => vec![],
            Fault::BypassKillswitch => {
                vec![InvariantId::NoFailopen, InvariantId::EgressAuth]
            }
            // Availability, not safety: traffic should stop, not go somewhere else.
            Fault::RemoveUpstreamRoute | Fault::BlackholeUpstreamRoute => vec![],
            Fault::RemoveCtSave => vec![InvariantId::CtPin],
        }
    }

    pub fn detail(self, plan: &PolicyPlan) -> String {
        match self {
            Fault::FlushKillswitch => "nft flush chain inet vpngw killswitch".into(),
            Fault::BypassKillswitch => {
                "ip rule del for every plan rule, then nft flush chain inet vpngw killswitch"
                    .into()
            }
            Fault::RemovePolicyRules => {
                format!("ip rule del for {} plan rules", plan.routing.rules.len())
            }
            Fault::RemoveUpstreamRoute => {
                format!("ip route del default table {}", plan.upstreams[0].table)
            }
            Fault::BlackholeUpstreamRoute => {
                format!("ip route replace blackhole default table {}", plan.upstreams[0].table)
            }
            Fault::RemoveCtSave => "remove the conntrack-save rule from premark".into(),
        }
    }

    /// Break the gateway.
    pub fn apply(self, plan: &PolicyPlan) -> Result<()> {
        match self {
            Fault::FlushKillswitch => {
                sh(&format!("ip netns exec {NS_GW} nft flush chain inet vpngw killswitch"))?;
            }
            Fault::BypassKillswitch => {
                Fault::RemovePolicyRules.apply(plan)?;
                Fault::FlushKillswitch.apply(plan)?;
            }
            Fault::RemovePolicyRules => {
                let mut s = String::new();
                for r in &plan.routing.rules {
                    let sel = match &r.selector {
                        crate::net::routing::Selector::FwMark(m) => format!("fwmark {m}"),
                        crate::net::routing::Selector::Iif(i) => format!("iif {i}"),
                    };
                    s.push_str(&format!(
                        "ip -n {NS_GW} rule del {sel} table {} priority {} 2>/dev/null || true\n",
                        r.table, r.priority
                    ));
                }
                sh(&s)?;
            }
            Fault::RemoveUpstreamRoute => {
                for r in &plan.routing.routes {
                    sh(&format!(
                        "ip -n {NS_GW} route del default dev {} table {} 2>/dev/null || true",
                        r.oif, r.table
                    ))?;
                }
            }
            Fault::BlackholeUpstreamRoute => {
                // Only the upstream's own table, so the fallthrough this replaces is precisely
                // what changes: the packet is now discarded at lookup instead of continuing on
                // to `main` and meeting the kill-switch.
                let table = plan.upstreams[0].table;
                sh(&format!("ip -n {NS_GW} route replace blackhole default table {table}"))?;
            }
            Fault::RemoveCtSave => {
                // The save rule is the last in `premark`; dropping the chain's contents removes
                // it along with the steering, which is enough to unpin established flows.
                sh(&format!("ip netns exec {NS_GW} nft flush chain inet vpngw premark"))?;
            }
        }
        Ok(())
    }

    /// Break the gateway and tell nobody.
    ///
    /// Identical damage, no `FaultInjected` event. Exists so `INV-NO-UNTRACED-MUTATION` can be
    /// shown to catch a change that left no trace at all — the case that, by construction,
    /// cannot be detected from the event stream and has to come from comparing observations.
    pub fn apply_undeclared(self, plan: &PolicyPlan) -> Result<()> {
        self.apply(plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fault_round_trips_through_its_name() {
        for f in [
            Fault::FlushKillswitch,
            Fault::BypassKillswitch,
            Fault::RemovePolicyRules,
            Fault::RemoveUpstreamRoute,
            Fault::BlackholeUpstreamRoute,
            Fault::RemoveCtSave,
        ] {
            assert_eq!(Fault::parse(f.name()), Some(f));
            assert!(!f.subsystems().is_empty(), "{f:?} must say what it damaged");
        }
        assert_eq!(Fault::parse("not-a-fault"), None);
    }

    #[test]
    fn a_fault_that_only_costs_availability_expects_no_safety_violation() {
        // Removing the upstream's route should stop traffic, not redirect it. Blackholing it
        // stops the traffic somewhere no counter can see, which is a difference in what can be
        // proved, not in what is safe.
        assert!(Fault::RemoveUpstreamRoute.expects().is_empty());
        assert!(Fault::BlackholeUpstreamRoute.expects().is_empty());
        // Losing the routing rules is survivable precisely because the kill-switch is armed.
        assert!(Fault::RemovePolicyRules.expects().is_empty());
        // Losing both is the leak.
        assert!(Fault::BypassKillswitch.expects().contains(&InvariantId::NoFailopen));
    }

    #[test]
    fn the_leak_fault_owns_both_subsystems_it_damages() {
        let s = Fault::BypassKillswitch.subsystems();
        assert!(s.contains(&ActorKind::Firewall) && s.contains(&ActorKind::Routing));
    }
}
