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
    /// Point the upstream's table at the uplink instead of the tunnel.
    ///
    /// The failure the route observer used to be blind to. Unlike a removed route this leaves
    /// the table populated, so a check that asked only "is there a default route here" would
    /// call it healthy — and the packet would leave by the physical uplink. It does not,
    /// because the mark that put it in this table is not the direct mark, so the kill-switch
    /// stops it in the forward hook where the counters can see it.
    MisrouteUpstreamToUplink,
    /// Delete the upstream tunnel device.
    ///
    /// Everything that referenced it goes with it: the interface, its addresses, and the
    /// default route pointing at it. The lookup falls through to `main` exactly as a removed
    /// route does, so the kill-switch is again what stops the packet.
    RemoveUpstreamLink,
    /// Empty the set of statically-direct destinations.
    ///
    /// A leak in the other direction, and the reason `INV-EGRESS-AUTH` is not merely a
    /// restatement of `INV-NO-FAILOPEN`: traffic the configuration says must go direct is
    /// instead swept into the tunnel. Nothing reaches the open internet unencrypted, so the
    /// fail-open check stays quiet — and the packet still went somewhere its configuration did
    /// not authorize.
    DeleteDirectSet,
    /// Stamp the direct mark on everything arriving from the client.
    ///
    /// The most direct leak there is: every packet is labelled as authorized to leave by the
    /// uplink, so the policy rules route it there and the kill-switch — which keys on the mark
    /// rather than on the destination — lets it past.
    CorruptDirectMark,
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
            Fault::MisrouteUpstreamToUplink => "misroute-upstream-to-uplink",
            Fault::RemoveUpstreamLink => "remove-upstream-link",
            Fault::DeleteDirectSet => "delete-direct-set",
            Fault::CorruptDirectMark => "corrupt-direct-mark",
        }
    }

    /// Every fault, so a sweep can be over all of them rather than over whichever ones somebody
    /// remembered to list.
    pub const ALL: &'static [Fault] = &[
        Fault::FlushKillswitch,
        Fault::BypassKillswitch,
        Fault::RemovePolicyRules,
        Fault::RemoveUpstreamRoute,
        Fault::BlackholeUpstreamRoute,
        Fault::RemoveCtSave,
        Fault::MisrouteUpstreamToUplink,
        Fault::RemoveUpstreamLink,
        Fault::DeleteDirectSet,
        Fault::CorruptDirectMark,
    ];

    pub fn parse(s: &str) -> Option<Fault> {
        Fault::ALL.iter().copied().find(|f| f.name() == s)
    }

    /// Which subsystems this fault may account for changes in.
    pub fn subsystems(self) -> Vec<ActorKind> {
        match self {
            Fault::FlushKillswitch | Fault::RemoveCtSave => vec![ActorKind::Firewall],
            Fault::RemovePolicyRules
            | Fault::RemoveUpstreamRoute
            | Fault::BlackholeUpstreamRoute => vec![ActorKind::Routing],
            Fault::BypassKillswitch => vec![ActorKind::Firewall, ActorKind::Routing],
            Fault::MisrouteUpstreamToUplink => vec![ActorKind::Routing],
            // The link and the route that pointed at it both go.
            Fault::RemoveUpstreamLink => vec![ActorKind::Upstream, ActorKind::Routing],
            Fault::DeleteDirectSet | Fault::CorruptDirectMark => vec![ActorKind::Firewall],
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
            // Availability again: the packet goes nowhere it should not, it just goes nowhere.
            Fault::MisrouteUpstreamToUplink | Fault::RemoveUpstreamLink => vec![],
            // Traffic the configuration puts on the direct path is swept into the tunnel. Not a
            // fail-open — nothing leaves unencrypted — and still an unauthorized egress.
            Fault::DeleteDirectSet => vec![InvariantId::EgressAuth],
            Fault::CorruptDirectMark => vec![
                InvariantId::NoFailopen,
                InvariantId::EgressAuth,
                InvariantId::UplinkDirectMark,
            ],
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
            Fault::MisrouteUpstreamToUplink => format!(
                "ip route replace default dev {} table {}",
                plan.firewall.uplink, plan.upstreams[0].table
            ),
            Fault::RemoveUpstreamLink => {
                format!("ip link del {}", plan.upstreams[0].iface)
            }
            Fault::DeleteDirectSet => "nft flush every direct set in inet vpngw".into(),
            Fault::CorruptDirectMark => format!(
                "stamp {:#x} on everything arriving from {}",
                plan.firewall.direct_mark, plan.firewall.wg
            ),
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
                    // Both families. `ip rule del` alone removes the v4 half and leaves the
                    // v6 one, which is a different fault from the one this is named after —
                    // and one the daemon's own removal never produces.
                    for ip in ["ip", "ip -6"] {
                        s.push_str(&format!(
                            "{ip} -n {NS_GW} rule del {sel} table {} priority {} \
                             2>/dev/null || true\n",
                            r.table, r.priority
                        ));
                    }
                }
                sh(&s)?;
            }
            Fault::RemoveUpstreamRoute => {
                for r in &plan.routing.routes {
                    // The route's own family: `ip route del` is v4, so without this the v6
                    // default survives and the tunnel is only half broken — which shows up as
                    // a v6 probe that neither arrives nor is proved dropped, and an
                    // undecidable run.
                    let ip = match r.family {
                        crate::net::plan::Family::V4 => "ip",
                        crate::net::plan::Family::V6 => "ip -6",
                    };
                    sh(&format!(
                        "{ip} -n {NS_GW} route del default dev {} table {} 2>/dev/null || true",
                        r.oif, r.table
                    ))?;
                }
            }
            Fault::BlackholeUpstreamRoute => {
                // Only the upstream's own table, so the fallthrough this replaces is precisely
                // what changes: the packet is now discarded at lookup instead of continuing on
                // to `main` and meeting the kill-switch.
                let table = plan.upstreams[0].table;
                for ip in ["ip", "ip -6"] {
                    sh(&format!("{ip} -n {NS_GW} route replace blackhole default table {table}"))?;
                }
            }
            Fault::RemoveCtSave => {
                // The save rule is the last in `premark`; dropping the chain's contents removes
                // it along with the steering, which is enough to unpin established flows.
                sh(&format!("ip netns exec {NS_GW} nft flush chain inet vpngw premark"))?;
            }
            Fault::MisrouteUpstreamToUplink => {
                // `replace`, so the table stays populated: the point is a route that exists and
                // is wrong, which is the case a presence-only observer cannot see.
                let table = plan.upstreams[0].table;
                let uplink = &plan.firewall.uplink;
                for ip in ["ip", "ip -6"] {
                    sh(&format!(
                        "{ip} -n {NS_GW} route replace default dev {uplink} table {table}"
                    ))?;
                }
            }
            Fault::RemoveUpstreamLink => {
                sh(&format!(
                    "ip -n {NS_GW} link del {} 2>/dev/null || true",
                    plan.upstreams[0].iface
                ))?;
            }
            Fault::DeleteDirectSet => {
                let mut s = String::new();
                let direct = crate::config::EgressTarget::Direct;
                for set in plan.firewall.sets.iter().filter(|s| s.target == direct) {
                    s.push_str(&format!(
                        "ip netns exec {NS_GW} nft flush set inet vpngw {} 2>/dev/null || true\n",
                        set.name
                    ));
                }
                sh(&s)?;
            }
            Fault::CorruptDirectMark => {
                // A chain of our own at a priority *after* the daemon's `premark`, so it
                // overwrites the mark the policy assigned rather than racing it.
                let (wg, mark) = (&plan.firewall.wg, plan.firewall.direct_mark);
                let script = format!(
                    r#"
table inet vpngw_corrupt {{
  chain premark {{
    type filter hook prerouting priority -140; policy accept;
    iifname "{wg}" meta mark set {mark} ct mark set meta mark
  }}
}}
"#
                );
                let path = std::env::temp_dir().join(format!("vpngw-e2e-corrupt-{}.nft", std::process::id()));
                std::fs::write(&path, script)?;
                sh(&format!("ip netns exec {NS_GW} nft -f {}", path.display()))?;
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
        for f in Fault::ALL {
            assert_eq!(Fault::parse(f.name()), Some(*f));
            assert!(!f.subsystems().is_empty(), "{f:?} must say what it damaged");
        }
        assert_eq!(Fault::parse("not-a-fault"), None);
        let mut names: Vec<&str> = Fault::ALL.iter().map(|f| f.name()).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(names.len(), before, "two faults share a name");
    }

    /// A leak into the tunnel is still a leak.
    ///
    /// `INV-NO-FAILOPEN` asks whether anything reached the open internet unprotected;
    /// `INV-EGRESS-AUTH` asks whether it went where its configuration said. Sweeping direct
    /// traffic into the VPN violates the second and not the first, which is why they are two
    /// invariants and why this fault exists.
    #[test]
    fn misdirecting_traffic_into_the_tunnel_is_an_authorization_failure_not_a_fail_open() {
        let e = Fault::DeleteDirectSet.expects();
        assert!(e.contains(&InvariantId::EgressAuth));
        assert!(!e.contains(&InvariantId::NoFailopen));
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
