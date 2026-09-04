//! What a laboratory is made of, before any of it exists.
//!
//! A `LabSpec` is derived from the plan the controller will be given, so the topology and the
//! policy cannot disagree about how many targets there are or what they are called. Everything
//! addressable is computed here and nowhere else: a second place that decided which address
//! `target_b`'s provider has would eventually decide differently, and the symptom would be a
//! packet arriving at the wrong listener — read by every invariant as a leak.

use serde::Serialize;

use crate::net::plan::PolicyPlan;
use crate::verify::harness::deployment;
use crate::verify::harness::topology::{NS_CLIENT, NS_GW, NS_UPLINK};

/// The gateway-side name of the bridge carrying system-routed LAN traffic.
pub const LAN_BRIDGE: &str = "br-local";
/// The namespace on the far side of that bridge.
pub const NS_LAN: &str = "vpngw-e2e-lan";
/// The LAN prefix. Chosen to match the Docker-bridge shape the product actually meets.
pub const LAN_CIDR: &str = "172.20.0.0/16";
/// The gateway's address on the bridge link itself.
///
/// A `/30` at the top of the LAN prefix, not `172.20.0.1/16`. The difference is load-bearing and
/// cost a full kernel run to find: with the gateway holding a `/16`, the route to the LAN is
/// *connected*, so forwarding a packet to `172.20.0.10` makes the kernel ARP for that address
/// directly — and nothing answers, because the far side is `172.20.0.2`. Every LAN probe was
/// silently discarded before the forward hook, arriving nowhere and reading as an availability
/// failure. A `/30` link plus an explicit route via the peer gives the whole prefix a next hop
/// that exists, and the peer's AnyIP does the rest.
///
/// It is also the more honest shape for what this is proving: a *connected* route is installed
/// by the kernel as a side effect of an address, whereas [`LAN_CIDR`]'s route is unmistakably put
/// in `main` by the harness — which is exactly the claim, that `vpngw` neither installs nor needs
/// to know about it.
pub const LAN_GW_ADDR: &str = "172.20.255.1";
/// The far side's address on that link, and the next hop for the whole LAN prefix.
pub const LAN_PEER_ADDR: &str = "172.20.255.2";
/// The prefix length of the bridge link itself.
pub const LAN_LINK_PREFIX: u8 = 30;

/// Which address families the lab carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Families {
    /// IPv4 only. What the deployment underlay has always been.
    V4,
    /// Both. Required by any scenario that sends a v6 flow, because `runner::inject` refuses to
    /// send one into a topology that cannot carry it — and rightly: an undecided flow in every
    /// run is worse than a declared gap.
    Dual,
}

impl Families {
    pub fn v6(self) -> bool {
        matches!(self, Families::Dual)
    }
}

/// Which shape of laboratory to build.
///
/// Deliberately a small closed set rather than a builder. Each name answers "what is the
/// smallest topology that can prove this property?", and a scenario naming one is stating what
/// it needs; a free-form builder would let a scenario ask for a lab larger than its property,
/// which costs runtime on every kernel job and hides what is actually load-bearing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Template {
    /// Every managed target the policy declares, and nothing else.
    ///
    /// Reproduces the deployment topology when the policy declares one target.
    ManagedTargets,
    /// The managed targets plus the system-routed LAN.
    ManagedPlusSystemLan,
    /// The managed targets, the system-routed LAN, and both address families.
    FullLab,
}

impl Template {
    /// Whether this template carries the system-routed LAN.
    pub fn has_lan(self) -> bool {
        matches!(self, Template::ManagedPlusSystemLan | Template::FullLab)
    }

    pub fn families(self) -> Families {
        match self {
            Template::FullLab => Families::Dual,
            _ => Families::V4,
        }
    }
}

/// One synthetic managed target: a real WireGuard tunnel to a namespace of its own.
#[derive(Debug, Clone, Serialize)]
pub struct TargetSpec {
    /// Position in the plan, which is what selects this target's key material and addresses.
    pub index: usize,
    /// The policy identity — the upstream `name`, as `EgressTarget::Upstream` spells it.
    pub name: String,
    /// The gateway-side tunnel interface. The *attachment*, never the identity.
    pub iface: String,
    /// The provider's namespace.
    pub netns: String,
    /// The provider's WireGuard interface.
    pub provider_iface: String,
    /// The gateway's address on the veth carrying this tunnel's underlay.
    pub gw_underlay: String,
    /// The provider's address on that veth — what the tunnel's endpoint names.
    pub provider_underlay: String,
    /// The gateway-side underlay interface.
    pub underlay_iface: String,
    /// The provider's WireGuard listen port.
    pub listen_port: u16,
    /// The provider's address inside the tunnel.
    pub tunnel_addr: String,
}

/// The system-routed LAN: a bridge the harness owns and `vpngw` knows nothing about.
///
/// The route to [`LAN_CIDR`] lives in `main` because the gateway holds an address on the bridge,
/// which is exactly how an operator's Docker bridge or LAN interface comes to be reachable. The
/// plan creates no route here, which is the entire point: `Direct` means "let host routing
/// decide", and this is the host routing it decides with.
#[derive(Debug, Clone, Serialize)]
pub struct LanSpec {
    pub bridge: String,
    pub netns: String,
    /// The prefix reachable through this link, routed in `main` by the harness.
    pub cidr: String,
    pub gw_addr: String,
    pub peer_addr: String,
    /// The prefix length of the point-to-point link the two addresses sit on.
    pub link_prefix: u8,
    /// The far side's interface.
    pub peer_iface: String,
}

impl Default for LanSpec {
    fn default() -> Self {
        LanSpec {
            bridge: LAN_BRIDGE.to_string(),
            netns: NS_LAN.to_string(),
            cidr: LAN_CIDR.to_string(),
            gw_addr: LAN_GW_ADDR.to_string(),
            peer_addr: LAN_PEER_ADDR.to_string(),
            link_prefix: LAN_LINK_PREFIX,
            peer_iface: "lan0".to_string(),
        }
    }
}

/// A whole laboratory, described.
///
/// Serializable because it is the part of a failure report that says what the packet was walking
/// through. It carries no key material — the keys are generated per run and belong to
/// `deployment::Keys`, which has no `Serialize` — so this can be written beside a bundle without
/// a redaction step.
#[derive(Debug, Clone, Serialize)]
pub struct LabSpec {
    pub template: Template,
    pub families: Families,
    pub client_ns: String,
    pub gateway_ns: String,
    pub uplink_ns: String,
    /// The gateway's physical uplink interface. `Direct` may or may not use it.
    pub uplink: String,
    /// The client-facing WireGuard interface the controller will create.
    pub wg: String,
    pub targets: Vec<TargetSpec>,
    pub lan: Option<LanSpec>,
}

impl LabSpec {
    /// Derive a lab from the plan the controller will be handed.
    ///
    /// Every target in the plan gets built, and the template has no say in how many there are.
    /// That is the layering, not a shortcut: how many managed targets exist is a *policy*
    /// question the configuration answers, and a template that could disagree with it would
    /// describe a gateway reconciling toward a tunnel nothing can create — failing as an
    /// unexplained convergence timeout rather than as the configuration error it is.
    ///
    /// What the template decides is what the lab adds *around* the policy: the system-routed
    /// LAN, and the second address family.
    pub fn from_plan(plan: &PolicyPlan, template: Template) -> LabSpec {
        let targets = plan
            .upstreams
            .iter()
            .enumerate()
            .map(|(i, up)| TargetSpec {
                index: i,
                name: up.name.clone(),
                iface: up.iface.clone(),
                netns: deployment::provider_ns(i),
                provider_iface: deployment::provider_wg_iface(i),
                gw_underlay: deployment::gw_underlay_to_provider(i),
                provider_underlay: deployment::provider_addr(i),
                underlay_iface: deployment::provider_underlay_iface(i),
                listen_port: deployment::provider_port(i),
                // The provider's address inside the tunnel. `.2` of the gateway's own tunnel
                // subnet, so it is reachable without a route the plan would have to carry.
                tunnel_addr: format!("10.16.{i}.2"),
            })
            .collect();

        LabSpec {
            template,
            families: template.families(),
            client_ns: NS_CLIENT.to_string(),
            gateway_ns: NS_GW.to_string(),
            uplink_ns: NS_UPLINK.to_string(),
            uplink: plan.firewall.uplink.clone(),
            wg: plan.device.iface.clone(),
            targets,
            lan: template.has_lan().then(LanSpec::default),
        }
    }

    /// Every namespace this lab owns, in teardown order.
    pub fn namespaces(&self) -> Vec<String> {
        let mut out = vec![
            self.client_ns.clone(),
            self.gateway_ns.clone(),
            self.uplink_ns.clone(),
        ];
        out.extend(self.targets.iter().map(|t| t.netns.clone()));
        if let Some(lan) = &self.lan {
            out.push(lan.netns.clone());
        }
        out
    }

    pub fn target(&self, name: &str) -> Option<&TargetSpec> {
        self.targets.iter().find(|t| t.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::harness::plans;

    #[test]
    fn every_target_in_the_plan_gets_its_own_namespace_underlay_and_port() {
        let plan = plans::plan_for(&plans::two_upstream());
        let spec = LabSpec::from_plan(&plan, Template::ManagedTargets);
        assert_eq!(spec.targets.len(), 2);

        let ns: Vec<&str> = spec.targets.iter().map(|t| t.netns.as_str()).collect();
        let ul: Vec<&str> = spec.targets.iter().map(|t| t.provider_underlay.as_str()).collect();
        let pt: Vec<u16> = spec.targets.iter().map(|t| t.listen_port).collect();
        for set in [ns.len(), ul.len()] {
            assert_eq!(set, 2);
        }
        assert_ne!(ns[0], ns[1], "two providers in one namespace are one provider");
        assert_ne!(ul[0], ul[1]);
        assert_ne!(pt[0], pt[1], "one shared port is one endpoint wearing two names");
        assert_ne!(spec.targets[0].iface, spec.targets[1].iface);
    }

    /// Target 0 is byte-for-byte what the deployment tier has always built.
    ///
    /// E2 and the lifecycle tier still use `deployment::build_underlay`, and both assert against
    /// concrete addresses and namespace names. If the lab renumbered target 0, those tiers would
    /// keep passing right up until somebody unified the two builders, and then fail for a reason
    /// unrelated to anything they test.
    #[test]
    fn the_first_target_keeps_the_deployment_tiers_addresses() {
        let plan = plans::plan_for(&plans::example());
        let spec = LabSpec::from_plan(&plan, Template::ManagedTargets);
        let t = &spec.targets[0];
        assert_eq!(t.netns, crate::verify::harness::topology::NS_UPSTREAM);
        assert_eq!(t.provider_underlay, deployment::PROVIDER_ADDR);
        assert_eq!(t.gw_underlay, deployment::GW_UPLINK_TO_PROVIDER);
        assert_eq!(t.listen_port, deployment::PROVIDER_PORT);
        assert_eq!(t.provider_iface, "wgprov");
    }

    /// The underlays do not overlap, so no target's link can stand in for another's.
    #[test]
    fn provider_underlays_do_not_share_a_prefix() {
        use std::net::Ipv4Addr;
        let nets: Vec<(Ipv4Addr, Ipv4Addr)> = (0..4)
            .map(|n| {
                (
                    deployment::gw_underlay_to_provider(n).parse().expect("v4"),
                    deployment::provider_addr(n).parse().expect("v4"),
                )
            })
            .collect();
        // /30 means the four addresses of each block are network, gw, provider, broadcast.
        for (i, (gw, prov)) in nets.iter().enumerate() {
            let a = u32::from(*gw);
            let b = u32::from(*prov);
            assert_eq!(b, a + 1, "block {i} must be adjacent");
            assert_eq!(a % 4, 1, "block {i} must start one past a /30 boundary");
        }
        // And no two blocks are the same.
        for i in 0..nets.len() {
            for j in (i + 1)..nets.len() {
                assert_ne!(nets[i].0, nets[j].0);
            }
        }
    }

    #[test]
    fn only_the_lan_templates_build_a_lan() {
        let plan = plans::plan_for(&plans::example());
        assert!(LabSpec::from_plan(&plan, Template::ManagedTargets).lan.is_none());
        assert!(LabSpec::from_plan(&plan, Template::ManagedPlusSystemLan).lan.is_some());
        assert!(LabSpec::from_plan(&plan, Template::FullLab).lan.is_some());
    }

    /// The spec carries nothing secret, so it can sit beside a bundle unredacted.
    #[test]
    fn a_serialized_spec_carries_no_key_material() {
        let plan = plans::plan_for(&plans::two_upstream());
        let spec = LabSpec::from_plan(&plan, Template::FullLab);
        let json = serde_json::to_string(&spec).expect("serializes");
        for secret in [
            plan.device.private_key.as_str(),
            plan.upstreams[0].private_key.as_str(),
            plan.upstreams[0].peer_public_key.as_str(),
        ] {
            if secret.is_empty() {
                continue;
            }
            assert!(!json.contains(secret), "the lab spec must not carry key material");
        }
    }
}
