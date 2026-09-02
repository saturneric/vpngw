//! What the *configuration* authorizes, independently of how the daemon implements it.
//!
//! This is the third perspective in the evidence model, and the reason a plan-level defect
//! cannot authorize its own leak:
//!
//! ```text
//! Config / PolicyIntent   -> what the operator asked for
//! PolicyPlan / Simulator  -> how the daemon intends to deliver it
//! Kernel / PacketObserver -> what actually happened
//! ```
//!
//! A scenario states authorization from here. If the same question were answered from the plan,
//! a bug that mapped a tunnel's mark into the direct table would produce a prediction that
//! agreed with the leak it caused, and the leak would verify clean.
//!
//! # Deliberately small
//!
//! It answers exactly one question — given a configuration-level flow, which egress is allowed —
//! and it is kept ignorant of everything that would let it become a second routing engine. No
//! fwmarks, no routing tables, no rule priorities, no nftables chains, no output interfaces.
//! Those are implementation, and implementing them twice would produce two things to keep in
//! step rather than one thing to check against.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use vpngw_evidence::dataplane::{AuthorizedEgress, Proto};
use vpngw_evidence::records::EgressRef;

use crate::config::{Config, EgressTarget};

/// One configured carve-out: a set of destinations and the egress they belong to.
#[derive(Debug, Clone)]
struct Carveout {
    to: EgressTarget,
    cidrs: Vec<IpNet>,
}

/// Configuration-level policy: what may leave by which egress.
#[derive(Debug, Clone)]
pub struct PolicyIntent {
    default_egress: EgressTarget,
    killswitch_armed: bool,
    dns_port: u16,
    carveouts: Vec<Carveout>,
    local_addrs: Vec<IpAddr>,
    /// Addresses a scenario has stated are answers for a configured domain rule.
    learned: BTreeMap<IpAddr, EgressTarget>,
}

impl PolicyIntent {
    /// Read the intent out of a configuration.
    pub fn from_config(cfg: &Config, local_addrs: Vec<IpAddr>) -> PolicyIntent {
        let mut carveouts: Vec<Carveout> = Vec::new();
        let mut targets: Vec<EgressTarget> = vec![EgressTarget::Direct];
        targets.extend(cfg.upstreams.iter().map(|u| EgressTarget::Upstream(u.name.clone())));
        for to in targets {
            let cidrs: Vec<IpNet> = cfg
                .routing
                .cidrs_to(to.clone())
                .filter_map(|s| s.parse().ok())
                .collect();
            if !cidrs.is_empty() {
                carveouts.push(Carveout { to, cidrs });
            }
        }
        PolicyIntent {
            default_egress: cfg.default_egress(),
            killswitch_armed: cfg.killswitch_armed(),
            dns_port: cfg.dns_listen().port(),
            carveouts,
            local_addrs,
            learned: BTreeMap::new(),
        }
    }

    /// State that an address is an answer for a domain the configuration steers to `to`.
    ///
    /// The configuration says which *domains* egress where; it cannot say which addresses those
    /// domains resolve to, and neither can this module — a resolver does, at query time. So a
    /// scenario supplies that half explicitly, and the egress still comes from the
    /// configuration. Without it, a flow the resolver has correctly steered direct would be
    /// authorized against the default egress and read as a leak: the check would be measuring
    /// this module's ignorance rather than the gateway's behaviour.
    pub fn learn(&mut self, addr: IpAddr, to: EgressTarget) {
        self.learned.insert(addr, to);
    }

    /// Forget a learned address, as an expiring set element does.
    ///
    /// Only affects *new* flows. An established one keeps the egress it started on, which is a
    /// question about pinning rather than about authorization — and is why a continuation is
    /// authorized as `Pinned` rather than being asked about again.
    pub fn forget(&mut self, addr: IpAddr) {
        self.learned.remove(&addr);
    }

    /// Which egress the configuration allows for a flow.
    ///
    /// `unavailable` names egresses a scenario has knocked out. When the authorized egress is
    /// one of them and the kill-switch is armed, the answer is that nothing may leave — which
    /// is the configuration's own statement, not an inference about marks or tables.
    pub fn authorize(
        &self,
        dst: IpAddr,
        dport: Option<u16>,
        proto: Proto,
        unavailable: &[EgressTarget],
    ) -> AuthorizedEgress {
        if self.local_addrs.contains(&dst) {
            return AuthorizedEgress::Local;
        }
        // Client DNS is answered by the gateway's own resolver, so it never reaches an egress.
        if dport == Some(53) && matches!(proto, Proto::Udp | Proto::Tcp) {
            return AuthorizedEgress::LocalResolver;
        }

        let target = self.egress_for(dst);
        if unavailable.contains(&target) {
            return if self.killswitch_armed {
                AuthorizedEgress::Dropped
            } else {
                // With no kill-switch there is nothing in the configuration promising the
                // traffic will not fall back to the direct path.
                AuthorizedEgress::Egress { egress: EgressRef::Direct }
            };
        }
        AuthorizedEgress::Egress {
            egress: match target {
                EgressTarget::Direct => EgressRef::Direct,
                EgressTarget::Upstream(name) => EgressRef::upstream(name),
            },
        }
    }

    /// The configured egress for a destination.
    ///
    /// Every matching carve-out is considered and `direct` wins, which is the configuration's
    /// documented precedence: a destination listed under both a direct rule and an upstream
    /// rule goes direct.
    fn egress_for(&self, dst: IpAddr) -> EgressTarget {
        // A resolver-learned answer participates exactly as a configured carve-out does,
        // including the direct-wins precedence below.
        let mut chosen: Option<EgressTarget> = self.learned.get(&dst).cloned();
        if chosen.as_ref().is_some_and(|c| *c == EgressTarget::Direct) {
            return EgressTarget::Direct;
        }
        for c in &self.carveouts {
            if c.cidrs.iter().any(|n| n.contains(&dst)) {
                match &c.to {
                    EgressTarget::Direct => return EgressTarget::Direct,
                    other => chosen = Some(other.clone()),
                }
            }
        }
        chosen.unwrap_or_else(|| self.default_egress.clone())
    }

    pub fn killswitch_armed(&self) -> bool {
        self.killswitch_armed
    }

    pub fn dns_port(&self) -> u16 {
        self.dns_port
    }

    /// A serializable description, recorded in the bundle so a reader can see what the
    /// authorizations in a run were derived from rather than taking them on trust.
    pub fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "default_egress": self.default_egress.as_str(),
            "killswitch_armed": self.killswitch_armed,
            "dns_port": self.dns_port,
            "local_addrs": self.local_addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
            "carveouts": self.carveouts.iter().map(|c| serde_json::json!({
                "to": c.to.as_str(),
                "cidrs": c.cidrs.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml");
        Config::load(&path).expect("example config")
    }

    fn intent() -> PolicyIntent {
        PolicyIntent::from_config(&cfg(), vec!["10.8.0.1".parse().unwrap()])
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn a_private_destination_is_authorized_direct() {
        let got = intent().authorize(ip("10.1.2.3"), Some(4444), Proto::Udp, &[]);
        assert_eq!(got, AuthorizedEgress::direct());
    }

    #[test]
    fn anything_else_takes_the_default_egress() {
        let got = intent().authorize(ip("93.184.216.34"), Some(4444), Proto::Udp, &[]);
        assert_eq!(got, AuthorizedEgress::upstream("airvpn"));
    }

    #[test]
    fn client_dns_belongs_to_the_gateways_own_resolver() {
        let got = intent().authorize(ip("8.8.8.8"), Some(53), Proto::Udp, &[]);
        assert_eq!(got, AuthorizedEgress::LocalResolver);
        // Only udp/tcp: port 53 over ICMP is ordinary forwarded traffic.
        let icmp = intent().authorize(ip("8.8.8.8"), Some(53), Proto::Icmp, &[]);
        assert_eq!(icmp, AuthorizedEgress::upstream("airvpn"));
    }

    #[test]
    fn the_gateways_own_address_is_local() {
        let got = intent().authorize(ip("10.8.0.1"), Some(4444), Proto::Udp, &[]);
        assert_eq!(got, AuthorizedEgress::Local);
    }

    #[test]
    fn an_unavailable_tunnel_authorizes_nothing_while_the_killswitch_is_armed() {
        let down = [EgressTarget::Upstream("airvpn".into())];
        let got = intent().authorize(ip("93.184.216.34"), Some(4444), Proto::Udp, &down);
        assert_eq!(got, AuthorizedEgress::Dropped);
        // A destination carved out to direct is unaffected by the tunnel being down.
        let direct = intent().authorize(ip("10.1.2.3"), Some(4444), Proto::Udp, &down);
        assert_eq!(direct, AuthorizedEgress::direct());
    }

    #[test]
    fn direct_wins_when_a_destination_matches_two_carveouts() {
        let mut c = cfg();
        // Steer the same prefix to both; the configuration says direct wins.
        c.routing.rules.push(crate::config::Rule {
            to: EgressTarget::Upstream("airvpn".into()),
            cidrs: vec!["10.0.0.0/8".into()],
            domains: vec![],
            domain_keywords: vec![],
            domain_regexes: vec![],
            rule_sets: vec![],
        });
        let intent = PolicyIntent::from_config(&c, vec![]);
        assert_eq!(
            intent.authorize(ip("10.1.2.3"), Some(4444), Proto::Udp, &[]),
            AuthorizedEgress::direct()
        );
    }
}
