//! Turning the daemon's own types into evidence.
//!
//! Every conversion into `vpngw_evidence` lives here, on this side of the crate boundary. The
//! evidence crate cannot see `PolicyPlan` or `KernelSnapshot`, which is what stops a verifier
//! from reaching into production decision code; the price is that somebody has to do the
//! projection, and this is that somebody.
//!
//! # Redaction is structural
//!
//! [`plan`] cannot leak key material, because `PlanRecord` has nowhere to put it: private keys
//! become derived public keys, pre-shared keys become a boolean. This is not a matter of
//! remembering to strip fields — a new secret added to the plan has to be given a home here
//! before it could ever reach a bundle, and there is no home to give it.

use ipnet::IpNet;
use vpngw_evidence::control::ActionKind;
use vpngw_evidence::dataplane::{Disposition, FlowDecisionRecord, SteerReason};
use vpngw_evidence::ids::{DriftId, StableIdentity};
use vpngw_evidence::records::{
    Cidr, DeviceRecord, DevicePresentRecord, DeviceStateRecord, DriftKind, DriftRecord,
    EgressRecord, EgressRef, FirewallPresentRecord, FirewallSpecRecord, FirewallStateRecord,
    ObservedPeerRecord, PeerRecord, PlanRecord, RoutingSpecRecord, RoutingStateRecord,
    SetKindRecord, SetSpecRecord, SnapshotRecord, SteerRecord, UpstreamRecord,
    UpstreamStateRecord,
};
use vpngw_evidence::schema::Phase as EvidencePhase;

use crate::config::EgressTarget;
use crate::controller::diff::Action;
use crate::controller::state::{
    Drift, FirewallState, KernelSnapshot, Phase, WireGuardState,
};
use crate::net::plan::{PolicyPlan, SetKind};

/// Placeholder for a public key that could not be derived, so a preview or test key produces a
/// legible bundle rather than a failed conversion. Never the private key.
const UNDERIVABLE: &str = "<underivable>";

pub fn cidr(net: IpNet) -> Cidr {
    Cidr::new(net.addr(), net.prefix_len())
}

pub fn cidr_pair((addr, prefix): (std::net::IpAddr, u8)) -> Cidr {
    Cidr::new(addr, prefix)
}

pub fn egress(target: &EgressTarget) -> EgressRef {
    match target {
        EgressTarget::Direct => EgressRef::Direct,
        EgressTarget::Upstream(name) => EgressRef::upstream(name),
    }
}

pub fn phase(p: Phase) -> EvidencePhase {
    match p {
        Phase::Converged => EvidencePhase::Converged,
        Phase::Reconciling => EvidencePhase::Reconciling,
        Phase::Degraded => EvidencePhase::Degraded,
        // Unreachable: `Stopped` is synthesised by `Handle::status` for a reader, never
        // published, so nothing ever converts it. The evidence schema keeps its three variants.
        Phase::Stopped => EvidencePhase::Degraded,
    }
}

fn public_key_of(private_b64: &str) -> String {
    crate::wg::keys::KeyPair::public_from_private(private_b64).unwrap_or_else(|_| UNDERIVABLE.to_string())
}

/// The desired state, with every secret projected away.
pub fn plan(p: &PolicyPlan) -> PlanRecord {
    PlanRecord {
        generation: p.generation,
        firewall: FirewallSpecRecord {
            wg: p.firewall.wg.clone(),
            uplink: p.firewall.uplink.clone(),
            masquerade: p.firewall.masquerade.clone(),
            dns_port: p.firewall.dns_port,
            direct_mark: p.firewall.direct_mark,
            killswitch: p.firewall.killswitch,
            mss_clamp: p.firewall.mss_clamp,
            sets: p
                .firewall
                .sets
                .iter()
                .map(|s| SetSpecRecord {
                    name: s.name.clone(),
                    family: s.family.record(),
                    kind: match &s.kind {
                        SetKind::Static(nets) => SetKindRecord::Static {
                            nets: nets.iter().map(|n| cidr(*n)).collect(),
                        },
                        SetKind::Dynamic => SetKindRecord::Dynamic,
                    },
                    target: egress(&s.target),
                    mark: s.mark,
                })
                .collect(),
            steer_order: p.firewall.steer_order.clone(),
            known_marks: p.firewall.known_marks.clone(),
            pin_default_flows: p.firewall.pin_default_flows,
        },
        routing: RoutingSpecRecord {
            rules: p.routing.rules.iter().map(|r| r.record()).collect(),
            routes: p.routing.routes.iter().map(|r| r.record()).collect(),
        },
        device: DeviceRecord {
            iface: p.device.iface.clone(),
            public_key: public_key_of(&p.device.private_key),
            listen_port: p.device.listen_port,
            addrs: p.device.addrs.iter().map(|n| cidr(*n)).collect(),
            mtu: p.device.mtu,
            peers: p
                .device
                .peers
                .iter()
                .map(|peer| PeerRecord {
                    public_key: peer.public_key.clone(),
                    preshared_key: peer.preshared_key.is_some(),
                    allowed_ips: peer.allowed_ips.iter().map(|a| cidr_pair(*a)).collect(),
                })
                .collect(),
        },
        upstreams: p
            .upstreams
            .iter()
            .map(|u| UpstreamRecord {
                name: u.name.clone(),
                iface: u.iface.clone(),
                public_key: public_key_of(&u.private_key),
                peer_public_key: u.peer_public_key.clone(),
                preshared_key: u.preshared_key.is_some(),
                endpoint: u.endpoint.clone(),
                keepalive: Some(u.keepalive),
                addrs: u.addrs.iter().map(|n| cidr(*n)).collect(),
                mtu: u.mtu,
                mark: u.mark,
                table: u.table,
            })
            .collect(),
        egresses: p
            .egresses
            .iter()
            .map(|e| EgressRecord {
                target: egress(&e.target),
                mark: e.mark,
                table: e.table,
                oif: e.oif.clone(),
            })
            .collect(),
        local_addrs: p.local_addrs.clone(),
        default_egress: egress(&p.default_egress),
    }
}

/// One observation of the kernel.
///
/// `taken_monotonic_ns` comes from the sink's clock, not from a local origin, so it is directly
/// comparable with the `monotonic_ns` on every event. An `Instant` means nothing once written
/// down; what matters is the distance from the run's own zero.
pub fn snapshot(s: &KernelSnapshot, taken_monotonic_ns: u64) -> SnapshotRecord {
    SnapshotRecord {
        taken_monotonic_ns,
        firewall: match &s.firewall {
            FirewallState::Missing => FirewallStateRecord::Missing,
            FirewallState::Present(p) => {
                FirewallStateRecord::Present(Box::new(FirewallPresentRecord {
                    chains: p.chains.clone(),
                    static_sets: p
                        .static_sets
                        .iter()
                        .map(|(k, v)| (k.clone(), v.iter().map(|n| cidr(*n)).collect()))
                        .collect(),
                    dynamic_sets: p.dynamic_sets.clone(),
                    premark_steering: p
                        .premark_steering
                        .iter()
                        .map(|(set, mark)| SteerRecord { set: set.clone(), mark: *mark })
                        .collect(),
                    ct_restore_marks: p.ct_restore_marks.clone(),
                    ct_save: p.ct_save,
                    ct_pin_default: p.ct_pin_default,
                    killswitch_rule: p.killswitch_rule,
                    invalid_drop: p.invalid_drop,
                    masquerade: p.masquerade.clone(),
                    dns_redirect: p.dns_redirect,
                    unknown_objects: p.unknown_objects.clone(),
                }))
            }
        },
        routing: RoutingStateRecord {
            rules: s.routing.rules.iter().map(|r| r.record()).collect(),
            routes: s.routing.routes.iter().map(|r| r.record()).collect(),
        },
        device: match &s.device {
            WireGuardState::Missing => DeviceStateRecord::Missing,
            WireGuardState::Present(d) => {
                DeviceStateRecord::Present(Box::new(DevicePresentRecord {
                    listen_port: d.listen_port,
                    private_key_matches: d.private_key_matches,
                    addrs: d.addrs.iter().map(|n| cidr(*n)).collect(),
                    peers: d
                        .peers
                        .iter()
                        .map(|p| ObservedPeerRecord {
                            public_key: p.public_key.clone(),
                            preshared_key: p.preshared_key.is_some(),
                            allowed_ips: p.allowed_ips.iter().map(|a| cidr_pair(*a)).collect(),
                        })
                        .collect(),
                }))
            }
        },
        upstreams: s
            .upstreams
            .iter()
            .map(|u| UpstreamStateRecord {
                name: u.name.clone(),
                present: u.present,
                private_key_matches: Some(u.private_key_matches),
                addrs: u.addrs.iter().map(|n| cidr(*n)).collect(),
                peer_public_key: u.peer_public_key.clone(),
                preshared_key: Some(u.preshared_key),
                endpoint: u.endpoint.map(|e| e.to_string()),
                handshake_age_secs: u.handshake_age.map(|d| d.as_secs()),
                tx_bytes: u.tx_bytes,
                rx_bytes: u.rx_bytes,
            })
            .collect(),
        resolver_listening: s.resolver_listening,
    }
}

/// One observed difference, with the identity that makes it trackable across observations.
pub fn drift(d: &Drift) -> DriftRecord {
    let subject = d.stable_key();
    DriftRecord {
        id: DriftId::of(&subject),
        kind: drift_kind(d),
        subject,
        detail: d.to_string(),
        informational: d.informational(),
    }
}

fn drift_kind(d: &Drift) -> DriftKind {
    match d {
        Drift::FirewallTableMissing => DriftKind::FirewallTableMissing,
        Drift::FirewallPolicyStale(_) => DriftKind::FirewallPolicyStale,
        Drift::FirewallUnknownObjects(_) => DriftKind::FirewallUnknownObjects,
        Drift::PolicyRuleMissing(_) => DriftKind::PolicyRuleMissing,
        Drift::PolicyRuleStale(_) => DriftKind::PolicyRuleStale,
        Drift::DefaultRouteMissing(_) => DriftKind::DefaultRouteMissing,
        Drift::DeviceMissing(_) => DriftKind::DeviceMissing,
        Drift::DeviceSettingStale(_) => DriftKind::DeviceSettingStale,
        Drift::PeerMissing(_) => DriftKind::PeerMissing,
        Drift::PeerStale(_) => DriftKind::PeerStale,
        Drift::PeerExtra(_) => DriftKind::PeerExtra,
        Drift::UpstreamMissing(_) => DriftKind::UpstreamMissing,
        Drift::UpstreamEndpointStale(_) => DriftKind::UpstreamEndpointStale,
        Drift::UpstreamNotPassingTraffic { .. } => DriftKind::UpstreamNotPassingTraffic,
    }
}

/// The name of the nftables table the daemon owns.
pub const TABLE: &str = "vpngw";

/// An action as semantic intent, with the names resolved from the plan it belongs to.
///
/// The evidence contract is what the controller meant to do, not how an actor does it. That is
/// deliberate: rewriting the netlink or nft mechanics must not invalidate a stored bundle.
pub fn action_kind(a: &Action, p: &PolicyPlan) -> ActionKind {
    let iface = p.device.iface.clone();
    match a {
        Action::RestoreFirewallTable => {
            ActionKind::InstallFirewallTable { table: TABLE.to_string() }
        }
        Action::UpdateStaticFirewallPolicy => ActionKind::UpdateFirewallPolicy {
            table: TABLE.to_string(),
            policy_hash: firewall_policy_hash(p),
        },
        Action::AddPolicyRule(r) => ActionKind::AddPolicyRule { rule: r.record() },
        Action::RemoveOwnedPolicyRule(r) => ActionKind::RemovePolicyRule { rule: r.record() },
        Action::AddDefaultRoute(r) => ActionKind::AddDefaultRoute { route: r.record() },
        Action::RestoreUpstream(name) => {
            ActionKind::RestoreUpstream { name: name.clone(), iface: upstream_iface(p, name) }
        }
        Action::RedialUpstream(name) => {
            ActionKind::RedialUpstream { name: name.clone(), iface: upstream_iface(p, name) }
        }
        Action::RestoreDevice => ActionKind::RestoreDevice { iface },
        Action::SetDeviceKey => ActionKind::SetDeviceKey { iface },
        Action::SetListenPort(port) => ActionKind::SetListenPort { iface, port: *port },
        Action::EnsureDeviceAddress(net) => {
            ActionKind::EnsureDeviceAddress { iface, addr: cidr(*net) }
        }
        Action::AddPeer(peer) => {
            ActionKind::AddPeer { iface, public_key: peer.public_key.clone() }
        }
        Action::UpdatePeer(peer) => {
            ActionKind::UpdatePeer { iface, public_key: peer.public_key.clone() }
        }
        Action::RemovePeer(pk) => ActionKind::RemovePeer { iface, public_key: pk.clone() },
    }
}

fn upstream_iface(p: &PolicyPlan, name: &str) -> String {
    p.upstreams
        .iter()
        .find(|u| u.name == name)
        .map(|u| u.iface.clone())
        .unwrap_or_default()
}

/// Identity of the static firewall policy an update is installing.
///
/// Lets a reader tell "the same policy was reinstalled" from "the policy changed" without
/// diffing two full rulesets.
pub fn firewall_policy_hash(p: &PolicyPlan) -> String {
    let record = plan(p);
    vpngw_evidence::hash::content_hash(&record.firewall)
        .map(|h| h.0)
        .unwrap_or_else(|_| String::from("sha256:unavailable"))
}

/// The daemon's own prediction for a flow, stage by stage.
///
/// Explanatory evidence only. A verdict about where a packet was allowed to go is drawn from
/// the configuration and from what an observer saw; this says what the daemon *expected*, which
/// is what makes a failure diagnosable rather than merely detected.
pub fn flow_decision(d: &crate::net::sim::Decision) -> FlowDecisionRecord {
    use crate::net::sim::{Disposition as D, Reason as R};
    FlowDecisionRecord {
        reason: match &d.reason {
            R::CtPinned(m) => SteerReason::CtPinned { mark: *m },
            R::CtPinnedDefault => SteerReason::CtPinnedDefault,
            R::StaticSet(n) => SteerReason::StaticSet { name: n.clone() },
            R::DynamicSet(n) => SteerReason::DynamicSet { name: n.clone() },
            R::Unmatched => SteerReason::Unmatched,
            R::StaleMark(m) => SteerReason::StaleMark { mark: *m },
            R::LocalAddress => SteerReason::LocalAddress,
            R::Martian => SteerReason::Martian,
            R::DnsIntercept => SteerReason::DnsIntercept,
        },
        mark: d.mark,
        table: d.table,
        egress: d.egress.as_ref().map(egress),
        oif: d.oif.clone(),
        disposition: match d.disposition {
            D::Forwarded => Disposition::Forwarded,
            D::Redirected => Disposition::Redirected,
            D::Dropped => Disposition::Dropped,
            D::Local => Disposition::Local,
            D::Unroutable => Disposition::Unroutable,
        },
        matched_rule: d.matched_rule.as_ref().map(|r| r.record()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wg::keys::KeyPair;

    /// Build a plan whose every secret is a distinctive sentinel.
    fn plan_with_secrets() -> (PolicyPlan, Vec<String>) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml");
        let mut cfg = crate::config::Config::load(&path).expect("example config");

        let server = KeyPair::generate();
        let upstream = KeyPair::generate();
        let peer_psk = "PRESHAREDSENTINELPRESHAREDSENTINELPRESHARED=".to_string();
        let upstream_psk = "UPSTREAMPSKSENTINELUPSTREAMPSKSENTINELUPST=".to_string();

        cfg.server.wg.private_key = crate::config::Key::Literal(server.private.clone());
        let up = cfg.upstreams.get_mut(0).expect("one upstream");
        up.private_key = crate::config::Key::Literal(upstream.private.clone());
        up.preshared_key = Some(crate::config::Secret::from(upstream_psk.clone()));
        up.peer_public_key = "PROVIDERPUBLICKEYPROVIDERPUBLICKEYPROVIDER=".to_string();

        let client = KeyPair::generate();
        let peer = crate::wg::Peer {
            public_key: client.public.clone(),
            name: "sentinel".into(),
            private_key: Some(client.private.clone()),
            preshared_key: Some(peer_psk.clone()),
            address: "10.8.0.2".into(),
            address6: None,
            enabled: true,
            created_at: 0,
        };

        let plan = PolicyPlan::from_config(
            &cfg,
            "eth0",
            &crate::net::marks::Marks::preview(&cfg),
            &crate::net::tables::Tables::preview(&cfg),
            &server.private,
            &[peer],
            1,
        )
        .expect("plan");

        // Everything that must never reach a bundle. The client's own private key is in the
        // list even though the plan never carries it — a future change that started storing it
        // should be caught here rather than discovered in a bundle.
        let secrets =
            vec![server.private, upstream.private, client.private, peer_psk, upstream_psk];
        (plan, secrets)
    }

    /// The plan the daemon holds carries plaintext keys. The evidence projection has nowhere to
    /// put them, and this is what proves it rather than assuming it.
    #[test]
    fn no_secret_survives_the_projection_into_evidence() {
        let (plan, secrets) = plan_with_secrets();

        // The plan really does hold key material, or this test would prove nothing. Not every
        // secret reaches it — a peer's own private key is the client's business and the plan
        // has never carried it — so the precondition is that *something* sensitive is there.
        let debug = format!("{plan:?}");
        let present = secrets.iter().filter(|s| debug.contains(s.as_str())).count();
        assert!(
            present >= 2,
            "the fixture should put key material in the plan, or this proves nothing:\n{debug}"
        );

        let json = serde_json::to_string(&plan_record(&plan)).expect("serialize");
        for s in &secrets {
            assert!(
                !json.contains(s.as_str()),
                "a secret reached the evidence projection: {s}\n{json}"
            );
        }
    }

    fn plan_record(p: &PolicyPlan) -> vpngw_evidence::records::PlanRecord {
        plan(p)
    }

    /// Pre-shared keys are recorded as a fact about configuration, never as material.
    #[test]
    fn a_preshared_key_becomes_a_boolean() {
        let (plan, _) = plan_with_secrets();
        let record = plan_record(&plan);
        assert!(record.device.peers[0].preshared_key, "the peer has one");
        assert!(record.upstreams[0].preshared_key, "the upstream has one");
    }

    /// A device's identity is its public key, derived from the private one it never records.
    #[test]
    fn a_devices_public_key_is_derived_rather_than_omitted() {
        let (plan, _) = plan_with_secrets();
        let record = plan_record(&plan);
        let expected = KeyPair::public_from_private(&plan.device.private_key).expect("derive");
        assert_eq!(record.device.public_key, expected);
        assert_ne!(record.device.public_key, plan.device.private_key);
    }

    /// A key that cannot be derived — a preview or test placeholder — produces a legible
    /// marker rather than a failed conversion or, worse, the raw value.
    #[test]
    fn an_underivable_key_is_marked_not_echoed() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config.example.yaml");
        let cfg = crate::config::Config::load(&path).expect("example config");
        let plan = PolicyPlan::from_config(
            &cfg,
            "eth0",
            &crate::net::marks::Marks::preview(&cfg),
            &crate::net::tables::Tables::preview(&cfg),
            "NOT-A-KEY",
            &[],
            1,
        )
        .expect("plan");
        let record = plan_record(&plan);
        assert_eq!(record.device.public_key, UNDERIVABLE);
        let json = serde_json::to_string(&record).expect("serialize");
        assert!(!json.contains("NOT-A-KEY"), "{json}");
    }
}
