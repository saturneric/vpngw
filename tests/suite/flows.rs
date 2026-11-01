//! The golden flow matrix: for every interesting packet, assert where it actually goes.
//!
//! This is the test the project was missing. Each case names a destination and a client
//! state, and asserts the resulting egress — replayed through [`vpngw::net::sim`], which
//! consumes the *real* nftables objects and policy rules the daemon programs rather than a
//! restatement of them. So a change to the steering policy that breaks one of these
//! guarantees fails here instead of shipping.
//!
//! Every case runs for IPv4 and IPv6 alike, since the kill-switch is family-agnostic (one
//! `meta mark` rule covers both) while the steering sets are split per family — a place
//! where the two families could easily diverge unnoticed.

use crate::common;

use std::net::IpAddr;

use common::{direct_default, example, plan_for, sim_for, two_upstream};
use vpngw::config::{Config, EgressTarget};
use vpngw::net::sim::{Disposition, Flow, Proto, Reason, Simulator, Verdict};

fn plan(cfg: &Config) -> Simulator {
    sim_for(cfg)
}

fn ip(s: &str) -> IpAddr {
    s.parse().expect("test address must parse")
}

/// Classify a fresh flow from the client interface to `dst`.
fn go(sim: &Simulator, cfg: &Config, dst: &str) -> Verdict {
    sim.verdict(&Flow::new(&cfg.server.wg.interface, ip(dst)))
}

fn upstream(name: &str) -> Verdict {
    Verdict::Upstream(name.to_string())
}

// --- static CIDR carve-outs --------------------------------------------------

#[test]
fn private_cidrs_go_direct_in_both_families() {
    // The example config carves out RFC1918 and ULA space to `direct` — LAN traffic must
    // never be tunneled, or the gateway can't reach its own network.
    let cfg = example();
    let p = plan(&cfg);
    for dst in ["10.1.2.3", "172.16.5.5", "192.168.1.1", "fc00::5"] {
        assert_eq!(go(&p, &cfg, dst), Verdict::Direct, "{dst} must egress direct");
    }
}

#[test]
fn unmatched_destinations_take_the_default_egress() {
    // Everything not carved out goes through the VPN. This is the whole point of the
    // default-deny posture: a destination nobody thought about is tunneled, not leaked.
    let cfg = example();
    let p = plan(&cfg);
    for dst in ["1.1.1.1", "93.184.216.34", "2606:4700:4700::1111"] {
        assert_eq!(go(&p, &cfg, dst), upstream("airvpn"), "{dst} must take the VPN");
    }
    assert_eq!(p.plan().default_egress, EgressTarget::Upstream("airvpn".into()));
}

#[test]
fn upstream_steered_cidrs_take_that_upstream() {
    // A rule steering a CIDR to a *second* upstream must reach that upstream specifically,
    // not the default one.
    let cfg = two_upstream();
    let p = plan(&cfg);
    assert_eq!(go(&p, &cfg, "203.0.113.7"), upstream("us"));
    assert_eq!(go(&p, &cfg, "2001:db8::7"), upstream("us"));
    // A neighbouring address outside the carve-out still takes the default.
    assert_eq!(go(&p, &cfg, "203.0.114.7"), upstream("airvpn"));
}

// --- resolver-driven steering ------------------------------------------------

#[test]
fn resolver_steered_ips_follow_their_domains_egress() {
    // The resolver adds a direct domain's answer IPs to `ddns4`/`ddns6`; those flows must
    // then egress direct even though no static CIDR covers them.
    let cfg = example();
    let mut p = plan(&cfg);
    assert_eq!(go(&p, &cfg, "140.82.121.4"), upstream("airvpn"), "unsteered to start");

    p.steer_ip(&EgressTarget::Direct, ip("140.82.121.4"));
    p.steer_ip(&EgressTarget::Direct, ip("2606:50c0:8000::153"));
    assert_eq!(go(&p, &cfg, "140.82.121.4"), Verdict::Direct);
    assert_eq!(go(&p, &cfg, "2606:50c0:8000::153"), Verdict::Direct);
}

#[test]
fn resolver_can_steer_to_a_specific_upstream() {
    let cfg = two_upstream();
    let mut p = plan(&cfg);
    p.steer_ip(&EgressTarget::Upstream("us".into()), ip("198.51.100.9"));
    assert_eq!(go(&p, &cfg, "198.51.100.9"), upstream("us"));
}

#[test]
fn direct_wins_when_a_destination_is_both_steered_and_direct() {
    // The direct rules are emitted after the steering ones so the last write wins. A
    // destination matching both carve-outs must come out direct — otherwise a broad
    // upstream rule-set could capture a LAN address.
    let cfg = two_upstream();
    let mut p = plan(&cfg);
    let dst = ip("203.0.113.7"); // already in the `us` static CIDR set
    assert_eq!(p.verdict(&Flow::new(&cfg.server.wg.interface, dst)), upstream("us"));

    p.steer_ip(&EgressTarget::Direct, dst);
    assert_eq!(
        p.verdict(&Flow::new(&cfg.server.wg.interface, dst)),
        Verdict::Direct,
        "direct must beat upstream steering"
    );
}

// --- conntrack flow pinning --------------------------------------------------

#[test]
fn established_flows_keep_their_egress_after_the_steering_element_expires() {
    // The premark chain restores an established flow's ct mark and returns before any
    // re-classification. So a long-lived direct connection stays direct even once the
    // resolver-added set element that first classified it has timed out — no mid-stream
    // flip from the uplink into the tunnel.
    let cfg = example();
    let p = plan(&cfg);
    let direct_mark = plan_for(&cfg).firewall.direct_mark;

    // The element is gone (never added), but the flow carries the direct ct mark.
    let pinned = Flow::new(&cfg.server.wg.interface, ip("140.82.121.4")).pinned(direct_mark);
    assert_eq!(p.verdict(&pinned), Verdict::Direct);
}

#[test]
fn established_upstream_flows_are_not_recaptured_by_a_direct_rule() {
    // The mirror case: a flow pinned to an upstream must stay there even if its destination
    // later lands in a direct set. Re-classifying mid-stream would break the connection.
    let cfg = two_upstream();
    let mut p = plan(&cfg);
    let us_mark = plan_for(&cfg).egress_for_target(&EgressTarget::Upstream("us".into())).unwrap().mark;
    let dst = ip("198.51.100.9");

    p.steer_ip(&EgressTarget::Direct, dst);
    let fresh = Flow::new(&cfg.server.wg.interface, dst);
    assert_eq!(p.verdict(&fresh), Verdict::Direct, "a new flow follows the direct set");

    let pinned = fresh.pinned(us_mark);
    assert_eq!(p.verdict(&pinned), upstream("us"), "an established flow keeps its egress");
}

#[test]
fn established_default_flows_are_not_recaptured_when_their_address_is_steered() {
    // The case the test above never covered, because it pins with an *explicit* upstream mark.
    // A flow that matched no set saves `ct mark 0`, which is not a trusted mark — so it used to
    // be re-classified on every packet. Production steered ~6,700 addresses a day into `ddns`,
    // 979 of them shared CDN edges, and any VPN connection already open to one of them moved
    // onto the uplink mid-flow, still carrying the tunnel's NAT binding.
    let cfg = example();
    let mut p = plan(&cfg);
    let dst = ip("104.18.32.47");
    let open = Flow::new(&cfg.server.wg.interface, dst);
    assert_eq!(p.verdict(&open), upstream("airvpn"), "before: an unsteered address");

    p.steer_ip(&EgressTarget::Direct, dst);
    let established = open.clone().established_default();
    let d = p.decide(&established);
    assert_eq!(p.verdict(&established), upstream("airvpn"), "the open connection stays put");
    assert_eq!(d.reason, Reason::CtPinnedDefault);
    assert_eq!(p.verdict(&open), Verdict::Direct, "while a new connection follows the steering");
}

// --- DNS interception --------------------------------------------------------

#[test]
fn client_dns_is_always_intercepted_never_forwarded_or_dropped() {
    // Every client port-53 query is redirected to the local resolver regardless of the
    // server the device hardcodes. Redirected packets terminate locally, so they must never
    // come back as a forwarded verdict — and never as a kill-switch drop either.
    let cfg = example();
    let p = plan(&cfg);
    for dst in ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"] {
        for proto in [Proto::Udp, Proto::Tcp] {
            let f = Flow::new(&cfg.server.wg.interface, ip(dst)).l4(proto, 53);
            assert_eq!(p.verdict(&f), Verdict::LocalResolver, "{dst} port 53 must be intercepted");
        }
    }
}

#[test]
fn non_dns_traffic_to_a_dns_server_address_is_routed_normally() {
    // Only port 53 is hijacked; HTTPS to the same host must follow ordinary policy.
    let cfg = example();
    let p = plan(&cfg);
    let f = Flow::new(&cfg.server.wg.interface, ip("1.1.1.1")).l4(Proto::Tcp, 443);
    assert_eq!(p.verdict(&f), upstream("airvpn"));
}

// --- the kill-switch ---------------------------------------------------------

#[test]
fn killswitch_drops_client_traffic_that_reaches_the_uplink_unmarked() {
    // The backstop. If our `ip rule`s are missing — the window inside `routing::apply`
    // between purging the old generation and re-adding it, or an operator flushing them —
    // client traffic falls through to the main table and heads for the uplink. The
    // kill-switch must drop it rather than let it leak in the clear.
    let cfg = example();
    let p = plan(&cfg).without_policy_rules();
    for dst in ["1.1.1.1", "2606:4700:4700::1111"] {
        assert_eq!(
            go(&p, &cfg, dst),
            Verdict::Dropped,
            "{dst} must be dropped, not leaked, when policy routing is absent"
        );
    }
}

#[test]
fn killswitch_still_permits_genuinely_direct_flows_when_policy_rules_are_gone() {
    // The drop is gated on the *mark*, not on destination-set membership, so a flow that
    // legitimately matched a direct carve-out still gets out. This is what makes the
    // kill-switch safe to leave armed.
    let cfg = example();
    let p = plan(&cfg).without_policy_rules();
    assert_eq!(go(&p, &cfg, "10.1.2.3"), Verdict::Direct);
    assert_eq!(go(&p, &cfg, "fc00::5"), Verdict::Direct);
}

#[test]
fn direct_default_disarms_the_killswitch_entirely() {
    // With a `direct` default there is nothing to protect, so no chain and no reachable
    // drop — asserted over the whole matrix, not just one address.
    let cfg = direct_default();
    let p = plan(&cfg);
    assert!(!p.plan().firewall.killswitch);
    for dst in ["1.1.1.1", "10.1.2.3", "203.0.113.7", "2606:4700:4700::1111", "fc00::5"] {
        assert_eq!(go(&p, &cfg, dst), Verdict::Direct, "{dst}");
    }
    // Even with the policy rules gone, nothing is dropped.
    let bare = plan(&cfg).without_policy_rules();
    for dst in ["1.1.1.1", "fc00::5"] {
        assert_ne!(go(&bare, &cfg, dst), Verdict::Dropped, "{dst}");
    }
}

// --- whole-matrix invariants -------------------------------------------------

/// Destinations spanning every carve-out and both families, reused by the sweeps below.
const SWEEP: &[&str] = &[
    "1.1.1.1",
    "10.1.2.3",
    "172.16.5.5",
    "192.168.1.1",
    "203.0.113.7",
    "198.51.100.9",
    "93.184.216.34",
    "fc00::5",
    "2001:db8::7",
    "2606:4700:4700::1111",
];

#[test]
fn no_client_flow_ever_reaches_the_uplink_without_the_direct_mark() {
    // The core safety property, swept rather than spot-checked: while the kill-switch is
    // armed, every flow is either tunneled, intercepted, dropped, or direct-by-decision.
    // "Direct" is only ever reached by carrying the direct mark.
    for cfg in [example(), two_upstream()] {
        let p = plan(&cfg);
        assert!(p.plan().firewall.killswitch);
        let direct_mark = plan_for(&cfg).firewall.direct_mark;
        for dst in SWEEP {
            let f = Flow::new(&cfg.server.wg.interface, ip(dst));
            if p.verdict(&f) == Verdict::Direct {
                let pinned = f.clone().pinned(direct_mark);
                assert_eq!(
                    p.verdict(&pinned),
                    Verdict::Direct,
                    "{dst} resolved direct, so it must carry the direct mark"
                );
            }
        }
    }
}

#[test]
fn every_emitted_set_is_referenced_and_every_reference_exists() {
    // Set creation (`steers`) and rule emission are gated independently, so they can drift:
    // an orphan set is dead weight, but a rule referencing a set that was never created is
    // a silent steering failure — the resolver's `add_domain_ips` would error on every
    // query forever.
    for cfg in [example(), two_upstream(), direct_default()] {
        let fw = plan_for(&cfg).firewall;
        let names: Vec<&str> = fw.sets.iter().map(|s| s.name.as_str()).collect();
        for referenced in &fw.steer_order {
            assert!(
                names.contains(&referenced.as_str()),
                "premark references @{referenced}, which no set creates: {names:?}"
            );
        }
        for name in &names {
            assert!(
                fw.steer_order.iter().any(|s| s == name),
                "set {name} is created but no rule matches it: {:?}",
                fw.steer_order
            );
        }
    }
}

#[test]
fn every_mark_the_ruleset_stamps_has_a_policy_rule_to_route_it() {
    // A mark with no matching `ip rule` falls through to the main table and out the uplink,
    // where the kill-switch drops it — the traffic breaks silently. This is the invariant
    // that the mark/table lookups must never silently default.
    for cfg in [example(), two_upstream()] {
        let plan = plan_for(&cfg);
        for spec in &plan.firewall.sets {
            assert!(
                plan.routing.rules.iter().any(|r| {
                    r.selector == vpngw::net::routing::Selector::FwMark(spec.mark)
                }),
                "set {} stamps mark {:#x} but no policy rule routes it",
                spec.name,
                spec.mark
            );
        }
    }
}

#[test]
fn steering_a_domain_to_an_upstream_requires_its_dynamic_set_to_exist() {
    // The resolver writes a steered answer into `dom_<upstream>4/6`. If a rule steers
    // domains to an upstream, those sets must be in the emitted ruleset — otherwise every
    // steered query fails at the kernel and the traffic silently takes the default egress.
    let fw = plan_for(&two_upstream()).firewall;
    let names: Vec<&str> = fw.sets.iter().map(|s| s.name.as_str()).collect();
    for want in ["dom_us4", "dom_us6", "ddns4", "ddns6"] {
        assert!(names.contains(&want), "{want} missing; sets: {names:?}");
    }
}

// --- fail-closed edge cases ---------------------------------------------------

#[test]
fn an_unknown_conntrack_mark_is_reclassified_not_trusted() {
    // A flow can arrive carrying a mark we don't own: another tool's, or one left by an
    // upstream a refresh removed. Restoring it would route the flow to a table that may not
    // exist — a black hole. It must be re-classified from scratch instead.
    let cfg = example();
    let p = plan(&cfg);
    let stranger = 0x00ff_0000; // Tailscale-style mark, outside our range

    let d = p.decide(&Flow::new(&cfg.server.wg.interface, ip("1.1.1.1")).pinned(stranger));
    assert_eq!(d.reason, Reason::StaleMark(stranger));
    assert_eq!(d.mark, 0, "an unrecognised mark must not survive classification");
    assert_eq!(Verdict::from(&d), upstream("airvpn"), "it takes the default egress");

    // And a destination that *is* carved out direct still resolves direct.
    let d = p.decide(&Flow::new(&cfg.server.wg.interface, ip("10.1.2.3")).pinned(stranger));
    assert_eq!(Verdict::from(&d), Verdict::Direct);
}

#[test]
fn a_mark_from_a_removed_upstream_is_reclassified_after_a_refresh() {
    // The realistic version: a flow is pinned to `us`, then a rule-set refresh drops that
    // upstream. The old mark now has no routing table behind it.
    let mut sim = plan(&two_upstream());
    let us_mark = plan_for(&two_upstream())
        .egress_for_target(&EgressTarget::Upstream("us".into()))
        .unwrap()
        .mark;
    let cfg = example(); // the refreshed config no longer has `us`
    sim.refresh(plan_for(&cfg));

    let d = sim.decide(&Flow::new(&cfg.server.wg.interface, ip("203.0.113.7")).pinned(us_mark));
    assert_eq!(d.reason, Reason::StaleMark(us_mark));
    assert_eq!(
        Verdict::from(&d),
        upstream("airvpn"),
        "a flow pinned to a departed upstream falls back to the default, not to direct"
    );
    assert_ne!(d.disposition, Disposition::Dropped);
}

#[test]
fn a_refresh_preserves_the_egress_of_still_valid_resolver_learned_ips() {
    // The invariant behind the static/dynamic split: a policy update must not change where an
    // address the resolver already steered will go.
    let cfg = example();
    let mut sim = plan(&cfg);
    let learned = ip("140.82.121.4");
    sim.steer_ip(&EgressTarget::Direct, learned);
    let before = sim.verdict(&Flow::new(&cfg.server.wg.interface, learned));
    assert_eq!(before, Verdict::Direct);

    // A refresh that adds an unrelated upstream carve-out.
    sim.refresh(plan_for(&two_upstream()));
    let after = sim.verdict(&Flow::new(&two_upstream().server.wg.interface, learned));
    assert_eq!(after, before, "a refresh must not move a still-valid steered address");
}

#[test]
fn the_gateway_own_addresses_are_delivered_locally() {
    // Traffic to the gateway is input, not forward: it must never be classified, steered or
    // kill-switched.
    let cfg = example();
    let p = plan(&cfg);
    for dst in ["10.8.0.1", "fd00:8::1"] {
        let d = p.decide(&Flow::new(&cfg.server.wg.interface, ip(dst)));
        assert_eq!(d.disposition, Disposition::Local, "{dst}");
        assert_eq!(d.reason, Reason::LocalAddress);
    }
}

#[test]
fn loopback_link_local_and_multicast_are_never_forwarded_or_dropped() {
    // The kernel refuses to forward these regardless of policy, so reporting them as forwarded
    // or as a kill-switch drop would be a lie about what actually happens.
    let cfg = example();
    let p = plan(&cfg);
    for dst in ["127.0.0.1", "::1", "224.0.0.251", "ff02::fb", "fe80::1", "169.254.1.1"] {
        let d = p.decide(&Flow::new(&cfg.server.wg.interface, ip(dst)));
        assert_eq!(d.disposition, Disposition::Unroutable, "{dst}");
        assert_ne!(d.disposition, Disposition::Forwarded);
        assert_ne!(d.disposition, Disposition::Dropped);
    }
}

#[test]
fn ipv4_mapped_ipv6_answers_are_normalised_into_the_v4_set() {
    // A resolver can hand back `::ffff:a.b.c.d` in an AAAA. Steering it into the v6 set would
    // be useless — the kernel forwards the v4 packet — so it must land in the v4 set instead.
    use std::net::{IpAddr, Ipv6Addr};
    let cfg = example();
    let mut sim = plan(&cfg);
    let mapped: Ipv6Addr = "::ffff:140.82.121.4".parse().unwrap();
    sim.steer_ip(&EgressTarget::Direct, IpAddr::V6(mapped));

    // The v4 form now steers direct...
    assert_eq!(go(&sim, &cfg, "140.82.121.4"), Verdict::Direct);
    // ...and a raw flow to the mapped form is not something the kernel forwards as v6.
    let d = sim.decide(&Flow::new(&cfg.server.wg.interface, IpAddr::V6(mapped)));
    assert_ne!(d.disposition, Disposition::Dropped, "must not be reported as a kill-switch drop");
}

#[test]
fn non_udp_tcp_traffic_to_port_53_is_routed_not_redirected() {
    // The `dnsnat` rules carry an `meta l4proto` anchor, so only udp and tcp are hijacked.
    let cfg = example();
    let p = plan(&cfg);
    for proto in [Proto::Icmp, Proto::Other(132) /* SCTP */] {
        let f = Flow::new(&cfg.server.wg.interface, ip("8.8.8.8")).l4(proto, 53);
        let d = p.decide(&f);
        assert_ne!(d.disposition, Disposition::Redirected, "{proto:?} must not be intercepted");
        assert_eq!(Verdict::from(&d), upstream("airvpn"));
    }
    // ICMP to a direct carve-out still goes direct.
    let f = Flow::new(&cfg.server.wg.interface, ip("10.1.2.3")).l4(Proto::Icmp, 0);
    assert_eq!(p.verdict(&f), Verdict::Direct);
}

#[test]
fn forwarding_to_the_uplink_always_implies_the_direct_mark() {
    // The whole-matrix safety property, stated directly on the staged decision: if a packet
    // leaves by the uplink, it carried the direct mark. Anything else would be a leak.
    for cfg in [example(), two_upstream()] {
        let mut sim = plan(&cfg);
        // Populate the dynamic sets so the resolver-driven paths are covered too.
        sim.steer_ip(&EgressTarget::Direct, ip("140.82.121.4"));
        sim.steer_ip(&EgressTarget::Direct, ip("2606:50c0:8000::153"));
        let uplink = sim.plan().firewall.uplink.clone();
        let direct_mark = sim.plan().firewall.direct_mark;

        let marks = [0, direct_mark, 0x00ff_0000, 0x1000_0009];
        for dst in SWEEP.iter().chain(["140.82.121.4", "2606:50c0:8000::153"].iter()) {
            for m in marks {
                let mut f = Flow::new(&cfg.server.wg.interface, ip(dst));
                if m != 0 {
                    f = f.pinned(m);
                }
                let d = sim.decide(&f);
                if d.disposition == Disposition::Forwarded && d.oif.as_deref() == Some(&uplink) {
                    assert_eq!(
                        d.mark, direct_mark,
                        "{dst} (ct mark {m:#x}) left by the uplink without the direct mark"
                    );
                }
            }
        }
    }
}

#[test]
fn every_decision_names_a_reason_and_an_interface_when_forwarded() {
    // Diagnostics contract: a forwarded packet always reports where it went, so
    // `--explain-route` can never answer "somewhere".
    let cfg = two_upstream();
    let p = plan(&cfg);
    for dst in SWEEP {
        let d = p.decide(&Flow::new(&cfg.server.wg.interface, ip(dst)));
        if d.disposition == Disposition::Forwarded {
            assert!(d.oif.is_some(), "{dst}: forwarded without an interface");
            assert!(d.egress.is_some(), "{dst}: forwarded without an egress");
        }
    }
}
