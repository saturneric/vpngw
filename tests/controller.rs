//! Reconciliation tests: does the controller converge, and does it do the minimum?
//!
//! Two halves.
//!
//! * **Diff is exact.** Given a plan and a deliberately damaged observation, the action set
//!   must be precisely what is needed — one missing rule yields one `AddPolicyRule`, not a
//!   rebuild. Over-eager repair is a bug here, not a harmless inefficiency: rebuilding a
//!   subsystem churns the data plane and, in the firewall's case, discards everything the
//!   resolver has learned.
//! * **Convergence is monotonic.** Starting from each damaged state, executing the actions
//!   against an in-memory kernel must reduce drift to zero, and a second pass must find
//!   nothing left to do.
//!
//! The fake kernel makes both testable without root, netlink or `nft`, so the controller's
//! ordering and fail-closed guarantees are exercised on every `cargo test`.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::Instant;

use common::{example, plan_for, two_upstream};
use vpngw::controller::diff::{diff, Action, Subsystem};
use vpngw::controller::state::{
    Drift, FirewallPresent, FirewallStale, FirewallState, KernelSnapshot, ObservedPeer,
    RoutingState, UpstreamState, WireGuardPresent, WireGuardState,
};
use vpngw::net::plan::{PolicyPlan, SetKind};
use vpngw::net::routing::{PolicyRule, Selector};

// --- an in-memory kernel ------------------------------------------------------

/// A kernel that starts converged and can be damaged, so a test can assert what the controller
/// does about each specific kind of damage.
struct FakeKernel {
    state: Mutex<KernelSnapshot>,
}

impl FakeKernel {
    /// A snapshot that exactly satisfies `plan` — the converged starting point.
    fn converged(plan: &PolicyPlan) -> KernelSnapshot {
        let fw = &plan.firewall;
        let mut static_sets = BTreeMap::new();
        let mut dynamic_sets = BTreeSet::new();
        for s in &fw.sets {
            match &s.kind {
                SetKind::Static(nets) => {
                    static_sets.insert(s.name.clone(), nets.iter().copied().collect());
                }
                SetKind::Dynamic => {
                    dynamic_sets.insert(s.name.clone());
                }
            }
        }
        let mut chains: BTreeSet<String> =
            ["premark", "postnat", "dnsnat"].iter().map(|s| s.to_string()).collect();
        if fw.killswitch {
            chains.insert("killswitch".into());
        }
        if fw.mss_clamp {
            chains.insert("mssclamp".into());
        }

        KernelSnapshot {
            taken_at: Instant::now(),
            firewall: FirewallState::Present(Box::new(FirewallPresent {
                chains,
                static_sets,
                dynamic_sets,
                premark_steering: fw
                    .steer_order
                    .iter()
                    .map(|n| {
                        let s = fw.sets.iter().find(|s| &s.name == n).unwrap();
                        (n.clone(), s.mark)
                    })
                    .collect(),
                ct_restore_marks: Some(fw.known_marks.clone()),
                ct_save: true,
                killswitch_rule: fw.killswitch,
                masquerade: fw.masquerade.clone(),
                dns_redirect: true,
                unknown_objects: Vec::new(),
            })),
            routing: RoutingState {
                rules: plan.routing.rules.clone(),
                routes: plan.routing.routes.clone(),
            },
            device: WireGuardState::Present(Box::new(WireGuardPresent {
                listen_port: Some(plan.device.listen_port),
                private_key_matches: true,
                addrs: plan.device.addrs.iter().copied().collect(),
                peers: plan
                    .device
                    .peers
                    .iter()
                    .map(|p| ObservedPeer {
                        public_key: p.public_key.clone(),
                        preshared_key: p.preshared_key.clone(),
                        allowed_ips: p.allowed_ips.clone(),
                    })
                    .collect(),
            })),
            upstreams: plan
                .upstreams
                .iter()
                .map(|u| UpstreamState {
                    name: u.name.clone(),
                    present: true,
                    addrs: u.addrs.iter().copied().collect(),
                    peer_public_key: Some(u.peer_public_key.clone()),
                    endpoint: Some("192.0.2.1:51820".parse().unwrap()),
                    handshake_age: Some(std::time::Duration::from_secs(30)),
                    tx_bytes: 0,
                    rx_bytes: 0,
                })
                .collect(),
            resolver_listening: true,
        }
    }

    fn new(plan: &PolicyPlan) -> FakeKernel {
        FakeKernel { state: Mutex::new(FakeKernel::converged(plan)) }
    }

    fn damage(&self, f: impl FnOnce(&mut KernelSnapshot)) {
        f(&mut self.state.lock().unwrap());
    }

    fn snapshot(&self) -> KernelSnapshot {
        self.state.lock().unwrap().clone()
    }

    /// Apply an action to the in-memory state, the way a real actor would to the kernel.
    fn perform(&self, action: &Action, plan: &PolicyPlan) {
        let mut s = self.state.lock().unwrap();
        match action {
            Action::RestoreFirewallTable | Action::UpdateStaticFirewallPolicy => {
                // A full restore loses dynamic contents; an update keeps them. The fake models
                // only set *existence*, which is what the diff compares.
                s.firewall = FakeKernel::converged(plan).firewall;
            }
            Action::AddPolicyRule(r) => s.routing.rules.push(r.clone()),
            Action::RemoveOwnedPolicyRule(r) => s.routing.rules.retain(|x| x != r),
            Action::AddDefaultRoute(r) => s.routing.routes.push(r.clone()),
            Action::RestoreUpstream(name) => {
                let want = plan.upstreams.iter().find(|u| &u.name == name).unwrap();
                let fresh = FakeKernel::converged(plan);
                let restored = fresh.upstream(name).unwrap().clone();
                match s.upstreams.iter_mut().find(|u| &u.name == name) {
                    Some(u) => *u = restored,
                    None => s.upstreams.push(restored),
                }
                let _ = want;
            }
            Action::RedialUpstream(name) => {
                if let Some(u) = s.upstreams.iter_mut().find(|u| &u.name == name) {
                    u.endpoint = Some("192.0.2.1:51820".parse().unwrap());
                }
            }
            Action::RestoreDevice => {
                let fresh = FakeKernel::converged(plan);
                // A freshly created device has no peers yet; the pass's peer actions add them.
                if let WireGuardState::Present(mut p) = fresh.device {
                    p.peers.clear();
                    s.device = WireGuardState::Present(p);
                }
            }
            Action::SetDeviceKey => {
                if let WireGuardState::Present(p) = &mut s.device {
                    p.private_key_matches = true;
                }
            }
            Action::SetListenPort(port) => {
                if let WireGuardState::Present(p) = &mut s.device {
                    p.listen_port = Some(*port);
                }
            }
            Action::EnsureDeviceAddress(net) => {
                if let WireGuardState::Present(p) = &mut s.device {
                    p.addrs.insert(*net);
                }
            }
            Action::AddPeer(spec) | Action::UpdatePeer(spec) => {
                if let WireGuardState::Present(p) = &mut s.device {
                    let obs = ObservedPeer {
                        public_key: spec.public_key.clone(),
                        preshared_key: spec.preshared_key.clone(),
                        allowed_ips: spec.allowed_ips.clone(),
                    };
                    match p.peers.iter_mut().find(|x| x.public_key == spec.public_key) {
                        Some(existing) => *existing = obs,
                        None => p.peers.push(obs),
                    }
                }
            }
            Action::RemovePeer(pk) => {
                if let WireGuardState::Present(p) = &mut s.device {
                    p.peers.retain(|x| &x.public_key != pk);
                }
            }
        }
    }

    /// Run passes until converged, returning the drift count after each. Used to assert that
    /// convergence is monotonic rather than oscillating.
    fn converge(&self, plan: &PolicyPlan, max_passes: usize) -> Vec<usize> {
        let mut history = Vec::new();
        for _ in 0..max_passes {
            let d = diff(plan, &self.snapshot());
            history.push(d.drift.len());
            if d.is_empty() {
                break;
            }
            // Subsystem order, exactly as the controller applies it.
            let mut actions = d.actions.clone();
            actions.sort_by_key(|a| a.subsystem());
            for a in &actions {
                self.perform(a, plan);
            }
        }
        history
    }
}

// --- the diff is exact --------------------------------------------------------

#[test]
fn a_converged_kernel_yields_no_actions() {
    for cfg in [example(), two_upstream()] {
        let plan = plan_for(&cfg);
        let k = FakeKernel::new(&plan);
        let d = diff(&plan, &k.snapshot());
        assert!(d.is_empty(), "converged state should need nothing: {:#?}", d.actions);
        assert!(d.drift.is_empty(), "{:#?}", d.drift);
    }
}

#[test]
fn one_missing_policy_rule_yields_exactly_one_add() {
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    let victim = plan.routing.rules[0].clone();
    k.damage(|s| s.routing.rules.retain(|r| r != &victim));

    let d = diff(&plan, &k.snapshot());
    assert_eq!(
        d.actions,
        vec![Action::AddPolicyRule(victim)],
        "one missing rule must be repaired with one add, not a rebuild"
    );
}

#[test]
fn one_stale_owned_rule_yields_exactly_one_removal() {
    // A mark rule left pointing at an upstream's previous table id.
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    let stale = PolicyRule::fwmark(plan.firewall.direct_mark, 9999);
    k.damage(|s| s.routing.rules.push(stale.clone()));

    let d = diff(&plan, &k.snapshot());
    assert_eq!(d.actions, vec![Action::RemoveOwnedPolicyRule(stale)]);
}

#[test]
fn a_foreign_policy_rule_is_left_entirely_alone() {
    // Another tool's rule — Tailscale-style mark, outside our range and priorities. Removing
    // it would break that tool; reconciliation is not "make the machine match our snapshot".
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    k.damage(|s| {
        s.routing.rules.push(PolicyRule {
            selector: Selector::FwMark(0x00ff_0000),
            table: 52,
            priority: 5210,
        });
        s.routing.rules.push(PolicyRule {
            selector: Selector::Iif(String::from("tailscale0")),
            table: 52,
            priority: 5230,
        });
    });

    let d = diff(&plan, &k.snapshot());
    assert!(d.is_empty(), "foreign rules must be invisible: {:#?}", d.actions);
    assert!(d.drift.is_empty(), "{:#?}", d.drift);
}

#[test]
fn a_missing_table_is_restored_and_nothing_else() {
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    k.damage(|s| s.firewall = FirewallState::Missing);

    let d = diff(&plan, &k.snapshot());
    assert_eq!(d.actions, vec![Action::RestoreFirewallTable]);
}

#[test]
fn a_stale_static_set_is_updated_in_place_not_rebuilt() {
    // The important distinction: `UpdateStaticFirewallPolicy` preserves the resolver's dynamic
    // sets, `RestoreFirewallTable` discards them. A content mismatch must never escalate to
    // the destructive one.
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    k.damage(|s| {
        if let FirewallState::Present(p) = &mut s.firewall {
            p.static_sets.get_mut("direct4").unwrap().insert("198.51.100.0/24".parse().unwrap());
        }
    });

    let d = diff(&plan, &k.snapshot());
    assert_eq!(d.actions, vec![Action::UpdateStaticFirewallPolicy]);
    assert!(!d.actions.contains(&Action::RestoreFirewallTable));
}

#[test]
fn a_missing_dynamic_set_is_repaired_without_a_table_reset() {
    // The failure that used to be silent: a refresh adds domains for an upstream that had
    // none, its `dom_*` set was never created, and every steered query fails from then on.
    let plan = plan_for(&two_upstream());
    let k = FakeKernel::new(&plan);
    k.damage(|s| {
        if let FirewallState::Present(p) = &mut s.firewall {
            p.dynamic_sets.remove("dom_us4");
        }
    });

    let d = diff(&plan, &k.snapshot());
    assert_eq!(d.actions, vec![Action::UpdateStaticFirewallPolicy]);
    assert!(
        d.drift.iter().any(|x| format!("{x:?}").contains("dom_us4")),
        "the drift should name the missing set: {:#?}",
        d.drift
    );
}

#[test]
fn unknown_objects_are_reported_but_never_removed() {
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    k.damage(|s| {
        if let FirewallState::Present(p) = &mut s.firewall {
            p.unknown_objects.push("operator's counter rule".into());
        }
    });

    let d = diff(&plan, &k.snapshot());
    assert!(d.is_empty(), "an unknown object must not trigger a repair: {:#?}", d.actions);
    assert!(!d.drift.is_empty(), "but it must be reported");
}

#[test]
fn a_missing_default_route_yields_exactly_one_add() {
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    let victim = plan.routing.routes[0].clone();
    k.damage(|s| s.routing.routes.retain(|r| r != &victim));

    let d = diff(&plan, &k.snapshot());
    assert_eq!(d.actions, vec![Action::AddDefaultRoute(victim)]);
}

#[test]
fn a_deleted_device_is_restored_with_its_peers() {
    let cfg = example();
    let peers = vec![peer("aaa", "10.8.0.2"), peer("bbb", "10.8.0.3")];
    let plan = common::plan_with_peers(&cfg, &peers);
    let k = FakeKernel::new(&plan);
    k.damage(|s| s.device = WireGuardState::Missing);

    let d = diff(&plan, &k.snapshot());
    assert!(d.actions.contains(&Action::RestoreDevice));
    assert_eq!(
        d.actions.iter().filter(|a| matches!(a, Action::AddPeer(_))).count(),
        2,
        "both peers must be re-added"
    );
}

#[test]
fn a_changed_peer_is_updated_and_a_disabled_one_removed() {
    let cfg = example();
    let mut peers = vec![peer("aaa", "10.8.0.2"), peer("bbb", "10.8.0.3")];
    let plan = common::plan_with_peers(&cfg, &peers);
    let k = FakeKernel::new(&plan);

    // One peer's address changed; the other was disabled, so it leaves the desired state.
    peers[0].address = "10.8.0.9".into();
    peers[1].enabled = false;
    let next = common::plan_with_peers(&cfg, &peers);

    let d = diff(&next, &k.snapshot());
    assert!(
        d.actions.iter().any(|a| matches!(a, Action::UpdatePeer(p) if p.public_key == "aaa")),
        "{:#?}",
        d.actions
    );
    assert!(
        d.actions.contains(&Action::RemovePeer("bbb".into())),
        "a disabled peer must be removed from the kernel: {:#?}",
        d.actions
    );
}

#[test]
fn a_missing_upstream_is_restored() {
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    k.damage(|s| s.upstreams[0].present = false);

    let d = diff(&plan, &k.snapshot());
    assert_eq!(d.actions, vec![Action::RestoreUpstream("airvpn".into())]);
}

#[test]
fn an_upstream_with_no_endpoint_is_redialled() {
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    k.damage(|s| s.upstreams[0].endpoint = None);

    let d = diff(&plan, &k.snapshot());
    assert_eq!(d.actions, vec![Action::RedialUpstream("airvpn".into())]);
}

#[test]
fn a_stale_handshake_alone_is_never_drift() {
    // A quiet tunnel legitimately has an old handshake. Declaring it dead on that basis alone
    // would re-dial healthy tunnels; real evidence needs traffic offered and none returned,
    // which the controller tracks across passes rather than the diff seeing it at all.
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    k.damage(|s| {
        s.upstreams[0].handshake_age = Some(std::time::Duration::from_secs(86_400));
    });

    let d = diff(&plan, &k.snapshot());
    assert!(d.is_empty(), "an idle tunnel is not drift: {:#?}", d.actions);
}

// --- ordering and safety ------------------------------------------------------

#[test]
fn actions_are_ordered_firewall_first_and_device_last() {
    // The fail-closed ordering: the kill-switch is in place before anything can forward, and
    // `wg0` appears only once every layer deciding where its packets go is programmed.
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    k.damage(|s| {
        s.firewall = FirewallState::Missing;
        s.device = WireGuardState::Missing;
        s.routing.rules.clear();
        s.routing.routes.clear();
        s.upstreams[0].present = false;
    });

    let d = diff(&plan, &k.snapshot());
    let order: Vec<Subsystem> = d.actions.iter().map(|a| a.subsystem()).collect();
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(order, sorted, "actions must come out in subsystem order");
    assert_eq!(order.first(), Some(&Subsystem::Firewall));
    assert_eq!(order.last(), Some(&Subsystem::Device));
}

#[test]
fn a_tables_default_route_is_installed_after_the_interface_it_points_at() {
    // A cold start: nothing exists, so the same pass has to create the upstream tunnel *and*
    // put the default route into its table. The route names `wgvpn0` as its output interface,
    // and the kernel refuses a route out of an interface that does not exist yet — so planning
    // the route before the tunnel made the very first reconcile fail with "interface not
    // found", leaving the daemon unable to start at all.
    //
    // Only a real kernel rejects this; a fake one accepts a route to nowhere, which is why the
    // ordering held for so long and why this assertion is about *order*, not about an error.
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan);
    k.damage(|s| {
        s.firewall = FirewallState::Missing;
        s.device = WireGuardState::Missing;
        s.routing.rules.clear();
        s.routing.routes.clear();
        s.upstreams[0].present = false;
    });

    let d = diff(&plan, &k.snapshot());
    let restore = d
        .actions
        .iter()
        .position(|a| matches!(a, Action::RestoreUpstream(_)))
        .expect("the missing tunnel is restored");
    let route = d
        .actions
        .iter()
        .position(|a| matches!(a, Action::AddDefaultRoute(_)))
        .expect("its table's default route is installed");
    assert!(
        restore < route,
        "the tunnel must exist before a route can point at it, got {:?}",
        d.actions
    );
    // The rules themselves have no such dependency — they name interfaces that need not exist —
    // so they stay in the early phase where a half-converged gateway is already fail-closed.
    let rule = d.actions.iter().position(|a| matches!(a, Action::AddPolicyRule(_)));
    if let Some(rule) = rule {
        assert!(rule < restore, "policy rules still precede the upstream: {:?}", d.actions);
    }
}

#[test]
fn no_damage_ever_produces_an_action_that_removes_the_killswitch() {
    // The invariant that must hold however broken the kernel is: convergence may cost
    // availability, never confidentiality.
    let plan = plan_for(&example());
    assert!(plan.firewall.killswitch);

    for damage in damages() {
        let k = FakeKernel::new(&plan);
        k.damage(damage);
        let d = diff(&plan, &k.snapshot());
        // `assert_fail_closed` panics in debug builds if this is violated.
        d.assert_fail_closed(&plan);
        assert!(
            !d.actions.iter().any(|a| matches!(
                a,
                Action::RemoveOwnedPolicyRule(r)
                    if matches!(&r.selector, Selector::FwMark(m) if *m == plan.firewall.direct_mark)
                        && r.table == vpngw::config::TABLE_MAIN
            )),
            "no diff may remove the direct-mark rule while the kill-switch is armed"
        );
    }
}

// --- convergence --------------------------------------------------------------

/// One way to break the observed state.
type Damage = Box<dyn FnOnce(&mut KernelSnapshot)>;

/// Every damage scenario, used by the convergence sweep.
fn damages() -> Vec<Damage> {
    vec![
        Box::new(|s| s.firewall = FirewallState::Missing),
        Box::new(|s| {
            if let FirewallState::Present(p) = &mut s.firewall {
                p.static_sets.clear();
            }
        }),
        Box::new(|s| {
            if let FirewallState::Present(p) = &mut s.firewall {
                p.killswitch_rule = false;
            }
        }),
        Box::new(|s| {
            if let FirewallState::Present(p) = &mut s.firewall {
                p.premark_steering.reverse();
            }
        }),
        Box::new(|s| s.routing.rules.clear()),
        Box::new(|s| s.routing.routes.clear()),
        Box::new(|s| {
            s.routing.rules.push(PolicyRule::fwmark(0x1000_0000, 4242));
        }),
        Box::new(|s| s.device = WireGuardState::Missing),
        Box::new(|s| {
            if let WireGuardState::Present(p) = &mut s.device {
                p.private_key_matches = false;
                p.listen_port = Some(1);
                p.addrs.clear();
            }
        }),
        Box::new(|s| s.upstreams[0].present = false),
        Box::new(|s| s.upstreams[0].endpoint = None),
    ]
}

#[test]
fn every_damaged_state_converges_monotonically() {
    let cfg = example();
    let peers = vec![peer("aaa", "10.8.0.2")];
    let plan = common::plan_with_peers(&cfg, &peers);

    for (i, damage) in damages().into_iter().enumerate() {
        let k = FakeKernel::new(&plan);
        k.damage(damage);

        let history = k.converge(&plan, 5);
        assert!(
            history.windows(2).all(|w| w[1] <= w[0]),
            "damage {i}: drift must never grow across passes, got {history:?}"
        );
        assert_eq!(
            *history.last().unwrap(),
            0,
            "damage {i}: must reach zero drift, got {history:?}"
        );
        // And a further pass finds nothing: repair is not oscillating.
        assert!(diff(&plan, &k.snapshot()).is_empty(), "damage {i}: second pass must be empty");
    }
}

#[test]
fn convergence_takes_a_single_pass_for_every_single_fault() {
    // Each individual fault should be repaired in one pass. More than one means an action
    // failed to actually satisfy the diff that produced it.
    let plan = plan_for(&example());
    for (i, damage) in damages().into_iter().enumerate() {
        let k = FakeKernel::new(&plan);
        k.damage(damage);
        let history = k.converge(&plan, 5);
        assert!(
            history.len() <= 2,
            "damage {i}: expected repair in one pass, took {} ({history:?})",
            history.len() - 1
        );
    }
}

#[test]
fn a_plan_change_converges_the_same_way() {
    // A rule-set refresh is just a new desired state. Converging on it must be an ordinary
    // pass, not a special path.
    let cfg = example();
    let plan = plan_for(&cfg);
    let k = FakeKernel::new(&plan);

    let next = plan_for(&two_upstream());
    let history = k.converge(&next, 5);
    assert_eq!(*history.last().unwrap(), 0, "must converge on the new plan: {history:?}");
    assert!(diff(&next, &k.snapshot()).is_empty());
}

// --- helpers ------------------------------------------------------------------

fn peer(pubkey: &str, addr: &str) -> vpngw::wg::Peer {
    vpngw::wg::Peer {
        public_key: pubkey.to_string(),
        name: pubkey.to_string(),
        private_key: Some("priv".into()),
        preshared_key: None,
        address: addr.to_string(),
        address6: None,
        enabled: true,
        created_at: 0,
    }
}

// --- justification links ------------------------------------------------------

/// Every action must carry the drift that justifies it, and carry only that.
///
/// This is the relation an evidence verifier joins on: "action A was planned because drift D
/// was observed". Asserting it here keeps the link structural rather than something the
/// controller reconstructs by guessing at positions later.
#[test]
fn every_action_is_linked_to_the_drift_it_repairs() {
    let cfg = example();
    let plan = plan_for(&cfg);
    let mut seen = FakeKernel::converged(&plan);
    let victim = plan.routing.routes[0].clone();
    seen.routing.routes.retain(|r| r != &victim);

    let d = diff(&plan, &seen);
    assert_eq!(d.actions, vec![Action::AddDefaultRoute(victim.clone())]);
    let targets: Vec<_> = d.targets_of(0).collect();
    assert_eq!(targets, vec![&Drift::DefaultRouteMissing(victim)]);
}

/// One in-place firewall update, justified by every object that made it necessary.
#[test]
fn one_firewall_update_is_justified_by_all_of_its_drift() {
    let cfg = example();
    let plan = plan_for(&cfg);
    let mut seen = FakeKernel::converged(&plan);
    if let FirewallState::Present(p) = &mut seen.firewall {
        p.ct_save = false;
        p.dns_redirect = false;
    }

    let d = diff(&plan, &seen);
    assert_eq!(d.actions, vec![Action::UpdateStaticFirewallPolicy]);
    let targets: Vec<_> = d.targets_of(0).cloned().collect();
    assert_eq!(
        targets,
        vec![
            Drift::FirewallPolicyStale(FirewallStale::CtSaveMissing),
            Drift::FirewallPolicyStale(FirewallStale::DnsRedirect),
        ]
    );
}

/// Drift that is reported rather than repaired has no action, and does not invent one.
#[test]
fn informational_drift_has_no_action_to_link_to() {
    let cfg = example();
    let plan = plan_for(&cfg);
    let mut seen = FakeKernel::converged(&plan);
    if let FirewallState::Present(p) = &mut seen.firewall {
        p.unknown_objects.push("counter added by an operator".into());
    }

    let d = diff(&plan, &seen);
    assert!(d.is_empty(), "{:#?}", d.actions);
    assert_eq!(d.drift.len(), 1);
    assert!(d.drift[0].informational());
}
