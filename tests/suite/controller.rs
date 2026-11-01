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

use crate::common;

use common::fake_kernel::{converged_snapshot, Damage, FakeKernel, InitialState};
use common::peer;
use common::{example, plan_for, two_upstream};
use vpngw::controller::diff::{diff, Action, Subsystem};
use vpngw::controller::state::{Drift, FirewallStale, FirewallState, WireGuardState};
use vpngw::net::plan::{Family, PolicyPlan};
use vpngw::net::routing::{PolicyRule, Selector};

// --- the diff is exact --------------------------------------------------------

#[test]
fn a_converged_kernel_yields_no_actions() {
    for cfg in [example(), two_upstream()] {
        let plan = plan_for(&cfg);
        let k = FakeKernel::new(&plan, InitialState::Converged);
        let d = diff(&plan, &k.snapshot());
        assert!(d.is_empty(), "converged state should need nothing: {:#?}", d.actions);
        assert!(d.drift.is_empty(), "{:#?}", d.drift);
    }
}

#[test]
fn one_missing_policy_rule_yields_exactly_one_add() {
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);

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
    let k = FakeKernel::new(&plan, InitialState::Converged);
    k.damage(|s| s.upstreams[0].present = false);

    let d = diff(&plan, &k.snapshot());
    assert_eq!(d.actions, vec![Action::RestoreUpstream("airvpn".into())]);
}

#[test]
fn an_upstream_with_no_endpoint_is_redialled() {
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan, InitialState::Converged);
    k.damage(|s| s.upstreams[0].endpoint = None);

    let d = diff(&plan, &k.snapshot());
    assert_eq!(d.actions, vec![Action::RedialUpstream("airvpn".into())]);
}

#[test]
fn an_upstream_pre_shared_key_the_plan_did_not_ask_for_is_drift() {
    // Structurally the tunnel is perfect: right interface, right peer, right addresses, an
    // endpoint. Keyed differently at the two ends it carries nothing at all, and until this
    // comparison existed the controller reported that state as converged and only
    // `controller::liveness` would ever have redialled — which cannot change a key. The repair
    // is a rebuild for the same reason: `RedialUpstream` writes an endpoint and a keepalive.
    // Both directions, because both are unrepairable-by-liveness in the same way: a key the
    // provider does not have, and a missing one where the provider expects it. The fixture's
    // upstream has no PSK, so the first half damages the kernel and the second half changes
    // what the plan asks for.
    let plan = plan_for(&example());
    assert!(plan.upstreams[0].preshared_key.is_none(), "fixture assumption");

    let k = FakeKernel::new(&plan, InitialState::Converged);
    k.damage(|s| s.upstreams[0].preshared_key = true);
    assert_eq!(
        diff(&plan, &k.snapshot()).actions,
        vec![Action::RestoreUpstream("airvpn".into())],
        "a pre-shared key nobody asked for"
    );

    let mut wants_psk = plan.clone();
    wants_psk.upstreams[0].preshared_key =
        Some("dXBza3Vwc2t1cHNrdXBza3Vwc2t1cHNrdXBza3Vwc2s=".into());
    let k = FakeKernel::new(&plan, InitialState::Converged);
    assert_eq!(
        diff(&wants_psk, &k.snapshot()).actions,
        vec![Action::RestoreUpstream("airvpn".into())],
        "a pre-shared key the plan asks for and the kernel does not have"
    );
}

#[test]
fn an_extra_address_on_an_upstream_is_not_drift_the_repair_could_not_undo() {
    // Neither the upstream actor nor the device actor ever removes an address, so comparing
    // the address set for equality states a desired state nothing in this program can reach.
    // A provider reconfiguration that changes the tunnel address is enough to get there: the
    // old one stays, the upstream reads as `UpstreamMissing` on every pass, `RestoreUpstream`
    // re-adds what is already present, and the generation never advances again — so a restart
    // into that state refuses to start at all. The device has always compared addresses as a
    // subset; this asks the upstream to mean the same thing by "addressed".
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan, InitialState::Converged);
    k.damage(|s| {
        s.upstreams[0].addrs.insert("10.16.9.9/32".parse().expect("cidr"));
    });

    let d = diff(&plan, &k.snapshot());
    assert!(d.is_empty(), "an address we cannot remove is not repairable drift: {:#?}", d.actions);

    // And one the plan *does* want, missing, still is.
    let k = FakeKernel::new(&plan, InitialState::Converged);
    k.damage(|s| s.upstreams[0].addrs.clear());
    assert_eq!(
        diff(&plan, &k.snapshot()).actions,
        vec![Action::RestoreUpstream("airvpn".into())]
    );
}

#[test]
fn a_stale_handshake_alone_is_never_drift() {
    // A quiet tunnel legitimately has an old handshake. Declaring it dead on that basis alone
    // would re-dial healthy tunnels; real evidence needs traffic offered and none returned,
    // which the controller tracks across passes rather than the diff seeing it at all.
    let plan = plan_for(&example());
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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
    let k = FakeKernel::new(&plan, InitialState::Converged);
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

    for (name, damage) in damages(&plan).into_iter().chain(foreign_states()) {
        let k = FakeKernel::new(&plan, InitialState::Damaged(damage));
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
            "{name}: no diff may remove the direct-mark rule while the kill-switch is armed"
        );
    }
}

// --- convergence --------------------------------------------------------------

/// Every damaged starting state the convergence sweep runs from, each with a name.
///
/// Named rather than anonymous closures because the failure these tests catch — drift that
/// grows, or convergence that oscillates — is one where the first useful question is *which*
/// damage did it. The vocabulary is the same one the E0 matrix and the scenario runner use, so
/// a state that misbehaves here can be reproduced there without translating anything.
fn damages(plan: &PolicyPlan) -> Vec<(&'static str, Vec<Damage>)> {
    let set = |dynamic: bool| -> String {
        plan.firewall
            .sets
            .iter()
            .find(|s| s.is_dynamic() == dynamic)
            .map(|s| s.name.clone())
            .expect("the example plan has both a static and a dynamic set")
    };
    let peer = |i: usize| plan.device.peers.get(i).map(|p| p.public_key.clone());
    let mut out: Vec<(&'static str, Vec<Damage>)> = vec![
        ("firewall table missing", vec![Damage::FirewallTable]),
        ("static set contents drifted", vec![Damage::StaticSet(set(false))]),
        ("dynamic set gone", vec![Damage::DynamicSet(set(true))]),
        ("kill-switch rule unarmed", vec![Damage::KillswitchRule]),
        ("conntrack save gone", vec![Damage::CtSave]),
        ("steering order reversed", vec![Damage::SteeringOrder]),
        (
            "every policy rule gone",
            (0..plan.routing.rules.len()).map(Damage::PolicyRule).collect(),
        ),
        ("a stale rule of ours", vec![Damage::StaleOwnedRule]),
        ("default route gone", vec![Damage::Route(Family::V4), Damage::Route(Family::V6)]),
        (
            "default route pointing at the uplink",
            vec![Damage::RouteWrongOif(Family::V4), Damage::RouteWrongOif(Family::V6)],
        ),
        (
            "default route blackholed",
            vec![Damage::RouteBlackhole(Family::V4), Damage::RouteBlackhole(Family::V6)],
        ),
        ("device missing", vec![Damage::Device]),
        ("device settings stale", vec![Damage::DeviceSettings]),
        ("upstream missing", vec![Damage::Upstream]),
        ("upstream not dialling", vec![Damage::UpstreamEndpoint]),
        ("upstream pre-shared key not the one the plan asks for", vec![Damage::UpstreamPsk]),
        ("upstream carrying somebody else's private key", vec![Damage::UpstreamKey]),
        (
            "several at once",
            vec![Damage::CtSave, Damage::PolicyRule(0), Damage::Route(Family::V4)],
        ),
    ];
    if let Some(pk) = peer(0) {
        out.push(("a peer missing", vec![Damage::PeerMissing(pk.clone())]));
        out.push(("a peer stale", vec![Damage::PeerStale(pk)]));
        out.push(("a peer nobody asked for", vec![Damage::PeerExtra("ZZZZ".into())]));
    }
    out
}

/// State that is not ours to fix.
///
/// Kept apart from [`damages`] because these two are the cases where converging to zero drift
/// would be the bug: a rule somebody else installed and an object inside our table that the plan
/// cannot account for are both *reported and left alone*. Reconciliation is not a licence to
/// make the whole machine equal our snapshot. They still belong in the fail-closed sweep, which
/// is about what the diff may propose rather than about what it resolves.
fn foreign_states() -> Vec<(&'static str, Vec<Damage>)> {
    vec![
        ("somebody else's rule", vec![Damage::ForeignRule]),
        ("an object we do not own", vec![Damage::UnknownObject("counter probe".into())]),
    ]
}

#[test]
fn every_damaged_state_converges_monotonically() {
    let cfg = example();
    let peers = vec![peer("aaa", "10.8.0.2")];
    let plan = common::plan_with_peers(&cfg, &peers);

    for (name, damage) in damages(&plan) {
        let k = FakeKernel::new(&plan, InitialState::Damaged(damage));
        assert!(
            !diff(&plan, &k.snapshot()).is_empty(),
            "{name}: the sweep must actually damage something"
        );

        let history = k.converge(&plan, 5);
        assert!(
            history.windows(2).all(|w| w[1] <= w[0]),
            "{name}: drift must never grow across passes, got {history:?}"
        );
        assert_eq!(
            *history.last().unwrap(),
            0,
            "{name}: must reach zero drift, got {history:?}"
        );
        // And a further pass finds nothing: repair is not oscillating.
        assert!(diff(&plan, &k.snapshot()).is_empty(), "{name}: second pass must be empty");
    }
}

#[test]
fn convergence_takes_a_single_pass_for_every_single_fault() {
    // Each individual fault should be repaired in one pass. More than one means an action
    // failed to actually satisfy the diff that produced it.
    let plan = plan_for(&example());
    for (name, damage) in damages(&plan) {
        // A combination is several faults, and repairing them in one pass each is the claim.
        if damage.len() > 1 {
            continue;
        }
        let k = FakeKernel::new(&plan, InitialState::Damaged(damage));
        let history = k.converge(&plan, 5);
        assert!(
            history.len() <= 2,
            "{name}: expected repair in one pass, took {} ({history:?})",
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
    let k = FakeKernel::new(&plan, InitialState::Converged);

    let next = plan_for(&two_upstream());
    let history = k.converge(&next, 5);
    assert_eq!(*history.last().unwrap(), 0, "must converge on the new plan: {history:?}");
    assert!(diff(&next, &k.snapshot_for(&next)).is_empty());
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
    let mut seen = converged_snapshot(&plan);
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
    let mut seen = converged_snapshot(&plan);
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
    let mut seen = converged_snapshot(&plan);
    if let FirewallState::Present(p) = &mut seen.firewall {
        p.unknown_objects.push("counter added by an operator".into());
    }

    let d = diff(&plan, &seen);
    assert!(d.is_empty(), "{:#?}", d.actions);
    assert_eq!(d.drift.len(), 1);
    assert!(d.drift[0].informational());
}
