//! The reverse audit: everything the renderer emits must map back onto the plan.
//!
//! The simulator predicts packet fate from [`PolicyPlan`] rather than by interpreting nftables
//! objects, which avoids maintaining a second, partial nftables implementation. The risk that
//! trades for is *divergence*: someone adds a rule to the renderer, the simulator knows nothing
//! about it, and the oracle silently stops describing reality.
//!
//! This closes that loop from the other side. It runs the firewall actor's classifier — the
//! same code the controller uses to observe the live kernel — over freshly rendered objects and
//! asserts that **nothing** lands in `unknown_objects`. So the set of nftables constructs this
//! daemon understands is explicit and closed: emitting a construct the classifier can't account
//! for fails here, in the build, rather than in production.

use crate::common;

use common::{direct_default, example, plan_for, two_upstream};
use vpngw::actors::firewall::classify;
use vpngw::config::{Config, EgressTarget, Rule};
use vpngw::net::firewall::{ruleset_objects, static_update};
use vpngw::net::plan::SetKind;

/// Every config shape the daemon supports, so a construct emitted only in one of them still
/// gets audited.
fn all_configs() -> Vec<(&'static str, Config)> {
    vec![
        ("example", example()),
        ("two-upstream", two_upstream()),
        ("direct-default", direct_default()),
    ]
}

#[test]
fn every_rendered_object_maps_onto_a_plan_element() {
    for (name, cfg) in all_configs() {
        let fw = plan_for(&cfg).firewall;
        let state = classify(&ruleset_objects(&fw));
        let present = state.present().unwrap_or_else(|| panic!("{name}: table must be present"));
        assert!(
            present.unknown_objects.is_empty(),
            "{name}: renderer emitted objects the observer cannot classify: {:#?}",
            present.unknown_objects
        );
    }
}

#[test]
fn a_static_update_is_audited_too() {
    // The two renderers emit different object sets, so both need to stay inside the subset.
    for (name, cfg) in all_configs() {
        let fw = plan_for(&cfg).firewall;
        let state = classify(&static_update(&fw, &[]));
        let present = state.present().unwrap_or_else(|| panic!("{name}: table must be present"));
        assert!(
            present.unknown_objects.is_empty(),
            "{name}: static update emitted unclassifiable objects: {:#?}",
            present.unknown_objects
        );
    }
}

#[test]
fn rendered_output_round_trips_to_the_desired_state() {
    // Render, then observe: the observation must equal what the plan asked for. This is the
    // property the controller relies on to decide it has converged — if a render did not
    // produce what the plan describes, every pass would find drift and repair it forever.
    for (name, cfg) in all_configs() {
        let fw = plan_for(&cfg).firewall;
        let state = classify(&ruleset_objects(&fw));
        let seen = state.present().expect("table present");

        // Chains.
        assert!(seen.chains.contains("premark"), "{name}: premark chain");
        assert!(seen.chains.contains("postnat"), "{name}: postnat chain");
        assert!(seen.chains.contains("dnsnat"), "{name}: dnsnat chain");
        assert_eq!(
            seen.chains.contains("killswitch"),
            fw.killswitch,
            "{name}: kill-switch chain presence must match the plan"
        );
        assert_eq!(seen.chains.contains("mssclamp"), fw.mss_clamp, "{name}: mss chain");

        // Sets: each spec must appear under the right kind, with the right contents.
        for spec in &fw.sets {
            match &spec.kind {
                SetKind::Static(nets) => {
                    let have = seen
                        .static_sets
                        .get(&spec.name)
                        .unwrap_or_else(|| panic!("{name}: static set {} missing", spec.name));
                    let want: std::collections::BTreeSet<_> = nets.iter().copied().collect();
                    assert_eq!(have, &want, "{name}: set {} contents", spec.name);
                }
                SetKind::Dynamic => assert!(
                    seen.dynamic_sets.contains(&spec.name),
                    "{name}: dynamic set {} missing",
                    spec.name
                ),
            }
        }

        // Steering order *is* the policy — direct last, so it wins.
        let want_order: Vec<(String, u32)> = fw
            .steer_order
            .iter()
            .map(|n| {
                let s = fw.sets.iter().find(|s| &s.name == n).expect("ordered set exists");
                (n.clone(), s.mark)
            })
            .collect();
        assert_eq!(seen.premark_steering, want_order, "{name}: premark order");

        // The conntrack rules and the kill-switch.
        assert_eq!(
            seen.ct_restore_marks.as_deref(),
            Some(fw.known_marks.as_slice()),
            "{name}: the restore rule must trust exactly the plan's known marks"
        );
        assert!(seen.ct_save, "{name}: ct-mark save rule");
        assert_eq!(seen.ct_pin_default, fw.pin_default_flows, "{name}: default-flow pinning");
        assert_eq!(seen.killswitch_rule, fw.killswitch, "{name}: kill-switch rule");
        assert_eq!(seen.invalid_drop, fw.killswitch, "{name}: invalid-state drop");
        assert_eq!(seen.masquerade, fw.masquerade, "{name}: masquerade interfaces");
        assert!(seen.dns_redirect, "{name}: DNS redirect rules");
        assert!(seen.dns_redirect_skips_local, "{name}: gateway-addressed DNS is not NATed");
    }
}

/// What the renderer produces must satisfy the gate that stands in front of the device.
///
/// The executor observes the firewall between installing it and creating `wg0`, and refuses to
/// create the device unless that observation shows the protection the plan asks for. That gate
/// is only safe to have if a correctly rendered ruleset passes it: a predicate stricter than the
/// renderer would refuse every cold boot, on a real kernel, with the daemon unable to start.
///
/// This closes that loop without a kernel — render, classify, then ask the gate — which is the
/// same round trip the test above makes, aimed at the one question the gate decides.
#[test]
fn a_freshly_rendered_ruleset_satisfies_the_gate_in_front_of_the_device() {
    for (name, cfg) in all_configs() {
        let fw = plan_for(&cfg).firewall;
        let state = classify(&ruleset_objects(&fw));
        assert_eq!(
            vpngw::net::firewall::effective_protection(&state, &fw),
            Ok(()),
            "{name}: a correct render must not be refused by the gate that reads it"
        );
    }
}

/// And the gate must not wave through a table that only looks installed.
///
/// The pair matters more than either half: a predicate that accepted everything would also pass
/// the test above. Each of these is a way a firewall can be present and protect nothing.
#[test]
fn a_table_missing_its_protection_does_not_satisfy_the_gate() {
    use vpngw::controller::state::FirewallState;
    use vpngw::net::firewall::effective_protection;

    let fw = plan_for(&example()).firewall;
    assert!(fw.killswitch, "the example config is the fail-closed one");
    let rendered = classify(&ruleset_objects(&fw));

    let damaged = |f: fn(&mut vpngw::controller::state::FirewallPresent)| {
        let mut p = rendered.present().expect("table present").clone();
        f(&mut p);
        FirewallState::Present(Box::new(p))
    };

    for (what, state) in [
        ("no table at all", FirewallState::Missing),
        ("no kill-switch chain", damaged(|p| {
            p.chains.remove("killswitch");
        })),
        ("the chain, with no drop rule in it", damaged(|p| p.killswitch_rule = false)),
        ("no conntrack mark saving", damaged(|p| p.ct_save = false)),
        ("default-egress flows left unpinned", damaged(|p| p.ct_pin_default = false)),
        ("invalid-state packets let through", damaged(|p| p.invalid_drop = false)),
        ("no conntrack restore rule", damaged(|p| p.ct_restore_marks = None)),
        (
            "marks from some other policy",
            damaged(|p| p.ct_restore_marks = Some(vec![0xdead_0001])),
        ),
        ("steering evaluated the other way round", damaged(|p| p.premark_steering.reverse())),
    ] {
        assert!(
            effective_protection(&state, &fw).is_err(),
            "the gate accepted a firewall with {what}, which protects nothing"
        );
    }
}

/// The kernel returns a set in its own order, not ours.
///
/// nftables normalises set elements into ascending order, so `ct mark { direct, upstream }`
/// comes back ascending however it was written. Compared as an ordered list, a plan whose
/// direct mark is not the smallest disagrees with its own readback *forever*: the firewall is
/// reported permanently stale, the repair rewrites exactly what is already there, the pass
/// never converges, and — because the device is gated on the firewall being effective — `wg0`
/// is never created. Real fwmarks are allocated at random, so this was a coin flip on every
/// fresh deployment.
///
/// No test could see it: `Marks::preview` hands out the direct mark first *and* lowest, so
/// every fixture in the tree is already in the kernel's order. It took running the actual
/// binary twice, with two randomly-allocated mark sets, for the difference to show up.
/// `known_marks` is now canonically sorted, and this asks the two comparisons that matter to
/// agree with a readback in the kernel's order rather than the plan's.
#[test]
fn neither_comparison_cares_what_order_the_kernel_returns_the_marks_in() {
    use vpngw::controller::state::FirewallState;
    use vpngw::net::firewall::effective_protection;

    for (name, cfg) in all_configs() {
        let plan = plan_for(&cfg);
        let fw = plan.firewall.clone();
        assert!(
            fw.known_marks.windows(2).all(|w| w[0] <= w[1]),
            "{name}: known_marks must be canonical, got {:?}",
            fw.known_marks
        );

        // As if the kernel had handed them back the other way round.
        let mut p = classify(&ruleset_objects(&fw)).present().expect("table present").clone();
        if let Some(marks) = p.ct_restore_marks.as_mut() {
            marks.reverse();
        }
        let observed = FirewallState::Present(Box::new(p));

        assert_eq!(
            effective_protection(&observed, &fw),
            Ok(()),
            "{name}: the gate in front of the device read the order as a difference"
        );
    }
}

#[test]
fn a_foreign_object_in_our_table_is_reported_not_ignored() {
    // An operator's own rule inside `inet vpngw` must show up as unknown — that is what makes
    // the audit meaningful, and what lets the controller report it without deleting it.
    use nftables::schema::{NfCmd, NfListObject, NfObject, Rule};
    use nftables::stmt::Statement;
    use nftables::types::NfFamily;

    let fw = plan_for(&example()).firewall;
    let mut nft = ruleset_objects(&fw);
    nft.objects.to_mut().push(NfObject::CmdObject(NfCmd::Add(NfListObject::Rule(Rule {
        family: NfFamily::INet,
        table: "vpngw".into(),
        chain: "premark".into(),
        expr: std::borrow::Cow::Owned(vec![Statement::Log(None)]),
        ..Rule::default()
    }))));

    let state = classify(&nft);
    let present = state.present().expect("table present");
    assert_eq!(
        present.unknown_objects.len(),
        1,
        "a foreign rule must be reported: {:#?}",
        present.unknown_objects
    );
}

/// The kernel stores a prefix, not the text somebody typed.
///
/// nftables holds an interval-set element as a range, so it accepts `10.0.0.1/8` and hands back
/// `10.0.0.0/8`. Every static set is compared by contents, so a plan carrying the un-truncated
/// prefix disagrees with its own readback on every pass: `FirewallPolicyStale(StaticSetDiffers)`
/// forever, `UpdateStaticFirewallPolicy` rewriting exactly what is already there, the
/// generation never advancing, and — since the device is gated on effective protection — no
/// `wg0`. The same shape as the mark-ordering failure above, in a different collection, and
/// reachable from an ordinary typo: `192.168.1.1/24` is how most people write their LAN.
///
/// Truncation costs nothing, because matching is `IpNet::contains`, which masks anyway. It can
/// collapse two entries into one, which is why the result is deduplicated — nft rejects a
/// duplicate element rather than ignoring it.
///
/// Verified against nft 1.0.6: `add element ... { 10.0.0.1/8 }` lists back as
/// `{"prefix": {"addr": "10.0.0.0", "len": 8}}`.
#[test]
fn a_prefix_with_host_bits_reaches_the_plan_the_way_the_kernel_will_hold_it() {
    let mut cfg = example();
    cfg.routing.rules.push(Rule {
        to: EgressTarget::Direct,
        cidrs: vec![
            "10.0.0.1/8".into(),
            // Truncates onto the one above: two spellings of one range.
            "10.9.9.9/8".into(),
            // Inside it. nft would reject the pair outright.
            "10.1.2.0/24".into(),
            "2001:db8::1/32".into(),
            "2001:db8:1::/48".into(),
        ],
        domains: vec![],
        domain_keywords: vec![],
        domain_regexes: vec![],
        rule_sets: vec![],
    });
    cfg.validate().expect("fixture must validate");

    for spec in &plan_for(&cfg).firewall.sets {
        let SetKind::Static(nets) = &spec.kind else { continue };
        for net in nets {
            assert_eq!(
                *net,
                net.trunc(),
                "set {} carries {net}, which the kernel will store as {} — a comparison that \
                 can never come out equal",
                spec.name,
                net.trunc()
            );
        }
        let mut seen = nets.clone();
        seen.sort();
        let before = seen.len();
        seen.dedup();
        assert_eq!(before, seen.len(), "set {} would be written a duplicate element", spec.name);

        // And no element inside another. nft stores an interval set as ranges and refuses two
        // that overlap — `Error: conflicting intervals specified` — failing the whole
        // transaction, which for the firewall means the kill-switch never goes in and, with
        // the firewall phase leading the ordering, nothing else does either.
        for (i, a) in nets.iter().enumerate() {
            for (j, b) in nets.iter().enumerate() {
                assert!(
                    i == j || !a.contains(b),
                    "set {} holds {b} inside {a}; nft rejects the pair and takes the whole \
                     ruleset with it",
                    spec.name
                );
            }
        }
    }

    // The direct set really did keep the covering prefix rather than dropping everything.
    let plan = plan_for(&cfg);
    let direct4 = plan
        .firewall
        .sets
        .iter()
        .find(|s| s.name == "direct4")
        .expect("direct4 must exist");
    let SetKind::Static(nets) = &direct4.kind else { panic!("direct4 is static") };
    assert!(
        nets.contains(&"10.0.0.0/8".parse().expect("cidr")),
        "the covering prefix is what survives a merge: {nets:?}"
    );
}

/// One policy, two kernel rules — and both have to be there.
///
/// The DNS interception is emitted as a udp rule and a tcp rule. Observed through a single
/// flag set by whichever of them turned up first, a table missing the tcp half read as fully
/// intercepting: no drift, no repair, and TCP port-53 traffic leaving through the ordinary
/// steering plane instead of the resolver — so no query log, no filtering, and no `ddns`
/// element learned for a `direct_domains` name, which then goes through the tunnel it was
/// configured to avoid. The controller called that converged.
///
/// The same shape as a half-removed v4/v6 `ip rule` pair, which is the other place one logical
/// object is realised as several kernel objects. Both now mean "all of them" by "present".
#[test]
fn half_the_dns_interception_is_not_the_dns_interception() {
    for (name, cfg) in all_configs() {
        let fw = plan_for(&cfg).firewall;
        let whole = ruleset_objects(&fw);
        let present = classify(&whole).present().expect("table present").clone();
        assert!(present.dns_redirect, "{name}: a freshly rendered table intercepts DNS");

        // Drop one of the two, the way an operator's `nft delete rule` would.
        for drop_proto in ["udp", "tcp"] {
            let mut half = whole.clone();
            let mut dropped = 0;
            half.objects.to_mut().retain(|o| {
                let text = format!("{o:?}");
                let is_target = text.contains("dnsnat")
                    && text.contains("Redirect")
                    && text.contains(&format!("\"{drop_proto}\""));
                dropped += usize::from(is_target);
                !is_target
            });
            assert_eq!(dropped, 1, "{name}: expected exactly one {drop_proto} redirect rule");

            let half = classify(&half).present().expect("table present").clone();
            assert!(
                !half.dns_redirect,
                "{name}: a table intercepting only {} port 53 was reported as intercepting DNS",
                if drop_proto == "udp" { "tcp" } else { "udp" }
            );
        }
    }
}

/// The invalid-state drop shares the kill-switch chain, and must never be read as the kill-switch.
///
/// The observer used to count *any* `drop` in that chain as the kill-switch armed. With a second
/// drop rule in there, a chain that had lost its mark-gated rule would have read as protected —
/// and the gate in front of `wg0` would have let a client interface come up behind it.
#[test]
fn the_invalid_drop_alone_does_not_read_as_an_armed_kill_switch() {
    use nftables::schema::{NfCmd, NfListObject, NfObject};
    use nftables::stmt::Statement;
    use std::borrow::Cow;

    let fw = plan_for(&example()).firewall;
    assert!(fw.killswitch);
    let nft = ruleset_objects(&fw);
    // Remove the mark-gated drop, keep the invalid-state one.
    let kept: Vec<NfObject> = nft
        .objects
        .iter()
        .filter(|o| {
            !matches!(o, NfObject::CmdObject(NfCmd::Add(NfListObject::Rule(r)))
                if r.chain == "killswitch"
                    && r.expr.iter().any(|e| matches!(e, Statement::Match(m)
                        if matches!(&m.left, nftables::expr::Expression::Named(
                            nftables::expr::NamedExpression::Meta(meta))
                            if meta.key == nftables::expr::MetaKey::Mark))))
        })
        .cloned()
        .collect();
    assert!(kept.len() < nft.objects.len(), "precondition: the kill-switch rule was removed");
    let state = classify(&nftables::schema::Nftables { objects: Cow::Owned(kept) });
    let seen = state.present().expect("table present");

    assert!(seen.invalid_drop, "the invalid-state drop is still there");
    assert!(!seen.killswitch_rule, "and it is not mistaken for the kill-switch");
    assert!(
        vpngw::net::firewall::effective_protection(&state, &fw).is_err(),
        "so the gate refuses a chain that drops only invalid packets"
    );
}

/// The observer against what a real nft hands back, not against what we rendered.
///
/// Every other test here classifies our own objects, which only proves the observer agrees with
/// the renderer. The fixture is `nft -j list table inet vpngw` from nftables 1.0.9 after loading
/// `--dump-nft` for `tests/fixtures/e3-lab.yaml`, so it carries the kernel's own spellings:
/// `ct state` as a bare string, the conntrack mark as a number, `fib` with its operator, and no
/// `meta l4proto` anchor on the DNS redirects. A recogniser that only matched our rendering would
/// leave the rules it cannot read in `unknown_objects` on a real gateway, and the facts below
/// would read false — permanent drift, and a gate that never lets `wg0` up.
#[test]
fn the_observer_reads_a_real_nft_listing_of_the_new_rules() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/nft/e3-lab-listed-nft-1.0.9.json"
    ))
    .expect("fixture");
    let listed: nftables::schema::Nftables = serde_json::from_str(&raw).expect("parses");
    let state = classify(&listed);
    let seen = state.present().expect("table present");

    assert!(seen.unknown_objects.is_empty(), "unreadable objects: {:#?}", seen.unknown_objects);
    assert!(seen.ct_pin_default, "default-flow pinning read back");
    assert!(seen.invalid_drop, "invalid-state drop read back");
    assert!(seen.killswitch_rule, "the mark-gated kill-switch read back on its own");
    assert!(seen.dns_redirect && seen.dns_redirect_skips_local, "both redirects, both exempting local");
}
