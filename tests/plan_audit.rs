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

mod common;

use common::{direct_default, example, plan_for, two_upstream};
use vpngw::actors::firewall::classify;
use vpngw::config::Config;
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
        assert_eq!(seen.killswitch_rule, fw.killswitch, "{name}: kill-switch rule");
        assert_eq!(seen.masquerade, fw.masquerade, "{name}: masquerade interfaces");
        assert!(seen.dns_redirect, "{name}: DNS redirect rules");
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
