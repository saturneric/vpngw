//! Telling three different problems apart.
//!
//! The distinction this file defends is the one an operator needs and the one software is worst
//! at: a kernel that *cannot* do something, a host that *is not set up* to do it, and state this
//! daemon owns that has simply drifted. They have different owners, different fixes and
//! different urgencies, and reporting the second as the first sends somebody looking for a
//! kernel option that is already there.
//!
//! Everything here drives `classify` over stated facts rather than probing a real machine. That
//! is the point: the classification is what has to be right, and needing root to check it would
//! mean it was only ever checked where it was least likely to be wrong.

use crate::common;

use common::example;
use vpngw::config::Config;
use vpngw::platform::{
    classify, Block, CapabilityStatus, Class, Facts, PrerequisiteStatus, Report,
};

/// A machine that can do everything, configured to do it.
fn healthy() -> Facts {
    Facts {
        cap_net_admin: true,
        netlink: true,
        nft_accepts_ruleset: Some(Ok(())),
        wireguard_module: true,
        conntrack: true,
        ip_forward: Some("1".into()),
        ipv6_forwarding: Some("1".into()),
        rp_filter_all: Some("0".into()),
        rp_filter_default: Some("0".into()),
    }
}

fn report(f: Facts) -> Report {
    classify(&example(), &f)
}

#[test]
fn a_machine_that_can_and_is_configured_blocks_nothing() {
    let r = report(healthy());
    assert_eq!(r.blocking(), None, "{}", r.human());
    assert!(r.capabilities.iter().all(|c| c.status == CapabilityStatus::Supported));
    assert!(r.prerequisites.iter().all(|p| p.status == PrerequisiteStatus::Ok));
}

/// A kernel without WireGuard is unsupported, and says so as a platform problem.
#[test]
fn a_missing_kernel_feature_is_unsupported() {
    let r = report(Facts { wireguard_module: false, ..healthy() });
    let block = r.blocking().expect("startup must not proceed");
    assert!(matches!(block, Block::Unsupported(_)), "{block:?}");
    assert_eq!(block.exit_code(), 4);
}

/// A wrong sysctl is a misconfiguration, and must never be reported as an unsupported platform.
///
/// The forwarding switch is present on every kernel this runs on. Calling it "unsupported"
/// would send an operator to look for a kernel option instead of at the one line that fixes it.
#[test]
fn a_wrong_sysctl_is_misconfigured_not_unsupported() {
    let r = report(Facts { ip_forward: Some("0".into()), ..healthy() });
    let block = r.blocking().expect("startup must not proceed");
    match &block {
        Block::Misconfigured(detail) => {
            assert!(detail.contains("ip_forward"), "{detail}");
            assert!(
                detail.contains("sysctls:"),
                "the fix has to name what to change, in the form this deployment uses: {detail}"
            );
        }
        other => panic!("a settable sysctl must not be reported as a platform limit: {other:?}"),
    }
    assert_eq!(block.exit_code(), 5);
    // And nothing was filed under the wrong heading.
    assert!(
        r.capabilities.iter().all(|c| c.status == CapabilityStatus::Supported),
        "{}",
        r.human()
    );
}

/// Strict reverse-path filtering breaks split routing, and loose or off is fine.
#[test]
fn reverse_path_filtering_must_not_be_strict() {
    for (value, ok) in [("0", true), ("2", true), ("1", false)] {
        let r = report(Facts { rp_filter_all: Some(value.into()), ..healthy() });
        assert_eq!(
            r.blocking().is_none(),
            ok,
            "rp_filter={value} should {} block",
            if ok { "not" } else { "" }
        );
    }
}

/// Unsupported outranks misconfigured, because the fix for one makes the other moot.
#[test]
fn a_platform_that_cannot_is_reported_before_a_host_that_is_not_set_up() {
    let r = report(Facts {
        wireguard_module: false,
        ip_forward: Some("0".into()),
        ..healthy()
    });
    assert!(
        matches!(r.blocking(), Some(Block::Unsupported(_))),
        "there is no point setting a sysctl for a feature the kernel does not have"
    );
}

/// A requirement the configuration introduces is conditional, and absent when it does not.
#[test]
fn ipv6_forwarding_is_required_only_when_the_configuration_asks_for_it() {
    // The shipped example is dual-stack; the interesting comparison is against one that is not.
    let v6 = example();
    assert!(v6.server.wg.address6.is_some(), "the example config is dual-stack");
    let mut v4_only = example();
    v4_only.server.wg.address6 = None;
    v4_only.validate().expect("a v4-only config must validate");

    let named = |cfg: &Config| -> bool {
        classify(cfg, &healthy())
            .prerequisites
            .iter()
            .any(|p| p.name == "net.ipv6.conf.all.forwarding")
    };
    assert!(!named(&v4_only), "a v4-only gateway has no business demanding v6 forwarding");
    assert!(named(&v6), "a gateway with a v6 address does");

    // And when it is demanded and wrong, it blocks — with the configuration line that caused it.
    let r = classify(&v6, &Facts { ipv6_forwarding: Some("0".into()), ..healthy() });
    let p = r
        .prerequisites
        .iter()
        .find(|p| p.name == "net.ipv6.conf.all.forwarding")
        .expect("present");
    assert_eq!(p.class, Class::Conditional);
    assert!(
        p.required_by.as_deref().is_some_and(|s| s.contains("address6")),
        "a conditional requirement must name what made it necessary: {:?}",
        p.required_by
    );
    assert!(matches!(r.blocking(), Some(Block::Misconfigured(_))));
}

/// Conntrack matters only where the design depends on it.
///
/// With the kill-switch armed, an established flow keeping its egress is load-bearing. Without
/// it — a `direct` default — losing conntrack costs a nicety, not the gateway.
#[test]
fn conntrack_is_required_exactly_when_the_killswitch_is_armed() {
    let armed = classify(&example(), &Facts { conntrack: false, ..healthy() });
    assert!(matches!(armed.blocking(), Some(Block::Unsupported(_))), "{}", armed.human());

    let mut direct = example();
    direct.routing.default = Some(vpngw::config::EgressTarget::Direct);
    direct.validate().expect("direct-default must validate");
    let relaxed = classify(&direct, &Facts { conntrack: false, ..healthy() });
    assert_eq!(relaxed.blocking(), None, "{}", relaxed.human());
}

/// Nothing this daemon reconciles appears in the report.
///
/// Drift — a missing policy rule, a route, a peer — is repaired continuously and is not a
/// startup question. Reporting it here would mean a gateway refusing to start over the very
/// thing starting would fix.
#[test]
fn drift_is_not_a_platform_problem() {
    let r = report(healthy());
    let text = r.human().to_lowercase();
    for word in ["policy rule", "peer", "route", "drift in state"] {
        // The closing note mentions drift once, to say where it *is* reported.
        let mentions = text.matches(word).count();
        assert!(
            mentions <= 1,
            "the platform report should not enumerate reconcilable state ({word} x{mentions})"
        );
    }
    assert!(text.contains("/api/controller"), "it should say where drift is reported instead");
}

/// A rejected ruleset is a platform limit, not a configuration error.
///
/// `nft -c` parsing the ruleset this configuration renders is the only honest way to ask
/// whether this nftables can express the policy — the expressions are version-sensitive, and a
/// kernel that cannot parse them will fail at the worst possible moment otherwise.
#[test]
fn a_ruleset_nft_rejects_is_a_platform_limit() {
    let r = report(Facts {
        nft_accepts_ruleset: Some(Err("unknown expression".into())),
        ..healthy()
    });
    match r.blocking() {
        Some(Block::Unsupported(detail)) => assert!(detail.contains("nft"), "{detail}"),
        other => panic!("{other:?}"),
    }
}
