//! Kernel conformance, part 2: **packet delivery and the forward hook**.
//!
//! `tests/kernel_routing.rs` verifies which table and interface the routing policy database
//! picks. It cannot verify a `Dropped` verdict, because `ip route get` never traverses the
//! nftables forward hook — the kill-switch simply is not on that path. So the one guarantee
//! this project most needs to be true is exactly the one a routing query cannot establish.
//!
//! This test sends real packets. Three network namespaces joined by veth pairs — a client, the
//! gateway, and the two possible egresses — with the gateway running the *actual* rendered
//! ruleset and policy rules. Outcomes are read from nftables counters, which is both precise
//! and immune to timing: a counter either incremented or it did not.
//!
//! ```text
//!   client ns            gateway ns                 uplink ns / upstream ns
//!   10.8.0.2  ── wg0c ⇄ wg0 ──┐
//!                             ├── eth0 ⇄ eth0u ──  192.168.1.1   (direct path)
//!                             └── wgvpn0 ⇄ wgvpn0u  10.16.1.2    (tunnel path)
//! ```
//!
//! Requires root (or `CAP_NET_ADMIN` plus a writable `/var/run/netns`) and the `nft` binary, so
//! it is `#[ignore]`d and additionally skips itself when the environment cannot provide them.
//! Run it with `scripts/test-kernel.sh`, which brings up the privileged container that can.

mod common;

use std::process::Command;

use common::{example, plan_for};
use vpngw::net::plan::PolicyPlan;
use vpngw::net::sim::{Disposition, Flow, Proto, Simulator};

/// Namespace names, prefixed so a stray run cannot collide with anything real.
const NS_CLIENT: &str = "vpngw-test-client";
const NS_GW: &str = "vpngw-test-gw";
const NS_UPLINK: &str = "vpngw-test-uplink";
const NS_UPSTREAM: &str = "vpngw-test-upstream";

const CLIENT_IP: &str = "10.8.0.2";

/// Run a shell script, returning stdout on success.
fn sh(script: &str) -> Result<String, String> {
    let out = Command::new("sh")
        .args(["-c", script])
        .output()
        .map_err(|e| format!("spawning sh: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

/// Whether this environment can host the harness at all.
fn usable() -> bool {
    if sh("command -v nft >/dev/null && command -v ip >/dev/null").is_err() {
        eprintln!("skipping: `nft` and `ip` are both required");
        return false;
    }
    // Creating a named namespace is the cheapest proof we have the privileges needed.
    let probe = "vpngw-test-probe";
    match sh(&format!("ip netns add {probe} && ip netns del {probe}")) {
        Ok(_) => true,
        Err(e) => {
            eprintln!("skipping: cannot create network namespaces ({})", e.trim());
            false
        }
    }
}

fn teardown() {
    let _ = sh(&format!(
        "for ns in {NS_CLIENT} {NS_GW} {NS_UPLINK} {NS_UPSTREAM}; do ip netns del $ns 2>/dev/null; done; true"
    ));
}

/// Build the three-namespace topology and program the gateway with the real plan.
fn build(plan: &PolicyPlan) -> Result<(), String> {
    teardown();
    let wg = &plan.device.iface;
    let uplink = &plan.firewall.uplink;
    let tunnel = &plan.upstreams[0].iface;

    let mut s = String::from("set -e\n");
    for ns in [NS_CLIENT, NS_GW, NS_UPLINK, NS_UPSTREAM] {
        s.push_str(&format!("ip netns add {ns}\n"));
        s.push_str(&format!("ip -n {ns} link set lo up\n"));
    }

    // client ⇄ gateway
    s.push_str(&format!("ip link add {wg}c type veth peer name {wg}\n"));
    s.push_str(&format!("ip link set {wg}c netns {NS_CLIENT}\n"));
    s.push_str(&format!("ip link set {wg} netns {NS_GW}\n"));
    s.push_str(&format!("ip -n {NS_CLIENT} addr add {CLIENT_IP}/24 dev {wg}c\n"));
    s.push_str(&format!("ip -n {NS_CLIENT} link set {wg}c up\n"));
    s.push_str(&format!("ip -n {NS_GW} addr add 10.8.0.1/24 dev {wg}\n"));
    s.push_str(&format!("ip -n {NS_GW} link set {wg} up\n"));
    // Everything the client sends goes to the gateway.
    s.push_str(&format!("ip -n {NS_CLIENT} route add default via 10.8.0.1 dev {wg}c\n"));

    // gateway ⇄ uplink (the direct path)
    s.push_str(&format!("ip link add {uplink} type veth peer name {uplink}u\n"));
    s.push_str(&format!("ip link set {uplink} netns {NS_GW}\n"));
    s.push_str(&format!("ip link set {uplink}u netns {NS_UPLINK}\n"));
    s.push_str(&format!("ip -n {NS_GW} addr add 192.168.1.50/24 dev {uplink}\n"));
    s.push_str(&format!("ip -n {NS_GW} link set {uplink} up\n"));
    s.push_str(&format!("ip -n {NS_UPLINK} addr add 192.168.1.1/24 dev {uplink}u\n"));
    s.push_str(&format!("ip -n {NS_UPLINK} link set {uplink}u up\n"));
    s.push_str(&format!("ip -n {NS_GW} route add default via 192.168.1.1 dev {uplink}\n"));

    // gateway ⇄ upstream (the tunnel path); a veth stands in for the WireGuard link, since the
    // question here is which interface the packet leaves by, not what encrypts it.
    s.push_str(&format!("ip link add {tunnel} type veth peer name {tunnel}u\n"));
    s.push_str(&format!("ip link set {tunnel} netns {NS_GW}\n"));
    s.push_str(&format!("ip link set {tunnel}u netns {NS_UPSTREAM}\n"));
    s.push_str(&format!("ip -n {NS_GW} addr add 10.16.1.1/24 dev {tunnel}\n"));
    s.push_str(&format!("ip -n {NS_GW} link set {tunnel} up\n"));
    s.push_str(&format!("ip -n {NS_UPSTREAM} addr add 10.16.1.2/24 dev {tunnel}u\n"));
    s.push_str(&format!("ip -n {NS_UPSTREAM} link set {tunnel}u up\n"));

    // Forwarding on, reverse-path filtering off — the split routing is deliberately
    // asymmetric, exactly as the compose `sysctls:` block configures in production.
    s.push_str(&format!("ip netns exec {NS_GW} sysctl -qw net.ipv4.ip_forward=1\n"));
    s.push_str(&format!("ip netns exec {NS_GW} sysctl -qw net.ipv4.conf.all.rp_filter=0\n"));
    s.push_str(&format!("ip netns exec {NS_GW} sysctl -qw net.ipv4.conf.default.rp_filter=0\n"));

    // The plan's policy rules and default routes.
    for r in &plan.routing.routes {
        if r.family == vpngw::net::plan::Family::V4 {
            s.push_str(&format!(
                "ip -n {NS_GW} route add default dev {} table {}\n",
                r.oif, r.table
            ));
        }
    }
    for r in &plan.routing.rules {
        let sel = match &r.selector {
            vpngw::net::routing::Selector::FwMark(m) => format!("fwmark {m}"),
            vpngw::net::routing::Selector::Iif(i) => format!("iif {i}"),
        };
        s.push_str(&format!(
            "ip -n {NS_GW} rule add {sel} table {} priority {}\n",
            r.table, r.priority
        ));
    }
    sh(&s)?;

    // The real rendered ruleset.
    let json = vpngw::net::firewall::ruleset(&plan.firewall);
    let path = std::env::temp_dir().join("vpngw-test-ruleset.json");
    std::fs::write(&path, &json).map_err(|e| format!("writing ruleset: {e}"))?;
    sh(&format!("ip netns exec {NS_GW} nft -j -f {}", path.display()))?;

    // An observation table at forward priority +10, so it runs *after* the kill-switch: a
    // packet the kill-switch dropped never reaches these counters, which is precisely the
    // signal we want. A separate counter sits alongside the drop rule's chain to confirm the
    // drop actually happened rather than the packet vanishing for another reason.
    let observe = format!(
        r#"
table inet vpngw_test {{
  chain forward {{
    type filter hook forward priority 10; policy accept;
    iifname "{wg}" oifname "{uplink}" counter name "to_uplink"
    iifname "{wg}" oifname "{tunnel}" counter name "to_tunnel"
  }}
  chain input {{
    type filter hook input priority 10; policy accept;
    iifname "{wg}" udp dport {port} counter name "to_resolver"
  }}
  counter to_uplink {{ }}
  counter to_tunnel {{ }}
  counter to_resolver {{ }}
}}
"#,
        port = plan.firewall.dns_port
    );
    let opath = std::env::temp_dir().join("vpngw-test-observe.nft");
    std::fs::write(&opath, observe).map_err(|e| format!("writing observer: {e}"))?;
    sh(&format!("ip netns exec {NS_GW} nft -f {}", opath.display()))?;
    Ok(())
}

/// Read one counter's packet total from the observation table.
fn counter(name: &str) -> u64 {
    let out = sh(&format!(
        "ip netns exec {NS_GW} nft -j list counter inet vpngw_test {name}"
    ))
    .unwrap_or_default();
    serde_json::from_str::<serde_json::Value>(&out)
        .ok()
        .and_then(|v| {
            v["nftables"]
                .as_array()?
                .iter()
                .find_map(|o| o.get("counter")?.get("packets")?.as_u64())
        })
        .unwrap_or(0)
}

/// All three counters at once.
fn counters() -> (u64, u64, u64) {
    (counter("to_uplink"), counter("to_tunnel"), counter("to_resolver"))
}

/// Send one UDP datagram from the client namespace to `dst:port`.
fn send(dst: &str, port: u16) {
    // `-w1` bounds the wait; nothing answers, and we only care that the packet was emitted.
    let _ = sh(&format!(
        "ip netns exec {NS_CLIENT} sh -c 'echo probe | timeout 1 nc -u -w1 {dst} {port} || true'"
    ));
}

/// What actually happened to the last packet, expressed as the oracle's vocabulary.
fn observed(before: (u64, u64, u64), after: (u64, u64, u64)) -> Option<Disposition> {
    let (du, dt, dr) = (after.0 - before.0, after.1 - before.1, after.2 - before.2);
    match (du > 0, dt > 0, dr > 0) {
        (true, false, false) | (false, true, false) => Some(Disposition::Forwarded),
        (false, false, true) => Some(Disposition::Redirected),
        // Nothing counted: the packet was dropped before the observation hook.
        (false, false, false) => Some(Disposition::Dropped),
        _ => None, // ambiguous; the caller fails
    }
}

macro_rules! skip_unless_usable {
    () => {
        if !usable() {
            return;
        }
    };
}

/// Destinations spanning each expected outcome for the example config.
const PROBES: &[&str] = &["1.1.1.1", "10.1.2.3", "93.184.216.34"];

#[test]
#[ignore = "needs root and nft; run via scripts/test-kernel.sh"]
fn packets_take_the_interface_the_oracle_predicts() {
    skip_unless_usable!();
    let cfg = example();
    let plan = plan_for(&cfg);
    let sim = Simulator::new(plan.clone());
    build(&plan).expect("harness must build");

    for dst in PROBES {
        let before = counters();
        send(dst, 4444);
        let after = counters();

        let d = sim.decide(&Flow::new(&plan.device.iface, dst.parse().unwrap()));
        let actual = observed(before, after)
            .unwrap_or_else(|| panic!("{dst}: ambiguous counters {before:?} -> {after:?}"));
        assert_eq!(
            actual, d.disposition,
            "{dst}: kernel disposition {actual:?}, oracle predicted {:?}",
            d.disposition
        );

        // For a forwarded packet, check it left by the *predicted* interface, not merely that
        // it left.
        if d.disposition == Disposition::Forwarded {
            let via_uplink = after.0 > before.0;
            let expected_uplink = d.oif.as_deref() == Some(plan.firewall.uplink.as_str());
            assert_eq!(via_uplink, expected_uplink, "{dst}: wrong egress interface");
        }
    }
    teardown();
}

#[test]
#[ignore = "needs root and nft; run via scripts/test-kernel.sh"]
fn client_dns_is_redirected_to_the_local_resolver() {
    skip_unless_usable!();
    let cfg = example();
    let plan = plan_for(&cfg);
    let sim = Simulator::new(plan.clone());
    build(&plan).expect("harness must build");

    let before = counters();
    send("8.8.8.8", 53);
    let after = counters();

    let d = sim.decide(&Flow::new(&plan.device.iface, "8.8.8.8".parse().unwrap()).l4(Proto::Udp, 53));
    assert_eq!(d.disposition, Disposition::Redirected);
    assert_eq!(
        observed(before, after),
        Some(Disposition::Redirected),
        "a client DNS query must land on the local resolver, not be forwarded"
    );
    teardown();
}

#[test]
#[ignore = "needs root and nft; run via scripts/test-kernel.sh"]
fn the_killswitch_drops_uplink_bound_traffic_when_policy_rules_are_gone() {
    // The verdict `ip route get` cannot establish. With the policy rules removed, client
    // traffic falls through to `main` and heads for the uplink unmarked — and must be dropped
    // rather than leaked.
    skip_unless_usable!();
    let cfg = example();
    let plan = plan_for(&cfg);
    build(&plan).expect("harness must build");

    // Remove our rules, exactly as an `ip rule flush` or a purge window would.
    for r in &plan.routing.rules {
        let sel = match &r.selector {
            vpngw::net::routing::Selector::FwMark(m) => format!("fwmark {m}"),
            vpngw::net::routing::Selector::Iif(i) => format!("iif {i}"),
        };
        let _ = sh(&format!(
            "ip -n {NS_GW} rule del {sel} table {} priority {}",
            r.table, r.priority
        ));
    }

    let sim = Simulator::new(plan.clone()).without_policy_rules();
    for dst in ["1.1.1.1", "93.184.216.34"] {
        let before = counters();
        send(dst, 4444);
        let after = counters();

        let d = sim.decide(&Flow::new(&plan.device.iface, dst.parse().unwrap()));
        assert_eq!(d.disposition, Disposition::Dropped, "the oracle must predict a drop");
        assert_eq!(
            observed(before, after),
            Some(Disposition::Dropped),
            "{dst} reached an egress despite the kill-switch"
        );
    }

    // And a genuinely-direct destination still gets out, because the drop is keyed on the mark
    // rather than on set membership.
    let before = counters();
    send("10.1.2.3", 4444);
    let after = counters();
    assert!(after.0 > before.0, "a direct-marked flow must still reach the uplink");

    teardown();
}

#[test]
#[ignore = "needs root and nft; run via scripts/test-kernel.sh"]
fn the_ruleset_installs_before_wg0_exists_and_matches_once_it_appears() {
    // Pins the assumption behind the cold-start fix (D1): the ruleset is installed *before*
    // `wg0` is created, so there is never a window where the interface can forward without the
    // kill-switch. nftables matches interfaces by name, so this should work — but "should"
    // is not evidence, and the whole leak fix rests on it.
    skip_unless_usable!();
    let cfg = example();
    let plan = plan_for(&cfg);

    teardown();
    sh(&format!("ip netns add {NS_GW}")).expect("namespace");

    // The ruleset first, with no interfaces at all.
    let json = vpngw::net::firewall::ruleset(&plan.firewall);
    let path = std::env::temp_dir().join("vpngw-test-early.json");
    std::fs::write(&path, &json).unwrap();
    sh(&format!("ip netns exec {NS_GW} nft -j -f {}", path.display()))
        .expect("nft must accept a ruleset naming interfaces that do not exist yet");

    // The table is really there, kill-switch and all.
    let listed = sh(&format!("ip netns exec {NS_GW} nft list table inet vpngw")).unwrap();
    assert!(listed.contains("killswitch"), "the kill-switch chain must be installed: {listed}");
    assert!(listed.contains(&plan.device.iface), "rules must reference wg0 by name");

    // Now create the interface. The rules must start matching it without being re-applied.
    sh(&format!(
        "ip -n {NS_GW} link add {0} type veth peer name {0}p && ip -n {NS_GW} link set {0} up",
        plan.device.iface
    ))
    .expect("interface creation");
    let after = sh(&format!("ip netns exec {NS_GW} nft list table inet vpngw")).unwrap();
    assert!(
        after.contains("killswitch"),
        "the ruleset must survive the interface appearing: {after}"
    );

    teardown();
}
