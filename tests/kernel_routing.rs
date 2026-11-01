//! Kernel conformance, part 1: **routing selection**.
//!
//! The simulator predicts where a packet goes by replaying the policy plan. That prediction is
//! only worth anything if Linux agrees, so this builds the plan's `ip rule`s and per-egress
//! default routes inside a private network namespace and asks the kernel itself, via
//! `ip route get`, which interface and table it would choose.
//!
//! **Scope.** `ip route get` consults the routing policy database only. It does not traverse
//! the nftables forward hook, so it can confirm a `Forwarded` decision's interface and table
//! but says nothing about a kill-switch `Dropped` verdict. Those are covered by
//! `tests/kernel_packets.rs`, which sends real packets. Nothing here should be read as
//! validating the complete oracle verdict.
//!
//! Runs unprivileged: `unshare -rn` gives a user+network namespace where veth pairs, addresses,
//! rules and routes can all be created without root. Skipped automatically where that is not
//! available, so `cargo test` stays green anywhere.

mod common;
#[path = "common/tier.rs"]
mod tier;

use std::process::Command;

use common::{direct_default, example, plan_for, two_upstream};
use tier::{Skip, Tier};
use vpngw::config::Config;
use vpngw::net::plan::PolicyPlan;
use vpngw::net::sim::{Disposition, Flow, Simulator};

/// Run a shell script inside a fresh user+network namespace.
///
/// `None` means the environment cannot provide one, in which case the caller skips: an
/// unprivileged container or a kernel without user namespaces should not fail the suite.
fn in_netns(script: &str) -> Option<String> {
    let out = Command::new("unshare").args(["-rn", "sh", "-c", script]).output().ok()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        // Distinguish "no namespaces here" from "the script is wrong" — the latter must fail
        // loudly rather than silently skipping and reporting success.
        if err.contains("Operation not permitted") || err.contains("unshare failed") {
            return None;
        }
        panic!("netns script failed: {err}\n--- script ---\n{script}");
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// What this tier needs: one unprivileged network namespace.
fn probe() -> Result<(), Skip> {
    match in_netns("ip link show lo >/dev/null") {
        Some(_) => Ok(()),
        None => Err(Skip::Capability(
            "no usable network namespace (needs `unshare -rn` and iproute2)".into(),
        )),
    }
}

/// Shell commands that build the plan's routing state in a namespace.
///
/// Every interface is a veth (a namespace without privileges cannot create WireGuard or dummy
/// links), named exactly as the plan expects — the point is to check the kernel's *decisions*,
/// and those depend on names, addresses, rules and routes, not on link type.
fn setup_script(plan: &PolicyPlan, cfg: &Config) -> String {
    let mut s = String::from("set -e\nip link set lo up\n");
    // `ip route get … iif` is an input lookup, which answers EHOSTUNREACH while forwarding is
    // off. A new namespace copies the host's v4 setting, so without this the tier passed on any
    // machine running Docker and failed on one that was not. Written through /proc because
    // `sysctl` is not on an unprivileged PATH everywhere.
    s.push_str("echo 1 > /proc/sys/net/ipv4/ip_forward\n");
    s.push_str("echo 1 > /proc/sys/net/ipv6/conf/all/forwarding\n");


    let mut ifaces = vec![plan.device.iface.clone(), plan.firewall.uplink.clone()];
    ifaces.extend(plan.upstreams.iter().map(|u| u.iface.clone()));
    for i in &ifaces {
        s.push_str(&format!("ip link add {i} type veth peer name {i}p\n"));
        s.push_str(&format!("ip link set {i} up\nip link set {i}p up\n"));
    }

    // The gateway's own addresses, and a plausible uplink with a default route in `main` —
    // that route is the direct path every direct-marked flow must take.
    for a in &plan.device.addrs {
        s.push_str(&format!("ip addr add {a} dev {} nodad\n", plan.device.iface));
    }
    s.push_str(&format!("ip addr add 192.168.1.50/24 dev {}\n", plan.firewall.uplink));
    s.push_str(&format!(
        "ip route add default via 192.168.1.1 dev {}\n",
        plan.firewall.uplink
    ));
    s.push_str(&format!("ip -6 addr add 2001:db8:1::50/64 dev {} nodad\n", plan.firewall.uplink));
    s.push_str(&format!(
        "ip -6 route add default via 2001:db8:1::1 dev {}\n",
        plan.firewall.uplink
    ));

    for u in &plan.upstreams {
        for a in &u.addrs {
            s.push_str(&format!("ip addr add {a} dev {} nodad\n", u.iface));
        }
    }

    // The plan's own routing state, installed exactly as `actors::routing` would.
    for r in &plan.routing.routes {
        let v6 = if r.family == vpngw::net::plan::Family::V6 { "-6 " } else { "" };
        s.push_str(&format!("ip {v6}route add default dev {} table {}\n", r.oif, r.table));
    }
    for r in &plan.routing.rules {
        let sel = match &r.selector {
            vpngw::net::routing::Selector::FwMark(m) => format!("fwmark {m}"),
            vpngw::net::routing::Selector::Iif(i) => format!("iif {i}"),
        };
        s.push_str(&format!("ip rule add {sel} table {} priority {}\n", r.table, r.priority));
        s.push_str(&format!("ip -6 rule add {sel} table {} priority {}\n", r.table, r.priority));
    }
    let _ = cfg;
    s
}

/// One destination to check, and the client address it comes from.
struct Probe {
    dst: &'static str,
    from: &'static str,
}

const PROBES: &[Probe] = &[
    Probe { dst: "1.1.1.1", from: "10.8.0.2" },
    Probe { dst: "10.1.2.3", from: "10.8.0.2" },
    Probe { dst: "192.168.9.9", from: "10.8.0.2" },
    Probe { dst: "203.0.113.7", from: "10.8.0.2" },
    Probe { dst: "93.184.216.34", from: "10.8.0.2" },
    // The same questions in the other family. The rules and the per-egress default routes are
    // installed for both — the daemon adds every policy rule twice — but only v4 was ever
    // asked, so a v6-only divergence between the kernel's RPDB and the simulator could not
    // fail anything here.
    Probe { dst: "2606:4700:4700::1111", from: "fd00:8::2" },
    Probe { dst: "fc00::5", from: "fd00:8::2" },
];

/// What the kernel said for one `ip route get`.
#[derive(Debug)]
struct KernelRoute {
    dev: String,
    table: Option<String>,
}

fn parse_route(json: &str) -> Option<KernelRoute> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    let first = v.get(0)?;
    Some(KernelRoute {
        dev: first.get("dev")?.as_str()?.to_string(),
        table: first.get("table").and_then(|t| t.as_str()).map(|s| s.to_string()),
    })
}

/// One comparison: the flow, the mark the oracle settled on, and what the kernel then did.
struct Compared {
    dst: String,
    /// The conntrack mark the flow arrived with (0 = new flow).
    ct_mark: u32,
    /// The mark the oracle's classification stage produced. This is what nftables would stamp,
    /// and therefore what the routing policy database actually sees.
    settled_mark: u32,
    kernel: KernelRoute,
}

/// Ask the kernel where each probe goes, using the mark the *oracle* settled on.
///
/// This is the honest split of responsibilities: nftables decides the mark, the RPDB routes
/// it. A namespace has no nftables, so feeding the kernel the raw conntrack mark would ask it
/// a different question than the one the oracle answered — the classification stage is
/// precisely what the namespace cannot reproduce. Handing it the settled mark isolates the
/// half `ip route get` can actually speak to.
fn compare(plan: &PolicyPlan, cfg: &Config, sim: &Simulator) -> Option<Vec<Compared>> {
    let mut script = setup_script(plan, cfg);
    let ct_marks: Vec<u32> =
        std::iter::once(0).chain(plan.firewall.known_marks.iter().copied()).collect();

    let mut wanted = Vec::new();
    for p in PROBES {
        for ct in &ct_marks {
            let mut flow = Flow::new(&plan.device.iface, p.dst.parse().unwrap());
            if *ct != 0 {
                flow = flow.pinned(*ct);
            }
            let d = sim.decide(&flow);
            wanted.push((p, *ct, d));
        }
    }

    for (p, ct, d) in &wanted {
        let mark = if d.mark == 0 { String::new() } else { format!("mark {} ", d.mark) };
        script.push_str(&format!(
            "echo \"@@ {} {} {}\"; ip -j route get {} {}iif {} from {}\n",
            p.dst, ct, d.mark, p.dst, mark, plan.device.iface, p.from
        ));
    }

    let out = in_netns(&script)?;
    let mut answers = Vec::new();
    let mut current: Option<(String, u32, u32)> = None;
    for line in out.lines() {
        if let Some(rest) = line.strip_prefix("@@ ") {
            let mut it = rest.split_whitespace();
            let dst = it.next()?.to_string();
            let ct: u32 = it.next()?.parse().ok()?;
            let settled: u32 = it.next()?.parse().ok()?;
            current = Some((dst, ct, settled));
        } else if let (Some((dst, ct_mark, settled_mark)), Some(kernel)) =
            (current.clone(), parse_route(line))
        {
            answers.push(Compared { dst, ct_mark, settled_mark, kernel });
        }
    }
    Some(answers)
}

// --- the conformance check ----------------------------------------------------

#[test]
fn the_kernel_chooses_the_interface_and_table_the_oracle_predicts() {
    require_tier!(Tier::KernelRouting, probe);

    for cfg in [example(), two_upstream()] {
        let plan = plan_for(&cfg);
        let sim = Simulator::new(plan.clone());
        let Some(answers) = compare(&plan, &cfg, &sim) else {
            eprintln!("skipping: netns unavailable");
            return;
        };
        // Every question answered, not merely some. `ip route get` writes its error to stderr
        // and produces no JSON line, so a query the namespace cannot answer — a v6 probe with
        // no v6 address on the client device, say — would otherwise drop out of the comparison
        // silently and leave the loop below asserting nothing about it.
        let expected = PROBES.len() * (1 + plan.firewall.known_marks.len());
        assert_eq!(
            answers.len(),
            expected,
            "the kernel answered {} of {expected} route questions; a probe it could not answer \
             proves nothing and must not pass as agreement",
            answers.len()
        );

        for c in &answers {
            let mut flow = Flow::new(&plan.device.iface, c.dst.parse().unwrap());
            if c.ct_mark != 0 {
                flow = flow.pinned(c.ct_mark);
            }
            let d = sim.decide(&flow);

            // A kill-switch drop is a forward-hook outcome the RPDB cannot express — the
            // kernel still reports the route it *would* have used. Left to the packet test.
            if d.disposition == Disposition::Dropped {
                continue;
            }

            assert_eq!(
                c.kernel.dev,
                d.oif.clone().unwrap_or_default(),
                "{} (ct {:#x}, mark {:#x}): kernel chose {} but the oracle predicted {:?}",
                c.dst,
                c.ct_mark,
                c.settled_mark,
                c.kernel.dev,
                d.oif
            );
            // `main` is reported without a table field, so compare only when one is named.
            if let Some(t) = c.kernel.table.as_deref().and_then(|t| t.parse::<u32>().ok()) {
                assert_eq!(
                    t, d.table,
                    "{}: kernel used table {t}, oracle predicted {}",
                    c.dst, d.table
                );
            }
        }
    }
}

#[test]
fn an_unmarked_client_flow_reaches_the_default_egress() {
    // The `iif` fallthrough rule, verified against the kernel rather than assumed. Only
    // destinations the oracle leaves unmarked exercise it.
    require_tier!(Tier::KernelRouting, probe);
    let cfg = example();
    let plan = plan_for(&cfg);
    let sim = Simulator::new(plan.clone());
    let Some(answers) = compare(&plan, &cfg, &sim) else { return };

    let default_oif = plan
        .egress_for_target(&plan.default_egress)
        .expect("the default egress is in the plan")
        .oif
        .clone();
    let mut seen = false;
    for c in &answers {
        if c.settled_mark == 0 {
            seen = true;
            assert_eq!(
                c.kernel.dev, default_oif,
                "{}: an unmarked client flow must take the default egress",
                c.dst
            );
        }
    }
    assert!(seen, "at least one probe should end up unmarked");
}

#[test]
fn the_direct_mark_reaches_the_uplink_and_an_upstream_mark_does_not() {
    // The property the kill-switch relies on: only the direct mark selects the uplink, so a
    // drop rule keyed on "not the direct mark" is exactly a drop rule keyed on "leaving by the
    // uplink without permission".
    require_tier!(Tier::KernelRouting, probe);
    let cfg = two_upstream();
    let plan = plan_for(&cfg);
    let sim = Simulator::new(plan.clone());
    let Some(answers) = compare(&plan, &cfg, &sim) else { return };

    let uplink = plan.firewall.uplink.clone();
    let direct = plan.firewall.direct_mark;
    for c in &answers {
        if c.settled_mark == direct {
            assert_eq!(c.kernel.dev, uplink, "{}: the direct mark must select the uplink", c.dst);
        } else if c.settled_mark != 0 {
            assert_ne!(
                c.kernel.dev, uplink,
                "{} (mark {:#x}): an upstream mark must never select the uplink",
                c.dst, c.settled_mark
            );
        }
    }
}

// --- nftables conformance (needs the `nft` binary) ----------------------------

fn have_nft() -> bool {
    Command::new("sh")
        .args(["-c", "command -v nft >/dev/null"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Ask `nft` to check a rendered ruleset, inside a namespace.
///
/// `None` means nft could not run here at all; `Some(Err(stderr))` means it ran and rejected the
/// input. The distinction is the whole point: a run that cannot start proves nothing about the
/// ruleset and must skip, while a rejection is a real failure and must be loud.
///
/// The namespace is not optional, even though `-c` only checks. `nft` builds its cache from the
/// kernel before it looks at the input, and that needs `CAP_NET_ADMIN` — on an unprivileged
/// runner it dies with "cache initialization failed: Operation not permitted" having never
/// parsed a byte. `unshare -rn` supplies a namespace where the check is meaningful, exactly as
/// it does for the routing cases above.
fn nft_check(json: &str) -> Option<Result<(), String>> {
    use std::io::Write;
    let mut child = Command::new("unshare")
        .args(["-rn", "sh", "-c", "nft -c -j -f -"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.as_mut()?.write_all(json.as_bytes()).ok()?;
    let out = child.wait_with_output().ok()?;
    if out.status.success() {
        return Some(Ok(()));
    }
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    // Environment, not input: no namespaces available, or nft denied the kernel.
    if err.contains("Operation not permitted")
        || err.contains("unshare failed")
        || err.contains("cache initialization failed")
    {
        return None;
    }
    Some(Err(err))
}

/// What checking a ruleset needs: the `nft` binary, and a namespace it can build a cache in.
fn nft_probe() -> Result<(), Skip> {
    if !have_nft() {
        // A package, not a kernel property: an image that was supposed to carry `nft` and does
        // not is a broken pipeline rather than a machine that cannot.
        return Err(Skip::Infra("`nft` is not installed".into()));
    }
    match nft_check("{\"nftables\":[]}") {
        Some(_) => Ok(()),
        None => Err(Skip::Capability("nft cannot reach a kernel here".into())),
    }
}

#[test]
fn the_rendered_ruleset_is_accepted_by_nft() {
    // Valid JSON is not the same as a valid ruleset: a malformed set element or an unsupported
    // expression is only rejected when `nft` actually parses it.
    require_tier!(Tier::KernelRouting, nft_probe);
    for cfg in [example(), two_upstream(), direct_default()] {
        let json = vpngw::net::firewall::ruleset(&plan_for(&cfg).firewall);
        match nft_check(&json) {
            Some(Ok(())) => {}
            Some(Err(err)) => panic!("nft rejected the rendered ruleset: {err}"),
            None => panic!("nft stopped being able to run half way through the check"),
        }
    }
}
