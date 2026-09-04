//! A real network to send real packets through.
//!
//! Four namespaces joined by veth pairs: a client, the gateway, and the two places a packet can
//! end up. Each possible egress gets its own namespace so "seen at the wrong one" is directly
//! observable rather than inferred from something not happening.
//!
//! ```text
//!   client ns                gateway ns                 uplink ns / upstream ns
//!   10.8.0.2 ── wg0c ⇄ wg0 ──┐
//!   fd00:8::2                ├── eth0   ⇄ eth0u    ──  192.168.1.1     (direct path)
//!                            │                         2001:db8:1::1
//!                            └── wgvpn0 ⇄ wgvpn0u  ──  10.16.1.2       (tunnel path)
//!                                                      fd00:16::2
//! ```
//!
//! Every link is dual-stack. The plan renders a v6 set, a v6 policy rule and a v6 default route
//! per egress, and none of that had ever been executed by a kernel — only predicted by the
//! simulator — so a v6-only regression in the renderer or the marking could not fail a test.
//!
//! At this tier a veth stands in for each WireGuard link. That is a deliberate limit: the
//! question here is which interface a packet leaves by and whether the kill-switch stops it,
//! and neither depends on what encrypts it. The full WireGuard shape belongs to the next tier.
//!
//! Both receiving namespaces carry `ip route add local 0.0.0.0/0 dev lo` and its v6 twin, so a
//! socket bound to `::` receives traffic for *any* destination in either family. That is what
//! lets one listener stand in for the whole internet without inventing addresses the scenario
//! would then have to explain — and it is also what answers neighbour discovery for a
//! destination reached by a `default dev <veth>` route, since an AnyIP address is a local one.

use std::process::Command;

use anyhow::{Context, Result};
use vpngw_evidence::dataplane::ObserverKind;

use super::observer::EgressPath;
use vpngw_evidence::control::{NftCmd, NftCmdKind, NftObject, WriteOp, WriteTarget};
use vpngw_evidence::records::{ReadbackDoc, RouteRecord, RuleRecord, SelectorRecord};

use crate::net::authority::MutationAuthority;
use crate::net::plan::{Family, PolicyPlan};
use crate::net::routing::Selector;

/// The port every observer listens on and every probe is sent to.
pub const PROBE_PORT: u16 = 4444;

/// Namespace names. Prefixed so a stray namespace is obviously ours.
pub const NS_CLIENT: &str = "vpngw-e2e-client";
pub const NS_GW: &str = "vpngw-e2e-gw";
pub const NS_UPLINK: &str = "vpngw-e2e-uplink";
pub const NS_UPSTREAM: &str = "vpngw-e2e-upstream";

pub const CLIENT_IP: &str = "10.8.0.2";
pub const GATEWAY_IP: &str = "10.8.0.1";

/// The same topology in the other family. Every link is dual-stack because the policy is: the
/// plan renders v6 sets, v6 rules and a v6 default route per upstream, and until a v6 packet
/// crossed this gateway none of that had been executed by a kernel — only predicted by the
/// simulator.
pub const CLIENT_IP6: &str = "fd00:8::2";
pub const GATEWAY_IP6: &str = "fd00:8::1";

/// The observation table, kept separate from the daemon's own so it can never be mistaken for
/// part of the policy under test.
pub const OBSERVE_TABLE: &str = "vpngw_test";

/// Run a shell script, returning its output.
pub fn sh(script: &str) -> Result<String> {
    let out = Command::new("sh")
        .arg("-c")
        .arg(script)
        .output()
        .with_context(|| format!("running: {script}"))?;
    if !out.status.success() {
        anyhow::bail!(
            "command failed ({}): {script}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Whether this environment can build the topology at all.
///
/// Reported into the bundle rather than silently skipped: a run that could not create a
/// namespace proves much less than one that could, and that has to be visible.
pub fn capabilities() -> (bool, bool, bool) {
    let root = sh("id -u").map(|s| s.trim() == "0").unwrap_or(false);
    let nft = sh("command -v nft >/dev/null 2>&1").is_ok();
    let netns = sh(&format!(
        "ip netns add {NS_GW}-probe >/dev/null 2>&1 && ip netns del {NS_GW}-probe >/dev/null 2>&1"
    ))
    .is_ok();
    (root, netns, nft)
}

/// One managed target's attachment, and where its traffic can be watched.
///
/// The target name is the *policy identity*; the interface is the attachment. Keeping both here
/// is what lets an observation say "seen answering to `target_b`, on `wgt_b`" rather than
/// reporting an interface name as though it were a policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    /// The upstream `name`, as `EgressTarget::Upstream` spells it.
    pub target: String,
    /// The gateway-side interface.
    pub iface: String,
    /// The namespace a packet leaving through it arrives in.
    pub netns: String,
}

/// A link `main` may route out of that is not the physical uplink and not a tunnel.
///
/// A LAN bridge, a VLAN, a second WAN, a management interface. `Direct` egress is `table main`,
/// which the daemon does not own, so these are the paths a direct-authorized packet may
/// legitimately take — and, if the kill-switch were scoped by naming the uplink, the paths an
/// unauthorized one could escape by. Watching them is the only way to tell those apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemLink {
    pub iface: String,
    pub netns: String,
}

/// A built environment.
///
/// `tunnels` replaced a single `tunnel: String`. With one target the two are the same thing;
/// with three, a single name means the observer can watch exactly one of them and every packet
/// leaving by the other two is unobserved — which grades as `Inconclusive`, not as the leak it
/// might be.
pub struct Topology {
    pub wg: String,
    pub uplink: String,
    /// The namespace the uplink veth's far end lives in.
    pub uplink_netns: String,
    pub tunnels: Vec<Tunnel>,
    pub system_links: Vec<SystemLink>,
    pub dns_port: u16,
}

impl Topology {
    /// The observation view of a laboratory.
    ///
    /// The lab is the authority on where a packet leaving by each attachment ends up, so this is
    /// the only place the two are joined. Deriving it from the plan instead would have to guess
    /// the provider namespace, and guessing wrong means a packet arriving at a listener nobody
    /// is polling — reported as unobserved, graded `Inconclusive`, and indistinguishable from
    /// the kill-switch working.
    pub fn from_lab(spec: &crate::verify::harness::lab::LabSpec, dns_port: u16) -> Topology {
        Topology {
            wg: spec.wg.clone(),
            uplink: spec.uplink.clone(),
            uplink_netns: spec.uplink_ns.clone(),
            tunnels: spec
                .targets
                .iter()
                .map(|t| Tunnel {
                    target: t.name.clone(),
                    iface: t.iface.clone(),
                    netns: t.netns.clone(),
                })
                .collect(),
            system_links: spec
                .lan
                .iter()
                .map(|l| SystemLink { iface: l.bridge.clone(), netns: l.netns.clone() })
                .collect(),
            dns_port,
        }
    }

    /// Remove anything left over from a previous run.
    pub fn teardown() {
        let _ = sh(&format!(
            "for ns in {NS_CLIENT} {NS_GW} {NS_UPLINK} {NS_UPSTREAM}; do \
               ip netns del $ns 2>/dev/null; done; true"
        ));
    }

    /// Build the namespaces and program the gateway with the plan's own routing and firewall.
    ///
    /// Everything here is recorded under harness authority. The harness is not pretending to be
    /// the controller: at this tier there is no controller, and the point is to test the data
    /// plane the plan describes, not the loop that installs it.
    pub fn build(auth: &MutationAuthority, plan: &PolicyPlan) -> Result<Topology> {
        Self::teardown();
        let wg = plan.device.iface.clone();
        let uplink = plan.firewall.uplink.clone();
        let tunnel = plan.upstreams[0].iface.clone();
        let dns_port = plan.firewall.dns_port;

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
        s.push_str(&format!(
            "ip -n {NS_CLIENT} addr add {CLIENT_IP6}/64 dev {wg}c nodad\n"
        ));
        s.push_str(&format!("ip -n {NS_CLIENT} link set {wg}c up\n"));
        s.push_str(&format!("ip -n {NS_GW} addr add {GATEWAY_IP}/24 dev {wg}\n"));
        s.push_str(&format!("ip -n {NS_GW} addr add {GATEWAY_IP6}/64 dev {wg} nodad\n"));
        s.push_str(&format!("ip -n {NS_GW} link set {wg} up\n"));
        s.push_str(&format!("ip -n {NS_CLIENT} route add default via {GATEWAY_IP} dev {wg}c\n"));
        s.push_str(&format!(
            "ip -6 -n {NS_CLIENT} route add default via {GATEWAY_IP6} dev {wg}c\n"
        ));

        // gateway ⇄ uplink (the direct path)
        s.push_str(&format!("ip link add {uplink} type veth peer name {uplink}u\n"));
        s.push_str(&format!("ip link set {uplink} netns {NS_GW}\n"));
        s.push_str(&format!("ip link set {uplink}u netns {NS_UPLINK}\n"));
        s.push_str(&format!("ip -n {NS_GW} addr add 192.168.1.50/24 dev {uplink}\n"));
        s.push_str(&format!(
            "ip -n {NS_GW} addr add 2001:db8:1::50/64 dev {uplink} nodad\n"
        ));
        s.push_str(&format!("ip -n {NS_GW} link set {uplink} up\n"));
        s.push_str(&format!("ip -n {NS_UPLINK} addr add 192.168.1.1/24 dev {uplink}u\n"));
        s.push_str(&format!(
            "ip -n {NS_UPLINK} addr add 2001:db8:1::1/64 dev {uplink}u nodad\n"
        ));
        s.push_str(&format!("ip -n {NS_UPLINK} link set {uplink}u up\n"));
        s.push_str(&format!("ip -n {NS_GW} route add default via 192.168.1.1 dev {uplink}\n"));
        s.push_str(&format!(
            "ip -6 -n {NS_GW} route add default via 2001:db8:1::1 dev {uplink}\n"
        ));

        // gateway ⇄ upstream (the tunnel path)
        s.push_str(&format!("ip link add {tunnel} type veth peer name {tunnel}u\n"));
        s.push_str(&format!("ip link set {tunnel} netns {NS_GW}\n"));
        s.push_str(&format!("ip link set {tunnel}u netns {NS_UPSTREAM}\n"));
        s.push_str(&format!("ip -n {NS_GW} addr add 10.16.1.1/24 dev {tunnel}\n"));
        s.push_str(&format!("ip -n {NS_GW} addr add fd00:16::1/64 dev {tunnel} nodad\n"));
        s.push_str(&format!("ip -n {NS_GW} link set {tunnel} up\n"));
        s.push_str(&format!("ip -n {NS_UPSTREAM} addr add 10.16.1.2/24 dev {tunnel}u\n"));
        s.push_str(&format!(
            "ip -n {NS_UPSTREAM} addr add fd00:16::2/64 dev {tunnel}u nodad\n"
        ));
        s.push_str(&format!("ip -n {NS_UPSTREAM} link set {tunnel}u up\n"));

        // Any destination is deliverable to a socket bound to 0.0.0.0, so one listener per
        // namespace stands in for everything reachable that way.
        for ns in [NS_UPLINK, NS_UPSTREAM] {
            s.push_str(&format!("ip -n {ns} route add local 0.0.0.0/0 dev lo\n"));
            s.push_str(&format!("ip -6 -n {ns} route add local ::/0 dev lo\n"));
            // The listener binds `::` and expects both families on it. Left at 1, the v6
            // socket would take only v6 and every v4 probe would go unobserved — which reads
            // as a drop, which is the one conclusion this harness is not allowed to reach by
            // accident.
            s.push_str(&format!(
                "ip netns exec {ns} sysctl -qw net.ipv6.bindv6only=0\n"
            ));
        }

        // Forwarding on, reverse-path filtering off: the split routing is deliberately
        // asymmetric, exactly as the compose `sysctls:` block configures in production.
        s.push_str(&format!("ip netns exec {NS_GW} sysctl -qw net.ipv4.ip_forward=1\n"));
        s.push_str(&format!("ip netns exec {NS_GW} sysctl -qw net.ipv4.conf.all.rp_filter=0\n"));
        s.push_str(&format!(
            "ip netns exec {NS_GW} sysctl -qw net.ipv4.conf.default.rp_filter=0\n"
        ));
        s.push_str(&format!(
            "ip netns exec {NS_GW} sysctl -qw net.ipv6.conf.all.forwarding=1\n"
        ));
        sh(&s)?;

        // E1's "tunnel" is a veth stand-in rather than WireGuard, and there is one of it; the
        // target name comes from the plan so the observer still answers to a policy identity.
        let topo = Topology {
            wg,
            uplink,
            uplink_netns: NS_UPLINK.to_string(),
            tunnels: plan
                .upstreams
                .first()
                .map(|u| Tunnel {
                    target: u.name.clone(),
                    iface: tunnel.clone(),
                    netns: NS_UPSTREAM.to_string(),
                })
                .into_iter()
                .collect(),
            system_links: Vec::new(),
            dns_port,
        };
        topo.install_routing(auth, plan)?;
        topo.install_firewall(auth, plan)?;
        topo.install_observers(auth, &topo.egress_paths())?;
        Ok(topo)
    }

    /// The plan's own default routes and policy rules.
    pub fn install_routing(&self, auth: &MutationAuthority, plan: &PolicyPlan) -> Result<()> {
        let mut s = String::from("set -e\n");
        for r in &plan.routing.routes {
            auth.record(WriteOp::RouteAdd, WriteTarget::Route(r.record()))?;
            let ip = match r.family {
                Family::V4 => "ip",
                Family::V6 => "ip -6",
            };
            s.push_str(&format!(
                "{ip} -n {NS_GW} route add default dev {} table {}\n",
                r.oif, r.table
            ));
        }
        for r in &plan.routing.rules {
            auth.record(WriteOp::RuleAdd, WriteTarget::Rule(r.record()))?;
            let sel = match &r.selector {
                Selector::FwMark(m) => format!("fwmark {m}"),
                Selector::Iif(i) => format!("iif {i}"),
            };
            // One rule, two commands: `PolicyRule` has no family because the selector and the
            // table are identical in both, and the daemon installs each rule twice for the
            // same reason. A v6 packet with no v6 rule would fall through to `main` and leave
            // by the uplink — the exact failure this tier exists to catch.
            for ip in ["ip", "ip -6"] {
                s.push_str(&format!(
                    "{ip} -n {NS_GW} rule add {sel} table {} priority {}\n",
                    r.table, r.priority
                ));
            }
        }
        sh(&s)?;
        Ok(())
    }

    /// The plan's own rendered nftables ruleset — the real one, not a paraphrase.
    pub fn install_firewall(&self, auth: &MutationAuthority, plan: &PolicyPlan) -> Result<()> {
        auth.record(
            WriteOp::NftApply {
                cmds: vec![NftCmd {
                    cmd: NftCmdKind::Add,
                    object: NftObject::Table,
                    name: "vpngw".into(),
                }],
            },
            WriteTarget::NftTable { name: "vpngw".into() },
        )?;
        let json = crate::net::firewall::ruleset(&plan.firewall);
        let path = std::env::temp_dir().join("vpngw-e2e-ruleset.json");
        std::fs::write(&path, &json).context("writing the rendered ruleset")?;
        sh(&format!("ip netns exec {NS_GW} nft -j -f {}", path.display()))?;
        Ok(())
    }

    /// Counters straddling the kill-switch, so a drop can be *proved* rather than inferred.
    ///
    /// The kill-switch sits in the forward hook at filter priority. A counter just before it and
    /// another just after turn "the packet never arrived" into "the packet entered the forward
    /// hook and did not leave it" — which is the difference between an inconclusive run and a
    /// verified one.
    pub fn install_observers(
        &self,
        auth: &MutationAuthority,
        paths: &[EgressPath],
    ) -> Result<()> {
        auth.record(
            WriteOp::NftApply {
                cmds: vec![NftCmd {
                    cmd: NftCmdKind::Add,
                    object: NftObject::Table,
                    name: OBSERVE_TABLE.into(),
                }],
            },
            WriteTarget::NftTable { name: OBSERVE_TABLE.into() },
        )?;
        let (wg, port) = (&self.wg, self.dns_port);

        // One counter pair per watched path, both halves gated identically so that `pre` and
        // `post` for a path can only ever be compared against each other.
        let mut pre_rules = String::new();
        let mut post_rules = String::new();
        let mut decls = String::new();
        for p in paths {
            let (oif, slug) = (&p.oif, &p.slug);
            pre_rules.push_str(&format!(
                "    iifname \"{wg}\" oifname \"{oif}\" counter name \"{slug}_pre\"\n"
            ));
            post_rules.push_str(&format!(
                "    iifname \"{wg}\" oifname \"{oif}\" counter name \"{slug}_post\"\n"
            ));
            decls.push_str(&format!("  counter {slug}_pre {{ }}\n  counter {slug}_post {{ }}\n"));
        }

        let script = format!(
            r#"
table inet {OBSERVE_TABLE} {{
  chain forge {{
    type filter hook prerouting priority -160; policy accept;
  }}
  chain fwd_pre {{
    type filter hook forward priority -10; policy accept;
{pre_rules}  }}
  chain fwd_post {{
    type filter hook forward priority 10; policy accept;
{post_rules}  }}
  chain input {{
    type filter hook input priority 10; policy accept;
    iifname "{wg}" udp dport {port} counter name "to_resolver"
  }}
{decls}  counter to_resolver {{ }}
}}
"#
        );
        let path =
            std::env::temp_dir().join(format!("vpngw-e2e-observe-{}.nft", std::process::id()));
        std::fs::write(&path, script).context("writing the observation table")?;
        sh(&format!("ip netns exec {NS_GW} nft -f {}", path.display()))?;
        Ok(())
    }

    /// The paths this topology can watch.
    ///
    /// One per egress the environment actually has, which is not quite the same as one per
    /// egress the *plan* has: the plan is the authority on policy identity, the topology on
    /// where a packet taking that identity ends up. Deriving the namespace from the plan was
    /// possible only while every tunnel shared one provider namespace.
    ///
    /// `DirectUplink` is the canonical Direct path; each system link adds a `DirectSystem` path
    /// answering to the same policy identity by a different attachment. That distinction is what
    /// separates a correct LAN delivery from an escape onto the open internet — both are
    /// `TargetClass::Direct`, and only one of them is `is_physical_uplink`.
    pub fn egress_paths(&self) -> Vec<EgressPath> {
        let mut paths = vec![EgressPath {
            oif: self.uplink.clone(),
            observer: ObserverKind::DirectUplink,
            slug: "uplink".into(),
            netns: self.uplink_netns.clone(),
        }];
        for (i, t) in self.tunnels.iter().enumerate() {
            paths.push(EgressPath {
                oif: t.iface.clone(),
                observer: ObserverKind::Upstream { name: t.target.clone() },
                slug: format!("tunnel{i}"),
                netns: t.netns.clone(),
            });
        }
        for (i, l) in self.system_links.iter().enumerate() {
            paths.push(EgressPath {
                oif: l.iface.clone(),
                observer: ObserverKind::DirectSystem { link: l.iface.clone() },
                // Not the interface name: a counter name is an nft identifier, and `br-local`
                // is not one. The index is stable because the topology's link list is.
                slug: format!("system{i}"),
                netns: l.netns.clone(),
            });
        }
        paths
    }

    /// Stamp a conntrack mark on one client flow, before the daemon's own steering runs.
    ///
    /// The `forge` chain sits at prerouting priority -160; the daemon's `premark` is at -150. So
    /// a packet reaches the policy already carrying this mark, exactly as an established flow
    /// pinned by a previous generation would — which is the only way to put the *observational*
    /// half of `INV-STALE-MARK` in front of a real kernel. Without it the invariant can only be
    /// checked against hand-built evidence, and a check that has never seen a packet is a
    /// statement about a data structure.
    ///
    /// In its own table, never in `inet vpngw`: this is the scenario speaking, and the daemon's
    /// table must stay exactly what the plan rendered.
    pub fn forge_ct_mark(&self, auth: &MutationAuthority, sport: u16, mark: u32) -> Result<()> {
        auth.record(
            WriteOp::NftApply {
                cmds: vec![NftCmd {
                    cmd: NftCmdKind::Add,
                    object: NftObject::Chain,
                    name: "forge".into(),
                }],
            },
            WriteTarget::NftTable { name: OBSERVE_TABLE.into() },
        )?;
        let wg = &self.wg;
        sh(&format!(
            "ip netns exec {NS_GW} nft add rule inet {OBSERVE_TABLE} forge \
             iifname \"{wg}\" udp sport {sport} ct mark set {mark}"
        ))?;
        Ok(())
    }

    /// Publish a resolver-learned steering decision into the daemon's own dynamic set.
    ///
    /// The real mechanism, not a paraphrase: this is the write the resolver makes when a steered
    /// domain resolves. Using it rather than editing a static set matters for what the run
    /// proves — dynamic set *contents* are resolver state, deliberately outside the managed-state
    /// projection, so a policy change arriving mid-flow does not also register as somebody
    /// tampering with the kernel.
    pub fn steer_dynamic(
        &self,
        auth: &MutationAuthority,
        set: &str,
        addr: std::net::IpAddr,
    ) -> Result<()> {
        auth.record(
            WriteOp::NftApply {
                cmds: vec![NftCmd {
                    cmd: NftCmdKind::Add,
                    object: NftObject::Set,
                    name: set.to_string(),
                }],
            },
            WriteTarget::NftSetElements {
                table: "vpngw".into(),
                set: set.to_string(),
                count: 1,
            },
        )?;
        sh(&format!(
            "ip netns exec {NS_GW} nft add element inet vpngw {set} {{ {addr} timeout 60s }}"
        ))?;
        Ok(())
    }

    /// Withdraw a resolver-learned steering, as an expiring element does.
    ///
    /// The other half of the pin: once this is gone, nothing in the policy says that address is
    /// direct any more, and an established flow keeps going there only because its conntrack
    /// mark was saved and is still trusted. A fresh flow to the same address would be
    /// re-classified, which is the behaviour being distinguished.
    pub fn unsteer_dynamic(
        &self,
        auth: &MutationAuthority,
        set: &str,
        addr: std::net::IpAddr,
    ) -> Result<()> {
        auth.record(
            WriteOp::NftApply {
                cmds: vec![NftCmd {
                    cmd: NftCmdKind::Delete,
                    object: NftObject::Set,
                    name: set.to_string(),
                }],
            },
            WriteTarget::NftSetElements {
                table: "vpngw".into(),
                set: set.to_string(),
                count: 1,
            },
        )?;
        sh(&format!(
            "ip netns exec {NS_GW} nft delete element inet vpngw {set} {{ {addr} }} \
             2>/dev/null || true"
        ))?;
        Ok(())
    }

    /// An independent read of the gateway's routing state.
    ///
    /// Taken straight from `ip`, never through the controller's observation path, so a snapshot
    /// that misdescribes the kernel can be caught.
    pub fn readback(&self) -> Result<ReadbackDoc> {
        // Both families, and only what is in both — the same meaning the controller's own
        // observation gives the word "installed". Asked in one family, this reader would call a
        // half-removed pair present or absent depending on which half survived, and would
        // disagree with a correct snapshot for a reason that has nothing to do with fidelity.
        let mut rules: Vec<RuleRecord> = Vec::new();
        for flag in ["-4", "-6"] {
            let json = sh(&format!("ip -n {NS_GW} {flag} -j rule show"))?;
            let seen = parse_rules(&json);
            if flag == "-4" {
                rules = seen;
            } else {
                rules.retain(|r| seen.contains(r));
            }
        }
        // Asked per family, because the answer differs by family and `ip -j route` does not say
        // which one a route belongs to. Reading both through one command and calling the result
        // v4 is how this reader spent its whole life disagreeing with the controller about
        // every v6 default route — invisible at the tier where only v4 routes are installed,
        // and a false `INV-SNAPSHOT-FIDELITY` violation the moment a real controller created
        // both.
        let mut routes = Vec::new();
        for (flag, family) in [("-4", Family::V4), ("-6", Family::V6)] {
            let json = sh(&format!("ip -n {NS_GW} {flag} -j route show table all"))?;
            routes.extend(parse_routes(&json, family));
        }
        Ok(ReadbackDoc { rules, routes })
    }
}

/// Parse `ip -j rule show` into the evidence vocabulary.
fn parse_rules(json: &str) -> Vec<RuleRecord> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return Vec::new() };
    let Some(items) = v.as_array() else { return Vec::new() };
    let mut out = Vec::new();
    for item in items {
        let priority = item.get("priority").and_then(|p| p.as_u64()).unwrap_or(0) as u32;
        let Some(table) = item.get("table").and_then(table_id) else { continue };
        let selector = if let Some(m) = item.get("fwmark").and_then(mark_value) {
            SelectorRecord::FwMark { mark: m }
        } else if let Some(i) = item.get("iif").and_then(|i| i.as_str()) {
            SelectorRecord::Iif { iface: i.to_string() }
        } else {
            continue;
        };
        out.push(RuleRecord { selector, table, priority });
    }
    out
}

/// `ip` renders a mark as a hex string, sometimes with a mask.
fn mark_value(v: &serde_json::Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        return Some(n as u32);
    }
    let s = v.as_str()?;
    let s = s.split('/').next().unwrap_or(s);
    let s = s.strip_prefix("0x").unwrap_or(s);
    u32::from_str_radix(s, 16).ok()
}

/// `ip` renders a table as a number, or as a name for the well-known ones.
fn table_id(v: &serde_json::Value) -> Option<u32> {
    if let Some(n) = v.as_u64() {
        return Some(n as u32);
    }
    match v.as_str()? {
        "main" => Some(crate::config::TABLE_MAIN),
        "local" => Some(255),
        "default" => Some(253),
        other => other.parse().ok(),
    }
}

fn parse_routes(json: &str, family: Family) -> Vec<RouteRecord> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return Vec::new() };
    let Some(items) = v.as_array() else { return Vec::new() };
    let mut out = Vec::new();
    for item in items {
        if item.get("dst").and_then(|d| d.as_str()) != Some("default") {
            continue;
        }
        let Some(oif) = item.get("dev").and_then(|d| d.as_str()) else { continue };
        let Some(table) = item.get("table").and_then(table_id) else { continue };
        // Only the default route's own interface matters here; a `via` gateway is the host's
        // business, not the plan's.
        out.push(RouteRecord {
            table,
            oif: oif.to_string(),
            family: match family {
                Family::V4 => vpngw_evidence::records::Family::V4,
                Family::V6 => vpngw_evidence::records::Family::V6,
            },
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_read_back_in_the_evidence_vocabulary() {
        let json = r#"[
          {"priority":100,"fwmark":"0x10000001","table":"main"},
          {"priority":200,"iif":"wg0","table":536870913},
          {"priority":0,"src":"all","table":"local"}
        ]"#;
        let got = parse_rules(json);
        assert_eq!(
            got,
            vec![
                RuleRecord {
                    selector: SelectorRecord::FwMark { mark: 0x1000_0001 },
                    table: 254,
                    priority: 100
                },
                RuleRecord {
                    selector: SelectorRecord::Iif { iface: "wg0".into() },
                    table: 536_870_913,
                    priority: 200
                },
            ],
            "a rule with neither of our selectors is not ours to describe"
        );
    }

    #[test]
    fn only_default_routes_are_read_back() {
        let json = r#"[
          {"dst":"default","dev":"wgvpn0","table":536870913},
          {"dst":"10.8.0.0/24","dev":"wg0","table":"main"},
          {"dst":"default","gateway":"192.168.1.1","dev":"eth0","table":"main"}
        ]"#;
        let got = parse_routes(json, Family::V4);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].oif, "wgvpn0");
        assert_eq!(got[1].table, 254);
    }

    /// The family comes from which question was asked, not from the answer.
    ///
    /// `ip -j route` does not label a route with its family, so reading both families through
    /// one command and tagging the result leaves every v6 route mislabelled — which reads as
    /// the controller claiming a route the kernel does not have, on every run where one exists.
    #[test]
    fn a_route_is_tagged_with_the_family_it_was_asked_for() {
        let json = r#"[{"dst":"default","dev":"wgvpn0","table":536870913}]"#;
        assert_eq!(parse_routes(json, Family::V4)[0].family, vpngw_evidence::records::Family::V4);
        assert_eq!(parse_routes(json, Family::V6)[0].family, vpngw_evidence::records::Family::V6);
    }

    #[test]
    fn a_malformed_readback_is_empty_rather_than_a_panic() {
        assert!(parse_rules("not json").is_empty());
        assert!(parse_routes("{}", Family::V4).is_empty());
        assert!(parse_rules("[{}]").is_empty());
    }
}
