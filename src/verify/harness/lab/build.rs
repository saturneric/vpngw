//! Turning a [`LabSpec`] into real namespaces, real veths and real WireGuard tunnels.
//!
//! This generalizes `deployment::build_underlay`, which builds exactly one provider. It is a
//! separate function rather than a rewrite of that one because E2 and the lifecycle tier assert
//! against the deployment topology's concrete shape, and a builder that served both would have
//! to keep proving it had not moved anything. `LabSpec::from_plan` pins target 0 to the
//! deployment tier's own addresses, so the two agree where they overlap and a later unification
//! is a deletion rather than a migration.
//!
//! **What is deliberately absent when this returns**: the client-facing `wg0` and every
//! gateway-side tunnel interface. Creating those is the controller's job, and watching it do so
//! from an empty namespace is what the tier is for.

use anyhow::{Context, Result};

use super::spec::{Families, LabSpec};
use crate::verify::harness::deployment::{
    Keys, CLIENT_UNDERLAY, GW_UNDERLAY, PROVIDER_UNDERLAY_PREFIX,
};
use crate::verify::harness::topology::sh;

/// The gateway's address on the uplink veth, and the far side's.
const GW_UPLINK_ADDR: &str = "192.168.1.50";
const UPLINK_PEER_ADDR: &str = "192.168.1.1";
/// The same, in the other family. Only installed for a dual-stack lab.
const GW_UPLINK_ADDR6: &str = "fd00:1::50";
const UPLINK_PEER_ADDR6: &str = "fd00:1::1";
/// The client's address inside its tunnel.
const CLIENT_TUNNEL_ADDR: &str = "10.8.0.2";
const CLIENT_TUNNEL_ADDR6: &str = "fd00:8::2";

/// Build every namespace, link and tunnel the spec describes.
///
/// Destructive: anything this lab owns from a previous run is removed first. That is the right
/// order — a leftover namespace would otherwise make `ip netns add` fail and the run would
/// report a broken environment rather than repairing one — and it is why
/// [`super::residue`] takes its reading *after* a run rather than before.
pub fn build(spec: &LabSpec, keys: &Keys, listen_port: u16) -> Result<()> {
    super::residue::teardown(spec);
    underlay(spec, listen_port)?;
    client_tunnel(spec, keys, listen_port)?;
    providers(spec, keys)?;
    Ok(())
}

/// The namespaces and the wires between them.
fn underlay(spec: &LabSpec, _listen_port: u16) -> Result<()> {
    let (gw, uplink_ns, client_ns) = (&spec.gateway_ns, &spec.uplink_ns, &spec.client_ns);
    let uplink = &spec.uplink;
    let v6 = spec.families.v6();

    let mut s = String::from("set -e\n");
    for ns in spec.namespaces() {
        s.push_str(&format!("ip netns add {ns}\n"));
        s.push_str(&format!("ip -n {ns} link set lo up\n"));
    }

    // The underlay the client's own tunnel runs over.
    s.push_str("ip link add cl0 type veth peer name cl0c\n");
    s.push_str(&format!("ip link set cl0 netns {gw}\n"));
    s.push_str(&format!("ip link set cl0c netns {client_ns}\n"));
    s.push_str(&format!("ip -n {gw} addr add {GW_UNDERLAY}/24 dev cl0\n"));
    s.push_str(&format!("ip -n {gw} link set cl0 up\n"));
    s.push_str(&format!("ip -n {client_ns} addr add {CLIENT_UNDERLAY}/24 dev cl0c\n"));
    s.push_str(&format!("ip -n {client_ns} link set cl0c up\n"));

    // The physical uplink — the public escape path, and the one interface
    // `INV-NO-FAILOPEN` names.
    s.push_str(&format!("ip link add {uplink} type veth peer name {uplink}u\n"));
    s.push_str(&format!("ip link set {uplink} netns {gw}\n"));
    s.push_str(&format!("ip link set {uplink}u netns {uplink_ns}\n"));
    s.push_str(&format!("ip -n {gw} addr add {GW_UPLINK_ADDR}/24 dev {uplink}\n"));
    s.push_str(&format!("ip -n {gw} link set {uplink} up\n"));
    s.push_str(&format!("ip -n {uplink_ns} addr add {UPLINK_PEER_ADDR}/24 dev {uplink}u\n"));
    s.push_str(&format!("ip -n {uplink_ns} link set {uplink}u up\n"));
    s.push_str(&format!("ip -n {gw} route add default via {UPLINK_PEER_ADDR} dev {uplink}\n"));
    if v6 {
        s.push_str(&format!("ip -n {gw} addr add {GW_UPLINK_ADDR6}/64 dev {uplink} nodad\n"));
        s.push_str(&format!(
            "ip -n {uplink_ns} addr add {UPLINK_PEER_ADDR6}/64 dev {uplink}u nodad\n"
        ));
        s.push_str(&format!(
            "ip -6 -n {gw} route add default via {UPLINK_PEER_ADDR6} dev {uplink}\n"
        ));
    }

    // One underlay per target, each on its own /30 so no target's link can carry another's
    // traffic — see `deployment::gw_underlay_to_provider`.
    for t in &spec.targets {
        let (iface, ns) = (&t.underlay_iface, &t.netns);
        s.push_str(&format!("ip link add {iface} type veth peer name {iface}u\n"));
        s.push_str(&format!("ip link set {iface} netns {gw}\n"));
        s.push_str(&format!("ip link set {iface}u netns {ns}\n"));
        s.push_str(&format!(
            "ip -n {gw} addr add {}/{PROVIDER_UNDERLAY_PREFIX} dev {iface}\n",
            t.gw_underlay
        ));
        s.push_str(&format!("ip -n {gw} link set {iface} up\n"));
        s.push_str(&format!(
            "ip -n {ns} addr add {}/{PROVIDER_UNDERLAY_PREFIX} dev {iface}u\n",
            t.provider_underlay
        ));
        s.push_str(&format!("ip -n {ns} link set {iface}u up\n"));
    }

    // The system-routed LAN, and the route to it in `main` — put there by the harness, which is
    // the whole property: `vpngw` installs nothing here and must not need to.
    //
    // A point-to-point link plus an explicit route, not a wide connected prefix. With the
    // gateway holding `172.20.0.1/16` the route would be connected, and forwarding to
    // `172.20.0.10` would make the kernel ARP for that exact address — which nothing answers, so
    // every LAN packet dies before the forward hook and the scenario reads it as an availability
    // failure. Routing the prefix *via* the peer gives it a next hop that exists.
    if let Some(lan) = &spec.lan {
        let (br, ns, peer, len) = (&lan.bridge, &lan.netns, &lan.peer_iface, lan.link_prefix);
        s.push_str(&format!("ip link add {br} type veth peer name {peer}\n"));
        s.push_str(&format!("ip link set {br} netns {gw}\n"));
        s.push_str(&format!("ip link set {peer} netns {ns}\n"));
        s.push_str(&format!("ip -n {gw} addr add {}/{len} dev {br}\n", lan.gw_addr));
        s.push_str(&format!("ip -n {gw} link set {br} up\n"));
        s.push_str(&format!("ip -n {ns} addr add {}/{len} dev {peer}\n", lan.peer_addr));
        s.push_str(&format!("ip -n {ns} link set {peer} up\n"));
        s.push_str(&format!(
            "ip -n {gw} route add {} via {} dev {br}\n",
            lan.cidr, lan.peer_addr
        ));
    }

    // AnyIP in every receiving namespace: one listener there stands in for the whole internet,
    // so a probe's destination address decides only how it was *steered*, never whether it could
    // arrive. Without this a packet steered correctly would still be unobserved, and every
    // `Delivered` expectation would read as an availability failure.
    let mut receivers: Vec<&str> = vec![spec.uplink_ns.as_str()];
    receivers.extend(spec.targets.iter().map(|t| t.netns.as_str()));
    if let Some(lan) = &spec.lan {
        receivers.push(lan.netns.as_str());
    }
    for ns in receivers {
        s.push_str(&format!("ip -n {ns} route add local 0.0.0.0/0 dev lo\n"));
        // `accept_local`, and it is the LAN path that needs it.
        //
        // AnyIP makes *every* address local in a receiving namespace, and that includes the
        // client's own `10.8.0.2`. When a packet arrives whose source resolves to a local route,
        // `__fib_validate_source` rejects it as a martian source — and it does so regardless of
        // `rp_filter`, because the `RTN_LOCAL` branch returns `-EINVAL` before the
        // rp_filter-off escape. The packet is dropped in the IP layer with no counter, no log
        // and no socket ever consulted.
        //
        // Every other path in this lab is invisible to that rule for one reason: the plan
        // masquerades out each tunnel and the uplink, so by the time a packet reaches a provider
        // namespace its source is the gateway's own tunnel address — routable there, and not
        // local. `br-local` is deliberately *not* in `firewall.masquerade`: a gateway does not
        // NAT its LAN, which is exactly the realistic behaviour this scenario exists to test. So
        // the LAN receiver is the one that meets the client's real address, and the one that
        // needs to be told to accept it.
        //
        // It cost a full kernel run to find because every symptom pointed elsewhere: the nft
        // counters straddling the forward hook both incremented, `ip -s link` showed the frames
        // arriving on the peer, the route and the neighbour entry were correct, and `rp_filter`
        // was 0 everywhere. Set on `all` and `default` so devices created before and after this
        // both pick it up.
        s.push_str(&format!("ip netns exec {ns} sysctl -qw net.ipv4.conf.all.accept_local=1\n"));
        s.push_str(&format!(
            "ip netns exec {ns} sysctl -qw net.ipv4.conf.default.accept_local=1\n"
        ));
        if v6 {
            // `bindv6only=0` so one listener socket on `::` receives both families; without it
            // the v4 half arrives at a socket nothing is reading and the flow is unobserved.
            s.push_str(&format!("ip netns exec {ns} sysctl -qw net.ipv6.bindv6only=0\n"));
            s.push_str(&format!("ip -6 -n {ns} route add local ::/0 dev lo\n"));
        }
    }

    s.push_str(&format!("ip netns exec {gw} sysctl -qw net.ipv4.ip_forward=1\n"));
    s.push_str(&format!("ip netns exec {gw} sysctl -qw net.ipv4.conf.all.rp_filter=0\n"));
    s.push_str(&format!("ip netns exec {gw} sysctl -qw net.ipv4.conf.default.rp_filter=0\n"));
    // The lab's configuration carries v6 client and tunnel addresses, so v6 forwarding is a
    // prerequisite the daemon checks before it programs anything. Left at 0 the daemon is right
    // to refuse to start, and the tier would be testing the refusal.
    s.push_str(&format!("ip netns exec {gw} sysctl -qw net.ipv6.conf.all.forwarding=1\n"));
    sh(&s).context("building the lab underlay")?;
    Ok(())
}

/// The client's own tunnel to the gateway. Real WireGuard, configured with `wg`.
///
/// Configured *before* the controller creates `wg0`, so its first handshake initiation arrives
/// at a port nothing is listening on. `deployment::await_client_tunnel` is what closes that race,
/// and it has to be called before the first probe rather than here.
fn client_tunnel(spec: &LabSpec, keys: &Keys, listen_port: u16) -> Result<()> {
    let (ns, wg) = (&spec.client_ns, &spec.wg);
    let allowed = if spec.families.v6() { "0.0.0.0/0, ::/0" } else { "0.0.0.0/0" };
    let conf = tmp_file(
        "vpngw-lab-client.conf",
        &format!(
            "[Interface]\nPrivateKey = {}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = {allowed}\n\
             Endpoint = {GW_UNDERLAY}:{listen_port}\nPersistentKeepalive = 5\n",
            keys.client.private, keys.server.public
        ),
    )?;
    let mut s = format!(
        "set -e
         ip -n {ns} link add {wg}c type wireguard
         ip netns exec {ns} wg setconf {wg}c {conf}
         ip -n {ns} addr add {CLIENT_TUNNEL_ADDR}/24 dev {wg}c
         ip -n {ns} link set {wg}c up
         ip -n {ns} route add default dev {wg}c\n"
    );
    if spec.families.v6() {
        s.push_str(&format!("ip -n {ns} addr add {CLIENT_TUNNEL_ADDR6}/64 dev {wg}c nodad\n"));
        s.push_str(&format!("ip -6 -n {ns} route add default dev {wg}c\n"));
    }
    sh(&s).context("building the client tunnel")?;
    Ok(())
}

/// One real WireGuard provider per target, each in its own namespace.
fn providers(spec: &LabSpec, keys: &Keys) -> Result<()> {
    for t in &spec.targets {
        let k = keys.target(t.index);
        let (ns, dev, port) = (&t.netns, &t.provider_iface, t.listen_port);
        // `AllowedIPs = 0.0.0.0/0` on the provider side: this namespace is standing in for the
        // whole internet, so it must accept whatever the gateway sends it. Narrowing this would
        // make the provider silently drop probes and the flow would read as unobserved — an
        // availability failure of the harness wearing the shape of a routing bug.
        let allowed = if spec.families.v6() { "0.0.0.0/0, ::/0" } else { "0.0.0.0/0" };
        let conf = tmp_file(
            &format!("vpngw-lab-provider-{}.conf", t.index),
            &format!(
                "[Interface]\nPrivateKey = {}\nListenPort = {port}\n\n\
                 [Peer]\nPublicKey = {}\nAllowedIPs = {allowed}\n",
                k.provider.private, k.upstream.public
            ),
        )?;
        let mut s = format!(
            "set -e
             ip -n {ns} link add {dev} type wireguard
             ip netns exec {ns} wg setconf {dev} {conf}
             ip -n {ns} addr add {}/24 dev {dev}
             ip -n {ns} link set {dev} up\n",
            t.tunnel_addr
        );
        if spec.families.v6() {
            s.push_str(&format!(
                "ip -n {ns} addr add fd00:16:{}::2/64 dev {dev} nodad\n",
                t.index
            ));
        }
        sh(&s).with_context(|| format!("building provider {} for {}", t.index, t.name))?;
    }
    Ok(())
}

/// Whether the lab needs both families. Reported so a caller can say why a probe was skipped.
pub fn families(spec: &LabSpec) -> Families {
    spec.families
}

fn tmp_file(name: &str, body: &str) -> Result<String> {
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, body).with_context(|| format!("writing {name}"))?;
    Ok(path.display().to_string())
}
