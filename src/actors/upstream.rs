//! Upstream actor: observe and converge the provider tunnels (`wgvpnN`).
//!
//! Observation reports structure (interface, addresses, peer, endpoint) *and* the counters and
//! handshake age the controller needs to judge liveness. It does not itself decide whether a
//! tunnel is dead: a quiet tunnel legitimately has an old handshake, so that call needs
//! evidence gathered over several observations and belongs to the controller.

use std::collections::BTreeSet;
use std::str::FromStr;

use anyhow::Result;
use tracing::info;
use wireguard_control::{Backend, Device, DeviceUpdate, InterfaceName, Key, PeerConfigBuilder};

use crate::controller::diff::Action;
use crate::controller::state::UpstreamState;
use crate::net::plan::{resolve_endpoint, PolicyPlan, UpstreamSpec};
use crate::net::authority::MutationAuthority;
use crate::netlink;
use crate::wg::apply::{apply_update, device_write, peer_write};

const BACKEND: Backend = Backend::Kernel;

pub async fn observe(plan: &PolicyPlan) -> Vec<UpstreamState> {
    let handle = netlink::connect().ok();
    let mut out = Vec::new();
    for up in &plan.upstreams {
        let device = InterfaceName::from_str(&up.iface)
            .ok()
            .and_then(|i| Device::get(&i, BACKEND).ok());
        let addrs = match &handle {
            Some(h) => netlink::link_addrs(h, &up.iface).await.unwrap_or_default(),
            None => BTreeSet::new(),
        };
        let peer = device.as_ref().and_then(|d| {
            d.peers.iter().find(|p| p.config.public_key.to_base64() == up.peer_public_key)
        });
        let now = std::time::SystemTime::now();
        // Identity, not bytes: WireGuard clamps a private key when it accepts one, so the
        // 32 bytes read back are generally not the 32 written. The public key is unchanged by
        // clamping and is what identifies the interface. Same comparison the device actor
        // makes, for the same reason.
        let want_public = Key::from_base64(&up.private_key).ok().map(|k| k.get_public());
        let private_key_matches = match (device.as_ref().and_then(|d| d.private_key.as_ref()), &want_public) {
            (Some(have), Some(want)) => &have.get_public() == want,
            _ => false,
        };
        out.push(UpstreamState {
            name: up.name.clone(),
            present: device.is_some(),
            private_key_matches,
            addrs,
            peer_public_key: peer.map(|p| p.config.public_key.to_base64()),
            // Presence only, and the all-zero key means absence — the same normalisation the
            // device applies, for the same reason: the kernel reports "no PSK" as 32 zero bytes.
            preshared_key: peer
                .and_then(|p| p.config.preshared_key.as_ref())
                .is_some_and(|k| k != &Key::zero()),
            endpoint: peer.and_then(|p| p.config.endpoint),
            handshake_age: peer
                .and_then(|p| p.stats.last_handshake_time)
                .and_then(|t| now.duration_since(t).ok()),
            tx_bytes: peer.map(|p| p.stats.tx_bytes).unwrap_or(0),
            rx_bytes: peer.map(|p| p.stats.rx_bytes).unwrap_or(0),
        });
    }
    out
}

pub async fn perform(
    auth: &MutationAuthority,
    action: &Action,
    plan: &PolicyPlan,
) -> Result<()> {
    match action {
        Action::RestoreUpstream(name) => {
            let spec = find(plan, name)?;
            restore(auth, spec).await
        }
        Action::RedialUpstream(name) => {
            let spec = find(plan, name)?;
            redial(auth, spec).await
        }
        other => anyhow::bail!("upstream actor cannot perform {other:?}"),
    }
}

fn find<'a>(plan: &'a PolicyPlan, name: &str) -> Result<&'a UpstreamSpec> {
    plan.upstreams
        .iter()
        .find(|u| u.name == name)
        .ok_or_else(|| anyhow::anyhow!("no upstream {name:?} in the plan"))
}

/// Create the interface, address it, and install the single provider peer.
async fn restore(auth: &MutationAuthority, up: &UpstreamSpec) -> Result<()> {
    let iface = InterfaceName::from_str(&up.iface)
        .map_err(|e| anyhow::anyhow!("invalid interface name {}: {e:?}", up.iface))?;
    let handle = netlink::connect()?;
    let idx = netlink::ensure_wireguard_link(auth, &handle, &up.iface).await?;
    netlink::set_up(auth, &handle, &up.iface, idx).await?;
    if let Some(mtu) = up.mtu {
        netlink::set_mtu(auth, &handle, &up.iface, idx, mtu).await?;
    }
    for a in &up.addrs {
        netlink::ensure_address(auth, &handle, &up.iface, idx, a.addr(), a.prefix_len()).await?;
    }

    let endpoint = resolve_endpoint(&up.endpoint)?;
    // Allowed-ips `0.0.0.0/0` + `::/0`: selectivity comes entirely from this upstream's
    // routing table, never from WireGuard's own crypto-routing.
    let mut peer = PeerConfigBuilder::new(&parse_key(&up.peer_public_key)?)
        .set_endpoint(endpoint)
        .set_persistent_keepalive_interval(up.keepalive)
        .add_allowed_ip("0.0.0.0".parse().unwrap(), 0)
        .add_allowed_ip("::".parse().unwrap(), 0);
    // Stated in both directions, never merely when the plan has one. `replace_peers` makes the
    // provider peer new here, but the kernel's rule is that an unstated key is an unchanged key,
    // and a helper that can only ever add a PSK is the shape that left a client peer
    // permanently unrepairable (see the device actor).
    peer = match &up.preshared_key {
        Some(psk) => peer.set_preshared_key(parse_key(psk)?),
        None => peer.set_preshared_key(Key::zero()),
    };

    // One transaction, two logical writes: the device's own key, and the provider peer.
    apply_update(
        auth,
        &iface,
        DeviceUpdate::new()
            .set_private_key(parse_key(&up.private_key)?)
            .replace_peers()
            .add_peer(peer),
        &[device_write(&up.iface), peer_write(&up.iface, &up.peer_public_key)],
        BACKEND,
    )?;
    info!(name = %up.name, iface = %up.iface, endpoint = %endpoint, "upstream tunnel up");
    Ok(())
}

/// Re-resolve the configured endpoint and push it to the existing peer.
///
/// The endpoint used to be resolved once at startup and pinned forever, so a provider that
/// rotates the address behind its hostname (AirVPN does) stranded the tunnel until a restart —
/// kernel WireGuard just keeps retrying the stale address. This updates only the endpoint;
/// keys and allowed-ips are untouched, so an unchanged address is a genuine no-op.
async fn redial(auth: &MutationAuthority, up: &UpstreamSpec) -> Result<()> {
    let iface = InterfaceName::from_str(&up.iface)
        .map_err(|e| anyhow::anyhow!("invalid interface name {}: {e:?}", up.iface))?;
    let endpoint = resolve_endpoint(&up.endpoint)?;
    let peer = PeerConfigBuilder::new(&parse_key(&up.peer_public_key)?)
        .set_endpoint(endpoint)
        .set_persistent_keepalive_interval(up.keepalive);
    apply_update(
        auth,
        &iface,
        DeviceUpdate::new().add_peer(peer),
        &[peer_write(&up.iface, &up.peer_public_key)],
        BACKEND,
    )?;
    info!(name = %up.name, endpoint = %endpoint, "upstream re-dialed");
    Ok(())
}

fn parse_key(b64: &str) -> Result<Key> {
    Key::from_base64(b64).map_err(|e| anyhow::anyhow!("invalid base64 key: {e:?}"))
}
