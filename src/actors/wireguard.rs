//! WireGuard device actor: observe and converge `wg0` and its peers.
//!
//! Converges per peer. Adding a device never rewrites peers that did not change, and never
//! rewrites the interface private key unless it actually differs — re-setting the key resets
//! *every* peer's handshake, so a routine reconcile pass that touched it would stall every
//! connected device once a minute.
//!
//! The desired peer set contains only enabled peers, so "remove a disabled device from the
//! kernel" falls out of the ordinary comparison instead of needing a rule of its own.

use std::collections::BTreeSet;
use std::str::FromStr;

use anyhow::{Context, Result};
use tracing::info;
use wireguard_control::{Backend, Device, DeviceUpdate, InterfaceName, Key, PeerConfigBuilder};

use crate::controller::diff::Action;
use crate::controller::state::{ObservedPeer, WireGuardPresent, WireGuardState};
use crate::net::plan::{PeerSpec, PolicyPlan};
use crate::netlink;

const BACKEND: Backend = Backend::Kernel;

pub async fn observe(plan: &PolicyPlan) -> WireGuardState {
    let dev = &plan.device;
    let Ok(iface) = InterfaceName::from_str(&dev.iface) else { return WireGuardState::Missing };
    let Ok(device) = Device::get(&iface, BACKEND) else { return WireGuardState::Missing };

    let want_key = Key::from_base64(&dev.private_key).ok();
    let peers = device
        .peers
        .iter()
        .map(|p| ObservedPeer {
            public_key: p.config.public_key.to_base64(),
            preshared_key: p.config.preshared_key.as_ref().map(|k| k.to_base64()),
            allowed_ips: p.config.allowed_ips.iter().map(|a| (a.address, a.cidr)).collect(),
        })
        .collect();

    // Addresses come from netlink, not from the WireGuard device.
    let addrs = match netlink::connect() {
        Ok(h) => netlink::link_addrs(&h, &dev.iface).await.unwrap_or_default(),
        Err(_) => BTreeSet::new(),
    };

    WireGuardState::Present(Box::new(WireGuardPresent {
        listen_port: device.listen_port,
        private_key_matches: device.private_key == want_key,
        addrs,
        peers,
    }))
}

pub async fn perform(action: &Action, plan: &PolicyPlan) -> Result<()> {
    let dev = &plan.device;
    let iface = InterfaceName::from_str(&dev.iface)
        .map_err(|e| anyhow::anyhow!("invalid interface name {}: {e:?}", dev.iface))?;

    match action {
        Action::RestoreDevice => {
            let handle = netlink::connect()?;
            let idx = netlink::ensure_wireguard_link(&handle, &dev.iface).await?;
            netlink::set_up(&handle, idx).await?;
            if let Some(mtu) = dev.mtu {
                netlink::set_mtu(&handle, idx, mtu).await?;
            }
            for a in &dev.addrs {
                netlink::ensure_address(&handle, idx, a.addr(), a.prefix_len()).await?;
            }
            // Key and port together, so a freshly created device is usable in one update.
            DeviceUpdate::new()
                .set_private_key(parse_key(&dev.private_key)?)
                .set_listen_port(dev.listen_port)
                .apply(&iface, BACKEND)
                .with_context(|| format!("configuring {iface}"))?;
            info!(iface = %dev.iface, "device plane restored");
            Ok(())
        }
        Action::SetDeviceKey => {
            DeviceUpdate::new()
                .set_private_key(parse_key(&dev.private_key)?)
                .apply(&iface, BACKEND)
                .with_context(|| format!("setting private key on {iface}"))?;
            Ok(())
        }
        Action::SetListenPort(p) => {
            DeviceUpdate::new()
                .set_listen_port(*p)
                .apply(&iface, BACKEND)
                .with_context(|| format!("setting listen port on {iface}"))?;
            Ok(())
        }
        Action::EnsureDeviceAddress(net) => {
            let handle = netlink::connect()?;
            let idx = netlink::link_index(&handle, &dev.iface)
                .await?
                .ok_or_else(|| anyhow::anyhow!("interface {} not found", dev.iface))?;
            netlink::ensure_address(&handle, idx, net.addr(), net.prefix_len()).await
        }
        // Add and update are the same kernel operation: re-adding an existing public key
        // modifies it in place without resetting its session.
        Action::AddPeer(spec) | Action::UpdatePeer(spec) => {
            DeviceUpdate::new()
                .add_peer(peer_config(spec)?)
                .apply(&iface, BACKEND)
                .with_context(|| format!("applying peer to {iface}"))?;
            Ok(())
        }
        Action::RemovePeer(pubkey) => {
            DeviceUpdate::new()
                .remove_peer_by_key(&parse_key(pubkey)?)
                .apply(&iface, BACKEND)
                .with_context(|| format!("removing peer from {iface}"))?;
            Ok(())
        }
        other => anyhow::bail!("wireguard actor cannot perform {other:?}"),
    }
}

/// Remove the `wg0` interface entirely.
///
/// Leaving it up while the firewall and policy rules come down — as the old teardown did — is
/// the worst combination: connected clients keep forwarding through `main` straight out the
/// uplink with no kill-switch. Taking the interface away means there is nothing left to
/// forward.
pub async fn teardown(plan: &PolicyPlan) -> Result<()> {
    let handle = netlink::connect()?;
    netlink::del_link(&handle, &plan.device.iface).await
}

fn peer_config(spec: &PeerSpec) -> Result<PeerConfigBuilder> {
    // `replace_allowed_ips` so a peer whose address changed doesn't accumulate the old one —
    // a stale allowed-ip would let the previous holder of that address keep sending.
    let mut pc = PeerConfigBuilder::new(&parse_key(&spec.public_key)?).replace_allowed_ips();
    if let Some(psk) = &spec.preshared_key {
        pc = pc.set_preshared_key(parse_key(psk)?);
    }
    for (ip, cidr) in &spec.allowed_ips {
        pc = pc.add_allowed_ip(*ip, *cidr);
    }
    Ok(pc)
}

fn parse_key(b64: &str) -> Result<Key> {
    Key::from_base64(b64).map_err(|e| anyhow::anyhow!("invalid base64 key: {e:?}"))
}
