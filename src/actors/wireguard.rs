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

use anyhow::Result;
use tracing::info;
use wireguard_control::{Backend, Device, DeviceUpdate, InterfaceName, Key, PeerConfigBuilder};

use crate::controller::diff::Action;
use crate::controller::state::{ObservedPeer, WireGuardPresent, WireGuardState};
use crate::net::plan::{PeerSpec, PolicyPlan};
use crate::net::authority::MutationAuthority;
use crate::netlink;
use crate::wg::apply::{apply_update, device_write, peer_removal, peer_write};

const BACKEND: Backend = Backend::Kernel;

pub async fn observe(plan: &PolicyPlan) -> WireGuardState {
    let dev = &plan.device;
    let Ok(iface) = InterfaceName::from_str(&dev.iface) else { return WireGuardState::Missing };
    let Ok(device) = Device::get(&iface, BACKEND) else { return WireGuardState::Missing };

    // Compared by *identity*, not by raw secret bytes. WireGuard clamps a private key when it
    // accepts one (bits 0-2 cleared, bit 254 set, bit 255 cleared), so the 32 bytes read back
    // are generally not the 32 bytes written — `KeyPair::generate` does not pre-clamp, since
    // x25519-dalek clamps at use. Comparing the stored bytes therefore reported a device we had
    // just configured correctly as permanently stale, and the controller would rewrite the key
    // on every pass and never converge. The public key is what actually identifies the device,
    // and clamping does not change it.
    // Derived rather than compared: clamping is idempotent and does not change the public key,
    // so the plan's key and the kernel's clamped copy agree here even though their bytes differ.
    let want_public = Key::from_base64(&dev.private_key).ok().map(|k| k.get_public());
    let peers = device
        .peers
        .iter()
        .map(|p| ObservedPeer {
            public_key: p.config.public_key.to_base64(),
            // An unset pre-shared key is reported as all zeroes rather than as absent, so
            // `Some(zero)` has to mean "none" — otherwise every peer without a PSK looks
            // different from a plan that does not ask for one, and stays stale forever.
            preshared_key: p
                .config
                .preshared_key
                .as_ref()
                .filter(|k| *k != &Key::zero())
                .map(|k| k.to_base64()),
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
        private_key_matches: match (&device.private_key, &want_public) {
            (Some(have), Some(want)) => &have.get_public() == want,
            _ => false,
        },
        addrs,
        peers,
    }))
}

pub async fn perform(
    auth: &MutationAuthority,
    action: &Action,
    plan: &PolicyPlan,
) -> Result<()> {
    let dev = &plan.device;
    let iface = InterfaceName::from_str(&dev.iface)
        .map_err(|e| anyhow::anyhow!("invalid interface name {}: {e:?}", dev.iface))?;

    match action {
        Action::RestoreDevice => {
            let handle = netlink::connect()?;
            let idx = netlink::ensure_wireguard_link(auth, &handle, &dev.iface).await?;
            netlink::set_up(auth, &handle, &dev.iface, idx).await?;
            if let Some(mtu) = dev.mtu {
                netlink::set_mtu(auth, &handle, &dev.iface, idx, mtu).await?;
            }
            for a in &dev.addrs {
                netlink::ensure_address(auth, &handle, &dev.iface, idx, a.addr(), a.prefix_len())
                    .await?;
            }
            // Key and port together, so a freshly created device is usable in one update.
            apply_update(
                auth,
                &iface,
                DeviceUpdate::new()
                    .set_private_key(parse_key(&dev.private_key)?)
                    .set_listen_port(dev.listen_port),
                &[device_write(&dev.iface)],
                BACKEND,
            )?;
            info!(iface = %dev.iface, "device plane restored");
            Ok(())
        }
        Action::SetDeviceKey => apply_update(
            auth,
            &iface,
            DeviceUpdate::new().set_private_key(parse_key(&dev.private_key)?),
            &[device_write(&dev.iface)],
            BACKEND,
        ),
        Action::SetListenPort(p) => apply_update(
            auth,
            &iface,
            DeviceUpdate::new().set_listen_port(*p),
            &[device_write(&dev.iface)],
            BACKEND,
        ),
        Action::EnsureDeviceAddress(net) => {
            let handle = netlink::connect()?;
            let idx = netlink::link_index(&handle, &dev.iface)
                .await?
                .ok_or_else(|| anyhow::anyhow!("interface {} not found", dev.iface))?;
            netlink::ensure_address(auth, &handle, &dev.iface, idx, net.addr(), net.prefix_len())
                .await
        }
        // Add and update are the same kernel operation: re-adding an existing public key
        // modifies it in place without resetting its session.
        Action::AddPeer(spec) | Action::UpdatePeer(spec) => apply_update(
            auth,
            &iface,
            DeviceUpdate::new().add_peer(peer_config(spec)?),
            &[peer_write(&dev.iface, &spec.public_key)],
            BACKEND,
        ),
        Action::RemovePeer(pubkey) => apply_update(
            auth,
            &iface,
            DeviceUpdate::new().remove_peer_by_key(&parse_key(pubkey)?),
            &[peer_removal(&dev.iface, pubkey)],
            BACKEND,
        ),
        other => anyhow::bail!("wireguard actor cannot perform {other:?}"),
    }
}

/// Remove the `wg0` interface entirely.
///
/// Leaving it up while the firewall and policy rules come down — as the old teardown did — is
/// the worst combination: connected clients keep forwarding through `main` straight out the
/// uplink with no kill-switch. Taking the interface away means there is nothing left to
/// forward.
pub async fn teardown(auth: &MutationAuthority, plan: &PolicyPlan) -> Result<()> {
    let handle = netlink::connect()?;
    netlink::del_link(auth, &handle, &plan.device.iface).await
}

fn peer_config(spec: &PeerSpec) -> Result<PeerConfigBuilder> {
    // `replace_allowed_ips` so a peer whose address changed doesn't accumulate the old one —
    // a stale allowed-ip would let the previous holder of that address keep sending.
    let mut pc = PeerConfigBuilder::new(&parse_key(&spec.public_key)?).replace_allowed_ips();
    // Always stated, never merely omitted. The kernel keeps whatever pre-shared key a peer
    // already has unless it is given a new one, and "no PSK" is expressed as thirty-two zero
    // bytes — the same representation `observe` normalises back to `None`. Setting it only
    // when the plan has one made a peer that had acquired a PSK the plan does not want
    // permanently unrepairable: the drift was detected on every pass, `UpdatePeer` was issued
    // on every pass, and it changed nothing, so the generation never converged. On a restart
    // that is fatal — the initial reconcile fails and the daemon refuses to start.
    pc = match &spec.preshared_key {
        Some(psk) => pc.set_preshared_key(parse_key(psk)?),
        None => pc.set_preshared_key(Key::zero()),
    };
    for (ip, cidr) in &spec.allowed_ips {
        pc = pc.add_allowed_ip(*ip, *cidr);
    }
    Ok(pc)
}

fn parse_key(b64: &str) -> Result<Key> {
    Key::from_base64(b64).map_err(|e| anyhow::anyhow!("invalid base64 key: {e:?}"))
}
