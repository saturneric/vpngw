//! Device plane: bring up the `wg0` server interface and sync managed peers onto it.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::time::SystemTime;

use anyhow::{Context, Result};
use tracing::{info, warn};
use wireguard_control::{
    Backend, Device, DeviceUpdate, InterfaceName, Key, PeerConfig, PeerConfigBuilder,
};

use crate::config::Config;
use crate::state::Store;
use crate::wg::Peer;

const BACKEND: Backend = Backend::Kernel;

/// Create/prepare the `wg0` interface and push the server key, port and all enabled
/// peers onto it. Idempotent — safe to call again after peer changes.
pub async fn apply(cfg: &Config, store: &Store) -> Result<()> {
    let iface = interface_name(&cfg.server.wg.interface)?;
    let server_priv = store.server_private_key(cfg)?;

    // 1. Interface + addressing via netlink.
    let handle = crate::netlink::connect()?;
    let idx = crate::netlink::ensure_wireguard_link(&handle, &cfg.server.wg.interface).await?;
    crate::netlink::set_up(&handle, idx).await?;
    if let Some(mtu) = cfg.server.wg.mtu {
        crate::netlink::set_mtu(&handle, idx, mtu).await?;
    }
    // The gateway always takes `.1` of the configured client range(s).
    let (ip4, prefix) = cfg.gateway4();
    crate::netlink::ensure_address(&handle, idx, IpAddr::V4(ip4), prefix).await?;
    if let Some((ip6, p6)) = cfg.gateway6() {
        crate::netlink::ensure_address(&handle, idx, IpAddr::V6(ip6), p6).await?;
    }

    // 2. WireGuard device config (keys, port, peers) via wireguard-control.
    let peers = store.list_peers()?;
    sync_device(&iface, &server_priv, cfg.server.wg.listen_port, &peers)?;

    let enabled = peers.iter().filter(|p| p.enabled).count();
    info!(iface = %cfg.server.wg.interface, peers = enabled, "device plane up");
    Ok(())
}

/// Reconcile the interface's private key, listen port and enabled-peer set with the
/// desired state by applying **only the differences** against what the kernel currently
/// holds.
///
/// This deliberately does *not* use `replace_peers()`. A flush-and-rebuild resets every
/// peer's live session state — including the roaming endpoint the kernel learned from the
/// client's last packet — so adding or removing one device would stall every *other*
/// connected device until it re-handshook. By touching only the peers (and interface
/// fields) that actually changed, untouched peers keep their sessions and endpoints.
pub fn sync_device(iface: &InterfaceName, private_key: &str, port: u16, peers: &[Peer]) -> Result<()> {
    let desired_priv = parse_key(private_key).context("server private key")?;

    // Desired enabled peers, keyed by public key. Peers with an unparseable public key are
    // dropped here (and warned about) so they never enter the diff.
    let mut desired: HashMap<Key, &Peer> = HashMap::new();
    for peer in peers.iter().filter(|p| p.enabled) {
        match parse_key(&peer.public_key) {
            Ok(k) => {
                desired.insert(k, peer);
            }
            Err(e) => warn!(peer = %peer.name, error = %e, "skipping peer with bad public key"),
        }
    }

    // Snapshot the live device. If it can't be read (interface not up yet) treat everything
    // as new — set the interface fields and add every desired peer, with no removals.
    let live = Device::get(iface, BACKEND).ok();
    let live_peers: HashMap<&Key, &PeerConfig> = live
        .as_ref()
        .map(|d| d.peers.iter().map(|p| (&p.config.public_key, &p.config)).collect())
        .unwrap_or_default();

    let mut update = DeviceUpdate::new();
    let mut changed = false;

    // Interface-level fields: only (re)set when different. Re-setting the private key resets
    // *all* peer handshakes, so we must avoid writing it on every resync.
    if live.as_ref().and_then(|d| d.private_key.as_ref()) != Some(&desired_priv) {
        update = update.set_private_key(desired_priv);
        changed = true;
    }
    if live.as_ref().and_then(|d| d.listen_port) != Some(port) {
        update = update.set_listen_port(port);
        changed = true;
    }

    // Additions and modifications: add a peer only when it's new or its config drifted.
    // Re-adding an existing peer (same public key) modifies it in place without resetting
    // its session, but we skip unchanged peers anyway to keep the update minimal.
    for (pk, &peer) in &desired {
        let needs_write = match live_peers.get(pk).copied() {
            Some(existing) => !peer_matches(existing, peer),
            None => true,
        };
        if needs_write {
            match peer_config(peer) {
                Ok(pc) => {
                    update = update.add_peer(pc);
                    changed = true;
                }
                Err(e) => warn!(peer = %peer.name, error = %e, "skipping peer with bad config"),
            }
        }
    }

    // Removals: peers on the interface that are no longer desired (deleted or disabled).
    for &pk in live_peers.keys() {
        if !desired.contains_key(pk) {
            update = update.remove_peer_by_key(pk);
            changed = true;
        }
    }

    if !changed {
        return Ok(());
    }

    update
        .apply(iface, BACKEND)
        .with_context(|| format!("applying wireguard config to {iface}"))?;
    Ok(())
}

/// True when the live kernel peer already matches the desired peer's allowed IPs and
/// preshared key. Endpoint and keepalive are intentionally ignored — they're learned from
/// the roaming client, not managed here, so comparing them would force needless rewrites.
fn peer_matches(existing: &PeerConfig, desired: &Peer) -> bool {
    let live_ips: HashSet<(IpAddr, u8)> =
        existing.allowed_ips.iter().map(|a| (a.address, a.cidr)).collect();
    let want_ips = match desired_allowed_ips(desired) {
        Ok(ips) => ips.into_iter().collect::<HashSet<_>>(),
        Err(_) => return false,
    };
    if live_ips != want_ips {
        return false;
    }

    let want_psk = desired
        .preshared_key
        .as_deref()
        .map(parse_key)
        .transpose()
        .unwrap_or(None);
    existing.preshared_key == want_psk
}

/// The `(address, cidr)` allowed-IP set a peer should have: its v4 /32 and optional v6 /128.
fn desired_allowed_ips(peer: &Peer) -> Result<Vec<(IpAddr, u8)>> {
    let mut ips = Vec::with_capacity(2);
    let ip = IpAddr::from_str(&peer.address)
        .with_context(|| format!("peer {} address {}", peer.name, peer.address))?;
    ips.push((ip, if ip.is_ipv4() { 32 } else { 128 }));
    if let Some(a6) = &peer.address6 {
        let ip6 = IpAddr::from_str(a6)?;
        ips.push((ip6, 128));
    }
    Ok(ips)
}

fn peer_config(peer: &Peer) -> Result<PeerConfigBuilder> {
    let mut pc = PeerConfigBuilder::new(&parse_key(&peer.public_key).context("peer public key")?)
        // Ensure a modified peer's stale allowed IPs are replaced, not merely appended to.
        .replace_allowed_ips();
    if let Some(psk) = &peer.preshared_key {
        pc = pc.set_preshared_key(parse_key(psk).context("peer preshared key")?);
    }
    for (ip, cidr) in desired_allowed_ips(peer)? {
        pc = pc.add_allowed_ip(ip, cidr);
    }
    Ok(pc)
}

/// Re-sync the enabled peer set onto the running interface after an API change,
/// without recreating the interface. Best-effort — the interface must already exist.
pub fn resync(cfg: &Config, store: &Store) -> Result<()> {
    let iface = interface_name(&cfg.server.wg.interface)?;
    let server_priv = store.server_private_key(cfg)?;
    let peers = store.list_peers()?;
    sync_device(&iface, &server_priv, cfg.server.wg.listen_port, &peers)
}

/// Read live peer stats (handshake time, transfer counters) from the interface,
/// keyed by peer public key (base64).
pub fn stats(cfg: &Config) -> Result<Vec<PeerStat>> {
    let iface = interface_name(&cfg.server.wg.interface)?;
    let device = Device::get(&iface, BACKEND)
        .with_context(|| format!("reading device {iface}"))?;
    let out = device
        .peers
        .into_iter()
        .map(|p| PeerStat {
            public_key: p.config.public_key.to_base64(),
            rx_bytes: p.stats.rx_bytes,
            tx_bytes: p.stats.tx_bytes,
            last_handshake_secs: p.stats.last_handshake_time.and_then(unix_secs),
        })
        .collect();
    Ok(out)
}

/// Live transfer/handshake stats for one peer.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PeerStat {
    pub public_key: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Last handshake as a unix timestamp, if the peer has ever completed one.
    pub last_handshake_secs: Option<i64>,
}

fn unix_secs(t: SystemTime) -> Option<i64> {
    t.duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs() as i64)
}

fn interface_name(name: &str) -> Result<InterfaceName> {
    InterfaceName::from_str(name).map_err(|e| anyhow::anyhow!("invalid interface name {name}: {e:?}"))
}

fn parse_key(b64: &str) -> Result<Key> {
    Key::from_base64(b64).map_err(|e| anyhow::anyhow!("invalid base64 key: {e:?}"))
}
