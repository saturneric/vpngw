//! Traffic plane: bring up the client interface(s) to the upstream provider(s).
//!
//! This replaces the gluetun container: `vpngw` is itself the WireGuard client to the
//! provider(s). Each upstream tunnel's default route lives in its own dedicated table
//! (see [`crate::net::routing`]); nothing here touches the `main` table, so direct
//! traffic is unaffected and the tunnels are pure policy-routing targets.

use std::net::ToSocketAddrs;
use std::str::FromStr;

use anyhow::{Context, Result};
use ipnet::IpNet;
use tracing::info;
use wireguard_control::{Backend, DeviceUpdate, InterfaceName, Key, PeerConfigBuilder};

use crate::config::{Config, UpstreamConfig};

const BACKEND: Backend = Backend::Kernel;

/// Bring up every configured upstream tunnel. Idempotent.
pub async fn apply(cfg: &Config) -> Result<()> {
    for up in &cfg.upstreams {
        apply_one(up)
            .await
            .with_context(|| format!("bringing up upstream {:?}", up.name))?;
    }
    Ok(())
}

/// Create/prepare one upstream interface, assign its provider-issued address, and
/// configure its single provider peer. Idempotent.
async fn apply_one(up: &UpstreamConfig) -> Result<()> {
    let iface = InterfaceName::from_str(&up.interface)
        .map_err(|e| anyhow::anyhow!("invalid interface name {}: {e:?}", up.interface))?;

    // Interface + provider address via netlink.
    let handle = crate::netlink::connect()?;
    let idx = crate::netlink::ensure_wireguard_link(&handle, &up.interface).await?;
    crate::netlink::set_up(&handle, idx).await?;
    if let Some(mtu) = up.mtu {
        crate::netlink::set_mtu(&handle, idx, mtu).await?;
    }
    let (ip, prefix) = parse_cidr(&up.address)?;
    crate::netlink::ensure_address(&handle, idx, ip, prefix).await?;
    if let Some(a6) = &up.address6 {
        let (ip6, p6) = parse_cidr(a6)?;
        crate::netlink::ensure_address(&handle, idx, ip6, p6).await?;
    }

    // Resolve the provider endpoint (AirVPN gives an ip:port; allow hostnames too).
    let endpoint = up
        .endpoint
        .to_socket_addrs()
        .with_context(|| format!("resolving upstream.endpoint {}", up.endpoint))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("upstream.endpoint {} resolved to nothing", up.endpoint))?;

    // Single provider peer, allowed-ips 0.0.0.0/0 + ::/0 (we route selectively via tables).
    let mut peer = PeerConfigBuilder::new(&parse_key(&up.peer_public_key).context("peer_public_key")?)
        .set_endpoint(endpoint)
        .set_persistent_keepalive_interval(up.persistent_keepalive)
        .add_allowed_ip("0.0.0.0".parse().unwrap(), 0)
        .add_allowed_ip("::".parse().unwrap(), 0);
    if let Some(psk) = &up.preshared_key {
        peer = peer.set_preshared_key(parse_key(psk).context("preshared_key")?);
    }

    let private = crate::config::key_material(&up.private_key)?;
    DeviceUpdate::new()
        .set_private_key(parse_key(&private).context("upstream private key")?)
        .replace_peers()
        .add_peer(peer)
        .apply(&iface, BACKEND)
        .with_context(|| format!("applying wireguard config to {iface}"))?;

    info!(name = %up.name, iface = %up.interface, endpoint = %endpoint, "upstream tunnel up");
    Ok(())
}

fn parse_key(b64: &str) -> Result<Key> {
    Key::from_base64(b64).map_err(|e| anyhow::anyhow!("invalid base64 key: {e:?}"))
}

fn parse_cidr(cidr: &str) -> Result<(std::net::IpAddr, u8)> {
    let net = IpNet::from_str(cidr).with_context(|| format!("parsing CIDR {cidr}"))?;
    Ok((net.addr(), net.prefix_len()))
}
