//! Device plane: live statistics for the `wg0` server interface.
//!
//! Programming the interface — creating it, setting its key and port, adding and removing
//! peers — lives in [`crate::actors::wireguard`], driven by the controller's diff. What
//! remains here is the read-only view the API and the throughput meter need, which is not a
//! reconciliation concern: handshake times and byte counters are observations about clients,
//! not desired state.

use std::str::FromStr;
use std::time::SystemTime;

use anyhow::{Context, Result};
use wireguard_control::{Backend, Device, InterfaceName};

use crate::config::Config;

const BACKEND: Backend = Backend::Kernel;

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

