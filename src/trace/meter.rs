//! Traffic-rate meter: a background task that samples per-peer WireGuard counters once
//! a second and exposes the current up/down throughput, per device and in aggregate.
//!
//! WireGuard's `rx_bytes` is what the server received *from* the peer — i.e. the
//! device's **upload**; `tx_bytes` is what we sent to it — its **download**. Rates are
//! the delta between consecutive samples. Everything is live and in memory; this maps
//! directly onto Clash's `/traffic` stream.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::Config;

/// Current throughput and cumulative totals for one device (keyed by public key).
#[derive(Clone, serde::Serialize)]
pub struct DeviceRate {
    pub public_key: String,
    /// Upload throughput (bytes/sec, device→internet).
    pub up_bps: u64,
    /// Download throughput (bytes/sec, internet→device).
    pub down_bps: u64,
    /// Cumulative bytes uploaded since the interface came up.
    pub up_total: u64,
    /// Cumulative bytes downloaded since the interface came up.
    pub down_total: u64,
    /// Last WireGuard handshake (unix seconds), if any.
    pub last_handshake_secs: Option<i64>,
}

/// A snapshot of the whole gateway's throughput at one instant.
#[derive(Clone, Default, serde::Serialize)]
pub struct Snapshot {
    /// Sample time (unix seconds).
    pub ts: i64,
    /// Aggregate upload throughput (bytes/sec).
    pub up_bps: u64,
    /// Aggregate download throughput (bytes/sec).
    pub down_bps: u64,
    pub devices: Vec<DeviceRate>,
}

/// Shared handle to the latest meter snapshot.
#[derive(Clone)]
pub struct Meter {
    latest: Arc<Mutex<Snapshot>>,
}

impl Meter {
    /// The most recent throughput snapshot (zeroed until the first sample lands).
    pub fn snapshot(&self) -> Snapshot {
        self.latest.lock().unwrap().clone()
    }
}

/// Start the sampling task and return a handle to read snapshots from. The task runs
/// for the life of the process; on interfaces that aren't up (dev `--no-kernel`) the
/// stats read fails and snapshots stay zeroed.
pub fn spawn(cfg: Arc<Config>) -> Meter {
    let latest = Arc::new(Mutex::new(Snapshot::default()));
    let meter = Meter {
        latest: latest.clone(),
    };
    tokio::spawn(async move {
        let interval = Duration::from_secs(1);
        // previous per-peer (rx, tx) counters, to difference into rates.
        let mut prev: HashMap<String, (u64, u64)> = HashMap::new();
        let mut ticker = tokio::time::interval(interval);
        loop {
            ticker.tick().await;
            let stats = match crate::wg::server::stats(&cfg) {
                Ok(s) => s,
                Err(_) => continue, // interface not up; leave the last snapshot in place.
            };
            let secs = interval.as_secs().max(1);
            let mut devices = Vec::with_capacity(stats.len());
            let mut agg_up = 0u64;
            let mut agg_down = 0u64;
            let mut next_prev = HashMap::with_capacity(stats.len());
            for s in &stats {
                let (up_bps, down_bps) = match prev.get(&s.public_key) {
                    // Guard against counter resets (interface bounce): saturating_sub.
                    Some((prx, ptx)) => (
                        s.rx_bytes.saturating_sub(*prx) / secs,
                        s.tx_bytes.saturating_sub(*ptx) / secs,
                    ),
                    None => (0, 0),
                };
                agg_up += up_bps;
                agg_down += down_bps;
                next_prev.insert(s.public_key.clone(), (s.rx_bytes, s.tx_bytes));
                devices.push(DeviceRate {
                    public_key: s.public_key.clone(),
                    up_bps,
                    down_bps,
                    up_total: s.rx_bytes,
                    down_total: s.tx_bytes,
                    last_handshake_secs: s.last_handshake_secs,
                });
            }
            prev = next_prev;
            *latest.lock().unwrap() = Snapshot {
                ts: now_secs(),
                up_bps: agg_up,
                down_bps: agg_down,
                devices,
            };
        }
    });
    meter
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
