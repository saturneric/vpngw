//! Traffic-rate meter: a background task that samples per-peer WireGuard counters once
//! a second and exposes the current up/down throughput, per device and in aggregate.
//!
//! WireGuard's `rx_bytes` is what the server received *from* the peer — i.e. the
//! device's **upload**; `tx_bytes` is what we sent to it — its **download**. Rates are
//! the delta between consecutive samples. Everything is live and in memory; this maps
//! directly onto Clash's `/traffic` stream.

use std::collections::{BTreeMap, HashMap, VecDeque};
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

/// Shared handle to the latest meter snapshot and its recent history.
#[derive(Clone)]
pub struct Meter {
    latest: Arc<Mutex<Snapshot>>,
    history: Arc<Mutex<History>>,
}

impl Meter {
    /// The most recent throughput snapshot (zeroed until the first sample lands).
    pub fn snapshot(&self) -> Snapshot {
        self.latest.lock().unwrap().clone()
    }

    /// Throughput over a recent window, aggregate and per device.
    pub fn history(&self, window: Window) -> Series {
        self.history.lock().unwrap().series(window)
    }
}

/// How far back a [`Series`] reaches, and so at which resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// The last ten minutes, one point per second.
    TenMinutes,
    /// The last hour, one point per minute.
    Hour,
    /// The last day, one point per minute.
    Day,
}

impl Window {
    pub fn parse(s: &str) -> Option<Window> {
        match s {
            "10m" => Some(Window::TenMinutes),
            "1h" => Some(Window::Hour),
            "24h" => Some(Window::Day),
            _ => None,
        }
    }
}

/// Seconds-resolution samples kept: ten minutes.
const FINE: usize = 600;
/// Minute-resolution samples kept: one day.
const COARSE: usize = 1440;

/// Throughput over a window, as parallel arrays — compact enough to poll.
///
/// `devices[pk][i]` is that device's `[up, down]` at `ts[i]`; a device absent from a sample
/// (not yet added, or removed since) reads as zero there.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Series {
    /// Seconds between points.
    pub step: u32,
    pub ts: Vec<i64>,
    pub up: Vec<u64>,
    pub down: Vec<u64>,
    pub devices: BTreeMap<String, Vec<[u64; 2]>>,
}

#[derive(Debug, Clone)]
struct Point {
    ts: i64,
    up: u64,
    down: u64,
    devices: Vec<(String, u64, u64)>,
}

/// A minute being averaged into one coarse point.
#[derive(Debug, Default)]
struct Bucket {
    minute: i64,
    samples: u64,
    up: u64,
    down: u64,
    devices: BTreeMap<String, (u64, u64)>,
}

impl Bucket {
    fn close(&self) -> Point {
        let n = self.samples.max(1);
        Point {
            ts: self.minute * 60,
            up: self.up / n,
            down: self.down / n,
            devices: self.devices.iter().map(|(k, (u, d))| (k.clone(), u / n, d / n)).collect(),
        }
    }
}

/// Recent throughput: ten minutes at one-second resolution, and a day at one minute, each a
/// bounded ring. In memory only, like everything else the meter keeps — a restart starts the
/// graph again, which is honest about what the daemon actually observed.
#[derive(Debug, Default)]
pub struct History {
    fine: VecDeque<Point>,
    coarse: VecDeque<Point>,
    bucket: Option<Bucket>,
}

impl History {
    /// Record one sample. Minute averages are closed when a sample lands in the next minute.
    pub fn push(&mut self, s: &Snapshot) {
        let point = Point {
            ts: s.ts,
            up: s.up_bps,
            down: s.down_bps,
            devices: s.devices.iter().map(|d| (d.public_key.clone(), d.up_bps, d.down_bps)).collect(),
        };
        let minute = s.ts.div_euclid(60);
        match &mut self.bucket {
            Some(b) if b.minute == minute => {}
            other => {
                if let Some(done) = other.take() {
                    ring(&mut self.coarse, done.close(), COARSE);
                }
                *other = Some(Bucket { minute, ..Bucket::default() });
            }
        }
        let b = self.bucket.as_mut().expect("bucket opened above");
        b.samples += 1;
        b.up += point.up;
        b.down += point.down;
        for (k, u, d) in &point.devices {
            let e = b.devices.entry(k.clone()).or_default();
            e.0 += u;
            e.1 += d;
        }
        ring(&mut self.fine, point, FINE);
    }

    pub fn series(&self, window: Window) -> Series {
        let (points, step): (Vec<&Point>, u32) = match window {
            Window::TenMinutes => (self.fine.iter().collect(), 1),
            Window::Hour => (tail(&self.coarse, 60), 60),
            Window::Day => (tail(&self.coarse, COARSE), 60),
        };
        let mut out = Series { step, ..Series::default() };
        for p in &points {
            for (k, _, _) in &p.devices {
                out.devices.entry(k.clone()).or_default();
            }
        }
        for p in &points {
            out.ts.push(p.ts);
            out.up.push(p.up);
            out.down.push(p.down);
            for (k, v) in out.devices.iter_mut() {
                let at = p.devices.iter().find(|(pk, _, _)| pk == k);
                v.push(at.map_or([0, 0], |(_, u, d)| [*u, *d]));
            }
        }
        out
    }
}

fn ring(q: &mut VecDeque<Point>, p: Point, cap: usize) {
    if q.len() == cap {
        q.pop_front();
    }
    q.push_back(p);
}

fn tail(q: &VecDeque<Point>, n: usize) -> Vec<&Point> {
    q.iter().skip(q.len().saturating_sub(n)).collect()
}

/// Start the sampling task and return a handle to read snapshots from. The task runs
/// for the life of the process; on interfaces that aren't up (dev `--no-kernel`) the
/// stats read fails and snapshots stay zeroed.
pub fn spawn(cfg: Arc<Config>) -> Meter {
    let latest = Arc::new(Mutex::new(Snapshot::default()));
    let history = Arc::new(Mutex::new(History::default()));
    let meter = Meter {
        latest: latest.clone(),
        history: history.clone(),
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
            let snap = Snapshot {
                ts: now_secs(),
                up_bps: agg_up,
                down_bps: agg_down,
                devices,
            };
            history.lock().unwrap().push(&snap);
            *latest.lock().unwrap() = snap;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(ts: i64, up: u64, devices: &[(&str, u64)]) -> Snapshot {
        Snapshot {
            ts,
            up_bps: up,
            down_bps: up * 2,
            devices: devices
                .iter()
                .map(|(k, u)| DeviceRate {
                    public_key: k.to_string(),
                    up_bps: *u,
                    down_bps: 0,
                    up_total: 0,
                    down_total: 0,
                    last_handshake_secs: None,
                })
                .collect(),
        }
    }

    #[test]
    fn the_fine_ring_is_bounded_and_keeps_the_newest() {
        let mut h = History::default();
        for t in 0..(FINE as i64 + 50) {
            h.push(&snap(t, t as u64, &[]));
        }
        let s = h.series(Window::TenMinutes);
        assert_eq!(s.ts.len(), FINE);
        assert_eq!(*s.ts.last().unwrap(), FINE as i64 + 49);
        assert_eq!(s.step, 1);
    }

    #[test]
    fn minutes_are_averaged_and_closed_by_the_next_minute() {
        let mut h = History::default();
        for t in 0..60 {
            h.push(&snap(t, 10 + (t % 2) as u64 * 10, &[("a", 4)])); // 10,20,10,20… → 15
        }
        assert!(h.series(Window::Hour).ts.is_empty(), "the open minute is not reported yet");
        h.push(&snap(60, 0, &[]));
        let s = h.series(Window::Hour);
        assert_eq!(s.ts, vec![0]);
        assert_eq!(s.up, vec![15]);
        assert_eq!(s.down, vec![30]);
        assert_eq!(s.devices["a"], vec![[4, 0]]);
    }

    #[test]
    fn a_device_missing_from_a_sample_reads_as_zero_there() {
        let mut h = History::default();
        h.push(&snap(0, 1, &[("a", 1)]));
        h.push(&snap(1, 1, &[("a", 2), ("b", 7)]));
        let s = h.series(Window::TenMinutes);
        assert_eq!(s.devices["a"], vec![[1, 0], [2, 0]]);
        assert_eq!(s.devices["b"], vec![[0, 0], [7, 0]]);
    }

    #[test]
    fn windows_parse_from_their_query_spelling() {
        assert_eq!(Window::parse("10m"), Some(Window::TenMinutes));
        assert_eq!(Window::parse("1h"), Some(Window::Hour));
        assert_eq!(Window::parse("24h"), Some(Window::Day));
        assert_eq!(Window::parse("7d"), None);
    }
}
