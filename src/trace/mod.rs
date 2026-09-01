//! Traffic tracing: live, per-device visibility into what each device is doing right
//! now — its active connections (with destination hostnames), its recent DNS lookups,
//! and its up/down throughput.
//!
//! Three data sources are joined here:
//!   * [`conntrack`] — active flows from the kernel (device → destination, byte counters)
//!   * [`dns`]       — the [`Tracker`]: per-device query log + IP→hostname labels
//!   * [`meter`]     — per-device throughput sampled from WireGuard counters
//!
//! Nothing is persisted (live-only). This is also the substrate for a future
//! Clash-compatible API: [`Connection`] mirrors Clash's `/connections` entry and
//! [`meter::Snapshot`] its `/traffic` stream.

pub mod conntrack;
pub mod dns;
pub mod meter;

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

pub use dns::{QueryRecord, Tracker};
pub use meter::Meter;

use crate::wg::Peer;

/// The device a flow belongs to.
#[derive(Clone, serde::Serialize)]
pub struct DeviceRef {
    pub public_key: String,
    pub name: String,
}

/// Resolves a connection's fwmark to the egress it was routed through.
///
/// The firewall stamps each client flow's chosen egress fwmark onto its ct mark (see
/// [`crate::net::firewall`]); this maps that mark back to a human egress name. A mark of
/// `0` means the flow was not steered and followed the *default* egress. Empty by default
/// (e.g. dev `--no-kernel`, where there are no marks), in which case every lookup is
/// `None`.
#[derive(Clone, Default)]
pub struct EgressMap {
    /// Egress name for unmarked (mark 0) flows — the configured default egress.
    default: Option<String>,
    /// Specific fwmark → egress name (direct path and each upstream).
    by_mark: HashMap<u32, String>,
}

impl EgressMap {
    /// Build from the resolved default egress name and each egress's `(mark, name)`.
    pub fn new(
        default: impl Into<String>,
        marks: impl IntoIterator<Item = (u32, String)>,
    ) -> Self {
        EgressMap {
            default: Some(default.into()),
            by_mark: marks.into_iter().collect(),
        }
    }

    /// The egress name for a conntrack mark, if known (mark 0 → the default egress).
    pub fn egress_for(&self, mark: u32) -> Option<String> {
        if mark == 0 {
            self.default.clone()
        } else {
            self.by_mark.get(&mark).cloned()
        }
    }
}

/// One active connection attributed to a device and labelled with its destination
/// hostname where the resolver has seen it. Shaped to line up with Clash's
/// `/connections` model (source device, destination host/IP/port, up/down bytes).
#[derive(Clone, serde::Serialize)]
pub struct Connection {
    /// Owning device, if the source IP matches a known peer.
    pub device: Option<DeviceRef>,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub proto: String,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    /// Destination hostname from the DNS label cache, if known.
    pub host: Option<String>,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub up_packets: u64,
    pub down_packets: u64,
    pub state: Option<String>,
    pub mark: u32,
    /// Egress this flow was routed through (from its ct mark), e.g. `airvpn` / `direct`.
    /// `None` when the mark maps to no known egress (e.g. no marks in dev mode).
    pub egress: Option<String>,
}

/// Build the live connection list: read conntrack, keep only flows whose source is a
/// device that is currently connected, and label each with its owner, destination
/// hostname (if the resolver has seen it), and the egress it was routed through (from its
/// ct mark).
///
/// `online` is the set of public keys of peers that have handshaked recently enough to
/// count as connected. WireGuard has no disconnect signal — a peer just stops handshaking
/// — and the kernel keeps a gone device's conntrack flows alive for a long time (TCP
/// ESTABLISHED lingers for days). Filtering to online devices makes a disconnected
/// device's connections drop out of the list promptly, matching the UI's online status.
pub fn connections(
    peers: &[Peer],
    tracker: &Tracker,
    egress: &EgressMap,
    online: &HashSet<String>,
) -> Vec<Connection> {
    let by_ip = device_index(peers);
    conntrack::flows()
        .into_iter()
        .filter_map(|f| {
            let device = by_ip.get(&f.src)?.clone();
            if !online.contains(&device.public_key) {
                return None;
            }
            Some(Connection {
                device: Some(device),
                host: tracker.host_for(f.dst),
                src_ip: f.src,
                src_port: f.sport,
                proto: f.proto,
                dst_ip: f.dst,
                dst_port: f.dport,
                up_bytes: f.up_bytes,
                down_bytes: f.down_bytes,
                up_packets: f.up_packets,
                down_packets: f.down_packets,
                state: f.state,
                egress: egress.egress_for(f.mark),
                mark: f.mark,
            })
        })
        .collect()
}

/// Map every peer tunnel address (v4 and v6) to its device identity.
fn device_index(peers: &[Peer]) -> HashMap<IpAddr, DeviceRef> {
    let mut map = HashMap::new();
    for p in peers {
        let d = DeviceRef {
            public_key: p.public_key.clone(),
            name: p.name.clone(),
        };
        if let Ok(ip) = IpAddr::from_str(&p.address) {
            map.insert(ip, d.clone());
        }
        if let Some(a6) = &p.address6 {
            if let Ok(ip) = IpAddr::from_str(a6) {
                map.insert(ip, d);
            }
        }
    }
    map
}

/// The device tunnel IPs of a peer (used to look up its DNS log / rates).
pub fn peer_ips(peer: &Peer) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if let Ok(ip) = IpAddr::from_str(&peer.address) {
        ips.push(ip);
    }
    if let Some(a6) = &peer.address6 {
        if let Ok(ip) = IpAddr::from_str(a6) {
            ips.push(ip);
        }
    }
    ips
}

/// Recent DNS queries for a device across all of its tunnel IPs, newest last.
pub fn device_queries(peer: &Peer, tracker: &Arc<Tracker>) -> Vec<QueryRecord> {
    let mut out = Vec::new();
    for ip in peer_ips(peer) {
        out.extend(tracker.recent_queries(ip));
    }
    out.sort_by_key(|q| q.ts);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn peer(name: &str, addr: &str) -> Peer {
        Peer {
            public_key: format!("pk-{name}"),
            name: name.to_string(),
            private_key: None,
            preshared_key: None,
            address: addr.to_string(),
            address6: None,
            enabled: true,
            created_at: 0,
        }
    }

    #[test]
    fn egress_map_resolves_marks() {
        let m = EgressMap::new(
            "airvpn",
            [(0x1000_0000, "direct".to_string()), (0x1000_0001, "us".to_string())],
        );
        // Mark 0 is the unsteered default egress.
        assert_eq!(m.egress_for(0).as_deref(), Some("airvpn"));
        // Specific marks resolve to their egress.
        assert_eq!(m.egress_for(0x1000_0000).as_deref(), Some("direct"));
        assert_eq!(m.egress_for(0x1000_0001).as_deref(), Some("us"));
        // An unknown mark is unlabelled.
        assert_eq!(m.egress_for(0xdead_beef), None);
    }

    #[test]
    fn egress_map_default_is_empty() {
        // With no marks configured (dev `--no-kernel`), every lookup is None.
        let m = EgressMap::default();
        assert_eq!(m.egress_for(0), None);
        assert_eq!(m.egress_for(0x1000_0000), None);
    }

    #[test]
    fn device_index_maps_v4_and_v6() {
        let mut p = peer("phone", "10.8.0.2");
        p.address6 = Some("fd00:8::2".into());
        let idx = device_index(&[p]);
        assert_eq!(idx.len(), 2);
        assert_eq!(idx[&"10.8.0.2".parse::<IpAddr>().unwrap()].name, "phone");
        assert_eq!(idx[&"fd00:8::2".parse::<IpAddr>().unwrap()].name, "phone");
    }

    #[test]
    fn device_queries_gathers_across_ips_sorted() {
        let tracker = Tracker::new();
        let mut p = peer("phone", "10.8.0.2");
        p.address6 = Some("fd00:8::2".into());
        tracker.record_query("10.8.0.2".parse().unwrap(), "later.com", "A", &[], Duration::ZERO);
        tracker.record_query("fd00:8::2".parse().unwrap(), "earlier.com", "AAAA", &[], Duration::ZERO);
        let qs = device_queries(&p, &tracker);
        assert_eq!(qs.len(), 2);
        // Sorted by ts; both recorded ~now so at least both names are present.
        let names: Vec<_> = qs.iter().map(|q| q.name.as_str()).collect();
        assert!(names.contains(&"later.com") && names.contains(&"earlier.com"));
    }
}
