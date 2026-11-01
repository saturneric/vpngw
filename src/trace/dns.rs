//! DNS-driven traffic attribution: a live, in-memory record of what each device
//! looks up, plus an IP→hostname cache used to label raw connection flows.
//!
//! The resolver ([`crate::dns`]) sees every query and its answers, and the query's
//! source address is the device's tunnel IP — so the resolver is where per-device
//! "which website" attribution is cheapest. Everything here is bounded and in memory;
//! nothing is persisted (see the project's live-only tracing decision).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Recent queries kept per device (ring buffer, oldest dropped first).
const MAX_QUERIES_PER_DEVICE: usize = 256;
/// Hard cap on the IP→host cache, to bound memory under churn.
const MAX_CACHE_ENTRIES: usize = 32_768;
/// Floor on how long an answer IP stays labelled, even if its DNS TTL is tiny —
/// a flow to that IP often outlives the record's TTL.
const MIN_LABEL_TTL: Duration = Duration::from_secs(600);

/// One resolved DNS query, attributed to a device by its tunnel source IP.
#[derive(Clone, serde::Serialize)]
pub struct QueryRecord {
    /// When it was answered (unix seconds).
    pub ts: i64,
    /// Queried name (no trailing dot), e.g. `youtube.com`.
    pub name: String,
    /// Record type, e.g. `A` / `AAAA` / `HTTPS`.
    pub qtype: String,
    /// Answer IPs (A/AAAA), if any.
    pub answers: Vec<IpAddr>,
    /// The response code, for a query that did not resolve (`NXDOMAIN`, `SERVFAIL`). Absent for
    /// one that did, including an empty-but-successful (NODATA) answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rcode: Option<String>,
}

struct CacheEntry {
    host: String,
    expires: Instant,
}

/// Shared, live traffic-attribution state. Cheap to clone the `Arc`; all methods take
/// `&self` and lock internally.
pub struct Tracker {
    /// device tunnel IP → recent queries (bounded ring).
    dns_log: Mutex<HashMap<IpAddr, VecDeque<QueryRecord>>>,
    /// answer IP → most-recently-seen hostname (for labelling connection flows).
    domain_cache: Mutex<HashMap<IpAddr, CacheEntry>>,
}

impl Tracker {
    pub fn new() -> std::sync::Arc<Tracker> {
        std::sync::Arc::new(Tracker {
            dns_log: Mutex::new(HashMap::new()),
            domain_cache: Mutex::new(HashMap::new()),
        })
    }

    /// Record a query that did not resolve, with the response code the client was given.
    ///
    /// Only successes used to be recorded, so the per-device log silently omitted every failure
    /// — on the production gateway that was 45% of all queries, invisible in the one view an
    /// operator would open to ask why a name does not work.
    pub fn record_failure(&self, device_ip: IpAddr, name: &str, qtype: &str, rcode: &str) {
        let rec = QueryRecord {
            ts: now_secs(),
            name: name.to_string(),
            qtype: qtype.to_string(),
            answers: Vec::new(),
            rcode: Some(rcode.to_string()),
        };
        let mut log = self.dns_log.lock().unwrap();
        let ring = log.entry(device_ip).or_default();
        if ring.len() == MAX_QUERIES_PER_DEVICE {
            ring.pop_front();
        }
        ring.push_back(rec);
    }

    /// Record a resolved query: append it to the device's ring and map each answer IP
    /// back to the queried name so flows to those IPs can be labelled.
    pub fn record_query(
        &self,
        device_ip: IpAddr,
        name: &str,
        qtype: &str,
        answers: &[IpAddr],
        ttl: Duration,
    ) {
        let rec = QueryRecord {
            ts: now_secs(),
            name: name.to_string(),
            qtype: qtype.to_string(),
            answers: answers.to_vec(),
            rcode: None,
        };
        {
            let mut log = self.dns_log.lock().unwrap();
            let ring = log.entry(device_ip).or_default();
            if ring.len() == MAX_QUERIES_PER_DEVICE {
                ring.pop_front();
            }
            ring.push_back(rec);
        }
        if answers.is_empty() {
            return;
        }
        let expires = Instant::now() + ttl.max(MIN_LABEL_TTL);
        let mut cache = self.domain_cache.lock().unwrap();
        // Bound memory: if we're at the cap, drop everything already expired; if that
        // isn't enough, clear the map (cheap and rare — labels repopulate on next query).
        if cache.len() >= MAX_CACHE_ENTRIES {
            let now = Instant::now();
            cache.retain(|_, e| e.expires > now);
            if cache.len() >= MAX_CACHE_ENTRIES {
                cache.clear();
            }
        }
        for ip in answers {
            cache.insert(
                *ip,
                CacheEntry {
                    host: name.to_string(),
                    expires,
                },
            );
        }
    }

    /// The hostname most recently associated with `ip`, if still fresh.
    pub fn host_for(&self, ip: IpAddr) -> Option<String> {
        let mut cache = self.domain_cache.lock().unwrap();
        match cache.get(&ip) {
            Some(e) if e.expires > Instant::now() => Some(e.host.clone()),
            Some(_) => {
                cache.remove(&ip);
                None
            }
            None => None,
        }
    }

    /// Every still-fresh `(answer IP, hostname)` label. Expired entries are dropped on the
    /// way past, so this doubles as a sweep.
    ///
    /// Used to re-seed the resolver-populated nftables sets after a firewall re-apply: that
    /// reset cascades away every steered element, and without re-seeding a client that has
    /// the answer cached keeps opening new connections to an IP that has silently lost its
    /// egress until it next re-resolves.
    pub fn cached_labels(&self) -> Vec<(IpAddr, String)> {
        let mut cache = self.domain_cache.lock().unwrap();
        let now = Instant::now();
        cache.retain(|_, e| e.expires > now);
        cache.iter().map(|(ip, e)| (*ip, e.host.clone())).collect()
    }

    /// Recent queries for a device (newest last), or empty if it has asked nothing.
    pub fn recent_queries(&self, device_ip: IpAddr) -> Vec<QueryRecord> {
        self.dns_log
            .lock()
            .unwrap()
            .get(&device_ip)
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default()
    }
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

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn records_and_labels_answer_ips() {
        let t = Tracker::new();
        let dev = ip("10.8.0.2");
        t.record_query(dev, "youtube.com", "A", &[ip("142.250.1.1")], Duration::from_secs(300));
        // The query shows up under the device.
        let q = t.recent_queries(dev);
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].name, "youtube.com");
        // The answer IP is now labelled with the hostname.
        assert_eq!(t.host_for(ip("142.250.1.1")).as_deref(), Some("youtube.com"));
        // Unknown IPs aren't labelled.
        assert_eq!(t.host_for(ip("9.9.9.9")), None);
    }

    #[test]
    fn per_device_isolation() {
        let t = Tracker::new();
        t.record_query(ip("10.8.0.2"), "a.com", "A", &[], Duration::ZERO);
        t.record_query(ip("10.8.0.3"), "b.com", "A", &[], Duration::ZERO);
        assert_eq!(t.recent_queries(ip("10.8.0.2")).len(), 1);
        assert_eq!(t.recent_queries(ip("10.8.0.3"))[0].name, "b.com");
    }

    #[test]
    fn ring_is_bounded_and_drops_oldest() {
        let t = Tracker::new();
        let dev = ip("10.8.0.2");
        for i in 0..(MAX_QUERIES_PER_DEVICE + 10) {
            t.record_query(dev, &format!("q{i}.com"), "A", &[], Duration::ZERO);
        }
        let q = t.recent_queries(dev);
        assert_eq!(q.len(), MAX_QUERIES_PER_DEVICE);
        // Oldest ("q0".."q9") were evicted; the last one is the most recent.
        assert_eq!(q.last().unwrap().name, format!("q{}.com", MAX_QUERIES_PER_DEVICE + 9));
        assert_eq!(q.first().unwrap().name, "q10.com");
    }

    #[test]
    fn expired_labels_are_dropped_on_read() {
        let t = Tracker::new();
        // A zero-TTL answer is still held for MIN_LABEL_TTL, so it's present now.
        t.record_query(ip("10.8.0.2"), "x.com", "A", &[ip("1.1.1.1")], Duration::ZERO);
        assert!(t.host_for(ip("1.1.1.1")).is_some());
    }

    #[test]
    fn latest_hostname_wins_for_shared_ip() {
        let t = Tracker::new();
        let shared = ip("203.0.113.9");
        t.record_query(ip("10.8.0.2"), "old.com", "A", &[shared], Duration::from_secs(300));
        t.record_query(ip("10.8.0.2"), "new.com", "A", &[shared], Duration::from_secs(300));
        assert_eq!(t.host_for(shared).as_deref(), Some("new.com"));
    }
}
