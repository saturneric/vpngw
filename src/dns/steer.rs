//! What the resolver has steered, and for how long.
//!
//! The kernel's dynamic nftables sets are the working copy, but they are not a *record*: they
//! hold addresses with a timeout and no idea which name put them there. That gap is why
//! `firewall::apply` — which the controller uses whenever the table is missing entirely — takes
//! every resolver-learned element with it, and a client holding a cached answer keeps opening
//! connections to an address that has silently lost its egress. `Tracker::cached_labels` was
//! written for exactly this re-seed and never wired up; it also could not have done the job,
//! because it records `(IP, hostname)` and no egress.
//!
//! # Why leases rather than `domain -> ips`
//!
//! The obvious shape loses information the re-seed needs. One address is regularly reached by
//! several names — a CDN, a shared front end, two records in one CNAME chain — and those answers
//! arrive with different TTLs. Model it as a map from domain to addresses and the first name to
//! expire withdraws an address the others are still entitled to, silently moving live traffic to
//! a different egress.
//!
//! So the unit is a **lease**: one `(host, target, ip)` with its own expiry. Set membership is
//! whatever some unexpired lease justifies, which makes the awkward case fall out rather than
//! needing to be special-cased — the address survives until the *last* contribution lapses.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::EgressTarget;

/// Cap on tracked leases, so a hostile or merely enthusiastic client cannot grow this without
/// bound. Sized well above a household's working set; expired leases are swept first, so the cap
/// is only reached by genuinely live distinct answers.
const MAX_LEASES: usize = 65_536;

/// One reason an address is in a dynamic set.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    host: String,
    target: EgressTarget,
    ip: IpAddr,
}

/// Everything the resolver currently has steered.
#[derive(Debug, Default)]
pub struct SteerRegistry {
    leases: Mutex<HashMap<Key, Instant>>,
    /// Bumped on every recorded answer.
    ///
    /// The static rules carry a plan generation; this half changes on every DNS query instead,
    /// so it needs its own counter. Reported beside the generation, a reader can see which of
    /// the two moved between requests rather than assuming a rule changed when a name resolved.
    revision: std::sync::atomic::AtomicU64,
}

/// One egress's worth of live membership, ready to be written back into the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Membership {
    pub target: EgressTarget,
    pub ips: Vec<IpAddr>,
    /// The longest remaining lease among the addresses below, so a re-seed does not extend
    /// anything past the life it had already been granted.
    pub ttl: Duration,
}

impl SteerRegistry {
    pub fn new() -> SteerRegistry {
        SteerRegistry::default()
    }

    /// Record that `host` resolved to `ips` for `target`, good for `ttl`, and return the
    /// addresses whose kernel element must be (re)written.
    ///
    /// Re-resolving the same name refreshes its own lease and nothing else.
    ///
    /// An address is returned when no lease for it on this egress has at least half of `ttl`
    /// left — that is, when the kernel element is missing or would lapse before the next
    /// refresh is due. Everything else is already in the set with plenty of life, and writing it
    /// again costs an `nft` process for nothing: one hot name (re-resolved every few seconds,
    /// for an address the static rules already cover) was forking two of them a second.
    pub fn record(&self, host: &str, target: &EgressTarget, ips: &[IpAddr], ttl: Duration) -> Vec<IpAddr> {
        let now = Instant::now();
        let deadline = now + ttl;
        self.revision.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut leases = self.leases.lock().expect("steer registry");
        if leases.len() >= MAX_LEASES {
            leases.retain(|_, expires| *expires > now);
        }
        if leases.len() >= MAX_LEASES {
            // Genuinely full of live leases. Untracked, so nothing can vouch for the kernel
            // element: write all of them rather than risk letting one lapse.
            return ips.to_vec();
        }
        let fresh_until = now + ttl / 2;
        let stale: Vec<IpAddr> = ips
            .iter()
            .filter(|ip| {
                !leases
                    .iter()
                    .any(|(k, e)| k.ip == **ip && k.target == *target && *e >= fresh_until)
            })
            .copied()
            .collect();
        for ip in ips {
            let key = Key { host: host.to_ascii_lowercase(), target: target.clone(), ip: *ip };
            // Never shorten: two names with different TTLs both justify the address, and the
            // longer claim is the one that decides when it may go.
            leases
                .entry(key)
                .and_modify(|e| {
                    if deadline > *e {
                        *e = deadline;
                    }
                })
                .or_insert(deadline);
        }
        stale
    }

    /// Withdraw the leases on `ips` for `target`, because the kernel write that should have
    /// backed them failed.
    ///
    /// Without this a failed write would leave leases claiming the addresses are present, and
    /// [`SteerRegistry::record`] would skip rewriting them until half their life had passed —
    /// an hour with the default steer TTL, for an address that was never in the set at all.
    pub fn forget(&self, target: &EgressTarget, ips: &[IpAddr]) {
        let mut leases = self.leases.lock().expect("steer registry");
        leases.retain(|k, _| !(k.target == *target && ips.contains(&k.ip)));
    }

    /// Live membership per egress, expired leases swept on the way past.
    ///
    /// This is what re-seeds the dynamic sets after a full firewall re-apply. An address appears
    /// while *any* lease still justifies it, and vanishes when the last one lapses — so a
    /// re-apply after an expiry does not resurrect it.
    pub fn membership(&self) -> Vec<Membership> {
        let now = Instant::now();
        let mut leases = self.leases.lock().expect("steer registry");
        leases.retain(|_, expires| *expires > now);

        let mut by_target: HashMap<EgressTarget, (Vec<IpAddr>, Duration)> = HashMap::new();
        for (key, expires) in leases.iter() {
            let remaining = expires.saturating_duration_since(now);
            let slot = by_target.entry(key.target.clone()).or_insert((Vec::new(), Duration::ZERO));
            if !slot.0.contains(&key.ip) {
                slot.0.push(key.ip);
            }
            if remaining > slot.1 {
                slot.1 = remaining;
            }
        }
        let mut out: Vec<Membership> = by_target
            .into_iter()
            .map(|(target, (mut ips, ttl))| {
                ips.sort();
                Membership { target, ips, ttl }
            })
            .collect();
        out.sort_by(|a, b| a.target.as_str().cmp(b.target.as_str()));
        out
    }

    /// How many answers have been recorded. Monotonic for the life of the process.
    pub fn revision(&self) -> u64 {
        self.revision.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many leases are live. Diagnostic.
    pub fn len(&self) -> usize {
        let now = Instant::now();
        self.leases.lock().expect("steer registry").values().filter(|e| **e > now).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    fn direct() -> EgressTarget {
        EgressTarget::Direct
    }

    #[test]
    fn membership_groups_by_egress() {
        let r = SteerRegistry::new();
        r.record("a.example", &direct(), &[ip("10.0.0.1")], Duration::from_secs(60));
        r.record(
            "b.example",
            &EgressTarget::Upstream("vpn".into()),
            &[ip("10.0.0.2")],
            Duration::from_secs(60),
        );
        let m = r.membership();
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].target, direct());
        assert_eq!(m[0].ips, vec![ip("10.0.0.1")]);
    }

    /// The case a `domain -> ips` map gets wrong: one name lapsing must not withdraw an address
    /// another name is still entitled to.
    #[test]
    fn an_address_survives_until_its_last_contribution_expires() {
        let r = SteerRegistry::new();
        let shared = ip("10.0.0.9");
        r.record("short.example", &direct(), &[shared], Duration::from_millis(20));
        r.record("long.example", &direct(), &[shared], Duration::from_secs(60));

        std::thread::sleep(Duration::from_millis(40));
        let m = r.membership();
        assert_eq!(
            m[0].ips,
            vec![shared],
            "the short lease lapsed, but the long one still justifies the address"
        );

        // And once nothing justifies it, it goes — a re-seed must not resurrect it.
        let r2 = SteerRegistry::new();
        r2.record("only.example", &direct(), &[shared], Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(40));
        assert!(r2.membership().is_empty(), "an expired address is not re-seeded");
    }

    #[test]
    fn re_resolving_refreshes_only_its_own_lease() {
        let r = SteerRegistry::new();
        let shared = ip("10.0.0.7");
        r.record("a.example", &direct(), &[shared], Duration::from_secs(60));
        r.record("b.example", &direct(), &[shared], Duration::from_secs(1));
        r.record("b.example", &direct(), &[shared], Duration::from_secs(600));
        // One address, still one entry, and the longest claim decides its life.
        let m = r.membership();
        assert_eq!(m[0].ips, vec![shared]);
        assert!(m[0].ttl > Duration::from_secs(500));
    }

    #[test]
    fn only_addresses_short_of_half_their_life_need_a_write() {
        let r = SteerRegistry::new();
        let ttl = Duration::from_secs(7200);
        let (a, b) = (ip("10.0.0.1"), ip("10.0.0.2"));
        assert_eq!(r.record("x.example", &direct(), &[a], ttl), vec![a], "new: written");
        assert!(r.record("x.example", &direct(), &[a], ttl).is_empty(), "fresh: skipped");
        assert_eq!(
            r.record("x.example", &direct(), &[a, b], ttl),
            vec![b],
            "only the address the set does not hold yet"
        );
        assert!(
            r.record("y.example", &direct(), &[a], ttl).is_empty(),
            "another name's live lease already keeps the element alive"
        );
        assert_eq!(
            r.record("x.example", &EgressTarget::Upstream("vpn".into()), &[a], ttl),
            vec![a],
            "a lease on one egress says nothing about another egress's set"
        );
    }

    #[test]
    fn a_lease_past_half_its_life_is_rewritten() {
        let r = SteerRegistry::new();
        let a = ip("10.0.0.1");
        r.record("x.example", &direct(), &[a], Duration::from_millis(40));
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(
            r.record("x.example", &direct(), &[a], Duration::from_millis(40)),
            vec![a],
            "a refresh must reach the kernel before the element lapses"
        );
    }

    #[test]
    fn a_failed_write_is_forgotten_so_the_next_answer_retries() {
        let r = SteerRegistry::new();
        let a = ip("10.0.0.1");
        let ttl = Duration::from_secs(7200);
        r.record("x.example", &direct(), &[a], ttl);
        r.forget(&direct(), &[a]);
        assert_eq!(r.record("x.example", &direct(), &[a], ttl), vec![a]);
    }

    #[test]
    fn a_name_is_matched_case_insensitively() {
        let r = SteerRegistry::new();
        r.record("Example.COM", &direct(), &[ip("10.0.0.3")], Duration::from_secs(60));
        r.record("example.com", &direct(), &[ip("10.0.0.3")], Duration::from_secs(60));
        assert_eq!(r.len(), 1, "one host, one lease");
    }
}
