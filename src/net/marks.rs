//! Automatic fwmark allocation for policy routing.
//!
//! Client flows are steered into per-egress routing tables by fwmark: nftables marks a
//! flow (`meta mark set N`) and an `ip rule fwmark N -> table T` sends it to that
//! egress's table (see [`crate::net::firewall`] and [`crate::net::routing`]). The mark
//! *values* are an internal detail with three requirements:
//!   * consistent between the nft ruleset and the ip rules within a run,
//!   * stable across restarts — policy rules are added idempotently and never torn
//!     down, so a changed mark would leave a stale rule behind, and
//!   * free of collisions with marks other tools on the host already use for their own
//!     policy routing (Tailscale, wg-quick, ...).
//!
//! So marks aren't configured by hand. We allocate one per egress automatically: a
//! random value not already present in `ip rule`, chosen once and persisted in the
//! state store (mirroring how the server's `auto` key is persisted on first boot).

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use rand::Rng;
use tracing::info;

use crate::config::Config;
use crate::state::Store;

/// Slot key for the direct-egress mark (upstreams use their `name` as the slot).
pub const DIRECT_SLOT: &str = "direct";

/// Random marks are drawn from this range: a high bit (0x1000_0000) that neither the
/// kernel's small table ids, wg-quick's table-numbered marks, nor Tailscale's
/// 0x00ff_0000 mark byte touch — so collisions are unlikely even before the `ip rule`
/// scan, and impossible with anything the scan sees.
const MARK_MIN: u32 = 0x1000_0000;
const MARK_MAX: u32 = 0x1fff_ffff;

/// The resolved fwmark for each egress: the direct path and every upstream by name.
#[derive(Debug, Clone)]
pub struct Marks {
    direct: u32,
    by_upstream: HashMap<String, u32>,
}

impl Marks {
    /// Resolve every egress's fwmark, reusing persisted marks and allocating fresh
    /// random ones (avoiding marks already used by any `ip rule`) for slots without one.
    /// Newly allocated marks are persisted so they stay stable across restarts.
    pub async fn resolve(cfg: &Config, store: &Store) -> Result<Marks> {
        let handle = crate::netlink::connect()?;
        let used = crate::netlink::used_fwmarks(&handle).await?;
        Marks::allocate(cfg, store, used)
    }

    /// The allocation half, with the kernel already asked which marks are taken.
    ///
    /// Split out because the store is not `Sync` — it holds a rusqlite connection — so a guard
    /// on it cannot be held across an `.await` in a future that has to be `Send`. An API handler
    /// is exactly that, so it reads the kernel first and then does all of the store work without
    /// yielding.
    pub fn allocate(cfg: &Config, store: &Store, used: HashSet<u32>) -> Result<Marks> {
        let mut used = used;

        // Every slot needing a mark: the direct path plus one per upstream.
        let slots: Vec<String> = std::iter::once(DIRECT_SLOT.to_string())
            .chain(cfg.upstreams.iter().map(|u| u.name.clone()))
            .collect();

        // Pass 1: adopt persisted marks and seed `used` so fresh allocations avoid them.
        let mut assigned: HashMap<String, u32> = HashMap::new();
        for slot in &slots {
            if let Some(mark) = store.get_fwmark(slot)? {
                used.insert(mark);
                assigned.insert(slot.clone(), mark);
            }
        }

        // Pass 2: allocate and persist a mark for any slot still missing one.
        for slot in &slots {
            if assigned.contains_key(slot) {
                continue;
            }
            let mark = alloc(&used);
            used.insert(mark);
            store.set_fwmark(slot, mark)?;
            assigned.insert(slot.clone(), mark);
            info!(slot, mark = format_args!("{mark:#x}"), "allocated fwmark");
        }

        let direct = assigned[DIRECT_SLOT];
        let by_upstream = cfg
            .upstreams
            .iter()
            .map(|u| (u.name.clone(), assigned[&u.name]))
            .collect();
        Ok(Marks { direct, by_upstream })
    }

    /// Read the already-allocated marks straight from the store, without touching netlink
    /// and without allocating anything new.
    ///
    /// For read-only consumers — the health check, the traffic tracer — that need the marks
    /// the running daemon actually installed. Errors if a slot has no persisted mark, since
    /// guessing one would misattribute (or mis-route) traffic.
    pub fn from_store(cfg: &Config, store: &Store) -> Result<Marks> {
        let direct = store
            .get_fwmark(DIRECT_SLOT)?
            .ok_or_else(|| anyhow::anyhow!("no persisted fwmark for the direct egress"))?;
        let mut by_upstream = HashMap::new();
        for up in &cfg.upstreams {
            let mark = store
                .get_fwmark(&up.name)?
                .ok_or_else(|| anyhow::anyhow!("no persisted fwmark for upstream {:?}", up.name))?;
            by_upstream.insert(up.name.clone(), mark);
        }
        Ok(Marks { direct, by_upstream })
    }

    /// Deterministic marks for side-effect-free previews (`--dump-nft`, tests): no store
    /// and no kernel scan, so the numbers are placeholders — only their structure matters.
    pub fn preview(cfg: &Config) -> Marks {
        let by_upstream = cfg
            .upstreams
            .iter()
            .enumerate()
            .map(|(i, u)| (u.name.clone(), MARK_MIN + 1 + i as u32))
            .collect();
        Marks { direct: MARK_MIN, by_upstream }
    }

    /// The fwmark for the direct (non-VPN) egress.
    pub fn direct(&self) -> u32 {
        self.direct
    }

    /// The fwmark for the upstream named `name`, or `None` if no mark was resolved for it.
    ///
    /// Deliberately *not* defaulted. This used to fall back to the direct mark, which meant
    /// a name that failed to resolve routed that upstream's traffic out the uplink stamped
    /// as direct — indistinguishable, to the kill-switch, from genuinely-direct traffic. A
    /// silent VPN bypass is the one failure this daemon must never have, so callers are
    /// forced to handle the missing case.
    pub fn upstream(&self, name: &str) -> Option<u32> {
        self.by_upstream.get(name).copied()
    }
}

/// Draw a random mark in the safe range that isn't already taken.
fn alloc(used: &HashSet<u32>) -> u32 {
    let mut rng = rand::thread_rng();
    loop {
        let mark = rng.gen_range(MARK_MIN..=MARK_MAX);
        if !used.contains(&mark) {
            return mark;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn cfg() -> Config {
        Config::load(std::path::Path::new("config.example.yaml")).unwrap()
    }

    #[test]
    fn preview_is_deterministic_and_structured() {
        let cfg = cfg();
        let m = Marks::preview(&cfg);
        // Direct gets the base value; each upstream a distinct value above it.
        assert_eq!(m.direct(), MARK_MIN);
        assert_eq!(m.upstream("airvpn"), Some(MARK_MIN + 1));
        // All marks distinct and inside the safe range.
        let mut all = vec![m.direct()];
        for up in &cfg.upstreams {
            all.push(m.upstream(&up.name).expect("every configured upstream gets a mark"));
        }
        for &mark in &all {
            assert!((MARK_MIN..=MARK_MAX).contains(&mark), "mark {mark:#x} out of range");
        }
        let unique: HashSet<_> = all.iter().collect();
        assert_eq!(unique.len(), all.len(), "marks must be collision-free");
    }

    #[test]
    fn preview_upstreams_are_sequential_and_unique() {
        // Two upstreams get MARK_MIN+1 and MARK_MIN+2.
        let mut cfg = cfg();
        let mut second = cfg.upstreams[0].clone();
        second.name = "us".into();
        second.interface = "wgvpn1".into();
        cfg.upstreams.push(second);
        let m = Marks::preview(&cfg);
        assert_eq!(m.upstream("airvpn"), Some(MARK_MIN + 1));
        assert_eq!(m.upstream("us"), Some(MARK_MIN + 2));
        assert_ne!(m.upstream("airvpn"), m.upstream("us"));
    }

    #[test]
    fn unknown_upstream_is_none_not_direct() {
        // Must not silently resolve to the direct mark: that would route this upstream's
        // traffic out the uplink wearing the direct mark, which the kill-switch permits.
        let m = Marks::preview(&cfg());
        assert_eq!(m.upstream("does-not-exist"), None);
    }

    #[test]
    fn alloc_never_returns_a_used_mark() {
        // Reserve a spread of marks; alloc must skip all of them across many draws.
        // (The safe range is ~268M wide, so a modest reserved set never starves it.)
        let used: HashSet<u32> = (0..10_000).map(|i| MARK_MIN + i * 7).collect();
        for _ in 0..10_000 {
            let m = alloc(&used);
            assert!(!used.contains(&m), "alloc returned a reserved mark {m:#x}");
            assert!((MARK_MIN..=MARK_MAX).contains(&m), "mark {m:#x} out of range");
        }
    }

    #[test]
    fn alloc_returns_range_value_when_unconstrained() {
        let used = HashSet::new();
        for _ in 0..1000 {
            let m = alloc(&used);
            assert!((MARK_MIN..=MARK_MAX).contains(&m));
        }
    }
}
