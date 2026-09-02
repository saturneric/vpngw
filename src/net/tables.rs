//! Automatic routing-table id allocation for upstream egress tables.
//!
//! Each upstream tunnel owns a routing table holding its `default` route; an `ip rule`
//! fwmark sends marked client flows to it (see [`crate::net::routing`]). Like the fwmarks
//! ([`crate::net::marks`]), the table *ids* are an internal detail with the same three
//! requirements:
//!   * consistent between the routes and the ip rules within a run,
//!   * stable across restarts — policy rules are added idempotently and never torn down,
//!     so a changed id would strand routes in the old table, and
//!   * free of collisions with tables other tools on the host use for their own policy
//!     routing (wg-quick, Tailscale, ...).
//!
//! So table ids aren't configured by hand either. We allocate one per upstream
//! automatically — a value not already referenced by an `ip rule`, chosen once and
//! persisted in the state store — exactly as fwmarks are. The direct egress always uses
//! the kernel's `main` table (254), never an allocated one.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use rand::Rng;
use tracing::info;

use crate::config::{Config, EgressTarget, TABLE_MAIN};
use crate::state::Store;

/// Allocated table ids are drawn from this range: a high prefix (`0x2000_0000`) that clears
/// the kernel's reserved small ids (`main` 254, `local` 255, `default` 253) and the low
/// custom-table ids tools like wg-quick and Tailscale use — so collisions are unlikely even
/// before the `ip rule` scan and impossible with anything the scan sees. A distinct nibble
/// from the fwmark range (`0x1...`) keeps tables and marks visually separable in logs.
const TABLE_MIN: u32 = 0x2000_0000;
const TABLE_MAX: u32 = 0x2fff_ffff;

/// The resolved routing table id for every upstream, by name. (Direct uses `main`.)
#[derive(Debug, Clone)]
pub struct Tables {
    by_upstream: HashMap<String, u32>,
}

impl Tables {
    /// Resolve every upstream's table id, reusing persisted ids and allocating fresh ones
    /// (avoiding ids already referenced by an `ip rule`) for upstreams without one. Newly
    /// allocated ids are persisted so they stay stable across restarts.
    pub async fn resolve(cfg: &Config, store: &Store) -> Result<Tables> {
        let handle = crate::netlink::connect()?;
        let used = crate::netlink::used_tables(&handle).await?;
        Tables::allocate(cfg, store, used)
    }

    /// The allocation half, with the kernel already asked which table ids are taken.
    ///
    /// See [`crate::net::marks::Marks::allocate`] for why this is separate: the store is not
    /// `Sync`, so a `Send` future cannot hold a guard on it across an await.
    pub fn allocate(cfg: &Config, store: &Store, used: HashSet<u32>) -> Result<Tables> {
        let mut used = used;
        // Never hand out a kernel-reserved table id.
        used.extend([0, 253, TABLE_MAIN, 255]);

        // Pass 1: adopt persisted ids and seed `used` so fresh allocations avoid them.
        let mut assigned: HashMap<String, u32> = HashMap::new();
        for up in &cfg.upstreams {
            if let Some(table) = store.get_table(&up.name)? {
                used.insert(table);
                assigned.insert(up.name.clone(), table);
            }
        }

        // Pass 2: allocate and persist an id for any upstream still missing one.
        for up in &cfg.upstreams {
            if assigned.contains_key(&up.name) {
                continue;
            }
            let table = alloc(&used);
            used.insert(table);
            store.set_table(&up.name, table)?;
            assigned.insert(up.name.clone(), table);
            info!(slot = %up.name, table, "allocated routing table");
        }

        Ok(Tables { by_upstream: assigned })
    }

    /// Read the already-allocated table ids straight from the store, without touching
    /// netlink and without allocating anything new. See [`crate::net::marks::Marks::from_store`].
    pub fn from_store(cfg: &Config, store: &Store) -> Result<Tables> {
        let mut by_upstream = HashMap::new();
        for up in &cfg.upstreams {
            let table = store.get_table(&up.name)?.ok_or_else(|| {
                anyhow::anyhow!("no persisted routing table for upstream {:?}", up.name)
            })?;
            by_upstream.insert(up.name.clone(), table);
        }
        Ok(Tables { by_upstream })
    }

    /// Deterministic ids for side-effect-free previews (tests): no store and no kernel
    /// scan, so the numbers are placeholders — only their structure matters.
    pub fn preview(cfg: &Config) -> Tables {
        let by_upstream = cfg
            .upstreams
            .iter()
            .enumerate()
            .map(|(i, u)| (u.name.clone(), TABLE_MIN + i as u32))
            .collect();
        Tables { by_upstream }
    }

    /// The table id for the upstream named `name` (falls back to `main`, which never
    /// happens for a validated config where every upstream is resolved).
    pub fn upstream(&self, name: &str) -> Option<u32> {
        self.by_upstream.get(name).copied()
    }

    /// The table holding an egress target's default route: `main` for direct, else the
    /// upstream's allocated id.
    pub fn table_for(&self, target: &EgressTarget) -> Option<u32> {
        match target {
            EgressTarget::Direct => Some(TABLE_MAIN),
            EgressTarget::Upstream(name) => self.upstream(name),
        }
    }
}

/// Draw a random table id in the safe range that isn't already taken.
fn alloc(used: &HashSet<u32>) -> u32 {
    let mut rng = rand::thread_rng();
    loop {
        let table = rng.gen_range(TABLE_MIN..=TABLE_MAX);
        if !used.contains(&table) {
            return table;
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
        let t = Tables::preview(&cfg);
        assert_eq!(t.upstream("airvpn"), Some(TABLE_MIN));
        // Direct always resolves to main, never an allocated id.
        assert_eq!(t.table_for(&EgressTarget::Direct), Some(TABLE_MAIN));
        assert_eq!(t.table_for(&EgressTarget::Upstream("airvpn".into())), Some(TABLE_MIN));
    }

    #[test]
    fn preview_upstreams_are_sequential_and_unique() {
        let mut cfg = cfg();
        let mut second = cfg.upstreams[0].clone();
        second.name = "us".into();
        second.interface = "wgvpn1".into();
        cfg.upstreams.push(second);
        let t = Tables::preview(&cfg);
        assert_eq!(t.upstream("airvpn"), Some(TABLE_MIN));
        assert_eq!(t.upstream("us"), Some(TABLE_MIN + 1));
        assert_ne!(t.upstream("airvpn"), t.upstream("us"));
    }

    #[test]
    fn unknown_upstream_is_none_not_main() {
        // Must not silently resolve to `main`: that would send this upstream's traffic out
        // the host's ordinary default route instead of its tunnel.
        let t = Tables::preview(&cfg());
        assert_eq!(t.upstream("does-not-exist"), None);
        assert_eq!(t.table_for(&EgressTarget::Upstream("does-not-exist".into())), None);
    }

    #[test]
    fn alloc_never_returns_a_used_or_reserved_table() {
        // Reserve a spread of ids; alloc must skip all of them across many draws.
        let used: HashSet<u32> = (0..10_000).map(|i| TABLE_MIN + i * 7).collect();
        for _ in 0..10_000 {
            let t = alloc(&used);
            assert!(!used.contains(&t), "alloc returned a reserved id {t:#x}");
            assert!((TABLE_MIN..=TABLE_MAX).contains(&t), "id {t:#x} out of range");
        }
    }
}
