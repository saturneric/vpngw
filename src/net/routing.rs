//! Policy routing for split egress.
//!
//! Each egress owns a routing table holding its default route:
//!   * `main` (id 254) — the host's normal default route = the DIRECT path.
//!   * one auto-allocated table per upstream (see [`crate::net::tables`]) —
//!     `default dev wgvpnN` = a TUNNEL path.
//!
//! `ip rule`s (all evaluated before the catch-all) wire marked client flows to them:
//!   * `fwmark <direct>     -> table main`      — nft marks direct flows.
//!   * `fwmark <upstream_i> -> table <table_i>` — nft marks flows steered to upstream i.
//!   * `iif wg0             -> table <default>` (priority 200, fallthrough) — the rest.
//!
//! So client traffic defaults to the `default` egress's table; nft marks carve out
//! direct and per-upstream steering. If an upstream is down its default route is gone
//! and traffic to its table has nowhere to go — fail-closed at the routing layer,
//! reinforced by the nft kill-switch.

use anyhow::{Context, Result};
use tracing::info;

use crate::config::{Config, TABLE_MAIN};
use crate::net::marks::Marks;
use crate::net::tables::Tables;

/// Rule priorities: mark rules must be evaluated before the catch-all fallthrough.
const PRIO_MARK: u32 = 100;
const PRIO_FALLTHROUGH: u32 = 200;

/// Install each upstream's default route plus the fwmark and fallthrough policy rules.
/// Idempotent.
pub async fn apply(cfg: &Config, marks: &Marks, tables: &Tables) -> Result<()> {
    let handle = crate::netlink::connect()?;

    // Purge any prior generation of *our* rules first, so a table id that changed between
    // runs can't strand a stale `fwmark -> old_table` / `iif -> old_table` rule alongside
    // the current one (they'd coexist at the same priority forever). Our marks and wg iface
    // are stable, so this only ever removes rules we installed; the current set is re-added
    // immediately below.
    let purged =
        crate::netlink::purge_our_rules(&handle, &our_marks(cfg, marks), &cfg.server.wg.interface)
            .await?;
    if purged > 0 {
        info!(rules = purged, "purged stale policy rules from a previous generation");
    }

    // Per-upstream: `default dev wgvpnN` in its table + `fwmark <mark> -> table`.
    for up in &cfg.upstreams {
        let idx = crate::netlink::link_index(&handle, &up.interface)
            .await?
            .ok_or_else(|| anyhow::anyhow!("upstream interface {} not found", up.interface))?;
        let table = tables.upstream(&up.name);
        for v6 in [false, true] {
            crate::netlink::add_default_route(&handle, idx, table, v6).await?;
            crate::netlink::add_fwmark_rule(&handle, marks.upstream(&up.name), table, PRIO_MARK, v6)
                .await?;
        }
    }

    // fwmark <direct> -> main (direct path).
    for v6 in [false, true] {
        crate::netlink::add_fwmark_rule(&handle, marks.direct(), TABLE_MAIN, PRIO_MARK, v6).await?;
    }

    // iif wg0 -> default egress table (path for unmarked client traffic).
    let default_table = tables.table_for(&cfg.default_egress());
    for v6 in [false, true] {
        crate::netlink::add_iif_rule(&handle, &cfg.server.wg.interface, default_table, PRIO_FALLTHROUGH, v6)
            .await?;
    }

    info!(
        upstreams = cfg.upstreams.len(),
        default_table,
        fwmark_direct = format_args!("{:#x}", marks.direct()),
        "policy routing installed"
    );
    Ok(())
}

/// Remove every policy rule this daemon installed — the fwmark and `iif` rules from
/// [`apply`] — restoring the host's plain routing. Called on a full teardown (interactive
/// exit / `--teardown-on-exit`), alongside the nftables teardown. The per-upstream routing
/// *tables* (their default routes) are left as-is: with no rule pointing at them they're
/// inert, and they're re-populated idempotently on the next start.
pub async fn teardown(cfg: &Config, marks: &Marks) -> Result<()> {
    let handle = crate::netlink::connect()?;
    let purged =
        crate::netlink::purge_our_rules(&handle, &our_marks(cfg, marks), &cfg.server.wg.interface)
            .await?;
    info!(rules = purged, "policy rules removed");
    Ok(())
}

/// The set of fwmarks this daemon owns: the direct path plus every upstream. Used both to
/// install rules and to recognize our own rules for purging (stale generations / teardown).
fn our_marks(cfg: &Config, marks: &Marks) -> std::collections::HashSet<u32> {
    let mut set = std::collections::HashSet::new();
    set.insert(marks.direct());
    for up in &cfg.upstreams {
        set.insert(marks.upstream(&up.name));
    }
    set
}

/// Determine the physical uplink interface used for direct egress: honor an explicit
/// `routing.uplink`, else read the IPv4 default route's interface from `/proc/net/route`.
pub fn uplink(cfg: &Config) -> Result<String> {
    if let Some(u) = &cfg.routing.uplink {
        return Ok(u.clone());
    }
    let table = std::fs::read_to_string("/proc/net/route")
        .context("reading /proc/net/route to detect uplink")?;
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        // Columns: Iface Destination Gateway Flags RefCnt Use Metric Mask ...
        // The default route has Destination and Mask both 0.
        if f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000" {
            return Ok(f[0].to_string());
        }
    }
    anyhow::bail!("could not detect a default-route uplink; set routing.uplink in config")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn uplink_honors_explicit_config() {
        let mut cfg = Config::load(std::path::Path::new("config.example.yaml")).unwrap();
        cfg.routing.uplink = Some("eth7".into());
        assert_eq!(uplink(&cfg).unwrap(), "eth7");
    }

    #[test]
    fn rule_priorities_are_ordered() {
        // Mark rules must evaluate before the catch-all fallthrough.
        assert!(PRIO_MARK < PRIO_FALLTHROUGH);
    }
}
