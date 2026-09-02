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
//!
//! The rules themselves are derived as pure data on [`crate::net::plan::PolicyPlan`]; this
//! module owns their *types* plus uplink detection. Installing them is
//! [`crate::actors::routing`]'s job and predicting their effect is [`crate::net::sim`]'s, so
//! both sides of "where does this packet go" are driven by one definition.

use anyhow::{Context, Result};
use vpngw_evidence::ids::{StableIdentity, StableKey};
use vpngw_evidence::records::{RuleRecord, SelectorRecord};

use crate::config::{Config, TABLE_MAIN};
use crate::net::marks::Marks;
use crate::net::tables::Tables;

/// Rule priorities: mark rules must be evaluated before the catch-all fallthrough.
pub const PRIO_MARK: u32 = 100;
pub const PRIO_FALLTHROUGH: u32 = 200;

/// What a [`PolicyRule`] matches on. Mirrors the two `ip rule` selectors this daemon uses.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Selector {
    /// `ip rule fwmark <m>` — a flow nftables has stamped with an egress mark.
    FwMark(u32),
    /// `ip rule iif <name>` — the catch-all for unmarked client traffic.
    Iif(String),
}

/// One `ip rule` this daemon installs: "traffic matching `selector` looks up `table`".
///
/// Produced by [`policy_rules`], consumed both by [`apply`] (which programs it via netlink)
/// and by the egress oracle in [`crate::net::sim`] (which replays it). Keeping one source of
/// truth is the point: a policy change moves the kernel and the oracle's assertions
/// together, so the two cannot silently diverge.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
pub struct PolicyRule {
    pub selector: Selector,
    pub table: u32,
    pub priority: u32,
}

impl std::fmt::Display for PolicyRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.selector {
            Selector::FwMark(m) => {
                write!(f, "fwmark {m:#x} -> table {} prio {}", self.table, self.priority)
            }
            Selector::Iif(i) => {
                write!(f, "iif {i} -> table {} prio {}", self.table, self.priority)
            }
        }
    }
}

impl PolicyRule {
    /// This rule as evidence.
    pub fn record(&self) -> RuleRecord {
        RuleRecord {
            selector: match &self.selector {
                Selector::FwMark(m) => SelectorRecord::FwMark { mark: *m },
                Selector::Iif(i) => SelectorRecord::Iif { iface: i.clone() },
            },
            table: self.table,
            priority: self.priority,
        }
    }
}

/// A rule's identity for verification: what it selects on, and where it sends what it matches.
///
/// Delegated to the evidence record rather than written twice. The verifier compares these
/// keys against ones an action carries, so two definitions that drifted apart would silently
/// stop matching — and an invariant that matches nothing reports nothing.
impl StableIdentity for PolicyRule {
    fn stable_key(&self) -> StableKey {
        self.record().stable_key()
    }
}

impl PolicyRule {
    /// `ip rule fwmark <mark> lookup <table>` at the mark priority.
    pub fn fwmark(mark: u32, table: u32) -> PolicyRule {
        PolicyRule { selector: Selector::FwMark(mark), table, priority: PRIO_MARK }
    }

    /// `ip rule iif <iface> lookup <table>` at the fallthrough priority — the catch-all for
    /// client traffic nftables left unmarked.
    pub fn iif(iface: &str, table: u32) -> PolicyRule {
        PolicyRule {
            selector: Selector::Iif(iface.to_string()),
            table,
            priority: PRIO_FALLTHROUGH,
        }
    }
}

/// The complete policy-rule set for a config, in evaluation order (lowest priority first).
/// Pure — no netlink, no kernel. Each rule is installed for both address families; the
/// family isn't part of the identity here because selector and table are identical for v4
/// and v6.
///
/// Errors if an upstream's mark or table can't be resolved. That used to fall back to the
/// *direct* mark and the *main* table, which silently sent VPN-intended traffic out the
/// uplink carrying the direct mark — straight past the kill-switch, which by design cannot
/// tell it apart from genuinely-direct traffic. Failing loudly is the whole point.
pub fn policy_rules(cfg: &Config, marks: &Marks, tables: &Tables) -> Result<Vec<PolicyRule>> {
    let mut out = Vec::new();

    // Per-upstream: `fwmark <mark> -> <its table>`.
    for up in &cfg.upstreams {
        let mark = marks
            .upstream(&up.name)
            .ok_or_else(|| anyhow::anyhow!("no fwmark resolved for upstream {:?}", up.name))?;
        let table = tables.upstream(&up.name).ok_or_else(|| {
            anyhow::anyhow!("no routing table resolved for upstream {:?}", up.name)
        })?;
        out.push(PolicyRule { selector: Selector::FwMark(mark), table, priority: PRIO_MARK });
    }

    // `fwmark <direct> -> main` (the direct path).
    out.push(PolicyRule {
        selector: Selector::FwMark(marks.direct()),
        table: TABLE_MAIN,
        priority: PRIO_MARK,
    });

    // `iif wg0 -> <default egress table>` — the path for unmarked client traffic.
    let default = cfg.default_egress();
    let default_table = tables.table_for(&default).ok_or_else(|| {
        anyhow::anyhow!("no routing table resolved for default egress {:?}", default.as_str())
    })?;
    out.push(PolicyRule {
        selector: Selector::Iif(cfg.server.wg.interface.clone()),
        table: default_table,
        priority: PRIO_FALLTHROUGH,
    });

    Ok(out)
}

/// Determine the physical uplink interface used for direct egress: honor an explicit
/// `routing.uplink`, else read the IPv4 default route's interface from `/proc/net/route`.
pub fn uplink(cfg: &Config) -> Result<String> {
    if let Some(u) = &cfg.routing.uplink {
        return Ok(u.clone());
    }
    let table = std::fs::read_to_string("/proc/net/route")
        .context("reading /proc/net/route to detect uplink")?;
    uplink_from_route_table(&table)
        .ok_or_else(|| anyhow::anyhow!("could not detect a default-route uplink; set routing.uplink in config"))
}

/// The interface owning the IPv4 default route in a `/proc/net/route` dump. Split out from
/// [`uplink`] so the parse is testable without a real `/proc`.
///
/// Columns: `Iface Destination Gateway Flags RefCnt Use Metric Mask …`. The default route is
/// the one whose Destination and Mask are both zero.
fn uplink_from_route_table(table: &str) -> Option<String> {
    table.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        (f.len() >= 8 && f[1] == "00000000" && f[7] == "00000000").then(|| f[0].to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, EgressTarget};

    fn example() -> Config {
        Config::load(std::path::Path::new("config.example.yaml")).unwrap()
    }

    #[test]
    fn uplink_honors_explicit_config() {
        let mut cfg = example();
        cfg.routing.uplink = Some("eth7".into());
        assert_eq!(uplink(&cfg).unwrap(), "eth7");
    }

    #[test]
    fn rule_priorities_are_ordered() {
        // Mark rules must evaluate before the catch-all fallthrough, or every marked flow
        // would be captured by the `iif` rule and steering would never take effect.
        const _: () = assert!(PRIO_MARK < PRIO_FALLTHROUGH);
    }

    /// A realistic `/proc/net/route` dump: a default route on eth0 plus an on-link subnet
    /// route that must not be mistaken for it.
    const PROC_ROUTE: &str = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
eth0\t00000000\t010011AC\t0003\t0\t0\t0\t00000000\t0\t0\t0
";

    #[test]
    fn uplink_from_route_table_picks_the_default_route() {
        assert_eq!(uplink_from_route_table(PROC_ROUTE).as_deref(), Some("eth0"));
    }

    #[test]
    fn uplink_from_route_table_ignores_non_default_and_malformed_rows() {
        // Only the on-link subnet route (nonzero mask) — no default route to find.
        let only_subnet = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
                           eth0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n";
        assert_eq!(uplink_from_route_table(only_subnet), None);
        // Header-only, empty, and short rows are all handled without panicking.
        assert_eq!(uplink_from_route_table("Iface\tDestination\n"), None);
        assert_eq!(uplink_from_route_table(""), None);
        assert_eq!(uplink_from_route_table("Iface\neth0\t00000000\n"), None);
    }

    #[test]
    fn policy_rules_cover_every_egress_and_the_fallthrough() {
        let cfg = example();
        let marks = Marks::preview(&cfg);
        let tables = Tables::preview(&cfg);
        let rules = policy_rules(&cfg, &marks, &tables).unwrap();

        // One fwmark rule per upstream, one for direct, plus the iif fallthrough.
        assert_eq!(rules.len(), cfg.upstreams.len() + 2);

        // The direct mark routes to `main`.
        let direct = rules
            .iter()
            .find(|r| r.selector == Selector::FwMark(marks.direct()))
            .expect("direct fwmark rule present");
        assert_eq!(direct.table, TABLE_MAIN);
        assert_eq!(direct.priority, PRIO_MARK);

        // The upstream's mark routes to its own (non-main) table.
        let up_mark = marks.upstream("airvpn").unwrap();
        let up = rules
            .iter()
            .find(|r| r.selector == Selector::FwMark(up_mark))
            .expect("upstream fwmark rule present");
        assert_eq!(up.table, tables.upstream("airvpn").unwrap());
        assert_ne!(up.table, TABLE_MAIN);

        // The fallthrough sends unmarked wg0 traffic to the default egress's table, and is
        // evaluated after every mark rule.
        let fall = rules
            .iter()
            .find(|r| matches!(&r.selector, Selector::Iif(i) if i == &cfg.server.wg.interface))
            .expect("iif fallthrough present");
        assert_eq!(fall.table, tables.table_for(&cfg.default_egress()).unwrap());
        assert_eq!(fall.priority, PRIO_FALLTHROUGH);
        assert!(rules.iter().all(|r| r.priority <= fall.priority));
    }

    #[test]
    fn policy_rules_fallthrough_follows_the_default_egress() {
        // With a `direct` default, unmarked client traffic must fall through to `main`.
        let mut cfg = example();
        cfg.routing.default = Some(EgressTarget::Direct);
        let rules =
            policy_rules(&cfg, &Marks::preview(&cfg), &Tables::preview(&cfg)).unwrap();
        let fall = rules
            .iter()
            .find(|r| matches!(&r.selector, Selector::Iif(_)))
            .expect("iif fallthrough present");
        assert_eq!(fall.table, TABLE_MAIN);
    }

    #[test]
    fn policy_rules_reject_an_unresolvable_upstream() {
        // An upstream with no allocated mark/table must fail loudly rather than silently
        // falling back to the direct mark and the main table — that would route
        // VPN-intended traffic out the uplink past the kill-switch.
        let cfg = example();
        let empty = Config { upstreams: vec![], ..example() };
        let marks = Marks::preview(&empty);
        let tables = Tables::preview(&empty);
        let err = policy_rules(&cfg, &marks, &tables).unwrap_err().to_string();
        assert!(err.contains("airvpn"), "error should name the upstream: {err}");
    }
}
