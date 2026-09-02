//! Routing actor: observe and converge the `ip rule` policy rules and per-egress default
//! routes.
//!
//! Converges incrementally. A missing rule is added; a stale rule *we own* is removed. There
//! is no purge-and-rebuild: the old `apply` began by deleting every rule matching our marks,
//! which meant a routine re-apply briefly left client traffic with no policy rule at all,
//! falling through to `main` and the uplink. With the kill-switch installed that window fails
//! closed rather than leaking, but it is still an avoidable outage — so it is gone.

use anyhow::Result;
use tracing::info;

use crate::controller::diff::Action;
use crate::controller::state::RoutingState;
use crate::net::plan::{Family, PolicyPlan, RouteSpec};
use crate::net::routing::Selector;
use crate::net::authority::MutationAuthority;
use crate::netlink;

/// Read the policy rules and the default routes in the tables this plan owns.
pub async fn observe(plan: &PolicyPlan) -> Result<RoutingState> {
    let handle = netlink::connect()?;
    let rules = netlink::installed_rules(&handle).await.unwrap_or_default();

    let mut routes = Vec::new();
    for e in &plan.egresses {
        // `main` holds the host's own default route; we neither create nor track it.
        if e.table == crate::config::TABLE_MAIN {
            continue;
        }
        // The interface the plan wants this table's traffic to leave by. Reporting the route as
        // present has to mean the kernel agrees about *that*, not merely that some default
        // route exists in the table: a blackhole entry, or one still pointing at an interface a
        // refresh replaced, would otherwise be observed as healthy and never repaired.
        let want = netlink::link_index(&handle, &e.oif).await.unwrap_or(None);
        for family in [Family::V4, Family::V6] {
            let have = netlink::default_route_oif(&handle, e.table, family == Family::V6)
                .await
                .unwrap_or(None);
            if want.is_some() && have == want {
                routes.push(RouteSpec { table: e.table, oif: e.oif.clone(), family });
            }
        }
    }
    Ok(RoutingState { rules, routes })
}

pub async fn perform(
    auth: &MutationAuthority,
    action: &Action,
    _plan: &PolicyPlan,
) -> Result<()> {
    let handle = netlink::connect()?;
    match action {
        // Removals are ordered before additions by the controller, so a stale rule at the same
        // priority can never shadow the rule replacing it.
        Action::RemoveOwnedPolicyRule(r) => {
            netlink::del_policy_rule(auth, &handle, r).await?;
            info!(rule = ?r, "removed stale policy rule");
            Ok(())
        }
        Action::AddPolicyRule(r) => {
            for v6 in [false, true] {
                match &r.selector {
                    Selector::FwMark(m) => {
                        netlink::add_fwmark_rule(auth, &handle, *m, r.table, r.priority, v6).await?
                    }
                    Selector::Iif(i) => {
                        netlink::add_iif_rule(auth, &handle, i, r.table, r.priority, v6).await?
                    }
                }
            }
            info!(rule = ?r, "installed policy rule");
            Ok(())
        }
        Action::AddDefaultRoute(spec) => {
            let idx = netlink::link_index(&handle, &spec.oif)
                .await?
                .ok_or_else(|| anyhow::anyhow!("interface {} not found", spec.oif))?;
            netlink::add_default_route(
                auth,
                &handle,
                &spec.oif,
                idx,
                spec.table,
                spec.family == Family::V6,
            )
            .await?;
            info!(table = spec.table, dev = %spec.oif, "installed default route");
            Ok(())
        }
        other => anyhow::bail!("routing actor cannot perform {other:?}"),
    }
}

/// Remove every policy rule we installed, restoring plain routing.
///
/// The per-egress routing *tables* are left as they are: with no rule pointing at them they
/// are inert, and they get re-populated idempotently on the next start.
pub async fn teardown(auth: &MutationAuthority, plan: &PolicyPlan) -> Result<()> {
    let handle = netlink::connect()?;
    let mut removed = 0;
    for r in &plan.routing.rules {
        if netlink::del_policy_rule(auth, &handle, r).await.is_ok() {
            removed += 1;
        }
    }
    info!(rules = removed, "policy rules removed");
    Ok(())
}
