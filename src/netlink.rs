//! Thin async helpers over `rtnetlink` for the pieces of the kernel dataplane that
//! aren't WireGuard-specific: link lifecycle, addressing, routes and policy rules.
//!
//! WireGuard *device* configuration (keys, peers, stats) is done with the
//! `wireguard-control` crate in [`crate::wg::server`]; here we only manage the
//! interfaces themselves and the routing/rule tables around them.

use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use futures::TryStreamExt;
use ipnet::IpNet;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::route::RouteAttribute;
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute};
use rtnetlink::{Handle, IpVersion, LinkUnspec, LinkWireguard, RouteMessageBuilder};

use crate::net::authority::MutationAuthority;
use crate::net::routing::{PolicyRule, Selector};
use vpngw_evidence::control::{WriteOp, WriteTarget};
use vpngw_evidence::records::{Cidr, Family, RouteRecord};

/// Open a netlink connection and spawn its background task, returning a handle.
pub fn connect() -> Result<Handle> {
    let (connection, handle, _receiver) =
        rtnetlink::new_connection().context("opening netlink connection")?;
    tokio::spawn(connection);
    Ok(handle)
}

/// Look up an interface index by name, if it exists.
pub async fn link_index(handle: &Handle, name: &str) -> Result<Option<u32>> {
    let mut links = handle.link().get().match_name(name.to_string()).execute();
    match links.try_next().await {
        Ok(Some(msg)) => Ok(Some(msg.header.index)),
        Ok(None) => Ok(None),
        // "not found" is reported as a netlink error; treat it as absent.
        Err(_) => Ok(None),
    }
}

/// Ensure a WireGuard-type link with `name` exists, returning its index.
pub async fn ensure_wireguard_link(
    auth: &MutationAuthority,
    handle: &Handle,
    name: &str,
) -> Result<u32> {
    if let Some(idx) = link_index(handle, name).await? {
        return Ok(idx); // Already there: nothing changes, so nothing is recorded.
    }
    auth.record(WriteOp::LinkAdd, WriteTarget::Link { name: name.to_string() })?;
    handle
        .link()
        .add(LinkWireguard::new(name).build())
        .execute()
        .await
        .with_context(|| format!("creating wireguard link {name}"))?;
    link_index(handle, name)
        .await?
        .ok_or_else(|| anyhow::anyhow!("link {name} missing right after creation"))
}

/// Bring a link administratively up.
pub async fn set_up(auth: &MutationAuthority, handle: &Handle, name: &str, index: u32) -> Result<()> {
    auth.record(WriteOp::LinkSet, WriteTarget::Link { name: name.to_string() })?;
    handle
        .link()
        .set(LinkUnspec::new_with_index(index).up().build())
        .execute()
        .await
        .with_context(|| format!("setting link {index} up"))?;
    Ok(())
}

/// Set a link's MTU. Idempotent (re-setting the same MTU is a no-op at the kernel).
pub async fn set_mtu(
    auth: &MutationAuthority,
    handle: &Handle,
    name: &str,
    index: u32,
    mtu: u32,
) -> Result<()> {
    auth.record(WriteOp::LinkSet, WriteTarget::Link { name: name.to_string() })?;
    handle
        .link()
        .set(LinkUnspec::new_with_index(index).mtu(mtu).build())
        .execute()
        .await
        .with_context(|| format!("setting link {index} mtu {mtu}"))?;
    Ok(())
}

/// Delete a link by name. A link that is already gone is not an error.
pub async fn del_link(auth: &MutationAuthority, handle: &Handle, name: &str) -> Result<()> {
    let Some(idx) = link_index(handle, name).await? else { return Ok(()) };
    auth.record(WriteOp::LinkDel, WriteTarget::Link { name: name.to_string() })?;
    handle
        .link()
        .del(idx)
        .execute()
        .await
        .with_context(|| format!("deleting link {name}"))?;
    Ok(())
}

/// Add an address to a link, ignoring "already exists".
pub async fn ensure_address(
    auth: &MutationAuthority,
    handle: &Handle,
    link: &str,
    index: u32,
    ip: IpAddr,
    prefix: u8,
) -> Result<()> {
    auth.record(
        WriteOp::AddrAdd,
        WriteTarget::Address { link: link.to_string(), addr: Cidr::new(ip, prefix) },
    )?;
    let res = handle.address().add(index, ip, prefix).execute().await;
    ignore_exists(res).with_context(|| format!("adding address {ip}/{prefix} to link {index}"))
}

/// Add a `default via dev <index>` route into a specific table (v4 or v6).
pub async fn add_default_route(
    auth: &MutationAuthority,
    handle: &Handle,
    oif: &str,
    index: u32,
    table: u32,
    v6: bool,
) -> Result<()> {
    auth.record(
        WriteOp::RouteAdd,
        WriteTarget::Route(RouteRecord {
            table,
            oif: oif.to_string(),
            family: if v6 { Family::V6 } else { Family::V4 },
        }),
    )?;
    // `replace`, not `add`: these per-egress tables are ours, and the slot may be occupied by
    // something that does not forward — a route left pointing at a since-replaced interface, or
    // a `blackhole` entry. Plain `add` returns EEXIST there, which the caller would read as
    // "already correct" and never repair. Replacing is also idempotent when the route is
    // already right. `main` is never one of these tables, so the host's own default is safe.
    let res = if v6 {
        let route = RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
            .output_interface(index)
            .table_id(table)
            .build();
        handle.route().add(route).replace().execute().await
    } else {
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .output_interface(index)
            .table_id(table)
            .build();
        handle.route().add(route).replace().execute().await
    };
    ignore_exists(res).with_context(|| format!("adding default route -> dev {index} table {table}"))
}

/// Collect every fwmark already referenced by a policy rule (`ip rule`), across v4
/// and v6. Used to pick our own marks without colliding with rules other tools on
/// the host installed for their own policy routing (Tailscale, wg-quick, ...).
pub async fn used_fwmarks(handle: &Handle) -> Result<HashSet<u32>> {
    let mut marks = HashSet::new();
    for v in [IpVersion::V4, IpVersion::V6] {
        let mut rules = handle.rule().get(v).execute();
        while let Some(rule) = rules.try_next().await? {
            for attr in &rule.attributes {
                if let RuleAttribute::FwMark(m) = attr {
                    marks.insert(*m);
                }
            }
        }
    }
    Ok(marks)
}

/// Collect every routing-table id already referenced by a policy rule (`ip rule`), across
/// v4 and v6. Used to auto-allocate our own upstream tables without colliding with tables
/// other tools on the host installed rules for (wg-quick, Tailscale, ...).
pub async fn used_tables(handle: &Handle) -> Result<HashSet<u32>> {
    let mut tables = HashSet::new();
    for v in [IpVersion::V4, IpVersion::V6] {
        let mut rules = handle.rule().get(v).execute();
        while let Some(rule) = rules.try_next().await? {
            // The 32-bit table attribute carries ids that don't fit the 8-bit header.
            for attr in &rule.attributes {
                if let RuleAttribute::Table(t) = attr {
                    tables.insert(*t);
                }
            }
            // Small ids live in the compact header field instead.
            tables.insert(rule.header.table as u32);
        }
    }
    Ok(tables)
}

/// Read every policy rule currently installed, as [`PolicyRule`]s.
///
/// Used by the reconcile loop to tell "our rules are in place" from "someone flushed them".
/// Rules are reported once even though each is installed for both families: the selector,
/// table and priority are identical for v4 and v6, so the deduplicated set is what matters.
/// A rule carrying neither a fwmark nor an `iif` (the kernel's own defaults) is skipped —
/// we only ever ask whether *our* rules survived.
pub async fn installed_rules(handle: &Handle) -> Result<Vec<PolicyRule>> {
    // A rule counts as installed when it is installed in *both* families, because that is the
    // only way it is ever installed: `AddPolicyRule` adds v4 and v6, and `del_policy_rule`
    // removes both. "Present in one family" is therefore a half-removed pair — exactly what an
    // operator's `ip rule del` leaves behind, since that command defaults to v4.
    //
    // Reported as present (this used to deduplicate across families), that half is never
    // repaired: v4 client traffic falls through to `main`, the kill-switch eats it, and the
    // daemon reports converged while the gateway carries no v4 traffic at all. Fail-closed, so
    // not a leak — but a silent one, and a reading that substituted "somewhere" for "where it
    // was asked about", which is the same mistake `routing::observe` used to make about the
    // output interface.
    //
    // The trade-off is deliberate: an *unwanted* rule that exists in only one family is not
    // reported as stale either. That state cannot arise from anything we did — we remove both
    // halves — and a lingering rule pointing at a table we own is bounded by the kill-switch,
    // whereas a missing one is not visible at all.
    let mut seen: Vec<(PolicyRule, [bool; 2])> = Vec::new();
    for (fam, v) in [IpVersion::V4, IpVersion::V6].into_iter().enumerate() {
        let mut rules = handle.rule().get(v).execute();
        while let Some(rule) = rules.try_next().await? {
            let mut selector = None;
            // Small table ids live in the compact header field, larger ones in the attribute.
            let mut table = rule.header.table as u32;
            let mut priority = 0u32;
            for attr in &rule.attributes {
                match attr {
                    RuleAttribute::FwMark(m) => selector = Some(Selector::FwMark(*m)),
                    RuleAttribute::Iifname(n) => selector = Some(Selector::Iif(n.clone())),
                    RuleAttribute::Table(t) => table = *t,
                    RuleAttribute::Priority(p) => priority = *p,
                    _ => {}
                }
            }
            let Some(selector) = selector else { continue };
            let found = PolicyRule { selector, table, priority };
            match seen.iter_mut().find(|(r, _)| *r == found) {
                Some((_, families)) => families[fam] = true,
                None => {
                    let mut families = [false; 2];
                    families[fam] = true;
                    seen.push((found, families));
                }
            }
        }
    }
    Ok(seen
        .into_iter()
        .filter(|(_, families)| families.iter().all(|&f| f))
        .map(|(rule, _)| rule)
        .collect())
}

/// Every address configured on a link, or an empty set if the link is absent.
pub async fn link_addrs(handle: &Handle, name: &str) -> Result<BTreeSet<IpNet>> {
    let Some(idx) = link_index(handle, name).await? else { return Ok(BTreeSet::new()) };
    let mut out = BTreeSet::new();
    let mut addrs = handle.address().get().set_link_index_filter(idx).execute();
    while let Some(msg) = addrs.try_next().await? {
        let prefix = msg.header.prefix_len;
        for attr in &msg.attributes {
            if let AddressAttribute::Address(ip) = attr {
                if let Ok(net) = IpNet::new(*ip, prefix) {
                    out.insert(net);
                }
            }
        }
    }
    Ok(out)
}

/// Whether a routing table already holds a default route for this family.
///
/// Used by the reconcile pass to tell "the tunnel's table is populated" from "its default
/// route went away with the interface", which is the difference between a working egress and
/// a black hole.
/// The interface the default route in `table` sends packets out of, if any.
///
/// `None` covers both "there is no default route" and "there is one nothing can leave by".
/// Those are different problems with the same repair, so they are deliberately not
/// distinguished here.
pub async fn default_route_oif(handle: &Handle, table: u32, v6: bool) -> Result<Option<u32>> {
    // The route dump is filtered by the message we hand `get`, so build an empty message of
    // the right family rather than passing an `IpVersion`.
    let probe = if v6 {
        RouteMessageBuilder::<Ipv6Addr>::new().build()
    } else {
        RouteMessageBuilder::<Ipv4Addr>::new().build()
    };
    let mut routes = handle.route().get(probe).execute();
    while let Some(r) = routes.try_next().await? {
        let mut this_table = r.header.table as u32;
        for attr in &r.attributes {
            if let RouteAttribute::Table(t) = attr {
                this_table = *t;
            }
        }
        // Destination prefix length 0 and no destination attribute = the default route.
        let is_default = r.header.destination_prefix_length == 0
            && !r.attributes.iter().any(|a| matches!(a, RouteAttribute::Destination(_)));
        if this_table == table && is_default {
            // The output interface, not merely the route's existence. A `blackhole`,
            // `unreachable` or `prohibit` default has no `Oif` at all, and a route pointing at
            // the wrong device has the wrong one — both are states a bare "is there a default
            // route here?" reports as healthy while no packet the policy cares about can
            // actually leave by the interface the plan chose.
            for attr in &r.attributes {
                if let RouteAttribute::Oif(idx) = attr {
                    return Ok(Some(*idx));
                }
            }
            return Ok(None);
        }
    }
    Ok(None)
}

/// Delete one policy rule, both families. A rule that is already gone is not an error.
///
/// Replaces the old blanket purge: converging one stale rule should remove exactly that rule,
/// not every rule carrying one of our marks.
pub async fn del_policy_rule(
    auth: &MutationAuthority,
    handle: &Handle,
    want: &PolicyRule,
) -> Result<()> {
    auth.record(WriteOp::RuleDel, WriteTarget::Rule(want.record()))?;
    for v in [IpVersion::V4, IpVersion::V6] {
        let mut msgs = Vec::new();
        let mut rules = handle.rule().get(v).execute();
        while let Some(rule) = rules.try_next().await? {
            msgs.push(rule);
        }
        for rule in msgs {
            if rule_matches(&rule, want) {
                let _ = handle.rule().del(rule).execute().await;
            }
        }
    }
    Ok(())
}

/// Whether a kernel rule message is the rule described by `want`.
fn rule_matches(msg: &rtnetlink::packet_route::rule::RuleMessage, want: &PolicyRule) -> bool {
    let mut table = msg.header.table as u32;
    let mut priority = 0u32;
    let mut selector = None;
    for attr in &msg.attributes {
        match attr {
            RuleAttribute::FwMark(m) => selector = Some(Selector::FwMark(*m)),
            RuleAttribute::Iifname(n) => selector = Some(Selector::Iif(n.clone())),
            RuleAttribute::Table(t) => table = *t,
            RuleAttribute::Priority(p) => priority = *p,
            _ => {}
        }
    }
    selector.as_ref() == Some(&want.selector) && table == want.table && priority == want.priority
}

/// Add an `ip rule` matching `fwmark` that looks up `table` (v4 or v6), at `priority`.
pub async fn add_fwmark_rule(
    auth: &MutationAuthority,
    handle: &Handle,
    fwmark: u32,
    table: u32,
    priority: u32,
    v6: bool,
) -> Result<()> {
    auth.record(
        WriteOp::RuleAdd,
        WriteTarget::Rule(PolicyRule { selector: Selector::FwMark(fwmark), table, priority }.record()),
    )?;
    let res = if v6 {
        handle
            .rule()
            .add()
            .v6()
            .action(RuleAction::ToTable)
            .fw_mark(fwmark)
            .table_id(table)
            .priority(priority)
            .execute()
            .await
    } else {
        handle
            .rule()
            .add()
            .v4()
            .action(RuleAction::ToTable)
            .fw_mark(fwmark)
            .table_id(table)
            .priority(priority)
            .execute()
            .await
    };
    ignore_exists(res).with_context(|| format!("adding fwmark {fwmark} -> table {table} rule"))
}

/// Add an `ip rule` matching input interface that looks up `table` (v4 or v6).
pub async fn add_iif_rule(
    auth: &MutationAuthority,
    handle: &Handle,
    iif: &str,
    table: u32,
    priority: u32,
    v6: bool,
) -> Result<()> {
    auth.record(
        WriteOp::RuleAdd,
        WriteTarget::Rule(
            PolicyRule { selector: Selector::Iif(iif.to_string()), table, priority }.record(),
        ),
    )?;
    let res = if v6 {
        handle
            .rule()
            .add()
            .v6()
            .action(RuleAction::ToTable)
            .input_interface(iif.to_string())
            .table_id(table)
            .priority(priority)
            .execute()
            .await
    } else {
        handle
            .rule()
            .add()
            .v4()
            .action(RuleAction::ToTable)
            .input_interface(iif.to_string())
            .table_id(table)
            .priority(priority)
            .execute()
            .await
    };
    ignore_exists(res).with_context(|| format!("adding iif {iif} -> table {table} rule"))
}

/// Treat `EEXIST` from netlink as success (idempotent apply); propagate other errors.
fn ignore_exists(res: Result<(), rtnetlink::Error>) -> Result<()> {
    match res {
        Ok(()) => Ok(()),
        Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -17 => Ok(()), // -EEXIST
        Err(e) => Err(e.into()),
    }
}
