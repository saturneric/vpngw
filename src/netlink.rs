//! Thin async helpers over `rtnetlink` for the pieces of the kernel dataplane that
//! aren't WireGuard-specific: link lifecycle, addressing, routes and policy rules.
//!
//! WireGuard *device* configuration (keys, peers, stats) is done with the
//! `wireguard-control` crate in [`crate::wg::server`]; here we only manage the
//! interfaces themselves and the routing/rule tables around them.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use futures::TryStreamExt;
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute};
use rtnetlink::{Handle, IpVersion, LinkUnspec, LinkWireguard, RouteMessageBuilder};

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
pub async fn ensure_wireguard_link(handle: &Handle, name: &str) -> Result<u32> {
    if let Some(idx) = link_index(handle, name).await? {
        return Ok(idx);
    }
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
pub async fn set_up(handle: &Handle, index: u32) -> Result<()> {
    handle
        .link()
        .set(LinkUnspec::new_with_index(index).up().build())
        .execute()
        .await
        .with_context(|| format!("setting link {index} up"))?;
    Ok(())
}

/// Set a link's MTU. Idempotent (re-setting the same MTU is a no-op at the kernel).
pub async fn set_mtu(handle: &Handle, index: u32, mtu: u32) -> Result<()> {
    handle
        .link()
        .set(LinkUnspec::new_with_index(index).mtu(mtu).build())
        .execute()
        .await
        .with_context(|| format!("setting link {index} mtu {mtu}"))?;
    Ok(())
}

/// Add an address to a link, ignoring "already exists".
pub async fn ensure_address(handle: &Handle, index: u32, ip: IpAddr, prefix: u8) -> Result<()> {
    let res = handle.address().add(index, ip, prefix).execute().await;
    ignore_exists(res).with_context(|| format!("adding address {ip}/{prefix} to link {index}"))
}

/// Add a `default via dev <index>` route into a specific table (v4 or v6).
pub async fn add_default_route(handle: &Handle, index: u32, table: u32, v6: bool) -> Result<()> {
    let res = if v6 {
        let route = RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
            .output_interface(index)
            .table_id(table)
            .build();
        handle.route().add(route).execute().await
    } else {
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .output_interface(index)
            .table_id(table)
            .build();
        handle.route().add(route).execute().await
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

/// Remove every policy rule that belongs to us — one whose fwmark is in `our_marks`, or
/// whose input interface is `iif` — across v4 and v6, returning how many were deleted.
///
/// Our fwmarks and wg interface are stable (persisted / configured), so any rule carrying
/// them is unambiguously ours. Deleting them before re-installing the current generation
/// converges the kernel to exactly one clean set even when an upstream's table id changed
/// between runs: the policy rules are added idempotently and never otherwise torn down, so
/// a stale rule pointing at the old table would linger forever (see [`crate::net::tables`]).
/// Best-effort per rule — a rule that's already gone is not an error.
pub async fn purge_our_rules(handle: &Handle, our_marks: &HashSet<u32>, iif: &str) -> Result<usize> {
    let mut purged = 0;
    for v in [IpVersion::V4, IpVersion::V6] {
        // Snapshot the dump before deleting — mutating the table mid-stream can disturb it.
        let mut msgs = Vec::new();
        let mut rules = handle.rule().get(v).execute();
        while let Some(rule) = rules.try_next().await? {
            msgs.push(rule);
        }
        for rule in msgs {
            let ours = rule.attributes.iter().any(|a| match a {
                RuleAttribute::FwMark(m) => our_marks.contains(m),
                RuleAttribute::Iifname(name) => name.as_str() == iif,
                _ => false,
            });
            if ours && handle.rule().del(rule).execute().await.is_ok() {
                purged += 1;
            }
        }
    }
    Ok(purged)
}

/// Add an `ip rule` matching `fwmark` that looks up `table` (v4 or v6), at `priority`.
pub async fn add_fwmark_rule(
    handle: &Handle,
    fwmark: u32,
    table: u32,
    priority: u32,
    v6: bool,
) -> Result<()> {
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
    handle: &Handle,
    iif: &str,
    table: u32,
    priority: u32,
    v6: bool,
) -> Result<()> {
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
