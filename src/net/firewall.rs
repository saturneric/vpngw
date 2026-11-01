//! nftables firewall: packet marking for split routing, NAT, and the kill-switch.
//!
//! Rules are built as typed objects with the `nftables` crate and applied through
//! nft's native JSON interface (`nft -j`) — no hand-rendered rule text, so a typo in
//! an interface name or a malformed rule is a Rust type error, not a runtime surprise.
//!
//! Table `inet vpngw`:
//!   * sets `direct4/direct6` (interval) — static direct CIDRs from config.
//!   * sets `ddns4/ddns6` (timeout)      — IPs the resolver marks direct per-domain.
//!   * sets `via_<u>4/6` (interval)       — static CIDRs steered to upstream `u`.
//!   * sets `dom_<u>4/6` (timeout)        — IPs the resolver steers to upstream `u`.
//!   * chain `premark` (prerouting/mangle) — flows to a steered set get that upstream's
//!     fwmark; flows to a direct set get the direct mark (evaluated last, so direct wins).
//!   * chain `postnat` (postrouting/srcnat) — masquerade out each `wgvpnN` and the uplink.
//!   * chain `dnsnat` (prerouting/dstnat) — redirect every client udp/tcp port-53 query to
//!     the local resolver, so a device that hard-codes 8.8.8.8 still hits our filtering and
//!     steering plane.
//!   * chain `killswitch` (forward) — drop client->uplink traffic that isn't headed for a
//!     direct destination (no VPN leak).
//!
//! The daemon runs in its container's own network namespace (Docker bridge mode): it
//! creates `wg0`/`wgvpn`, programs this table, and forwards every client packet entirely
//! within that netns. Docker's host-side chains (`filter FORWARD`, `DOCKER-USER`, and the
//! Engine 28+ `raw PREROUTING` direct-routing drops) live in the *host* netns and never
//! see this forwarded traffic — only the source-NAT'd packets that egress the container on
//! its uplink cross into the host, and those look like ordinary container traffic Docker
//! already permits. So no coexistence shims are needed here.

use std::borrow::Cow;
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::Result;
use nftables::expr::{
    Elem, Expression, Fib, FibFlag, FibResult, Meta, MetaKey, NamedExpression, Payload,
    PayloadField, Prefix, RTKey, SetItem, TcpOption, CT, RT,
};
use nftables::helper;
use nftables::schema::{
    Chain, Element, FlushObject, NfCmd, NfListObject, NfObject, Nftables, Rule, Set, SetFlag,
    SetType, SetTypeValue, Table,
};
use nftables::stmt::{Mangle, Match, Operator, Statement, NAT};
use nftables::types::{NfChainPolicy, NfChainType, NfFamily, NfHook};
use tracing::info;

use crate::config::EgressTarget;
use crate::net::authority::MutationAuthority;
use crate::net::plan::{FirewallSpec, SetKind, SetSpec};
use vpngw_evidence::control::{NftCmd, NftCmdKind, NftObject, WriteOp, WriteTarget};

const FAMILY: NfFamily = NfFamily::INet;
const TABLE: &str = "vpngw";

// nft resolves named chain priorities to these integers; the crate takes a raw i32.
const PRIO_MANGLE: i32 = -150;
const PRIO_DSTNAT: i32 = -100;
const PRIO_SRCNAT: i32 = 100;
const PRIO_FILTER: i32 = 0;

/// Whether an observed firewall actually provides the fail-closed protection a plan asks for.
///
/// The safety question, asked on its own. It is deliberately *not* a second `diff()`: the diff
/// answers "does the kernel match the desired state in every respect", which includes plenty of
/// differences that are merely untidy. This answers the narrower and more urgent question of
/// whether a client packet arriving right now would be constrained — and it is the gate the
/// executor uses before creating `wg0`, because that is the moment one can arrive.
///
/// The distinction matters most where the two diverge. A table that exists but has no
/// kill-switch chain passes "the table is present" and protects nothing. A table left over from
/// a previous policy, whose conntrack-restore rule trusts marks this generation does not own,
/// looks complete and sends pinned flows to tables that no longer exist. Neither is protection.
///
/// Returns the first thing found missing, so a caller can say which.
///
/// The evidence crate carries its own copy of this predicate over its own record types. That
/// duplication is the point: a verifier importing this function would be checking the daemon's
/// firewall against the daemon's own idea of what a firewall needs.
/// Two mark lists holding the same marks, whatever order they arrived in.
fn same_set(a: &[u32], b: &[u32]) -> bool {
    let (mut a, mut b) = (a.to_vec(), b.to_vec());
    a.sort_unstable();
    b.sort_unstable();
    a == b
}

pub fn effective_protection(
    observed: &crate::controller::state::FirewallState,
    fw: &FirewallSpec,
) -> Result<(), String> {
    let Some(present) = observed.present() else {
        return Err(format!("the {TABLE} table is not installed"));
    };
    if fw.killswitch {
        if !present.chains.contains("killswitch") {
            return Err("the kill-switch chain is missing".into());
        }
        if !present.killswitch_rule {
            return Err("the kill-switch chain is there but its drop rule is not armed".into());
        }
    }
    if !present.ct_save {
        return Err("conntrack mark saving is not installed, so pinned flows lose their egress"
            .into());
    }
    // Protection, not tidiness: without it an established default-egress flow is re-classified
    // per packet, and the first time its destination is steered direct it leaves the uplink
    // still carrying its tunnel NAT binding.
    if fw.pin_default_flows && !present.ct_pin_default {
        return Err("established default-egress flows are not pinned, so a steering change can \
                    move one onto the uplink mid-flow"
            .into());
    }
    if fw.killswitch && !present.invalid_drop {
        return Err("invalid-state packets are not dropped, so they can leave un-NATed".into());
    }
    // Compared as a *set*: nftables returns set elements in its own (ascending) order, which
    // is not necessarily the order they were written in. `known_marks` is canonically sorted
    // for the same reason, so this is belt and braces — but an ordered comparison of an
    // unordered thing is exactly how the daemon once refused to finish a cold boot.
    match &present.ct_restore_marks {
        Some(marks) if same_set(marks, &fw.known_marks) => {}
        Some(marks) => {
            return Err(format!(
                "the conntrack restore rule trusts {marks:x?}, but this policy owns {:x?}",
                fw.known_marks
            ))
        }
        None => return Err("no conntrack mark restore rule is installed".into()),
    }
    // Order is policy — every steering rule fires and the last write wins, which is how "a
    // destination in both a direct and an upstream carve-out goes direct" is implemented — so
    // the comparison is the whole sequence, name and mark together. Built exactly as the diff
    // builds it, because a predicate that disagreed with the diff would refuse to create the
    // device over a firewall the controller considers converged.
    let wanted: Vec<(String, u32)> = fw
        .steer_order
        .iter()
        .filter_map(|n| fw.sets.iter().find(|s| &s.name == n).map(|s| (n.clone(), s.mark)))
        .collect();
    if present.premark_steering != wanted {
        return Err(format!(
            "steering evaluates {:?}, but this policy orders {wanted:?}",
            present.premark_steering
        ));
    }
    Ok(())
}

/// Render the ruleset as nft JSON (for `--dump-nft`). Pure — no `nft` call.
pub fn ruleset(fw: &FirewallSpec) -> String {
    render(&ruleset_objects(fw))
}

/// Serialize a ruleset for display. A serialize failure can't happen for well-formed input
/// but is reported inline rather than panicking, since this feeds a CLI flag.
pub fn render(nft: &Nftables<'_>) -> String {
    match serde_json::to_string_pretty(nft) {
        Ok(mut s) => {
            s.push('\n');
            s
        }
        Err(e) => format!("<serialize error: {e}>\n"),
    }
}

/// Apply the full ruleset, replacing any previous `inet vpngw` table.
///
/// This resets the table, so every resolver-learned set element is lost. The controller uses
/// it only when the table is missing entirely; a policy change goes through
/// [`apply_static_update`] instead.
pub fn apply(auth: &MutationAuthority, fw: &FirewallSpec) -> Result<()> {
    let nft = ruleset_objects(fw);
    commit(auth, &nft, WriteTarget::NftTable { name: TABLE.to_string() })
        .map_err(|e| anyhow::anyhow!("applying nftables ruleset: {e}"))?;
    info!(uplink = %fw.uplink, "nftables ruleset applied");
    Ok(())
}

/// Apply a policy-only update, preserving resolver-learned set contents. See [`static_update`].
///
/// `observed_sets` names the sets currently in the table, so ones we own but no longer want
/// can be removed; pass an empty slice to skip that.
pub fn apply_static_update(
    auth: &MutationAuthority,
    fw: &FirewallSpec,
    observed_sets: &[String],
) -> Result<()> {
    let nft = static_update(fw, observed_sets);
    commit(auth, &nft, WriteTarget::NftTable { name: TABLE.to_string() })
        .map_err(|e| anyhow::anyhow!("applying nftables policy update: {e}"))?;
    info!(uplink = %fw.uplink, "nftables static policy updated (dynamic sets preserved)");
    Ok(())
}

/// Add resolved IPs to the dynamic set for a domain-based egress `target` with a TTL,
/// so subsequent packets to them egress that target. Called by the resolver for
/// `routing.rules` domain matches (`to: direct` or `to: <upstream>`) answers.
///
/// Idempotent-refresh: the set carries the `timeout` flag, and re-adding an element that
/// already exists resets its expiry. So every fresh DNS resolve of a steered domain slides
/// its IPs' lifetime forward by another `ttl` — an IP the client keeps resolving never lapses.
pub fn add_domain_ips(
    auth: &MutationAuthority,
    target: &EgressTarget,
    ips: &[IpAddr],
    ttl: Duration,
) -> Result<()> {
    let (set4, set6) = domain_set_names(target);
    let secs = ttl.as_secs().max(1) as u32;
    // Normalise here too, not just at the resolver: a mapped address in the v6 set is dead
    // weight, since the packet it should match is forwarded as IPv4.
    let ips: Vec<IpAddr> = ips.iter().map(|ip| crate::dns::server::normalize(*ip)).collect();
    let (v4, v6): (Vec<&IpAddr>, Vec<&IpAddr>) = ips.iter().partition(|ip| ip.is_ipv4());
    let mut objs: Vec<NfObject> = Vec::new();
    let mut touched: Vec<(String, usize)> = Vec::new();
    if !v4.is_empty() {
        objs.push(add(NfListObject::Element(element(set4.clone(), &v4, secs))));
        touched.push((set4, v4.len()));
    }
    if !v6.is_empty() {
        objs.push(add(NfListObject::Element(element(set6.clone(), &v6, secs))));
        touched.push((set6, v6.len()));
    }
    if objs.is_empty() {
        return Ok(());
    }
    // Recorded as element writes on named sets, which is the whole of the resolver's authority:
    // it may add to a set, and it may not create, flush or remove one.
    for (set, count) in touched {
        auth.record(
            WriteOp::NftApply {
                cmds: vec![NftCmd {
                    cmd: NftCmdKind::Add,
                    object: NftObject::Element,
                    name: set.clone(),
                }],
            },
            WriteTarget::NftSetElements { table: TABLE.to_string(), set, count },
        )?;
    }
    let nft = Nftables { objects: Cow::Owned(objs) };
    // Not routed through `commit`: the per-set element writes recorded above are a tighter
    // description than a transaction summary, and they are what confines the resolver's
    // authority to adding elements rather than touching sets.
    #[allow(clippy::disallowed_methods)]
    helper::apply_ruleset(&nft).map_err(|e| anyhow::anyhow!("adding domain set elements: {e}"))
}

/// A label for the dynamic sets a steered answer writes into, for recording authority.
///
/// One label covers the v4/v6 pair, which is what the resolver's authority is scoped to: a
/// steered answer may add elements to that egress's own sets and to nothing else.
pub fn domain_set_label(target: &EgressTarget) -> String {
    let (v4, v6) = domain_set_names(target);
    format!("{v4}+{v6}")
}

/// The `(v4, v6)` dynamic (resolver-populated) set names for a domain-based egress.
fn domain_set_names(target: &EgressTarget) -> (String, String) {
    match target {
        EgressTarget::Direct => ("ddns4".to_string(), "ddns6".to_string()),
        EgressTarget::Upstream(name) => (format!("dom_{name}4"), format!("dom_{name}6")),
    }
}

/// Remove our `inet vpngw` table (best-effort teardown).
pub fn teardown(auth: &MutationAuthority) -> Result<()> {
    // `add` then `delete` so the delete never errors on an absent table.
    let objs = vec![
        add(NfListObject::Table(table())),
        del(NfListObject::Table(table())),
    ];
    let nft = Nftables { objects: Cow::Owned(objs) };
    commit(auth, &nft, WriteTarget::NftTable { name: TABLE.to_string() })
        .map_err(|e| anyhow::anyhow!("deleting nftables table: {e}"))
}

/// The one place an nftables transaction reaches the kernel.
///
/// Records what the transaction will do, then does it. Summarizing the command list rather
/// than the whole ruleset is what makes `INV-ACTION-MINIMALITY` and
/// `INV-DYNAMIC-STATE-PRESERVED` checkable from evidence: "this policy refresh deleted the
/// table" and "this policy refresh flushed a resolver set" are visible as commands, without a
/// verifier having to interpret nftables JSON.
fn commit(auth: &MutationAuthority, nft: &Nftables<'_>, target: WriteTarget) -> Result<()> {
    auth.record(WriteOp::NftApply { cmds: summarize(nft) }, target)?;
    // The one door for a whole nftables transaction; the write is now on the record.
    #[allow(clippy::disallowed_methods)]
    helper::apply_ruleset(nft).map_err(|e| anyhow::anyhow!("{e}"))
}

/// Describe an nftables transaction command by command.
fn summarize(nft: &Nftables<'_>) -> Vec<NftCmd> {
    let mut out = Vec::new();
    for obj in nft.objects.iter() {
        let NfObject::CmdObject(cmd) = obj else { continue };
        let (kind, object, name) = match cmd {
            NfCmd::Add(o) => (NftCmdKind::Add, list_object(o), list_name(o)),
            NfCmd::Delete(o) => (NftCmdKind::Delete, list_object(o), list_name(o)),
            NfCmd::Flush(o) => (NftCmdKind::Flush, flush_object(o), flush_name(o)),
            _ => continue,
        };
        out.push(NftCmd { cmd: kind, object, name });
    }
    out
}

fn list_object(o: &NfListObject<'_>) -> NftObject {
    match o {
        NfListObject::Table(_) => NftObject::Table,
        NfListObject::Chain(_) => NftObject::Chain,
        NfListObject::Set(_) => NftObject::Set,
        NfListObject::Element(_) => NftObject::Element,
        NfListObject::Rule(_) => NftObject::Rule,
        NfListObject::Counter(_) => NftObject::Counter,
        _ => NftObject::Rule,
    }
}

fn list_name(o: &NfListObject<'_>) -> String {
    match o {
        NfListObject::Table(t) => t.name.to_string(),
        NfListObject::Chain(c) => c.name.to_string(),
        NfListObject::Set(s) => s.name.to_string(),
        NfListObject::Element(e) => e.name.to_string(),
        NfListObject::Rule(r) => r.chain.to_string(),
        NfListObject::Counter(c) => c.name.to_string(),
        _ => String::new(),
    }
}

fn flush_object(o: &FlushObject<'_>) -> NftObject {
    match o {
        FlushObject::Table(_) => NftObject::Table,
        FlushObject::Chain(_) => NftObject::Chain,
        FlushObject::Set(_) => NftObject::Set,
        _ => NftObject::Rule,
    }
}

fn flush_name(o: &FlushObject<'_>) -> String {
    match o {
        FlushObject::Table(t) => t.name.to_string(),
        FlushObject::Chain(c) => c.name.to_string(),
        FlushObject::Set(s) => s.name.to_string(),
        _ => String::new(),
    }
}

/// Render the complete `inet vpngw` table from the desired firewall state.
///
/// Pure. The single source of truth for the packet-steering policy: the JSON renderer, the
/// kernel apply path, and the egress oracle in [`crate::net::sim`] all read the same
/// [`FirewallSpec`], so a policy change cannot reach the kernel without also moving what the
/// oracle predicts.
///
/// This is the *full* render — it begins by resetting the table, which cascades away the
/// resolver-populated sets. Use [`static_update`] for a policy refresh that must preserve
/// them.
pub fn ruleset_objects(fw: &FirewallSpec) -> Nftables<'static> {
    let mut objs: Vec<NfObject> = Vec::new();

    // Idempotent reset: ensure-exists, delete (cascades chains/sets/rules), recreate.
    objs.push(add(NfListObject::Table(table())));
    objs.push(del(NfListObject::Table(table())));
    objs.push(add(NfListObject::Table(table())));

    for set in &fw.sets {
        objs.push(add_set(make_set_from_spec(set)));
    }
    objs.extend(chain_objects(fw));
    objs.extend(rule_objects(fw));

    Nftables { objects: Cow::Owned(objs) }
}

/// Render a *policy-only* update: bring the table's static objects in line with the desired
/// state without disturbing anything the resolver has learned.
///
/// A full re-render starts `add table / delete table / add table`, and the delete cascades
/// away `ddns*` and `dom_*` — every IP the resolver has steered since boot. Established flows
/// survive on their conntrack mark, but a *new* connection to an address the client still has
/// cached would silently revert to the default egress until the client happens to re-resolve.
/// For a `direct` carve-out like a bank or a campus range that is a user-visible break.
///
/// So this transaction only ever: ensures the table and every desired set exist (creating
/// sets a refresh newly needs), rewrites the contents of **static** sets, drops sets the plan
/// no longer has, and rebuilds the rule chains. Dynamic set contents are never touched.
/// `nft` applies the whole thing atomically, so there is no instant where the table exists
/// without its kill-switch.
pub fn static_update(fw: &FirewallSpec, observed_sets: &[String]) -> Nftables<'static> {
    let mut objs: Vec<NfObject> = Vec::new();

    // Ensure-exists rather than reset.
    objs.push(add(NfListObject::Table(table())));

    // Chains are declared idempotently, then flushed so their rules can be rebuilt cleanly.
    // A chain that should no longer exist (kill-switch disarmed, MSS clamp turned off) is
    // deleted after being flushed — nft refuses to delete a non-empty chain.
    let want_chains = chain_specs(fw);
    for (name, ty, hook, prio, policy) in &want_chains {
        objs.push(add(NfListObject::Chain(base_chain(name, *ty, *hook, *prio, *policy))));
        objs.push(flush(FlushObject::Chain(base_chain(name, *ty, *hook, *prio, *policy))));
    }
    for (name, ty, hook, prio, policy) in ALL_CHAINS {
        if want_chains.iter().any(|(n, ..)| *n == name) {
            continue;
        }
        objs.push(add(NfListObject::Chain(base_chain(name, ty, hook, prio, policy))));
        objs.push(flush(FlushObject::Chain(base_chain(name, ty, hook, prio, policy))));
        objs.push(del(NfListObject::Chain(base_chain(name, ty, hook, prio, policy))));
    }

    // Sets: create every desired one (idempotent for those already present), and rewrite the
    // contents of the static ones only.
    for set in &fw.sets {
        objs.push(add_set(make_set_from_spec(set)));
        if let SetKind::Static(nets) = &set.kind {
            objs.push(flush(FlushObject::Set(Box::new(make_set_from_spec(set)))));
            if !nets.is_empty() {
                objs.push(add(NfListObject::Element(net_element(&set.name, nets))));
            }
        }
    }

    // Drop sets we own that the plan no longer has. Only names the plan's naming scheme could
    // have produced are considered ours, so an operator's own set in our table is left alone.
    for name in observed_sets {
        if fw.sets.iter().any(|s| &s.name == name) || !is_our_set_name(name) {
            continue;
        }
        objs.push(del(NfListObject::Set(Box::new(bare_set(name)))));
    }

    objs.extend(rule_objects(fw));
    Nftables { objects: Cow::Owned(objs) }
}

/// Every chain this module can create, with its hook parameters. Used to remove a chain that
/// the desired state has turned off.
const ALL_CHAINS: [(&str, NfChainType, NfHook, i32, NfChainPolicy); 5] = [
    ("premark", NfChainType::Filter, NfHook::Prerouting, PRIO_MANGLE, NfChainPolicy::Accept),
    ("postnat", NfChainType::NAT, NfHook::Postrouting, PRIO_SRCNAT, NfChainPolicy::Accept),
    ("dnsnat", NfChainType::NAT, NfHook::Prerouting, PRIO_DSTNAT, NfChainPolicy::Accept),
    ("killswitch", NfChainType::Filter, NfHook::Forward, PRIO_FILTER, NfChainPolicy::Accept),
    ("mssclamp", NfChainType::Filter, NfHook::Forward, PRIO_MANGLE, NfChainPolicy::Accept),
];

/// The chains the desired state calls for.
fn chain_specs(fw: &FirewallSpec) -> Vec<(&'static str, NfChainType, NfHook, i32, NfChainPolicy)> {
    ALL_CHAINS
        .iter()
        .copied()
        .filter(|(name, ..)| match *name {
            "killswitch" => fw.killswitch,
            // MSS clamp lives at the forward hook at mangle priority (-150) so it runs before
            // the kill-switch (filter, 0): a dropped packet is never pointlessly mangled, and
            // the two concerns stay independent.
            "mssclamp" => fw.mss_clamp,
            _ => true,
        })
        .collect()
}

fn chain_objects(fw: &FirewallSpec) -> Vec<NfObject<'static>> {
    chain_specs(fw)
        .into_iter()
        .map(|(name, ty, hook, prio, policy)| {
            add(NfListObject::Chain(base_chain(name, ty, hook, prio, policy)))
        })
        .collect()
}

/// Every rule in every chain, in emission order. Order *is* the policy, so this is the one
/// place it is decided.
fn rule_objects(fw: &FirewallSpec) -> Vec<NfObject<'static>> {
    let wg = &fw.wg;
    let mut objs = Vec::new();

    // premark, part 0 — conntrack flow pinning. Egress is decided once, on a flow's first
    // packet, by the steering rules below. A later packet carrying a mark we recognise has
    // that mark restored onto the packet and `return`s, skipping re-classification: this is
    // what keeps an established flow on its original egress after the DNS-steered element
    // that first classified it has expired, so long-lived connections never flip mid-stream.
    //
    // Matching `ct mark { known marks }` rather than `ct mark != 0` matters: a flow pinned to
    // an upstream that a rule-set refresh has since removed carries a mark with no routing
    // table behind it. Restoring it would black-hole the flow; re-classifying sends it to the
    // current default. A base chain `return` applies the chain's Accept policy, so the packet
    // continues through the rest of prerouting carrying the restored mark.
    if !fw.known_marks.is_empty() {
        objs.push(add(NfListObject::Rule(rule(
            "premark",
            vec![
                iif(wg),
                ct_mark_in(&fw.known_marks),
                restore_mark_from_ct(),
                Statement::Return(None),
            ],
        ))));
    }

    // premark, part 0b — pin default-egress flows too. An unmatched flow saves `ct mark 0`,
    // and 0 is deliberately not a trusted mark (it is also what a brand-new flow carries), so
    // without this every packet of a default-egress flow was re-classified. The moment the
    // resolver steered its destination direct — a shared CDN address answering for some
    // direct domain, or the element landing a few milliseconds after the client's SYN — the
    // flow switched to the direct mark mid-stream. Its masquerade binding was fixed on the
    // first packet, so the packets left the uplink still carrying the tunnel address: the
    // connection died, VPN-intended traffic reached the uplink, and the kill-switch let it by
    // because the mark said direct.
    //
    // `established` is what tells a classified-default flow from a new one, which is why the
    // gap that remains is a SYN retransmitted before the first reply. `original` keeps the
    // reply direction of a flow somebody else opened towards a client classified as before.
    if fw.pin_default_flows {
        objs.push(add(NfListObject::Rule(rule(
            "premark",
            vec![
                iif(wg),
                ct_match("direction", Expression::String("original".into())),
                ct_match("state", Expression::String("established".into())),
                ct_match("mark", Expression::Number(0)),
                Statement::Return(None),
            ],
        ))));
    }

    // premark, parts 1 and 2 — classification, in `steer_order`: upstream sets first, direct
    // sets last. Every matching rule fires and the last write wins, which is precisely how
    // "a destination in both a direct and an upstream carve-out egresses direct" is
    // implemented. Empty static sets are still matched against (harmlessly) so the rule set
    // stays a pure function of `steer_order`.
    for name in &fw.steer_order {
        let Some(set) = fw.sets.iter().find(|s| &s.name == name) else { continue };
        objs.push(add(NfListObject::Rule(rule(
            "premark",
            vec![
                iif(wg),
                daddr_set(set.family.nft_proto(), &set.name, Operator::EQ),
                set_mark(set.mark),
            ],
        ))));
    }

    // premark, part 3 — persist whichever fwmark the flow ended up with onto its ct mark, so
    // conntrack exposes the per-connection egress (the tracer reads it back) and so the
    // pinning rule above has something to restore. Emitted last, after classification has
    // settled. An unmatched flow keeps mark 0, which the tracer reads as the default egress.
    objs.push(add(NfListObject::Rule(rule("premark", vec![iif(wg), save_mark_to_ct()]))));

    // NAT — masquerade out each upstream tunnel and the uplink.
    for oifname in &fw.masquerade {
        objs.push(add(NfListObject::Rule(rule(
            "postnat",
            vec![oif(oifname), Statement::Masquerade(None)],
        ))));
    }

    // DNS interception — force every client DNS query onto our resolver regardless of the
    // server the device is configured with. `redirect` is a DNAT-to-local: it rewrites the
    // destination to the gateway's own address on the incoming interface, keeping the family,
    // so v4 queries land on the v4 resolver and v6 on the v6 one automatically. Redirected
    // packets go to local input, so they never reach the forward hook and the kill-switch and
    // steering never see them.
    //
    // A query already addressed to the gateway is left alone: it reaches the resolver without
    // help, and NATing it anyway is what made a client's parallel A and AAAA queries — same
    // socket, same tuple — race each other into conntrack, where one of the pair is dropped as
    // an insert clash and the client waits out a retry.
    for proto in ["udp", "tcp"] {
        objs.push(add(NfListObject::Rule(rule(
            "dnsnat",
            vec![iif(wg), daddr_not_local(), l4proto(proto), dport(proto, 53), redirect(fw.dns_port)],
        ))));
    }

    // MSS clamp — rewrite the TCP maxseg option on forwarded SYNs down to the path MTU
    // (`rt mtu`). Self-tuning, and it covers both handshake directions (the SYN flag is set on
    // SYN and SYN-ACK alike), so it fixes PMTU black-holes through the double-WireGuard path
    // regardless of which side is picky about ICMP.
    if fw.mss_clamp {
        objs.push(add(NfListObject::Rule(rule("mssclamp", clamp_mss()))));
    }

    // Kill-switch — client traffic that is not direct-authorized must not leave by anything
    // that is not an authorized managed attachment.
    //
    // Scoped by *exclusion*, not by naming the uplink. `Direct` egress is `table main`, which
    // the daemon does not own, so `main` can route a client packet out a link this rule has
    // never heard of: a LAN bridge, a VLAN, a second WAN, a management interface, a bond added
    // later. Keying on `oifname == uplink` examined exactly one of those and let the rest
    // through — a fail-open hole. Excluding the managed attachments instead means a new
    // interface is protected by default rather than by having been enumerated.
    //
    // `wg` is exempt because client<->client hairpin forwarding is not an egress at all;
    // without it this rule would silently break peer-to-peer traffic.
    //
    // Matched on the packet mark, not destination-set membership: premark (prio -150) has
    // already settled or restored `meta mark` before this forward hook (prio 0), so a
    // pinned-direct flow carries the direct mark even after its `ddns` element expires; a
    // set-membership check would wrongly drop it. Family-agnostic, since `meta mark` is
    // L3-independent, so one rule covers v4 and v6.
    if fw.killswitch {
        // A packet conntrack cannot place has no NAT binding, so whatever it is it would leave
        // with the client's own tunnel address — out the uplink, if its destination happened to
        // be direct. Dropped first; a flow that is merely out of window has nowhere useful to
        // go anyway.
        objs.push(add(NfListObject::Rule(rule(
            "killswitch",
            vec![iif(wg), ct_match("state", Expression::String("invalid".into())), Statement::Drop(None)],
        ))));

        // Authorization, not NAT — see `FirewallSpec::managed_egress_interfaces`.
        let mut exempt: Vec<String> = vec![wg.to_string()];
        exempt.extend(fw.managed_egress_interfaces().iter().cloned());
        exempt.sort();
        exempt.dedup();

        // `oifname != { }` is not valid nft. With no managed attachment to exempt, every
        // non-direct client packet is unauthorized wherever it goes, which is the correct
        // fail-closed reading.
        let mut exprs = vec![iif(wg)];
        if !exempt.is_empty() {
            exprs.push(oif_not_in(&exempt));
        }
        exprs.push(mark_match(fw.direct_mark, Operator::NEQ));
        exprs.push(Statement::Drop(None));

        objs.push(add(NfListObject::Rule(rule("killswitch", exprs))));
    }

    objs
}

/// Whether a set name follows this module's naming scheme, i.e. whether we created it.
/// Used so a policy update only ever deletes sets it owns.
pub fn is_our_set_name(name: &str) -> bool {
    matches!(name, "direct4" | "direct6" | "ddns4" | "ddns6")
        || ((name.starts_with("via_") || name.starts_with("dom_"))
            && (name.ends_with('4') || name.ends_with('6')))
}

// --- object builders ---------------------------------------------------------

fn table() -> Table<'static> {
    Table { family: FAMILY, name: TABLE.into(), handle: None }
}

fn add(obj: NfListObject<'static>) -> NfObject<'static> {
    NfObject::CmdObject(NfCmd::Add(obj))
}

fn del(obj: NfListObject<'static>) -> NfObject<'static> {
    NfObject::CmdObject(NfCmd::Delete(obj))
}

fn flush(obj: FlushObject<'static>) -> NfObject<'static> {
    NfObject::CmdObject(NfCmd::Flush(obj))
}

fn add_set(set: Set<'static>) -> NfObject<'static> {
    add(NfListObject::Set(Box::new(set)))
}

fn make_set(
    name: impl Into<Cow<'static, str>>,
    ty: SetType,
    flag: SetFlag,
    elems: Vec<Expression<'static>>,
) -> Set<'static> {
    Set {
        family: FAMILY,
        table: TABLE.into(),
        name: name.into(),
        set_type: SetTypeValue::Single(ty),
        flags: Some(HashSet::from([flag])),
        elem: if elems.is_empty() { None } else { Some(Cow::Owned(elems)) },
        ..Set::default()
    }
}

/// Build the nft set object for a [`SetSpec`].
///
/// Static sets carry the `interval` flag (they hold prefixes); dynamic sets carry `timeout`
/// (their elements expire, and re-adding one slides its expiry forward).
fn make_set_from_spec(spec: &SetSpec) -> Set<'static> {
    let ty = match spec.family {
        crate::net::plan::Family::V4 => SetType::Ipv4Addr,
        crate::net::plan::Family::V6 => SetType::Ipv6Addr,
    };
    match &spec.kind {
        SetKind::Static(nets) => {
            let elems: Vec<Expression> = nets.iter().map(net_expr).collect();
            make_set(spec.name.clone(), ty, SetFlag::Interval, elems)
        }
        SetKind::Dynamic => make_set(spec.name.clone(), ty, SetFlag::Timeout, vec![]),
    }
}

/// A set object identified by name only — enough for `delete set` / `flush set`, which key
/// off the family/table/name triple.
fn bare_set(name: &str) -> Set<'static> {
    Set {
        family: FAMILY,
        table: TABLE.into(),
        name: name.to_string().into(),
        ..Set::default()
    }
}

/// An `add element` object holding CIDR prefixes (no timeout — static sets don't expire).
fn net_element(set: &str, nets: &[ipnet::IpNet]) -> Element<'static> {
    Element {
        family: FAMILY,
        table: TABLE.into(),
        name: set.to_string().into(),
        elem: Cow::Owned(nets.iter().map(net_expr).collect()),
    }
}

/// A prefix as an nft expression. A host route (`/32`, `/128`) becomes a plain address, which
/// is what an interval set expects for a single host.
fn net_expr(net: &ipnet::IpNet) -> Expression<'static> {
    if net.prefix_len() == net.max_prefix_len() {
        Expression::String(net.addr().to_string().into())
    } else {
        Expression::Named(NamedExpression::Prefix(Prefix {
            addr: Box::new(Expression::String(net.addr().to_string().into())),
            len: net.prefix_len() as u32,
        }))
    }
}

/// `ct mark { a, b, c }` — match a connection mark against the set of marks this plan owns.
fn ct_mark_in(marks: &[u32]) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::CT(CT {
            key: "mark".into(),
            family: None,
            dir: None,
        })),
        right: Expression::Named(NamedExpression::Set(
            marks.iter().map(|m| SetItem::Element(Expression::Number(*m))).collect(),
        )),
        op: Operator::EQ,
    })
}

fn base_chain(
    name: &'static str,
    ty: NfChainType,
    hook: NfHook,
    prio: i32,
    policy: NfChainPolicy,
) -> Chain<'static> {
    Chain {
        family: FAMILY,
        table: TABLE.into(),
        name: name.into(),
        _type: Some(ty),
        hook: Some(hook),
        prio: Some(prio),
        policy: Some(policy),
        ..Chain::default()
    }
}

fn rule(chain: &'static str, exprs: Vec<Statement<'static>>) -> Rule<'static> {
    Rule {
        family: FAMILY,
        table: TABLE.into(),
        chain: chain.into(),
        expr: Cow::Owned(exprs),
        ..Rule::default()
    }
}

fn element(set: impl Into<Cow<'static, str>>, ips: &[&IpAddr], ttl_secs: u32) -> Element<'static> {
    let elems: Vec<Expression> = ips
        .iter()
        .map(|ip| {
            Expression::Named(NamedExpression::Elem(Elem {
                val: Box::new(Expression::String(ip.to_string().into())),
                timeout: Some(ttl_secs),
                // Stated, not left to default. `add` on an element that already exists keeps
                // its original expiry unless an expiration is given too (kernels since 6.10
                // honour it), so without this every steered address left the set `ttl` after
                // its *first* answer however often it was re-resolved — and a client still
                // holding the answer was routed through the default egress until it asked again.
                expires: Some(ttl_secs),
                comment: None,
                counter: None,
            }))
        })
        .collect();
    Element { family: FAMILY, table: TABLE.into(), name: set.into(), elem: Cow::Owned(elems) }
}

// --- statement builders ------------------------------------------------------

fn meta_match(key: MetaKey, val: &str, op: Operator) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Meta(Meta { key })),
        right: Expression::String(val.to_string().into()),
        op,
    })
}

fn iif(name: &str) -> Statement<'static> {
    meta_match(MetaKey::Iifname, name, Operator::EQ)
}

fn oif(name: &str) -> Statement<'static> {
    meta_match(MetaKey::Oifname, name, Operator::EQ)
}

/// `oifname != { a, b, ... }` — an anonymous set of interface *names*.
///
/// Deliberately `oifname` (a per-packet string compare) and not `oif` (which resolves a device
/// to an ifindex at rule *load* time and fails with ENOENT if it is absent). The executor
/// installs the firewall before creating `wg0` and the tunnels — that ordering is
/// `INV-FIREWALL-FIRST` — so at install time none of these interfaces exist yet. An `oif`-based
/// rule would make every cold boot fail.
fn oif_not_in(names: &[String]) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::Oifname })),
        right: Expression::Named(NamedExpression::Set(
            names
                .iter()
                .map(|n| SetItem::Element(Expression::String(n.clone().into())))
                .collect(),
        )),
        op: Operator::NEQ,
    })
}

fn daddr_set(proto: &'static str, set: &str, op: Operator) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(PayloadField {
            protocol: proto.into(),
            field: "daddr".into(),
        }))),
        right: Expression::String(format!("@{set}").into()),
        op,
    })
}

/// Match `meta l4proto <proto>` (e.g. `udp`/`tcp`) — anchors a transport-header match so
/// the `dport` payload read below lands on the right bytes for the right protocol.
fn l4proto(proto: &str) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::L4proto })),
        right: Expression::String(proto.to_string().into()),
        op: Operator::EQ,
    })
}

/// Match a transport destination port, e.g. `udp dport 53`.
fn dport(proto: &'static str, port: u16) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(PayloadField {
            protocol: proto.into(),
            field: "dport".into(),
        }))),
        right: Expression::Number(port as u32),
        op: Operator::EQ,
    })
}

/// `ct <key> <value>`, e.g. `ct state established`.
fn ct_match(key: &str, value: Expression<'static>) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::CT(CT {
            key: key.to_string().into(),
            family: None,
            dir: None,
        })),
        right: value,
        op: Operator::EQ,
    })
}

/// `fib daddr type != local` — the destination is not one of this host's own addresses.
fn daddr_not_local() -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Fib(Fib {
            result: FibResult::Type,
            flags: [FibFlag::Daddr].into_iter().collect(),
        })),
        right: Expression::String("local".into()),
        op: Operator::NEQ,
    })
}

/// `redirect to :<port>` — DNAT the packet to the local host on the incoming interface,
/// keeping the family, so v4 lands on the v4 resolver and v6 on the v6 resolver.
fn redirect(port: u16) -> Statement<'static> {
    Statement::Redirect(Some(NAT {
        addr: None,
        family: None,
        port: Some(Expression::Number(port as u32)),
        flags: None,
    }))
}

fn set_mark(mark: u32) -> Statement<'static> {
    Statement::Mangle(Mangle {
        key: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::Mark })),
        value: Expression::Number(mark),
    })
}

/// `ct mark set meta mark`: copy the chosen egress fwmark onto the connection's ct mark
/// so it survives in the conntrack table. Packet marks (meta mark) are per-packet and
/// never appear in `/proc/net/nf_conntrack`; ct mark does, which is what the traffic
/// tracer reads to attribute each connection to an egress.
fn save_mark_to_ct() -> Statement<'static> {
    Statement::Mangle(Mangle {
        key: Expression::Named(NamedExpression::CT(CT {
            key: "mark".into(),
            family: None,
            dir: None,
        })),
        value: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::Mark })),
    })
}

/// `meta mark set ct mark`: restore an established flow's persisted egress fwmark back onto
/// the packet, so the fwmark→table routing rule keeps steering the flow the same way for its
/// whole life — even after the DNS-steered set element that first classified it has expired.
/// The inverse of [`save_mark_to_ct`]; only meaningful once a flow's first packet has saved a
/// mark (a brand-new flow's ct mark is 0, which restores to the default egress).
fn restore_mark_from_ct() -> Statement<'static> {
    Statement::Mangle(Mangle {
        key: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::Mark })),
        value: Expression::Named(NamedExpression::CT(CT {
            key: "mark".into(),
            family: None,
            dir: None,
        })),
    })
}

/// Match on the packet's `meta mark`, e.g. `meta mark != <direct>`. The numeric analogue of
/// [`meta_match`] (which compares string-valued meta keys like `iifname`).
fn mark_match(mark: u32, op: Operator) -> Statement<'static> {
    Statement::Match(Match {
        left: Expression::Named(NamedExpression::Meta(Meta { key: MetaKey::Mark })),
        right: Expression::Number(mark),
        op,
    })
}

/// `tcp flags syn tcp option maxseg size set rt mtu`: on TCP SYNs, clamp the advertised
/// MSS to the route's MTU. The mangle reuses the same `Statement::Mangle` shape as the
/// mark rules; only SYNs that actually carry a maxseg option are touched.
fn clamp_mss() -> Vec<Statement<'static>> {
    vec![
        // `tcp flags syn` — `in` matches when the SYN bit is present (SYN and SYN-ACK).
        Statement::Match(Match {
            left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                PayloadField { protocol: "tcp".into(), field: "flags".into() },
            ))),
            right: Expression::String("syn".into()),
            op: Operator::IN,
        }),
        // `tcp option maxseg size set rt mtu`.
        Statement::Mangle(Mangle {
            key: Expression::Named(NamedExpression::TcpOption(TcpOption {
                name: "maxseg".into(),
                field: Some("size".into()),
            })),
            value: Expression::Named(NamedExpression::RT(RT { key: RTKey::MTU, family: None })),
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::net::marks::Marks;
    use crate::net::plan::PolicyPlan;
    use crate::net::tables::Tables;

    fn plan(cfg: &Config) -> PolicyPlan {
        PolicyPlan::from_config(
            cfg,
            "eth0",
            &Marks::preview(cfg),
            &Tables::preview(cfg),
            "KEY",
            &[],
            1,
        )
        .expect("example config must produce a plan")
    }

    fn example() -> Config {
        Config::load(std::path::Path::new("config.example.yaml")).unwrap()
    }

    /// Two upstreams with a mix of direct and upstream CIDR + domain rules, for exercising the
    /// per-upstream steering sets and their ordering.
    fn two_upstream() -> Config {
        use crate::config::Rule;
        let mut cfg = example();
        let mut us = cfg.upstreams[0].clone();
        us.name = "us".into();
        us.interface = "wgvpn1".into();
        cfg.upstreams.push(us);
        cfg.routing.rules = vec![
            Rule {
                to: EgressTarget::Direct,
                cidrs: vec!["10.0.0.0/8".into(), "fc00::/7".into()],
                domains: vec!["lan.example".into()],
                domain_keywords: vec![],
                domain_regexes: vec![],
                rule_sets: vec![],
            },
            Rule {
                to: EgressTarget::Upstream("us".into()),
                cidrs: vec!["203.0.113.0/24".into(), "2001:db8::/32".into()],
                domains: vec!["netflix.com".into()],
                domain_keywords: vec![],
                domain_regexes: vec![],
                rule_sets: vec![],
            },
        ];
        cfg
    }

    #[test]
    fn ruleset_is_valid_json_with_the_expected_shape() {
        let json = ruleset(&plan(&example()).firewall);
        let parsed: serde_json::Value =
            serde_json::from_str(&json).expect("ruleset must be valid JSON");
        assert!(parsed.get("nftables").is_some(), "top-level nftables array expected");
        assert!(json.contains("\"vpngw\""));
        assert!(json.contains("\"direct4\""));
        assert!(json.contains("@direct4"));
        assert!(json.contains("masquerade"));
    }

    #[test]
    fn every_configured_direct_cidr_reaches_the_ruleset() {
        // Derived from the config rather than hardcoded, so this tracks `config.example.yaml`
        // instead of rotting against it.
        let cfg = example();
        let json = ruleset(&plan(&cfg).firewall);
        for cidr in cfg.routing.cidrs_to(EgressTarget::Direct) {
            let addr = cidr.split('/').next().unwrap();
            assert!(json.contains(addr), "direct CIDR {cidr} missing from ruleset");
        }
    }

    #[test]
    fn domain_set_names_per_target() {
        assert_eq!(domain_set_names(&EgressTarget::Direct), ("ddns4".into(), "ddns6".into()));
        assert_eq!(
            domain_set_names(&EgressTarget::Upstream("us".into())),
            ("dom_us4".into(), "dom_us6".into())
        );
    }

    #[test]
    fn net_expr_shapes() {
        // A prefix becomes a `prefix` expression carrying its length.
        match net_expr(&"10.0.0.0/8".parse().unwrap()) {
            Expression::Named(NamedExpression::Prefix(p)) => assert_eq!(p.len, 8),
            other => panic!("expected prefix, got {other:?}"),
        }
        // A host route is a plain address — an interval set wants a bare value for a single
        // host, not a /32 prefix.
        assert!(matches!(net_expr(&"1.2.3.4/32".parse().unwrap()), Expression::String(_)));
        assert!(matches!(net_expr(&"2001:db8::1/128".parse().unwrap()), Expression::String(_)));
    }

    #[test]
    fn steering_rules_follow_steer_order_with_direct_last() {
        // Order *is* the policy: every matching rule fires and the last write wins, so the
        // direct sets must be emitted after the upstream ones for "direct beats steering".
        let cfg = two_upstream();
        let json = ruleset(&plan(&cfg).firewall);
        let via = json.find("@via_us4").expect("upstream steering rule present");
        let direct = json.find("@direct4").expect("direct rule present");
        assert!(via < direct, "steering rules must precede direct rules");
    }

    #[test]
    fn per_upstream_sets_are_emitted_for_both_families() {
        let cfg = two_upstream();
        let json = ruleset(&plan(&cfg).firewall);
        for name in ["via_us4", "via_us6", "dom_us4", "dom_us6"] {
            assert!(json.contains(name), "{name} missing");
        }
        assert!(json.contains("203.0.113.0"));
        // One masquerade per tunnel plus one for the uplink.
        assert_eq!(json.matches("masquerade").count(), cfg.upstreams.len() + 1);
    }

    #[test]
    fn upstreams_with_no_rules_get_no_steering_sets() {
        // The example steers nothing to `airvpn`, so it needs no `via_`/`dom_` sets at all.
        let json = ruleset(&plan(&example()).firewall);
        assert!(!json.contains("via_airvpn"));
        assert!(!json.contains("dom_airvpn"));
    }

    #[test]
    fn conntrack_pinning_precedes_classification_and_trusts_only_known_marks() {
        // The premark chain restores an established flow's mark and returns before any
        // re-classification, so a live connection never flips egress mid-stream. It matches a
        // *set* of known marks, not `!= 0`: a mark left by an upstream a refresh removed has
        // no table behind it, so it must be re-classified rather than restored.
        let cfg = two_upstream();
        let p = plan(&cfg);
        let json = ruleset(&p.firewall);
        let restore = json.find("\"ct\"").expect("ct-mark restore present");
        let ret = json.find("\"return\"").expect("pinning return present");
        let first_steer = json.find("@via_us4").expect("steering rule present");
        assert!(restore < first_steer, "flow pinning must precede classification");
        assert!(ret < first_steer, "the pinning return must precede classification");
        for mark in &p.firewall.known_marks {
            assert!(json.contains(&mark.to_string()), "known mark {mark} must be trusted");
        }
    }

    #[test]
    fn ct_mark_save_comes_after_classification() {
        // The settled fwmark is persisted onto ct mark so conntrack exposes the per-connection
        // egress — and it must come after every rule that sets the packet mark.
        let json = ruleset(&plan(&two_upstream()).firewall);
        let save = json.rfind("\"ct\"").expect("ct-mark save present");
        let first_steer = json.find("@via_us4").expect("steering rule present");
        assert!(first_steer < save, "the ct-mark save must follow the mark-setting rules");
    }

    #[test]
    fn killswitch_is_mark_based_not_set_based() {
        // Dropping on the mark rather than destination-set membership is what lets a
        // conntrack-pinned direct flow survive its steering element expiring.
        let cfg = example();
        let p = plan(&cfg);
        let json = ruleset(&p.firewall);
        let ks = json.rfind("killswitch").expect("killswitch rule present");
        let tail = &json[ks..];
        assert!(!tail.contains("@ddns4"), "the kill-switch must not match the ddns set");
        assert!(!tail.contains("@direct4"), "the kill-switch must not match the direct set");
        assert!(tail.contains("\"drop\""));
        assert!(tail.contains(&p.firewall.direct_mark.to_string()));
    }

    /// The regression witness for the fail-open hole this rule used to have.
    ///
    /// The kill-switch was once `oifname "eth0"` — it examined exactly one interface, so client
    /// traffic that `table main` routed out a LAN bridge, a VLAN or a second WAN was never
    /// looked at. The rule must be scoped by *excluding* the authorized managed attachments,
    /// never by naming the uplink, so an interface nobody enumerated is protected by default.
    ///
    /// Note the simulator cannot witness this: `sim` models `table main`'s egress as the
    /// uplink, so the escape path does not exist in its world. The behavioural proof is at the
    /// kernel tier; this pins the rendered shape so the narrowing cannot silently return.
    #[test]
    fn the_killswitch_is_scoped_by_exclusion_not_by_naming_the_uplink() {
        let cfg = example();
        let p = plan(&cfg);
        let json = ruleset(&p.firewall);
        let tail = &json[json.rfind("killswitch").expect("killswitch rule present")..];

        // Negated match on the *name*, so an absent interface still loads (INV-FIREWALL-FIRST
        // installs the firewall before any of these interfaces exist).
        assert!(tail.contains("oifname"), "the kill-switch must match on oifname");
        assert!(tail.contains("\"!=\""), "the kill-switch must scope by exclusion");

        // Every managed attachment is exempt, and so is the client interface.
        for t in p.firewall.managed_egress_interfaces() {
            assert!(tail.contains(t.as_str()), "managed attachment {t} must be exempt");
        }
        assert!(tail.contains(p.firewall.wg.as_str()), "client<->client must stay exempt");

        // The uplink must not appear: naming it is precisely the bug.
        assert!(
            !tail.contains(&format!("\"{}\"", p.firewall.uplink)),
            "the kill-switch must not be scoped to the uplink by name; that is the fail-open \
             hole it exists to close"
        );
    }

    /// Authorization is not NAT. `masquerade` happens to contain the tunnels *and the uplink*;
    /// deriving the exemption set from it would exempt the uplink and reopen the hole.
    #[test]
    fn the_killswitch_exemption_set_is_the_managed_attachments_not_the_masquerade_list() {
        let cfg = two_upstream();
        let p = plan(&cfg);
        let fw = &p.firewall;

        let expected: Vec<String> =
            cfg.upstreams.iter().map(|u| u.interface.clone()).collect();
        let mut expected_sorted = expected.clone();
        expected_sorted.sort();

        assert_eq!(fw.managed_egress_interfaces(), expected_sorted.as_slice());
        assert!(
            !fw.managed_egress_interfaces().contains(&fw.uplink),
            "the uplink is not a managed attachment"
        );
        assert!(
            fw.masquerade.contains(&fw.uplink),
            "precondition: masquerade does contain the uplink, which is why it must not be \
             used as the authorization set"
        );
    }

    #[test]
    fn killswitch_present_only_when_armed() {
        let armed = ruleset(&plan(&example()).firewall);
        assert!(armed.contains("killswitch"));
        assert!(armed.contains("\"drop\""));

        let mut cfg = example();
        cfg.routing.default = Some(EgressTarget::Direct);
        let disarmed = ruleset(&plan(&cfg).firewall);
        assert!(!disarmed.contains("killswitch"));
        assert!(!disarmed.contains("\"drop\""));
    }

    #[test]
    fn dns_redirect_present_for_both_protocols() {
        let cfg = example();
        let json = ruleset(&plan(&cfg).firewall);
        assert!(json.contains("\"dnsnat\""));
        assert!(json.contains("\"redirect\""));
        assert!(json.contains(&format!("\"port\": {}", cfg.dns.port)));
        assert!(json.contains("\"l4proto\""));
        for proto in ["udp", "tcp"] {
            assert!(json.contains(&format!("\"protocol\": \"{proto}\"")));
        }
    }

    #[test]
    fn mss_clamp_present_by_default_absent_when_off() {
        let on = ruleset(&plan(&example()).firewall);
        assert!(on.contains("mssclamp"));
        assert!(on.contains("maxseg"));
        assert!(on.contains("\"rt\""));

        let mut cfg = example();
        cfg.performance.mss_clamp = false;
        let off = ruleset(&plan(&cfg).firewall);
        assert!(!off.contains("mssclamp"));
        assert!(!off.contains("maxseg"));
    }

    #[test]
    fn full_render_resets_the_table_but_static_update_does_not() {
        // The distinction that keeps resolver-learned addresses alive across a policy refresh:
        // a full render deletes the table (cascading the dynamic sets away), an update never
        // does.
        let fw = plan(&example()).firewall;
        let full = render(&ruleset_objects(&fw));
        assert!(full.contains("\"delete\""), "a full render resets the table");

        let update = render(&static_update(&fw, &[]));
        let deletes_table = update
            .split("\"delete\"")
            .skip(1)
            .any(|after| after[..after.len().min(120)].contains("\"table\""));
        assert!(!deletes_table, "a policy update must never delete the table");
        // It flushes and rewrites the static sets instead.
        assert!(update.contains("\"flush\""));
        assert!(update.contains("direct4"));
    }

    #[test]
    fn static_update_never_flushes_a_dynamic_set() {
        // Flushing `ddns4`/`dom_*` would discard every address the resolver has steered.
        let fw = plan(&two_upstream()).firewall;
        let nft = static_update(&fw, &[]);
        for obj in nft.objects.iter() {
            if let NfObject::CmdObject(NfCmd::Flush(FlushObject::Set(set))) = obj {
                let spec = fw.sets.iter().find(|s| s.name == set.name).expect("known set");
                assert!(!spec.is_dynamic(), "flushed dynamic set {}", set.name);
            }
        }
    }

    #[test]
    fn static_update_drops_only_sets_we_own() {
        // An operator's own set inside our table must survive; a leftover `via_*` from a
        // removed upstream must not.
        let fw = plan(&example()).firewall;
        let observed =
            vec!["via_gone4".to_string(), "operator_debug".to_string(), "direct4".to_string()];
        let update = render(&static_update(&fw, &observed));
        assert!(update.contains("via_gone4"), "our stale set should be removed");
        assert!(!update.contains("operator_debug"), "a foreign set must be left alone");
    }

    #[test]
    fn is_our_set_name_recognises_only_our_naming_scheme() {
        for ours in ["direct4", "direct6", "ddns4", "ddns6", "via_us4", "dom_us6"] {
            assert!(is_our_set_name(ours), "{ours} should be ours");
        }
        for theirs in ["operator_debug", "blocklist", "via_us", "dom_us"] {
            assert!(!is_our_set_name(theirs), "{theirs} should not be ours");
        }
    }

    #[test]
    fn add_domain_ips_empty_is_noop() {
        // No IPs → nothing applied, and crucially no `nft` call, so this passes without a
        // kernel.
        let auth = MutationAuthority::harness(std::sync::Arc::new(
            vpngw_evidence::sink::NoopSink,
        ));
        assert!(
            add_domain_ips(&auth, &EgressTarget::Direct, &[], Duration::from_secs(60)).is_ok()
        );
    }
}

