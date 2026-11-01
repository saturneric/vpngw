//! Firewall actor: observe and converge the `inet vpngw` nftables table.
//!
//! Observation maps the live table back onto the plan's own vocabulary — set names, steering
//! rule order, which special rules are present — and records anything it cannot account for as
//! *unknown* rather than deleting it. That mapper is shared with `tests/suite/plan_audit.rs`, which
//! runs it over the renderer's output and fails on any object it cannot classify. So the set
//! of nftables constructs this daemon understands is explicit and closed: adding one to the
//! renderer without teaching the mapper about it breaks the build's tests, not production.


use anyhow::Result;
use nftables::expr::{Expression, NamedExpression, Payload};
use nftables::helper;
use nftables::schema::{NfListObject, NfObject, Nftables};
use nftables::stmt::Statement;
use tracing::info;

use crate::controller::diff::Action;
use crate::controller::state::{FirewallPresent, FirewallState};
use crate::net::authority::MutationAuthority;
use crate::net::firewall;
use crate::net::plan::PolicyPlan;

const TABLE: &str = "vpngw";

/// Read the live `inet vpngw` table. An unreadable ruleset (no privileges, `nft` missing) is
/// reported as `Missing`, which fails closed: the controller will try to install it.
pub async fn observe(_plan: &PolicyPlan) -> FirewallState {
    let live = tokio::task::spawn_blocking(helper::get_current_ruleset).await;
    match live {
        Ok(Ok(rs)) => classify(&rs),
        _ => FirewallState::Missing,
    }
}

/// Map an nftables ruleset onto plan vocabulary.
///
/// Public so the plan-audit test can run it over freshly rendered objects and assert that
/// nothing in the renderer's output lands in `unknown_objects` — the check that keeps the
/// accepted nftables subset explicit.
pub fn classify(rs: &Nftables<'_>) -> FirewallState {
    let mut present = FirewallPresent::default();
    let mut saw_table = false;
    // The DNS interception is one policy realised as two kernel rules, so it is accumulated
    // here and collapsed into the flag only once the whole ruleset has been read.
    // Transport → whether that redirect rule leaves gateway-addressed queries alone.
    let mut dns_protos: std::collections::BTreeMap<String, bool> = std::collections::BTreeMap::new();

    for obj in rs.objects.iter() {
        // The kernel reports state as list objects; a rendered ruleset wraps them in commands.
        let item = match obj {
            NfObject::ListObject(o) => o,
            NfObject::CmdObject(nftables::schema::NfCmd::Add(o)) => o,
            // Deletes and flushes in a rendered transaction are scaffolding, not state.
            NfObject::CmdObject(_) => continue,
        };
        match item {
            NfListObject::Table(t) if t.name == TABLE => saw_table = true,
            // Objects belonging to other tables are none of our business.
            NfListObject::Chain(c) if c.table == TABLE => {
                present.chains.insert(c.name.to_string());
            }
            NfListObject::Set(s) if s.table == TABLE => {
                let nets: std::collections::BTreeSet<ipnet::IpNet> = s
                    .elem
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(expr_to_net)
                    .collect();
                let is_timeout = s
                    .flags
                    .as_ref()
                    .is_some_and(|f| f.contains(&nftables::schema::SetFlag::Timeout));
                if is_timeout {
                    present.dynamic_sets.insert(s.name.to_string());
                } else {
                    present.static_sets.insert(s.name.to_string(), nets);
                }
            }
            NfListObject::Element(e) if e.table == TABLE => {
                // Elements added separately from the set definition (the kernel reports them
                // inline, but a rendered `static_update` emits them as their own object).
                if let Some(set) = present.static_sets.get_mut(e.name.as_ref()) {
                    set.extend(e.elem.iter().filter_map(expr_to_net));
                }
            }
            NfListObject::Rule(r) if r.table == TABLE => {
                classify_rule(r.chain.as_ref(), &r.expr, &mut present, &mut dns_protos);
            }
            other => {
                if in_our_table(other) {
                    present.unknown_objects.push(format!("{other:?}"));
                }
            }
        }
    }

    // Both, never either. The redirect is two rules — one for udp, one for tcp — and a flag
    // set by whichever came first meant a ruleset missing the tcp half read as fully
    // intercepting. Nothing would ever repair it, and TCP DNS would leave the gateway through
    // the ordinary steering plane instead of the resolver: no query log, no filtering, and
    // `direct_domains` never learning the address it was supposed to steer, so those domains
    // quietly go through the tunnel. Not a leak — the kill-switch still holds — but the policy
    // silently stops being the policy, with the controller reporting converged. Same shape as
    // a half-removed v4/v6 `ip rule` pair, which is the other place one logical object is two
    // kernel objects.
    present.dns_redirect = ["udp", "tcp"].iter().all(|p| dns_protos.contains_key(*p));
    present.dns_redirect_skips_local =
        ["udp", "tcp"].iter().all(|p| dns_protos.get(*p).copied().unwrap_or(false));

    // Sorted, because this list is *identity*, not just text: the drift a foreign object
    // produces is keyed on the joined names, and a set of objects reported in two orders would
    // be two different problems across two passes — which is exactly what makes "did it go
    // away?" a set difference rather than a guess.
    present.unknown_objects.sort();

    if saw_table || !present.chains.is_empty() {
        FirewallState::Present(Box::new(present))
    } else {
        FirewallState::Missing
    }
}

/// Whether an object we didn't recognise nonetheless lives in our table (and so is worth
/// reporting as unknown rather than ignoring entirely).
fn in_our_table(o: &NfListObject<'_>) -> bool {
    match o {
        NfListObject::Table(t) => t.name == TABLE,
        NfListObject::Chain(c) => c.table == TABLE,
        NfListObject::Rule(r) => r.table == TABLE,
        NfListObject::Set(s) => s.table == TABLE,
        NfListObject::Map(m) => m.table == TABLE,
        NfListObject::Element(e) => e.table == TABLE,
        _ => false,
    }
}

/// Recognise the handful of rule shapes this daemon emits, and record anything else.
fn classify_rule(
    chain: &str,
    exprs: &[Statement<'_>],
    out: &mut FirewallPresent,
    dns_protos: &mut std::collections::BTreeMap<String, bool>,
) {
    match chain {
        "premark" => {
            if let Some(marks) = ct_restore_marks(exprs) {
                out.ct_restore_marks = Some(marks);
            } else if is_ct_pin_default(exprs) {
                out.ct_pin_default = true;
            } else if let Some((set, mark)) = steering(exprs) {
                out.premark_steering.push((set, mark));
            } else if is_ct_save(exprs) {
                out.ct_save = true;
            } else {
                out.unknown_objects.push(format!("premark rule {exprs:?}"));
            }
        }
        "postnat" => match masquerade_oif(exprs) {
            Some(oif) => out.masquerade.push(oif),
            None => out.unknown_objects.push(format!("postnat rule {exprs:?}")),
        },
        "dnsnat" => match dns_redirect_proto(exprs) {
            Some(proto) => {
                dns_protos.insert(proto, skips_local_daddr(exprs));
            }
            None => out.unknown_objects.push(format!("dnsnat rule {exprs:?}")),
        },
        "killswitch" => {
            let drops = exprs.iter().any(|e| matches!(e, Statement::Drop(_)));
            // Two drops share this chain, and only the mark-gated one is the kill-switch. Any
            // `drop` used to count, so a chain holding just the invalid-state rule would have
            // read as armed — exactly the "chain present, protects nothing" state the gate in
            // front of `wg0` exists to refuse.
            if drops && ct_value(exprs, "state") == Some("invalid") {
                out.invalid_drop = true;
            } else if drops && matches_meta_mark(exprs) {
                out.killswitch_rule = true;
            } else {
                out.unknown_objects.push(format!("killswitch rule {exprs:?}"));
            }
        }
        // The MSS clamp carries no policy state, so its presence is implied by the chain.
        "mssclamp" => {}
        other => out.unknown_objects.push(format!("rule in unexpected chain {other}")),
    }
}

/// `iifname X <proto> dport 53 redirect to :<port>` → which transport it intercepts.
///
/// The transport is read from the port match rather than from `meta l4proto`, because that is
/// the half that says *which* port-53 traffic this rule catches.
fn dns_redirect_proto(exprs: &[Statement<'_>]) -> Option<String> {
    if !exprs.iter().any(|e| matches!(e, Statement::Redirect(_))) {
        return None;
    }
    exprs.iter().find_map(|e| match e {
        Statement::Match(m) => match &m.left {
            Expression::Named(NamedExpression::Payload(Payload::PayloadField(f)))
                if f.field == "dport" =>
            {
                Some(f.protocol.to_string())
            }
            _ => None,
        },
        _ => None,
    })
}

/// `iifname X ct mark { … } meta mark set ct mark; return` → the trusted marks.
fn ct_restore_marks(exprs: &[Statement<'_>]) -> Option<Vec<u32>> {
    if !exprs.iter().any(|e| matches!(e, Statement::Return(_))) {
        return None;
    }
    for e in exprs {
        if let Statement::Match(m) = e {
            if let (
                Expression::Named(NamedExpression::CT(_)),
                Expression::Named(NamedExpression::Set(items)),
            ) = (&m.left, &m.right)
            {
                // Sorted on the way in, matching `PolicyPlan::known_marks`. The kernel
                // already returns set elements ascending, so this is belt and braces against
                // a future nft that does not — the comparison downstream is `Vec` equality,
                // and a set that compares by order is a set that is sometimes wrong.
                let mut marks: Vec<u32> = items
                    .iter()
                    .filter_map(|i| match i {
                        nftables::expr::SetItem::Element(Expression::Number(n)) => Some(*n),
                        _ => None,
                    })
                    .collect();
                marks.sort_unstable();
                return Some(marks);
            }
        }
    }
    None
}

/// `iifname X ip daddr @set meta mark set N` → `(set, N)`.
fn steering(exprs: &[Statement<'_>]) -> Option<(String, u32)> {
    let mut set = None;
    let mut mark = None;
    for e in exprs {
        match e {
            Statement::Match(m) => {
                if let Expression::String(s) = &m.right {
                    if let Some(name) = s.strip_prefix('@') {
                        set = Some(name.to_string());
                    }
                }
            }
            Statement::Mangle(mg) => {
                if let (
                    Expression::Named(NamedExpression::Meta(_)),
                    Expression::Number(n),
                ) = (&mg.key, &mg.value)
                {
                    mark = Some(*n);
                }
            }
            _ => {}
        }
    }
    Some((set?, mark?))
}

/// `iifname X ct direction original ct state established ct mark 0 return`.
fn is_ct_pin_default(exprs: &[Statement<'_>]) -> bool {
    exprs.iter().any(|e| matches!(e, Statement::Return(_)))
        && ct_value(exprs, "state") == Some("established")
        && exprs.iter().any(|e| {
            matches!(e, Statement::Match(m)
                if matches!(&m.left, Expression::Named(NamedExpression::CT(ct)) if ct.key == "mark")
                    && matches!(&m.right, Expression::Number(0)))
        })
}

/// The string a `ct <key>` match compares against, e.g. `ct state invalid` → `invalid`.
///
/// nft lists a single flag either as a plain string or as a one-element array depending on
/// version and operator, so both are read.
fn ct_value<'a>(exprs: &'a [Statement<'_>], key: &str) -> Option<&'a str> {
    exprs.iter().find_map(|e| match e {
        Statement::Match(m) => match (&m.left, &m.right) {
            (Expression::Named(NamedExpression::CT(ct)), right) if ct.key == key => match right {
                Expression::String(s) => Some(s.as_ref()),
                Expression::List(items) if items.len() == 1 => match &items[0] {
                    Expression::String(s) => Some(s.as_ref()),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        },
        _ => None,
    })
}

/// Whether a rule compares `meta mark` against a number — the kill-switch's direct-mark gate.
fn matches_meta_mark(exprs: &[Statement<'_>]) -> bool {
    exprs.iter().any(|e| {
        matches!(e, Statement::Match(m)
            if matches!(&m.left, Expression::Named(NamedExpression::Meta(meta)) if meta.key == nftables::expr::MetaKey::Mark)
                && matches!(&m.right, Expression::Number(_)))
    })
}

/// `fib daddr type != local` — a redirect rule that leaves gateway-addressed queries alone.
fn skips_local_daddr(exprs: &[Statement<'_>]) -> bool {
    exprs.iter().any(|e| {
        matches!(e, Statement::Match(m)
            if matches!(&m.left, Expression::Named(NamedExpression::Fib(_)))
                && matches!(&m.right, Expression::String(s) if s == "local")
                && m.op == nftables::stmt::Operator::NEQ)
    })
}

/// `iifname X ct mark set meta mark`.
fn is_ct_save(exprs: &[Statement<'_>]) -> bool {
    exprs.iter().any(|e| {
        matches!(
            e,
            Statement::Mangle(mg)
                if matches!(&mg.key, Expression::Named(NamedExpression::CT(_)))
                    && matches!(&mg.value, Expression::Named(NamedExpression::Meta(_)))
        )
    })
}

/// `oifname X masquerade` → `X`.
fn masquerade_oif(exprs: &[Statement<'_>]) -> Option<String> {
    if !exprs.iter().any(|e| matches!(e, Statement::Masquerade(_))) {
        return None;
    }
    exprs.iter().find_map(|e| match e {
        Statement::Match(m) => match (&m.left, &m.right) {
            (
                Expression::Named(NamedExpression::Meta(meta)),
                Expression::String(s),
            ) if meta.key == nftables::expr::MetaKey::Oifname => Some(s.to_string()),
            _ => None,
        },
        _ => None,
    })
}

fn expr_to_net(e: &Expression<'_>) -> Option<ipnet::IpNet> {
    match e {
        Expression::Named(NamedExpression::Prefix(p)) => {
            let Expression::String(addr) = p.addr.as_ref() else { return None };
            format!("{addr}/{}", p.len).parse().ok()
        }
        Expression::Named(NamedExpression::Elem(el)) => expr_to_net(&el.val),
        Expression::String(s) => s
            .parse::<ipnet::IpNet>()
            .ok()
            .or_else(|| s.parse::<std::net::IpAddr>().ok().map(ipnet::IpNet::from)),
        _ => None,
    }
}

/// Carry out a firewall action.
pub async fn perform(
    auth: &MutationAuthority,
    action: &Action,
    plan: &PolicyPlan,
) -> Result<()> {
    let fw = plan.firewall.clone();
    match action {
        Action::RestoreFirewallTable => {
            // Only when the table is genuinely absent: this render resets it, which cascades
            // away every resolver-learned element.
            let auth = auth.clone();
            tokio::task::spawn_blocking(move || firewall::apply(&auth, &fw)).await??;
            info!("firewall table installed");
            Ok(())
        }
        Action::UpdateStaticFirewallPolicy => {
            // In-place: dynamic sets keep their contents, so a policy refresh never silently
            // reverts a client-cached address to the default egress.
            let observed = observe(plan).await;
            let owned: Vec<String> = observed
                .present()
                .map(|p| {
                    p.static_sets.keys().chain(p.dynamic_sets.iter()).cloned().collect()
                })
                .unwrap_or_default();
            let auth = auth.clone();
            tokio::task::spawn_blocking(move || {
                firewall::apply_static_update(&auth, &fw, &owned)
            })
            .await??;
            Ok(())
        }
        other => anyhow::bail!("firewall actor cannot perform {other:?}"),
    }
}

pub async fn teardown(auth: &MutationAuthority) -> Result<()> {
    let auth = auth.clone();
    tokio::task::spawn_blocking(move || firewall::teardown(&auth)).await?
}

/// Put resolver-learned set elements back after a full re-apply.
///
/// `firewall::apply` renders the table from scratch, which cascades away `ddns*` and `dom_*` —
/// every address the resolver has steered since boot. Established flows survive on their
/// conntrack mark, but a *new* connection to an address a client still has cached would silently
/// revert to the default egress until that client happens to re-resolve. For a `direct`
/// carve-out like a bank or a campus range that is a visible break, and the fix has been
/// documented in this module since before there was anything able to perform it.
///
/// Best-effort by design: this restores availability, never safety. A failure leaves the same
/// state a re-apply used to leave unconditionally, and the next answer for the same name repairs
/// it, so it is logged rather than propagated into the reconcile pass.
pub async fn reseed(
    sink: std::sync::Arc<dyn vpngw_evidence::sink::TraceSink>,
    registry: &crate::dns::steer::SteerRegistry,
) {
    let live = registry.membership();
    if live.is_empty() {
        return;
    }
    let mut restored = 0usize;
    for m in live {
        let set = firewall::domain_set_label(&m.target);
        let auth = MutationAuthority::resolver(set, sink.clone());
        let (target, ips, ttl) = (m.target.clone(), m.ips.clone(), m.ttl);
        let count = ips.len();
        let done = tokio::task::spawn_blocking(move || {
            firewall::add_domain_ips(&auth, &target, &ips, ttl)
        })
        .await;
        match done {
            Ok(Ok(())) => restored += count,
            Ok(Err(e)) => tracing::warn!(target = %m.target.as_str(), error = %e, "could not re-seed steered addresses"),
            Err(e) => tracing::warn!(error = %e, "re-seed task failed"),
        }
    }
    if restored > 0 {
        tracing::info!(addresses = restored, "re-seeded resolver-learned addresses after a firewall rebuild");
    }
}
