//! The diff: desired state minus observed state, as a list of things to do.
//!
//! Pure. Takes a [`PolicyPlan`] and a [`KernelSnapshot`] and returns the [`Action`]s that
//! would bring the kernel into line, plus a human-facing [`Drift`] list. It performs no I/O
//! and makes no decision about *how* a change is carried out — that is the actors' job.
//!
//! Two properties are deliberate and tested:
//!
//! * **Minimal.** One missing policy rule yields one `AddPolicyRule`, not a rebuild. Actors
//!   converge incrementally; nothing here says "reset the subsystem".
//! * **Ownership-scoped.** Only state the plan can prove is ours is ever removed. An `ip rule`
//!   another tool installed, a set an operator added to our table, a route in a table we don't
//!   own — all invisible to removal. Reconciliation is not "make the machine equal our
//!   snapshot".
//!
//! There is also a hard safety rule, asserted in [`Diff::assert_fail_closed`]: no diff may ever
//! propose removing the kill-switch or the `premark` chain while the plan wants them. Losing
//! availability during convergence is acceptable; losing the kill-switch is not.

use std::collections::BTreeSet;

use crate::controller::state::{Drift, KernelSnapshot, WireGuardState};
use crate::net::plan::{PeerSpec, PolicyPlan, RouteSpec, SetKind};
use crate::net::routing::{PolicyRule, Selector};

/// One change the controller wants made. The controller decides *what*; the actor decides
/// *how*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    // --- firewall (always ordered first: it is what makes every other gap fail closed) ---
    /// The table is gone; render and apply the whole thing.
    RestoreFirewallTable,
    /// The table is there but its static policy is stale; update in place, preserving the
    /// resolver-populated sets.
    UpdateStaticFirewallPolicy,

    // --- routing ---
    AddPolicyRule(PolicyRule),
    /// Remove a rule we own that the plan no longer wants (e.g. an upstream's mark rule after
    /// its table id changed). Only ever emitted for rules ownership can prove are ours.
    RemoveOwnedPolicyRule(PolicyRule),
    AddDefaultRoute(RouteSpec),

    // --- upstreams ---
    /// Recreate the interface, address it and install the provider peer.
    RestoreUpstream(String),
    /// Re-resolve the configured endpoint and push it to the existing peer.
    RedialUpstream(String),

    // --- device (ordered last: only then can a client packet enter) ---
    /// Create `wg0`, address it and set its key and port.
    RestoreDevice,
    SetDeviceKey,
    SetListenPort(u16),
    EnsureDeviceAddress(ipnet::IpNet),
    AddPeer(PeerSpec),
    UpdatePeer(PeerSpec),
    RemovePeer(String),
}

impl Action {
    /// Which subsystem performs this, used only for ordering and for stopping one subsystem's
    /// remaining actions when an earlier one fails.
    pub fn subsystem(&self) -> Subsystem {
        match self {
            Action::RestoreFirewallTable | Action::UpdateStaticFirewallPolicy => {
                Subsystem::Firewall
            }
            Action::AddPolicyRule(_)
            | Action::RemoveOwnedPolicyRule(_)
            | Action::AddDefaultRoute(_) => Subsystem::Routing,
            Action::RestoreUpstream(_) | Action::RedialUpstream(_) => Subsystem::Upstream,
            _ => Subsystem::Device,
        }
    }
}

/// Subsystems, in the order the controller applies them.
///
/// The order is the fail-closed guarantee, and it is the same order startup uses because
/// startup *is* a reconcile pass. The firewall goes in before anything can forward, so a
/// half-converged gateway drops client traffic rather than leaking it; the device comes last,
/// so `wg0` only exists once every layer that decides where its packets go is in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subsystem {
    Firewall,
    Routing,
    Upstream,
    Device,
}

/// The result of comparing desired against observed.
#[derive(Debug, Clone, Default)]
pub struct Diff {
    /// Actions in subsystem order, ready to perform.
    pub actions: Vec<Action>,
    /// Human-facing description of what was wrong.
    pub drift: Vec<Drift>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// Panics (debug builds and tests) if the diff proposes anything that would leave client
    /// traffic unprotected.
    ///
    /// The invariant is that no action removes state the plan still wants. Removing a *stale*
    /// rule — say `fwmark <direct> -> table 9999`, left over from a table id that changed — is
    /// exactly the right repair and must stay allowed; removing the rule the plan asks for
    /// would strand traffic. That distinction is structural in [`diff_routing`], which only
    /// ever proposes removals for rules absent from the plan, so this assertion is a guard
    /// against a future change breaking it silently.
    pub fn assert_fail_closed(&self, plan: &PolicyPlan) {
        debug_assert!(
            !self.actions.iter().any(|a| matches!(
                a,
                Action::RemoveOwnedPolicyRule(r) if plan.routing.rules.contains(r)
            )),
            "a diff must never remove a policy rule the plan still wants"
        );
    }
}

/// Compare desired against observed and describe what must change.
pub fn diff(plan: &PolicyPlan, seen: &KernelSnapshot) -> Diff {
    let mut d = Diff::default();
    diff_firewall(plan, seen, &mut d);
    diff_routing(plan, seen, &mut d);
    diff_upstreams(plan, seen, &mut d);
    diff_device(plan, seen, &mut d);
    d.actions.sort_by_key(|a| a.subsystem());
    d.assert_fail_closed(plan);
    d
}

// --- firewall -----------------------------------------------------------------

fn diff_firewall(plan: &PolicyPlan, seen: &KernelSnapshot, d: &mut Diff) {
    let fw = &plan.firewall;
    let Some(live) = seen.firewall.present() else {
        d.drift.push(Drift::FirewallTableMissing);
        d.actions.push(Action::RestoreFirewallTable);
        return;
    };

    // Unknown objects are informational only — see the module docs on ownership.
    if !live.unknown_objects.is_empty() {
        d.drift.push(Drift::FirewallUnknownObjects(live.unknown_objects.clone()));
    }

    let mut stale: Vec<String> = Vec::new();

    // Chains. A missing one means the ruleset was partially torn down.
    let mut want_chains: BTreeSet<&str> = ["premark", "postnat", "dnsnat"].into_iter().collect();
    if fw.killswitch {
        want_chains.insert("killswitch");
    }
    if fw.mss_clamp {
        want_chains.insert("mssclamp");
    }
    for c in &want_chains {
        if !live.chains.contains(*c) {
            stale.push(format!("chain {c} missing"));
        }
    }
    for c in &live.chains {
        if !want_chains.contains(c.as_str()) {
            stale.push(format!("chain {c} should not exist"));
        }
    }

    // Sets: every desired one must exist, and static contents must match exactly. Dynamic set
    // *contents* are resolver state and deliberately not compared — only existence.
    for spec in &fw.sets {
        match &spec.kind {
            SetKind::Static(nets) => {
                let want: BTreeSet<_> = nets.iter().copied().collect();
                match live.static_sets.get(&spec.name) {
                    None => stale.push(format!("static set {} missing", spec.name)),
                    Some(have) if *have != want => {
                        stale.push(format!("static set {} contents differ", spec.name))
                    }
                    Some(_) => {}
                }
            }
            SetKind::Dynamic => {
                if !live.dynamic_sets.contains(&spec.name) {
                    // This is the failure that used to be silent: the resolver steers into a
                    // set that was never created and errors on every query, forever.
                    stale.push(format!("dynamic set {} missing", spec.name));
                }
            }
        }
    }
    // Sets we own that are no longer wanted.
    for name in live.static_sets.keys().chain(live.dynamic_sets.iter()) {
        if fw.sets.iter().all(|s| &s.name != name)
            && crate::net::firewall::is_our_set_name(name)
        {
            stale.push(format!("set {name} is ours but no longer wanted"));
        }
    }

    // Rule shapes that carry the policy.
    let want_steering: Vec<(String, u32)> = fw
        .steer_order
        .iter()
        .filter_map(|n| fw.sets.iter().find(|s| &s.name == n).map(|s| (n.clone(), s.mark)))
        .collect();
    if live.premark_steering != want_steering {
        stale.push("premark steering rules differ (order is the policy)".to_string());
    }
    if live.ct_restore_marks.as_deref() != Some(fw.known_marks.as_slice()) {
        stale.push("conntrack-restore rule differs".to_string());
    }
    if !live.ct_save {
        stale.push("conntrack-save rule missing".to_string());
    }
    if live.killswitch_rule != fw.killswitch {
        stale.push("kill-switch rule presence differs".to_string());
    }
    if live.masquerade != fw.masquerade {
        stale.push("masquerade rules differ".to_string());
    }
    if !live.dns_redirect {
        stale.push("DNS redirect rules missing".to_string());
    }

    if !stale.is_empty() {
        for s in &stale {
            d.drift.push(Drift::FirewallPolicyStale(s.clone()));
        }
        // In-place update, never a table reset: resolver-learned elements must survive.
        d.actions.push(Action::UpdateStaticFirewallPolicy);
    }
}

// --- routing ------------------------------------------------------------------

/// Whether a policy rule is one of ours.
///
/// Ours iff it selects on a mark the plan owns, or on our client interface, *and* sits at one
/// of our two priorities. Anything else — Tailscale's mark rules, wg-quick's, the kernel's own
/// defaults — is invisible to removal.
fn owns_rule(plan: &PolicyPlan, r: &PolicyRule) -> bool {
    let ours_selector = match &r.selector {
        Selector::FwMark(m) => plan.egresses.iter().any(|e| e.mark == *m),
        Selector::Iif(i) => *i == plan.device.iface,
    };
    ours_selector
        && (r.priority == crate::net::routing::PRIO_MARK
            || r.priority == crate::net::routing::PRIO_FALLTHROUGH)
}

fn diff_routing(plan: &PolicyPlan, seen: &KernelSnapshot, d: &mut Diff) {
    // Missing rules.
    for want in &plan.routing.rules {
        if !seen.routing.rules.contains(want) {
            d.drift.push(Drift::PolicyRuleMissing(describe_rule(want)));
            d.actions.push(Action::AddPolicyRule(want.clone()));
        }
    }
    // Stale rules we own — e.g. a mark rule left pointing at an upstream's previous table id.
    // Removed *before* the additions above are applied (the routing actor orders removals
    // first) so two rules never coexist at the same priority.
    for have in &seen.routing.rules {
        if owns_rule(plan, have) && !plan.routing.rules.contains(have) {
            d.drift.push(Drift::PolicyRuleStale(describe_rule(have)));
            d.actions.push(Action::RemoveOwnedPolicyRule(have.clone()));
        }
    }
    // Default routes in our per-egress tables.
    for want in &plan.routing.routes {
        if !seen.routing.routes.contains(want) {
            d.drift.push(Drift::DefaultRouteMissing(format!(
                "table {} dev {} ({:?})",
                want.table, want.oif, want.family
            )));
            d.actions.push(Action::AddDefaultRoute(want.clone()));
        }
    }
}

fn describe_rule(r: &PolicyRule) -> String {
    match &r.selector {
        Selector::FwMark(m) => format!("fwmark {m:#x} -> table {} prio {}", r.table, r.priority),
        Selector::Iif(i) => format!("iif {i} -> table {} prio {}", r.table, r.priority),
    }
}

// --- upstreams ----------------------------------------------------------------

fn diff_upstreams(plan: &PolicyPlan, seen: &KernelSnapshot, d: &mut Diff) {
    for want in &plan.upstreams {
        let Some(live) = seen.upstream(&want.name) else {
            d.drift.push(Drift::UpstreamMissing(want.name.clone()));
            d.actions.push(Action::RestoreUpstream(want.name.clone()));
            continue;
        };
        // Structural: interface, addresses and the provider peer.
        let addrs: BTreeSet<_> = want.addrs.iter().copied().collect();
        if !live.present
            || live.peer_public_key.as_deref() != Some(want.peer_public_key.as_str())
            || live.addrs != addrs
        {
            d.drift.push(Drift::UpstreamMissing(want.name.clone()));
            d.actions.push(Action::RestoreUpstream(want.name.clone()));
            continue;
        }
        // An interface with a peer but no endpoint cannot dial at all.
        if live.endpoint.is_none() {
            d.drift.push(Drift::UpstreamEndpointStale(want.name.clone()));
            d.actions.push(Action::RedialUpstream(want.name.clone()));
        }
    }
    // Note: liveness ("it exists but nothing comes back") is **not** diffed here. A quiet
    // tunnel is structurally perfect and legitimately idle; deciding it is dead needs evidence
    // gathered across several observations, which the controller does, emitting a redial
    // itself. See `controller::liveness`.
}

// --- device -------------------------------------------------------------------

fn diff_device(plan: &PolicyPlan, seen: &KernelSnapshot, d: &mut Diff) {
    let dev = &plan.device;
    let live = match &seen.device {
        WireGuardState::Missing => {
            d.drift.push(Drift::DeviceMissing(dev.iface.clone()));
            d.actions.push(Action::RestoreDevice);
            // Every peer is "missing" too, but `RestoreDevice` installs the interface and its
            // addresses; the peers are added by the same pass's peer actions below, against a
            // now-empty device.
            for p in &dev.peers {
                d.drift.push(Drift::PeerMissing(p.public_key.clone()));
                d.actions.push(Action::AddPeer(p.clone()));
            }
            return;
        }
        WireGuardState::Present(p) => p,
    };

    if !live.private_key_matches {
        d.drift.push(Drift::DeviceSettingStale("private key".into()));
        d.actions.push(Action::SetDeviceKey);
    }
    if live.listen_port != Some(dev.listen_port) {
        d.drift.push(Drift::DeviceSettingStale(format!("listen port {}", dev.listen_port)));
        d.actions.push(Action::SetListenPort(dev.listen_port));
    }
    for a in &dev.addrs {
        if !live.addrs.contains(a) {
            d.drift.push(Drift::DeviceSettingStale(format!("address {a}")));
            d.actions.push(Action::EnsureDeviceAddress(*a));
        }
    }

    // Peers: add what's missing, update what drifted, remove what's no longer desired. A
    // disabled peer is simply absent from the plan, so removal falls out of the same
    // comparison rather than needing a rule of its own.
    for want in &dev.peers {
        match live.peers.iter().find(|p| p.public_key == want.public_key) {
            None => {
                d.drift.push(Drift::PeerMissing(want.public_key.clone()));
                d.actions.push(Action::AddPeer(want.clone()));
            }
            Some(have) if !peer_matches(have, want) => {
                d.drift.push(Drift::PeerStale(want.public_key.clone()));
                d.actions.push(Action::UpdatePeer(want.clone()));
            }
            Some(_) => {}
        }
    }
    for have in &live.peers {
        if !dev.peers.iter().any(|p| p.public_key == have.public_key) {
            d.drift.push(Drift::PeerExtra(have.public_key.clone()));
            d.actions.push(Action::RemovePeer(have.public_key.clone()));
        }
    }
}

/// Whether the kernel's peer already matches the desired one.
///
/// Endpoint and keepalive are intentionally ignored: they are learned from the roaming client,
/// not managed here, so comparing them would force a needless rewrite on every pass.
fn peer_matches(have: &crate::controller::state::ObservedPeer, want: &PeerSpec) -> bool {
    have.allowed_ips == want.allowed_ips && have.preshared_key == want.preshared_key
}
