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

use crate::controller::state::{
    DeviceSetting, Drift, FirewallStale, KernelSnapshot, WireGuardState,
};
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
            Action::AddPolicyRule(_) | Action::RemoveOwnedPolicyRule(_) => Subsystem::Routing,
            Action::AddDefaultRoute(_) => Subsystem::EgressRoutes,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Subsystem {
    Firewall,
    Routing,
    Upstream,
    /// Default routes into the per-egress tables.
    ///
    /// The routing actor performs these, but they are ordered *after* `Upstream` because a
    /// route cannot exist before the interface it sends packets out of. On a cold start the
    /// upstream's tunnel is created by the very pass that installs its route, so grouping
    /// these with the policy rules made the first pass fail with "interface not found" and
    /// the daemon exit rather than come up.
    ///
    /// Moving them later costs nothing in safety. A table with no default route falls through
    /// to `main` — the uplink — where the kill-switch installed in the first phase drops
    /// anything not authorized for the direct path, and `wg0` still comes last, so no client
    /// packet exists while the gap is open.
    EgressRoutes,
    Device,
}

/// The result of comparing desired against observed.
///
/// Actions and drift are recorded together rather than as two independent lists: `links` says
/// which drift each action was proposed to repair. That relation is what lets an evidence
/// verifier check "this action was justified" and "the thing it claimed to fix went away"
/// without re-deriving the comparison — and it is why actions must stay in the order they were
/// added (see the assertion in [`diff`]), since the links are positional.
#[derive(Debug, Clone, Default)]
pub struct Diff {
    /// Actions in subsystem order, ready to perform.
    pub actions: Vec<Action>,
    /// Human-facing description of what was wrong.
    pub drift: Vec<Drift>,
    /// `(action index, drift index)` pairs: why each action is in the list.
    links: Vec<(usize, usize)>,
}

impl Diff {
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    /// Record drift and the single action proposed to repair it.
    fn repair(&mut self, drift: Drift, action: Action) {
        self.repair_many(vec![drift], action);
    }

    /// Record several drifts that one action repairs together.
    ///
    /// The firewall's static policy is the motivating case: a dozen mismatched objects are
    /// fixed by one in-place update, and each of them justifies it.
    fn repair_many(&mut self, drift: Vec<Drift>, action: Action) {
        let a = self.actions.len();
        self.actions.push(action);
        for d in drift {
            let i = self.drift.len();
            self.drift.push(d);
            self.links.push((a, i));
        }
    }

    /// Record drift that is *not* a reason to act.
    fn report(&mut self, drift: Drift) {
        self.drift.push(drift);
    }

    /// The drift the action at `index` was proposed to repair.
    pub fn targets_of(&self, index: usize) -> impl Iterator<Item = &Drift> {
        self.links.iter().filter(move |(a, _)| *a == index).map(|(_, d)| &self.drift[*d])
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
    diff_egress_routes(plan, seen, &mut d);
    diff_device(plan, seen, &mut d);
    // The sub-diffs already run firewall -> routing -> upstream -> egress routes -> device, so
    // the actions come out in subsystem order. This used to be a (stable, and therefore no-op) sort; it is an
    // assertion now because `Diff::links` is positional — a sort would silently detach every
    // action from the drift that justifies it.
    debug_assert!(
        d.actions.windows(2).all(|w| w[0].subsystem() <= w[1].subsystem()),
        "diff must emit actions in subsystem order: {:?}",
        d.actions
    );
    d.assert_fail_closed(plan);
    d
}

// --- firewall -----------------------------------------------------------------

fn diff_firewall(plan: &PolicyPlan, seen: &KernelSnapshot, d: &mut Diff) {
    let fw = &plan.firewall;
    let Some(live) = seen.firewall.present() else {
        d.repair(Drift::FirewallTableMissing, Action::RestoreFirewallTable);
        return;
    };

    // Unknown objects are informational only — see the module docs on ownership.
    if !live.unknown_objects.is_empty() {
        d.report(Drift::FirewallUnknownObjects(live.unknown_objects.clone()));
    }

    let mut stale: Vec<Drift> = Vec::new();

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
            stale.push(fw_stale(FirewallStale::ChainMissing((*c).to_string())));
        }
    }
    for c in &live.chains {
        if !want_chains.contains(c.as_str()) {
            stale.push(fw_stale(FirewallStale::ChainUnexpected(c.clone())));
        }
    }

    // Sets: every desired one must exist, and static contents must match exactly. Dynamic set
    // *contents* are resolver state and deliberately not compared — only existence.
    for spec in &fw.sets {
        match &spec.kind {
            SetKind::Static(nets) => {
                let want: BTreeSet<_> = nets.iter().copied().collect();
                match live.static_sets.get(&spec.name) {
                    None => {
                        stale.push(fw_stale(FirewallStale::StaticSetMissing(spec.name.clone())))
                    }
                    Some(have) if *have != want => {
                        stale.push(fw_stale(FirewallStale::StaticSetDiffers(spec.name.clone())))
                    }
                    Some(_) => {}
                }
            }
            SetKind::Dynamic => {
                if !live.dynamic_sets.contains(&spec.name) {
                    // This is the failure that used to be silent: the resolver steers into a
                    // set that was never created and errors on every query, forever.
                    stale.push(fw_stale(FirewallStale::DynamicSetMissing(spec.name.clone())));
                }
            }
        }
    }
    // Sets we own that are no longer wanted.
    for name in live.static_sets.keys().chain(live.dynamic_sets.iter()) {
        if fw.sets.iter().all(|s| &s.name != name)
            && crate::net::firewall::is_our_set_name(name)
        {
            stale.push(fw_stale(FirewallStale::SetUnwanted(name.clone())));
        }
    }

    // Rule shapes that carry the policy.
    let want_steering: Vec<(String, u32)> = fw
        .steer_order
        .iter()
        .filter_map(|n| fw.sets.iter().find(|s| &s.name == n).map(|s| (n.clone(), s.mark)))
        .collect();
    if live.premark_steering != want_steering {
        stale.push(fw_stale(FirewallStale::SteeringOrder));
    }
    // A set, not a list: the kernel hands set elements back in ascending order regardless of
    // how they were written, so comparing them as an ordered list made a policy whose direct
    // mark was not the lowest permanently and unrepairably stale.
    let same_marks = live.ct_restore_marks.as_deref().is_some_and(|live| {
        let (mut live, mut want) = (live.to_vec(), fw.known_marks.clone());
        live.sort_unstable();
        want.sort_unstable();
        live == want
    });
    if !same_marks {
        stale.push(fw_stale(FirewallStale::CtRestoreMarks));
    }
    if !live.ct_save {
        stale.push(fw_stale(FirewallStale::CtSaveMissing));
    }
    if live.ct_pin_default != fw.pin_default_flows {
        stale.push(fw_stale(FirewallStale::DefaultFlowPinning));
    }
    if live.invalid_drop != fw.killswitch {
        stale.push(fw_stale(FirewallStale::InvalidDrop));
    }
    if live.killswitch_rule != fw.killswitch {
        stale.push(fw_stale(FirewallStale::KillswitchPresence { want: fw.killswitch }));
    }
    if live.masquerade != fw.masquerade {
        stale.push(fw_stale(FirewallStale::Masquerade));
    }
    // An interception that NATs gateway-addressed queries still intercepts, but it is the old
    // shape and the conntrack clashes it causes are why it changed; converge onto the new one.
    if !live.dns_redirect || !live.dns_redirect_skips_local {
        stale.push(fw_stale(FirewallStale::DnsRedirect));
    }

    if !stale.is_empty() {
        // In-place update, never a table reset: resolver-learned elements must survive.
        d.repair_many(stale, Action::UpdateStaticFirewallPolicy);
    }
}

fn fw_stale(s: FirewallStale) -> Drift {
    Drift::FirewallPolicyStale(s)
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
            d.repair(
                Drift::PolicyRuleMissing(want.clone()),
                Action::AddPolicyRule(want.clone()),
            );
        }
    }
    // Stale rules we own — e.g. a mark rule left pointing at an upstream's previous table id.
    // Removed *before* the additions above are applied (the routing actor orders removals
    // first) so two rules never coexist at the same priority.
    for have in &seen.routing.rules {
        if owns_rule(plan, have) && !plan.routing.rules.contains(have) {
            d.repair(
                Drift::PolicyRuleStale(have.clone()),
                Action::RemoveOwnedPolicyRule(have.clone()),
            );
        }
    }
}

// --- egress routes ------------------------------------------------------------

/// Default routes in our per-egress tables.
///
/// Separate from [`diff_routing`] purely for ordering: see [`Subsystem::EgressRoutes`]. The
/// comparison itself is the same one it always was.
fn diff_egress_routes(plan: &PolicyPlan, seen: &KernelSnapshot, d: &mut Diff) {
    for want in &plan.routing.routes {
        if !seen.routing.routes.contains(want) {
            d.repair(
                Drift::DefaultRouteMissing(want.clone()),
                Action::AddDefaultRoute(want.clone()),
            );
        }
    }
}

// --- upstreams ----------------------------------------------------------------

fn diff_upstreams(plan: &PolicyPlan, seen: &KernelSnapshot, d: &mut Diff) {
    for want in &plan.upstreams {
        let Some(live) = seen.upstream(&want.name) else {
            d.repair(
                Drift::UpstreamMissing(want.name.clone()),
                Action::RestoreUpstream(want.name.clone()),
            );
            continue;
        };
        // Structural: interface, addresses and the provider peer — including whether that peer
        // holds a pre-shared key. Presence is compared, not the key itself: the kernel will not
        // hand back what it was given, and the plan's copy is a secret the snapshot must not
        // hold. A wrong PSK is invisible from here, but an absent one where the provider
        // requires it (or a stale one left behind where the plan dropped it) is exactly the
        // shape that leaves a structurally perfect tunnel carrying nothing while the controller
        // reports converged.
        //
        // Addresses are a *subset* test, exactly as the client device's are, and for the same
        // reason: neither actor removes an address, so demanding equality states a desired
        // state no repair in this program can reach. An extra address on `wgvpn0` — the one
        // left behind when a provider reconfiguration changes the tunnel address — made the
        // upstream permanently `UpstreamMissing`, `RestoreUpstream` re-added what was already
        // there on every pass, and the generation never advanced again. The fake kernel could
        // not show it, because its `RestoreUpstream` replaces the whole upstream and so is
        // strictly more capable than the actor it stands in for.
        if !live.present
            || !live.private_key_matches
            || live.peer_public_key.as_deref() != Some(want.peer_public_key.as_str())
            || !want.addrs.iter().all(|a| live.addrs.contains(a))
            || live.preshared_key != want.preshared_key.is_some()
        {
            d.repair(
                Drift::UpstreamMissing(want.name.clone()),
                Action::RestoreUpstream(want.name.clone()),
            );
            continue;
        }
        // An interface with a peer but no endpoint cannot dial at all.
        if live.endpoint.is_none() {
            d.repair(
                Drift::UpstreamEndpointStale(want.name.clone()),
                Action::RedialUpstream(want.name.clone()),
            );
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
            d.repair(Drift::DeviceMissing(dev.iface.clone()), Action::RestoreDevice);
            // Every peer is "missing" too, but `RestoreDevice` installs the interface and its
            // addresses; the peers are added by the same pass's peer actions below, against a
            // now-empty device.
            for p in &dev.peers {
                d.repair(Drift::PeerMissing(p.public_key.clone()), Action::AddPeer(p.clone()));
            }
            return;
        }
        WireGuardState::Present(p) => p,
    };

    if !live.private_key_matches {
        d.repair(Drift::DeviceSettingStale(DeviceSetting::PrivateKey), Action::SetDeviceKey);
    }
    if live.listen_port != Some(dev.listen_port) {
        d.repair(
            Drift::DeviceSettingStale(DeviceSetting::ListenPort(dev.listen_port)),
            Action::SetListenPort(dev.listen_port),
        );
    }
    for a in &dev.addrs {
        if !live.addrs.contains(a) {
            d.repair(
                Drift::DeviceSettingStale(DeviceSetting::Address(*a)),
                Action::EnsureDeviceAddress(*a),
            );
        }
    }

    // Peers: add what's missing, update what drifted, remove what's no longer desired. A
    // disabled peer is simply absent from the plan, so removal falls out of the same
    // comparison rather than needing a rule of its own.
    for want in &dev.peers {
        match live.peers.iter().find(|p| p.public_key == want.public_key) {
            None => {
                d.repair(
                    Drift::PeerMissing(want.public_key.clone()),
                    Action::AddPeer(want.clone()),
                );
            }
            Some(have) if !peer_matches(have, want) => {
                d.repair(
                    Drift::PeerStale(want.public_key.clone()),
                    Action::UpdatePeer(want.clone()),
                );
            }
            Some(_) => {}
        }
    }
    for have in &live.peers {
        if !dev.peers.iter().any(|p| p.public_key == have.public_key) {
            d.repair(
                Drift::PeerExtra(have.public_key.clone()),
                Action::RemovePeer(have.public_key.clone()),
            );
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
