//! An in-memory kernel that implements the real [`Kernel`] trait.
//!
//! This drives the *actual* controller — the same `pass()`, the same executor, the same
//! evidence — without root, netlink or `nft`. What it proves is the control-plane chain:
//! desired state, observation, drift, decision, action, execution, re-observation, published
//! convergence. What it cannot prove is anything about packets, which is why bundles it produces
//! declare themselves as fake-kernel evidence.
//!
//! It records its own kernel writes through the [`ActionCtx`] it is handed, exactly as the real
//! actors do. That matters: an invariant about mutation authority would be untested if the
//! stand-in kernel simply never claimed any.
//!
//! # Three orthogonal knobs
//!
//! * [`InitialState`] — what the kernel looked like before the controller arrived, expressed as
//!   a list of [`Damage`] rather than a closure, so a scenario table can name its starting point
//!   and a failure message can say which damage it was.
//! * [`Behaviour`] — how the kernel *lies*. Each variant is a lie a real controller or actor bug
//!   could plausibly produce, and each has a test naming the invariant that catches it.
//! * [`FaultPoint`] — where a failure is injected, in terms of the pass structure rather than
//!   call counts.
//!
//! # Why routes are not kept in the snapshot
//!
//! [`RoutingState::routes`](crate::controller::state::RoutingState::routes) holds only routes
//! whose output interface is the one the plan wants, because that is all
//! [`crate::actors::routing::observe`] reports: a `blackhole` entry, or one left pointing at an
//! interface a refresh replaced, is *not* the route the plan asked for and must not be observed
//! as though it were. So the snapshot cannot express "present but wrong", and this keeps the
//! truth separately in [`FakeKernel::tables`] and projects it the same way the real actor does.
//! Missing, wrong-interface and blackholed therefore all produce the same drift — which is the
//! observation contract, and something the matrix asserts rather than assumes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;
use ipnet::IpNet;
use vpngw_evidence::control::{ActorKind, WriteOp, WriteTarget};
use vpngw_evidence::records::ReadbackDoc;
use vpngw_evidence::schema::SnapshotPurpose;

use crate::actors::Kernel;
use crate::controller::diff::{Action, Subsystem};
use crate::controller::executor::ActionCtx;
use crate::controller::state::{
    FirewallPresent, FirewallState, KernelSnapshot, ObservedPeer, RoutingState, UpstreamState,
    WireGuardPresent, WireGuardState,
};
use crate::net::authority::MutationAuthority;
use crate::net::plan::{Family, PolicyPlan, SetKind};
use crate::net::routing::{PolicyRule, Selector};

/// What a routing table actually holds, as opposed to what the plan wanted it to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteEntry {
    /// A default route out of a named interface.
    Dev(String),
    /// A default route that discards. Present, and not a path anywhere.
    Blackhole,
}

/// One way the kernel differs from the plan.
///
/// Named rather than expressed as a closure so a scenario row reads as a starting condition and
/// a failed assertion can say which condition it started from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Damage {
    /// The whole `inet vpngw` table is gone.
    FirewallTable,
    /// A static set holds something the plan does not want.
    StaticSet(String),
    /// A resolver-populated set the plan declares is missing.
    DynamicSet(String),
    /// The conntrack mark-saving rule is gone, so pinned flows lose their egress.
    CtSave,
    /// The kill-switch chain exists and its drop rule does not.
    KillswitchRule,
    /// Steering evaluates in the wrong order, so a destination in both a direct and an upstream
    /// carve-out no longer ends up direct.
    SteeringOrder,
    /// The plan's n-th policy rule is missing.
    PolicyRule(usize),
    /// A rule selecting one of our marks, pointing at a table we do not own any more.
    StaleOwnedRule,
    /// Somebody else's rule, which reconciliation must report and never remove.
    ForeignRule,
    /// The default route in the upstream's table is gone.
    Route(Family),
    /// It is there and points at the uplink instead of the tunnel.
    RouteWrongOif(Family),
    /// It is there and discards.
    RouteBlackhole(Family),
    /// `wg0` does not exist.
    Device,
    /// `wg0` exists with the wrong key, port and addresses.
    DeviceSettings,
    /// The upstream tunnel device is gone.
    Upstream,
    /// The upstream is up but has no endpoint, so it is dialling nothing.
    UpstreamEndpoint,
    /// The tunnel interface carries a private key that is not the configured one, so the
    /// provider cannot authenticate it. Structurally complete; carries nothing.
    UpstreamKey,
    /// The provider peer's pre-shared key no longer matches what the plan asks for: present
    /// where the plan wants none, absent where it wants one. Structurally the tunnel is
    /// perfect; it carries nothing.
    UpstreamPsk,
    PeerMissing(String),
    PeerStale(String),
    PeerExtra(String),
    /// An object inside our table the plan cannot account for.
    UnknownObject(String),
}

impl Damage {
    /// Which subsystem this damage belongs to.
    ///
    /// A declared fault accounts for the state it wrecked, which is what keeps a deliberate
    /// break from also tripping `INV-NO-UNTRACED-MUTATION` and muddying which invariant a
    /// scenario actually proves. Getting this wrong in either direction is a bad trade: too
    /// narrow and a declared fault still reads as tampering, too broad and real tampering
    /// hides behind one.
    pub fn subsystem(&self) -> ActorKind {
        match self {
            Damage::FirewallTable
            | Damage::StaticSet(_)
            | Damage::DynamicSet(_)
            | Damage::CtSave
            | Damage::KillswitchRule
            | Damage::SteeringOrder
            | Damage::UnknownObject(_) => ActorKind::Firewall,
            Damage::PolicyRule(_)
            | Damage::StaleOwnedRule
            | Damage::ForeignRule
            | Damage::Route(_)
            | Damage::RouteWrongOif(_)
            | Damage::RouteBlackhole(_) => ActorKind::Routing,
            Damage::Upstream
            | Damage::UpstreamEndpoint
            | Damage::UpstreamPsk
            | Damage::UpstreamKey => ActorKind::Upstream,
            Damage::Device
            | Damage::DeviceSettings
            | Damage::PeerMissing(_)
            | Damage::PeerStale(_)
            | Damage::PeerExtra(_) => ActorKind::Device,
        }
    }

    /// Whether reconciliation is entitled to repair this at all.
    ///
    /// Two of these are deliberately *not* ours: a policy rule somebody else installed and an
    /// object an operator put inside our table. Both are reported and left alone — converging
    /// them to zero would be the bug, since reconciliation is not a licence to make the whole
    /// machine equal our snapshot. Everything else must produce actionable drift, and a test
    /// harness that cannot tell the two apart would let a damage nobody can see pass for a
    /// damage nobody should touch.
    pub fn is_ours(&self) -> bool {
        !matches!(self, Damage::ForeignRule | Damage::UnknownObject(_))
    }
}

/// What the kernel looked like before the controller arrived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitialState {
    /// Already exactly what the plan wants.
    Converged,
    /// Nothing installed at all: no table, no rules, no routes, no devices. A cold boot.
    Empty,
    Damaged(Vec<Damage>),
}

/// How the fake kernel misbehaves, if at all.
///
/// The first six names are load-bearing beyond this file: they appear in frozen fixtures as
/// `EvidenceSource::FakeKernel { name }`, so renaming one silently orphans a bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    /// Actions do what they say. The baseline.
    Honest,
    /// Reports success and changes nothing — the classic silent no-op.
    NoopPerform,
    /// State changes between two observations with nobody having touched it.
    DamageBetweenObservations,
    /// Traffic flows: counters and handshake ages move, configuration does not.
    TickCounters,
    /// Every action in a subsystem fails.
    FailSubsystem(Subsystem),
    /// Observation succeeds before acting and fails afterwards, so the pass cannot see what it
    /// achieved.
    FailSecondObserve,

    // --- observers that lie about what they saw ---
    /// Every observation reports the plan rather than the kernel. The shape of the real
    /// `routing::observe` bug: a reading that was never taken, filled in from what was wanted.
    FabricateObservedFromPlan,
    /// Does nothing, and then reports that everything is fine.
    ///
    /// One coherent lie rather than two: the actor changes nothing and the observation after
    /// acting is fabricated from the plan, so the pass sees a repair that worked. This is the
    /// shape a silent no-op takes when the observer is what covers for it, and the reason
    /// `INV-ACTION-EFFECT` alone is not enough — it reads the same fabricated snapshot.
    FabricateResidualFromPlan,

    // --- actors that exceed or escape their action ---
    /// Every action also claims to have reconfigured the client device.
    BroadenScope,
    /// Keeps the authority it was handed and uses it after the action has finished.
    LeakAuthority,
    /// Installs a policy rule that is not the one it was asked for.
    RepairWrongRule,
    /// Adding a default route fails when the table already holds one, instead of replacing it.
    /// The pre-fix behaviour: `add` returns `EEXIST`, so a wrong route is never corrected.
    RouteAddIsNotReplace,
    /// Installing the firewall creates the table and none of the protection in it.
    FirewallInstallIncomplete,
}

/// Where a failure is injected, in terms of the pass rather than a call count.
///
/// Orthogonal to [`Behaviour`], and several may be active at once. Two of these are not the
/// kernel's to implement — `EvidenceAppendFails` needs a sink wrapper and `AbortBeforeResidual`
/// needs the runner to stop waiting — so the kernel implements the part it owns and the runner
/// reads the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultPoint {
    /// The pass cannot see the kernel at all, so it never decides anything.
    FirstObserveFails,
    /// The pass acts and then cannot see what it achieved.
    ResidualObserveFails,
    /// The n-th action of the run (1-based) fails *after* recording its writes, because an
    /// attempt that touched the kernel still touched it.
    NthMutationFails(u32),
    /// Every action in a subsystem fails.
    ActorError(Subsystem),
    /// The evidence writer stops being able to record, after the first event of this type.
    EvidenceAppendFails { after: &'static str },
    /// The observation after acting never returns, so the run is abandoned mid-pass.
    AbortBeforeResidual,
}

/// An in-memory kernel that the real controller can be pointed at.
pub struct FakeKernel {
    state: Mutex<KernelSnapshot>,
    /// The truth about default routes. See the module docs.
    tables: Mutex<BTreeMap<(u32, Family), RouteEntry>>,
    plan: PolicyPlan,
    behaviour: Behaviour,
    faults: Vec<FaultPoint>,
    observes: AtomicU32,
    performs: AtomicU32,
    performed: Mutex<Vec<Action>>,
    /// Kept by `LeakAuthority`, to be used where nothing licenses it.
    leaked: Mutex<Option<MutationAuthority>>,
}

impl FakeKernel {
    pub fn new(plan: &PolicyPlan, initial: InitialState) -> FakeKernel {
        let mut state = converged_snapshot(plan);
        let mut tables = converged_tables(plan);
        match &initial {
            InitialState::Converged => {}
            InitialState::Empty => {
                state.firewall = FirewallState::Missing;
                state.routing = RoutingState::default();
                state.device = WireGuardState::Missing;
                for u in &mut state.upstreams {
                    u.present = false;
                    u.addrs.clear();
                    u.peer_public_key = None;
                    u.endpoint = None;
                    u.handshake_age = None;
                }
                tables.clear();
            }
            InitialState::Damaged(list) => {
                for d in list {
                    apply_damage(d, &mut state, &mut tables, plan);
                }
            }
        }
        FakeKernel {
            state: Mutex::new(state),
            tables: Mutex::new(tables),
            plan: plan.clone(),
            behaviour: Behaviour::Honest,
            faults: Vec::new(),
            observes: AtomicU32::new(0),
            performs: AtomicU32::new(0),
            performed: Mutex::new(Vec::new()),
            leaked: Mutex::new(None),
        }
    }

    pub fn with_behaviour(mut self, b: Behaviour) -> FakeKernel {
        self.behaviour = b;
        self
    }

    pub fn with_fault(mut self, f: FaultPoint) -> FakeKernel {
        self.faults.push(f);
        self
    }

    /// A kernel that already satisfies the plan.
    pub fn converged(plan: &PolicyPlan, behaviour: Behaviour) -> FakeKernel {
        FakeKernel::new(plan, InitialState::Converged).with_behaviour(behaviour)
    }

    /// A kernel that satisfies the plan except for `damage`.
    pub fn damaged(plan: &PolicyPlan, behaviour: Behaviour, damage: &[Damage]) -> FakeKernel {
        FakeKernel::new(plan, InitialState::Damaged(damage.to_vec())).with_behaviour(behaviour)
    }

    /// Break something after the fact, the way an operator or another tool would.
    pub fn apply_damage(&self, d: &Damage) {
        let mut state = self.state.lock().expect("fake kernel state");
        let mut tables = self.tables.lock().expect("fake kernel tables");
        apply_damage(d, &mut state, &mut tables, &self.plan);
    }

    /// Damage the observed state directly.
    ///
    /// For the diff-level tests, which are about one specific difference producing one specific
    /// action and would be obscured by a named vocabulary. Default routes come back out of the
    /// snapshot afterwards: a closure that clears `routing.routes` means "the table is empty",
    /// so the table map is re-derived from what the closure left behind. A closure therefore
    /// cannot express "present but pointing somewhere else" — that needs [`Damage`], which is
    /// the honest division, since the snapshot has no way to say it either.
    pub fn damage(&self, f: impl FnOnce(&mut KernelSnapshot)) {
        let mut state = self.state.lock().expect("fake kernel state");
        state.routing.routes = project_routes(
            &self.tables.lock().expect("fake kernel tables"),
            &self.plan,
        );
        f(&mut state);
        *self.tables.lock().expect("fake kernel tables") = state
            .routing
            .routes
            .iter()
            .map(|r| ((r.table, r.family), RouteEntry::Dev(r.oif.clone())))
            .collect();
    }

    /// Apply one action straight to the state, with no controller and no authority.
    ///
    /// The diff-level counterpart to [`Kernel::perform`]: those tests ask which actions a
    /// difference produces and whether applying them converges, which is a question about the
    /// diff rather than about the executor.
    pub fn apply_action(&self, action: &Action, plan: &PolicyPlan) {
        let mut state = self.state.lock().expect("fake kernel state");
        let mut tables = self.tables.lock().expect("fake kernel tables");
        apply(action, &mut state, &mut tables, plan, self.behaviour);
    }

    /// Run passes until converged, returning the drift count after each.
    ///
    /// The history, not just the endpoint: convergence that oscillates or grows is a different
    /// failure from convergence that never arrives, and both are worth telling apart.
    pub fn converge(&self, plan: &PolicyPlan, max_passes: usize) -> Vec<usize> {
        let mut history = Vec::new();
        for _ in 0..max_passes {
            let d = crate::controller::diff::diff(plan, &self.snapshot_for(plan));
            history.push(d.drift.len());
            if d.is_empty() {
                break;
            }
            // Subsystem order, exactly as the controller applies it.
            let mut actions = d.actions.clone();
            actions.sort_by_key(|a| a.subsystem());
            for a in &actions {
                self.apply_action(a, plan);
            }
        }
        history
    }

    pub fn snapshot(&self) -> KernelSnapshot {
        self.snapshot_for(&self.plan)
    }

    /// As [`FakeKernel::snapshot`], read as an observer working from `plan` would read it.
    ///
    /// The plan is what decides whether a default route counts as present, so a test converging
    /// on a *new* desired state has to say which one it means — otherwise the tables belonging
    /// to an upstream the old plan never had would be filtered out as somebody else's.
    pub fn snapshot_for(&self, plan: &PolicyPlan) -> KernelSnapshot {
        let mut state = self.state.lock().expect("fake kernel state").clone();
        state.routing.routes = project_routes(&self.tables.lock().expect("tables"), plan);
        state
    }

    /// Every action this kernel was asked to carry out, in order.
    pub fn performed(&self) -> Vec<Action> {
        self.performed.lock().expect("performed").clone()
    }

    /// An independent-looking read, in the evidence vocabulary.
    ///
    /// Independent-*looking* is the whole caveat: this reads the same in-memory state the
    /// observer reads, through different code. It can show that the observer diverges from the
    /// model — which is what catches an observer that fabricates from the plan — and it can
    /// never corroborate that the model resembles a kernel. The verifier files it under
    /// `INV-SNAPSHOT-CONSISTENCY` for exactly that reason.
    ///
    /// Raw, like the real thing: every rule and every default route with an interface, whatever
    /// the plan wanted. `ip -j rule` does not know which rules are ours either, and deciding
    /// that is the verifier's job rather than the reader's.
    pub fn readback(&self) -> ReadbackDoc {
        let state = self.state.lock().expect("fake kernel state");
        let tables = self.tables.lock().expect("fake kernel tables");
        ReadbackDoc {
            rules: state.routing.rules.iter().map(|r| r.record()).collect(),
            routes: tables
                .iter()
                .filter_map(|((table, family), entry)| match entry {
                    RouteEntry::Dev(oif) => Some(crate::net::plan::RouteSpec {
                        table: *table,
                        oif: oif.clone(),
                        family: *family,
                    }),
                    // A blackhole has no interface, so `ip -j route` shows no `dev` and
                    // `parse_routes` skips it. Neither reader can see it; both agree it is not
                    // a path anywhere.
                    RouteEntry::Blackhole => None,
                })
                .map(|r| r.record())
                .collect(),
        }
    }

    fn fault(&self, f: &FaultPoint) -> bool {
        self.faults.contains(f)
    }

    fn nth_mutation_fails(&self) -> Option<u32> {
        self.faults.iter().find_map(|f| match f {
            FaultPoint::NthMutationFails(n) => Some(*n),
            _ => None,
        })
    }

    fn failing_subsystem(&self) -> Option<Subsystem> {
        if let Behaviour::FailSubsystem(s) = self.behaviour {
            return Some(s);
        }
        self.faults.iter().find_map(|f| match f {
            FaultPoint::ActorError(s) => Some(*s),
            _ => None,
        })
    }
}

#[async_trait]
impl Kernel for FakeKernel {
    async fn observe(
        &self,
        plan: &PolicyPlan,
        purpose: SnapshotPurpose,
    ) -> Result<KernelSnapshot> {
        let n = self.observes.fetch_add(1, Ordering::SeqCst) + 1;
        let residual = purpose == SnapshotPurpose::PassResidual;

        if n == 1 && self.fault(&FaultPoint::FirstObserveFails) {
            anyhow::bail!("netlink is not answering");
        }
        if residual
            && (self.behaviour == Behaviour::FailSecondObserve
                || self.fault(&FaultPoint::ResidualObserveFails))
        {
            anyhow::bail!("netlink went away");
        }
        if residual && self.fault(&FaultPoint::AbortBeforeResidual) {
            // Never returns. The runner times the pass out and seals the bundle as aborted.
            std::future::pending::<()>().await;
        }

        // Authority kept from an action that has long since finished, spent here where nothing
        // licenses it.
        if self.behaviour == Behaviour::LeakAuthority {
            if let Some(auth) = self.leaked.lock().expect("leaked authority").take() {
                auth.record(
                    WriteOp::RuleAdd,
                    WriteTarget::Rule(
                        PolicyRule { selector: Selector::FwMark(0x0bad_0001), table: 9999, priority: 32000 }
                            .record(),
                    ),
                )?;
            }
        }

        if self.behaviour == Behaviour::FabricateObservedFromPlan
            || (residual && self.behaviour == Behaviour::FabricateResidualFromPlan)
        {
            // A reading that was never taken, filled in from what was wanted.
            let mut fabricated = converged_snapshot(plan);
            fabricated.taken_at = Instant::now();
            return Ok(fabricated);
        }

        let mut state = self.state.lock().expect("fake kernel state");
        if self.behaviour == Behaviour::DamageBetweenObservations && residual {
            // Nobody asked for this, and nothing recorded it.
            if let FirewallState::Present(p) = &mut state.firewall {
                p.killswitch_rule = false;
            }
        }
        if self.behaviour == Behaviour::TickCounters {
            for u in &mut state.upstreams {
                u.tx_bytes += 4096;
                u.rx_bytes += 8192;
                u.handshake_age = Some(Duration::from_secs(30 + n as u64));
            }
        }
        state.taken_at = Instant::now();
        let mut out = state.clone();
        out.routing.routes = project_routes(&self.tables.lock().expect("tables"), plan);
        Ok(out)
    }

    async fn perform(&self, ctx: &ActionCtx, action: &Action, plan: &PolicyPlan) -> Result<()> {
        self.performed.lock().expect("performed").push(action.clone());
        let n = self.performs.fetch_add(1, Ordering::SeqCst) + 1;

        // Record the writes first, exactly as a real actor does — including when the action is
        // about to fail, because an attempt that touched the kernel still touched it.
        let auth = ctx.authority();
        for (op, target) in writes_for(action, plan) {
            auth.record(op, target)?;
        }
        if self.behaviour == Behaviour::BroadenScope {
            // Well outside what this action names, and claimed under its authority.
            auth.record(
                WriteOp::LinkSet,
                WriteTarget::Link { name: plan.device.iface.clone() },
            )?;
        }
        if self.behaviour == Behaviour::LeakAuthority {
            *self.leaked.lock().expect("leaked authority") = Some(ctx.authority());
        }

        if self.failing_subsystem() == Some(action.subsystem()) {
            anyhow::bail!("operation not permitted");
        }
        if self.nth_mutation_fails() == Some(n) {
            anyhow::bail!("operation not permitted");
        }
        if self.behaviour == Behaviour::RouteAddIsNotReplace {
            if let Action::AddDefaultRoute(r) = action {
                if self.tables.lock().expect("tables").contains_key(&(r.table, r.family)) {
                    anyhow::bail!("EEXIST: a default route is already in table {}", r.table);
                }
            }
        }
        if matches!(
            self.behaviour,
            Behaviour::NoopPerform | Behaviour::FabricateResidualFromPlan
        ) {
            return Ok(());
        }

        let mut state = self.state.lock().expect("fake kernel state");
        let mut tables = self.tables.lock().expect("fake kernel tables");
        apply(action, &mut state, &mut tables, plan, self.behaviour);
        Ok(())
    }

    async fn teardown(&self, auth: &MutationAuthority, plan: &PolicyPlan) -> Result<()> {
        // Device first, exactly as the real kernel does: with `wg0` gone nothing can enter, so
        // the firewall and the policy rules can come down behind it.
        auth.record(WriteOp::LinkDel, WriteTarget::Link { name: plan.device.iface.clone() })?;
        let mut state = self.state.lock().expect("fake kernel state");
        state.device = WireGuardState::Missing;
        state.firewall = FirewallState::Missing;
        state.routing.rules.clear();
        self.tables.lock().expect("tables").clear();
        Ok(())
    }
}

/// The default routes an observer would report: only those going out of the interface the plan
/// wants, which is exactly what `routing::observe` reports.
fn project_routes(
    tables: &BTreeMap<(u32, Family), RouteEntry>,
    plan: &PolicyPlan,
) -> Vec<crate::net::plan::RouteSpec> {
    let mut out = Vec::new();
    for ((table, family), entry) in tables {
        let Some(e) = plan.egresses.iter().find(|e| e.table == *table) else { continue };
        if e.table == crate::config::TABLE_MAIN {
            continue;
        }
        if matches!(entry, RouteEntry::Dev(dev) if dev == &e.oif) {
            out.push(crate::net::plan::RouteSpec {
                table: *table,
                oif: e.oif.clone(),
                family: *family,
            });
        }
    }
    out
}

/// The tables a converged kernel holds.
fn converged_tables(plan: &PolicyPlan) -> BTreeMap<(u32, Family), RouteEntry> {
    plan.routing
        .routes
        .iter()
        .map(|r| ((r.table, r.family), RouteEntry::Dev(r.oif.clone())))
        .collect()
}

fn apply_damage(
    d: &Damage,
    state: &mut KernelSnapshot,
    tables: &mut BTreeMap<(u32, Family), RouteEntry>,
    plan: &PolicyPlan,
) {
    let table_of = |family: Family| -> Option<u32> {
        plan.routing.routes.iter().find(|r| r.family == family).map(|r| r.table)
    };
    match d {
        Damage::FirewallTable => state.firewall = FirewallState::Missing,
        Damage::StaticSet(name) => {
            if let FirewallState::Present(p) = &mut state.firewall {
                if let Some(set) = p.static_sets.get_mut(name) {
                    set.insert("198.51.100.0/24".parse::<IpNet>().expect("cidr"));
                }
            }
        }
        Damage::DynamicSet(name) => {
            if let FirewallState::Present(p) = &mut state.firewall {
                p.dynamic_sets.remove(name);
            }
        }
        Damage::CtSave => {
            if let FirewallState::Present(p) = &mut state.firewall {
                p.ct_save = false;
            }
        }
        Damage::KillswitchRule => {
            if let FirewallState::Present(p) = &mut state.firewall {
                p.killswitch_rule = false;
            }
        }
        Damage::SteeringOrder => {
            if let FirewallState::Present(p) = &mut state.firewall {
                p.premark_steering.reverse();
            }
        }
        Damage::PolicyRule(i) => {
            if let Some(r) = plan.routing.rules.get(*i) {
                state.routing.rules.retain(|x| x != r);
            }
        }
        Damage::StaleOwnedRule => {
            state.routing.rules.push(PolicyRule {
                selector: Selector::FwMark(plan.firewall.direct_mark),
                table: 9999,
                priority: 100,
            });
        }
        Damage::ForeignRule => {
            state.routing.rules.push(PolicyRule {
                selector: Selector::Iif("tailscale0".into()),
                table: 52,
                priority: 5210,
            });
        }
        Damage::Route(f) => {
            if let Some(t) = table_of(*f) {
                tables.remove(&(t, *f));
            }
        }
        Damage::RouteWrongOif(f) => {
            if let Some(t) = table_of(*f) {
                tables.insert((t, *f), RouteEntry::Dev(plan.firewall.uplink.clone()));
            }
        }
        Damage::RouteBlackhole(f) => {
            if let Some(t) = table_of(*f) {
                tables.insert((t, *f), RouteEntry::Blackhole);
            }
        }
        Damage::Device => state.device = WireGuardState::Missing,
        Damage::DeviceSettings => {
            if let WireGuardState::Present(p) = &mut state.device {
                p.private_key_matches = false;
                p.listen_port = Some(1);
                p.addrs.clear();
            }
        }
        Damage::Upstream => {
            if let Some(u) = state.upstreams.first_mut() {
                u.present = false;
                u.private_key_matches = false;
                u.addrs.clear();
                u.peer_public_key = None;
                u.endpoint = None;
            }
        }
        Damage::UpstreamEndpoint => {
            if let Some(u) = state.upstreams.first_mut() {
                u.endpoint = None;
            }
        }
        Damage::UpstreamPsk => {
            if let Some(u) = state.upstreams.first_mut() {
                u.preshared_key = !u.preshared_key;
            }
        }
        Damage::UpstreamKey => {
            if let Some(u) = state.upstreams.first_mut() {
                u.private_key_matches = false;
            }
        }
        Damage::PeerMissing(pk) => {
            if let WireGuardState::Present(p) = &mut state.device {
                p.peers.retain(|x| &x.public_key != pk);
            }
        }
        Damage::PeerStale(pk) => {
            if let WireGuardState::Present(p) = &mut state.device {
                if let Some(peer) = p.peers.iter_mut().find(|x| &x.public_key == pk) {
                    peer.allowed_ips.clear();
                }
            }
        }
        Damage::PeerExtra(pk) => {
            if let WireGuardState::Present(p) = &mut state.device {
                p.peers.push(ObservedPeer {
                    public_key: pk.clone(),
                    preshared_key: None,
                    allowed_ips: BTreeSet::new(),
                });
            }
        }
        Damage::UnknownObject(name) => {
            if let FirewallState::Present(p) = &mut state.firewall {
                p.unknown_objects.push(name.clone());
            }
        }
    }
}

/// The writes an action performs, in the vocabulary the real actors use.
fn writes_for(action: &Action, plan: &PolicyPlan) -> Vec<(WriteOp, WriteTarget)> {
    let iface = plan.device.iface.clone();
    match action {
        Action::RestoreFirewallTable | Action::UpdateStaticFirewallPolicy => {
            vec![(
                WriteOp::NftApply { cmds: Vec::new() },
                WriteTarget::NftTable { name: "vpngw".into() },
            )]
        }
        Action::AddPolicyRule(r) => vec![(WriteOp::RuleAdd, WriteTarget::Rule(r.record()))],
        Action::RemoveOwnedPolicyRule(r) => {
            vec![(WriteOp::RuleDel, WriteTarget::Rule(r.record()))]
        }
        Action::AddDefaultRoute(r) => vec![(WriteOp::RouteAdd, WriteTarget::Route(r.record()))],
        Action::RestoreUpstream(name) | Action::RedialUpstream(name) => {
            let up = plan.upstreams.iter().find(|u| &u.name == name);
            let dev = up.map(|u| u.iface.clone()).unwrap_or_default();
            match action {
                Action::RestoreUpstream(_) => vec![
                    (WriteOp::LinkAdd, WriteTarget::Link { name: dev.clone() }),
                    (WriteOp::WgDeviceSet, WriteTarget::WgDevice { iface: dev }),
                ],
                _ => vec![(
                    WriteOp::WgPeerSet,
                    WriteTarget::WgPeer {
                        iface: dev,
                        public_key: up.map(|u| u.peer_public_key.clone()).unwrap_or_default(),
                    },
                )],
            }
        }
        Action::RestoreDevice => vec![
            (WriteOp::LinkAdd, WriteTarget::Link { name: iface.clone() }),
            (WriteOp::WgDeviceSet, WriteTarget::WgDevice { iface }),
        ],
        Action::SetDeviceKey | Action::SetListenPort(_) => {
            vec![(WriteOp::WgDeviceSet, WriteTarget::WgDevice { iface })]
        }
        Action::EnsureDeviceAddress(net) => vec![(
            WriteOp::AddrAdd,
            WriteTarget::Address {
                link: iface,
                addr: vpngw_evidence::records::Cidr::new(net.addr(), net.prefix_len()),
            },
        )],
        Action::AddPeer(p) | Action::UpdatePeer(p) => vec![(
            WriteOp::WgPeerSet,
            WriteTarget::WgPeer { iface, public_key: p.public_key.clone() },
        )],
        Action::RemovePeer(pk) => vec![(
            WriteOp::WgPeerRemove,
            WriteTarget::WgPeer { iface, public_key: pk.clone() },
        )],
    }
}

/// Make the observed state satisfy an action.
fn apply(
    action: &Action,
    state: &mut KernelSnapshot,
    tables: &mut BTreeMap<(u32, Family), RouteEntry>,
    plan: &PolicyPlan,
    behaviour: Behaviour,
) {
    match action {
        Action::RestoreFirewallTable | Action::UpdateStaticFirewallPolicy => {
            let mut fresh = converged_snapshot(plan).firewall;
            if behaviour == Behaviour::FirewallInstallIncomplete {
                // A table, and none of the protection that makes it one.
                if let FirewallState::Present(p) = &mut fresh {
                    p.chains.remove("killswitch");
                    p.killswitch_rule = false;
                }
            }
            state.firewall = fresh;
        }
        Action::AddPolicyRule(r) => {
            let installed = if behaviour == Behaviour::RepairWrongRule {
                PolicyRule { table: r.table.wrapping_add(1), ..r.clone() }
            } else {
                r.clone()
            };
            if !state.routing.rules.contains(&installed) {
                state.routing.rules.push(installed);
            }
        }
        Action::RemoveOwnedPolicyRule(r) => state.routing.rules.retain(|x| x != r),
        // `replace`, not `add`: the real actor replaces within the tables it owns, because a
        // plain add returns EEXIST over a blackhole and would read as "already correct".
        Action::AddDefaultRoute(r) => {
            tables.insert((r.table, r.family), RouteEntry::Dev(r.oif.clone()));
        }
        Action::RestoreUpstream(name) => {
            let fresh = converged_snapshot(plan);
            if let Some(want) = fresh.upstreams.iter().find(|u| &u.name == name) {
                match state.upstreams.iter_mut().find(|u| &u.name == name) {
                    Some(slot) => *slot = want.clone(),
                    None => state.upstreams.push(want.clone()),
                }
            }
        }
        // Only the endpoint, which is all the real actor writes: it pushes an endpoint and a
        // keepalive onto the peer that is already there, and deliberately leaves keys and
        // allowed-ips alone. A fake that rebuilt the whole upstream here would make a redial
        // look like it repaired damage it cannot touch, which is precisely the kind of
        // fictitious repair these tests exist to refuse.
        Action::RedialUpstream(name) => {
            let fresh = converged_snapshot(plan);
            let want = fresh.upstreams.iter().find(|u| &u.name == name).and_then(|u| u.endpoint);
            if let Some(slot) = state.upstreams.iter_mut().find(|u| &u.name == name) {
                slot.endpoint = want;
            }
        }
        Action::RestoreDevice => {
            // A freshly created device has no peers yet: those are the pass's later actions.
            let fresh = converged_snapshot(plan);
            if let WireGuardState::Present(mut p) = fresh.device {
                p.peers.clear();
                state.device = WireGuardState::Present(p);
            }
        }
        Action::SetDeviceKey => {
            if let WireGuardState::Present(p) = &mut state.device {
                p.private_key_matches = true;
            }
        }
        Action::SetListenPort(port) => {
            if let WireGuardState::Present(p) = &mut state.device {
                p.listen_port = Some(*port);
            }
        }
        Action::EnsureDeviceAddress(net) => {
            if let WireGuardState::Present(p) = &mut state.device {
                p.addrs.insert(*net);
            }
        }
        Action::AddPeer(spec) | Action::UpdatePeer(spec) => {
            if let WireGuardState::Present(p) = &mut state.device {
                let observed = ObservedPeer {
                    public_key: spec.public_key.clone(),
                    preshared_key: spec.preshared_key.clone(),
                    allowed_ips: spec.allowed_ips.clone(),
                };
                match p.peers.iter_mut().find(|x| x.public_key == spec.public_key) {
                    Some(slot) => *slot = observed,
                    None => p.peers.push(observed),
                }
            }
        }
        Action::RemovePeer(pk) => {
            if let WireGuardState::Present(p) = &mut state.device {
                p.peers.retain(|x| &x.public_key != pk);
            }
        }
    }
}

/// A snapshot that exactly satisfies a plan.
pub fn converged_snapshot(plan: &PolicyPlan) -> KernelSnapshot {
    let fw = &plan.firewall;
    let mut static_sets = BTreeMap::new();
    let mut dynamic_sets = BTreeSet::new();
    for s in &fw.sets {
        match &s.kind {
            SetKind::Static(nets) => {
                static_sets.insert(s.name.clone(), nets.iter().copied().collect());
            }
            SetKind::Dynamic => {
                dynamic_sets.insert(s.name.clone());
            }
        }
    }
    let mut chains: BTreeSet<String> =
        ["premark", "postnat", "dnsnat"].iter().map(|s| s.to_string()).collect();
    if fw.killswitch {
        chains.insert("killswitch".into());
    }
    if fw.mss_clamp {
        chains.insert("mssclamp".into());
    }

    KernelSnapshot {
        taken_at: Instant::now(),
        firewall: FirewallState::Present(Box::new(FirewallPresent {
            chains,
            static_sets,
            dynamic_sets,
            premark_steering: fw
                .steer_order
                .iter()
                .map(|n| {
                    let s = fw.sets.iter().find(|s| &s.name == n).expect("steered set in plan");
                    (n.clone(), s.mark)
                })
                .collect(),
            ct_restore_marks: Some(fw.known_marks.clone()),
            ct_save: true,
            ct_pin_default: fw.pin_default_flows,
            killswitch_rule: fw.killswitch,
            invalid_drop: fw.killswitch,
            masquerade: fw.masquerade.clone(),
            dns_redirect: true,
            dns_redirect_skips_local: true,
            unknown_objects: Vec::new(),
        })),
        routing: RoutingState {
            rules: plan.routing.rules.clone(),
            routes: plan.routing.routes.clone(),
        },
        device: WireGuardState::Present(Box::new(WireGuardPresent {
            listen_port: Some(plan.device.listen_port),
            private_key_matches: true,
            addrs: plan.device.addrs.iter().copied().collect(),
            peers: plan
                .device
                .peers
                .iter()
                .map(|p| ObservedPeer {
                    public_key: p.public_key.clone(),
                    preshared_key: p.preshared_key.clone(),
                    allowed_ips: p.allowed_ips.clone(),
                })
                .collect(),
        })),
        upstreams: plan
            .upstreams
            .iter()
            .map(|u| UpstreamState {
                name: u.name.clone(),
                present: true,
                private_key_matches: true,
                addrs: u.addrs.iter().copied().collect(),
                peer_public_key: Some(u.peer_public_key.clone()),
                preshared_key: u.preshared_key.is_some(),
                endpoint: Some("198.51.100.7:51820".parse().expect("endpoint")),
                handshake_age: Some(Duration::from_secs(5)),
                tx_bytes: 1024,
                rx_bytes: 2048,
            })
            .collect(),
        resolver_listening: true,
    }
}
