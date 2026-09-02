//! An in-memory kernel that implements the real [`Kernel`] trait.
//!
//! This drives the *actual* controller — the same `pass()`, the same executor, the same
//! evidence — without root, netlink or `nft`. What it proves is the control-plane chain:
//! desired state, observation, drift, decision, action, execution, re-observation, published
//! convergence. What it cannot prove is anything about packets, which is why bundles it
//! produces declare themselves as fake-kernel evidence.
//!
//! It records its own kernel writes through the [`ActionCtx`] it is handed, exactly as the real
//! actors do. That matters: an invariant about mutation authority would be untested if the
//! stand-in kernel simply never claimed any.
//!
//! [`Behaviour`] makes it lie in specific, chosen ways. Each lie is one a real controller bug
//! could plausibly produce, and each has a test asserting which invariant catches it.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use anyhow::Result;
use async_trait::async_trait;
use vpngw::actors::Kernel;
use vpngw::controller::diff::{Action, Subsystem};
use vpngw::controller::executor::ActionCtx;
use vpngw::controller::state::{
    FirewallPresent, FirewallState, KernelSnapshot, ObservedPeer, RoutingState, UpstreamState,
    WireGuardPresent, WireGuardState,
};
use vpngw::net::authority::MutationAuthority;
use vpngw::net::plan::{PolicyPlan, SetKind};
use vpngw_evidence::control::{WriteOp, WriteTarget};

/// How the fake kernel misbehaves, if at all.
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
}

pub struct FakeKernel {
    state: Mutex<KernelSnapshot>,
    behaviour: Behaviour,
    plan: PolicyPlan,
    observes: AtomicU32,
}

impl FakeKernel {
    /// A kernel that already satisfies the plan.
    pub fn converged(plan: &PolicyPlan, behaviour: Behaviour) -> FakeKernel {
        FakeKernel {
            state: Mutex::new(converged_snapshot(plan)),
            behaviour,
            plan: plan.clone(),
            observes: AtomicU32::new(0),
        }
    }

    /// A kernel that satisfies the plan except for `damage`.
    pub fn damaged(
        plan: &PolicyPlan,
        behaviour: Behaviour,
        damage: impl FnOnce(&mut KernelSnapshot),
    ) -> FakeKernel {
        let mut state = converged_snapshot(plan);
        damage(&mut state);
        FakeKernel {
            state: Mutex::new(state),
            behaviour,
            plan: plan.clone(),
            observes: AtomicU32::new(0),
        }
    }

    pub fn snapshot(&self) -> KernelSnapshot {
        self.state.lock().expect("fake kernel state").clone()
    }
}

#[async_trait]
impl Kernel for FakeKernel {
    async fn observe(&self, _plan: &PolicyPlan) -> Result<KernelSnapshot> {
        let n = self.observes.fetch_add(1, Ordering::SeqCst) + 1;
        // Passes observe twice: once before deciding, once to see what the actions achieved.
        let is_residual = n.is_multiple_of(2);

        if self.behaviour == Behaviour::FailSecondObserve && is_residual {
            anyhow::bail!("netlink went away");
        }

        let mut state = self.state.lock().expect("fake kernel state");
        if self.behaviour == Behaviour::DamageBetweenObservations && is_residual {
            // Nobody asked for this, and nothing recorded it.
            if let FirewallState::Present(p) = &mut state.firewall {
                p.killswitch_rule = false;
            }
        }
        if self.behaviour == Behaviour::TickCounters {
            for u in &mut state.upstreams {
                u.tx_bytes += 4096;
                u.rx_bytes += 8192;
                u.handshake_age = Some(std::time::Duration::from_secs(30 + n as u64));
            }
        }
        state.taken_at = Instant::now();
        Ok(state.clone())
    }

    async fn perform(&self, ctx: &ActionCtx, action: &Action, plan: &PolicyPlan) -> Result<()> {
        // Record the write first, exactly as a real actor does — including when the action is
        // about to fail, because an attempt that touched the kernel still touched it.
        let auth = ctx.authority();
        for (op, target) in writes_for(action, plan) {
            auth.record(op, target)?;
        }

        if let Behaviour::FailSubsystem(s) = self.behaviour {
            if action.subsystem() == s {
                anyhow::bail!("operation not permitted");
            }
        }
        if self.behaviour == Behaviour::NoopPerform {
            return Ok(());
        }

        let mut state = self.state.lock().expect("fake kernel state");
        apply(action, &mut state, plan);
        Ok(())
    }

    async fn teardown(&self, auth: &MutationAuthority, plan: &PolicyPlan) -> Result<()> {
        auth.record(
            WriteOp::LinkDel,
            WriteTarget::Link { name: plan.device.iface.clone() },
        )?;
        let mut state = self.state.lock().expect("fake kernel state");
        state.device = WireGuardState::Missing;
        let _ = &self.plan;
        Ok(())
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
fn apply(action: &Action, state: &mut KernelSnapshot, plan: &PolicyPlan) {
    match action {
        Action::RestoreFirewallTable | Action::UpdateStaticFirewallPolicy => {
            state.firewall = converged_snapshot(plan).firewall;
        }
        Action::AddPolicyRule(r) => {
            if !state.routing.rules.contains(r) {
                state.routing.rules.push(r.clone());
            }
        }
        Action::RemoveOwnedPolicyRule(r) => state.routing.rules.retain(|x| x != r),
        Action::AddDefaultRoute(r) => {
            if !state.routing.routes.contains(r) {
                state.routing.routes.push(r.clone());
            }
        }
        Action::RestoreUpstream(name) | Action::RedialUpstream(name) => {
            let fresh = converged_snapshot(plan);
            if let Some(want) = fresh.upstreams.iter().find(|u| &u.name == name) {
                match state.upstreams.iter_mut().find(|u| &u.name == name) {
                    Some(slot) => *slot = want.clone(),
                    None => state.upstreams.push(want.clone()),
                }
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
            killswitch_rule: fw.killswitch,
            masquerade: fw.masquerade.clone(),
            dns_redirect: true,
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
                addrs: u.addrs.iter().copied().collect(),
                peer_public_key: Some(u.peer_public_key.clone()),
                endpoint: Some("198.51.100.7:51820".parse().expect("endpoint")),
                handshake_age: Some(std::time::Duration::from_secs(5)),
                tx_bytes: 1024,
                rx_bytes: 2048,
            })
            .collect(),
        resolver_listening: true,
    }
}
