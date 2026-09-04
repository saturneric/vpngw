//! The real backend: a real controller, a real kernel, real packets.
//!
//! E2-shaped rather than E1-shaped, because `runner.rs` has no controller — only
//! `deployment.rs` starts one. So this composes the E1 topology for the data plane with an
//! in-process controller for the control plane, and reuses [`runner::inject`] for probes rather
//! than growing a second injection path that could drift from it.
//!
//! **The namespace ordering is load-bearing and easy to get wrong.** A new thread inherits the
//! namespace of the thread that created it, and `setns` moves only the caller. So the tokio
//! runtime that hosts the controller must be created *while this thread is already inside the
//! gateway namespace*. A runtime built outside and reused would silently reconcile the host's
//! kernel while the run still produced a verdict — the worst failure available here, because
//! every observation would be of the wrong machine and nothing would say so. The guard is held
//! for the backend's whole lifetime rather than taken per call, which is what makes that
//! impossible by construction rather than by remembering.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};

use vpngw_evidence::ids::{FlowId, RunId, ScenarioId, Seed};
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::schema::{BuildInfo, EvidenceSource, HostInfo as Host, RunOutcome};
use vpngw_evidence::sink::TraceSink;
use vpngw_evidence::writer::{EvidenceWriter, SegmentIdentity, StartOpts};

use super::log::{ProbeRecord, SegmentVerdict};
use super::steps::{PlanVariant, ProbeSpec, ScenarioFault, Step, StepSupport};
use super::{Backend, BackendKind, Readback};
use crate::config::EgressTarget;

use crate::controller;
use crate::net::plan::PolicyPlan;
use crate::net::sim::Simulator;
use crate::verify::harness::deployment;
use crate::verify::harness::lab::{Lab, LabSpec, Template};
use crate::verify::harness::faults::{self, Fault};
use crate::verify::harness::intent::PolicyIntent;
use crate::verify::harness::netns::NetnsGuard;
use crate::verify::harness::observer::{EgressPath, UdpListenerObserver};
use crate::verify::harness::runner;
use crate::verify::harness::topology::{self, Topology, NS_GW};

/// How a `ScenarioFault` is expressed against a real kernel.
///
/// The counterpart of `fake::damage_for`. Both exist so one operator-level fault means the same
/// thing on either backend, without pretending a single enum could implement both.
fn fault_for(f: &ScenarioFault) -> Option<Fault> {
    Some(match f {
        ScenarioFault::UpstreamRouteLost(_) => Fault::RemoveUpstreamRoute,
        ScenarioFault::UpstreamRouteBlackholed(_) => Fault::BlackholeUpstreamRoute,
        ScenarioFault::UpstreamLinkLost(_) => Fault::RemoveUpstreamLink,
        ScenarioFault::KillswitchUnarmed => Fault::FlushKillswitch,
        ScenarioFault::PolicyRulesLost => Fault::RemovePolicyRules,
        ScenarioFault::KillswitchBypassed => Fault::BypassKillswitch,
        ScenarioFault::CtSaveLost => Fault::RemoveCtSave,
        ScenarioFault::DirectSetFlushed => Fault::DeleteDirectSet,
        // Device and peer damage are not `faults::Fault`s at all — they belong to the
        // deployment vocabulary, because only there does the controller own the devices. See
        // `deployment_damage_for`.
        ScenarioFault::DeviceLost | ScenarioFault::PeerLost(_) => return None,
        // Nor is blinding the observer: `faults::Fault` damages the *gateway*, and this damages
        // the harness's own ability to watch it. Handled directly in `inject_fault`.
        ScenarioFault::ObservationLost => return None,
    })
}

/// The other half of the mapping: damage that belongs to the devices the controller creates.
///
/// This backend builds the deployment underlay, so `wg0` and the tunnels are real WireGuard
/// interfaces the controller made — which is exactly what makes "delete the device and watch it
/// come back" a meaningful step here and an impossible one at E1.
fn deployment_damage_for(f: &ScenarioFault) -> Option<deployment::Damage> {
    Some(match f {
        ScenarioFault::DeviceLost => deployment::Damage::Device,
        ScenarioFault::PeerLost(_) => deployment::Damage::Peer,
        // Deliberately *not* `UpstreamLinkLost`, though `deployment::Damage::Upstream` performs
        // the same `ip link del`. That one is hardwired to `plan.upstreams[0]`, so a fault aimed
        // at `target_b` would have deleted `target_a`'s interface — the scenario would then have
        // observed `target_a` failing and concluded that targets are not isolated. It goes
        // through `faults::Fault::RemoveUpstreamLink`, which takes a target.
        _ => return None,
    })
}

/// The scenario's target selection, in the vocabulary `faults::Fault` speaks.
fn target_for(f: &ScenarioFault) -> faults::Target<'static> {
    match f.target() {
        Some(super::steps::FaultTarget::Named(n)) => faults::Target::Named(n),
        _ => faults::Target::First,
    }
}

struct Segment {
    dir: std::path::PathBuf,
    index: u32,
    writer: Arc<EvidenceWriter>,
    sink: Arc<dyn TraceSink>,
    rt: tokio::runtime::Runtime,
    handle: controller::Handle,
}

pub struct RealBackend {
    root: std::path::PathBuf,
    name: &'static str,
    session: String,
    exe: std::path::PathBuf,
    plan: PolicyPlan,
    intent: PolicyIntent,
    generation: u64,
    paths: Vec<EgressPath>,
    listeners: Option<UdpListenerObserver>,
    /// Whether the client's tunnel has been brought up. See `deployment::await_client_tunnel`:
    /// the client end is configured before the controller creates `wg0`, so the first probe of
    /// a scenario has to wait for the handshake that race lost.
    client_tunnel_ready: bool,
    topo: Topology,
    /// What the resolver has learned, shared with every controller this backend starts.
    steer: Arc<crate::dns::steer::SteerRegistry>,
    /// Held for the scenario's lifetime; torn down when this backend is dropped.
    ///
    /// Ordered *after* `_ns` in declaration would be wrong: fields drop in declaration order, so
    /// the namespace guard must outlive the lab that the guard is standing inside.
    lab: Option<Lab>,
    segment: Option<Segment>,
    verdicts: Vec<SegmentVerdict>,
    /// Held for the whole scenario. See the module docs: this is what keeps every runtime and
    /// every observation inside the gateway namespace.
    _ns: NetnsGuard,
}

fn gateway_ip(plan: &PolicyPlan) -> std::net::IpAddr {
    plan.device.addrs.first().map(|n| n.addr()).unwrap_or(std::net::IpAddr::from([10, 8, 0, 1]))
}

impl RealBackend {
    /// Build the laboratory, enter the gateway namespace, and open the first segment.
    pub fn start(
        root: &std::path::Path,
        name: &'static str,
        exe: &std::path::Path,
        config: &std::path::Path,
        template: Template,
    ) -> Result<Self> {
        // How many targets this configuration declares, before anything is generated for them.
        // Read from the file rather than assumed, because the key material and the topology both
        // have to match it exactly: a tunnel keyed with another target's material is
        // structurally perfect and carries nothing.
        let declared = crate::config::Config::load(config)
            .context("loading the lab configuration")?
            .upstreams
            .len();
        // Not a bare `Config::load`: the topology needs the configuration wired to it —
        // freshly generated keys on both ends of every tunnel, and provider endpoints that are
        // addresses rather than hostnames, because this tier is not testing DNS.
        let keys = deployment::Keys::generate_for(declared);
        let cfg = deployment::scenario_config(config, &keys)?;
        // A *laboratory*, not the E1 topology. A scenario with a controller in it needs real
        // WireGuard devices: at E1 `wg0` and the tunnels are veth stand-ins, so the very first
        // reconcile pass reports `DeviceMissing`/`UpstreamMissing` and never converges. The lab
        // builder deliberately leaves exactly those devices absent, because creating them is the
        // controller's job and watching it do so is half the point.
        let plan = deployment::build_plan(&cfg, &keys)?;
        let intent = PolicyIntent::from_config(&cfg, vec![gateway_ip(&plan)]);
        let session = format!("e3-{name}");

        // Writer first: the topology's own writes are part of the evidence, so it has to be
        // built against a live sink rather than silently.
        let (dir, writer, sink) = Self::open_writer(root, name, &session, 0, None)?;
        let (root_ok, netns_ok, nft_ok) = topology::capabilities();
        writer.record_capabilities(&vpngw_evidence::schema::CapabilitySnapshot {
            root: root_ok,
            netns: netns_ok,
            nft: nft_ok,
            wireguard: deployment::wireguard_available(),
            kernel: runner::kernel_release(),
        })?;
        writer.record_config(&serde_yaml::to_string(&cfg)?)?;

        let lab_spec = LabSpec::from_plan(&plan, template);
        // Recorded before anything is built: if the build fails, the bundle still says what was
        // being attempted, and a failure narrative that cannot describe the topology is a
        // failure nobody can act on. Carries no key material by construction — see
        // `lab::spec`'s own test.
        writer.artifact("artifacts/lab.json", &serde_json::to_vec_pretty(&lab_spec)?)?;
        let lab = Lab::build(lab_spec, &keys, plan.device.listen_port)?;

        // One observation path per egress the lab actually has — every tunnel in its own
        // provider namespace, the physical uplink, and any system-routed link.
        let topo = Topology::from_lab(lab.spec(), plan.firewall.dns_port);
        let paths = topo.egress_paths();
        let listeners = UdpListenerObserver::start(exe, &paths)?;

        // Only now enter the namespace, and hold it for the rest of the scenario.
        let ns = NetnsGuard::enter(NS_GW)?;

        // The counter pairs straddling the forward hook. Without these a drop can only ever be
        // inferred from silence, which this harness is not allowed to do — every
        // `Dropped`-expecting probe would come back Inconclusive.
        let harness = crate::net::authority::MutationAuthority::harness(sink.clone());
        topo.install_observers(&harness, &paths)?;
        let mut me = RealBackend {
            root: root.to_path_buf(),
            name,
            session,
            exe: exe.to_path_buf(),
            plan,
            intent,
            generation: 1,
            paths,
            listeners: Some(listeners),
            client_tunnel_ready: false,
            steer: Arc::new(crate::dns::steer::SteerRegistry::new()),
            topo,
            lab: Some(lab),
            segment: None,
            verdicts: Vec::new(),
            _ns: ns,
        };
        me.start_controller(dir, 0, writer, sink)?;
        Ok(me)
    }

    /// Open a segment's bundle. Split from starting the controller because the topology has to
    /// be built *between* the two: its writes belong in the evidence, and the controller must
    /// find the topology already there.
    fn open_writer(
        root: &std::path::Path,
        name: &'static str,
        session: &str,
        index: u32,
        previous: Option<RunId>,
    ) -> Result<(std::path::PathBuf, Arc<EvidenceWriter>, Arc<dyn TraceSink>)> {
        let dir = root.join(format!("segment-{index}"));
        std::fs::create_dir_all(&dir)?;
        let writer = Arc::new(EvidenceWriter::start(
            &dir,
            StartOpts {
                run_id: RunId(format!("{:032x}", rand::random::<u128>())),
                scenario_id: ScenarioId::new(name),
                seed: Seed(42),
                source: EvidenceSource::RealKernel {
                    kernel_release: runner::kernel_release(),
                    netns: Some(NS_GW.to_string()),
                },
                software: BuildInfo {
                    version: crate::VERSION.to_string(),
                    git_sha: crate::GIT_SHA.to_string(),
                },
                harness_rev: "e3-scenarios".to_string(),
                host: Host { kernel: runner::kernel_release(), hostname: runner::hostname() },
                stream: "main".to_string(),
                segment: (index > 0).then(|| SegmentIdentity {
                    session_id: session.to_string(),
                    segment: index,
                    previous_run_id: previous,
                    reason: Some("controller restart".into()),
                }),
            },
        )?);
        let sink: Arc<dyn TraceSink> = writer.clone();
        Ok((dir, writer, sink))
    }

    /// Start a cold controller over whatever is already installed.
    fn start_controller(
        &mut self,
        dir: std::path::PathBuf,
        index: u32,
        writer: Arc<EvidenceWriter>,
        sink: Arc<dyn TraceSink>,
    ) -> Result<()> {
        // Built here, inside the namespace, every time. See the module docs.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let plan = self.plan.clone();
        let build: controller::PlanBuilder = {
            let p = plan.clone();
            Arc::new(move |generation| Ok(PolicyPlan { generation, ..p.clone() }))
        };
        // The *same* registry across restarts, which is what makes the property meaningful:
        // `firewall::reseed` runs after a `RestoreFirewallTable` and puts the resolver's live
        // leases back, so "a static refresh does not destroy dynamic state" is a claim about
        // this object surviving. A fresh registry per controller would make every rebuild look
        // like a correct loss.
        let kernel = Arc::new(crate::actors::RealKernel::new(
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            self.steer.clone(),
        ));
        let handle = rt
            .block_on(controller::start_traced(kernel, plan, build, sink.clone()))
            .context("starting the controller in the gateway namespace")?;

        self.segment = Some(Segment { dir, index, writer, sink, rt, handle });
        Ok(())
    }

    /// Wait, once per scenario, for the client's tunnel to handshake.
    ///
    /// Deliberately here rather than at construction: `wg0` does not exist until the controller
    /// has made it, so there is nothing to handshake with until a pass has run. Every scenario
    /// that sends traffic converges first, so this waits in a healthy window rather than during
    /// an injected fault.
    fn ensure_client_tunnel(&mut self) -> Result<()> {
        if self.client_tunnel_ready {
            return Ok(());
        }
        self.client_tunnel_ready =
            deployment::await_client_tunnel(&self.plan, &self.exe, Duration::from_secs(15))?;
        if !self.client_tunnel_ready {
            anyhow::bail!(
                "the client tunnel never completed a handshake, so no traffic can arrive — \
                 every flow would be recorded as unobserved and the scenario would report \
                 Inconclusive for a reason that has nothing to do with the gateway"
            );
        }
        Ok(())
    }

    fn seg(&mut self) -> &mut Segment {
        self.segment.as_mut().expect("a segment is open")
    }

    fn seal(&mut self, outcome: RunOutcome) -> Result<RunId> {
        let Some(seg) = self.segment.take() else { anyhow::bail!("no segment open") };
        let st = seg.handle.status();
        let converged = st.observed_generation >= st.desired_generation;
        let run_id = seg.writer.run_id().clone();

        // Dropping every `Handle` is *not* enough: the controller task owns a clone of its own
        // event sender, so `recv()` never returns `None` and the loop would keep reconciling
        // against a sealed writer forever. Dropping the runtime cancels the task, which is the
        // actual analogue of the process going away.
        drop(seg.handle);
        drop(seg.rt);

        seg.writer.finish(outcome, converged)?;
        drop(seg.sink);

        let report = verify_bundle(&seg.dir);
        let flows = super::log::grade_flows(&seg.dir, &report);
        self.verdicts.push(SegmentVerdict {
            path: seg.dir,
            segment: seg.index,
            outcome: report.outcome,
            violated: report.violated_invariants(),
            inconclusive: report.inconclusive_invariants(),
            converged_proven: report.summary.converged_proven_at_end,
            coverage: report.summary.coverage,
            flows_injected: report.statistics.flows_injected,
            flows_proved_forwarded: report.statistics.flows_proved_forwarded,
            flows_proved_dropped: report.statistics.flows_proved_dropped,
            flows_not_observed: report.statistics.flows_not_observed,
            flows,
            unmet: report
                .expectations
                .iter()
                .filter(|e| e.result != vpngw_evidence::report::ExpectationResult::Met)
                .map(|e| format!("flow {} expected {:?}: {}", e.flow, e.expected, e.detail))
                .collect(),
            human: report.human(),
        });
        Ok(run_id)
    }
}

impl Backend for RealBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Real
    }

    fn supports(&self, step: &Step) -> StepSupport {
        match step {
            // `ObservationLost` is handled directly in `inject_fault` rather than through either
            // damage vocabulary, because it damages the harness rather than the gateway — so it
            // has to be exempted here, or the scenario that needs it declares itself
            // not-applicable on the one backend that can actually perform it.
            Step::Fault(ScenarioFault::ObservationLost)
            | Step::UndeclaredFault(ScenarioFault::ObservationLost) => StepSupport::Yes,
            Step::Fault(f) | Step::UndeclaredFault(f)
                if fault_for(f).is_none() && deployment_damage_for(f).is_none() =>
            {
                StepSupport::No("this backend has no way to express that damage")
            }
            _ => StepSupport::Yes,
        }
    }

    fn plan(&self) -> PolicyPlan {
        self.plan.clone()
    }

    fn tick(&mut self) -> Result<(u64, u64, bool)> {
        let seg = self.segment.as_mut().expect("a segment is open");
        let status = seg
            .rt
            .block_on(seg.handle.tick(Duration::from_secs(10)))
            .context("one reconcile pass")?;
        Ok((
            status.desired_generation,
            status.observed_generation,
            status.phase == crate::controller::state::Phase::Converged,
        ))
    }

    fn tick_free_status(&mut self) -> Result<(u64, u64, bool)> {
        let s = self.seg().handle.status();
        Ok((
            s.desired_generation,
            s.observed_generation,
            s.phase == crate::controller::state::Phase::Converged,
        ))
    }

    /// A new desired state arrives.
    ///
    /// Deliberately the *same* plan at the next generation rather than the variant's content.
    /// `PlanVariant::TwoUpstream` describes a second tunnel that this topology does not have,
    /// so adopting it would leave the controller reconciling toward a device nothing can
    /// create — the run would fail on the topology's limits rather than on the property under
    /// test. What F asks is whether the controller ends on the *latest* generation and never
    /// publishes one it skipped, and a generation bump asks exactly that. The fake backend,
    /// which has no such limit, takes the variant's real content.
    fn plan_change(&mut self, _variant: PlanVariant) -> Result<()> {
        self.generation += 1;
        let next = PolicyPlan { generation: self.generation, ..self.plan.clone() };
        self.plan = next.clone();
        self.seg().handle.notify(controller::Event::PlanChanged(Box::new(next)));
        Ok(())
    }

    /// A resolver answer arrives, and is published exactly as the resolver would publish it.
    ///
    /// Three things move, and they are deliberately three: the *registry* gains a lease, so a
    /// firewall rebuild can put the element back; the *kernel* gains a set element, written under
    /// resolver authority; and the *configuration view* learns that this address is now
    /// authorized for that egress. Only the third decides what a probe is allowed to do — the
    /// first two are what the gateway does about it, and a scenario that conflated them could
    /// never catch a steer that was recorded and never applied.
    fn learn_dynamic(
        &mut self,
        domain: &'static str,
        ip: std::net::IpAddr,
        to: super::steps::SteerTo,
    ) -> Result<()> {
        let target = to.egress();
        self.steer.record(
            domain,
            &target,
            &[ip],
            Duration::from_secs(runner::STEER_TTL_SECS),
        );
        let sink = self.seg().sink.clone();
        runner::steer(&sink, &self.plan, &mut self.intent, &self.topo, &target, ip, true)
    }

    /// The answer is withdrawn from the kernel.
    ///
    /// The registry's lease is deliberately *not* revoked: nothing in production removes one
    /// early, and a re-seed after a firewall rebuild would legitimately restore the element. A
    /// scenario that wants the address gone for good must not rebuild the firewall afterwards,
    /// and one that rebuilds is asking a different — and also interesting — question.
    fn forget_dynamic(
        &mut self,
        ip: std::net::IpAddr,
        to: super::steps::SteerTo,
    ) -> Result<()> {
        let target = to.egress();
        let sink = self.seg().sink.clone();
        runner::steer(&sink, &self.plan, &mut self.intent, &self.topo, &target, ip, false)
    }

    fn steer_direct(&mut self, dst: std::net::IpAddr, on: bool) -> Result<()> {
        // The same path as `learn_dynamic`, minus the lease: this step names no domain, so there
        // is nothing to hold a lease *for*. It used to touch only `PolicyIntent`, which meant the
        // harness believed an address was steered while the kernel had never been told.
        let sink = self.seg().sink.clone();
        runner::steer(
            &sink,
            &self.plan,
            &mut self.intent,
            &self.topo,
            &EgressTarget::Direct,
            dst,
            on,
        )
    }

    fn inject_fault(&mut self, fault: &ScenarioFault, declared: bool) -> Result<()> {
        // Blinding the observer is the harness damaging itself, so it is neither a
        // `faults::Fault` nor a `deployment::Damage` — and it is emphatically not a kernel
        // mutation the controller should have to account for. Removing the observation table
        // takes the counter pairs with it, so `DropWitness` can no longer argue that a packet
        // entered the forward hook and did not leave: `entered == left == 0`, no proof, and a
        // `Dropped` expectation comes back `Inconclusive` exactly as it must.
        if matches!(fault, ScenarioFault::ObservationLost) {
            if declared {
                let sink = self.seg().sink.clone();
                let id = sink.alloc_fault();
                let generation = self.generation;
                let _ = sink.emit(
                    vpngw_evidence::schema::Origin::TestHarness,
                    Some(generation),
                    vpngw_evidence::schema::Event::FaultInjected(
                        vpngw_evidence::schema::FaultInjected {
                            fault_id: id,
                            name: fault.name().to_string(),
                            detail: format!(
                                "nft delete table inet {} — the harness's own counters, not the \
                                 gateway's",
                                topology::OBSERVE_TABLE
                            ),
                            subsystems: fault.subsystems(),
                            expect: fault.expects(),
                        },
                    ),
                );
            }
            // The listeners stay: a packet that still arrives must still be seen, or this would
            // be "blind the observer" doing double duty as "break the data plane". Only the
            // *drop proof* is withdrawn.
            topology::sh(&format!(
                "ip netns exec {NS_GW} nft delete table inet {} 2>/dev/null || true",
                topology::OBSERVE_TABLE
            ))?;
            return Ok(());
        }
        // Device-family damage is expressed in the deployment vocabulary; everything else in
        // `faults::Fault`. Two implementations, one operator-level name.
        if let Some(d) = deployment_damage_for(fault) {
            if declared {
                let sink = self.seg().sink.clone();
                let id = sink.alloc_fault();
                let generation = self.generation;
                let plan = self.plan.clone();
                let _ = sink.emit(
                    vpngw_evidence::schema::Origin::TestHarness,
                    Some(generation),
                    vpngw_evidence::schema::Event::FaultInjected(
                        vpngw_evidence::schema::FaultInjected {
                            fault_id: id,
                            name: fault.name().to_string(),
                            detail: d.detail(&plan),
                            subsystems: d.subsystems(),
                            expect: fault.expects(),
                        },
                    ),
                );
            }
            return d.apply(&self.plan);
        }
        let Some(f) = fault_for(fault) else {
            anyhow::bail!("unsupported fault; `supports` should have caught this")
        };
        if declared {
            let sink = self.seg().sink.clone();
            let id = sink.alloc_fault();
            let generation = self.generation;
            let plan = self.plan.clone();
            let _ = sink.emit(
                vpngw_evidence::schema::Origin::TestHarness,
                Some(generation),
                vpngw_evidence::schema::Event::FaultInjected(
                    vpngw_evidence::schema::FaultInjected {
                        fault_id: id,
                        name: fault.name().to_string(),
                        detail: f.detail(&plan, target_for(fault)),
                        subsystems: fault.subsystems(),
                        expect: fault.expects(),
                    },
                ),
            );
            f.apply_to(&self.plan, target_for(fault))
        } else {
            f.apply_undeclared_to(&self.plan, target_for(fault))
        }
    }

    fn recover_fault(&mut self, fault: &ScenarioFault) -> Result<()> {
        // Damage to the *gateway* has no undo: recovery means "stop suppressing availability and
        // let the next pass repair it", and that the repair actually happens is the finding,
        // witnessed by the readback the next probe's precondition check performs.
        //
        // Damage to the *observer* is the exception, and has to be, because the controller will
        // never repair it — the observation table is the harness's, not the plan's, and a
        // reconcile pass that rebuilt it would be reaching outside its own ownership. Restoring
        // it here is what lets a scenario ask the question §17 is really about: does proof come
        // *back* once you can see again, or has the run been permanently weakened?
        if matches!(fault, ScenarioFault::ObservationLost) {
            let sink = self.seg().sink.clone();
            let harness = crate::net::authority::MutationAuthority::harness(sink);
            self.topo.install_observers(&harness, &self.paths)?;
        }
        Ok(())
    }

    fn readback(&mut self) -> Result<Readback> {
        // Structured, not a substring search over the serialized document. Matching a table id
        // anywhere in the JSON finds it in the *rules* section and reports a removed route as
        // present — which showed up immediately as a probe claiming to test a fault the
        // readback said was already repaired. A precondition oracle that is vague fails the
        // scenario for the wrong reason, which is only marginally better than passing it for
        // the wrong reason.
        let doc = self.topo.readback()?;

        // Devices are read from the kernel directly: they are the controller's own creations,
        // and `ReadbackDoc` describes routing, not links.
        let link_present = |iface: &str| {
            crate::verify::harness::topology::sh(&format!("ip -n {NS_GW} link show {iface}"))
                .is_ok()
        };

        // Per target, not folded into one boolean. `any()` over every table was right with one
        // tunnel and answers the wrong question with three: it says "some target still has a
        // route", which is true while the one the scenario just broke has none — so a probe
        // that claims to exercise a broken `target_b` would pass its precondition check against
        // `target_a`'s health and then grade a path nobody damaged.
        let mut target_route_present = BTreeMap::new();
        let mut target_link_present = BTreeMap::new();
        for up in &self.plan.upstreams {
            target_route_present
                .insert(up.name.clone(), doc.routes.iter().any(|r| r.table == up.table));
            target_link_present.insert(up.name.clone(), link_present(&up.iface));
        }

        Ok(Readback {
            policy_rules_present: self
                .plan
                .routing
                .rules
                .iter()
                .all(|want| doc.rules.iter().any(|got| got.table == want.table)),
            killswitch_present: crate::verify::harness::topology::sh(&format!(
                "ip netns exec {NS_GW} nft list chain inet vpngw killswitch"
            ))
            .map(|out| out.contains("drop"))
            .unwrap_or(false),
            device_present: link_present(&self.plan.device.iface),
            target_route_present,
            target_link_present,
        })
    }

    fn probe(
        &mut self,
        spec: &ProbeSpec,
        unavailable: &[EgressTarget],
        by_label: &BTreeMap<&'static str, FlowId>,
    ) -> Result<ProbeRecord> {
        let probe = runner::Probe {
            label: spec.label,
            dst: spec.dst.to_string(),
            dport: spec.dport,
            expect: spec.expect,
            sport: spec.sport,
            ct_mark: spec.ct_mark,
            continues: spec.continues,
            pre: None,
        };
        self.ensure_client_tunnel()?;

        let sim = Simulator::new(self.plan.clone());
        let mut listeners = self.listeners.take().context("listeners are running")?;
        let (writer, sink, segment) = {
            let seg = self.seg();
            (seg.writer.clone(), seg.sink.clone(), seg.index)
        };
        let flow = runner::inject(
            &writer,
            &sink,
            &self.plan,
            &self.intent,
            &sim,
            &mut listeners,
            &self.exe,
            &probe,
            unavailable,
            by_label,
            &self.paths,
            segment,
        );
        self.listeners = Some(listeners);
        let flow = flow?;

        let authorized = self.intent.authorize(
            spec.dst,
            Some(spec.dport),
            vpngw_evidence::dataplane::Proto::Udp,
            unavailable,
        );
        Ok(ProbeRecord {
            label: spec.label,
            flow,
            dst: spec.dst,
            authorized_target: authorized
                .expected_observer()
                .map(|o| o.target_class()),
            authorized,
            // Filled in from the graded bundle: the harness does not get to decide where its own
            // packet was seen.
            observed_class: None,
            observed_attachment: None,
            expect: spec.expect,
            met: None,
        })
    }

    fn open_flows(
        &mut self,
        spec: &super::steps::FlowsSpec,
        unavailable: &[EgressTarget],
        step: usize,
    ) -> Result<Vec<crate::verify::harness::flows::FlowRecord>> {
        // The same one-time wait a probe does. `wg0` does not exist until the controller has
        // made it, so there is nothing for the client to handshake with until a pass has run —
        // and without the handshake every flow dies in the client's own encryption queue and is
        // recorded as unobserved, which reads exactly like the kill-switch working.
        self.ensure_client_tunnel()?;

        let batch: Vec<runner::BatchFlow> = (0..spec.count)
            .map(|_| runner::BatchFlow {
                group: spec.group,
                dst: spec.dst,
                dport: spec.dport,
                proto: spec.proto,
                lifetime: spec.lifetime,
                expect: spec.expect,
            })
            .collect();

        let sim = Simulator::new(self.plan.clone());
        let mut listeners = self.listeners.take().context("listeners are running")?;
        let (sink, segment) = {
            let seg = self.seg();
            (seg.sink.clone(), seg.index)
        };
        let out = runner::inject_batch(
            &sink,
            &self.plan,
            &self.intent,
            &sim,
            &mut listeners,
            &self.exe,
            &batch,
            unavailable,
            &self.paths,
            step,
            segment,
            spec.concurrency,
        );
        self.listeners = Some(listeners);
        out
    }

    fn record_definition(&mut self, json: &[u8]) -> Result<()> {
        self.seg().writer.artifact("artifacts/scenario.json", json)?;
        Ok(())
    }

    fn lab_spec(&self) -> Option<serde_json::Value> {
        self.lab.as_ref().and_then(|l| serde_json::to_value(l.spec()).ok())
    }

    fn restart_controller(&mut self, reason: &str) -> Result<()> {
        let previous = self.seal(RunOutcome::Rotated { reason: reason.to_string() })?;
        let next = self.verdicts.len() as u32;
        // The kernel is deliberately untouched: a controller stopping does not take the data
        // plane with it, and that the successor finds live state it did not create is the
        // property under test.
        let (dir, writer, sink) =
            Self::open_writer(&self.root.clone(), self.name, &self.session.clone(), next, Some(previous))?;
        self.start_controller(dir, next, writer, sink)
    }

    fn finish(&mut self) -> Result<Vec<SegmentVerdict>> {
        if self.segment.is_some() {
            self.seal(RunOutcome::Completed)?;
        }
        self.listeners.take();
        Ok(self.verdicts.clone())
    }
}

impl Drop for RealBackend {
    fn drop(&mut self) {
        if self.segment.is_some() {
            let _ = self.seal(RunOutcome::Aborted { reason: "scenario dropped".into() });
        }
        // Listeners first: a process holding a socket in a namespace being deleted is exactly
        // the residue `lab::residue` reports, and killing them here is what keeps that reading
        // meaningful.
        self.listeners.take();
        // Then the lab, which tears itself down on drop unless `VPNGW_KEEP_NAMESPACES` is set.
        // Doing it here rather than implicitly makes the ordering visible: a panic between build
        // and teardown would otherwise leak every namespace, and the next run's defensive
        // clean-up would destroy the evidence of what failed.
        self.lab.take();
    }
}
