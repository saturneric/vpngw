//! The fake backend: a real controller over an in-memory kernel.
//!
//! Everything the control plane does is genuine — the same `start_traced`, the same reconcile
//! passes, the same evidence. What is missing is packets, so probes are unsupported here and
//! say so rather than pretending.
//!
//! The runtime is built per segment and dropped to stop the reconciler, exactly as the real
//! backend does. Symmetry between the backends is worth more than the ergonomics of `async fn`:
//! a step must mean the same thing on both, and it cannot if one of them stops the controller a
//! different way.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::runtime::Runtime;

use vpngw_evidence::ids::{FlowId, RunId, ScenarioId, Seed};
use vpngw_evidence::report::Outcome;
use vpngw_evidence::schema::{BuildInfo, EvidenceSource, HostInfo, RunOutcome};
use vpngw_evidence::sink::TraceSink;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::writer::{EvidenceWriter, SegmentIdentity, StartOpts};

use super::log::{ProbeRecord, SegmentVerdict};
use super::steps::{PlanVariant, ProbeSpec, ScenarioFault, Step, StepSupport};
use super::{Backend, BackendKind, Readback};
use crate::config::EgressTarget;
use crate::controller;
use crate::net::plan::PolicyPlan;
use crate::verify::harness::corroborate::CorroboratingSink;
use crate::verify::harness::fake_kernel::{Damage, FakeKernel};
use crate::verify::harness::plans;

/// How a `ScenarioFault` is expressed against an in-memory kernel.
///
/// The mapping is the honest part of the whole tier: it is what makes "the same fault" a
/// meaningful claim across two backends that damage entirely different things.
fn damage_for(fault: &ScenarioFault, plan: &PolicyPlan) -> Vec<Damage> {
    use crate::net::plan::Family;
    match fault {
        // The fake kernel models one tunnel's worth of damage, so a target-scoped fault is
        // expressed here as the same damage regardless of which target it names. That is not a
        // pretence that this backend proves isolation — a scenario whose point is isolation
        // declares itself real-only, and this mapping exists so a *sequence* containing such a
        // fault can still be exercised for its control-plane properties.
        ScenarioFault::UpstreamRouteLost(_) => vec![Damage::Route(Family::V4)],
        ScenarioFault::UpstreamRouteBlackholed(_) => vec![Damage::RouteBlackhole(Family::V4)],
        ScenarioFault::UpstreamLinkLost(_) => vec![Damage::Upstream],
        ScenarioFault::KillswitchUnarmed => vec![Damage::KillswitchRule],
        ScenarioFault::PolicyRulesLost => {
            (0..plan.routing.rules.len()).map(Damage::PolicyRule).collect()
        }
        ScenarioFault::KillswitchBypassed => vec![Damage::KillswitchRule],
        ScenarioFault::CtSaveLost => vec![Damage::CtSave],
        ScenarioFault::DirectSetFlushed => vec![Damage::StaticSet("direct4".into())],
        ScenarioFault::DeviceLost => vec![Damage::Device],
        ScenarioFault::PeerLost(k) => vec![Damage::PeerMissing(k.clone())],
        // There is no packet observer over an in-memory kernel, so there is nothing here to
        // blind. Declared unsupported by `supports` rather than mapped to something that merely
        // resembles it.
        ScenarioFault::ObservationLost => Vec::new(),
    }
}

struct Segment {
    dir: std::path::PathBuf,
    index: u32,
    writer: Arc<EvidenceWriter>,
    sink: Arc<dyn TraceSink>,
    rt: Runtime,
    handle: controller::Handle,
}

pub struct FakeBackend {
    root: std::path::PathBuf,
    name: &'static str,
    session: String,
    kernel: Arc<FakeKernel>,
    plan: PolicyPlan,
    generation: u64,
    segment: Option<Segment>,
    verdicts: Vec<SegmentVerdict>,
    active_faults: Vec<ScenarioFault>,
}

fn plan_for_variant(v: PlanVariant) -> PolicyPlan {
    match v {
        PlanVariant::Example => plans::plan_for(&plans::example()),
        PlanVariant::TwoUpstream => plans::plan_for(&plans::two_upstream()),
    }
}

impl FakeBackend {
    pub fn start(root: &std::path::Path, name: &'static str, variant: PlanVariant) -> Result<Self> {
        let plan = PolicyPlan { generation: 1, ..plan_for_variant(variant) };
        let kernel = Arc::new(FakeKernel::new(&plan, crate::verify::harness::fake_kernel::InitialState::Empty));
        let mut me = FakeBackend {
            root: root.to_path_buf(),
            name,
            session: format!("e3-{name}"),
            kernel,
            plan,
            generation: 1,
            segment: None,
            verdicts: Vec::new(),
            active_faults: Vec::new(),
        };
        me.open_segment(0, None)?;
        Ok(me)
    }

    fn open_segment(&mut self, index: u32, previous: Option<RunId>) -> Result<()> {
        let dir = self.root.join(format!("segment-{index}"));
        std::fs::create_dir_all(&dir)?;
        let run_id = RunId(format!("{:032x}", fnv(&format!("{}-{index}", self.name))));
        let writer = Arc::new(
            EvidenceWriter::start(
                &dir,
                StartOpts {
                    run_id: run_id.clone(),
                    scenario_id: ScenarioId::new(self.name),
                    seed: Seed(42),
                    source: EvidenceSource::FakeKernel { name: "e3".into() },
                    software: BuildInfo {
                        version: "e3-scenarios".into(),
                        git_sha: "e3-scenarios".into(),
                    },
                    harness_rev: "e3_scenarios".into(),
                    host: HostInfo { kernel: "n/a".into(), hostname: "e3".into() },
                    stream: "main".into(),
                    segment: index.gt(&0).then(|| SegmentIdentity {
                        session_id: self.session.clone(),
                        segment: index,
                        previous_run_id: previous,
                        reason: Some("controller restart".into()),
                    }),
                },
            )
            .context("starting the segment bundle")?,
        );
        let sink: Arc<dyn TraceSink> =
            Arc::new(CorroboratingSink::new(writer.clone(), self.kernel.clone()));

        // One current-thread runtime per segment; dropping it is what stops the reconciler.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("segment runtime")?;
        let plan = self.plan.clone();
        let build: controller::PlanBuilder = {
            let p = plan.clone();
            Arc::new(move |generation| Ok(PolicyPlan { generation, ..p.clone() }))
        };
        let handle = rt
            .block_on(controller::start_traced(
                self.kernel.clone(),
                plan,
                build,
                sink.clone(),
            ))
            .context("starting the controller")?;

        self.segment = Some(Segment { dir, index, writer, sink, rt, handle });
        Ok(())
    }

    fn seg(&mut self) -> &mut Segment {
        self.segment.as_mut().expect("a segment is open")
    }

    /// Seal the current segment and grade it on its own merits.
    fn seal(&mut self, outcome: RunOutcome) -> Result<RunId> {
        let Some(seg) = self.segment.take() else { anyhow::bail!("no segment open") };
        let converged = seg
            .handle
            .status()
            .observed_generation
            .ge(&seg.handle.status().desired_generation);
        let run_id = seg.writer.run_id().clone();
        // Drop the handle *and* the runtime: the controller task holds a clone of its own event
        // sender, so dropping handles alone leaves it running against a sealed writer forever.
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
            unmet: Vec::new(),
            // Always empty here, and that is not a shortcut: this backend declares probes
            // unsupported, so a fake bundle has no flows to grade. Building the map anyway keeps
            // the two backends producing the same shape of verdict.
            flows,
            human: report.human(),
        });
        Ok(run_id)
    }
}

fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x1_0000_01b3);
    }
    h
}

impl Backend for FakeBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Fake
    }

    fn supports(&self, step: &Step) -> StepSupport {
        match step {
            // No packet exists over an in-memory kernel: "dropped by the kill-switch" and
            // "discarded at lookup" are the same nothing. Declared, so a scenario that needs a
            // packet is never quietly graded as if it had one.
            Step::Probe(_) => StepSupport::No("an in-memory kernel carries no packets"),
            Step::OpenFlows(_) | Step::BurstFlows(_) => {
                StepSupport::No("an in-memory kernel carries no flows")
            }
            // A flow assertion over an empty ledger is vacuously true, which is worse than
            // unsupported: it would let a concurrency scenario claim the fake backend and report
            // success having created nothing.
            Step::AssertFlows(_) => StepSupport::No("there are no flows here to assert about"),
            Step::Fault(ScenarioFault::ObservationLost)
            | Step::UndeclaredFault(ScenarioFault::ObservationLost) => {
                StepSupport::No("there is no packet observer here to blind")
            }
            // Steering used to be a silent no-op here, which is the shape this tier exists to
            // refuse: a step the backend cannot perform must be *declared* before the run, not
            // accepted and quietly skipped. There is no resolver-owned set in an in-memory
            // kernel to publish into, no packet to classify against it, and nothing that reads a
            // lease — so recording one would be a write nobody observes.
            Step::SteerDirect { .. }
            | Step::UnsteerDirect { .. }
            | Step::LearnDynamicIp { .. }
            | Step::ForgetDynamicIp { .. } => {
                StepSupport::No("steering is only observable against a real ruleset")
            }
            _ => StepSupport::Yes,
        }
    }

    fn plan(&self) -> PolicyPlan {
        self.plan.clone()
    }

    fn tick(&mut self) -> Result<(u64, u64, bool)> {
        let seg = self.seg();
        let status = seg
            .rt
            .block_on(seg.handle.tick(Duration::from_secs(5)))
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

    fn plan_change(&mut self, variant: PlanVariant) -> Result<()> {
        self.generation += 1;
        let next = PolicyPlan { generation: self.generation, ..plan_for_variant(variant) };
        self.plan = next.clone();
        self.seg().handle.notify(controller::Event::PlanChanged(Box::new(next)));
        Ok(())
    }

    fn learn_dynamic(
        &mut self,
        _domain: &'static str,
        _ip: std::net::IpAddr,
        _to: super::steps::SteerTo,
    ) -> Result<()> {
        anyhow::bail!("unsupported on the fake backend; `supports` should have caught this")
    }

    fn forget_dynamic(
        &mut self,
        _ip: std::net::IpAddr,
        _to: super::steps::SteerTo,
    ) -> Result<()> {
        anyhow::bail!("unsupported on the fake backend; `supports` should have caught this")
    }

    fn steer_direct(&mut self, _dst: std::net::IpAddr, _on: bool) -> Result<()> {
        anyhow::bail!("unsupported on the fake backend; `supports` should have caught this")
    }

    fn inject_fault(&mut self, fault: &ScenarioFault, declared: bool) -> Result<()> {
        let damage = damage_for(fault, &self.plan);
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
                        detail: format!("{damage:?}"),
                        subsystems: fault.subsystems(),
                        expect: fault.expects(),
                    },
                ),
            );
        }
        for d in &damage {
            self.kernel.apply_damage(d);
        }
        self.active_faults.push(fault.clone());
        Ok(())
    }

    fn recover_fault(&mut self, fault: &ScenarioFault) -> Result<()> {
        // There is no undo: recovery means "stop suppressing availability and let the next pass
        // repair it". That the repair happens is the finding.
        self.active_faults.retain(|f| f != fault);
        Ok(())
    }

    /// An independent read of the model, structured rather than grepped.
    ///
    /// This used to be a substring search over the serialized document, which is how the real
    /// backend's version started too and why it was rewritten: matching a table id anywhere in
    /// the JSON finds it in the *rules* section and reports a removed route as present, so a
    /// probe claiming to test a fault gets a precondition check that has already forgiven it.
    ///
    /// What it is worth is bounded and stated: `FakeKernel::readback` walks the same in-memory
    /// model the observer walks, by different code. That catches an observer fabricating from
    /// the plan and claims nothing about any kernel — which is exactly why a fake bundle grades
    /// `INV-SNAPSHOT-CONSISTENCY` and never `INV-SNAPSHOT-FIDELITY`.
    fn readback(&mut self) -> Result<Readback> {
        let doc = self.kernel.readback();
        let snap = self.kernel.snapshot();

        let mut target_route_present = BTreeMap::new();
        let mut target_link_present = BTreeMap::new();
        for up in &self.plan.upstreams {
            target_route_present
                .insert(up.name.clone(), doc.routes.iter().any(|r| r.table == up.table));
            // Devices are not in `ReadbackDoc`, which describes routing. The model's own
            // observation is the only view there is here; on a real kernel this is a separate
            // `ip link show`, which is a genuinely different reader.
            target_link_present.insert(
                up.name.clone(),
                snap.upstream(&up.name).map(|u| u.present).unwrap_or(false),
            );
        }

        Ok(Readback {
            policy_rules_present: self
                .plan
                .routing
                .rules
                .iter()
                .all(|want| doc.rules.iter().any(|got| got.table == want.table)),
            killswitch_present: match &snap.firewall {
                crate::controller::state::FirewallState::Present(p) => p.killswitch_rule,
                crate::controller::state::FirewallState::Missing => false,
            },
            device_present: matches!(
                snap.device,
                crate::controller::state::WireGuardState::Present(_)
            ),
            target_route_present,
            target_link_present,
        })
    }

    fn probe(
        &mut self,
        _spec: &ProbeSpec,
        _unavailable: &[EgressTarget],
        _by_label: &BTreeMap<&'static str, FlowId>,
    ) -> Result<ProbeRecord> {
        anyhow::bail!("unsupported on the fake backend; `supports` should have caught this")
    }

    fn open_flows(
        &mut self,
        _spec: &super::steps::FlowsSpec,
        _unavailable: &[EgressTarget],
        _step: usize,
    ) -> Result<Vec<crate::verify::harness::flows::FlowRecord>> {
        anyhow::bail!("unsupported on the fake backend; `supports` should have caught this")
    }

    fn record_definition(&mut self, json: &[u8]) -> Result<()> {
        self.seg().writer.artifact("artifacts/scenario.json", json)?;
        Ok(())
    }

    fn restart_controller(&mut self, reason: &str) -> Result<()> {
        let previous = self.seal(RunOutcome::Rotated { reason: reason.to_string() })?;
        let next = self.verdicts.len() as u32;
        // The kernel is deliberately *not* touched: a controller stopping does not take the
        // data plane with it, and that the successor finds live state it did not create is the
        // whole property under test.
        self.open_segment(next, Some(previous))
    }

    fn finish(&mut self) -> Result<Vec<SegmentVerdict>> {
        if self.segment.is_some() {
            self.seal(RunOutcome::Completed)?;
        }
        Ok(self.verdicts.clone())
    }
}

impl Drop for FakeBackend {
    fn drop(&mut self) {
        if self.segment.is_some() {
            let _ = self.seal(RunOutcome::Aborted { reason: "scenario dropped".into() });
        }
    }
}

/// Unused today; kept so `Outcome` stays imported for the verdict mapping above.
#[allow(dead_code)]
fn _outcome_is_used(o: Outcome) -> Outcome {
    o
}
