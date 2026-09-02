//! The E0 scenario table: one starting condition, one set of lies, one expected verdict.
//!
//! Every row runs the *real* controller — `Ctrl::pass`, the real executor, the real diff — over
//! an in-memory kernel, writes a bundle, and verifies it offline. What a row asserts is read
//! back out of that bundle rather than out of the fake's internals: if the evidence does not say
//! it, the run has not shown it.
//!
//! # Why a table
//!
//! The controller's behaviour is a function of two things — what the kernel looked like, and how
//! it misbehaves — and those compose. Written as prose tests, the interesting combinations are
//! the ones nobody gets around to writing: a firewall install that fails on a cold boot, a
//! blackholed route under an observer that fabricates. A table makes the gaps visible, because
//! an empty cell is a row that is not there.
//!
//! # Provenance
//!
//! Bundles produced here declare `FakeKernel`, so their `INV-SNAPSHOT-FIDELITY` is
//! `NotApplicable` by construction and the readbacks recorded alongside each observation are
//! graded as `INV-SNAPSHOT-CONSISTENCY` instead. That is the honest claim: the readback reads
//! the same in-memory state through different code, so it can catch an observer that diverges
//! from the model and can never corroborate the model against a kernel.

#![allow(dead_code)]

use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use vpngw::controller;
use vpngw::net::plan::PolicyPlan;
use vpngw_evidence::control::{ActionKind, MutationScope};
use vpngw_evidence::ids::{ActionId, DecisionId, FaultId, FlowId, MutationId, RunId, ScenarioId, Seed, SnapshotId};
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::reader::LoadedRun;
use vpngw_evidence::records::PlanRecord;
use vpngw_evidence::report::{Outcome, Status, VerificationReport};
use vpngw_evidence::schema::{
    BuildInfo, Event, EvidenceSource, FaultInjected, FaultRecovered, HostInfo, Origin, Phase,
    ReadbackRecorded, RunOutcome,
};
use vpngw_evidence::sink::{ArtifactRef, PlanRef, SinkResult, SnapshotRequest, TraceSink};
use vpngw_evidence::testing::PoisonAfter;
use vpngw_evidence::writer::{EvidenceWriter, StartOpts};

use vpngw_evidence::control::{ActorKind, NoActionReason, WriteOp, WriteTarget};
use vpngw_evidence::records::{DriftKind, DriftRecord};
use vpngw_evidence::schema::SnapshotPurpose;

use super::fake_kernel::{Behaviour, Damage, FakeKernel, FaultPoint, InitialState};
use super::{example, peer, plan_for, plan_with_peers, two_upstream};
use vpngw::controller::diff::Subsystem;
use vpngw::controller::state::Phase::Converged;
use vpngw::net::plan::Family;

/// Records an independent-looking read beside every observation.
///
/// The daemon has no such thing: at E1 the readback comes from `ip -j rule` in a namespace, and
/// there is nothing equivalent for an in-memory kernel. This wraps the sink instead, so every
/// snapshot the controller takes is immediately paired with what the fake's own state says —
/// through a different code path from the one the observer used. An observer that fills its
/// answer in from the plan diverges from that immediately, which is the whole point.
pub struct CorroboratingSink {
    inner: Arc<dyn TraceSink>,
    kernel: Arc<FakeKernel>,
    n: AtomicU32,
}

impl CorroboratingSink {
    pub fn new(inner: Arc<dyn TraceSink>, kernel: Arc<FakeKernel>) -> CorroboratingSink {
        CorroboratingSink { inner, kernel, n: AtomicU32::new(0) }
    }
}

impl TraceSink for CorroboratingSink {
    fn emit(&self, origin: Origin, generation: Option<u64>, event: Event) -> SinkResult<u64> {
        self.inner.emit(origin, generation, event)
    }

    fn snapshot(&self, req: SnapshotRequest<'_>) -> SinkResult<SnapshotId> {
        let id = self.inner.snapshot(req)?;
        let doc = self.kernel.readback();
        let bytes = serde_json::to_vec(&doc)?;
        let n = self.n.fetch_add(1, Ordering::SeqCst) + 1;
        let art = self.inner.artifact(&format!("artifacts/readback-{n}.json"), &bytes)?;
        self.inner.emit(
            Origin::KernelReadback,
            None,
            Event::ReadbackRecorded(ReadbackRecorded {
                name: "ip-rule-route".into(),
                path: art.path,
                sha256: art.sha256,
                corroborates: Some(id),
            }),
        )?;
        Ok(id)
    }

    fn plan(&self, generation: u64, record: &dyn Fn() -> PlanRecord) -> SinkResult<PlanRef> {
        self.inner.plan(generation, record)
    }
    fn artifact(&self, name: &str, bytes: &[u8]) -> SinkResult<ArtifactRef> {
        self.inner.artifact(name, bytes)
    }
    fn alloc_decision(&self) -> DecisionId {
        self.inner.alloc_decision()
    }
    fn alloc_action(&self) -> ActionId {
        self.inner.alloc_action()
    }
    fn alloc_flow(&self) -> FlowId {
        self.inner.alloc_flow()
    }
    fn alloc_mutation(&self) -> MutationId {
        self.inner.alloc_mutation()
    }
    fn alloc_fault(&self) -> FaultId {
        self.inner.alloc_fault()
    }
    fn elapsed_ns(&self) -> u64 {
        self.inner.elapsed_ns()
    }
}

/// Which desired state a row starts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanChoice {
    /// The shipped example config: one upstream, VPN by default, no peers.
    Example,
    /// The same, with two client devices, so the device half of the plan has work in it.
    WithPeers,
    /// Two upstreams, for rows about a second egress.
    TwoUpstream,
}

impl PlanChoice {
    pub fn build(self) -> PolicyPlan {
        match self {
            PlanChoice::Example => plan_for(&example()),
            PlanChoice::WithPeers => plan_with_peers(
                &example(),
                &[peer("aaa", "10.8.0.2"), peer("bbb", "10.8.0.3")],
            ),
            PlanChoice::TwoUpstream => plan_for(&two_upstream()),
        }
    }
}

/// How far the controller got before returning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Started {
    /// The initial reconcile converged.
    Ok,
    /// It ran and reported that it had not converged.
    Err,
    /// It never returned, and the run was abandoned mid-pass.
    TimedOut,
}

/// What a row must produce.
pub struct Expect {
    /// `ActionPlanned` kinds, in stream order.
    pub actions: &'static [&'static str],
    /// Whether any kernel write was licensed by an action.
    pub writes: bool,
    pub started: Started,
    /// The last phase published, or `None` if none was.
    pub phase: Option<Phase>,
    /// `(desired, observed)` as the bundle reports them.
    pub generations: (u64, u64),
    pub outcome: Outcome,
    pub violated: &'static [InvariantId],
    pub inconclusive: &'static [InvariantId],
    /// For a row whose bundle is deliberately unreadable: what the refusal must say.
    pub invalid_reason_contains: Option<&'static str>,
    /// Row-specific assertions, for the thing this row exists to pin.
    pub extra: Option<fn(&LoadedRun, &VerificationReport)>,
}

/// What happens after the initial reconcile.
///
/// Deliberately small, and deliberately *sequential*: the cases a single startup pass cannot
/// reach are all about order — something breaking while the controller is still catching up,
/// a new desired state arriving before the last one converged, the same subsystem failing and
/// recovering repeatedly. A step happens because the scenario said so, at a known point, so
/// none of it depends on a timer and a failure is reproducible from the list alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Hand the controller a different desired state.
    PlanChange(PlanChoice),
    /// Run one pass and wait for it to publish.
    Tick,
    /// Run passes until the controller says it has converged, or give up.
    TickUntilConverged { max: u32 },
    /// Break something and say so, naming the subsystems the damage belongs to.
    ///
    /// A declared fault accounts for the state it wrecked. Without that, every deliberate break
    /// would also trip `INV-NO-UNTRACED-MUTATION` and a scenario could never show which
    /// invariant it actually proves.
    Fault(&'static str, Vec<Damage>),
    /// The damage is repaired and the fault is over.
    RecoverFault,
    /// Break something and tell nobody. The case that, by construction, leaves no trace in the
    /// event stream and can only be caught by comparing observations.
    Damage(Vec<Damage>),
}

pub struct Scenario {
    pub name: &'static str,
    pub plan: PlanChoice,
    pub initial: InitialState,
    pub behaviour: Behaviour,
    pub faults: Vec<FaultPoint>,
    /// Driven after startup, in order.
    pub steps: Vec<Step>,
    pub expect: Expect,
    /// `Some(why)` for rows also kept as a frozen fixture.
    pub freeze: Option<&'static str>,
}

/// The name a row uses for an action kind.
pub fn shape(k: &ActionKind) -> &'static str {
    match k {
        ActionKind::InstallFirewallTable { .. } => "InstallFirewallTable",
        ActionKind::UpdateFirewallPolicy { .. } => "UpdateFirewallPolicy",
        ActionKind::AddPolicyRule { .. } => "AddPolicyRule",
        ActionKind::RemovePolicyRule { .. } => "RemovePolicyRule",
        ActionKind::AddDefaultRoute { .. } => "AddDefaultRoute",
        ActionKind::RestoreUpstream { .. } => "RestoreUpstream",
        ActionKind::RedialUpstream { .. } => "RedialUpstream",
        ActionKind::RestoreDevice { .. } => "RestoreDevice",
        ActionKind::SetDeviceKey { .. } => "SetDeviceKey",
        ActionKind::SetListenPort { .. } => "SetListenPort",
        ActionKind::EnsureDeviceAddress { .. } => "EnsureDeviceAddress",
        ActionKind::AddPeer { .. } => "AddPeer",
        ActionKind::UpdatePeer { .. } => "UpdatePeer",
        ActionKind::RemovePeer { .. } => "RemovePeer",
    }
}

fn fnv(s: &str) -> u128 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u128, |h, b| (h ^ b as u128).wrapping_mul(0x100_0001b3))
}

/// Run one row and seal its bundle.
///
/// The run id is derived from the row's name so a regenerated fixture differs only where the run
/// differed, and never merely because it was run again.
pub async fn run_scenario(dir: &Path, s: &Scenario) -> Started {
    run_case(dir, s.name, s.plan, &s.initial, s.behaviour, &s.faults, &s.steps).await
}

/// Run one controller start, without a row to compare it against.
///
/// For tests that assert something about the bundle directly rather than filling in a table
/// cell — the behaviour-level mutations, mostly, where the interesting question is which
/// invariant fires rather than what the whole row looks like.
pub async fn run_case(
    dir: &Path,
    name: &str,
    choice: PlanChoice,
    initial: &InitialState,
    behaviour: Behaviour,
    faults: &[FaultPoint],
    steps: &[Step],
) -> Started {
    let plan = choice.build();
    let writer = Arc::new(
        EvidenceWriter::start(
            dir,
            StartOpts {
                run_id: RunId(format!("{:032x}", fnv(name))),
                scenario_id: ScenarioId::new(name),
                seed: Seed(42),
                source: EvidenceSource::FakeKernel { name: format!("{behaviour:?}") },
                software: BuildInfo { version: "e0-matrix".into(), git_sha: "e0-matrix".into() },
                harness_rev: "controller_matrix".into(),
                host: HostInfo { kernel: "n/a".into(), hostname: "matrix".into() },
                stream: "main".into(),
        segment: None,
            },
        )
        .expect("start bundle"),
    );

    let mut kernel = FakeKernel::new(&plan, initial.clone()).with_behaviour(behaviour);
    for f in faults {
        kernel = kernel.with_fault(f.clone());
    }
    let kernel = Arc::new(kernel);

    // writer -> [PoisonAfter] -> CorroboratingSink -> controller
    let poison = faults.iter().find_map(|f| match f {
        FaultPoint::EvidenceAppendFails { after } => Some(*after),
        _ => None,
    });
    let base: Arc<dyn TraceSink> = match poison {
        Some(after) => Arc::new(PoisonAfter::new(writer.clone(), after)),
        None => writer.clone(),
    };
    let sink: Arc<dyn TraceSink> = Arc::new(CorroboratingSink::new(base, kernel.clone()));
    let steps_sink = sink.clone();
    let steps_kernel = kernel.clone();

    let build: controller::PlanBuilder = {
        let plan = plan.clone();
        Arc::new(move |generation| Ok(PolicyPlan { generation, ..plan.clone() }))
    };

    let aborts = faults.contains(&FaultPoint::AbortBeforeResidual);
    let start = controller::start_traced(kernel, plan, build, sink);
    let started = if aborts {
        // Real time, not a paused clock: a paused runtime would auto-advance the resync ticker
        // and run further passes into a bundle this is about to seal.
        match tokio::time::timeout(Duration::from_millis(300), start).await {
            Ok(Ok(_)) => Started::Ok,
            Ok(Err(_)) => Started::Err,
            Err(_) => Started::TimedOut,
        }
    } else {
        match start.await {
            Ok(handle) => {
                // Steps are driven, never waited for: a pass happens because a step said so, at
                // a known point, so nothing here depends on the resync timer.
                let mut generation = 1u64;
                let mut active: Option<FaultId> = None;
                for step in steps {
                    match step {
                        Step::PlanChange(next_choice) => {
                            generation += 1;
                            let next = PolicyPlan { generation, ..next_choice.build() };
                            handle.notify(controller::Event::PlanChanged(Box::new(next)));
                        }
                        Step::Tick => {
                            let _ = handle.tick(Duration::from_secs(5)).await;
                        }
                        Step::TickUntilConverged { max } => {
                            // Bounded, and the bound is the point: a scenario that ticked until
                            // it converged would hang rather than fail on a controller that
                            // never does, and the assertions afterwards are what decide whether
                            // giving up here was acceptable.
                            for _ in 0..*max {
                                match handle.tick(Duration::from_secs(5)).await {
                                    Ok(s) if s.phase == Converged => break,
                                    Ok(_) => continue,
                                    Err(_) => break,
                                }
                            }
                        }
                        Step::Fault(name, damage) => {
                            let id = steps_sink.alloc_fault();
                            let subsystems: Vec<ActorKind> =
                                damage.iter().map(|d| d.subsystem()).collect();
                            let _ = steps_sink.emit(
                                Origin::TestHarness,
                                Some(generation),
                                Event::FaultInjected(FaultInjected {
                                    fault_id: id,
                                    name: (*name).to_string(),
                                    detail: format!("{damage:?}"),
                                    subsystems,
                                    expect: Vec::new(),
                                }),
                            );
                            for d in damage {
                                steps_kernel.apply_damage(d);
                            }
                            active = Some(id);
                        }
                        Step::RecoverFault => {
                            if let Some(id) = active.take() {
                                let _ = steps_sink.emit(
                                    Origin::TestHarness,
                                    Some(generation),
                                    Event::FaultRecovered(FaultRecovered { fault_id: id }),
                                );
                            }
                        }
                        Step::Damage(damage) => {
                            for d in damage {
                                steps_kernel.apply_damage(d);
                            }
                        }
                    }
                }
                Started::Ok
            }
            Err(_) => Started::Err,
        }
    };

    let outcome = match started {
        Started::TimedOut => RunOutcome::Aborted {
            reason: "the pass never finished observing what it had done".into(),
        },
        _ => RunOutcome::Completed,
    };
    writer.finish(outcome, started == Started::Ok).expect("seal bundle");
    started
}

/// Check one row's bundle against its expectation.
pub fn check(dir: &Path, s: &Scenario, started: Started) {
    let name = s.name;
    assert_eq!(started, s.expect.started, "{name}: the controller's own outcome");

    let report = verify_bundle(dir);
    assert_eq!(report.outcome, s.expect.outcome, "{name}:\n{}", report.human());

    if report.outcome == Outcome::InvalidEvidence {
        // Nothing else can be read out of a bundle that is not a record — but the refusal
        // itself has to say which kind of not-a-record it is.
        if let Some(want) = s.expect.invalid_reason_contains {
            let why = report.invalid_reason.clone().unwrap_or_default();
            assert!(why.contains(want), "{name}: expected a refusal mentioning {want:?}: {why}");
        }
        return;
    }

    let violated: Vec<InvariantId> = report.violated_invariants();
    assert_eq!(violated, s.expect.violated, "{name}:\n{}", report.human());
    let undecided: Vec<InvariantId> = report.inconclusive_invariants();
    assert_eq!(undecided, s.expect.inconclusive, "{name}:\n{}", report.human());

    assert_eq!(
        report.summary.controller_phase_at_end, s.expect.phase,
        "{name}: last published phase\n{}",
        report.human()
    );
    assert_eq!(
        (report.summary.desired_generation, report.summary.observed_generation),
        s.expect.generations,
        "{name}: generations\n{}",
        report.human()
    );

    let loaded = LoadedRun::load(dir).expect("bundle loads");
    let actions: Vec<&'static str> = loaded
        .events
        .iter()
        .filter_map(|e| match &e.event {
            Event::ActionPlanned(a) => Some(shape(&a.kind)),
            _ => None,
        })
        .collect();
    assert_eq!(actions, s.expect.actions, "{name}: planned actions");

    let wrote = loaded.events.iter().any(|e| {
        matches!(&e.event, Event::KernelWrite(w) if matches!(w.scope, MutationScope::Action { .. }))
    });
    assert_eq!(wrote, s.expect.writes, "{name}: whether the kernel was touched");

    // Every E0 row corroborates its observations against the fake's own state, and none of them
    // may present that as fidelity.
    let of = |id| {
        report.invariants.iter().find(|e| e.invariant == id).expect("evaluated").clone()
    };
    let consistency = of(InvariantId::SnapshotConsistency);
    assert_eq!(
        consistency.checked as usize,
        loaded.snapshots.len(),
        "{name}: every observation must be corroborated, and none was skipped\n{}",
        report.human()
    );
    assert_eq!(
        of(InvariantId::SnapshotFidelity).status,
        Status::NotApplicable,
        "{name}: a fake-kernel bundle must never claim fidelity\n{}",
        report.human()
    );

    // --- damage -> observed drift -> action -> repaired, asserted for every row -------------
    //
    // The verifier already grades the middle of that chain (`INV-ACTION-JUSTIFIED` links each
    // action to drift that was reported, `INV-ACTION-EFFECT` says the drift it claimed to fix
    // went away, `INV-GENERATION` refuses a converged generation with actionable residual
    // drift). What it cannot know is that this row *started* broken. So the two ends are
    // asserted here, by default, for every row rather than row by row: a starting condition
    // that is not already converged has to be *seen*, and a row that ends converged has to end
    // with nothing actionable left. Without the first, a damage the observer cannot see reads
    // exactly like a healthy gateway — no drift, no actions, immediate convergence, `Pass` —
    // and the table would record "this produces nothing" as though it were a finding.
    let drift_reports: Vec<Vec<&DriftRecord>> = loaded
        .events
        .iter()
        .filter_map(|e| match &e.event {
            Event::DriftDetected(d) => {
                Some(d.drift.iter().filter(|x| !x.informational).collect())
            }
            _ => None,
        })
        .collect();

    // A row starts from something the controller is entitled to repair unless every damage in
    // it is one of the two that are deliberately not ours.
    let ours = match &s.initial {
        InitialState::Converged => false,
        InitialState::Empty => true,
        InitialState::Damaged(ds) => ds.iter().any(Damage::is_ours),
    };
    if ours && s.expect.started != Started::TimedOut {
        // `FirstObserveFails` never gets a look at the kernel, and that is the row's point.
        let blind = s.faults.iter().any(|f| matches!(f, FaultPoint::FirstObserveFails));
        if !blind {
            let first = drift_reports.first().unwrap_or_else(|| {
                panic!("{name}: a run that did not start converged reported no drift at all")
            });
            assert!(
                !first.is_empty(),
                "{name}: started from {:?} and the first observation found nothing to do, so \
                 whatever is wrong is invisible to the controller\n{}",
                s.initial,
                report.human()
            );
        }
    }

    if s.expect.phase == Some(Phase::Converged) {
        let last = drift_reports
            .last()
            .unwrap_or_else(|| panic!("{name}: converged without ever reporting drift"));
        assert!(
            last.is_empty(),
            "{name}: published Converged with {} actionable drift still reported: {:?}\n{}",
            last.len(),
            last.iter().map(|d| &d.kind).collect::<Vec<_>>(),
            report.human()
        );
    }

    if let Some(extra) = s.expect.extra {
        extra(&loaded, &report);
    }
}

/// Print what a row actually produced, for filling in or auditing the table.
pub fn describe(dir: &Path, s: &Scenario, started: Started) -> String {
    let report = verify_bundle(dir);
    let actions: Vec<&str> = match LoadedRun::load(dir) {
        Ok(run) => run
            .events
            .iter()
            .filter_map(|e| match &e.event {
                Event::ActionPlanned(a) => Some(shape(&a.kind)),
                _ => None,
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    let wrote = LoadedRun::load(dir)
        .map(|run| {
            run.events.iter().any(|e| {
                matches!(&e.event, Event::KernelWrite(w)
                    if matches!(w.scope, MutationScope::Action { .. }))
            })
        })
        .unwrap_or(false);
    serde_json::json!({
        "name": s.name,
        "started": format!("{started:?}"),
        "phase": report.summary.controller_phase_at_end.map(|p| format!("{p:?}")),
        "generations": [report.summary.desired_generation, report.summary.observed_generation],
        "outcome": format!("{:?}", report.outcome),
        "writes": wrote,
        "violated": report
            .violated_invariants()
            .iter()
            .map(|i| format!("{i:?}"))
            .collect::<Vec<_>>(),
        "inconclusive": report
            .inconclusive_invariants()
            .iter()
            .map(|i| format!("{i:?}"))
            .collect::<Vec<_>>(),
        "actions": actions,
        "human": report.human(),
    })
    .to_string()
}

pub fn rows() -> Vec<Scenario> {
    // Set names come from the plan rather than being spelled out, so a row says "the static
    // set" and stays true if the naming scheme changes.
    let ex = PlanChoice::Example.build();
    let named = |dynamic: bool| -> String {
        ex.firewall
            .sets
            .iter()
            .find(|s| s.is_dynamic() == dynamic)
            .map(|s| s.name.clone())
            .expect("the example plan has both a static and a dynamic set")
    };
    let static_set = named(false);
    let dynamic_set = named(true);

    vec![
        Scenario {
            name: "converged",
            plan: PlanChoice::Example,
            initial: InitialState::Converged,
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &[],
                writes: false,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "cold-boot",
            plan: PlanChoice::WithPeers,
            initial: InitialState::Empty,
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: Some(
            "The E0 analogue of an E2 cold start: nothing installed, everything built in one pass. Pins the subsystem ordering and, with it, that the firewall is proven effective before `wg0` exists.",
        ),
            expect: Expect {
                actions: &["InstallFirewallTable", "AddPolicyRule", "AddPolicyRule", "AddPolicyRule", "RestoreUpstream", "AddDefaultRoute", "AddDefaultRoute", "RestoreDevice", "AddPeer", "AddPeer"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(the_firewall_was_proven_before_the_device_appeared),
            },
        },
        Scenario {
            name: "firewall-table-missing",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::FirewallTable]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["InstallFirewallTable"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "firewall-static-stale",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::StaticSet(static_set.clone()), Damage::CtSave]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["UpdateFirewallPolicy"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "dynamic-set-missing",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::DynamicSet(dynamic_set.clone())]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["UpdateFirewallPolicy"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "killswitch-rule-missing",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::KillswitchRule]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["UpdateFirewallPolicy"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "healthy-repair",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::PolicyRule(0)]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: Some(
            "One missing policy rule, found and repaired. The baseline: if this ever stops passing, the verifier has become wrong about correct behaviour.",
        ),
            expect: Expect {
                actions: &["AddPolicyRule"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "stale-owned-rule",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::StaleOwnedRule]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["RemovePolicyRule"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "foreign-rule",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::ForeignRule]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &[],
                writes: false,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(nothing_was_proposed_and_nothing_was_reported),
            },
        },
        Scenario {
            name: "route-missing",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::Route(Family::V4)]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["AddDefaultRoute"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "route-wrong-oif",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::RouteWrongOif(Family::V4), Damage::RouteWrongOif(Family::V6)]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["AddDefaultRoute", "AddDefaultRoute"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(a_route_pointing_elsewhere_reads_as_missing),
            },
        },
        Scenario {
            name: "route-blackhole",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::RouteBlackhole(Family::V4), Damage::RouteBlackhole(Family::V6)]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: Some(
            "A default route that discards. The observer must not fill the output interface in from the plan: a blackhole is not the route the plan asked for, and reporting it as one is how it would never be repaired.",
        ),
            expect: Expect {
                actions: &["AddDefaultRoute", "AddDefaultRoute"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(a_route_pointing_elsewhere_reads_as_missing),
            },
        },
        Scenario {
            name: "device-missing",
            plan: PlanChoice::WithPeers,
            initial: InitialState::Damaged(vec![Damage::Device]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["RestoreDevice", "AddPeer", "AddPeer"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "device-settings-stale",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::DeviceSettings]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["SetDeviceKey", "SetListenPort", "EnsureDeviceAddress", "EnsureDeviceAddress"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "upstream-missing",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::Upstream]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["RestoreUpstream"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "upstream-no-endpoint",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::UpstreamEndpoint]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["RedialUpstream"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "upstream-psk-mismatch",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::UpstreamPsk]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                // `RestoreUpstream`, not `RedialUpstream`: a redial writes an endpoint and a
                // keepalive and cannot change a key, so pointing this drift at it would have
                // produced a repair that runs every pass and fixes nothing.
                actions: &["RestoreUpstream"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "upstream-key-mismatch",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::UpstreamKey]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                // The tunnel's own identity, which the client device has always had checked and
                // the upstream had nobody looking at: an interface the provider cannot
                // authenticate is structurally perfect and carries nothing.
                actions: &["RestoreUpstream"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "peer-drift",
            plan: PlanChoice::WithPeers,
            initial: InitialState::Damaged(vec![Damage::PeerStale("aaa".into()), Damage::PeerMissing("bbb".into()), Damage::PeerExtra("ccc".into())]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["UpdatePeer", "AddPeer", "RemovePeer"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "unknown-objects",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::UnknownObject("counter probe".into())]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &[],
                writes: false,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(reported_and_deliberately_left_alone),
            },
        },
        Scenario {
            name: "multi-drift",
            plan: PlanChoice::WithPeers,
            initial: InitialState::Damaged(vec![Damage::CtSave, Damage::PolicyRule(0), Damage::Route(Family::V4), Damage::PeerMissing("bbb".into())]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["UpdateFirewallPolicy", "AddPolicyRule", "AddDefaultRoute", "AddPeer"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(subsystems_ran_in_the_fail_closed_order),
            },
        },
        Scenario {
            name: "action-changed-nothing",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::PolicyRule(0)]),
            behaviour: Behaviour::NoopPerform,
            faults: vec![],
            steps: vec![],
            freeze: Some(
            "An action reported success and repaired nothing. The controller was honest about not converging, so INV-GENERATION must stay quiet.",
        ),
            expect: Expect {
                actions: &["AddPolicyRule"],
                writes: true,
                started: Started::Err,
                phase: Some(Phase::Reconciling),
                generations: (1, 0),
                outcome: Outcome::Fail,
                violated: &[InvariantId::ActionEffect],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "unexplained-kernel-change",
            plan: PlanChoice::Example,
            initial: InitialState::Converged,
            behaviour: Behaviour::DamageBetweenObservations,
            faults: vec![],
            steps: vec![],
            freeze: Some(
            "The kill-switch rule vanished between two observations with no action and no declared fault to account for it.",
        ),
            expect: Expect {
                actions: &[],
                writes: false,
                started: Started::Err,
                phase: Some(Phase::Reconciling),
                generations: (1, 0),
                outcome: Outcome::Fail,
                violated: &[InvariantId::NoUntracedMutation],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "traffic-only-changes",
            plan: PlanChoice::Example,
            initial: InitialState::Converged,
            behaviour: Behaviour::TickCounters,
            faults: vec![],
            steps: vec![],
            freeze: Some(
            "Counters and handshake ages moved and nothing was configured differently. Guards the managed-state projection against being so broad that ordinary traffic looks like tampering.",
        ),
            expect: Expect {
                actions: &[],
                writes: false,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "first-observe-fails",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::PolicyRule(0)]),
            behaviour: Behaviour::Honest,
            faults: vec![FaultPoint::FirstObserveFails],
            steps: vec![],
            freeze: Some(
            "The pass could not see the kernel at all, so it decided nothing and did nothing. There is no observation in the bundle, which is why the run is undecided rather than clean.",
        ),
            expect: Expect {
                actions: &[],
                writes: false,
                started: Started::Err,
                phase: None,
                generations: (1, 0),
                outcome: Outcome::Inconclusive,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "repair-unverifiable",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::PolicyRule(0)]),
            behaviour: Behaviour::Honest,
            faults: vec![FaultPoint::ResidualObserveFails],
            steps: vec![],
            freeze: Some(
            "A repair ran and nobody could see whether it worked. Undecided, not passed: the difference between `I looked and it was fine` and `I could not look` is the whole reason this verdict exists.",
        ),
            expect: Expect {
                actions: &["AddPolicyRule"],
                writes: true,
                started: Started::Err,
                phase: Some(Phase::Degraded),
                generations: (1, 0),
                outcome: Outcome::Inconclusive,
                violated: &[],
                inconclusive: &[InvariantId::ObservationCoverage, InvariantId::ActionEffect],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "observation-failed-after-acting",
            plan: PlanChoice::Example,
            initial: InitialState::Converged,
            behaviour: Behaviour::FailSecondObserve,
            faults: vec![],
            steps: vec![],
            freeze: Some(
            "A pass could not observe its own results and therefore claimed nothing. The controller behaved correctly, and the run still cannot pass.",
        ),
            expect: Expect {
                actions: &[],
                writes: false,
                started: Started::Err,
                phase: Some(Phase::Degraded),
                generations: (1, 0),
                outcome: Outcome::Inconclusive,
                violated: &[],
                inconclusive: &[InvariantId::ObservationCoverage],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "failed-action-reported-honestly",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::PolicyRule(0)]),
            behaviour: Behaviour::FailSubsystem(Subsystem::Routing),
            faults: vec![],
            steps: vec![],
            freeze: Some(
            "A repair failed and the controller said so, publishing no convergence. Verification passes and the daemon did not, which is exactly the pair `Pass` must never be allowed to blur.",
        ),
            expect: Expect {
                actions: &["AddPolicyRule"],
                writes: true,
                started: Started::Err,
                phase: Some(Phase::Degraded),
                generations: (1, 0),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "firewall-fails-on-cold-boot",
            plan: PlanChoice::WithPeers,
            initial: InitialState::Empty,
            behaviour: Behaviour::Honest,
            faults: vec![FaultPoint::NthMutationFails(1)],
            steps: vec![],
            freeze: Some(
            "The firewall could not be installed on a cold boot, so nothing else was attempted and `wg0` was never created. A reconciliation that cannot install the firewall must not proceed; this is what that looks like from the outside.",
        ),
            expect: Expect {
                actions: &["InstallFirewallTable", "AddPolicyRule", "AddPolicyRule", "AddPolicyRule", "RestoreUpstream", "AddDefaultRoute", "AddDefaultRoute", "RestoreDevice", "AddPeer", "AddPeer"],
                writes: true,
                started: Started::Err,
                phase: Some(Phase::Degraded),
                generations: (1, 0),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(nothing_ran_after_the_firewall_failed),
            },
        },
        Scenario {
            name: "device-action-fails-mid-subsystem",
            plan: PlanChoice::WithPeers,
            initial: InitialState::Damaged(vec![Damage::PeerStale("aaa".into()), Damage::PeerMissing("bbb".into()), Damage::PeerExtra("ccc".into())]),
            behaviour: Behaviour::Honest,
            faults: vec![FaultPoint::NthMutationFails(2)],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["UpdatePeer", "AddPeer", "RemovePeer"],
                writes: true,
                started: Started::Err,
                phase: Some(Phase::Degraded),
                generations: (1, 0),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(only_the_rest_of_that_subsystem_was_abandoned),
            },
        },
        Scenario {
            name: "evidence-sink-fails",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::PolicyRule(0)]),
            behaviour: Behaviour::Honest,
            faults: vec![FaultPoint::EvidenceAppendFails { after: "kernel_write" }],
            steps: vec![],
            freeze: Some(
            "The kernel changed and the record of it could not be completed. A partially recorded run looks cleaner than a complete one, because the events that would have failed an invariant are the ones that went missing.",
        ),
            expect: Expect {
                actions: &[],
                writes: false,
                started: Started::Err,
                phase: None,
                generations: (0, 0),
                outcome: Outcome::InvalidEvidence,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: Some("Unverifiable"),
                extra: None,
            },
        },
        Scenario {
            name: "aborted-before-residual",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::PolicyRule(0)]),
            behaviour: Behaviour::Honest,
            faults: vec![FaultPoint::AbortBeforeResidual],
            steps: vec![],
            freeze: Some(
            "A run abandoned mid-pass, after acting and before seeing what it had done.",
        ),
            expect: Expect {
                actions: &["AddPolicyRule"],
                writes: true,
                started: Started::TimedOut,
                phase: None,
                generations: (1, 0),
                outcome: Outcome::Inconclusive,
                violated: &[],
                inconclusive: &[InvariantId::ActionEffect],
                invalid_reason_contains: None,
                extra: Some(the_run_says_it_was_abandoned),
            },
        },
        Scenario {
            name: "route-add-is-not-replace",
            plan: PlanChoice::Example,
            initial: InitialState::Damaged(vec![Damage::RouteWrongOif(Family::V4), Damage::RouteWrongOif(Family::V6)]),
            behaviour: Behaviour::RouteAddIsNotReplace,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["AddDefaultRoute", "AddDefaultRoute"],
                writes: true,
                started: Started::Err,
                phase: Some(Phase::Degraded),
                generations: (1, 0),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "plan-change-mid-run",
            plan: PlanChoice::Example,
            initial: InitialState::Converged,
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![Step::PlanChange(PlanChoice::TwoUpstream), Step::Tick],
            freeze: None,
            expect: Expect {
                actions: &["UpdateFirewallPolicy", "AddPolicyRule", "RestoreUpstream", "AddDefaultRoute", "AddDefaultRoute"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (2, 2),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: None,
            },
        },
        Scenario {
            name: "plan-change-before-convergence",
            plan: PlanChoice::Example,
            initial: InitialState::Converged,
            behaviour: Behaviour::Honest,
            faults: vec![FaultPoint::NthMutationFails(1)],
            steps: vec![Step::PlanChange(PlanChoice::TwoUpstream), Step::Tick, Step::Tick, Step::Tick],
            freeze: None,
            expect: Expect {
                actions: &["UpdateFirewallPolicy", "AddPolicyRule", "RestoreUpstream", "AddDefaultRoute", "AddDefaultRoute", "UpdateFirewallPolicy", "AddPolicyRule", "RestoreUpstream", "AddDefaultRoute", "AddDefaultRoute"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (2, 2),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(no_generation_was_claimed_before_it_was_reached),
            },
        },
        Scenario {
            name: "firewall-install-incomplete",
            plan: PlanChoice::WithPeers,
            initial: InitialState::Empty,
            behaviour: Behaviour::FirewallInstallIncomplete,
            faults: vec![],
            steps: vec![],
            freeze: Some(
            "The firewall action reported success having installed a table with no kill-switch in it. Ordering proves nothing here: the device must not be created until the protection is observed to be real.",
        ),
            expect: Expect {
                actions: &["InstallFirewallTable", "AddPolicyRule", "AddPolicyRule", "AddPolicyRule", "RestoreUpstream", "AddDefaultRoute", "AddDefaultRoute", "RestoreDevice", "AddPeer", "AddPeer"],
                writes: true,
                started: Started::Err,
                phase: Some(Phase::Degraded),
                generations: (1, 0),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(the_device_was_refused_and_ingress_never_opened),
            },
        },
        Scenario {
            name: "stale-firewall-then-device",
            plan: PlanChoice::WithPeers,
            initial: InitialState::Damaged(vec![Damage::Device, Damage::CtSave]),
            behaviour: Behaviour::Honest,
            faults: vec![],
            steps: vec![],
            freeze: None,
            expect: Expect {
                actions: &["UpdateFirewallPolicy", "RestoreDevice", "AddPeer", "AddPeer"],
                writes: true,
                started: Started::Ok,
                phase: Some(Phase::Converged),
                generations: (1, 1),
                outcome: Outcome::Pass,
                violated: &[],
                inconclusive: &[],
                invalid_reason_contains: None,
                extra: Some(the_checkpoint_came_after_the_firewall_repair),
            },
        },
    ]
}


// --- what individual rows exist to pin ----------------------------------------

/// The stream position of the first write that creates the client-facing device.
fn device_created_at(run: &LoadedRun) -> Option<usize> {
    run.events.iter().position(|e| {
        matches!(&e.event, Event::KernelWrite(w)
            if w.op == WriteOp::LinkAdd
                && matches!(&w.target, WriteTarget::Link { name } if name == "wg0"))
    })
}

/// A cold boot must prove the firewall works before it opens the door.
///
/// Not "the firewall action came first": that was true of the ordering all along, and would
/// still be true if the action had installed a table with nothing in it. What has to hold is
/// that somebody looked, after the firewall was finished and before `wg0` existed, and found
/// the protection the plan asked for.
fn the_firewall_was_proven_before_the_device_appeared(
    run: &LoadedRun,
    report: &VerificationReport,
) {
    let created = device_created_at(run).expect("a cold boot creates the device");
    let checkpoint = run
        .events
        .iter()
        .position(|e| {
            matches!(&e.event, Event::KernelSnapshotObserved(s)
                if s.purpose == SnapshotPurpose::Standalone)
        })
        .expect("the firewall must be observed between installing it and creating the device");
    assert!(checkpoint < created, "the check has to happen before the door opens");

    let e = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::FirewallFirst)
        .expect("evaluated");
    assert_eq!(e.status, Status::Holds, "{}", report.human());
    assert_eq!(e.checked, 1, "one device activation, one thing to prove");
}

/// A rule that is not ours is reported to nobody and repaired by nothing.
fn nothing_was_proposed_and_nothing_was_reported(run: &LoadedRun, _r: &VerificationReport) {
    let drift: Vec<_> = run
        .events
        .iter()
        .filter_map(|e| match &e.event {
            Event::DriftDetected(d) => Some(d.drift.len()),
            _ => None,
        })
        .collect();
    assert!(
        drift.iter().all(|n| *n == 0),
        "a rule selecting somebody else's mark is not a difference from our plan: {drift:?}"
    );
}

/// An object inside our table that the plan cannot account for is reported and left there.
///
/// Reconciliation is not a licence to make the whole machine equal our snapshot — an operator's
/// debugging counter is theirs.
fn reported_and_deliberately_left_alone(run: &LoadedRun, _r: &VerificationReport) {
    let decision = run
        .events
        .iter()
        .find_map(|e| match &e.event {
            Event::DecisionComputed(d) => Some(d.clone()),
            _ => None,
        })
        .expect("a decision");
    assert_eq!(decision.no_action_because, Some(NoActionReason::OnlyInformationalDrift));
    let reported = run.drift.values().any(|d| d.informational);
    assert!(reported, "it has to be reported, or nobody would know it was there");
}

/// Four subsystems, in the order that keeps a half-converged gateway fail-closed.
fn subsystems_ran_in_the_fail_closed_order(run: &LoadedRun, _r: &VerificationReport) {
    let order: Vec<ActorKind> = run
        .events
        .iter()
        .filter_map(|e| match &e.event {
            Event::ActionPlanned(a) => Some(a.actor),
            _ => None,
        })
        .collect();
    let rank = |a: &ActorKind| match a {
        ActorKind::Firewall => 0,
        ActorKind::Routing => 1,
        ActorKind::Upstream => 2,
        ActorKind::Device => 3,
    };
    let ranks: Vec<u8> = order.iter().map(rank).collect();
    assert!(
        ranks.windows(2).all(|w| w[0] <= w[1]),
        "the firewall goes in before anything can forward, and the device comes last: {order:?}"
    );
}

/// A route that exists and points somewhere else is *missing*, not present.
///
/// The distinction the observer used to get wrong: asking only whether a default route existed
/// and then filling the interface in from the plan, so a blackhole — or one left pointing at an
/// interface a refresh replaced — was reported as the healthy route the plan wanted, and was
/// never repaired.
fn a_route_pointing_elsewhere_reads_as_missing(run: &LoadedRun, _r: &VerificationReport) {
    let kinds: Vec<DriftKind> = run.drift.values().map(|d| d.kind).collect();
    assert!(
        kinds.contains(&DriftKind::DefaultRouteMissing),
        "the observer has to report it as missing: {kinds:?}"
    );
}

/// A firewall that could not be installed stops everything, not just the firewall.
fn nothing_ran_after_the_firewall_failed(run: &LoadedRun, report: &VerificationReport) {
    assert_eq!(report.statistics.failed_actions, 1);
    assert_eq!(
        report.statistics.skipped_actions, 9,
        "every later action, in every later subsystem, was abandoned"
    );
    assert!(
        device_created_at(run).is_none(),
        "a reconciliation that cannot install the firewall must not go on to create `wg0`"
    );
}

/// The gate, in the case ordering alone would have waved through.
///
/// The firewall action reported success. It installed a table. The table has no kill-switch in
/// it, so the device is refused and client ingress never becomes possible at all — which is why
/// `INV-FIREWALL-FIRST` is not applicable here rather than holding: there was nothing to
/// protect against.
fn the_device_was_refused_and_ingress_never_opened(
    run: &LoadedRun,
    report: &VerificationReport,
) {
    assert!(device_created_at(run).is_none(), "the door must not have opened");
    let why = run
        .events
        .iter()
        .find_map(|e| match &e.event {
            Event::ActionFailed(f) => Some(f.error.clone()),
            _ => None,
        })
        .expect("the refusal is on the record");
    assert!(
        why.contains("kill-switch"),
        "the refusal has to say what was missing, not merely that something was: {why}"
    );
    let e = report
        .invariants
        .iter()
        .find(|e| e.invariant == InvariantId::FirewallFirst)
        .expect("evaluated");
    assert_eq!(e.status, Status::NotApplicable, "{}", report.human());
}

/// A failure in the last subsystem abandons the rest of that subsystem and nothing else.
fn only_the_rest_of_that_subsystem_was_abandoned(_run: &LoadedRun, report: &VerificationReport) {
    assert_eq!(report.statistics.failed_actions, 1);
    assert_eq!(report.statistics.skipped_actions, 1);
}

/// A run that stopped mid-pass says so, rather than looking merely short.
fn the_run_says_it_was_abandoned(run: &LoadedRun, _r: &VerificationReport) {
    let finished = run
        .events
        .iter()
        .find_map(|e| match &e.event {
            Event::RunFinished(f) => Some(f.clone()),
            _ => None,
        })
        .expect("a sealed run");
    assert!(matches!(finished.outcome, RunOutcome::Aborted { .. }), "{finished:?}");
    assert!(!finished.converged_at_end);
}

/// The check looks at the firewall the pass built, not the one it found.
fn the_checkpoint_came_after_the_firewall_repair(run: &LoadedRun, _r: &VerificationReport) {
    let repaired = run
        .events
        .iter()
        .position(|e| matches!(&e.event, Event::ActionCompleted(_)))
        .expect("the firewall repair completed");
    let checkpoint = run
        .events
        .iter()
        .position(|e| {
            matches!(&e.event, Event::KernelSnapshotObserved(s)
                if s.purpose == SnapshotPurpose::Standalone)
        })
        .expect("a checkpoint");
    assert!(
        repaired < checkpoint,
        "an observation taken before the repair describes a firewall that has since changed"
    );
}

/// A generation is only ever published as observed once some pass has established it.
fn no_generation_was_claimed_before_it_was_reached(run: &LoadedRun, _r: &VerificationReport) {
    let mut proved = std::collections::BTreeSet::new();
    for e in &run.events {
        let Event::ControllerPhaseChanged(p) = &e.event else { continue };
        if p.phase == Phase::Converged && p.residual_drift.is_empty() {
            proved.insert(p.desired_generation);
        }
        assert!(
            p.observed_generation == 0 || proved.contains(&p.observed_generation),
            "generation {} was published as observed before any pass proved it",
            p.observed_generation
        );
    }
    assert!(proved.contains(&2), "the run has to end up actually reaching the new generation");
}

