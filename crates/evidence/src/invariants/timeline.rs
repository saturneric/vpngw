//! The stream, reorganised into the shapes the invariants ask about.
//!
//! Nothing here judges anything. It answers questions of fact — which generation was in force
//! at this point, which pass an action belonged to, which observations a flow attracted — so
//! that each invariant can be a short statement about a safety property rather than a second
//! implementation of stream parsing.
//!
//! Everything is derived by position in the stream, never by wall-clock proximity.

use std::collections::{BTreeMap, BTreeSet};

use crate::control::ActorKind;
use crate::dataplane::{DispositionEvidence, FlowDecisionRecord};
use crate::ids::{ActionId, DecisionId, DriftId, FaultId, FlowId, SnapshotId};
use crate::reader::LoadedRun;
use crate::records::{DriftRecord, PlanRecord};
use crate::schema::{
    ActionPlanned, DropObserved, Event, FlowInjected, PacketObserved, Phase, SnapshotPurpose,
};

/// One reconcile pass, gathered from the events that carry its number.
#[derive(Debug, Default, Clone)]
pub struct Pass {
    pub number: u64,
    pub generation: u64,
    pub start_snapshot: Option<SnapshotId>,
    /// Drift observed before deciding.
    pub start_drift: Vec<DriftRecord>,
    pub decision: Option<DecisionId>,
    /// Index in the stream of the `DecisionComputed` event.
    pub decision_at: Option<usize>,
    pub actions: Vec<ActionId>,
    pub completed: Vec<ActionId>,
    pub failed: Vec<ActionId>,
    pub skipped: Vec<ActionId>,
    pub residual_snapshot: Option<SnapshotId>,
    /// Index in the stream of the residual observation.
    pub residual_at: Option<usize>,
    /// Drift still present after acting.
    pub residual_drift: Vec<DriftRecord>,
    pub residual_seen: bool,
    /// Whether a drift report accompanied the residual observation.
    ///
    /// Distinct from `residual_drift.is_empty()`: "we looked and found nothing" and "nobody
    /// said what was found" are the same empty vector and must not be the same claim.
    pub residual_drift_reported: bool,
    /// The last position at which one of this pass's actions reached a terminal event.
    pub last_action_end: Option<usize>,
    /// Observation failed at some point in this pass.
    pub observe_failed: bool,
    pub phase: Option<Phase>,
    pub observed_generation: Option<u64>,
    /// Index in the stream of the `ControllerPhaseChanged` event.
    pub phase_at: Option<usize>,
}

impl Pass {
    /// Whether a drift id was still present after this pass acted.
    pub fn residual_contains(&self, id: &DriftId) -> bool {
        self.residual_drift.iter().any(|d| &d.id == id)
    }

    /// Drift that is real work, as opposed to reported-and-left-alone.
    pub fn actionable_residual(&self) -> impl Iterator<Item = &DriftRecord> {
        self.residual_drift.iter().filter(|d| !d.informational)
    }
}

/// Everything known about one injected flow.
#[derive(Debug, Clone)]
pub struct Flow {
    pub id: FlowId,
    pub injected: FlowInjected,
    pub injected_at: usize,
    /// The daemon's own prediction, if it recorded one.
    pub decision: Option<FlowDecisionRecord>,
    pub observations: Vec<(usize, PacketObserved)>,
    pub drops: Vec<(usize, DropObserved)>,
    pub timed_out_at: Option<usize>,
}

impl Flow {
    /// What is actually known about where this flow went.
    ///
    /// Forwarding evidence wins over drop evidence: a packet seen leaving was not dropped,
    /// whatever a counter suggests. With neither, the answer is that nothing is known — which
    /// is not the same as a drop, and is never treated as one.
    pub fn disposition(&self) -> DispositionEvidence {
        if let Some((_, o)) = self.observations.first() {
            return DispositionEvidence::ProvedForwarded(o.observation.observer.clone());
        }
        if let Some((_, d)) = self.drops.first() {
            return DispositionEvidence::ProvedDropped(d.observer.clone());
        }
        DispositionEvidence::NotObserved
    }

    /// Every observer that saw this flow, in stream order.
    pub fn observers(&self) -> Vec<(usize, crate::dataplane::ObserverKind)> {
        self.observations
            .iter()
            .map(|(i, o)| (*i, o.observation.observer.clone()))
            .collect()
    }
}

/// Facts about a run, indexed for the invariants.
#[derive(Debug)]
pub struct Timeline {
    /// Desired generation in force at each stream position.
    generation: Vec<u64>,
    /// Which plan generation's record applies at each stream position.
    plan_gen: Vec<u64>,
    /// Controller phase last published at or before each position.
    phase: Vec<Option<Phase>>,
    /// Subsystems a declared fault could account for, at each position.
    fault_cover: Vec<BTreeSet<ActorKind>>,
    /// Faults still in effect at each position.
    active_faults: Vec<BTreeSet<FaultId>>,
    pub passes: Vec<Pass>,
    /// Which pass an action belongs to.
    action_pass: BTreeMap<ActionId, usize>,
    pub planned: BTreeMap<ActionId, ActionPlanned>,
    pub flows: Vec<Flow>,
    flow_index: BTreeMap<FlowId, usize>,
    /// Positions at which the desired generation changed.
    pub generation_changes: Vec<(usize, u64, u64)>,
    /// Derived from the last published phase, never from what `RunFinished` claims.
    pub converged_at_end: bool,
    /// What `RunFinished` said, kept only so the two can be compared.
    ///
    /// The producer supplies this flag, so it is a claim about the run rather than evidence
    /// from it. `INV-GENERATION` compares it against the derived value; nothing else reads it.
    pub claimed_converged_at_end: Option<bool>,
    /// Whether any phase was ever published, which decides whether a disagreeing claim is a
    /// contradiction or simply unproven.
    pub any_phase_published: bool,
    /// The last status the controller published, if it published one.
    pub last_published: Option<Published>,
    /// The desired generation in force when the run ended.
    pub desired_generation_at_end: u64,
}

/// The controller's last published status: what it was working towards, and how far it got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Published {
    pub phase: Phase,
    pub desired_generation: u64,
    pub observed_generation: u64,
    /// The pass it belonged to.
    pub pass: u64,
}

impl Timeline {
    pub fn build(run: &LoadedRun) -> Timeline {
        let n = run.events.len();
        let mut generation = vec![0u64; n];
        let mut plan_gen = vec![0u64; n];
        let mut phase = vec![None; n];
        let mut fault_cover = vec![BTreeSet::new(); n];
        let mut active_faults = vec![BTreeSet::new(); n];

        let mut passes: BTreeMap<u64, Pass> = BTreeMap::new();
        let mut action_pass: BTreeMap<ActionId, usize> = BTreeMap::new();
        let mut decision_pass: BTreeMap<DecisionId, u64> = BTreeMap::new();
        let mut planned: BTreeMap<ActionId, ActionPlanned> = BTreeMap::new();
        let mut flows: Vec<Flow> = Vec::new();
        let mut flow_index: BTreeMap<FlowId, usize> = BTreeMap::new();
        let mut generation_changes = Vec::new();

        let mut current_gen = 0u64;
        let mut current_plan = 0u64;
        let mut current_phase: Option<Phase> = None;
        let mut faults: BTreeMap<FaultId, Vec<ActorKind>> = BTreeMap::new();
        let mut converged_at_end = false;
        let mut claimed_converged_at_end: Option<bool> = None;
        let mut any_phase_published = false;
        let mut last_published: Option<Published> = None;

        for (i, env) in run.events.iter().enumerate() {
            if let Some(g) = env.desired_generation {
                current_gen = g;
            }
            match &env.event {
                Event::PlanBuilt(e) => {
                    current_plan = e.generation;
                    current_gen = e.generation;
                }
                Event::DesiredGenerationChanged(e) => {
                    generation_changes.push((i, e.from, e.to));
                    current_gen = e.to;
                }
                Event::FaultInjected(e) => {
                    faults.insert(e.fault_id, e.subsystems.clone());
                }
                Event::FaultRecovered(e) => {
                    faults.remove(&e.fault_id);
                }
                Event::ControllerPhaseChanged(e) => {
                    current_phase = Some(e.phase);
                    let p = passes.entry(e.pass).or_insert_with(|| Pass {
                        number: e.pass,
                        ..Pass::default()
                    });
                    p.phase = Some(e.phase);
                    p.observed_generation = Some(e.observed_generation);
                    p.generation = e.desired_generation;
                    p.failed.clone_from(&e.failed);
                    p.skipped.clone_from(&e.skipped);
                    p.phase_at = Some(i);
                    any_phase_published = true;
                    last_published = Some(Published {
                        phase: e.phase,
                        desired_generation: e.desired_generation,
                        observed_generation: e.observed_generation,
                        pass: e.pass,
                    });
                    converged_at_end = e.phase == Phase::Converged
                        && e.observed_generation == e.desired_generation;
                }
                Event::KernelSnapshotObserved(e) => {
                    if let Some(num) = e.pass {
                        let p = passes
                            .entry(num)
                            .or_insert_with(|| Pass { number: num, ..Pass::default() });
                        match e.purpose {
                            SnapshotPurpose::PassStart => p.start_snapshot = Some(e.snapshot_id),
                            SnapshotPurpose::PassResidual => {
                                p.residual_snapshot = Some(e.snapshot_id);
                                p.residual_at = Some(i);
                                p.residual_seen = true;
                            }
                            // A baseline is not a pass: it carries `pass: None` and never
                            // reaches here, and if a producer ever sets one it must still not
                            // be mistaken for the observation a decision was based on.
                            SnapshotPurpose::Standalone
                            | SnapshotPurpose::SegmentBaseline => {}
                        }
                    }
                }
                Event::ObserveFailed(e) => {
                    if let Some(num) = e.pass {
                        passes
                            .entry(num)
                            .or_insert_with(|| Pass { number: num, ..Pass::default() })
                            .observe_failed = true;
                    }
                }
                Event::DriftDetected(e) => {
                    if let Some(num) = e.pass {
                        let p = passes
                            .entry(num)
                            .or_insert_with(|| Pass { number: num, ..Pass::default() });
                        match e.purpose {
                            SnapshotPurpose::PassStart => p.start_drift.clone_from(&e.drift),
                            SnapshotPurpose::PassResidual => {
                                p.residual_drift.clone_from(&e.drift);
                                p.residual_drift_reported = true;
                            }
                            SnapshotPurpose::Standalone
                            | SnapshotPurpose::SegmentBaseline => {}
                        }
                    }
                }
                Event::DecisionComputed(e) => {
                    let p = passes
                        .entry(e.pass)
                        .or_insert_with(|| Pass { number: e.pass, ..Pass::default() });
                    p.decision = Some(e.decision_id);
                    p.decision_at = Some(i);
                    p.generation = e.desired_generation;
                    p.actions.clone_from(&e.actions);
                    decision_pass.insert(e.decision_id, e.pass);
                }
                Event::ActionPlanned(e) => {
                    planned.insert(e.action_id, e.clone());
                    if let Some(num) = decision_pass.get(&e.decision_id) {
                        action_pass.insert(e.action_id, *num as usize);
                    }
                }
                Event::ActionCompleted(e) => {
                    if let Some(num) = action_pass.get(&e.action_id) {
                        if let Some(p) = passes.get_mut(&(*num as u64)) {
                            p.completed.push(e.action_id);
                            p.last_action_end = Some(i);
                        }
                    }
                }
                Event::ActionFailed(e) => {
                    if let Some(num) = action_pass.get(&e.action_id) {
                        if let Some(p) = passes.get_mut(&(*num as u64)) {
                            p.last_action_end = Some(i);
                        }
                    }
                }
                Event::ActionSkipped(e) => {
                    if let Some(num) = action_pass.get(&e.action_id) {
                        if let Some(p) = passes.get_mut(&(*num as u64)) {
                            p.last_action_end = Some(i);
                        }
                    }
                }
                Event::FlowInjected(e) => {
                    flow_index.insert(e.flow_id, flows.len());
                    flows.push(Flow {
                        id: e.flow_id,
                        injected: e.clone(),
                        injected_at: i,
                        decision: None,
                        observations: Vec::new(),
                        drops: Vec::new(),
                        timed_out_at: None,
                    });
                }
                Event::FlowDecision(e) => {
                    if let Some(idx) = flow_index.get(&e.flow_id) {
                        flows[*idx].decision = Some(e.decision.clone());
                    }
                }
                Event::PacketObserved(e) => {
                    if let Some(idx) = e.flow_id.and_then(|f| flow_index.get(&f)) {
                        flows[*idx].observations.push((i, e.clone()));
                    }
                }
                Event::DropObserved(e) => {
                    if let Some(idx) = flow_index.get(&e.flow_id) {
                        flows[*idx].drops.push((i, e.clone()));
                    }
                }
                Event::FlowTimedOut(e) => {
                    if let Some(idx) = flow_index.get(&e.flow_id) {
                        flows[*idx].timed_out_at = Some(i);
                    }
                }
                Event::RunFinished(e) => {
                    // Recorded, never adopted. A producer that simply says "converged" must not
                    // be able to overwrite what its own phase events published.
                    claimed_converged_at_end = Some(e.converged_at_end);
                }
                _ => {}
            }

            generation[i] = current_gen;
            plan_gen[i] = current_plan;
            phase[i] = current_phase;
            active_faults[i] = faults.keys().copied().collect();
            fault_cover[i] = faults.values().flatten().copied().collect();
        }

        let mut passes: Vec<Pass> = passes.into_values().collect();
        passes.sort_by_key(|p| p.number);

        Timeline {
            generation,
            plan_gen,
            phase,
            fault_cover,
            active_faults,
            passes,
            action_pass,
            planned,
            flows,
            flow_index,
            generation_changes,
            converged_at_end,
            claimed_converged_at_end,
            any_phase_published,
            last_published,
            desired_generation_at_end: current_gen,
        }
    }

    /// The pass whose status was published last.
    pub fn last_pass(&self) -> Option<&Pass> {
        self.passes.iter().filter(|p| p.phase_at.is_some()).max_by_key(|p| p.phase_at)
    }

    /// The desired generation in force at a stream position.
    pub fn generation_at(&self, index: usize) -> u64 {
        self.generation.get(index).copied().unwrap_or(0)
    }

    /// The plan that was in force at a stream position.
    pub fn plan_at<'a>(&self, run: &'a LoadedRun, index: usize) -> Option<&'a PlanRecord> {
        let gen = self.plan_gen.get(index).copied().unwrap_or(0);
        run.plans.get(&gen).or_else(|| run.plans.values().next_back())
    }

    /// The controller phase last published at or before a position.
    pub fn phase_at(&self, index: usize) -> Option<Phase> {
        self.phase.get(index).copied().flatten()
    }

    /// Whether a declared fault could account for a change in a subsystem at this position.
    pub fn fault_covers(&self, index: usize, actor: ActorKind) -> bool {
        self.fault_cover.get(index).is_some_and(|s| s.contains(&actor))
    }

    /// Whether any fault was in effect at this position.
    pub fn any_fault_active(&self, index: usize) -> bool {
        self.active_faults.get(index).is_some_and(|s| !s.is_empty())
    }

    pub fn pass(&self, number: u64) -> Option<&Pass> {
        self.passes.iter().find(|p| p.number == number)
    }

    /// The pass an action belonged to.
    pub fn pass_of_action(&self, id: ActionId) -> Option<&Pass> {
        self.action_pass.get(&id).and_then(|n| self.pass(*n as u64))
    }

    pub fn flow(&self, id: FlowId) -> Option<&Flow> {
        self.flow_index.get(&id).map(|i| &self.flows[*i])
    }

    /// Whether the desired generation changed between two stream positions.
    ///
    /// The escape hatch for "this action's target no longer matters": a newer policy arrived,
    /// so the old drift is not evidence the action failed.
    pub fn generation_changed_between(&self, from: usize, to: usize) -> bool {
        self.generation_changes.iter().any(|(i, _, _)| *i > from && *i <= to)
    }
}
