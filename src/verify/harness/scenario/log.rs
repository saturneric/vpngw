//! What happened, in enough detail to act on without opening the bundle.
//!
//! A record is written for *every* step, not only the failing one, so the output is a narrative
//! rather than a post-mortem. Half of it is available before the bundle is read, which matters
//! precisely when the bundle turns out to be unreadable.

use std::fmt;

use std::collections::BTreeMap;

use vpngw_evidence::dataplane::{AuthorizedEgress, FlowExpectation, ObserverKind, TargetClass};
use vpngw_evidence::ids::FlowId;
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::report::{Coverage, ExpectationResult, Outcome};
use vpngw_evidence::schema::Phase;

/// What a probe was authorized to do, and what actually happened to it.
///
/// Target and attachment are kept apart on purpose. `wgvpn0` is never a policy identity, and
/// `Direct` never implies the uplink — collapsing the two is how a correct LAN delivery gets
/// reported as a leak.
#[derive(Debug, Clone)]
pub struct ProbeRecord {
    pub label: &'static str,
    pub flow: FlowId,
    pub dst: std::net::IpAddr,
    /// What policy authorized: `Direct`, `Managed("airvpn")`, …
    pub authorized_target: Option<TargetClass>,
    pub authorized: AuthorizedEgress,
    /// Which policy identity it was actually seen answering to.
    pub observed_class: Option<TargetClass>,
    /// The concrete link. Diagnostics only, never a verdict.
    pub observed_attachment: Option<String>,
    pub expect: FlowExpectation,
    /// Whether the expectation was met, as far as this record can tell.
    pub met: Option<bool>,
}

impl fmt::Display for ProbeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let auth = self
            .authorized_target
            .as_ref()
            .map(|t| t.to_string())
            .unwrap_or_else(|| self.authorized.to_string());
        let seen = match (&self.observed_class, &self.observed_attachment) {
            (Some(c), Some(a)) => format!("{c}/{a}"),
            (Some(c), None) => c.to_string(),
            _ => "not observed".into(),
        };
        let verdict = match self.met {
            Some(true) => "MET",
            Some(false) => "UNMET",
            None => "-",
        };
        write!(f, "auth {auth} -> {seen}   {verdict}")
    }
}

/// One step, and everything known about the moment it ran.
#[derive(Debug, Clone)]
pub struct StepRecord {
    pub index: usize,
    pub step: String,
    pub why: Option<&'static str>,
    pub segment: u32,
    pub before_seq: Option<u64>,
    pub after_seq: Option<u64>,
    pub desired_generation: u64,
    pub observed_generation: u64,
    pub phase: Option<Phase>,
    pub residual_drift: Vec<String>,
    pub last_action: Option<String>,
    /// Whether the fault this step depends on was independently confirmed still present.
    pub precondition: Option<String>,
    pub probe: Option<ProbeRecord>,
    /// How many flows this step created.
    pub flows: usize,
    /// The ledger's summary at the moment an assertion was evaluated.
    ///
    /// Recorded on the assertion's own step rather than only at the end, so a narrative shows
    /// what the counters were *when the claim was made*. A summary printed only after everything
    /// finished cannot distinguish "the burst leaked" from "the clean-up afterwards did".
    pub flow_summary: Option<crate::verify::harness::flows::FlowSummary>,
    pub faults_active: Vec<String>,
    pub error: Option<String>,
}

impl fmt::Display for StepRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "  {:>3}  {:<30} gen {}/{}",
            self.index, self.step, self.observed_generation, self.desired_generation
        )?;
        if let Some(p) = self.phase {
            write!(f, " {p:?}")?;
        }
        if let Some(probe) = &self.probe {
            write!(f, "   {probe}")?;
        }
        if self.flows > 0 {
            write!(f, "   flows +{}", self.flows)?;
        }
        if let Some(s) = &self.flow_summary {
            write!(f, "   {}", s.human())?;
        }
        if let Some(pre) = &self.precondition {
            write!(f, "   precondition: {pre}")?;
        }
        if let Some(why) = self.why {
            write!(f, "   why: {why}")?;
        }
        if let Some(e) = &self.error {
            write!(f, "\n       error: {e}")?;
        }
        if !self.faults_active.is_empty() {
            write!(f, "\n       faults active: {}", self.faults_active.join(", "))?;
        }
        if let Some(a) = &self.last_action {
            write!(f, "\n       last action: {a}")?;
        }
        Ok(())
    }
}

/// What the *graded bundle* concluded about one flow.
///
/// Built from the sealed evidence rather than from the harness's own bookkeeping, and that
/// direction is the point: the harness may not decide where its own packet was seen. The
/// scenario asked a question, the kernel answered it, the verifier graded the answer, and this
/// is that grade coming back so a step record can print it.
#[derive(Debug, Clone)]
pub struct FlowOutcome {
    /// The verifier's verdict on the scenario's expectation for this flow.
    pub result: ExpectationResult,
    /// Where it was actually seen, if it was seen at all.
    pub observed: Option<ObserverKind>,
    pub detail: String,
}

/// Read each flow's grade out of a sealed bundle.
///
/// The expectation verdict comes from the verifier's own report; where the packet was seen comes
/// from the events, because the report does not carry it. Both are read back from the *sealed*
/// bundle rather than remembered as the run went along — a value the harness kept in memory
/// would agree with the harness by construction, which is the self-corroboration this whole
/// design exists to avoid.
pub fn grade_flows(
    dir: &std::path::Path,
    report: &vpngw_evidence::report::VerificationReport,
) -> BTreeMap<FlowId, FlowOutcome> {
    use vpngw_evidence::schema::Event;

    let mut observed: BTreeMap<FlowId, ObserverKind> = BTreeMap::new();
    if let Ok(run) = vpngw_evidence::reader::LoadedRun::load(dir) {
        for e in &run.events {
            // The *first* sighting of a flow, not the last: a flow seen on two paths is a
            // finding in its own right, and letting a later observation overwrite an earlier one
            // would quietly hide the first half of it.
            // `flow_id` is optional: a counter-derived observation need not belong to any one
            // flow. One that names no flow says something about the gateway and nothing about
            // this probe, so it is skipped rather than attributed to whichever flow was nearest.
            if let Event::PacketObserved(p) = &e.event {
                if let Some(id) = p.flow_id {
                    observed.entry(id).or_insert_with(|| p.observation.observer.clone());
                }
            }
        }
    }

    report
        .expectations
        .iter()
        .map(|e| {
            (
                e.flow,
                FlowOutcome {
                    result: e.result,
                    observed: observed.get(&e.flow).cloned(),
                    detail: e.detail.clone(),
                },
            )
        })
        .collect()
}

/// One evidence segment, graded on its own merits.
#[derive(Debug, Clone)]
pub struct SegmentVerdict {
    pub path: std::path::PathBuf,
    pub segment: u32,
    pub outcome: Outcome,
    pub violated: Vec<InvariantId>,
    pub inconclusive: Vec<InvariantId>,
    pub converged_proven: bool,
    /// Whether this segment's evidence saw a packet at all, and what it made of the ones it did.
    ///
    /// Carried beside the verdict because the two answer different questions: a scenario that
    /// probes can `Pass` having observed nothing (every flow undecided is `Inconclusive`, but a
    /// scenario with no `Dropped` expectation would simply be silent), and a tier that prints
    /// only the verdict cannot tell that from one that proved its property. This is what makes
    /// "did it actually exercise the data plane?" readable without opening the bundle.
    pub coverage: Coverage,
    pub flows_injected: u64,
    pub flows_proved_forwarded: u64,
    pub flows_proved_dropped: u64,
    pub flows_not_observed: u64,
    pub unmet: Vec<String>,
    /// Per-flow grades, so a step record can say what became of the packet it sent.
    pub flows: BTreeMap<FlowId, FlowOutcome>,
    pub human: String,
}

/// The result of running a scenario: every segment, and every step.
#[derive(Debug, Clone)]
pub struct ScenarioOutcome {
    pub scenario: &'static str,
    pub backend: &'static str,
    pub segments: Vec<SegmentVerdict>,
    pub steps: Vec<StepRecord>,
    /// Every flow the scenario created, and what became of each.
    ///
    /// Beside the segments rather than inside them: a segment is graded by the verifier from
    /// sealed evidence, and this is the harness's own account of the same packets. Keeping them
    /// apart is what lets them disagree — and a disagreement between the two is a finding, not
    /// a bug to be reconciled away.
    pub ledger: crate::verify::harness::flows::FlowLedger,
}

impl ScenarioOutcome {
    /// Any failing segment fails the scenario.
    ///
    /// This is what makes "a leak repaired later is still a failure" hold *across* a controller
    /// restart: the segment that leaked keeps its verdict even though the next one is clean.
    pub fn outcome(&self) -> Outcome {
        if self.segments.iter().any(|s| s.outcome == Outcome::Fail) {
            return Outcome::Fail;
        }
        if self.segments.iter().any(|s| s.outcome == Outcome::Inconclusive) {
            return Outcome::Inconclusive;
        }
        Outcome::Pass
    }

    /// Convergence is a property of the *last* segment; earlier ones ended by rotating.
    pub fn converged_proven_at_end(&self) -> bool {
        self.segments.last().map(|s| s.converged_proven).unwrap_or(false)
    }

    /// What the data plane contributed, summed over every segment.
    ///
    /// `(injected, proved forwarded, proved dropped, not observed)`. A drop is only ever counted
    /// from positive evidence — counters straddling the forward hook — so `proved dropped` is the
    /// number that distinguishes a scenario that demonstrated the kill-switch from one that
    /// merely never saw the packet.
    pub fn flows(&self) -> (u64, u64, u64, u64) {
        self.segments.iter().fold((0, 0, 0, 0), |a, s| {
            (
                a.0 + s.flows_injected,
                a.1 + s.flows_proved_forwarded,
                a.2 + s.flows_proved_dropped,
                a.3 + s.flows_not_observed,
            )
        })
    }

    /// Whether any segment's evidence can speak for the data plane.
    pub fn saw_packets(&self) -> bool {
        self.segments.iter().any(|s| s.coverage == Coverage::DataPlane)
    }

    /// Fill each probe record in from the graded bundle.
    ///
    /// Called once, after every segment is sealed. Until this existed `observed_class`,
    /// `observed_attachment` and `met` were declared and permanently `None` — so a failure
    /// narrative showed what each probe was *authorized* to do and nothing about what happened,
    /// and a scenario assertion phrased in terms of `met` could only ever be vacuous.
    pub fn attach_flow_outcomes(&mut self) {
        let mut all: BTreeMap<FlowId, &FlowOutcome> = BTreeMap::new();
        for seg in &self.segments {
            for (id, o) in &seg.flows {
                all.insert(*id, o);
            }
        }
        for step in &mut self.steps {
            let Some(probe) = step.probe.as_mut() else { continue };
            let Some(outcome) = all.get(&probe.flow) else { continue };
            probe.observed_class = outcome.observed.as_ref().map(|o| o.target_class());
            probe.observed_attachment = outcome.observed.as_ref().and_then(|o| match o {
                // The attachment, where the observer names one. `Upstream` names a policy
                // identity rather than a link, so the interface comes from the topology and not
                // from here — reporting the target's name as its attachment would collapse
                // exactly the distinction this field exists to keep.
                ObserverKind::DirectSystem { link } => Some(link.clone()),
                _ => o.attachment().map(str::to_string),
            });
            probe.met = match outcome.result {
                ExpectationResult::Met => Some(true),
                ExpectationResult::Unmet => Some(false),
                // Undecided is not "no": a flow nobody saw leaves the question open, and
                // collapsing that to `false` would turn an honest gap into a false accusation.
                ExpectationResult::Inconclusive => None,
            };
        }
    }

    /// The record of the probe a scenario labelled `label`.
    ///
    /// Scenario assertions name probes rather than indexing steps: a step index moves whenever
    /// somebody inserts a `Tick`, and an assertion that silently started checking a different
    /// packet is worse than one that fails.
    pub fn probe(&self, label: &str) -> Option<&ProbeRecord> {
        self.steps.iter().filter_map(|s| s.probe.as_ref()).find(|p| p.label == label)
    }

    pub fn violated(&self, id: InvariantId) -> bool {
        self.segments.iter().any(|s| s.violated.contains(&id))
    }

    pub fn inconclusive(&self, id: InvariantId) -> bool {
        self.segments.iter().any(|s| s.inconclusive.contains(&id))
    }

    /// The full narrative, for a failure message.
    pub fn human(&self) -> String {
        let mut s = format!(
            "scenario {} [{}] {:?}\n  steps\n",
            self.scenario,
            self.backend,
            self.outcome()
        );
        for r in &self.steps {
            s.push_str(&format!("{r}\n"));
        }
        for seg in &self.segments {
            s.push_str(&format!(
                "  segment {}  {}   {:?}\n    violated: {}   inconclusive: {}\n",
                seg.segment,
                seg.path.display(),
                seg.outcome,
                render(&seg.violated),
                render(&seg.inconclusive),
            ));
            for u in &seg.unmet {
                s.push_str(&format!("    unmet: {u}\n"));
            }
            s.push_str(&format!(
                "  verify by hand:\n    cargo run --bin vpngw-test -- verify {} --strict\n",
                seg.path.display()
            ));
        }
        if !self.ledger.is_empty() {
            s.push_str("  flows\n");
            for line in self.ledger.human().lines() {
                s.push_str(&format!("    {line}\n"));
            }
        }
        s
    }
}

fn render(ids: &[InvariantId]) -> String {
    if ids.is_empty() {
        "-".into()
    } else {
        ids.iter().map(|i| i.as_str()).collect::<Vec<_>>().join(", ")
    }
}
