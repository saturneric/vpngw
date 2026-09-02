//! What a verification run concluded, for machines and for people.
//!
//! # Four outcomes, not two
//!
//! A pass/fail verdict cannot express the two things that most often go wrong with evidence,
//! so there are four:
//!
//! * [`Outcome::Pass`] — every required invariant held, on evidence sufficient to judge them.
//! * [`Outcome::Fail`] — something was observed that must never happen.
//! * [`Outcome::Inconclusive`] — the evidence is sound but does not settle the question. A flow
//!   that was supposed to be dropped and simply never arrived is the archetype: consistent with
//!   the kill-switch working, and equally consistent with a broken listener. Calling that a pass
//!   would be the single easiest way for this whole system to lie to its owner.
//! * [`Outcome::InvalidEvidence`] — the bundle is not a usable record, so there is nothing to
//!   judge. Never a pass, and never a fail either: a fail is a finding about the system, and
//!   this is a finding about the file.
//!
//! Architecture-category violations are reported but never change the outcome. Minimal
//! reconciliation is a design preference; a legitimate change of strategy must not invalidate
//! every stored bundle.
//!
//! # A verdict is not an operational status
//!
//! [`Outcome::Pass`] means *the available evidence proves that every applicable invariant held*.
//! It never means the daemon reached the state it was aiming for. The two come apart exactly
//! where it matters most: a run whose firewall installation failed, which then skipped every
//! later action, never created `wg0` and never forwarded a packet, is an honest `Pass` — it
//! failed safely, and the evidence proves it. Reporting that as bare success would invert its
//! meaning.
//!
//! So the operational result travels *beside* the verdict, never inside it. [`RunSummary`]
//! carries the controller's last published phase, both generations, whether convergence was
//! actually proven at the end, and how much of the system the evidence covers; every rendering
//! of a report prints all of it. Callers that want an exit code to answer the operational
//! question ask for it explicitly, through [`Requirements`] and [`VerificationReport::gated`].

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::dataplane::FlowExpectation;
use crate::ids::{ActionId, DecisionId, DriftId, FlowId, RunId, ScenarioId, Seed, SnapshotId};
use crate::invariant::{InvariantCategory, InvariantId};
use crate::schema::{EvidenceSource, Phase};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    Fail,
    Inconclusive,
    InvalidEvidence,
}

impl Outcome {
    /// Process exit code: 0 pass, 1 fail, 2 unusable evidence, 3 undecided.
    pub fn exit_code(self) -> u8 {
        match self {
            Outcome::Pass => 0,
            Outcome::Fail => 1,
            Outcome::InvalidEvidence => 2,
            Outcome::Inconclusive => 3,
        }
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Outcome::Pass => "PASS",
            Outcome::Fail => "FAIL",
            Outcome::Inconclusive => "INCONCLUSIVE",
            Outcome::InvalidEvidence => "INVALID EVIDENCE",
        };
        f.write_str(s)
    }
}

/// How an invariant fared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Holds,
    Violated,
    /// Checked, but the evidence could not settle at least one case.
    Inconclusive,
    /// Nothing in this run exercised it.
    NotApplicable,
}

/// One invariant's result, with how much evidence stood behind it.
///
/// Coverage matters as much as the verdict: an invariant that held over zero cases has not been
/// tested, and a report that presented that as a pass would be misleading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evaluation {
    pub invariant: InvariantId,
    pub category: InvariantCategory,
    pub status: Status,
    /// How many cases were examined.
    pub checked: u64,
    /// Of those, how many the evidence could not settle.
    pub inconclusive: u64,
}

/// The chain that led to a violation, so a failure can be traced without rerunning anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalChain {
    pub snapshot_before: Option<SnapshotId>,
    pub decision: Option<DecisionId>,
    pub actions: Vec<ActionId>,
    pub snapshot_after: Option<SnapshotId>,
    pub drift: Vec<DriftId>,
}

impl CausalChain {
    pub fn is_empty(&self) -> bool {
        self.snapshot_before.is_none()
            && self.decision.is_none()
            && self.actions.is_empty()
            && self.snapshot_after.is_none()
            && self.drift.is_empty()
    }
}

/// One thing that must never have happened, and did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Violation {
    pub invariant: InvariantId,
    /// Where in the stream it was observed.
    pub seq: u64,
    /// For a violation that spans an interval — an unsafe window that was later repaired.
    pub seq_end: Option<u64>,
    pub message: String,
    pub chain: CausalChain,
    pub flow: Option<FlowId>,
    pub phase: Option<Phase>,
}

/// Whether a scenario's availability expectation was met.
///
/// Kept apart from invariants on purpose. "This flow should have been delivered and was not" is
/// an availability problem; folding it into a routing-leak invariant would make leak reports
/// untrustworthy, which is the one thing they cannot afford to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectationResult {
    Met,
    Unmet,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowExpectationReport {
    pub flow: FlowId,
    pub expected: FlowExpectation,
    pub result: ExpectationResult,
    pub detail: String,
}

/// Counts a reader can check the narrative against.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Statistics {
    pub events: u64,
    pub passes: u64,
    pub decisions: u64,
    pub actions: u64,
    pub failed_actions: u64,
    pub skipped_actions: u64,
    pub kernel_writes: u64,
    pub drift_episodes: u64,
    pub flows_injected: u64,
    pub flows_proved_forwarded: u64,
    pub flows_proved_dropped: u64,
    pub flows_not_observed: u64,
    pub converged_at_end: bool,
}

/// How much of the system the evidence can speak for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    /// No packet was observed. Every safety conclusion is about the controller's reasoning.
    #[default]
    ControlPlaneOnly,
    /// At least one flow was judged, so the run says something about where packets went.
    DataPlane,
}

impl std::fmt::Display for Coverage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Coverage::ControlPlaneOnly => "control plane only (no packet observed)",
            Coverage::DataPlane => "data plane (packets observed)",
        };
        f.write_str(s)
    }
}

/// What the run did, as distinct from what the verifier concluded about it.
///
/// Every field here is derived from the stream. In particular `converged_proven_at_end` is not
/// `RunFinished.converged_at_end` — that flag is supplied by the producer, and a producer
/// asserting its own success is the one thing a verification report must not repeat.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunSummary {
    /// The last phase the controller published; `None` if it never published one.
    pub controller_phase_at_end: Option<Phase>,
    /// The generation the run was working towards.
    pub desired_generation: u64,
    /// The generation the kernel was last shown to match.
    pub observed_generation: u64,
    /// Whether the run ended having *proved* it converged: the last published phase says so, an
    /// observation after acting backs it, and `INV-GENERATION` found nothing wrong.
    pub converged_proven_at_end: bool,
    pub coverage: Coverage,
}

/// What a caller demands of a run before it will treat the verdict as a green light.
///
/// Kept out of the verdict itself. "Did every invariant hold?" and "is this the evidence I
/// asked for, from a system that got where it was going?" are different questions, and folding
/// the second into the first is how a gate ends up measuring the wrong thing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Requirements {
    /// Reject a pass drawn from anything but a real kernel.
    pub real_kernel: bool,
    /// Reject a pass that never observed a packet.
    pub data_plane: bool,
    /// Reject an undecided run.
    pub strict: bool,
    /// Reject a run that did not prove it converged.
    pub converged: bool,
}

/// The verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationReport {
    pub outcome: Outcome,
    pub run_id: RunId,
    pub scenario_id: ScenarioId,
    pub seed: Seed,
    /// What produced the evidence. A pass from a fake kernel says the controller reasoned
    /// correctly; it says nothing about any packet.
    pub source: EvidenceSource,
    pub invariants: Vec<Evaluation>,
    pub violations: Vec<Violation>,
    pub expectations: Vec<FlowExpectationReport>,
    pub statistics: Statistics,
    /// What the run itself did, kept beside the verdict rather than inside it.
    ///
    /// `#[serde(default)]` so a `verdict.json` written before this existed still deserialises.
    #[serde(default)]
    pub summary: RunSummary,
    /// Set only when the bundle could not be read at all.
    pub invalid_reason: Option<String>,
}

impl VerificationReport {
    /// A report for a bundle that is not usable evidence.
    pub fn invalid(reason: String) -> VerificationReport {
        VerificationReport {
            outcome: Outcome::InvalidEvidence,
            run_id: RunId(String::new()),
            scenario_id: ScenarioId::new(""),
            seed: Seed(0),
            source: EvidenceSource::Synthetic { builder: String::from("unreadable") },
            invariants: Vec::new(),
            violations: Vec::new(),
            expectations: Vec::new(),
            statistics: Statistics::default(),
            summary: RunSummary::default(),
            invalid_reason: Some(reason),
        }
    }

    /// Whether an invariant was violated.
    pub fn violated(&self, id: InvariantId) -> bool {
        self.violations.iter().any(|v| v.invariant == id)
    }

    /// Every invariant with a violation, in report order.
    pub fn violated_invariants(&self) -> Vec<InvariantId> {
        let mut out: Vec<InvariantId> = Vec::new();
        for v in &self.violations {
            if !out.contains(&v.invariant) {
                out.push(v.invariant);
            }
        }
        out
    }

    /// Every invariant the evidence could not settle.
    pub fn inconclusive_invariants(&self) -> Vec<InvariantId> {
        self.invariants
            .iter()
            .filter(|e| e.status == Status::Inconclusive)
            .map(|e| e.invariant)
            .collect()
    }

    /// The outcome a caller with extra demands should act on.
    ///
    /// Never mutates the report: the verdict about the invariants stays what it was, and this
    /// answers the separate question of whether the run also satisfies what was asked of it.
    /// Each unmet requirement is reported as a `Fail`, because "you did not get the evidence you
    /// required" is a failure of the gate, not an undecidable question about the system.
    pub fn gated(&self, req: &Requirements) -> Outcome {
        let mut outcome = self.outcome;
        if req.real_kernel && outcome == Outcome::Pass && !self.source.is_real() {
            outcome = Outcome::Fail;
        }
        if req.data_plane
            && outcome == Outcome::Pass
            && self.summary.coverage != Coverage::DataPlane
        {
            outcome = Outcome::Fail;
        }
        if req.converged && outcome == Outcome::Pass && !self.summary.converged_proven_at_end {
            outcome = Outcome::Fail;
        }
        if req.strict && outcome == Outcome::Inconclusive {
            outcome = Outcome::Fail;
        }
        outcome
    }

    /// Why a set of requirements was not met, in the order they were checked.
    pub fn unmet(&self, req: &Requirements) -> Vec<String> {
        let mut out = Vec::new();
        if req.real_kernel && self.outcome == Outcome::Pass && !self.source.is_real() {
            out.push(format!(
                "--require-real: this run's evidence is {}, which cannot speak for packet \
                 behaviour",
                self.source
            ));
        }
        if req.data_plane
            && self.outcome == Outcome::Pass
            && self.summary.coverage != Coverage::DataPlane
        {
            out.push(
                "--require-data-plane: no packet was observed, so nothing here is about where \
                 traffic went"
                    .into(),
            );
        }
        if req.converged && self.outcome == Outcome::Pass && !self.summary.converged_proven_at_end
        {
            out.push(
                "--require-converged: the evidence is sound, but it does not show the daemon \
                 reaching its desired state"
                    .into(),
            );
        }
        if req.strict && self.outcome == Outcome::Inconclusive {
            out.push("--strict: an undecided run is not a pass".into());
        }
        out
    }

    /// The block that must accompany every rendering of a verdict.
    ///
    /// Six lines, always, in this order. A `Pass` shown on its own reads as "the daemon
    /// succeeded", which it does not mean; printing the operational result beside it is what
    /// keeps the two from being confused by whoever reads the log a month later.
    pub fn summary_block(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "Verification:       {}", self.outcome);
        let _ = writeln!(
            s,
            "Controller phase:   {}",
            match self.summary.controller_phase_at_end {
                Some(p) => p.to_string().to_uppercase(),
                None => "NONE PUBLISHED".to_string(),
            }
        );
        let _ = writeln!(
            s,
            "Generation:         desired {}, observed {}",
            self.summary.desired_generation, self.summary.observed_generation
        );
        let _ = writeln!(
            s,
            "Converged at end:   {}",
            if self.summary.converged_proven_at_end { "yes (proven)" } else { "no" }
        );
        let _ = writeln!(s, "Coverage:           {}", self.summary.coverage);
        let _ = writeln!(s, "Evidence source:    {}", self.source);
        s
    }

    /// A concise human summary.
    pub fn human(&self) -> String {
        let mut s = String::new();
        if let Some(reason) = &self.invalid_reason {
            let _ = writeln!(s, "{}", self.summary_block());
            let _ = writeln!(s, "{reason}");
            return s;
        }

        let _ = writeln!(s, "Run:      {}", self.run_id);
        let _ = writeln!(s, "Scenario: {}", self.scenario_id);
        let _ = writeln!(s, "Seed:     {}", self.seed);
        let _ = writeln!(s, "Evidence: {}", self.source);
        let st = &self.statistics;
        let _ = writeln!(s);
        let _ = writeln!(s, "Flows injected:        {}", st.flows_injected);
        let _ = writeln!(s, "  proved forwarded:    {}", st.flows_proved_forwarded);
        let _ = writeln!(s, "  proved dropped:      {}", st.flows_proved_dropped);
        let _ = writeln!(s, "  not observed:        {}", st.flows_not_observed);
        let _ = writeln!(s);
        let _ = writeln!(s, "Passes:                {}", st.passes);
        let _ = writeln!(s, "Decisions:             {}", st.decisions);
        let _ = writeln!(s, "Actions:               {}", st.actions);
        let _ = writeln!(s, "  failed:              {}", st.failed_actions);
        let _ = writeln!(s, "  skipped:             {}", st.skipped_actions);
        let _ = writeln!(s, "Kernel writes:         {}", st.kernel_writes);
        let _ = writeln!(s, "Drift episodes:        {}", st.drift_episodes);
        let _ = writeln!(s, "Converged at end:      {}", if st.converged_at_end { "yes" } else { "no" });

        let _ = writeln!(s, "\nInvariants:");
        for e in &self.invariants {
            let mark = match e.status {
                Status::Holds => "ok",
                Status::Violated => "FAIL",
                Status::Inconclusive => "??",
                Status::NotApplicable => "-",
            };
            let coverage = match e.status {
                Status::NotApplicable => String::from("not exercised"),
                _ if e.inconclusive > 0 => {
                    format!("{} checked, {} undecided", e.checked, e.inconclusive)
                }
                _ => format!("{} checked", e.checked),
            };
            let _ = writeln!(s, "  {mark:>4}  {:<34} {coverage}", e.invariant.as_str());
        }

        if !self.expectations.is_empty() {
            let unmet: Vec<_> =
                self.expectations.iter().filter(|e| e.result != ExpectationResult::Met).collect();
            if !unmet.is_empty() {
                let _ = writeln!(s, "\nUnmet scenario expectations (availability, not safety):");
                for e in unmet {
                    let _ = writeln!(
                        s,
                        "  {} expected {:?}: {:?} — {}",
                        e.flow, e.expected, e.result, e.detail
                    );
                }
            }
        }

        if !self.violations.is_empty() {
            let _ = writeln!(s, "\nViolations:");
            for v in &self.violations {
                let _ = writeln!(s, "\n{}", v.invariant.as_str());
                let span = match v.seq_end {
                    Some(end) if end != v.seq => format!("seq {}..{}", v.seq, end),
                    _ => format!("seq {}", v.seq),
                };
                let _ = writeln!(s, "  {span}");
                if let Some(f) = v.flow {
                    let _ = writeln!(s, "  flow {f}");
                }
                if let Some(p) = v.phase {
                    let _ = writeln!(s, "  controller phase: {p}");
                }
                let _ = writeln!(s, "  {}", v.message);
                if !v.chain.is_empty() {
                    let mut parts: Vec<String> = Vec::new();
                    if let Some(x) = v.chain.snapshot_before {
                        parts.push(x.to_string());
                    }
                    if let Some(x) = v.chain.decision {
                        parts.push(x.to_string());
                    }
                    if !v.chain.actions.is_empty() {
                        parts.push(
                            v.chain
                                .actions
                                .iter()
                                .map(|a| a.to_string())
                                .collect::<Vec<_>>()
                                .join(", "),
                        );
                    }
                    if let Some(x) = v.chain.snapshot_after {
                        parts.push(x.to_string());
                    }
                    if !parts.is_empty() {
                        let _ = writeln!(s, "  causal chain: {}", parts.join(" -> "));
                    }
                }
            }
        }

        let _ = writeln!(s);
        s.push_str(&self.summary_block());
        s
    }
}

/// Accumulates results while the invariants run.
#[derive(Debug, Default)]
pub struct Findings {
    pub violations: Vec<Violation>,
    counts: BTreeMap<InvariantId, (u64, u64)>,
    exercised: BTreeMap<InvariantId, bool>,
}

impl Findings {
    /// Note that an invariant was examined once more.
    pub fn checked(&mut self, id: InvariantId) {
        let entry = self.counts.entry(id).or_insert((0, 0));
        entry.0 += 1;
        self.exercised.insert(id, true);
    }

    /// Note a case the evidence could not settle.
    pub fn undecided(&mut self, id: InvariantId) {
        let entry = self.counts.entry(id).or_insert((0, 0));
        entry.1 += 1;
        self.exercised.insert(id, true);
    }

    pub fn violate(&mut self, v: Violation) {
        self.exercised.insert(v.invariant, true);
        self.violations.push(v);
    }

    /// Render one evaluation per known invariant, in the canonical order.
    pub fn evaluations(&self) -> Vec<Evaluation> {
        InvariantId::ALL
            .iter()
            .map(|id| {
                let (checked, inconclusive) = self.counts.get(id).copied().unwrap_or((0, 0));
                let violated = self.violations.iter().any(|v| v.invariant == *id);
                let status = if violated {
                    Status::Violated
                } else if inconclusive > 0 {
                    Status::Inconclusive
                } else if self.exercised.get(id).copied().unwrap_or(false) {
                    Status::Holds
                } else {
                    Status::NotApplicable
                };
                Evaluation {
                    invariant: *id,
                    category: id.category(),
                    status,
                    checked,
                    inconclusive,
                }
            })
            .collect()
    }
}
