//! What happened, in enough detail to act on without opening the bundle.
//!
//! A record is written for *every* step, not only the failing one, so the output is a narrative
//! rather than a post-mortem. Half of it is available before the bundle is read, which matters
//! precisely when the bundle turns out to be unreadable.

use std::fmt;

use vpngw_evidence::dataplane::{AuthorizedEgress, FlowExpectation, TargetClass};
use vpngw_evidence::ids::FlowId;
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::report::Outcome;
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

/// One evidence segment, graded on its own merits.
#[derive(Debug, Clone)]
pub struct SegmentVerdict {
    pub path: std::path::PathBuf,
    pub segment: u32,
    pub outcome: Outcome,
    pub violated: Vec<InvariantId>,
    pub inconclusive: Vec<InvariantId>,
    pub converged_proven: bool,
    pub unmet: Vec<String>,
    pub human: String,
}

/// The result of running a scenario: every segment, and every step.
#[derive(Debug, Clone)]
pub struct ScenarioOutcome {
    pub scenario: &'static str,
    pub backend: &'static str,
    pub segments: Vec<SegmentVerdict>,
    pub steps: Vec<StepRecord>,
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
