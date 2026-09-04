//! Running a scenario, and refusing to let it pass for the wrong reason.
//!
//! Three rules do most of the work here:
//!
//! 1. **Applicability is settled before anything runs.** Every step is checked against the
//!    backend up front. A scenario that claims a backend it cannot run on is a bug and panics;
//!    one that does not claim it is never started. There is no code path that abandons a
//!    half-run scenario, so a skip can never be mistaken for a pass.
//! 2. **Availability is recomputed, never accumulated.** What a fault knocks out is derived from
//!    the *currently active* faults before every probe, so recovering a fault restores
//!    authorization at exactly the right step.
//! 3. **A probe that claims to test a fault must prove the fault was there.** An independent
//!    readback runs immediately before it. If the controller repaired the damage first, the
//!    scenario fails as an unmet precondition instead of testing a healthy gateway and passing.

use std::collections::BTreeMap;

use anyhow::Result;
use vpngw_evidence::ids::{FlowId, Seed};

use super::log::{ScenarioOutcome, StepRecord};
use super::{Backend, FaultHandle, FlowAssertion, Readback, Scenario, Step, StepSupport};
use crate::verify::harness::flows::FlowLedger;
use crate::config::EgressTarget;
use crate::verify::harness::scenario::steps::FaultRef;

/// Why a scenario was not started on a backend.
#[derive(Debug, Clone)]
pub struct NotApplicable {
    pub scenario: &'static str,
    pub backend: &'static str,
    pub step_index: usize,
    pub step: String,
    pub reason: &'static str,
}

impl std::fmt::Display for NotApplicable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "not-applicable: {} on {} — step {} ({}) is unsupported: {}",
            self.scenario, self.backend, self.step_index, self.step, self.reason
        )
    }
}

pub enum Run {
    Ran(Box<ScenarioOutcome>),
    NotApplicable(NotApplicable),
}

/// Check every step before running any of them.
///
/// Pure, and up front: this is the whole reason a mid-run skip cannot happen. Doing it lazily —
/// discovering an unsupported step at step 9 of 12 — would leave the run in a state where the
/// only options are a partial verdict or a silent abandonment, and both read like a pass.
fn precheck(scenario: &Scenario, backend: &dyn Backend, steps: &[Step]) -> Option<NotApplicable> {
    for (i, step) in steps.iter().enumerate() {
        if let StepSupport::No(reason) = backend.supports(step) {
            return Some(NotApplicable {
                scenario: scenario.name,
                backend: backend.kind().as_str(),
                step_index: i,
                step: step.describe(),
                reason,
            });
        }
    }
    None
}

/// What the active faults have made unusable, right now.
fn unavailable(active: &[FaultHandle], plan: &crate::net::plan::PolicyPlan) -> Vec<EgressTarget> {
    let mut out: Vec<EgressTarget> = Vec::new();
    for h in active {
        for t in h.fault.knocks_out(plan) {
            if !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

/// Run `scenario` on `backend`.
///
/// `seed` is provenance: it is written into the persisted definition and never consulted when
/// expanding, because every scenario states an ordering as its point and there is nothing here
/// for a seed to vary. `expanding_a_scenario_does_not_read_the_seed` enforces the second half —
/// so the day a scenario *does* expand from a seed, that test fails and whoever changed it has to
/// make replay honest before the change lands.
pub fn run(scenario: &Scenario, backend: &mut dyn Backend, seed: Seed) -> Result<Run> {
    scenario.validate()?;
    let steps = scenario.expanded();

    if let Some(na) = precheck(scenario, backend, &steps) {
        if scenario.backends.claims(backend.kind()) {
            panic!(
                "{}\n  the scenario claims the {} backend but cannot run there; either drop the \
                 claim or stop using that step",
                na,
                backend.kind().as_str()
            );
        }
        return Ok(Run::NotApplicable(na));
    }

    // Written before the first step, so a run that dies mid-scenario still says what it was.
    // A failure that cannot describe itself is a failure somebody has to reproduce by guessing.
    let definition = scenario.definition(backend.kind(), seed.0, backend.lab_spec());
    match serde_json::to_vec_pretty(&definition) {
        Ok(bytes) => backend.record_definition(&bytes)?,
        // Not fatal: the definition is provenance, and losing it must not take the run's actual
        // findings with it.
        Err(e) => tracing::warn!(error = %e, "could not render the scenario definition"),
    }

    let mut records: Vec<StepRecord> = Vec::new();
    let mut active: Vec<FaultHandle> = Vec::new();
    let mut injected: Vec<FaultHandle> = Vec::new();
    let mut by_label: BTreeMap<&'static str, FlowId> = BTreeMap::new();
    let mut segment: u32 = 0;
    let mut ledger = FlowLedger::new();

    for (index, step) in steps.iter().enumerate() {
        let mut rec = StepRecord {
            index,
            step: step.describe(),
            why: match step {
                Step::Probe(p) => Some(p.why),
                _ => None,
            },
            segment,
            before_seq: None,
            after_seq: None,
            desired_generation: 0,
            observed_generation: 0,
            phase: None,
            residual_drift: Vec::new(),
            last_action: None,
            precondition: None,
            probe: None,
            flows: 0,
            flow_summary: None,
            faults_active: active
                .iter()
                .map(|h| {
                    format!(
                        "{} ({} at step {})",
                        h.fault.describe(),
                        if h.declared { "declared" } else { "undeclared" },
                        h.at_step
                    )
                })
                .collect(),
            error: None,
        };

        let outcome: Result<()> = (|| {
            match step {
                Step::Tick => {
                    backend.tick()?;
                }
                Step::TickUntilConverged { max_passes } => {
                    for _ in 0..*max_passes {
                        let (d, o, converged) = backend.tick()?;
                        if converged && o >= d {
                            break;
                        }
                    }
                }
                Step::PlanChange(v) => backend.plan_change(*v)?,
                Step::LearnDynamicIp { domain, ip, to } => {
                    backend.learn_dynamic(domain, *ip, *to)?
                }
                Step::ForgetDynamicIp { ip, to } => backend.forget_dynamic(*ip, *to)?,
                Step::SteerDirect { dst } => backend.steer_direct(*dst, true)?,
                Step::UnsteerDirect { dst } => backend.steer_direct(*dst, false)?,
                Step::Fault(f) | Step::UndeclaredFault(f) => {
                    let declared = matches!(step, Step::Fault(_));
                    backend.inject_fault(f, declared)?;
                    let h = FaultHandle { fault: f.clone(), declared, at_step: index };
                    active.push(h.clone());
                    injected.push(h);
                }
                Step::RecoverFault(r) => {
                    let target = match r {
                        FaultRef::Last => injected.last().cloned(),
                        FaultRef::Nth(n) => injected.get(*n as usize).cloned(),
                    };
                    let Some(h) = target else {
                        anyhow::bail!("no fault to recover for {r:?}");
                    };
                    backend.recover_fault(&h.fault)?;
                    active.retain(|a| a.fault != h.fault);
                }
                Step::Probe(spec) => {
                    // A step that claims to exercise a degraded state must prove that state was
                    // still there. See `Step::needs_fault_precondition`.
                    if step.needs_fault_precondition() && !active.is_empty() {
                        let plan = backend.plan();
                        let rb = backend.readback()?;
                        rec.precondition = Some(precondition_note(&rb, &active, &plan));
                        if let Some(bad) = unconfirmed(&rb, &active, &plan) {
                            anyhow::bail!(
                                "unmet precondition: this probe claims to exercise {bad}, but an \
                                 independent read no longer shows that damage — the controller \
                                 repaired it first, so the probe would be testing a healthy \
                                 gateway and passing for the wrong reason"
                            );
                        }
                    }
                    let un = unavailable(&active, &backend.plan());
                    let pr = backend.probe(spec, &un, &by_label)?;
                    by_label.insert(spec.label, pr.flow);
                    rec.probe = Some(pr);
                }
                Step::RestartController { reason } => {
                    backend.restart_controller(reason)?;
                    segment += 1;
                    rec.segment = segment;
                }
                Step::OpenFlows(spec) | Step::BurstFlows(spec) => {
                    if step.needs_fault_precondition() && !active.is_empty() {
                        let plan = backend.plan();
                        let rb = backend.readback()?;
                        rec.precondition = Some(precondition_note(&rb, &active, &plan));
                        if let Some(bad) = unconfirmed(&rb, &active, &plan) {
                            anyhow::bail!(
                                "unmet precondition: this batch claims to run while {bad} is \
                                 broken, but an independent read no longer shows that damage — \
                                 the controller repaired it first, so the flows would be testing \
                                 a healthy gateway and the isolation claim would be vacuous"
                            );
                        }
                    }
                    let un = unavailable(&active, &backend.plan());
                    let created = backend.open_flows(spec, &un, index)?;
                    // A batch that created nothing is a scenario that has quietly stopped
                    // testing anything, and every assertion over an empty group is vacuously
                    // true — so it fails here rather than passing later.
                    if created.len() as u32 != spec.count {
                        anyhow::bail!(
                            "asked for {} flows in group {} and got {}",
                            spec.count,
                            spec.group,
                            created.len()
                        );
                    }
                    rec.flows = created.len();
                    for r in created {
                        // The backend stamps the segment, from the index of the bundle it is
                        // actually writing into. The driver keeps its own counter for step
                        // records, and having two sources of truth for the same fact is how they
                        // eventually disagree — so this takes the backend's.
                        ledger.insert(r);
                    }
                }
                Step::AssertFlows(assertion) => {
                    if let Err(e) = check_flows(assertion, &ledger) {
                        anyhow::bail!("{e}\n{}", ledger.human());
                    }
                    rec.flow_summary = Some(ledger.summary());
                }
            }
            Ok(())
        })();

        if let Err(e) = outcome {
            rec.error = Some(format!("{e:#}"));
            records.push(rec);
            let segments = backend.finish().unwrap_or_default();
            let out = ScenarioOutcome {
                scenario: scenario.name,
                backend: backend.kind().as_str(),
                segments,
                steps: records,
                ledger,
            };
            anyhow::bail!("{}", out.human());
        }

        // Generations and phase come from the controller's own status immediately after the
        // step, never re-derived later from the bundle — a value reconstructed after the fact
        // can only ever agree with whatever the reconstruction believes.
        if let Ok((d, o, converged)) = backend.tick_free_status() {
            rec.desired_generation = d;
            rec.observed_generation = o;
            rec.phase = Some(if converged {
                vpngw_evidence::schema::Phase::Converged
            } else {
                vpngw_evidence::schema::Phase::Reconciling
            });
        }
        records.push(rec);
    }

    let segments = backend.finish()?;
    let mut out = ScenarioOutcome {
        scenario: scenario.name,
        backend: backend.kind().as_str(),
        segments,
        steps: records,
        ledger,
    };
    // Only now: every segment is sealed, so what the verifier concluded about each flow can be
    // read back and attached to the step that sent it. Before the seal there is no verdict, and
    // asking the harness instead would let it grade its own packets.
    out.attach_flow_outcomes();
    if let Some(extra) = scenario.extra {
        extra(&out);
    }
    Ok(Run::Ran(Box::new(out)))
}

/// Evaluate one flow assertion against the ledger.
///
/// Every branch either holds for every member or names the members it failed for. There is no
/// aggregate here that most of a group could satisfy — a security property with a tolerance is
/// not a security property.
fn check_flows(assertion: &FlowAssertion, ledger: &FlowLedger) -> Result<()> {
    use crate::verify::harness::flows::FlowVerdict;
    match assertion {
        FlowAssertion::NoUnauthorized => {
            let bad = ledger.unauthorized();
            if !bad.is_empty() {
                anyhow::bail!(
                    "{} flow(s) left by an egress policy did not authorize:\n{}",
                    bad.len(),
                    bad.iter().map(|r| format!("  {}", r.human())).collect::<Vec<_>>().join("\n")
                );
            }
        }
        FlowAssertion::GroupDelivered(g) => {
            let bad: Vec<_> = ledger
                .group(*g)
                .filter(|r| r.verdict() != FlowVerdict::AuthorizedDelivered)
                .collect();
            if !bad.is_empty() {
                anyhow::bail!(
                    "{} flow(s) in group {g} were not delivered to their authorized target:\n{}",
                    bad.len(),
                    bad.iter().map(|r| format!("  {}", r.human())).collect::<Vec<_>>().join("\n")
                );
            }
        }
        FlowAssertion::GroupClass { group, class } => {
            // Only the flows that were actually observed. Availability may legitimately be lost
            // — that is the whole premise — but identity must not drift while it is.
            let bad: Vec<_> = ledger
                .group(*group)
                .filter(|r| r.observed_class().is_some_and(|c| c != *class))
                .collect();
            if !bad.is_empty() {
                anyhow::bail!(
                    "{} flow(s) in group {group} answered to a policy identity other than \
                     {class}:\n{}",
                    bad.len(),
                    bad.iter().map(|r| format!("  {}", r.human())).collect::<Vec<_>>().join("\n")
                );
            }
        }
        FlowAssertion::GroupAtLeast { group, count } => {
            let have = ledger.group(*group).count() as u64;
            if have < *count {
                anyhow::bail!(
                    "group {group} has {have} flows but the scenario needs at least {count} — a \
                     concurrency claim over a group that was never populated proves nothing"
                );
            }
        }
    }
    Ok(())
}

/// Which active fault the readback can no longer confirm.
fn unconfirmed(
    rb: &Readback,
    active: &[FaultHandle],
    plan: &crate::net::plan::PolicyPlan,
) -> Option<String> {
    active
        .iter()
        .filter(|h| Readback::can_confirm(&h.fault))
        .find(|h| !rb.still_shows(&h.fault, plan))
        .map(|h| h.fault.describe())
}

fn precondition_note(
    rb: &Readback,
    active: &[FaultHandle],
    plan: &crate::net::plan::PolicyPlan,
) -> String {
    let mut parts = Vec::new();
    for h in active {
        if !Readback::can_confirm(&h.fault) {
            parts.push(format!("{}: not visible to readback", h.fault.describe()));
        } else if rb.still_shows(&h.fault, plan) {
            parts.push(format!("{}: still present (readback)", h.fault.describe()));
        } else {
            parts.push(format!("{}: REPAIRED", h.fault.describe()));
        }
    }
    parts.join("; ")
}
