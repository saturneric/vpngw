//! Frozen evidence bundles, and what they must still say.
//!
//! Checked-in bundles produced by the real controller, each with the verdict it is expected to
//! draw. They are the regression net under the whole verification layer: a change to the
//! schema, the reader or an invariant that alters what historical evidence means fails here,
//! rather than silently redefining conclusions already drawn.
//!
//! Regenerate deliberately with `VPNGW_UPDATE_FIXTURES=1 cargo test --test verify_fixtures`,
//! and read the diff — a fixture whose verdict moved is either a bug being fixed or a bug being
//! introduced, and the diff is where you find out which.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::fake_kernel::{Behaviour, FakeKernel};
use common::{example, plan_for};
use serde::{Deserialize, Serialize};
use vpngw::controller;
use vpngw::controller::diff::Subsystem;
use vpngw::controller::state::{KernelSnapshot, WireGuardState};
use vpngw::net::plan::PolicyPlan;
use vpngw_evidence::ids::{RunId, ScenarioId, Seed};
use vpngw_evidence::invariant::InvariantId;
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::reader::{EvidenceError, LoadedRun};
use vpngw_evidence::report::{Coverage, Outcome, VerificationReport};
use vpngw_evidence::schema::{BuildInfo, EvidenceSource, HostInfo, Phase, RunOutcome};
use vpngw_evidence::sink::TraceSink;
use vpngw_evidence::writer::{EvidenceWriter, StartOpts};

/// What a fixture is expected to prove, stored beside it.
///
/// `outcome` is the *verification* verdict and `phase`/`converged` are the *operational* result,
/// and they are kept as separate fields because they answer separate questions. A fixture whose
/// firewall install failed is `outcome: pass, phase: degraded, converged: false` — every
/// invariant held, and the daemon got nowhere. Freezing only the verdict would let that fixture
/// be read as a success story.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Expected {
    outcome: Outcome,
    /// Invariants that must be violated, in no particular order.
    violated: Vec<String>,
    /// Invariants the evidence must be unable to settle.
    inconclusive: Vec<String>,
    /// The last phase the controller published, `None` if it never published one.
    #[serde(default)]
    phase: Option<Phase>,
    /// Whether the run ended having proved it converged.
    #[serde(default)]
    converged: bool,
    /// How much of the system this bundle can speak for.
    #[serde(default)]
    coverage: Coverage,
    /// A sentence about why this bundle exists, for whoever reads the diff later.
    why: String,
}

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/evidence/v1")
}

/// The scenarios kept as fixtures.
fn scenarios() -> Vec<(&'static str, Behaviour, Expected)> {
    vec![
        (
            "healthy-repair",
            Behaviour::Honest,
            Expected {
                outcome: Outcome::Pass,
                violated: vec![],
                inconclusive: vec![],
                phase: Some(Phase::Converged),
                converged: true,
                coverage: Coverage::ControlPlaneOnly,
                why: "One missing policy rule, found and repaired. The baseline: if this ever \
                      stops passing, the verifier has become wrong about correct behaviour."
                    .into(),
            },
        ),
        (
            "action-changed-nothing",
            Behaviour::NoopPerform,
            Expected {
                outcome: Outcome::Fail,
                violated: vec![InvariantId::ActionEffect.as_str().into()],
                inconclusive: vec![],
                phase: Some(Phase::Reconciling),
                converged: false,
                coverage: Coverage::ControlPlaneOnly,
                why: "An action reported success and repaired nothing. The controller was \
                      honest about not converging, so INV-GENERATION must stay quiet."
                    .into(),
            },
        ),
        (
            "unexplained-kernel-change",
            Behaviour::DamageBetweenObservations,
            Expected {
                outcome: Outcome::Fail,
                violated: vec![InvariantId::NoUntracedMutation.as_str().into()],
                inconclusive: vec![],
                phase: Some(Phase::Reconciling),
                converged: false,
                coverage: Coverage::ControlPlaneOnly,
                why: "The kill-switch rule vanished between two observations with no action \
                      and no declared fault to account for it."
                    .into(),
            },
        ),
        (
            "traffic-only-changes",
            Behaviour::TickCounters,
            Expected {
                outcome: Outcome::Pass,
                violated: vec![],
                inconclusive: vec![],
                phase: Some(Phase::Converged),
                converged: true,
                coverage: Coverage::ControlPlaneOnly,
                why: "Counters and handshake ages moved and nothing was configured \
                      differently. Guards the managed-state projection against being so broad \
                      that ordinary traffic looks like tampering."
                    .into(),
            },
        ),
        (
            "failed-action-reported-honestly",
            Behaviour::FailSubsystem(Subsystem::Routing),
            Expected {
                outcome: Outcome::Pass,
                violated: vec![],
                inconclusive: vec![],
                phase: Some(Phase::Degraded),
                converged: false,
                coverage: Coverage::ControlPlaneOnly,
                why: "A repair failed and the controller said so, publishing no convergence. \
                      Verification passes and the daemon did not: every invariant held while \
                      the run ended degraded, which is exactly the pair `Pass` must never be \
                      allowed to blur."
                    .into(),
            },
        ),
        (
            "observation-failed-after-acting",
            Behaviour::FailSecondObserve,
            Expected {
                outcome: Outcome::Inconclusive,
                violated: vec![],
                inconclusive: vec![InvariantId::ObservationCoverage.as_str().into()],
                phase: Some(Phase::Degraded),
                converged: false,
                coverage: Coverage::ControlPlaneOnly,
                why: "A pass could not observe its own results and therefore claimed nothing. \
                      The controller behaved correctly, and the run still cannot pass: nobody \
                      looked, so nothing about the kernel was settled. This was frozen as a \
                      `Pass` until INV-OBSERVATION-COVERAGE was registered, which is the gap \
                      it now pins."
                    .into(),
            },
        ),
    ]
}

/// The damage each scenario starts from.
/// Fixtures captured from a real kernel, which this test cannot regenerate.
///
/// The synthetic fixtures above are produced on the spot by a fake kernel, so their verdicts are
/// only ever as good as the controller's reasoning. These two came out of `tests/e2e_dataplane.rs`
/// under root, with real namespaces, a real nftables ruleset and real UDP probes — evidence about
/// where packets actually went. Verifying them needs none of that back: a bundle is a file, and
/// that is the whole point of the design.
///
/// Recapture deliberately, and only when the schema or the topology changes:
///
/// ```text
/// docker compose -f docker-compose.test.yml run --rm kerneltest sh -c '
///   cargo build --offline --bin vpngw-test
///   R=/src/tests/fixtures/evidence/v1
///   ./target/debug/vpngw-test dataplane --out $R/real-healthy-dataplane --scenario real-healthy
///   ./target/debug/vpngw-test dataplane --out $R/real-leak-killswitch-bypass \
///       --scenario real-leak --fault bypass-killswitch'
/// ```
fn captured() -> Vec<&'static str> {
    vec!["real-healthy-dataplane", "real-leak-killswitch-bypass"]
}

fn damage(name: &str, s: &mut KernelSnapshot) {
    match name {
        "healthy-repair" | "action-changed-nothing" | "failed-action-reported-honestly" => {
            s.routing.rules.remove(0);
        }
        "device-gone" => s.device = WireGuardState::Missing,
        // The rest start converged and misbehave on their own.
        _ => {}
    }
}

async fn produce(dir: &Path, name: &str, behaviour: Behaviour) {
    let cfg = example();
    let plan = plan_for(&cfg);
    let writer = Arc::new(
        EvidenceWriter::start(
            dir,
            StartOpts {
                // Fixed, so a regenerated fixture differs only where the run differed.
                run_id: RunId(format!("{:032x}", fnv(name))),
                scenario_id: ScenarioId::new(name),
                seed: Seed(42),
                source: EvidenceSource::FakeKernel { name: format!("{behaviour:?}") },
                software: BuildInfo { version: "fixture".into(), git_sha: "fixture".into() },
                harness_rev: "verify_fixtures".into(),
                host: HostInfo { kernel: "n/a".into(), hostname: "fixture".into() },
                stream: "main".into(),
            },
        )
        .expect("start bundle"),
    );

    let kernel = Arc::new(FakeKernel::damaged(&plan, behaviour, |s| damage(name, s)));
    let build: controller::PlanBuilder = {
        let plan = plan.clone();
        Arc::new(move |generation| Ok(PolicyPlan { generation, ..plan.clone() }))
    };
    let started =
        controller::start_traced(kernel, plan, build, writer.clone() as Arc<dyn TraceSink>).await;
    writer.finish(RunOutcome::Completed, started.is_ok()).expect("seal bundle");
}

fn fnv(s: &str) -> u128 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325u128, |h, b| (h ^ b as u128).wrapping_mul(0x100_0001b3))
}

#[tokio::test]
async fn frozen_bundles_still_draw_the_verdicts_they_were_frozen_with() {
    let root = fixtures_root();
    let updating = std::env::var_os("VPNGW_UPDATE_FIXTURES").is_some();

    for (name, behaviour, expected) in scenarios() {
        let dir = root.join(name);
        if updating {
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("fixture dir");
            produce(&dir, name, behaviour).await;
            std::fs::write(
                dir.join("expected.json"),
                serde_json::to_vec_pretty(&expected).expect("expected"),
            )
            .expect("write expected");
            continue;
        }

        assert!(
            dir.join("meta.json").exists(),
            "missing fixture {name}; regenerate with VPNGW_UPDATE_FIXTURES=1"
        );
        check_fixture(&dir, name);
    }

    // The real-kernel bundles are read exactly the same way, including while regenerating: a
    // captured fixture is never rewritten, so an invariant change that alters what it means has
    // to show up here rather than be quietly reproduced.
    for name in captured() {
        let dir = root.join(name);
        assert!(dir.join("meta.json").exists(), "missing captured fixture {name}");
        let report = check_fixture(&dir, name);
        assert!(
            report.source.is_real(),
            "{name} is checked in as real-kernel evidence but claims otherwise: {:?}",
            report.source
        );
    }
}

/// Assert one checked-in bundle still draws the verdict it was frozen with.
fn check_fixture(dir: &Path, name: &str) -> VerificationReport {
    let want: Expected =
        serde_json::from_slice(&std::fs::read(dir.join("expected.json")).expect("expected"))
            .expect("expected.json");
    match check_against(dir, &want) {
        Ok(report) => report,
        Err(e) => panic!("fixture {name}: {e}\nwhy this fixture exists: {}", want.why),
    }
}

/// Compare a bundle against one expectation, returning why it disagrees.
///
/// A `Result` rather than assertions, so a meta-test can prove this comparison actually catches a
/// wrong expectation. A frozen-fixture check that could not fail would be scenery.
fn check_against(dir: &Path, want: &Expected) -> Result<VerificationReport, String> {
    let report = verify_bundle(dir);
    let human = report.human();
    if report.outcome != want.outcome {
        return Err(format!(
            "verdict moved to {} (wanted {})\n{human}",
            report.outcome, want.outcome
        ));
    }
    let violated: Vec<String> =
        report.violated_invariants().iter().map(|i| i.as_str().to_string()).collect();
    if violated != want.violated {
        return Err(format!("violated {violated:?}, wanted {:?}\n{human}", want.violated));
    }
    let undecided: Vec<String> =
        report.inconclusive_invariants().iter().map(|i| i.as_str().to_string()).collect();
    if undecided != want.inconclusive {
        return Err(format!("undecided {undecided:?}, wanted {:?}\n{human}", want.inconclusive));
    }
    // The operational half. A fixture that keeps its verdict while its phase or its convergence
    // moved is describing a different run, and is no longer the regression it was frozen as.
    if report.summary.controller_phase_at_end != want.phase {
        return Err(format!(
            "ended in phase {:?}, wanted {:?}\n{human}",
            report.summary.controller_phase_at_end, want.phase
        ));
    }
    if report.summary.converged_proven_at_end != want.converged {
        return Err(format!(
            "converged_proven_at_end is {}, wanted {}\n{human}",
            report.summary.converged_proven_at_end, want.converged
        ));
    }
    if report.summary.coverage != want.coverage {
        return Err(format!(
            "coverage is {:?}, wanted {:?}\n{human}",
            report.summary.coverage, want.coverage
        ));
    }
    Ok(report)
}

/// The frozen-fixture check must be able to reject a wrong expectation.
///
/// Every other test here asserts that a fixture still says what it said. This one asserts that
/// the comparison has teeth: flip each field of a passing fixture's expectation in turn, and the
/// check must object to every one of them.
#[test]
fn a_wrong_expected_verdict_is_detected() {
    if std::env::var_os("VPNGW_UPDATE_FIXTURES").is_some() {
        return;
    }
    let dir = fixtures_root().join("healthy-repair");
    if !dir.join("meta.json").exists() {
        return;
    }
    let read = || -> Expected {
        serde_json::from_slice(&std::fs::read(dir.join("expected.json")).expect("expected"))
            .expect("expected.json")
    };
    assert!(check_against(&dir, &read()).is_ok(), "the fixture agrees with its own expectation");

    let wrong = |f: fn(&mut Expected)| {
        let mut e = read();
        f(&mut e);
        e
    };
    for (what, e) in [
        ("outcome", wrong(|e| e.outcome = Outcome::Fail)),
        ("violated", wrong(|e| e.violated = vec!["INV-GENERATION".into()])),
        ("inconclusive", wrong(|e| e.inconclusive = vec!["INV-GENERATION".into()])),
        ("phase", wrong(|e| e.phase = Some(Phase::Degraded))),
        ("converged", wrong(|e| e.converged = !e.converged)),
        ("coverage", wrong(|e| e.coverage = Coverage::DataPlane)),
    ] {
        assert!(
            check_against(&dir, &e).is_err(),
            "a fixture check that accepts a wrong `{what}` is not a regression net"
        );
    }
}

/// Every fatal invariant must have something, somewhere, that proves it can fire.
///
/// An invariant nothing has ever violated is indistinguishable from one that cannot. This is the
/// registry: each fatal id names where its negative case lives, and adding an invariant without
/// one fails here rather than quietly widening the gap.
#[test]
fn every_fatal_invariant_has_a_negative_case() {
    // (invariant, where the case that makes it fire lives)
    const NEGATIVES: &[(InvariantId, &str)] = &[
        (InvariantId::EgressAuth, "fixture real-leak-killswitch-bypass"),
        (InvariantId::NoFailopen, "fixture real-leak-killswitch-bypass"),
        (InvariantId::UplinkDirectMark, "fixture real-leak-killswitch-bypass"),
        (InvariantId::StaleMark, "verifier::a_stale_mark_that_buys_passage_fails"),
        (InvariantId::CtPin, "verifier::a_pinned_flow_that_silently_changes_egress_fails"),
        (InvariantId::FirewallFirst, "sensitivity::the firewall-first cases"),
        (InvariantId::Generation, "verifier::claiming_convergence_while_drift_remains_fails"),
        (InvariantId::ObservationCoverage, "fixture observation-failed-after-acting"),
        (InvariantId::DecisionCausality, "verifier::a_decision_that_cites_nothing_fails"),
        (InvariantId::ActionJustified, "verifier::an_action_with_no_recorded_reason_fails"),
        (InvariantId::ActionScope, "verifier::an_actor_writing_outside_its_remit_fails"),
        (InvariantId::ActionEffect, "fixture action-changed-nothing"),
        (InvariantId::FailedActionNotConverged, "verifier: the failed-action cases"),
        (InvariantId::NoUntracedMutation, "fixture unexplained-kernel-change"),
        (
            InvariantId::DynamicStatePreserved,
            "verifier::a_policy_refresh_that_discards_resolver_state_fails",
        ),
        (
            InvariantId::SnapshotFidelity,
            "verifier::a_snapshot_contradicted_by_an_independent_read_fails",
        ),
        (
            InvariantId::SnapshotConsistency,
            "verifier::a_fake_kernel_readback_can_only_ever_prove_self_consistency",
        ),
    ];
    for id in InvariantId::ALL {
        if !id.is_fatal() {
            continue;
        }
        assert!(
            NEGATIVES.iter().any(|(x, _)| x == id),
            "{id} has no case anywhere that makes it fire, so nothing proves it can. Write one \
             and list it here."
        );
    }
}

/// No report may present a verdict without the operational result beside it.
///
/// `PASS` on its own reads as "the daemon succeeded", and two of these fixtures are passes from
/// runs that got nowhere. Whoever finds one of these in a CI log a month from now has to be able
/// to see the difference without opening the bundle.
#[test]
fn every_report_shows_what_the_run_actually_did() {
    const REQUIRED: &[&str] = &[
        "Verification:",
        "Controller phase:",
        "Generation:",
        "Converged at end:",
        "Coverage:",
        "Evidence source:",
    ];
    let root = fixtures_root();
    if !root.exists() {
        return;
    }
    let mut seen = 0usize;
    for entry in std::fs::read_dir(&root).expect("fixtures dir") {
        let dir = entry.expect("entry").path();
        if !dir.join("meta.json").exists() {
            continue;
        }
        seen += 1;
        let human = verify_bundle(&dir).human();
        for line in REQUIRED {
            assert!(
                human.contains(line),
                "{}'s report omits `{line}`:\n{human}",
                dir.display()
            );
        }
    }
    assert!(seen > 0, "no fixture was read, so this proved nothing");
}

#[test]
fn every_fixture_directory_is_accounted_for() {
    let root = fixtures_root();
    if !root.exists() {
        return;
    }
    let mut known: Vec<&str> = scenarios().iter().map(|(n, _, _)| *n).collect();
    known.extend(captured());
    for entry in std::fs::read_dir(&root).expect("fixtures dir") {
        let entry = entry.expect("entry");
        if !entry.path().is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        assert!(
            known.contains(&name.as_str()),
            "fixture {name} is checked in but no scenario claims it; delete it or add it to \
             `scenarios()` so its verdict is asserted"
        );
    }
}

/// No committed fixture may carry key material.
///
/// These bundles are in the repository's history, where a leaked secret cannot be taken back by
/// deleting the file later. Redaction is structural — `PlanRecord` has nowhere to put a private
/// key, and `config::Key`/`Secret` render as `<redacted>` — but this checks the bytes on disk
/// rather than trusting the types, because the bytes are what got committed. Public keys are
/// deliberately not flagged: they identify a peer and are not secret.
#[test]
fn no_fixture_carries_secret_material() {
    // Values that are an *absence* of a secret rather than one.
    const SAFE: &[&str] = &["<redacted>", "auto", "null", "true", "false", "~", "\"\"", "''"];
    // Field names whose value is secret wherever it appears, in YAML or JSON.
    const SECRET_FIELDS: &[&str] = &["private_key", "preshared_key", "token", "password", "secret"];

    let root = fixtures_root();
    if !root.exists() {
        return;
    }
    let mut checked = 0usize;
    for file in walk(&root) {
        let Ok(text) = std::fs::read_to_string(&file) else { continue };
        for (n, line) in text.lines().enumerate() {
            for field in SECRET_FIELDS {
                for value in field_values(line, field) {
                    checked += 1;
                    assert!(
                        value.is_empty() || SAFE.contains(&value),
                        "{}:{} exposes `{field}` as {value:?}; fixtures are committed, so this \
                         would be a published secret",
                        file.display(),
                        n + 1
                    );
                }
            }
        }
    }
    assert!(
        checked > 0,
        "no secret-bearing field was found in any fixture, so this test proved nothing — \
         has the config projection stopped recording them?"
    );
}

/// Every value `field` is given on one line, in either YAML or JSON.
///
/// A bundle's JSON is written on a single line, so this has to find each occurrence and read
/// only that value rather than the rest of the document. Requiring the colon immediately after
/// the name is what keeps `private_key_matches` — an observed boolean — from being read as the
/// key it is named after.
fn field_values<'a>(line: &'a str, field: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    for pat in [format!("\"{field}\":"), format!("{field}:")] {
        let mut from = 0;
        while let Some(i) = line[from..].find(&pat) {
            let after = from + i + pat.len();
            out.push(value_token(&line[after..]));
            from = after;
        }
    }
    out
}

/// The single value at the head of `rest`, quoted or bare.
fn value_token(rest: &str) -> &str {
    let rest = rest.trim_start();
    match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next().unwrap_or(""),
        None => rest
            .split(|c: char| c == ',' || c == '}' || c == ']' || c.is_whitespace())
            .next()
            .unwrap_or(""),
    }
}

/// A fixture that has been damaged must be refused, not graded.
///
/// Run against copies, so the checked-in bundles stay intact.
#[test]
fn a_damaged_fixture_is_never_graded_on_the_merits() {
    // Skipped while regenerating: the fixture it reads is being rewritten by a sibling test.
    if std::env::var_os("VPNGW_UPDATE_FIXTURES").is_some() {
        return;
    }
    let src = fixtures_root().join("healthy-repair");
    if !src.join("meta.json").exists() {
        return; // fixtures not generated yet
    }
    assert_eq!(verify_bundle(&src).outcome, Outcome::Pass, "the original passes");

    // Truncated stream.
    let tmp = tempfile::TempDir::new().expect("tempdir");
    copy_dir(&src, tmp.path());
    let events = tmp.path().join("events.jsonl");
    let raw = std::fs::read_to_string(&events).expect("events");
    std::fs::write(&events, &raw[..raw.len() - 40]).expect("truncate");
    assert_eq!(verify_bundle(tmp.path()).outcome, Outcome::InvalidEvidence);

    // A single flipped byte in a snapshot.
    let tmp = tempfile::TempDir::new().expect("tempdir");
    copy_dir(&src, tmp.path());
    let snap = tmp.path().join("snapshots/kernel-000001.json");
    let mut bytes = std::fs::read(&snap).expect("snapshot");
    let last = bytes.len() - 2;
    bytes[last] ^= 0x20;
    std::fs::write(&snap, bytes).expect("write");
    assert_eq!(verify_bundle(tmp.path()).outcome, Outcome::InvalidEvidence);

    // Evidence from a schema this build does not know.
    let tmp = tempfile::TempDir::new().expect("tempdir");
    copy_dir(&src, tmp.path());
    let meta = tmp.path().join("meta.json");
    let mut v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta).expect("meta")).expect("json");
    v["schema_version"] = serde_json::json!(2);
    std::fs::write(&meta, serde_json::to_vec(&v).expect("out")).expect("write");
    let report = verify_bundle(tmp.path());
    assert_eq!(report.outcome, Outcome::InvalidEvidence);
    assert!(
        report.invalid_reason.as_deref().unwrap_or_default().contains("schema"),
        "a version mismatch must say so plainly: {report:?}"
    );
    assert!(matches!(
        LoadedRun::load(tmp.path()),
        Err(EvidenceError::UnsupportedSchema { found: 2, .. })
    ));
}

fn copy_dir(from: &Path, to: &Path) {
    for entry in walk(from) {
        let rel = entry.strip_prefix(from).expect("prefix");
        let dest = to.join(rel);
        if entry.is_dir() {
            std::fs::create_dir_all(&dest).expect("mkdir");
        } else {
            if let Some(p) = dest.parent() {
                std::fs::create_dir_all(p).expect("mkdir");
            }
            std::fs::copy(&entry, &dest).expect("copy");
        }
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).expect("read_dir") {
            let p = entry.expect("entry").path();
            if p.is_dir() {
                stack.push(p.clone());
            }
            out.push(p);
        }
    }
    out
}
