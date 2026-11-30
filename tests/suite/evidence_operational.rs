//! Operational evidence: rotation, segment independence, retention and fail-open behaviour.
//!
//! These are the properties that make always-on recording safe to leave on in production. The
//! sharpest of them is not "does it rotate" but "does a rotated segment still verify" — a segment
//! that loses its plan or splits a reconcile pass does not go `Inconclusive`, it goes `Fail`, and
//! would publish evidence accusing the daemon of unsafe behaviour it never committed.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use vpngw::verify::operational::{Compression, Limits, OperationalSink, Phase, SegmentSeed};
use vpngw::verify::segments::{self, Retention};
use vpngw_evidence::ids::{RunId, ScenarioId, Seed};
use vpngw_evidence::invariants::verify_bundle;
use vpngw_evidence::reader::LoadedRun;
use vpngw_evidence::report::Outcome;
use vpngw_evidence::schema::{
    BuildInfo, CapabilitySnapshot, ControllerPhaseChanged, Event, EvidenceSource, HostInfo,
    Origin, Phase as CtlPhase, RunOutcome, SnapshotPurpose,
};
use vpngw_evidence::sink::{SnapshotRequest, TraceSink};
use vpngw_evidence::testing::{converged_snapshot, sample_plan};
use vpngw_evidence::writer::StartOpts;

fn seed(root: &Path, limits: Limits, retention: Retention) -> SegmentSeed {
    SegmentSeed {
        root: root.to_path_buf(),
        session_id: "session-under-test".into(),
        opts: StartOpts {
            run_id: RunId("placeholder".into()),
            scenario_id: ScenarioId::new("test"),
            seed: Seed(0),
            source: EvidenceSource::FakeKernel { name: "test".into() },
            software: BuildInfo { version: "t".into(), git_sha: "t".into() },
            harness_rev: "test".into(),
            host: HostInfo { kernel: "t".into(), hostname: "t".into() },
            stream: "main".into(),
            segment: None,
        },
        capabilities: CapabilitySnapshot {
            root: false,
            netns: false,
            nft: false,
            wireguard: false,
            kernel: "t".into(),
        },
        config_yaml: "state_dir: /tmp\n".into(),
        retention,
        limits,
        // Off: a worker that removes directories on its own schedule would make every assertion
        // about what is on disk a race. Compression has its own tests, driven synchronously.
        compression: Compression::Disabled,
    }
}

fn generous() -> (Limits, Retention) {
    (
        Limits { segment_bytes: u64::MAX, segment_age: Duration::from_secs(86_400) },
        Retention { max_total_bytes: u64::MAX, keep_segments: usize::MAX },
    )
}

/// One complete reconcile pass, shaped like the real controller's.
///
/// Both halves matter: an observation *and* the drift comparison for it. A pass that publishes
/// "converged" without reporting its residual comparison violates `INV-GENERATION` — the
/// verifier will not take a producer's word that nothing was left over.
fn write_pass(sink: &Arc<OperationalSink>, pass: u64) {
    write_pass_ending(sink, pass, CtlPhase::Converged);
}

fn write_pass_ending(sink: &Arc<OperationalSink>, pass: u64, phase: CtlPhase) {
    let plan = sample_plan();
    let _ = sink.plan(1, &|| plan.clone());
    let snap = converged_snapshot(&plan);
    for purpose in [SnapshotPurpose::PassStart, SnapshotPurpose::PassResidual] {
        let id = sink
            .snapshot(SnapshotRequest {
                purpose,
                pass: Some(pass),
                caused_by: None,
                record: &|| snap.clone(),
            })
            .expect("snapshot");
        let _ = sink.emit(
            Origin::Controller,
            Some(1),
            Event::DriftDetected(vpngw_evidence::schema::DriftDetected {
                pass: Some(pass),
                snapshot_id: id,
                purpose,
                drift: Vec::new(),
            }),
        );
    }
    let _ = sink.emit(
        Origin::Controller,
        Some(1),
        Event::ControllerPhaseChanged(ControllerPhaseChanged {
            pass,
            phase,
            desired_generation: 1,
            observed_generation: 1,
            residual_drift: Vec::new(),
            failed: Vec::new(),
            skipped: Vec::new(),
            after_snapshot: None,
        }),
    );
}

fn dirs(root: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(root)
        .expect("read root")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    v.sort();
    v
}

/// The regression guard for the crash-loop: a fixed evidence *directory* refuses a second run,
/// so the operational recorder mints a fresh segment per boot instead.
#[test]
fn two_sessions_do_not_collide() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (l, r) = generous();
    for _ in 0..3 {
        let sink = OperationalSink::start(seed(tmp.path(), l, r));
        assert_eq!(sink.status().phase, Phase::Recording);
        sink.finish(RunOutcome::Completed, true);
    }
    assert_eq!(dirs(tmp.path()).len(), 3, "each start gets its own segment");
}

/// Rotation happens, and every segment it produces stands on its own.
///
/// The assertion that matters is the verdict: a segment missing its baseline plan does not go
/// `Inconclusive`, it goes `Fail`, so "it rotated" is not evidence that rotation is correct.
#[test]
fn a_rotated_segment_verifies_on_its_own() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (_, r) = generous();
    let limits = Limits { segment_bytes: 1, segment_age: Duration::from_secs(86_400) };
    let sink = OperationalSink::start(seed(tmp.path(), limits, r));

    write_pass(&sink, 1);
    write_pass(&sink, 2);
    write_pass(&sink, 3);
    sink.finish(RunOutcome::Completed, true);

    let segs = dirs(tmp.path());
    assert!(segs.len() >= 3, "a one-byte budget should rotate every pass: {segs:?}");

    for dir in &segs {
        let run = LoadedRun::load(dir)
            .unwrap_or_else(|e| panic!("{} must load on its own: {e}", dir.display()));
        assert!(!run.plans.is_empty(), "{} carries no plan", dir.display());
        assert!(!run.snapshots.is_empty(), "{} carries no observation", dir.display());

        let report = verify_bundle(dir);
        assert_ne!(
            report.outcome,
            Outcome::Fail,
            "{} must not accuse the daemon: {:#?}",
            dir.display(),
            report.violations
        );
    }
}

/// A baseline is not a pass. It must not inflate pass counts or masquerade as the observation a
/// decision was based on — that would be inventing controller activity to satisfy a verifier.
#[test]
fn a_segment_baseline_is_not_counted_as_a_pass() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (_, r) = generous();
    let limits = Limits { segment_bytes: 1, segment_age: Duration::from_secs(86_400) };
    let sink = OperationalSink::start(seed(tmp.path(), limits, r));
    write_pass(&sink, 1);
    write_pass(&sink, 2);
    sink.finish(RunOutcome::Completed, true);

    let later = dirs(tmp.path()).into_iter().nth(1).expect("a successor segment");
    let run = LoadedRun::load(&later).expect("loads");
    let baselines = run
        .events
        .iter()
        .filter(|e| {
            matches!(&e.event,
                Event::KernelSnapshotObserved(s) if s.purpose == SnapshotPurpose::SegmentBaseline)
        })
        .count();
    assert_eq!(baselines, 1, "exactly one baseline observation per rotated segment");

    for env in &run.events {
        if let Event::KernelSnapshotObserved(s) = &env.event {
            if s.purpose == SnapshotPurpose::SegmentBaseline {
                assert_eq!(s.pass, None, "a baseline must not claim a pass number");
            }
        }
    }
}

/// A rotated segment says it rotated. `Completed` would claim the daemon finished, and `Aborted`
/// would condemn every segment of a healthy gateway to `Inconclusive`.
#[test]
fn a_rotated_segment_is_sealed_as_rotated() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (_, r) = generous();
    let limits = Limits { segment_bytes: 1, segment_age: Duration::from_secs(86_400) };
    let sink = OperationalSink::start(seed(tmp.path(), limits, r));
    write_pass(&sink, 1);
    write_pass(&sink, 2);
    sink.finish(RunOutcome::Completed, true);

    let first = dirs(tmp.path()).into_iter().next().expect("first segment");
    let run = LoadedRun::load(&first).expect("loads");
    let outcome = run.events.iter().find_map(|e| match &e.event {
        Event::RunFinished(f) => Some(f.outcome.clone()),
        _ => None,
    });
    assert!(
        matches!(outcome, Some(RunOutcome::Rotated { .. })),
        "the sealed predecessor should say it rotated, got {outcome:?}"
    );
    assert_eq!(verify_bundle(&first).outcome, Outcome::Pass, "and still reach a verdict");
}

/// A rotated segment claims what its own last pass showed. Rotation used to hard-code
/// `converged_at_end: false`, so every daily segment of a healthy production gateway recorded
/// that it had not converged — a false statement the verifier happened to ignore.
#[test]
fn a_rotated_segment_claims_what_its_last_pass_showed() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (_, r) = generous();
    let limits = Limits { segment_bytes: 1, segment_age: Duration::from_secs(86_400) };
    let sink = OperationalSink::start(seed(tmp.path(), limits, r));
    write_pass_ending(&sink, 1, CtlPhase::Converged);
    write_pass_ending(&sink, 2, CtlPhase::Reconciling);
    sink.finish(RunOutcome::Completed, true);

    let claims: Vec<Option<bool>> = dirs(tmp.path())
        .iter()
        .take(2)
        .map(|dir| {
            let run = LoadedRun::load(dir).expect("loads");
            run.events.iter().find_map(|e| match &e.event {
                Event::RunFinished(f) if matches!(f.outcome, RunOutcome::Rotated { .. }) => {
                    Some(f.converged_at_end)
                }
                _ => None,
            })
        })
        .collect();
    assert_eq!(claims, vec![Some(true), Some(false)], "each rotation claims its own last pass");

    let first = &dirs(tmp.path())[0];
    let report = verify_bundle(first);
    assert_eq!(report.outcome, Outcome::Pass, "{:#?}", report.violations);
    assert!(report.statistics.converged_at_end, "and the claim agrees with the evidence");
}

/// No forward pointer. A crash between sealing one segment and creating the next must not leave
/// evidence permanently naming a successor that never existed.
#[test]
fn a_sealed_segment_never_names_its_successor() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (_, r) = generous();
    let limits = Limits { segment_bytes: 1, segment_age: Duration::from_secs(86_400) };
    let sink = OperationalSink::start(seed(tmp.path(), limits, r));
    write_pass(&sink, 1);
    write_pass(&sink, 2);
    sink.finish(RunOutcome::Completed, true);

    let segs = dirs(tmp.path());
    let ids: Vec<String> = segs
        .iter()
        .map(|d| LoadedRun::load(d).expect("loads").meta.run_id.0.clone())
        .collect();

    let first = LoadedRun::load(&segs[0]).expect("loads");
    let body = serde_json::to_string(&first.events).expect("json");
    assert!(
        !body.contains(&ids[1]),
        "the first segment must not mention the run id of a segment created after it"
    );

    // The link runs backwards instead, from a successor that demonstrably exists.
    let second = LoadedRun::load(&segs[1]).expect("loads");
    let back = second.events.iter().find_map(|e| match &e.event {
        Event::SegmentStarted(s) => Some(s.clone()),
        _ => None,
    });
    let back = back.expect("a successor announces itself");
    assert_eq!(back.previous_run_id.map(|r| r.0), Some(ids[0].clone()));
    assert_eq!(back.segment, 1);
}

/// Rotation waits for an operation that spans several records.
///
/// The resolver emits `DynamicSteerApplied`, then does the kernel write and its `KernelWrite`
/// events on a *later* blocking thread. Rotating between them would split one logical operation
/// across two files. Deterministic: the scope is held explicitly, never raced against a timer.
#[test]
fn rotation_waits_for_an_open_operation_scope() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (_, r) = generous();
    let limits = Limits { segment_bytes: 1, segment_age: Duration::from_secs(86_400) };
    let sink = OperationalSink::start(seed(tmp.path(), limits, r));

    write_pass(&sink, 1);
    let before = dirs(tmp.path()).len();

    let scope = sink.operation_scope();
    // A whole pass elapses, budget crossed, while the operation is open.
    write_pass(&sink, 2);
    assert_eq!(
        dirs(tmp.path()).len(),
        before,
        "rotation must not happen while an indivisible operation is open"
    );

    drop(scope);
    assert!(
        dirs(tmp.path()).len() > before,
        "and must happen as soon as the last scope closes"
    );
    sink.finish(RunOutcome::Completed, true);
}

/// `--dns-only` has no controller and therefore no pass events at all. Rotation must still
/// happen, or a resolver-only process would exceed any budget forever.
#[test]
fn rotation_happens_without_a_controller() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (_, r) = generous();
    let limits = Limits { segment_bytes: 1, segment_age: Duration::from_secs(86_400) };
    let sink = OperationalSink::start(seed(tmp.path(), limits, r));
    let before = dirs(tmp.path()).len();

    // Exactly what the resolver does: everything inside one scope, no pass, no phase change.
    for _ in 0..3 {
        let scope = sink.operation_scope();
        let _ = sink.emit(
            Origin::Resolver,
            None,
            Event::DynamicSteerApplied(vpngw_evidence::schema::DynamicSteerApplied {
                set: "ddns4".into(),
                target: vpngw_evidence::records::EgressRef::Direct,
                ips: vec!["10.0.0.1".parse().expect("ip")],
                ttl_secs: 60,
                host: None,
            }),
        );
        drop(scope);
    }

    assert!(
        dirs(tmp.path()).len() > before,
        "a resolver-only process must still rotate; otherwise it grows without bound"
    );
    sink.finish(RunOutcome::Completed, true);
}

/// Teardown belongs in one file: it is the only place the order the data plane comes down in can
/// be read, and splitting it would leave neither segment able to show it.
#[test]
fn the_final_segment_does_not_rotate() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (_, r) = generous();
    let limits = Limits { segment_bytes: 1, segment_age: Duration::from_secs(86_400) };
    let sink = OperationalSink::start(seed(tmp.path(), limits, r));
    write_pass(&sink, 1);

    sink.begin_final_segment();
    let before = dirs(tmp.path()).len();
    write_pass(&sink, 2);
    write_pass(&sink, 3);
    assert_eq!(dirs(tmp.path()).len(), before, "no rotation once teardown has begun");
    sink.finish(RunOutcome::Completed, true);
}

/// A failed write stops recording and nothing else. This is the property the whole fail-open
/// design exists for: a full disk must not stop the gateway repairing drift.
#[test]
fn a_failed_write_degrades_recording_and_nothing_else() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (l, r) = generous();
    let sink = OperationalSink::start(seed(tmp.path(), l, r));
    write_pass(&sink, 1);

    // Poison the live writer the way ENOSPC would.
    let dir = sink.bundle_dir().expect("recording");
    std::fs::remove_dir_all(&dir).expect("remove the bundle out from under the writer");
    std::fs::write(&dir, b"not a directory").expect("occupy the path");

    for pass in 2..6 {
        write_pass(&sink, pass);
    }
    let st = sink.status();
    assert!(
        matches!(st.phase, Phase::Degraded | Phase::Recording),
        "recording may degrade, but must never panic or block: {st:?}"
    );
    // Every call above returned normally; that is the contract. A strict writer would have
    // propagated an error into `Ctrl::reconcile` and aborted the pass before the firewall phase.
}

/// Retention counts real stored bytes and never touches what it cannot prove is ours.
#[test]
fn retention_removes_only_what_it_can_prove_is_ours() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (l, _) = generous();
    let retention = Retention { max_total_bytes: 0, keep_segments: 1 };
    let sink = OperationalSink::start(seed(tmp.path(), l, retention));
    let live = sink.bundle_dir().expect("recording");
    write_pass(&sink, 1);

    // Things that are emphatically not ours.
    let foreign = tmp.path().join("someone-elses-backup");
    std::fs::create_dir_all(&foreign).expect("mkdir");
    std::fs::write(foreign.join("meta.json"), b"{}").expect("write");
    let stray = tmp.path().join("notes.txt");
    std::fs::write(&stray, b"hello").expect("write");

    let pruned = segments::prune(tmp.path(), Some(&live), retention).expect("prune");

    assert!(foreign.exists(), "a directory with an unparseable meta.json is not ours to delete");
    assert!(stray.exists(), "an unrecognised file is never a deletion candidate");
    assert!(live.exists(), "the active segment is never pruned");
    assert!(
        pruned.unowned.iter().any(|(p, _)| p == &foreign),
        "and the reason it was skipped is reported, not silently swallowed: {:?}",
        pruned.unowned
    );
    sink.finish(RunOutcome::Completed, true);
}

/// Compression finalizes the archive *and* its sidecar before the raw bundle is removed, so
/// there is never an instant with no readable copy.
#[test]
fn compression_keeps_the_raw_bundle_until_the_archive_validates() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (l, r) = generous();
    let sink = OperationalSink::start(seed(tmp.path(), l, r));
    write_pass(&sink, 1);
    let dir = sink.bundle_dir().expect("recording");
    sink.finish(RunOutcome::Completed, true);

    let archive = segments::compress(&dir).expect("compress");
    let sidecar = archive.with_file_name(
        archive
            .file_name()
            .expect("name")
            .to_string_lossy()
            .replace(segments::ARCHIVE_EXT, segments::SIDECAR_EXT),
    );
    assert!(archive.exists() && sidecar.exists(), "archive and sidecar are one object");
    assert!(!dir.exists(), "and the raw bundle goes only after both are in place");

    let found = segments::scan(tmp.path()).expect("scan");
    assert!(
        found.iter().any(|e| matches!(e, segments::Entry::Archive { .. })),
        "the pair must be recognised as ours: {found:?}"
    );
}

/// A truncated or replaced archive is not evidence, and must never be reclaimed as if it were.
#[test]
fn a_corrupted_archive_is_never_treated_as_ours() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (l, r) = generous();
    let sink = OperationalSink::start(seed(tmp.path(), l, r));
    write_pass(&sink, 1);
    let dir = sink.bundle_dir().expect("recording");
    sink.finish(RunOutcome::Completed, true);
    let archive = segments::compress(&dir).expect("compress");

    std::fs::write(&archive, b"truncated").expect("damage the archive");
    let found = segments::scan(tmp.path()).expect("scan");
    assert!(
        found.iter().any(|e| matches!(e, segments::Entry::Unowned { path, .. } if path == &archive)),
        "a size mismatch against the sidecar must disown the archive: {found:?}"
    );

    let pruned = segments::prune(
        tmp.path(),
        None,
        Retention { max_total_bytes: 0, keep_segments: 0 },
    )
    .expect("prune");
    assert!(archive.exists(), "and retention must leak the space rather than guess");
    assert!(pruned.removed.is_empty());
}

/// A bundle a previous process never sealed is history. Recovery must not reopen it, and must
/// not rewrite it into something that looks clean.
#[test]
fn recovery_keeps_an_interrupted_bundle_exactly_as_it_is() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (l, r) = generous();
    let sink = OperationalSink::start(seed(tmp.path(), l, r));
    write_pass(&sink, 1);
    let dir = sink.bundle_dir().expect("recording");
    // Simulate SIGKILL: drop the sink without finishing.
    drop(sink);

    let before = std::fs::read_to_string(dir.join("meta.json")).expect("meta");
    let rec = segments::recover(tmp.path()).expect("recover");
    let after = std::fs::read_to_string(dir.join("meta.json")).expect("meta");

    assert_eq!(before, after, "an interrupted bundle must not be rewritten");
    assert!(rec.interrupted.contains(&dir), "and must be reported as interrupted: {rec:?}");
    assert!(
        LoadedRun::load(&dir).is_err(),
        "it stays unusable as evidence, which is the honest outcome"
    );
}

/// A sealed bundle left by a dead process is picked up and compressed rather than abandoned.
#[test]
fn recovery_queues_a_sealed_bundle_for_compression() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (l, r) = generous();
    let sink = OperationalSink::start(seed(tmp.path(), l, r));
    write_pass(&sink, 1);
    let dir = sink.bundle_dir().expect("recording");
    sink.finish(RunOutcome::Completed, true);

    let rec = segments::recover(tmp.path()).expect("recover");
    assert!(rec.to_compress.contains(&dir), "a sealed bundle is compressible backlog: {rec:?}");
}

/// Our own half-written output is removed; a crash must not leave a partial file wearing the
/// final name, and must not leave one lying around forever either.
#[test]
fn recovery_removes_only_our_own_partial_output() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let partial = tmp.path().join(format!("seg-0000-abc{}{}", segments::ARCHIVE_EXT, segments::PARTIAL_EXT));
    std::fs::write(&partial, b"half written").expect("write");
    let foreign = tmp.path().join("important.tar.zst");
    std::fs::write(&foreign, b"not ours").expect("write");

    let rec = segments::recover(tmp.path()).expect("recover");
    assert!(!partial.exists(), "our partial is cleaned up");
    assert!(foreign.exists(), "an archive with no sidecar is never deleted");
    assert!(rec.unowned.iter().any(|(p, _)| p == &foreign));
}

/// The production failure, through the production path: the compression *worker* prunes after
/// every archive, and it must never pick the bundle being written.
///
/// It used to pass `None` for the live directory while the synchronous test helper passed the
/// right one, so every test passed and the deployed gateway deleted its live segment and the
/// archive it had just made on every rotation after a restart.
#[test]
fn the_compression_worker_never_prunes_the_live_bundle() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let limits = Limits { segment_bytes: 1, segment_age: Duration::from_secs(86_400) };
    // Retain nothing: any candidate at all will be deleted, so only the exclusion can save it.
    let retention = Retention { max_total_bytes: 0, keep_segments: 0 };
    let mut s = seed(tmp.path(), limits, retention);
    s.compression = Compression::Enabled;
    let sink = OperationalSink::start(s);
    let first = sink.bundle_dir().expect("recording");
    write_pass(&sink, 1); // crosses the byte budget: rotates at the boundary
    let live = sink.bundle_dir().expect("still recording");
    assert_ne!(first, live, "the pass boundary must have rotated");

    // The worker owns the schedule; wait until it has dealt with the sealed segment.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while first.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!first.exists(), "the sealed segment was compressed and then pruned");
    assert!(
        live.join("events.jsonl").exists(),
        "the bundle being written survived a sweep that was allowed to keep nothing"
    );
    write_pass(&sink, 2);
    assert_eq!(sink.status().phase, Phase::Recording, "and recording carried on");
    sink.finish(RunOutcome::Completed, true);
}

/// Retention deletes the oldest evidence, not the lowest-numbered.
///
/// Segment numbers restart at zero with every process, so the newest session's `seg-0000` sorts
/// ahead of the previous session's `seg-0047` by name. Ordering by name deleted every fresh
/// segment and kept sixteen days of stale ones.
#[test]
fn retention_orders_by_age_not_by_segment_number() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (l, r) = generous();

    let old = OperationalSink::start(seed(tmp.path(), l, r));
    write_pass(&old, 1);
    let old_dir = old.bundle_dir().expect("recording");
    old.finish(RunOutcome::Completed, true);
    // A long-lived previous session ends on a high segment number.
    let old_dir = {
        let to = tmp.path().join("seg-0047-0000000000000000000000000000000f");
        std::fs::rename(&old_dir, &to).expect("rename");
        to
    };

    std::thread::sleep(Duration::from_millis(5)); // distinct start times
    let new = OperationalSink::start(seed(tmp.path(), l, r));
    write_pass(&new, 1);
    let new_dir = new.bundle_dir().expect("recording");
    new.finish(RunOutcome::Completed, true);
    assert!(new_dir < old_dir, "precondition: the newer segment sorts first by name");

    let pruned =
        segments::prune(tmp.path(), None, Retention { max_total_bytes: u64::MAX, keep_segments: 1 })
            .expect("prune");
    assert_eq!(pruned.removed, vec![old_dir.clone()], "the older session goes first");
    assert!(new_dir.exists(), "and the newest evidence is what survives");
}

/// A bundle removed out from under a live writer is lost, and must be *seen* to be lost.
///
/// The writer used to `create_dir_all` before each artifact, quietly rebuilding a directory of
/// snapshots with no event stream while appends went to an unlinked inode — and status kept
/// reading "recording" for a segment that no longer existed.
#[test]
fn a_bundle_deleted_mid_run_degrades_instead_of_reappearing() {
    let tmp = tempfile::TempDir::new().expect("tmp");
    let (l, r) = generous();
    let sink = OperationalSink::start(seed(tmp.path(), l, r));
    write_pass(&sink, 1);
    let dir = sink.bundle_dir().expect("recording");

    std::fs::remove_dir_all(&dir).expect("delete the live bundle");
    write_pass(&sink, 2);

    assert_eq!(sink.status().phase, Phase::Degraded, "the loss is reported");
    assert!(!dir.exists(), "and nothing rebuilt a bundle with no event stream");
}
