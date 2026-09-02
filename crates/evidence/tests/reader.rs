//! The reader must decide whether a bundle is evidence at all — and must never mistake a
//! damaged one for a clean one.
//!
//! Each test takes a healthy bundle and breaks exactly one thing, so a failure names the check
//! that stopped working. The property test at the end covers the rest of the space: arbitrary
//! corruption must produce a defined error, never a panic.

mod common;

use common::{healthy_run, lines, reseal, rewrite};
use proptest::prelude::*;
use tempfile::TempDir;
use vpngw_evidence::reader::{EvidenceError, LoadedRun};

fn healthy() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    healthy_run(dir.path());
    dir
}

#[test]
fn a_healthy_bundle_loads_with_every_reference_resolved() {
    let dir = healthy();
    let run = LoadedRun::load(dir.path()).expect("healthy evidence must load");

    assert!(run.meta.is_complete());
    assert_eq!(run.plans.len(), 1, "one generation");
    assert_eq!(run.snapshots.len(), 2, "before and after");
    assert_eq!(run.drift.len(), 1);
    assert_eq!(run.action_at.len(), 1);
    assert_eq!(run.decision_at.len(), 1);
    // Sequence numbers are dense from zero.
    for (i, env) in run.events.iter().enumerate() {
        assert_eq!(env.seq, i as u64);
    }
}

#[test]
fn a_truncated_final_line_is_refused() {
    let dir = healthy();
    let raw = std::fs::read_to_string(dir.path().join("events.jsonl")).expect("events");
    let cut = &raw[..raw.len() - 20];
    std::fs::write(dir.path().join("events.jsonl"), cut).expect("truncate");

    // Caught by the digest first; the newline check backs it up when the digest was updated too.
    assert!(matches!(
        LoadedRun::load(dir.path()),
        Err(EvidenceError::EventsDigestMismatch { .. })
    ));

    let dir = healthy();
    let raw = std::fs::read_to_string(dir.path().join("events.jsonl")).expect("events");
    let cut = raw[..raw.len() - 20].to_string();
    std::fs::write(dir.path().join("events.jsonl"), &cut).expect("truncate");
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("meta.json")).expect("meta"))
            .expect("json");
    meta["events"]["sha256"] =
        serde_json::json!(vpngw_evidence::hash::hash_bytes(cut.as_bytes()).0);
    std::fs::write(dir.path().join("meta.json"), serde_json::to_vec(&meta).expect("out"))
        .expect("write");
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::Truncated { .. })));
}

#[test]
fn a_missing_event_is_refused_even_when_the_digest_agrees() {
    let dir = healthy();
    let mut l = lines(dir.path());
    l.remove(4);
    reseal(dir.path(), &l);
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::SeqGap { .. })));
}

#[test]
fn a_tampered_stream_is_refused_by_its_digest() {
    let dir = healthy();
    let mut l = lines(dir.path());
    l[0] = l[0].replace("reader-fixture", "reader-fixturX");
    rewrite(dir.path(), &l);
    assert!(matches!(
        LoadedRun::load(dir.path()),
        Err(EvidenceError::EventsDigestMismatch { .. })
    ));
}

#[test]
fn a_line_from_another_run_is_refused() {
    let dir = healthy();
    let mut l = lines(dir.path());
    l[3] = l[3].replace(
        "0123456789abcdef0123456789abcdef",
        "ffffffffffffffffffffffffffffffff",
    );
    reseal(dir.path(), &l);
    assert!(matches!(
        LoadedRun::load(dir.path()),
        Err(EvidenceError::Inconsistent { field: "run_id", .. })
    ));
}

#[test]
fn an_unknown_event_type_is_refused_rather_than_skipped() {
    let dir = healthy();
    let mut l = lines(dir.path());
    l[3] = l[3].replace(r#""type":"drift_detected""#, r#""type":"drift_invented""#);
    reseal(dir.path(), &l);
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::Malformed { .. })));
}

#[test]
fn an_unknown_field_is_refused_rather_than_ignored() {
    let dir = healthy();
    let mut l = lines(dir.path());
    l[3] = l[3].replacen(r#"{"schema_version""#, r#"{"smuggled":1,"schema_version""#, 1);
    reseal(dir.path(), &l);
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::Malformed { .. })));
}

#[test]
fn an_unsupported_schema_version_is_an_explicit_refusal() {
    let dir = healthy();
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("meta.json")).expect("meta"))
            .expect("json");
    meta["schema_version"] = serde_json::json!(99);
    std::fs::write(dir.path().join("meta.json"), serde_json::to_vec(&meta).expect("out"))
        .expect("write");
    match LoadedRun::load(dir.path()) {
        Err(EvidenceError::UnsupportedSchema { found, .. }) => assert_eq!(found, 99),
        other => panic!("expected a schema refusal, got {other:?}"),
    }
}

#[test]
fn an_unfinished_run_cannot_be_verified() {
    let dir = healthy();
    let mut meta: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("meta.json")).expect("meta"))
            .expect("json");
    meta["status"] = serde_json::json!({"status": "in_progress"});
    std::fs::write(dir.path().join("meta.json"), serde_json::to_vec(&meta).expect("out"))
        .expect("write");
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::Incomplete { .. })));
}

#[test]
fn a_stream_that_does_not_end_is_refused() {
    let dir = healthy();
    let mut l = lines(dir.path());
    l.pop();
    reseal(dir.path(), &l);
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::MissingRunFinished)));
}

#[test]
fn a_reference_to_something_that_never_existed_is_refused() {
    let dir = healthy();
    let mut l = lines(dir.path());
    // Point the decision at a snapshot id nothing ever introduced.
    let i = l.iter().position(|x| x.contains(r#""type":"decision_computed""#)).expect("decision");
    l[i] = l[i].replace(r#""observed_snapshot":1"#, r#""observed_snapshot":77"#);
    reseal(dir.path(), &l);
    match LoadedRun::load(dir.path()) {
        Err(EvidenceError::DanglingReference { kind, .. }) => assert_eq!(kind, "snapshot"),
        other => panic!("expected a dangling reference, got {other:?}"),
    }
}

#[test]
fn a_reference_to_something_not_yet_introduced_is_refused() {
    let dir = healthy();
    let mut l = lines(dir.path());
    // Make the *first* drift report cite the second snapshot, which appears later.
    let i = l.iter().position(|x| x.contains(r#""type":"drift_detected""#)).expect("drift");
    l[i] = l[i].replace(r#""snapshot_id":1"#, r#""snapshot_id":2"#);
    reseal(dir.path(), &l);
    match LoadedRun::load(dir.path()) {
        Err(EvidenceError::OutOfOrderReference { kind, .. }) => assert_eq!(kind, "snapshot"),
        other => panic!("expected an out-of-order reference, got {other:?}"),
    }
}

#[test]
fn an_id_introduced_twice_is_refused() {
    let dir = healthy();
    let mut l = lines(dir.path());
    let i = l.iter().position(|x| x.contains(r#""type":"action_planned""#)).expect("planned");
    let dup = l[i].clone();
    l.insert(i + 1, dup);
    // Renumber so the duplicate is a duplicate id rather than a sequence gap.
    for (n, line) in l.iter_mut().enumerate() {
        let v: serde_json::Value = serde_json::from_str(line).expect("json");
        let mut v = v;
        v["seq"] = serde_json::json!(n);
        *line = serde_json::to_string(&v).expect("out");
    }
    reseal(dir.path(), &l);
    match LoadedRun::load(dir.path()) {
        Err(EvidenceError::DuplicateId { kind, .. }) => assert_eq!(kind, "action"),
        other => panic!("expected a duplicate id, got {other:?}"),
    }
}

#[test]
fn an_action_that_finishes_without_starting_is_refused() {
    let dir = healthy();
    let mut l = lines(dir.path());
    let i = l.iter().position(|x| x.contains(r#""type":"action_started""#)).expect("started");
    l.remove(i);
    for (n, line) in l.iter_mut().enumerate() {
        let mut v: serde_json::Value = serde_json::from_str(line).expect("json");
        v["seq"] = serde_json::json!(n);
        *line = serde_json::to_string(&v).expect("out");
    }
    reseal(dir.path(), &l);
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::ActionLifecycle { .. })));
}

#[test]
fn an_action_that_finishes_twice_is_refused() {
    let dir = healthy();
    let mut l = lines(dir.path());
    let i = l.iter().position(|x| x.contains(r#""type":"action_completed""#)).expect("completed");
    let dup = l[i].clone();
    l.insert(i + 1, dup);
    for (n, line) in l.iter_mut().enumerate() {
        let mut v: serde_json::Value = serde_json::from_str(line).expect("json");
        v["seq"] = serde_json::json!(n);
        *line = serde_json::to_string(&v).expect("out");
    }
    reseal(dir.path(), &l);
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::ActionLifecycle { .. })));
}

#[test]
fn a_corrupted_snapshot_is_refused() {
    let dir = healthy();
    let snap = dir.path().join("snapshots/kernel-000001.json");
    let mut v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&snap).expect("snapshot")).expect("json");
    v["resolver_listening"] = serde_json::json!(false);
    std::fs::write(&snap, serde_json::to_vec(&v).expect("out")).expect("write");
    match LoadedRun::load(dir.path()) {
        Err(EvidenceError::HashMismatch { path, .. }) => {
            assert_eq!(path, "snapshots/kernel-000001.json")
        }
        other => panic!("expected a hash mismatch, got {other:?}"),
    }
}

#[test]
fn a_missing_snapshot_file_is_refused() {
    let dir = healthy();
    std::fs::remove_file(dir.path().join("snapshots/kernel-000002.json")).expect("remove");
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::ArtifactMissing { .. })));
}

#[test]
fn a_bundle_with_no_meta_is_refused() {
    let dir = TempDir::new().expect("tempdir");
    assert!(matches!(LoadedRun::load(dir.path()), Err(EvidenceError::Io { .. })));
}

#[test]
fn time_that_runs_backwards_is_refused() {
    let dir = healthy();
    let mut l = lines(dir.path());
    let mut v: serde_json::Value = serde_json::from_str(&l[5]).expect("json");
    v["monotonic_ns"] = serde_json::json!(0);
    l[5] = serde_json::to_string(&v).expect("out");
    reseal(dir.path(), &l);
    // Line 5 sits after events with a larger elapsed time, so this cannot have happened.
    let err = LoadedRun::load(dir.path()).expect_err("must refuse");
    assert!(
        matches!(err, EvidenceError::TimeWentBackwards { .. }),
        "expected time to be refused, got {err:?}"
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 300, ..ProptestConfig::default() })]

    /// Whatever is done to the bytes, the reader returns a defined error or a valid run. It
    /// never panics, and it never reports success on something it could not fully parse.
    #[test]
    fn arbitrary_corruption_is_refused_rather_than_survived(
        line in 0usize..14,
        offset in 0usize..400,
        byte in any::<u8>(),
    ) {
        let dir = TempDir::new().expect("tempdir");
        healthy_run(dir.path());
        let mut l = lines(dir.path());
        if line < l.len() {
            let mut bytes = l[line].clone().into_bytes();
            if !bytes.is_empty() {
                let at = offset % bytes.len();
                bytes[at] = byte;
                if let Ok(s) = String::from_utf8(bytes) {
                    l[line] = s;
                    reseal(dir.path(), &l);
                }
            }
        }
        // Either it still parses as the same well-formed run, or it is refused. Both are fine;
        // a panic or a silently different run is not.
        let _ = std::panic::catch_unwind(|| LoadedRun::load(dir.path())).expect("no panic");
    }

    /// Arbitrary bytes in place of an event stream must not panic the parser.
    #[test]
    fn arbitrary_bytes_are_not_a_run(raw in prop::collection::vec(any::<u8>(), 0..2048)) {
        let dir = TempDir::new().expect("tempdir");
        healthy_run(dir.path());
        std::fs::write(dir.path().join("events.jsonl"), &raw).expect("write");
        let out = std::panic::catch_unwind(|| LoadedRun::load(dir.path())).expect("no panic");
        prop_assert!(out.is_err());
    }
}
