//! The on-disk shape of one run's evidence.
//!
//! ```text
//! evidence/<run-id>/
//!   meta.json          identity, provenance, hashes, and whether the bundle is complete
//!   config.yaml        the configuration, with secrets already redacted by their own types
//!   capabilities.json  what the environment could actually do
//!   scenario.json      policy intent and per-flow expectations
//!   policy-plan.json   the initial desired state
//!   plans/             later generations
//!   events.jsonl       the trace, one JSON object per line
//!   snapshots/         observed kernel state, referenced by id from the trace
//!   artifacts/         independent readbacks (ip rule, ip route, nft list)
//!   packets/           reserved for captures
//!   verdict.json       the verifier's report, written by `vpngw-test verify`
//! ```
//!
//! Everything except `verdict.json` is written during the run; the verdict is produced later,
//! from the rest, and adding it does not change what it was derived from.
//!
//! The layout is defined here rather than assembled by each producer, so a bundle from the
//! daemon, from a fake-kernel test and from a namespace scenario are the same shape and the
//! same reader handles all three.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::hash::ContentHash;
use crate::ids::{RunId, ScenarioId, Seed, SnapshotId};
use crate::schema::{BuildInfo, EvidenceSource, HostInfo, WallTime};

/// Paths within one bundle.
#[derive(Debug, Clone)]
pub struct BundleLayout {
    root: PathBuf,
}

impl BundleLayout {
    pub fn new(root: impl Into<PathBuf>) -> BundleLayout {
        BundleLayout { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn meta(&self) -> PathBuf {
        self.root.join("meta.json")
    }

    pub fn events(&self) -> PathBuf {
        self.root.join(EVENTS)
    }

    pub fn verdict(&self) -> PathBuf {
        self.root.join("verdict.json")
    }

    /// Absolute path for a bundle-relative name.
    pub fn resolve(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// Bundle-relative path of one snapshot.
    pub fn snapshot_rel(id: SnapshotId) -> String {
        format!("snapshots/kernel-{:06}.json", id.0)
    }

    /// Bundle-relative path of one generation's plan. Generation 1 is the bundle's
    /// `policy-plan.json`, so the common single-generation run has its desired state in the
    /// obvious place.
    pub fn plan_rel(generation: u64) -> String {
        if generation <= 1 {
            "policy-plan.json".to_string()
        } else {
            format!("plans/plan-g{generation}.json")
        }
    }

    /// Create the directories a run writes into.
    pub fn create_dirs(&self) -> std::io::Result<()> {
        for d in ["", "snapshots", "plans", "artifacts", "packets"] {
            std::fs::create_dir_all(self.root.join(d))?;
        }
        Ok(())
    }
}

/// The events file, relative to the bundle root.
pub const EVENTS: &str = "events.jsonl";
/// The configuration, relative to the bundle root.
pub const CONFIG: &str = "config.yaml";
/// The environment's capabilities, relative to the bundle root.
pub const CAPABILITIES: &str = "capabilities.json";
/// The scenario description, relative to the bundle root.
pub const SCENARIO: &str = "scenario.json";

/// Whether a bundle can be trusted to be complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BundleStatus {
    /// Written at the start and replaced at the end. A bundle still saying this was killed.
    InProgress,
    Complete,
    /// Recording itself failed. The run may have been fine; its evidence is not, and a verdict
    /// drawn from it would be an opinion rather than a finding.
    Unverifiable { reason: String },
}

/// Digest of the event stream, so truncation or tampering is detectable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsMeta {
    pub count: u64,
    pub last_seq: u64,
    pub sha256: ContentHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactMeta {
    pub path: String,
    pub sha256: ContentHash,
}

/// A bundle's identity and provenance.
///
/// Everything needed to diagnose a CI failure without reproducing it: which code, which
/// harness, which host, which seed, and whether the evidence is whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub schema_version: u32,
    pub run_id: RunId,
    pub scenario_id: ScenarioId,
    pub seed: Seed,
    pub source: EvidenceSource,
    pub software: BuildInfo,
    pub harness_rev: String,
    pub host: HostInfo,
    pub started_wall: Option<WallTime>,
    pub finished_wall: Option<WallTime>,
    pub config_sha256: Option<ContentHash>,
    /// The initial policy's identity.
    pub plan_hash: Option<ContentHash>,
    pub events: EventsMeta,
    pub artifacts: Vec<ArtifactMeta>,
    pub status: BundleStatus,
    /// What wrote this bundle. The positive discriminator retention needs before it deletes
    /// anything: "contains a meta.json" identifies nothing, and every other field here is
    /// either a bare integer or a value some other tool could plausibly produce.
    ///
    /// `Option` with a default so v1 bundles, which predate it, still read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    /// The daemon process this segment belongs to, stable across its rotations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// Position within that session, from 0. With `session_id` this orders segments without
    /// any segment needing to name its successor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<u32>,
}

/// The value [`Meta::producer`] carries in every bundle this crate writes.
pub const PRODUCER: &str = "vpngw-evidence";

impl Meta {
    pub fn is_complete(&self) -> bool {
        self.status == BundleStatus::Complete
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_generations_plan_lives_at_the_obvious_path() {
        assert_eq!(BundleLayout::plan_rel(1), "policy-plan.json");
        assert_eq!(BundleLayout::plan_rel(0), "policy-plan.json");
        assert_eq!(BundleLayout::plan_rel(2), "plans/plan-g2.json");
    }

    #[test]
    fn snapshot_paths_sort_in_observation_order() {
        let a = BundleLayout::snapshot_rel(SnapshotId(2));
        let b = BundleLayout::snapshot_rel(SnapshotId(10));
        assert_eq!(a, "snapshots/kernel-000002.json");
        // Zero padding, so a directory listing reads in the order things happened.
        assert!(a < b);
    }
}
