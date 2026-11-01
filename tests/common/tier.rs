//! Proving a tier ran, rather than hoping it did.
//!
//! Every kernel-facing test in this suite is `#[ignore]`d and additionally skips itself when the
//! environment cannot provide what it needs. That is the right behaviour on a laptop and a
//! liability in CI, because a skip and a pass look identical: the job goes green whether the
//! packet tier proved something or never ran. Three of these tiers were, until this existed,
//! silently doing nothing in the official kernel job — `wireguard-tools` was not installed, so
//! every WireGuard test skipped itself and reported success.
//!
//! So a skip is recorded rather than merely printed, and a tier can be *required*: set
//! `VPNGW_REQUIRE_TIER` to a comma-separated list (or `all`) and a test that would have skipped
//! panics instead. CI requires everything it installed the tools for; a laptop requires nothing
//! and still leaves a marker saying what it skipped and why.
//!
//! # Two kinds of skip, and they are not the same problem
//!
//! * [`Skip::Capability`] — this environment genuinely cannot do it: no namespaces, no
//!   WireGuard in the kernel. Nobody's fault, and nothing to fix in CI.
//! * [`Skip::Infra`] — it could, but something is missing that was supposed to be there: a
//!   package the image should carry, a binary the job should have built. That is a broken
//!   pipeline wearing a skip's clothing, and it is the failure this module exists to surface.
//!
//! `scripts/check-tiers.sh` reads the markers afterwards and exits differently for each.

#![allow(dead_code)]

use std::path::PathBuf;

/// A body of tests that needs something the machine may not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    /// The controller over an in-memory kernel. Needs nothing; the marker only proves the
    /// binary ran at all.
    E0,
    SrsProps,
    KernelRouting,
    KernelPackets,
    E2eDataplane,
    E2eEvidence,
    E2eLifecycle,
    /// E3 over a fake backend: ordered sequences in an ordinary `cargo test`.
    E3Scenarios,
    /// E3 over a real kernel: the same sequences, real namespaces and real packets.
    ///
    /// Named for the file that runs it. It used to be `E2eScenarios`/`e2e_scenarios`, the
    /// one place a test binary and its tier disagreed, which made `check-tiers.sh` look
    /// like it was vouching for a tier that does not exist.
    E3ScenariosReal,
    /// E3 under bounded concurrent load: many simultaneous flows, real kernel.
    E3Concurrency,
    /// E3 repeated and larger, looking for what accumulates. Run by hand, never on a push.
    E3Soak,
}

impl Tier {
    pub fn name(self) -> &'static str {
        match self {
            Tier::E0 => "e0",
            Tier::SrsProps => "srs_props",
            Tier::KernelRouting => "kernel_routing",
            Tier::KernelPackets => "kernel_packets",
            Tier::E2eDataplane => "e2e_dataplane",
            Tier::E2eEvidence => "e2e_evidence",
            Tier::E2eLifecycle => "e2e_lifecycle",
            Tier::E3Scenarios => "e3_scenarios",
            Tier::E3ScenariosReal => "e3_scenarios_real",
            Tier::E3Concurrency => "e3_concurrency",
            Tier::E3Soak => "e3_soak",
        }
    }
}

/// Why a test is not going to run.
#[derive(Debug, Clone)]
pub enum Skip {
    /// The environment cannot provide it. Expected on an unprivileged machine.
    Capability(String),
    /// The environment should have provided it. A missing package or an unbuilt binary.
    Infra(String),
}

impl Skip {
    fn class(&self) -> &'static str {
        match self {
            Skip::Capability(_) => "capability",
            Skip::Infra(_) => "infra",
        }
    }

    fn reason(&self) -> &str {
        match self {
            Skip::Capability(r) | Skip::Infra(r) => r,
        }
    }
}

fn markers_dir() -> PathBuf {
    match std::env::var_os("VPNGW_TIER_MARKERS") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/tier-markers"),
    }
}

/// Whether this tier was demanded by whoever started the run.
fn required(tier: Tier) -> bool {
    let Some(list) = std::env::var_os("VPNGW_REQUIRE_TIER") else { return false };
    let list = list.to_string_lossy().to_string();
    list.split(',').map(str::trim).any(|t| t == "all" || t == tier.name())
}

/// Leave a record that this test ran, or did not, and why.
fn mark(tier: Tier, test: &str, skip: Option<&Skip>) {
    let dir = markers_dir().join(tier.name());
    if std::fs::create_dir_all(&dir).is_err() {
        return; // a missing marker must never be the reason a test fails
    }
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = serde_json::json!({
        "tier": tier.name(),
        "test": test,
        "status": if skip.is_some() { "skipped" } else { "ran" },
        "class": skip.map(|s| s.class()),
        "reason": skip.map(|s| s.reason()),
        "pid": std::process::id(),
        "at": at,
    });
    let file = dir.join(format!("{}.json", test.replace("::", ".")));
    let _ = std::fs::write(file, serde_json::to_vec_pretty(&record).unwrap_or_default());
}

/// Decide whether a test may run here, and record the decision either way.
///
/// The marker is written *before* the body runs, so a test that panics still leaves a `ran`
/// record — cargo's exit code is what distinguishes a failure from a skip, and conflating the
/// two is the confusion this whole module exists to remove.
pub fn gate(tier: Tier, test: &str, probe: impl FnOnce() -> Result<(), Skip>) -> bool {
    match probe() {
        Ok(()) => {
            mark(tier, test, None);
            eprintln!("TIER-RUN {} {test}", tier.name());
            true
        }
        Err(skip) => {
            mark(tier, test, Some(&skip));
            eprintln!("TIER-SKIP {} {} {}", tier.name(), skip.class(), skip.reason());
            assert!(
                !required(tier),
                "TIER-REQUIRED {} {test}: this run demanded the {} tier and it skipped \
                 ({}: {}). A green job that did not run the tier it was asked for is worse \
                 than a red one.",
                tier.name(),
                tier.name(),
                skip.class(),
                skip.reason()
            );
            false
        }
    }
}

/// Skip this test unless the environment can host it, naming the test from its own path.
#[macro_export]
macro_rules! require_tier {
    ($tier:expr, $probe:expr) => {{
        fn __here() {}
        let path = std::any::type_name_of_val(&__here);
        let name = path.trim_end_matches("::__here").rsplit("::").next().unwrap_or(path);
        if !$crate::tier::gate($tier, name, $probe) {
            return;
        }
    }};
}
