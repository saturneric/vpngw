//! Proving the lab is gone, rather than assuming the teardown command worked.
//!
//! `Topology::teardown()` has always run on drop and nothing has ever checked it. That is the
//! same class of mistake as a tier that skips itself: the command returned zero, the log says
//! nothing, and the next run inherits a namespace, a stray veth in the host, or a listener
//! process still holding a socket. The failure that produces is not a clean red — it is the
//! *next* scenario grading a packet that arrived at a listener left over from the last one.
//!
//! So teardown is followed by a reading, taken with `ip`, and the reading is an assertion.
//!
//! # What "owned" means here, and what it does not
//!
//! Everything this module removes is matched against the [`OWNED_PREFIX`] naming scheme. It will
//! not delete a namespace, link or process it cannot prove belongs to a lab — the same rule the
//! daemon's own reconciliation follows, for the same reason: leaking a namespace is recoverable
//! and destroying somebody else's is not.
//!
//! # Why the names are fixed rather than run-scoped
//!
//! A run-scoped suffix would let two labs coexist. They cannot anyway: the tiers share the
//! kernel's nftables state and the host's link namespace, which is why the kernel jobs run
//! `--test-threads=1`. Fixed names buy something a suffix would cost — a *later* run can find
//! and clean up what an earlier crashed one left, because it knows what to look for. Defensive
//! pre-cleanup plus this reading is the isolation; unique names would only have moved the
//! collision from "the namespace already exists" to "nobody ever collects the debris".

use serde::Serialize;

use super::spec::LabSpec;
use crate::verify::harness::topology::sh;

/// Every namespace, link and file a lab owns begins with this.
pub const OWNED_PREFIX: &str = "vpngw-e2e";
/// The probe interface `deployment::wireguard_available` creates in the host namespace.
pub const WG_PROBE: &str = "vpngw-wgprobe";

/// What a lab left behind.
///
/// Empty is the only acceptable value after a teardown, and every field is listed separately
/// because they have different causes: a surviving namespace is a failed `ip netns del`, a
/// surviving host link is a veth whose peer move failed halfway, and a surviving process is a
/// listener whose parent died before it could be killed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Residue {
    pub namespaces: Vec<String>,
    /// Links left in the *host* namespace. A veth half whose peer never made it into a
    /// namespace stays here and outlives every `ip netns del`.
    pub host_links: Vec<String>,
    /// Listener/sender processes still running.
    pub processes: Vec<String>,
    /// Configuration files the builder wrote under the temp directory.
    pub files: Vec<String>,
}

impl Residue {
    pub fn is_empty(&self) -> bool {
        self.namespaces.is_empty()
            && self.host_links.is_empty()
            && self.processes.is_empty()
            && self.files.is_empty()
    }

    /// A report a failing assertion can print verbatim.
    pub fn human(&self) -> String {
        if self.is_empty() {
            return "no residue".to_string();
        }
        let mut s = String::from("the lab left state behind:\n");
        for (what, items) in [
            ("namespace", &self.namespaces),
            ("host link", &self.host_links),
            ("process", &self.processes),
            ("file", &self.files),
        ] {
            for i in items {
                s.push_str(&format!("  {what}: {i}\n"));
            }
        }
        s.push_str(
            "Each of these outlives the run that made it, so the next scenario would grade \
             packets against listeners and interfaces it did not create.\n",
        );
        s
    }
}

/// Read what is currently left over, without changing anything.
///
/// Takes no `LabSpec`: the point is to find debris a *crashed* run left, and a crashed run's
/// spec is not available. The prefix is the only thing that can be relied on.
pub fn residue() -> Residue {
    Residue {
        namespaces: owned_namespaces(),
        host_links: owned_host_links(),
        processes: owned_processes(),
        files: owned_files(),
    }
}

/// Remove everything a lab owns, whether or not this process created it.
///
/// Called before a build rather than only after a run, because the state that matters most is
/// what a *previous* crashed run left: `ip netns add` on a name that already exists fails, and
/// the run would report a broken environment instead of cleaning one.
pub fn teardown(spec: &LabSpec) {
    // The spec's own namespaces first, so a lab with an unusual name still goes even if the
    // prefix scan somehow misses it.
    for ns in spec.namespaces() {
        let _ = sh(&format!("ip netns del {ns} 2>/dev/null || true"));
    }
    teardown_owned();
}

/// Remove every lab-owned object found by scanning, with no spec to consult.
pub fn teardown_owned() {
    for ns in owned_namespaces() {
        let _ = sh(&format!("ip netns del {ns} 2>/dev/null || true"));
    }
    for link in owned_host_links() {
        let _ = sh(&format!("ip link del {link} 2>/dev/null || true"));
    }
    for f in owned_files() {
        let _ = std::fs::remove_file(&f);
    }
}

fn owned_namespaces() -> Vec<String> {
    // `ip netns list` prints `name (id: N)`, so take the first field.
    sh("ip netns list 2>/dev/null || true")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|n| n.starts_with(OWNED_PREFIX))
        .map(str::to_string)
        .collect()
}

/// Links in the host namespace that a lab created.
///
/// Only the WireGuard capability probe and the *host-visible* halves of veth pairs whose move
/// into a namespace failed. A veth that reached its namespace is destroyed with it, so a name
/// appearing here is always evidence of a half-finished build.
fn owned_host_links() -> Vec<String> {
    let out = sh("ip -o link show 2>/dev/null || true").unwrap_or_default();
    out.lines()
        .filter_map(|l| l.split(':').nth(1))
        .map(|n| n.split('@').next().unwrap_or(n).trim().to_string())
        .filter(|n| n == WG_PROBE || n.starts_with(OWNED_PREFIX))
        .collect()
}

/// Harness processes still running.
///
/// Matched on the `vpngw-test` subcommands the harness spawns rather than on the binary alone,
/// so a developer's own `vpngw-test verify` in another terminal is not reported as debris.
fn owned_processes() -> Vec<String> {
    let out = sh(
        "ps -eo pid=,args= 2>/dev/null | grep -E 'vpngw-test (listen|send|load)' \
         | grep -v grep || true",
    )
    .unwrap_or_default();
    out.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect()
}

fn owned_files() -> Vec<String> {
    let dir = std::env::temp_dir();
    let Ok(entries) = std::fs::read_dir(&dir) else { return Vec::new() };
    entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().to_string();
            let ours = name.starts_with("vpngw-lab-") || name.starts_with("vpngw-e2e-");
            ours.then(|| e.path().display().to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty reading is what a clean host produces, and it reports itself as such.
    #[test]
    fn an_empty_residue_says_so() {
        let r = Residue::default();
        assert!(r.is_empty());
        assert_eq!(r.human(), "no residue");
    }

    /// A non-empty reading names every item and says why it matters.
    #[test]
    fn residue_is_reported_item_by_item() {
        let r = Residue {
            namespaces: vec!["vpngw-e2e-gw".into()],
            host_links: vec!["vpngw-wgprobe".into()],
            processes: vec!["4242 vpngw-test listen --port 4444".into()],
            files: vec!["/tmp/vpngw-lab-client.conf".into()],
        };
        assert!(!r.is_empty());
        let h = r.human();
        for needle in ["vpngw-e2e-gw", "vpngw-wgprobe", "4242", "client.conf"] {
            assert!(h.contains(needle), "{h}");
        }
    }

    /// Every namespace the spec builds is inside the owned prefix, so a scan can find debris a
    /// crashed run left without having the spec that made it.
    #[test]
    fn every_lab_namespace_is_within_the_owned_prefix() {
        use super::super::spec::{LabSpec, Template};
        use crate::verify::harness::plans;
        let plan = plans::plan_for(&plans::two_upstream());
        let spec = LabSpec::from_plan(&plan, Template::FullLab);
        assert!(spec.namespaces().len() >= 5, "{:?}", spec.namespaces());
        for ns in spec.namespaces() {
            assert!(
                ns.starts_with(OWNED_PREFIX),
                "{ns} is outside {OWNED_PREFIX}, so a defensive clean-up could never find it"
            );
        }
    }
}
