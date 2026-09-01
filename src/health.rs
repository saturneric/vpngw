//! Health reporting.
//!
//! This used to inspect the kernel itself — reading the nft ruleset, dumping links, opening a
//! TCP connection to our own resolver — on every probe, while the reconcile path performed a
//! second, subtly different set of checks. Two sources of truth for "is this working" is one
//! too many: they could and did disagree, and each had its own blind spot (link existence was
//! read as a live tunnel; policy rules were never checked at all).
//!
//! Now there is one observer. The controller observes the kernel each pass and publishes a
//! [`ControllerStatus`]; this module only projects that into the API's shape. A probe costs a
//! read of a watch channel.

use serde::Serialize;

use crate::controller::state::{ControllerStatus, Phase, Planes, UpstreamHealth};

/// Per-plane health, an overall verdict, and the running build id.
#[derive(Debug, Clone, Serialize)]
pub struct Health {
    /// True only when the controller has converged on the current desired state and every
    /// plane is up.
    pub healthy: bool,
    pub version: &'static str,
    pub git_sha: &'static str,
    pub planes: Planes,
    /// Convergence state, so a probe can distinguish "still settling" from "broken".
    pub phase: Phase,
    pub desired_generation: u64,
    pub observed_generation: u64,
    pub upstreams: Vec<UpstreamHealth>,
}

/// Project the controller's published status into the health DTO.
///
/// `None` means the kernel planes aren't running (`--no-kernel`), in which case there is
/// nothing to be healthy or unhealthy about — report healthy so a dev instance's probe passes.
pub fn from_status(status: Option<&ControllerStatus>) -> Health {
    match status {
        Some(s) => Health {
            healthy: s.healthy(),
            version: crate::VERSION,
            git_sha: crate::GIT_SHA,
            planes: s.planes.clone(),
            phase: s.phase,
            desired_generation: s.desired_generation,
            observed_generation: s.observed_generation,
            upstreams: s.upstreams.clone(),
        },
        None => Health {
            healthy: true,
            version: crate::VERSION,
            git_sha: crate::GIT_SHA,
            planes: Planes {
                device: false,
                traffic: false,
                routing: false,
                firewall: false,
                resolver: true,
            },
            phase: Phase::Converged,
            desired_generation: 0,
            observed_generation: 0,
            upstreams: Vec::new(),
        },
    }
}
