//! `vpngw` library crate.
//!
//! The daemon's control-plane logic lives here so it can be exercised by unit tests,
//! integration tests (`tests/`), and benchmarks (`benches/`). The `vpngw` binary
//! (`src/main.rs`) is a thin CLI wrapper over these modules.

pub mod actors;
pub mod api;
pub mod config;
pub mod controller;
pub mod dns;
pub mod health;
pub mod net;
pub mod platform;
pub mod netlink;
pub mod ruleset;
pub mod state;
pub mod trace;
pub mod verify;
pub mod wg;

/// The crate version (`Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The short git commit the binary was built from (with a `-dirty` suffix if the tree
/// had uncommitted changes at build time). Set by `build.rs`; `"unknown"` if git was
/// unavailable during the build (e.g. `.git` excluded from the Docker context).
pub const GIT_SHA: &str = env!("VPNGW_GIT_SHA");

/// Human-readable build id: `"<version> (<git-sha>)"`. Used for `--version` and the
/// `/api/version` + `/api/health` endpoints.
pub fn build_id() -> String {
    format!("{VERSION} ({GIT_SHA})")
}
