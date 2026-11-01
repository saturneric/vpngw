//! The kernel-facing tiers, as one binary.
//!
//! Exactly the set `scripts/test-kernel.sh` runs, which it does with `--test-threads=1`: the
//! namespaces and their nftables tables are global state. Apart from the unprivileged half of
//! `kernel_routing`, everything here is `#[ignore]`d and needs root, so a plain `cargo test`
//! runs little of it. Tier markers are keyed by tier name, not by binary, so
//! `check-tiers.sh` reads them the same as before.
//!
//! Select one tier by its module: `cargo test --test kernel e2e_dataplane:: -- --include-ignored`.

#[path = "../common/mod.rs"]
mod common;
#[path = "../common/tier.rs"]
#[macro_use]
mod tier;

mod e2e_dataplane;
mod e2e_evidence;
mod e2e_lifecycle;
mod e3_concurrency;
mod e3_scenarios_real;
mod kernel_packets;
mod kernel_routing;
