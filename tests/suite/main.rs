//! Every integration test that needs no privileges, as one binary.
//!
//! Each file under `tests/` used to be its own test binary, and each of those statically links
//! the whole crate and its dependency tree — so a one-line change relinked it twenty-odd times.
//! The files are modules here instead; a test is named `<file>::<test>`, so filtering by file
//! still works (`cargo test --test suite resolver::`).
//!
//! Two tests stay out on purpose: `srs_props` installs a process-wide `#[global_allocator]`
//! that must not wrap anything else, and `e3_soak` belongs to its own scheduled job. The
//! root-only tiers are `tests/kernel`.

#[path = "../common/mod.rs"]
mod common;
#[path = "../common/tier.rs"]
#[macro_use]
mod tier;

mod api;
mod config_apply;
mod controller;
mod controller_matrix;
mod e3_scenarios;
mod evidence_operational;
mod flows;
mod integration;
mod plan_audit;
mod platform;
mod resolver;
mod rules_api;
mod sensitivity_controller;
mod verify_controller;
mod verify_fixtures;
