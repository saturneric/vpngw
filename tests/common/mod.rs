//! Shared test fixtures.
//!
//! The fixtures themselves now live in `vpngw::verify::harness::plans`, so `src/` and the test
//! binaries share one definition instead of drifting copies. This stays as the import path
//! every test binary already uses.

#![allow(dead_code)]

pub mod fake_kernel; // each test binary uses a different subset
pub mod matrix;

pub use vpngw::verify::harness::plans::*;
