//! The in-memory kernel, re-exported from the library.
//!
//! It lives in `vpngw::verify::harness` rather than here because more than the test binaries
//! need it: `vpngw-test scenario --backend fake` drives the same kernel, and two copies of a
//! stand-in kernel is exactly the drift this file used to be.
pub use vpngw::verify::harness::fake_kernel::*;
