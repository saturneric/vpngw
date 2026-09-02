//! Verification support inside the daemon.
//!
//! The evidence *schema*, writer, reader and verifier live in the `vpngw-evidence` crate, which
//! deliberately cannot see this one. What lives here is everything that needs to know about
//! both sides: the projections from the daemon's types into evidence records, and the harness
//! that drives real scenarios.

pub mod convert;
pub mod harness;
pub mod operational;
pub mod segments;
