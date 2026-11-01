//! The verification harness: building real environments, injecting traffic, watching where it
//! goes, and recording all of it as evidence.
//!
//! Three tiers, in increasing order of what they can prove and of what can go wrong with them:
//!
//! * **E0** — the real controller over an in-memory kernel (`tests/suite/verify_controller.rs`).
//!   Proves the control-plane chain. Needs nothing.
//! * **E1** — real namespaces, real nftables, real policy routing, real packets, no WireGuard
//!   and no controller ([`runner::dataplane`]). Proves the data-plane chain.
//! * **E2** — the full deployment shape: the real controller creating real WireGuard devices,
//!   with clients and providers around it.
//!
//! The tiers exist so that a problem in the topology cannot masquerade as a problem in the
//! evidence layer. E0 and E1 establish that the schema, writer and verifier work before any of
//! E2's orchestration is in the picture.

pub mod corroborate;
pub mod deployment;
pub mod fake_kernel;
pub mod faults;
pub mod flows;
pub mod intent;
pub mod lab;
pub mod netns;
pub mod observer;
pub mod plans;
pub mod runner;
pub mod scenario;
pub mod topology;
