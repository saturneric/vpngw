//! E3's laboratory: a self-contained network, built from local Linux primitives.
//!
//! Nothing here reaches a VPN provider, the public internet or public DNS. Every managed target
//! is a real WireGuard tunnel to a namespace on this machine, every "internet" destination is a
//! documentation-range address answered by a listener the harness started, and the
//! system-routed LAN is a veth with a connected route in `main`.
//!
//! The three parts are kept apart on purpose:
//!
//! * [`spec`] describes what will exist, is derived from the plan the controller will be given,
//!   and is serializable — so a failure report can say what the packet was walking through.
//! * [`build`] makes it exist.
//! * [`residue`] proves it stopped existing, which is the half every harness skips.

pub mod build;
pub mod residue;
pub mod spec;

use anyhow::Result;

pub use residue::Residue;
pub use spec::{Families, LabSpec, LanSpec, TargetSpec, Template};

use crate::verify::harness::deployment::Keys;

/// A built laboratory, torn down when it is dropped.
///
/// RAII rather than an explicit teardown call, because the case that matters is the one where a
/// scenario panics: an explicit call in the happy path leaks four namespaces on every failure,
/// and the next run's defensive clean-up then destroys the evidence of what failed.
pub struct Lab {
    spec: LabSpec,
    /// Set by [`Lab::keep`], for inspecting a failure by hand.
    keep: bool,
}

impl Lab {
    /// Build the lab this spec describes.
    pub fn build(spec: LabSpec, keys: &Keys, listen_port: u16) -> Result<Lab> {
        build::build(&spec, keys, listen_port)?;
        Ok(Lab { spec, keep: std::env::var_os("VPNGW_KEEP_NAMESPACES").is_some() })
    }

    pub fn spec(&self) -> &LabSpec {
        &self.spec
    }

    /// Leave the namespaces in place when this is dropped, for inspection.
    pub fn keep(&mut self) {
        self.keep = true;
    }

    /// Tear down now and report what survived.
    ///
    /// Separate from `Drop` because a `Drop` cannot return a verdict, and "did the teardown
    /// work?" is a question a test has to be able to fail on.
    pub fn teardown_and_check(mut self) -> Residue {
        residue::teardown(&self.spec);
        self.keep = true; // already done; stop `Drop` repeating it
        residue::residue()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if !self.keep {
            residue::teardown(&self.spec);
        }
    }
}
