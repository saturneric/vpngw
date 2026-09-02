//! The single place a WireGuard device configuration reaches the kernel.
//!
//! `DeviceUpdate::apply` is funnelled through here so every device and peer write is recorded
//! against the authority that made it. One `apply` can carry several logical changes — a
//! freshly created upstream sets its key *and* installs its provider peer in one transaction —
//! so the caller names each of them and this records each before the syscall.
//!
//! A `clippy.toml` rule keeps `DeviceUpdate::apply` from being called anywhere else.

use anyhow::{Context, Result};
use vpngw_evidence::control::{WriteOp, WriteTarget};
use wireguard_control::{Backend, DeviceUpdate, InterfaceName};

use crate::net::authority::MutationAuthority;

/// Apply a device update, recording the writes it performs first.
///
/// Recording precedes the change, and a recording failure aborts it: a mutation that happened
/// without a record is indistinguishable from tampering.
pub fn apply_update(
    auth: &MutationAuthority,
    iface: &InterfaceName,
    update: DeviceUpdate,
    writes: &[(WriteOp, WriteTarget)],
    backend: Backend,
) -> Result<()> {
    for (op, target) in writes {
        auth.record(op.clone(), target.clone())?;
    }
    // The one door for a WireGuard device or peer write; every one above is on the record.
    #[allow(clippy::disallowed_methods)]
    update.apply(iface, backend).with_context(|| format!("applying wireguard update to {iface}"))
}

/// The device itself: its key, port or MTU.
pub fn device_write(iface: &str) -> (WriteOp, WriteTarget) {
    (WriteOp::WgDeviceSet, WriteTarget::WgDevice { iface: iface.to_string() })
}

/// One peer being added or modified.
pub fn peer_write(iface: &str, public_key: &str) -> (WriteOp, WriteTarget) {
    (
        WriteOp::WgPeerSet,
        WriteTarget::WgPeer { iface: iface.to_string(), public_key: public_key.to_string() },
    )
}

/// One peer being removed.
pub fn peer_removal(iface: &str, public_key: &str) -> (WriteOp, WriteTarget) {
    (
        WriteOp::WgPeerRemove,
        WriteTarget::WgPeer { iface: iface.to_string(), public_key: public_key.to_string() },
    )
}
