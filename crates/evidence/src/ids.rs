//! Identities.
//!
//! Correlation in this evidence model is by identity, never by timestamp proximity. Every
//! object a verifier needs to join on — a snapshot, a drift, a decision, an action, a flow —
//! carries an id that is minted once and referenced thereafter.
//!
//! Two flavours, for two different jobs:
//!
//! * **Sequential** ids ([`SnapshotId`], [`DecisionId`], [`ActionId`], [`FlowId`],
//!   [`MutationId`], [`FaultId`]) are allocated by the writer. They are unique within a run
//!   and say *which occurrence*: two structurally identical snapshots taken a second apart are
//!   deliberately different objects.
//! * **Content-derived** ids ([`DriftId`]) say *which thing*, and must be equal across
//!   observations. "The default route for table 7 is missing" seen in pass 3 and again in
//!   pass 4 is one drift, so that an action claiming to repair it can be checked against the
//!   next observation.
//!
//! A content-derived id hashes a [`StableKey`] — a hand-written canonical description of the
//! *subject* — and never the serialized record. That separation is the point: adding a
//! severity flag, a diagnostic string or a timestamp to an evidence record must not silently
//! redefine the identity of historical drift.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::hash::sha256_hex;

/// Declares a sequential, writer-allocated id: a `u64` on the wire, `prefix-000017` to a human.
macro_rules! seq_id {
    ($(#[$m:meta])* $name:ident, $prefix:literal) => {
        $(#[$m])*
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        #[serde(transparent)]
        pub struct $name(pub u64);

        impl $name {
            pub fn get(self) -> u64 {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}-{:06}", $prefix, self.0)
            }
        }
    };
}

seq_id!(
    /// One observation of the kernel. Distinct per observation, even when the state is identical.
    SnapshotId,
    "snap"
);
seq_id!(
    /// One reconcile decision: what the controller concluded from one snapshot.
    DecisionId,
    "dec"
);
seq_id!(
    /// One planned action. Stable across its attempts; retries carry an attempt number.
    ActionId,
    "act"
);
seq_id!(
    /// One injected flow.
    FlowId,
    "flow"
);
seq_id!(
    /// One kernel write, as recorded by the authority that performed it.
    MutationId,
    "mut"
);
seq_id!(
    /// One deliberately injected fault.
    FaultId,
    "fault"
);

/// A run's identity: 32 hex characters, minted once by the writer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunId(pub String);

impl RunId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Which scenario produced a run. Free-form, but stable per scenario so bundles can be grouped.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ScenarioId(pub String);

impl ScenarioId {
    pub fn new(s: impl Into<String>) -> ScenarioId {
        ScenarioId(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ScenarioId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The root of a run's randomness.
///
/// Recorded in `RunStarted` and `meta.json` so a run can be reproduced. Derived streams take a
/// labelled sub-seed rather than sharing one generator, so adding a new random decision
/// somewhere in a scenario cannot shift the values every other decision sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Seed(pub u64);

impl Seed {
    /// A labelled child seed. Deterministic in `(self, label)` and in nothing else.
    pub fn sub(&self, label: &str) -> Seed {
        let d = sha256_hex(label.as_bytes());
        // First 16 hex chars of the label digest, mixed with the parent.
        let tag = u64::from_str_radix(&d[..16], 16).unwrap_or(0);
        Seed(splitmix64(self.0 ^ tag))
    }
}

impl fmt::Display for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// A canonical description of *what a piece of state is about*, independent of how any record
/// describing it happens to be serialized.
///
/// The format is `kind|field=value|field=value`, fields in a fixed order chosen by the
/// implementor, values in their canonical text form (`IpNet`/`IpAddr` render canonically;
/// marks are lower-case `0x`-prefixed and zero-padded; table ids and priorities are decimal).
/// It is intended to be greppable in a report, so it is text rather than an opaque digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StableKey(pub String);

impl StableKey {
    /// Start a key for a subject of the given kind.
    pub fn of(kind: &str) -> StableKeyBuilder {
        StableKeyBuilder { out: kind.to_string() }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StableKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Accumulates a [`StableKey`]'s fields in the order they are added.
#[derive(Debug, Clone)]
pub struct StableKeyBuilder {
    out: String,
}

impl StableKeyBuilder {
    /// Append `name=value`, using the value's `Display`.
    pub fn field(mut self, name: &str, value: impl fmt::Display) -> StableKeyBuilder {
        self.out.push('|');
        self.out.push_str(name);
        self.out.push('=');
        self.out.push_str(&value.to_string());
        self
    }

    /// Append a mark in the canonical `0x`-prefixed, zero-padded lower-case form.
    pub fn mark(self, name: &str, mark: u32) -> StableKeyBuilder {
        self.field(name, format_args!("{mark:#010x}"))
    }

    /// Append `name=value` only when there is a value, so an absent optional field is not the
    /// same as one that is present and empty.
    pub fn opt(self, name: &str, value: Option<impl fmt::Display>) -> StableKeyBuilder {
        match value {
            Some(v) => self.field(name, v),
            None => self,
        }
    }

    pub fn build(self) -> StableKey {
        StableKey(self.out)
    }
}

/// A value with a canonical identity, independent of its evidence serialization.
///
/// Implemented in `vpngw` for drift and for the subjects actions operate on (policy rules,
/// routes, peers, sets), so a "this action targets that drift" claim can be checked by key
/// equality rather than by re-deriving the daemon's own comparison logic.
pub trait StableIdentity {
    fn stable_key(&self) -> StableKey;
}

/// The identity of one drift: a hash of its [`StableKey`].
///
/// Equal for the same underlying problem across observations, which is what lets
/// `INV-ACTION-EFFECT` ask whether the drift an action claimed to fix actually went away.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DriftId(pub String);

impl DriftId {
    pub fn of(key: &StableKey) -> DriftId {
        DriftId(format!("drift-{}", &sha256_hex(key.0.as_bytes())[..16]))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DriftId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sequential_id_reads_as_a_number_and_prints_for_humans() {
        let id = SnapshotId(17);
        assert_eq!(serde_json::to_string(&id).unwrap(), "17");
        assert_eq!(id.to_string(), "snap-000017");
    }

    #[test]
    fn a_drift_id_depends_only_on_the_stable_key() {
        let a = StableKey::of("default-route-missing").field("table", 7u32).build();
        let b = StableKey::of("default-route-missing").field("table", 7u32).build();
        let c = StableKey::of("default-route-missing").field("table", 8u32).build();
        assert_eq!(DriftId::of(&a), DriftId::of(&b));
        assert_ne!(DriftId::of(&a), DriftId::of(&c));
        assert!(DriftId::of(&a).as_str().starts_with("drift-"));
        assert_eq!(DriftId::of(&a).as_str().len(), "drift-".len() + 16);
    }

    #[test]
    fn a_marks_canonical_form_is_padded_lowercase_hex() {
        let k = StableKey::of("rule").mark("fwmark", 0x1000_0001).build();
        assert_eq!(k.as_str(), "rule|fwmark=0x10000001");
    }

    #[test]
    fn an_absent_optional_field_is_not_an_empty_one() {
        let none = StableKey::of("up").opt("endpoint", Option::<String>::None).build();
        let some = StableKey::of("up").opt("endpoint", Some("")).build();
        assert_eq!(none.as_str(), "up");
        assert_eq!(some.as_str(), "up|endpoint=");
        assert_ne!(none, some);
    }

    #[test]
    fn sub_seeds_are_deterministic_and_label_specific() {
        let s = Seed(42);
        assert_eq!(s.sub("flows"), s.sub("flows"));
        assert_ne!(s.sub("flows"), s.sub("faults"));
        assert_ne!(Seed(43).sub("flows"), s.sub("flows"));
    }
}
