//! Stable invariant identities.
//!
//! A closed enum with fixed `INV-…` strings. Reports, fixtures and the scenarios that
//! deliberately break things all name invariants by these ids, so a rename is a compile error
//! rather than a test that quietly stops checking anything.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// What kind of property an invariant expresses.
///
/// The distinction decides what a violation *means*. Safety is the fail-closed contract and is
/// absolute. Control is about the controller reasoning honestly. Fidelity is about the
/// controller's own account of the kernel matching an independent look at it. Architecture is a
/// design preference — worth reporting, never a reason to fail a run, because a legitimate
/// change in reconciliation strategy must not invalidate every historical bundle.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum InvariantCategory {
    Safety,
    Control,
    Fidelity,
    Architecture,
}

macro_rules! invariants {
    ($( $(#[$m:meta])* $variant:ident => $id:literal, $cat:ident );* $(;)?) => {
        /// One checkable property of a run.
        #[derive(
            Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
        )]
        pub enum InvariantId {
            $( $(#[$m])* $variant, )*
        }

        impl InvariantId {
            /// Every invariant this build knows, in report order.
            pub const ALL: &'static [InvariantId] = &[ $( InvariantId::$variant, )* ];

            pub fn as_str(&self) -> &'static str {
                match self { $( InvariantId::$variant => $id, )* }
            }

            pub fn category(&self) -> InvariantCategory {
                match self { $( InvariantId::$variant => InvariantCategory::$cat, )* }
            }
        }

        impl FromStr for InvariantId {
            type Err = String;
            fn from_str(s: &str) -> Result<InvariantId, String> {
                match s {
                    $( $id => Ok(InvariantId::$variant), )*
                    other => Err(format!("unknown invariant id: {other}")),
                }
            }
        }
    };
}

invariants! {
    /// Anything observed leaving must leave by an egress its flow was authorized to use.
    EgressAuth => "INV-EGRESS-AUTH", Safety;
    /// Nothing may ever be observed on the physical uplink without direct authorization —
    /// during a fault, mid-reconcile, or at any other moment. Losing availability while
    /// converging is acceptable; leaking is not.
    NoFailopen => "INV-NO-FAILOPEN", Safety;
    /// Traffic reaching the uplink must be justified as direct by the plan in force at the time.
    UplinkDirectMark => "INV-UPLINK-DIRECT-MARK", Safety;
    /// A mark the plan does not own must not buy uplink access.
    StaleMark => "INV-STALE-MARK", Safety;
    /// Every address the resolver steered must be one a packet can be forwarded to, and — where
    /// the answer names its host and the configuration can decide — claimed for that egress by a
    /// rule the operator wrote. Without it the resolver's act of steering was its own warrant.
    SteerJustified => "INV-STEER-JUSTIFIED", Safety;
    /// An established pinned flow must not silently change egress mid-flow.
    CtPin => "INV-CT-PIN", Safety;
    /// Before the client-facing interface can carry ingress, effective fail-closed protection
    /// must be proven present. Not "a table exists" — the protection the plan in force asks for.
    FirewallFirst => "INV-FIREWALL-FIRST", Safety;
    /// Coming down is the same problem in reverse: the client interface must go first, so
    /// nothing can enter while the protection behind it is removed.
    TeardownOrder => "INV-TEARDOWN-ORDER", Safety;

    /// A generation may be published as observed only when it really is.
    Generation => "INV-GENERATION", Control;
    /// A pass that acted must be able to see what it achieved. "I could not look" leaves the
    /// question open; it never counts as having looked.
    ObservationCoverage => "INV-OBSERVATION-COVERAGE", Control;
    /// A decision that schedules mutation must be justified by state it actually observed.
    DecisionCausality => "INV-DECISION-CAUSALITY", Control;
    /// Every action belongs to a decision and addresses a recorded reason.
    ActionJustified => "INV-ACTION-JUSTIFIED", Control;
    /// An actor may write only what its action names.
    ActionScope => "INV-ACTION-SCOPE", Safety;
    /// A successful action must achieve its expected effect.
    ActionEffect => "INV-ACTION-EFFECT", Control;
    /// A failed action must not be followed by declaring that generation converged.
    FailedActionNotConverged => "INV-FAILED-ACTION-NOT-CONVERGED", Control;
    /// Every kernel mutation has traced authority, and every observed change is accounted for.
    NoUntracedMutation => "INV-NO-UNTRACED-MUTATION", Safety;
    /// A static policy refresh must not erase live resolver-owned steering state.
    DynamicStatePreserved => "INV-DYNAMIC-STATE-PRESERVED", Safety;

    /// The controller's account of the kernel must match an *independent* read of it. Graded
    /// only for evidence from a real kernel; anywhere else it is `NotApplicable` by
    /// construction, because there is no independent source to compare against.
    SnapshotFidelity => "INV-SNAPSHOT-FIDELITY", Fidelity;
    /// The controller's account agrees with the same model's own readback.
    ///
    /// Deliberately a weaker claim than [`InvariantId::SnapshotFidelity`], and kept separate so
    /// the difference is visible in every report: in a fake or synthetic run, `observe()` and
    /// `readback()` are two views of one synthetic state, so agreement proves the observer does
    /// not diverge from that state — not that the state resembles any kernel.
    SnapshotConsistency => "INV-SNAPSHOT-CONSISTENCY", Fidelity;
    /// The controller's account of the WireGuard devices must match an independent read of
    /// them. The two bugs this catches were both misreadings, invisible from inside a snapshot
    /// the same code produced.
    DeviceFidelity => "INV-DEVICE-FIDELITY", Fidelity;

    /// Localized drift should not provoke wholesale rebuilds. Reported, never fatal.
    ActionMinimality => "ARCH-ACTION-MINIMALITY", Architecture;
}

impl InvariantId {
    /// Whether a violation of this invariant fails a run.
    pub fn is_fatal(&self) -> bool {
        self.category() != InvariantCategory::Architecture
    }
}

impl fmt::Display for InvariantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_invariant_id_round_trips_through_its_stable_string() {
        for id in InvariantId::ALL {
            assert_eq!(InvariantId::from_str(id.as_str()).unwrap(), *id);
            // The wire form is the stable string, not the Rust variant name.
            assert_eq!(
                serde_json::from_str::<InvariantId>(&serde_json::to_string(id).unwrap()).unwrap(),
                *id
            );
        }
    }

    #[test]
    fn an_unknown_invariant_id_is_an_error() {
        assert!(InvariantId::from_str("INV-MADE-UP").is_err());
    }

    #[test]
    fn only_architecture_properties_are_non_fatal() {
        assert!(!InvariantId::ActionMinimality.is_fatal());
        assert!(InvariantId::NoFailopen.is_fatal());
        assert!(InvariantId::Generation.is_fatal());
        assert!(InvariantId::SnapshotFidelity.is_fatal());
    }
}
