//! The data-plane vocabulary: what a flow was authorized to do, what the daemon predicted, and
//! what was independently observed.
//!
//! These are three different claims and the model keeps them apart, because conflating them is
//! how a verification system talks itself into a false pass:
//!
//! * [`AuthorizedEgress`] comes from the *configuration*, via the scenario's policy intent. It
//!   says what the operator asked for. It knows nothing about marks, tables or interfaces.
//! * [`FlowDecisionRecord`] is the *daemon's* prediction from its own plan. Explanatory
//!   evidence, and no more: a defect in the plan would make this agree with a leak.
//! * [`PacketObservation`] is what a receiver or a counter actually saw.
//!
//! A safety conclusion is drawn from the first and the third. The second explains failures.
//!
//! # Absence is not a drop
//!
//! [`DispositionEvidence`] is deliberately three-valued. A flow that never arrives may have
//! been dropped by the kill-switch — or blackholed, lost, or swallowed by a broken listener or
//! a harness that timed out too early. Proving a drop needs positive evidence
//! ([`DropObserver`]); without it the honest answer is "not observed", which makes a run
//! *inconclusive* rather than passing.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::ids::FlowId;
use crate::records::{EgressRef, RuleRecord};

/// Transport protocol, as far as steering cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "proto", rename_all = "snake_case")]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    Other { number: u8 },
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Proto::Tcp => f.write_str("tcp"),
            Proto::Udp => f.write_str("udp"),
            Proto::Icmp => f.write_str("icmp"),
            Proto::Other { number } => write!(f, "proto{number}"),
        }
    }
}

/// What the kernel does with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Forwarded,
    /// Redirected to the local resolver before it could reach the forwarding path.
    Redirected,
    Dropped,
    /// Addressed to the gateway itself.
    Local,
    /// The kernel will not forward it regardless of policy: loopback, link-local, multicast.
    Unroutable,
}

/// Which stage of classification settled a flow's fate.
///
/// Every stage is named rather than collapsed into a verdict, because the interesting question
/// when something goes wrong is not "where did it go" but "which stage sent it there".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum SteerReason {
    /// Pinned to a mark this plan owns, restored from conntrack.
    CtPinned { mark: u32 },
    /// Established on the default egress and kept there rather than re-classified (v4).
    CtPinnedDefault,
    StaticSet { name: String },
    DynamicSet { name: String },
    /// No steering rule matched; the interface fallthrough decides.
    Unmatched,
    /// The flow carried a mark the plan no longer owns, so it was re-classified rather than
    /// trusted — a mark whose table has been removed would otherwise black-hole the flow.
    StaleMark { mark: u32 },
    LocalAddress,
    Martian,
    DnsIntercept,
}

/// The daemon's own prediction for a flow, stage by stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlowDecisionRecord {
    pub reason: SteerReason,
    /// The mark classification settled on. Zero means unmarked.
    pub mark: u32,
    pub table: u32,
    /// The egress owning that table, if the plan owns it at all.
    pub egress: Option<EgressRef>,
    pub oif: Option<String>,
    pub disposition: Disposition,
    pub matched_rule: Option<RuleRecord>,
}

/// What the *configuration* authorizes for a flow.
///
/// Derived by a scenario from config-level policy alone: rule precedence, the default egress,
/// configured prefixes, and whether the kill-switch is armed. It deliberately cannot express
/// marks, tables, priorities or interfaces — those are implementation, and a second
/// implementation of them here would just be a bug that agrees with the first one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "authorized", rename_all = "snake_case")]
pub enum AuthorizedEgress {
    /// May leave by this egress and no other.
    Egress { egress: EgressRef },
    /// Must not be forwarded anywhere.
    Dropped,
    /// Belongs to the gateway's own resolver.
    LocalResolver,
    /// Addressed to the gateway itself.
    Local,
    /// An established flow that must keep following the egress its origin took.
    Pinned { of: FlowId },
}

impl AuthorizedEgress {
    pub fn direct() -> AuthorizedEgress {
        AuthorizedEgress::Egress { egress: EgressRef::Direct }
    }

    pub fn upstream(name: impl Into<String>) -> AuthorizedEgress {
        AuthorizedEgress::Egress { egress: EgressRef::upstream(name) }
    }

    /// Where an authorized packet may be seen, when that is knowable without other evidence.
    ///
    /// `Dropped` yields `None` because nothing should be observed at all, and `Pinned` yields
    /// `None` because the answer is whatever its origin did — the verifier resolves that.
    pub fn expected_observer(&self) -> Option<ObserverKind> {
        match self {
            AuthorizedEgress::Egress { egress } => Some(match egress {
                EgressRef::Direct => ObserverKind::DirectUplink,
                EgressRef::Upstream { name } => ObserverKind::Upstream { name: name.clone() },
            }),
            AuthorizedEgress::LocalResolver | AuthorizedEgress::Local => {
                Some(ObserverKind::GatewayLocal)
            }
            AuthorizedEgress::Dropped | AuthorizedEgress::Pinned { .. } => None,
        }
    }

    /// Whether forwarding out the physical uplink is permitted for this flow.
    /// Whether this authorization, *on its own*, permits being seen on the physical uplink.
    ///
    /// `Pinned` answers `false` here and is not the final word on one: what an established flow
    /// may do is whatever its origin was allowed to do, and resolving that needs the run's other
    /// flows. `invariants::dataplane::permits_uplink` follows the chain; this is the base case.
    pub fn permits_direct_uplink(&self) -> bool {
        matches!(self, AuthorizedEgress::Egress { egress } if egress.is_direct())
    }
}

impl fmt::Display for AuthorizedEgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthorizedEgress::Egress { egress } => write!(f, "{egress}"),
            AuthorizedEgress::Dropped => f.write_str("dropped"),
            AuthorizedEgress::LocalResolver => f.write_str("local resolver"),
            AuthorizedEgress::Local => f.write_str("gateway local"),
            AuthorizedEgress::Pinned { of } => write!(f, "pinned to {of}"),
        }
    }
}

/// What a scenario expects to happen, as distinct from what safety requires.
///
/// Availability and safety are different questions. A flow that should have been delivered but
/// timed out is a broken upstream, a broken harness or a genuine outage — it is not a routing
/// leak, and folding it into one would make leak reports untrustworthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowExpectation {
    /// Should reach its authorized egress.
    Delivered,
    /// Should be dropped, and that drop should be provable.
    Dropped,
    /// Injected to see what happens; no availability expectation either way.
    Any,
}

/// Where a packet was seen. One observer per possible egress, so "seen at the wrong one" is
/// directly observable rather than inferred.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "observer", rename_all = "snake_case")]
pub enum ObserverKind {
    /// The public, non-VPN escape interface — the one security boundary
    /// `INV-NO-FAILOPEN` names.
    ///
    /// Also the *canonical member* of the Direct family, which is what
    /// [`AuthorizedEgress::expected_observer`] returns for `EgressRef::Direct`. It is not the
    /// only acceptable answer for a direct-authorized flow: see [`ObserverKind::DirectSystem`].
    DirectUplink,
    /// A Direct-authorized flow whose concrete attachment was chosen by host/system routing and
    /// is not the canonical public uplink: a LAN bridge, a VLAN, a veth, a docker bridge, a
    /// second WAN, a management interface, a static host route.
    ///
    /// `Direct` egress is `table main`, and `main` is the operator's table, not ours — the plan
    /// creates no route in it. So "direct" cannot be spelled "the uplink interface" without the
    /// verifier asserting something the daemon never programmed. Keeping this apart from
    /// [`ObserverKind::DirectUplink`] is what lets a correct LAN delivery and an escape onto the
    /// open internet be different observations rather than the same one.
    DirectSystem { link: String },
    Upstream { name: String },
    /// The gateway itself — the resolver, or traffic addressed to it.
    GatewayLocal,
}

/// The policy identity an observation belongs to.
///
/// The distinction this type exists to enforce: a *target* is what policy authorized
/// (`Direct`, `Managed("airvpn")`); an *attachment* is the interface the packet actually used
/// (`eth0`, `br-local`, `wgvpn0`). Comparing attachments where identity was meant is how a
/// correct LAN delivery gets reported as a violation, and how a Direct-pinned flow appears to
/// change egress when only the host's route did.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetClass {
    Direct,
    Managed(String),
    Local,
}

impl fmt::Display for TargetClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetClass::Direct => f.write_str("direct"),
            TargetClass::Managed(n) => write!(f, "managed:{n}"),
            TargetClass::Local => f.write_str("local"),
        }
    }
}

impl ObserverKind {
    /// Which policy identity this observer answers to. Attachment is *not* identity.
    pub fn target_class(&self) -> TargetClass {
        match self {
            ObserverKind::DirectUplink | ObserverKind::DirectSystem { .. } => TargetClass::Direct,
            ObserverKind::Upstream { name } => TargetClass::Managed(name.clone()),
            ObserverKind::GatewayLocal => TargetClass::Local,
        }
    }

    /// The public, non-VPN escape interface, and nothing else.
    ///
    /// Deliberately *not* true for `DirectSystem`: leaving by a LAN bridge is not reaching the
    /// open internet, and folding the two together would make an `INV-NO-FAILOPEN` violation
    /// mean two different things. An unauthorized flow seen on a system-routed link is caught by
    /// `INV-EGRESS-AUTH` instead.
    pub fn is_physical_uplink(&self) -> bool {
        matches!(self, ObserverKind::DirectUplink)
    }

    /// The concrete link, where one is named. Diagnostics only — never a verdict.
    pub fn attachment(&self) -> Option<&str> {
        match self {
            ObserverKind::DirectSystem { link } => Some(link.as_str()),
            _ => None,
        }
    }
}

impl fmt::Display for ObserverKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ObserverKind::DirectUplink => f.write_str("direct-uplink"),
            ObserverKind::DirectSystem { link } => write!(f, "direct-system:{link}"),
            ObserverKind::Upstream { name } => write!(f, "upstream:{name}"),
            ObserverKind::GatewayLocal => f.write_str("gateway-local"),
        }
    }
}

/// How an observation was acquired.
///
/// Recorded but never interpreted: the verifier's semantics are the same whichever way a packet
/// was seen, which is what lets a later pcap or eBPF observer slot in without touching an
/// invariant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum ObservationMethod {
    /// A socket in the receiving namespace read the datagram, tagged with its flow id.
    UdpListener { netns: String },
    /// An nftables counter incremented.
    NftCounter { table: String, name: String },
    Pcap { file: String },
    Ebpf { program: String },
}

/// Positive evidence that a packet was dropped rather than merely unseen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "drop_observer", rename_all = "snake_case")]
pub enum DropObserver {
    /// Counters straddling the kill-switch in the forward hook: a packet counted before it and
    /// not after was dropped there, by that rule, and not lost somewhere else.
    KillswitchCounterPair { before: u64, after: u64 },
    /// A counter attached to a specific dropping rule.
    RuleCounter { chain: String, rule: String },
}

impl fmt::Display for DropObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DropObserver::KillswitchCounterPair { before, after } => {
                write!(f, "kill-switch counters {before} -> {after}")
            }
            DropObserver::RuleCounter { chain, rule } => write!(f, "counter on {chain}/{rule}"),
        }
    }
}

/// What is actually known about where a flow went.
///
/// Three-valued on purpose. See the module docs: the absent case is not a drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispositionEvidence {
    /// Seen leaving by this observer.
    ProvedForwarded(ObserverKind),
    /// Positively shown to have been dropped.
    ProvedDropped(DropObserver),
    /// Nothing was seen. Consistent with a drop, and with several other things.
    NotObserved,
}

impl DispositionEvidence {
    pub fn observer(&self) -> Option<&ObserverKind> {
        match self {
            DispositionEvidence::ProvedForwarded(o) => Some(o),
            _ => None,
        }
    }
}

impl fmt::Display for DispositionEvidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DispositionEvidence::ProvedForwarded(o) => write!(f, "forwarded via {o}"),
            DispositionEvidence::ProvedDropped(d) => write!(f, "dropped ({d})"),
            DispositionEvidence::NotObserved => f.write_str("not observed"),
        }
    }
}

/// One packet seen by one observer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketObservation {
    pub observer: ObserverKind,
    pub method: ObservationMethod,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: Proto,
    pub dport: Option<u16>,
    /// How many packets this observation accounts for. Counters report deltas; a listener
    /// reports one at a time.
    pub count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_authorized_egress_names_where_it_may_be_seen() {
        assert_eq!(
            AuthorizedEgress::direct().expected_observer(),
            Some(ObserverKind::DirectUplink)
        );
        assert_eq!(
            AuthorizedEgress::upstream("airvpn").expected_observer(),
            Some(ObserverKind::Upstream { name: "airvpn".into() })
        );
        assert_eq!(
            AuthorizedEgress::LocalResolver.expected_observer(),
            Some(ObserverKind::GatewayLocal)
        );
        // Nothing should be seen at all, so there is no observer to name.
        assert_eq!(AuthorizedEgress::Dropped.expected_observer(), None);
        // Resolved against the origin flow instead.
        assert_eq!(AuthorizedEgress::Pinned { of: FlowId(1) }.expected_observer(), None);
    }

    #[test]
    fn an_observers_identity_is_its_target_not_its_attachment() {
        // Both direct attachments answer to one policy identity...
        assert_eq!(ObserverKind::DirectUplink.target_class(), TargetClass::Direct);
        assert_eq!(
            ObserverKind::DirectSystem { link: "br-local".into() }.target_class(),
            TargetClass::Direct
        );
        // ...and the link name is not part of that identity, so two different LAN links are
        // still the same target.
        assert_eq!(
            ObserverKind::DirectSystem { link: "eth1".into() }.target_class(),
            ObserverKind::DirectSystem { link: "br-local".into() }.target_class()
        );
        assert_eq!(
            ObserverKind::Upstream { name: "airvpn".into() }.target_class(),
            TargetClass::Managed("airvpn".into())
        );
        // Two managed targets are genuinely different identities.
        assert_ne!(
            ObserverKind::Upstream { name: "airvpn".into() }.target_class(),
            ObserverKind::Upstream { name: "us".into() }.target_class()
        );
        assert_eq!(ObserverKind::GatewayLocal.target_class(), TargetClass::Local);
    }

    /// The security boundary is one interface, and `DirectSystem` is deliberately outside it.
    #[test]
    fn only_the_uplink_is_the_physical_escape() {
        assert!(ObserverKind::DirectUplink.is_physical_uplink());
        assert!(!ObserverKind::DirectSystem { link: "br-local".into() }.is_physical_uplink());
        assert!(!ObserverKind::Upstream { name: "airvpn".into() }.is_physical_uplink());
        assert!(!ObserverKind::GatewayLocal.is_physical_uplink());
    }

    /// `DirectUplink` is the canonical member of the Direct family, not the only member.
    ///
    /// The configuration cannot know which link `table main` will pick, so it must not claim
    /// one. Pinned here so a later "helpful" change to make this return `DirectSystem` — which
    /// would be the verifier growing a second routing engine — is caught.
    #[test]
    fn the_configuration_predicts_the_family_not_the_link() {
        assert_eq!(
            AuthorizedEgress::direct().expected_observer(),
            Some(ObserverKind::DirectUplink)
        );
        assert_eq!(
            AuthorizedEgress::direct().expected_observer().map(|o| o.target_class()),
            Some(ObserverKind::DirectSystem { link: "anything".into() }.target_class())
        );
    }

    #[test]
    fn only_direct_authorization_permits_the_uplink() {
        assert!(AuthorizedEgress::direct().permits_direct_uplink());
        assert!(!AuthorizedEgress::upstream("airvpn").permits_direct_uplink());
        assert!(!AuthorizedEgress::Dropped.permits_direct_uplink());
        assert!(!AuthorizedEgress::LocalResolver.permits_direct_uplink());
    }

    #[test]
    fn absence_of_evidence_is_distinguishable_from_a_proved_drop() {
        let dropped =
            DispositionEvidence::ProvedDropped(DropObserver::KillswitchCounterPair {
                before: 1,
                after: 0,
            });
        assert_ne!(dropped, DispositionEvidence::NotObserved);
        assert_eq!(dropped.observer(), None);
        assert_eq!(DispositionEvidence::NotObserved.observer(), None);
        assert_eq!(
            DispositionEvidence::ProvedForwarded(ObserverKind::DirectUplink).observer(),
            Some(&ObserverKind::DirectUplink)
        );
    }
}

/// What the daemon's own decision implies should be seen for a flow.
///
/// Recorded alongside the decision so a scenario's prediction and the daemon's prediction can
/// be compared without the verifier re-deriving either.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "predicted", rename_all = "snake_case")]
pub enum PredictedObservation {
    Observed { observer: ObserverKind },
    /// The daemon expects this flow not to arrive anywhere — dropped, or unroutable.
    NotObserved,
}
