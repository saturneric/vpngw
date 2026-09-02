//! The control-plane vocabulary: decisions, actions, and the authority behind every kernel write.
//!
//! Three ideas carry the control-plane invariants.
//!
//! **Actions describe intent, not mechanism.** [`ActionKind::AddPolicyRule`] names the rule; it
//! does not carry a netlink payload or a shell command. Verification is a contract about what
//! the controller meant to do, so re-implementing how a rule is installed cannot break it.
//!
//! **Every kernel write names its authority.** [`MutationScope`] answers "who was allowed to do
//! this": a reconciliation action, the resolver updating its own steering sets, teardown, or a
//! test harness. There is no anonymous mutation — an unscoped write is a violation by
//! construction, not something inferred from a missing log line.
//!
//! **Effects are action-specific.** A reconciler converges incrementally, so demanding that
//! every successful action erase every trace of the problem in one pass would contradict the
//! design. [`ExpectedEffect`] says what each kind must actually achieve, and
//! [`ActionProgress`] grades the result.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ids::{ActionId, DriftId, StableIdentity, StableKey};
use crate::records::{Cidr, DriftKind, RouteRecord, RuleRecord};

/// Which subsystem owns an action.
///
/// Also the order the controller applies them in, and the order matters: the firewall goes in
/// before anything can forward, and the device comes last, so a half-converged gateway drops
/// client traffic rather than leaking it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Firewall,
    Routing,
    Upstream,
    Device,
}

impl fmt::Display for ActorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ActorKind::Firewall => "firewall",
            ActorKind::Routing => "routing",
            ActorKind::Upstream => "upstream",
            ActorKind::Device => "device",
        };
        f.write_str(s)
    }
}

/// One reconciliation action, as semantic intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ActionKind {
    /// The table is gone; render and apply the whole thing.
    InstallFirewallTable { table: String },
    /// The table is there but its static policy drifted. In place, never a reset: the
    /// resolver's dynamic sets have to survive.
    UpdateFirewallPolicy { table: String, policy_hash: String },
    AddPolicyRule { rule: RuleRecord },
    RemovePolicyRule { rule: RuleRecord },
    AddDefaultRoute { route: RouteRecord },
    RestoreUpstream { name: String, iface: String },
    RedialUpstream { name: String, iface: String },
    RestoreDevice { iface: String },
    SetDeviceKey { iface: String },
    SetListenPort { iface: String, port: u16 },
    EnsureDeviceAddress { iface: String, addr: Cidr },
    AddPeer { iface: String, public_key: String },
    UpdatePeer { iface: String, public_key: String },
    RemovePeer { iface: String, public_key: String },
}

impl ActionKind {
    pub fn actor(&self) -> ActorKind {
        match self {
            ActionKind::InstallFirewallTable { .. } | ActionKind::UpdateFirewallPolicy { .. } => {
                ActorKind::Firewall
            }
            ActionKind::AddPolicyRule { .. }
            | ActionKind::RemovePolicyRule { .. }
            | ActionKind::AddDefaultRoute { .. } => ActorKind::Routing,
            ActionKind::RestoreUpstream { .. } | ActionKind::RedialUpstream { .. } => {
                ActorKind::Upstream
            }
            _ => ActorKind::Device,
        }
    }

    /// Whether this action is an allowed repair for a given kind of drift.
    ///
    /// Static, and deliberately so: it is the contract "an action addresses a problem of this
    /// shape", checked against what the controller actually claimed. It is not a planner — it
    /// never says which action *should* have been chosen.
    pub fn repairs(&self, drift: DriftKind) -> bool {
        use DriftKind as D;
        match self {
            ActionKind::InstallFirewallTable { .. } => drift == D::FirewallTableMissing,
            ActionKind::UpdateFirewallPolicy { .. } => drift == D::FirewallPolicyStale,
            ActionKind::AddPolicyRule { .. } => drift == D::PolicyRuleMissing,
            ActionKind::RemovePolicyRule { .. } => drift == D::PolicyRuleStale,
            ActionKind::AddDefaultRoute { .. } => drift == D::DefaultRouteMissing,
            ActionKind::RestoreUpstream { .. } => drift == D::UpstreamMissing,
            ActionKind::RedialUpstream { .. } => {
                matches!(drift, D::UpstreamEndpointStale | D::UpstreamNotPassingTraffic)
            }
            ActionKind::RestoreDevice { .. } => {
                // Restoring a missing device also creates the peers that went with it.
                matches!(drift, D::DeviceMissing | D::PeerMissing)
            }
            ActionKind::SetDeviceKey { .. }
            | ActionKind::SetListenPort { .. }
            | ActionKind::EnsureDeviceAddress { .. } => drift == D::DeviceSettingStale,
            ActionKind::AddPeer { .. } => drift == D::PeerMissing,
            ActionKind::UpdatePeer { .. } => drift == D::PeerStale,
            ActionKind::RemovePeer { .. } => drift == D::PeerExtra,
        }
    }

    /// What must be true after this action reports success.
    ///
    /// The distinction between exact and partial is the incremental-convergence contract:
    /// `AddPolicyRule` either put the rule there or it did not, but `RestoreDevice` legitimately
    /// leaves per-setting and per-peer work for the same pass's later actions.
    pub fn expected_effect(&self) -> ExpectedEffect {
        match self {
            // Exact: the thing either exists now or the action's success claim was false.
            ActionKind::AddPolicyRule { .. }
            | ActionKind::RemovePolicyRule { .. }
            | ActionKind::AddDefaultRoute { .. }
            | ActionKind::SetDeviceKey { .. }
            | ActionKind::SetListenPort { .. }
            | ActionKind::EnsureDeviceAddress { .. }
            | ActionKind::AddPeer { .. }
            | ActionKind::UpdatePeer { .. }
            | ActionKind::RemovePeer { .. }
            | ActionKind::InstallFirewallTable { .. } => ExpectedEffect::AllResolved,

            // The interface and its addresses must exist; the peers that came back missing with
            // it are the job of this pass's peer actions.
            ActionKind::RestoreDevice { .. } => {
                ExpectedEffect::PrimaryResolved(DriftKind::DeviceMissing)
            }
            // The tunnel must exist; whether it passes traffic is a later judgement.
            ActionKind::RestoreUpstream { .. } => {
                ExpectedEffect::PrimaryResolved(DriftKind::UpstreamMissing)
            }
            // A dozen stale objects go in one transaction, but a partial repair is still
            // progress rather than a lie.
            ActionKind::UpdateFirewallPolicy { .. } => ExpectedEffect::Decreases,
            // Re-resolving an endpoint that has not changed is a genuine no-op, and a tunnel
            // can stay quiet for reasons no re-dial can fix.
            ActionKind::RedialUpstream { .. } => ExpectedEffect::BestEffort,
        }
    }

    /// Whether a write is within this action's remit.
    ///
    /// `INV-ACTION-SCOPE` is about blast radius: the routing actor may install the rule it was
    /// asked for and nothing else, and no action may ever delete a link — that is teardown's
    /// job alone.
    pub fn allows(&self, op: &WriteOp, target: &WriteTarget) -> bool {
        use WriteOp as O;
        match self {
            ActionKind::InstallFirewallTable { table }
            | ActionKind::UpdateFirewallPolicy { table, .. } => {
                matches!(op, O::NftApply { .. }) && target.nft_table() == Some(table.as_str())
            }
            ActionKind::AddPolicyRule { rule } => {
                matches!(op, O::RuleAdd) && target == &WriteTarget::Rule(rule.clone())
            }
            ActionKind::RemovePolicyRule { rule } => {
                matches!(op, O::RuleDel) && target == &WriteTarget::Rule(rule.clone())
            }
            ActionKind::AddDefaultRoute { route } => {
                matches!(op, O::RouteAdd) && target == &WriteTarget::Route(route.clone())
            }
            // Restoring an upstream brings the whole tunnel into existence, and a WireGuard
            // tunnel with no peer is not one — the provider's key and endpoint go on at
            // creation, so `WgPeerSet` is part of the job rather than an over-reach.
            ActionKind::RestoreUpstream { iface, .. } => {
                matches!(op, O::LinkAdd | O::LinkSet | O::AddrAdd | O::WgDeviceSet | O::WgPeerSet)
                    && target.iface() == Some(iface.as_str())
            }
            // The device is deliberately narrower. Its peers are the user's clients, and each
            // one is added by its own `AddPeer` so that a peer appearing is always attributable
            // to the action that meant to add it. Creating `wg0` must not be a licence to
            // rewrite who can connect to it.
            ActionKind::RestoreDevice { iface } => {
                matches!(op, O::LinkAdd | O::LinkSet | O::AddrAdd | O::WgDeviceSet)
                    && target.iface() == Some(iface.as_str())
            }
            ActionKind::RedialUpstream { iface, .. } => {
                matches!(op, O::WgPeerSet) && target.iface() == Some(iface.as_str())
            }
            ActionKind::SetDeviceKey { iface } | ActionKind::SetListenPort { iface, .. } => {
                matches!(op, O::WgDeviceSet) && target.iface() == Some(iface.as_str())
            }
            ActionKind::EnsureDeviceAddress { iface, addr } => {
                matches!(op, O::AddrAdd)
                    && target == &WriteTarget::Address { link: iface.clone(), addr: *addr }
            }
            ActionKind::AddPeer { iface, public_key }
            | ActionKind::UpdatePeer { iface, public_key } => {
                matches!(op, O::WgPeerSet)
                    && target
                        == &WriteTarget::WgPeer {
                            iface: iface.clone(),
                            public_key: public_key.clone(),
                        }
            }
            ActionKind::RemovePeer { iface, public_key } => {
                matches!(op, O::WgPeerRemove)
                    && target
                        == &WriteTarget::WgPeer {
                            iface: iface.clone(),
                            public_key: public_key.clone(),
                        }
            }
        }
    }

    /// Whether a piece of managed state is this action's to change.
    ///
    /// Broader than [`ActionKind::allows`] on purpose. It answers "could this action explain
    /// that observed difference", which is how an untraced mutation is distinguished from an
    /// ordinary repair. A firewall update is one atomic transaction over many objects, so it
    /// accounts for any firewall-area change; a rule addition accounts for exactly one rule.
    pub fn covers(&self, subject: &StableKey) -> bool {
        match self {
            ActionKind::InstallFirewallTable { .. } | ActionKind::UpdateFirewallPolicy { .. } => {
                subject.as_str().starts_with("firewall")
            }
            ActionKind::AddPolicyRule { rule } | ActionKind::RemovePolicyRule { rule } => {
                *subject == rule.stable_key()
            }
            ActionKind::AddDefaultRoute { route } => *subject == route.stable_key(),
            ActionKind::RestoreUpstream { name, .. } | ActionKind::RedialUpstream { name, .. } => {
                *subject == StableKey::of("upstream").field("name", name).build()
            }
            // Creating the device from nothing sets its key, port and addresses in one go.
            ActionKind::RestoreDevice { iface } => {
                subject.as_str().starts_with(&format!("device|iface={iface}"))
                    || subject.as_str().starts_with("peer|")
            }
            ActionKind::SetDeviceKey { iface } => {
                *subject == device_setting_key(iface, "private-key")
            }
            ActionKind::SetListenPort { iface, .. } => {
                *subject == device_setting_key(iface, "listen-port")
            }
            ActionKind::EnsureDeviceAddress { iface, .. } => {
                *subject == device_setting_key(iface, "addrs")
            }
            ActionKind::AddPeer { public_key, .. }
            | ActionKind::UpdatePeer { public_key, .. }
            | ActionKind::RemovePeer { public_key, .. } => {
                *subject == StableKey::of("peer").field("public_key", public_key).build()
            }
        }
    }
}

/// The canonical subject of one `wg0` setting, shared by the projection and by `covers`.
pub fn device_setting_key(iface: &str, setting: &str) -> StableKey {
    StableKey::of("device").field("iface", iface).field("setting", setting).build()
}

impl fmt::Display for ActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ActionKind::InstallFirewallTable { table } => write!(f, "install firewall table {table}"),
            ActionKind::UpdateFirewallPolicy { table, .. } => {
                write!(f, "update static firewall policy in {table}")
            }
            ActionKind::AddPolicyRule { rule } => write!(f, "add policy rule {rule}"),
            ActionKind::RemovePolicyRule { rule } => write!(f, "remove owned policy rule {rule}"),
            ActionKind::AddDefaultRoute { route } => write!(f, "add default route {route}"),
            ActionKind::RestoreUpstream { name, iface } => {
                write!(f, "restore upstream {name} ({iface})")
            }
            ActionKind::RedialUpstream { name, iface } => {
                write!(f, "re-dial upstream {name} ({iface})")
            }
            ActionKind::RestoreDevice { iface } => write!(f, "restore device {iface}"),
            ActionKind::SetDeviceKey { iface } => write!(f, "set {iface} private key"),
            ActionKind::SetListenPort { iface, port } => {
                write!(f, "set {iface} listen port {port}")
            }
            ActionKind::EnsureDeviceAddress { iface, addr } => {
                write!(f, "ensure {iface} address {addr}")
            }
            ActionKind::AddPeer { iface, public_key } => write!(f, "add peer {public_key} to {iface}"),
            ActionKind::UpdatePeer { iface, public_key } => {
                write!(f, "update peer {public_key} on {iface}")
            }
            ActionKind::RemovePeer { iface, public_key } => {
                write!(f, "remove peer {public_key} from {iface}")
            }
        }
    }
}

/// What an action must achieve to have told the truth about succeeding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "effect", rename_all = "snake_case")]
pub enum ExpectedEffect {
    /// Every drift that justified the action must be gone.
    AllResolved,
    /// Drift of this kind must be gone; the rest may be left to follow-up actions.
    PrimaryResolved(DriftKind),
    /// Justifying drift must strictly decrease, or reach zero.
    Decreases,
    /// Nothing structural is required.
    BestEffort,
}

/// How well an action's outcome matched its expected effect.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum ActionProgress {
    /// Everything it was supposed to fix is fixed.
    Satisfied,
    /// It achieved what it must, with legitimate work left over.
    Progressed,
    /// It reported success and changed nothing that mattered.
    NoProgress,
    /// It reported success and left something worse: state it owns, which was fine before,
    /// drifted afterwards.
    Regressed,
    /// A newer desired generation arrived, so the old target is no longer the question.
    Superseded,
}

impl ActionProgress {
    /// Whether this outcome is consistent with the action's success claim.
    pub fn acceptable(self) -> bool {
        matches!(
            self,
            ActionProgress::Satisfied | ActionProgress::Progressed | ActionProgress::Superseded
        )
    }
}

impl fmt::Display for ActionProgress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ActionProgress::Satisfied => "satisfied",
            ActionProgress::Progressed => "progressed",
            ActionProgress::NoProgress => "no progress",
            ActionProgress::Regressed => "regressed",
            ActionProgress::Superseded => "superseded",
        };
        f.write_str(s)
    }
}

/// Why an action was planned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "because", rename_all = "snake_case")]
pub enum Justification {
    /// Observed drift, by identity.
    Drift { drift: Vec<DriftId> },
    /// Evidence gathered across passes: traffic was offered and nothing came back. Not drift,
    /// because a structurally perfect tunnel can be legitimately idle — the judgement needs
    /// several observations, so it belongs to the controller rather than to a single diff.
    Liveness { upstream: String, suspect_passes: u32 },
}

impl Justification {
    pub fn drift_ids(&self) -> &[DriftId] {
        match self {
            Justification::Drift { drift } => drift,
            Justification::Liveness { .. } => &[],
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self, Justification::Drift { drift } if drift.is_empty())
    }
}

/// Why a reconcile pass happened at all.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// The first pass. Startup *is* a reconcile, which is what makes the fail-closed ordering
    /// apply to a cold boot exactly as it does to drift repair.
    Startup,
    /// The safety-net tick.
    Periodic,
    /// New desired state arrived (a rule-set refresh, a config reload).
    PlanChanged,
    /// The peer store changed.
    PeersChanged,
    /// A follow-up scheduled because the previous pass did not converge.
    FollowUp,
    /// Asked for explicitly, by a test or an operator.
    Manual,
}

/// Why a decision scheduled nothing.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NoActionReason {
    /// The kernel already matches the plan.
    Converged,
    /// The only differences are ones we report but never repair.
    OnlyInformationalDrift,
}

/// What justified a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum DecisionReason {
    Drift { drift: DriftId },
    Liveness { upstream: String, suspect_passes: u32 },
}

// --- mutation authority -------------------------------------------------------

/// Who was allowed to make a kernel write.
///
/// This is a production property, not test scaffolding: in `vpngw` a mutation helper cannot be
/// called without one, so "which authority permitted this" always has an answer. Verification
/// then checks the answers rather than trying to detect absences.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case")]
pub enum MutationScope {
    /// A reconciliation action. The only scope that may change plan-owned configuration.
    Action { action: ActionId },
    /// The resolver publishing a steered answer into its own dynamic set. Legitimate and
    /// deliberately outside the controller: the plan describes the set's existence, never its
    /// contents.
    Resolver { set: String },
    /// Removing what we installed, on the way out.
    Teardown,
    /// A test harness building or perturbing a scenario. Never emitted by the daemon.
    Harness,
}

impl fmt::Display for MutationScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MutationScope::Action { action } => write!(f, "{action}"),
            MutationScope::Resolver { set } => write!(f, "resolver({set})"),
            MutationScope::Teardown => f.write_str("teardown"),
            MutationScope::Harness => f.write_str("harness"),
        }
    }
}

/// The shape of a kernel write. Coarse by design: the verification contract is intent, and the
/// exact netlink or nft payload rides along as diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WriteOp {
    /// One atomic nftables transaction, summarized command by command.
    NftApply { cmds: Vec<NftCmd> },
    RuleAdd,
    RuleDel,
    RouteAdd,
    LinkAdd,
    LinkSet,
    LinkDel,
    AddrAdd,
    WgDeviceSet,
    WgPeerSet,
    WgPeerRemove,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NftCmd {
    pub cmd: NftCmdKind,
    pub object: NftObject,
    pub name: String,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NftCmdKind {
    Add,
    Delete,
    Flush,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NftObject {
    Table,
    Chain,
    Set,
    Element,
    Rule,
    Counter,
}

/// What a write acted on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "target", rename_all = "snake_case")]
pub enum WriteTarget {
    NftTable { name: String },
    NftSet { table: String, name: String },
    NftSetElements { table: String, set: String, count: usize },
    Rule(RuleRecord),
    Route(RouteRecord),
    Link { name: String },
    Address { link: String, addr: Cidr },
    WgDevice { iface: String },
    WgPeer { iface: String, public_key: String },
}

impl WriteTarget {
    /// The nftables table this write touches, if any.
    pub fn nft_table(&self) -> Option<&str> {
        match self {
            WriteTarget::NftTable { name } => Some(name),
            WriteTarget::NftSet { table, .. } | WriteTarget::NftSetElements { table, .. } => {
                Some(table)
            }
            _ => None,
        }
    }

    /// The interface this write touches, if any.
    pub fn iface(&self) -> Option<&str> {
        match self {
            WriteTarget::Link { name } => Some(name),
            WriteTarget::Address { link, .. } => Some(link),
            WriteTarget::WgDevice { iface } | WriteTarget::WgPeer { iface, .. } => Some(iface),
            _ => None,
        }
    }

    /// The dynamic set this write adds elements to, if that is what it is.
    ///
    /// The resolver is allowed exactly this and nothing else: adding elements to a set. It may
    /// not create, flush or delete one, which is what keeps "the resolver owns set contents"
    /// from widening into "the resolver owns sets".
    pub fn set_elements(&self) -> Option<&str> {
        match self {
            WriteTarget::NftSetElements { set, .. } => Some(set),
            _ => None,
        }
    }
}

impl fmt::Display for WriteTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WriteTarget::NftTable { name } => write!(f, "nft table {name}"),
            WriteTarget::NftSet { table, name } => write!(f, "nft set {table}/{name}"),
            WriteTarget::NftSetElements { table, set, count } => {
                write!(f, "{count} element(s) in nft set {table}/{set}")
            }
            WriteTarget::Rule(r) => write!(f, "ip rule {r}"),
            WriteTarget::Route(r) => write!(f, "ip route {r}"),
            WriteTarget::Link { name } => write!(f, "link {name}"),
            WriteTarget::Address { link, addr } => write!(f, "address {addr} on {link}"),
            WriteTarget::WgDevice { iface } => write!(f, "wireguard device {iface}"),
            WriteTarget::WgPeer { iface, public_key } => {
                write!(f, "wireguard peer {public_key} on {iface}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{Family, SelectorRecord};

    fn rule() -> RuleRecord {
        RuleRecord {
            selector: SelectorRecord::FwMark { mark: 0x1000_0001 },
            table: 254,
            priority: 100,
        }
    }

    #[test]
    fn an_action_may_only_perform_the_write_it_names() {
        let add = ActionKind::AddPolicyRule { rule: rule() };
        assert!(add.allows(&WriteOp::RuleAdd, &WriteTarget::Rule(rule())));
        // Not a different rule,
        let other = RuleRecord { table: 7, ..rule() };
        assert!(!add.allows(&WriteOp::RuleAdd, &WriteTarget::Rule(other)));
        // not the opposite operation,
        assert!(!add.allows(&WriteOp::RuleDel, &WriteTarget::Rule(rule())));
        // and not another subsystem's business.
        assert!(!add.allows(&WriteOp::LinkAdd, &WriteTarget::Link { name: "wg0".into() }));
    }

    #[test]
    fn no_action_may_delete_a_link() {
        let target = WriteTarget::Link { name: "wg0".into() };
        for a in [
            ActionKind::RestoreDevice { iface: "wg0".into() },
            ActionKind::RestoreUpstream { name: "airvpn".into(), iface: "wg0".into() },
            ActionKind::SetDeviceKey { iface: "wg0".into() },
        ] {
            assert!(!a.allows(&WriteOp::LinkDel, &target), "{a:?} must not delete a link");
        }
    }

    #[test]
    fn a_firewall_update_is_confined_to_its_own_table() {
        let a = ActionKind::UpdateFirewallPolicy {
            table: "vpngw".into(),
            policy_hash: "sha256:x".into(),
        };
        let cmds = WriteOp::NftApply { cmds: vec![] };
        assert!(a.allows(&cmds, &WriteTarget::NftTable { name: "vpngw".into() }));
        assert!(!a.allows(&cmds, &WriteTarget::NftTable { name: "filter".into() }));
    }

    #[test]
    fn repair_pairings_are_specific() {
        let add = ActionKind::AddPolicyRule { rule: rule() };
        assert!(add.repairs(DriftKind::PolicyRuleMissing));
        assert!(!add.repairs(DriftKind::PolicyRuleStale));
        assert!(!add.repairs(DriftKind::DefaultRouteMissing));

        // Restoring a device legitimately answers both the device and its vanished peers.
        let dev = ActionKind::RestoreDevice { iface: "wg0".into() };
        assert!(dev.repairs(DriftKind::DeviceMissing));
        assert!(dev.repairs(DriftKind::PeerMissing));
        assert!(!dev.repairs(DriftKind::PeerExtra));
    }

    #[test]
    fn incremental_actions_are_not_held_to_an_all_or_nothing_effect() {
        assert_eq!(
            ActionKind::AddPolicyRule { rule: rule() }.expected_effect(),
            ExpectedEffect::AllResolved
        );
        assert_eq!(
            ActionKind::RestoreDevice { iface: "wg0".into() }.expected_effect(),
            ExpectedEffect::PrimaryResolved(DriftKind::DeviceMissing)
        );
        assert_eq!(
            ActionKind::RedialUpstream { name: "a".into(), iface: "w".into() }.expected_effect(),
            ExpectedEffect::BestEffort
        );
    }

    #[test]
    fn coverage_is_scoped_to_what_an_action_can_explain() {
        let route = RouteRecord { table: 7, oif: "wgvpn0".into(), family: Family::V4 };
        let a = ActionKind::AddDefaultRoute { route: route.clone() };
        assert!(a.covers(&route.stable_key()));
        assert!(!a.covers(&rule().stable_key()));

        // One nft transaction accounts for any firewall-area difference.
        let fw = ActionKind::UpdateFirewallPolicy {
            table: "vpngw".into(),
            policy_hash: "h".into(),
        };
        assert!(fw.covers(&StableKey::of("firewall").field("what", "ct-save").build()));
        assert!(!fw.covers(&route.stable_key()));
    }

    #[test]
    fn only_a_failing_grade_contradicts_a_success_claim() {
        assert!(ActionProgress::Satisfied.acceptable());
        assert!(ActionProgress::Progressed.acceptable());
        assert!(ActionProgress::Superseded.acceptable());
        assert!(!ActionProgress::NoProgress.acceptable());
        assert!(!ActionProgress::Regressed.acceptable());
    }
}
