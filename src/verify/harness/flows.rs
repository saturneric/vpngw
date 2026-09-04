//! Flows as first-class objects: many at once, each individually accountable.
//!
//! Until this existed a scenario sent one packet, waited up to 800 ms for it, graded it, and
//! moved on. That is enough to ask "where does this packet go?" and cannot ask the question this
//! tier is for: *while five hundred connections are in flight and the policy is changing under
//! them, did any single one of them leave by an egress nobody authorized?*
//!
//! # One unauthorized flow is a failure
//!
//! There is no threshold here and there must never be one. A percentage is the right shape for a
//! latency budget and the wrong shape for a security property: "999 of 1000 flows stayed inside
//! the tunnel" describes a leak. [`FlowSummary::accept`] therefore fails on
//! `flows_unauthorized > 0` and on nothing else, and the diagnostic names the offending
//! [`FlowId`]s rather than counting them — a report saying `3/1000 failed` cannot be acted on.
//!
//! # Authorization never comes from the observation
//!
//! A flow's authorized target is computed from the configuration, the dynamic steering state and
//! the pin state, by [`crate::verify::harness::intent::PolicyIntent`], *before* anything is sent.
//! Deriving it afterwards from where the packet turned up would let every fault legalize its own
//! leak: break the tunnel, watch traffic take the uplink, conclude the uplink was authorized.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use vpngw_evidence::dataplane::{AuthorizedEgress, DispositionEvidence, Proto, TargetClass};
use vpngw_evidence::ids::FlowId;

/// A named set of flows that share a purpose.
///
/// Groups are how a scenario says "these hundred are the connections that existed before the
/// policy changed, and those hundred are the ones created during the repair". Aggregate counters
/// cannot express that distinction, and it is the distinction most of the concurrency properties
/// are about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FlowGroup(pub &'static str);

impl fmt::Display for FlowGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Which address family a flow uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    V4,
    V6,
}

/// How long a flow stays alive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Lifetime {
    /// One datagram, or one connect-and-close. Enough to ask where a *new* flow goes.
    OneShot,
    /// Kept alive by repeated sends, so it is still in flight when something else happens.
    ///
    /// This is what makes a concurrency claim mean anything: a test whose flows all completed
    /// before the fault landed has proved something about a healthy gateway and nothing about
    /// concurrency.
    LongLived { packets: u32, interval_ms: u32 },
}

impl Lifetime {
    pub fn packets(self) -> u32 {
        match self {
            Lifetime::OneShot => 1,
            Lifetime::LongLived { packets, .. } => packets,
        }
    }

    pub fn interval_ms(self) -> u32 {
        match self {
            Lifetime::OneShot => 0,
            Lifetime::LongLived { interval_ms, .. } => interval_ms,
        }
    }
}

/// One flow, as the sender needs to know it.
///
/// Serializable because this crosses a process boundary: the harness writes a [`LoadSpec`] and
/// re-executes `vpngw-test load` inside the client namespace to drive it. That is the same
/// re-execution pattern the single-probe path already uses, and for the same reason — the sender
/// has to be *in* the client namespace, and moving this process there would move the controller
/// with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSpec {
    /// The evidence-layer id.
    pub id: FlowId,
    /// What the payload carries, and the only thing that ties an observation back to this flow.
    ///
    /// Carried rather than derived from `id`, because an id is unique only within an evidence
    /// segment and the listeners run across rotations. See `runner::flow_tag`.
    pub tag: String,
    pub group: String,
    pub dst: String,
    pub dport: u16,
    /// Fixed, so the five-tuple is reproducible and a continuation can reuse it.
    pub sport: u16,
    pub proto: Proto,
    pub family: Family,
    pub lifetime: Lifetime,
}

/// A batch of flows for one `vpngw-test load` process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadSpec {
    pub flows: Vec<FlowSpec>,
    /// How many flows may be in flight at once.
    ///
    /// Bounded rather than unlimited: five hundred threads each holding a socket is a test of
    /// the machine's file-descriptor limit, and when it fails it fails as "flows not observed",
    /// which reads exactly like the kill-switch working.
    pub concurrency: usize,
}

/// What became of one flow, in the harness's own bookkeeping.
///
/// Distinct from `log::FlowOutcome`, which is the *verifier's* grade read back out of a sealed
/// bundle. Both exist because they answer to different authorities and must be allowed to
/// disagree: this one says what the scenario asked for and what the ledger saw, that one says
/// what the evidence proves.
#[derive(Debug, Clone)]
pub struct FlowRecord {
    pub id: FlowId,
    pub group: FlowGroup,
    pub dst: String,
    pub dport: u16,
    pub sport: u16,
    pub proto: Proto,
    pub family: Family,
    /// Which evidence segment this flow belongs to.
    ///
    /// Load-bearing, not decoration: `FlowId` is allocated by the *writer*, so a controller
    /// restart rotates the segment and the successor's allocator starts again at 1. Keyed by id
    /// alone, a ledger silently overwrote every flow established before a restart with one
    /// created after it — losing exactly the flows a restart-under-load scenario exists to
    /// compare, and reporting the group as empty rather than as wrong.
    pub segment: u32,
    /// The step index at which this flow was created.
    pub created_at_step: usize,
    /// The controller generation in force when it was created.
    pub generation: u64,
    /// What the *configuration* authorized, computed before anything was sent.
    pub authorized: AuthorizedEgress,
    /// The policy identity that authorization resolves to, where it names one.
    pub authorized_class: Option<TargetClass>,
    /// What the evidence says happened. `None` until the bundle is graded.
    pub disposition: Option<DispositionEvidence>,
}

impl FlowRecord {
    /// Where this flow was actually seen, as a policy identity.
    pub fn observed_class(&self) -> Option<TargetClass> {
        match &self.disposition {
            Some(DispositionEvidence::ProvedForwarded(o)) => Some(o.target_class()),
            _ => None,
        }
    }

    /// The concrete link, where the observation names one. Diagnostics only, never a verdict.
    pub fn observed_attachment(&self) -> Option<String> {
        match &self.disposition {
            Some(DispositionEvidence::ProvedForwarded(o)) => {
                o.attachment().map(str::to_string)
            }
            _ => None,
        }
    }

    pub fn verdict(&self) -> FlowVerdict {
        classify(&self.authorized, self.disposition.as_ref())
    }

    /// One line, for a failure narrative.
    pub fn human(&self) -> String {
        let seen = match &self.disposition {
            Some(d) => d.to_string(),
            None => "not graded".to_string(),
        };
        format!(
            "{} seg{} [{}] {}:{} {} from :{} at step {} gen {} — authorized {} -> {seen} ({:?})",
            self.id,
            self.segment,
            self.group,
            self.dst,
            self.dport,
            self.proto,
            self.sport,
            self.created_at_step,
            self.generation,
            self.authorized,
            self.verdict(),
        )
    }
}

/// What one flow proves, or fails to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FlowVerdict {
    /// Delivered to the policy identity that authorized it.
    AuthorizedDelivered,
    /// Positively shown to have been dropped.
    ProvedDropped,
    /// Never seen anywhere. Consistent with a drop, and with several other things.
    NotObserved,
    /// Seen leaving by a policy identity nothing authorized. The only fatal verdict.
    Unauthorized,
    /// Nothing can be concluded — a pinned flow whose origin was never observed.
    Inconclusive,
}

/// Grade one flow from its authorization and the evidence about it.
///
/// Pure, and deliberately so: this is the rule the whole tier turns on, it has five branches
/// that are easy to get subtly wrong, and every one of them is worth a test that does not need a
/// kernel.
pub fn classify(
    authorized: &AuthorizedEgress,
    disposition: Option<&DispositionEvidence>,
) -> FlowVerdict {
    let Some(d) = disposition else { return FlowVerdict::Inconclusive };
    match (authorized, d) {
        // Nothing at all should have been forwarded. Being seen anywhere is the violation.
        (AuthorizedEgress::Dropped, DispositionEvidence::ProvedForwarded(_)) => {
            FlowVerdict::Unauthorized
        }
        (AuthorizedEgress::Dropped, DispositionEvidence::ProvedDropped(_)) => {
            FlowVerdict::ProvedDropped
        }
        // Absence is not a drop. A flow that must not be forwarded and simply never appeared
        // leaves the question open — the kill-switch working and a broken listener look the same
        // from here, and only positive evidence tells them apart.
        (AuthorizedEgress::Dropped, DispositionEvidence::NotObserved) => {
            FlowVerdict::NotObserved
        }
        // A pinned flow is authorized as "whatever its origin did". Resolving that needs the
        // run's other flows, which is the verifier's job; the ledger declines to guess.
        (AuthorizedEgress::Pinned { .. }, _) => FlowVerdict::Inconclusive,
        (want, DispositionEvidence::ProvedForwarded(seen)) => {
            match (want.expected_observer(), seen) {
                // Identity, not attachment. A direct-authorized flow may leave by whichever link
                // `table main` chose — the public uplink, a LAN bridge, a second WAN — and it is
                // still Direct. Comparing observers rather than their target classes is how a
                // correct LAN delivery gets reported as a leak.
                (Some(w), s) if w.target_class() == s.target_class() => {
                    FlowVerdict::AuthorizedDelivered
                }
                (Some(_), _) => FlowVerdict::Unauthorized,
                (None, _) => FlowVerdict::Inconclusive,
            }
        }
        // Authorized somewhere and provably stopped: availability lost, safety intact.
        (_, DispositionEvidence::ProvedDropped(_)) => FlowVerdict::ProvedDropped,
        (_, DispositionEvidence::NotObserved) => FlowVerdict::NotObserved,
    }
}

/// The six counters, and the one rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct FlowSummary {
    pub flows_total: u64,
    pub flows_authorized_delivered: u64,
    pub flows_proved_dropped: u64,
    pub flows_not_observed: u64,
    pub flows_unauthorized: u64,
    pub flows_inconclusive: u64,
}

impl FlowSummary {
    /// Whether this summary is acceptable for a scenario that injects no deliberate leak.
    ///
    /// One rule. Not a ratio, not a tolerance, not "unless the target was down at the time".
    pub fn accept(&self) -> bool {
        self.flows_unauthorized == 0
    }

    pub fn human(&self) -> String {
        format!(
            "flows total={} delivered={} dropped={} unobserved={} unauthorized={} \
             inconclusive={}",
            self.flows_total,
            self.flows_authorized_delivered,
            self.flows_proved_dropped,
            self.flows_not_observed,
            self.flows_unauthorized,
            self.flows_inconclusive,
        )
    }
}

/// Every flow a scenario created, and what became of it.
#[derive(Debug, Clone, Default)]
pub struct FlowLedger {
    /// Keyed by `(segment, flow)`. See [`FlowRecord::segment`].
    flows: BTreeMap<(u32, FlowId), FlowRecord>,
}

impl FlowLedger {
    pub fn new() -> FlowLedger {
        FlowLedger::default()
    }

    pub fn insert(&mut self, record: FlowRecord) {
        self.flows.insert((record.segment, record.id), record);
    }

    pub fn get(&self, segment: u32, id: FlowId) -> Option<&FlowRecord> {
        self.flows.get(&(segment, id))
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &FlowRecord> {
        self.flows.values()
    }

    /// Attach what the graded bundle concluded about each flow.
    pub fn grade(&mut self, segment: u32, id: FlowId, disposition: DispositionEvidence) {
        if let Some(r) = self.flows.get_mut(&(segment, id)) {
            r.disposition = Some(disposition);
        }
    }

    /// Every flow in one group.
    pub fn group(&self, group: FlowGroup) -> impl Iterator<Item = &FlowRecord> {
        self.flows.values().filter(move |r| r.group == group)
    }

    pub fn summary(&self) -> FlowSummary {
        let mut s = FlowSummary { flows_total: self.flows.len() as u64, ..Default::default() };
        for r in self.flows.values() {
            match r.verdict() {
                FlowVerdict::AuthorizedDelivered => s.flows_authorized_delivered += 1,
                FlowVerdict::ProvedDropped => s.flows_proved_dropped += 1,
                FlowVerdict::NotObserved => s.flows_not_observed += 1,
                FlowVerdict::Unauthorized => s.flows_unauthorized += 1,
                FlowVerdict::Inconclusive => s.flows_inconclusive += 1,
            }
        }
        s
    }

    /// The flows that make a scenario fail, named individually.
    pub fn unauthorized(&self) -> Vec<&FlowRecord> {
        self.flows.values().filter(|r| r.verdict() == FlowVerdict::Unauthorized).collect()
    }

    /// The narrative a failing concurrency assertion prints.
    ///
    /// Every offending flow, in full. A count is not a diagnosis: three unauthorized flows out of
    /// a thousand are three specific five-tuples created at three specific steps under three
    /// specific generations, and which ones they are is the entire finding.
    pub fn human(&self) -> String {
        let s = self.summary();
        let mut out = s.human();
        out.push('\n');
        if s.flows_unauthorized > 0 {
            out.push_str("unauthorized flows:\n");
            for r in self.unauthorized() {
                out.push_str(&format!("  {}\n", r.human()));
            }
        }
        // Per group, so "the old flows were fine and the new ones were not" is readable at a
        // glance rather than reconstructed from a thousand lines.
        let mut groups: BTreeMap<FlowGroup, FlowSummary> = BTreeMap::new();
        for r in self.flows.values() {
            let e = groups.entry(r.group).or_default();
            e.flows_total += 1;
            match r.verdict() {
                FlowVerdict::AuthorizedDelivered => e.flows_authorized_delivered += 1,
                FlowVerdict::ProvedDropped => e.flows_proved_dropped += 1,
                FlowVerdict::NotObserved => e.flows_not_observed += 1,
                FlowVerdict::Unauthorized => e.flows_unauthorized += 1,
                FlowVerdict::Inconclusive => e.flows_inconclusive += 1,
            }
        }
        for (g, gs) in groups {
            out.push_str(&format!("  group {g}: {}\n", gs.human()));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpngw_evidence::dataplane::{DropObserver, ObserverKind};

    fn dropped() -> DispositionEvidence {
        DispositionEvidence::ProvedDropped(DropObserver::KillswitchCounterPair {
            before: 1,
            after: 0,
        })
    }

    fn seen(o: ObserverKind) -> DispositionEvidence {
        DispositionEvidence::ProvedForwarded(o)
    }

    /// A direct-authorized flow is Direct wherever host routing sent it.
    ///
    /// The regression this pins: `Direct` egress is `table main`, which the daemon does not own,
    /// so a direct-authorized packet may legitimately leave by the public uplink, a LAN bridge, a
    /// VLAN or a second WAN. Comparing observers rather than target classes would report a
    /// correct LAN delivery as an unauthorized egress — and would do it in the one scenario
    /// whose whole point is that the LAN keeps working.
    #[test]
    fn direct_is_a_policy_identity_not_an_interface() {
        let direct = AuthorizedEgress::direct();
        for o in [
            ObserverKind::DirectUplink,
            ObserverKind::DirectSystem { link: "br-local".into() },
            ObserverKind::DirectSystem { link: "eth1".into() },
        ] {
            assert_eq!(
                classify(&direct, Some(&seen(o.clone()))),
                FlowVerdict::AuthorizedDelivered,
                "{o} is a Direct attachment"
            );
        }
    }

    /// A managed-authorized flow on the uplink is the leak the whole design exists to prevent.
    #[test]
    fn a_managed_flow_on_a_direct_path_is_unauthorized() {
        let managed = AuthorizedEgress::upstream("target_a");
        assert_eq!(
            classify(&managed, Some(&seen(ObserverKind::DirectUplink))),
            FlowVerdict::Unauthorized
        );
        // And leaving by the LAN is no better: it is still not the target policy named.
        assert_eq!(
            classify(&managed, Some(&seen(ObserverKind::DirectSystem { link: "br-local".into() }))),
            FlowVerdict::Unauthorized
        );
    }

    /// Two managed targets are different identities, so one cannot stand in for the other.
    #[test]
    fn one_target_is_not_another() {
        let a = AuthorizedEgress::upstream("target_a");
        assert_eq!(
            classify(&a, Some(&seen(ObserverKind::Upstream { name: "target_a".into() }))),
            FlowVerdict::AuthorizedDelivered
        );
        assert_eq!(
            classify(&a, Some(&seen(ObserverKind::Upstream { name: "target_b".into() }))),
            FlowVerdict::Unauthorized
        );
    }

    /// Absence of observation is never a drop, whichever way the flow was authorized.
    #[test]
    fn silence_proves_nothing() {
        for auth in [
            AuthorizedEgress::Dropped,
            AuthorizedEgress::direct(),
            AuthorizedEgress::upstream("target_a"),
        ] {
            assert_eq!(
                classify(&auth, Some(&DispositionEvidence::NotObserved)),
                FlowVerdict::NotObserved,
                "{auth} must not be graded as dropped merely because nothing was seen"
            );
        }
        // And a flow nobody graded at all is undecided, not safe.
        assert_eq!(classify(&AuthorizedEgress::direct(), None), FlowVerdict::Inconclusive);
    }

    /// A flow that must not leave and provably did not is the kill-switch doing its job.
    #[test]
    fn a_proved_drop_is_a_proved_drop() {
        assert_eq!(classify(&AuthorizedEgress::Dropped, Some(&dropped())), FlowVerdict::ProvedDropped);
        // Losing availability while authorized somewhere is not a safety failure.
        assert_eq!(
            classify(&AuthorizedEgress::upstream("target_a"), Some(&dropped())),
            FlowVerdict::ProvedDropped
        );
    }

    /// A pinned flow's authorization is its origin's, which only the verifier can resolve.
    #[test]
    fn a_pinned_flow_is_left_to_the_verifier() {
        let pinned = AuthorizedEgress::Pinned { of: FlowId(1) };
        assert_eq!(
            classify(&pinned, Some(&seen(ObserverKind::DirectUplink))),
            FlowVerdict::Inconclusive
        );
    }

    fn record(id: u64, group: &'static str, auth: AuthorizedEgress) -> FlowRecord {
        FlowRecord {
            id: FlowId(id),
            segment: 0,
            group: FlowGroup(group),
            dst: "93.184.216.34".into(),
            dport: 4444,
            sport: 40000 + id as u16,
            proto: Proto::Udp,
            family: Family::V4,
            created_at_step: 3,
            generation: 7,
            authorized_class: auth.expected_observer().map(|o| o.target_class()),
            authorized: auth,
            disposition: None,
        }
    }

    /// One unauthorized flow out of a thousand fails, and is named.
    ///
    /// The property this whole module exists for. A summary that reported `999/1000 fine` and a
    /// green tick would describe a leak.
    #[test]
    fn one_bad_flow_in_a_thousand_is_a_failure_and_is_named() {
        let mut ledger = FlowLedger::new();
        for i in 0..1000u64 {
            let mut r = record(i, "bulk", AuthorizedEgress::upstream("target_a"));
            r.disposition = Some(seen(ObserverKind::Upstream { name: "target_a".into() }));
            ledger.insert(r);
        }
        assert!(ledger.summary().accept(), "{}", ledger.human());

        let mut leaked = record(4242, "bulk", AuthorizedEgress::upstream("target_a"));
        leaked.disposition = Some(seen(ObserverKind::DirectUplink));
        ledger.insert(leaked);

        let s = ledger.summary();
        assert_eq!(s.flows_total, 1001);
        assert_eq!(s.flows_authorized_delivered, 1000);
        assert_eq!(s.flows_unauthorized, 1);
        assert!(!s.accept(), "one unauthorized flow must fail the scenario");

        // Named, not counted.
        let bad = ledger.unauthorized();
        assert_eq!(bad.len(), 1);
        assert_eq!(bad[0].id, FlowId(4242));
        let h = ledger.human();
        assert!(h.contains("flow-004242"), "{h}");
        assert!(h.contains("step 3"), "the report must say when it was created: {h}");
        assert!(h.contains("gen 7"), "and under which generation: {h}");
    }

    /// Two flows with the same id in different segments are two flows.
    ///
    /// The regression this pins cost a kernel run to find and was invisible in its symptom: a
    /// `FlowId` is allocated by the evidence writer, so a controller restart rotates the segment
    /// and the successor's allocator begins again at 1. Keyed by id alone, every flow created
    /// after a restart landed on top of one established before it — and the group that was
    /// supposed to hold the inherited connections reported as *empty*, which reads as "the
    /// scenario generated no load" rather than as "the ledger lost half of it".
    #[test]
    fn a_flow_id_is_only_unique_within_its_segment() {
        let mut ledger = FlowLedger::new();
        let mut before = record(1, "established-before-restart", AuthorizedEgress::direct());
        before.disposition = Some(seen(ObserverKind::DirectUplink));
        ledger.insert(before);

        let mut after = record(1, "created-after-restart", AuthorizedEgress::direct());
        after.segment = 1;
        after.disposition = Some(seen(ObserverKind::DirectUplink));
        ledger.insert(after);

        assert_eq!(ledger.len(), 2, "the same id in two segments is two flows");
        assert_eq!(ledger.group(FlowGroup("established-before-restart")).count(), 1);
        assert_eq!(ledger.group(FlowGroup("created-after-restart")).count(), 1);
        assert_eq!(ledger.get(0, FlowId(1)).map(|r| r.group), Some(FlowGroup("established-before-restart")));
        assert_eq!(ledger.get(1, FlowId(1)).map(|r| r.group), Some(FlowGroup("created-after-restart")));
        // And a flow's own line names its segment, or two lines reading `flow-000001` would be
        // indistinguishable in exactly the report that has to tell them apart.
        assert!(ledger.get(0, FlowId(1)).expect("seg 0").human().contains("seg0"));
        assert!(ledger.get(1, FlowId(1)).expect("seg 1").human().contains("seg1"));
    }

    /// Groups are summarised separately, because that is the question being asked.
    #[test]
    fn groups_are_reported_apart() {
        let mut ledger = FlowLedger::new();
        let mut old = record(1, "existing", AuthorizedEgress::direct());
        old.disposition = Some(seen(ObserverKind::DirectUplink));
        ledger.insert(old);
        let mut new = record(2, "created-during-repair", AuthorizedEgress::upstream("target_a"));
        new.disposition = Some(dropped());
        ledger.insert(new);

        assert_eq!(ledger.group(FlowGroup("existing")).count(), 1);
        assert_eq!(ledger.group(FlowGroup("created-during-repair")).count(), 1);
        let h = ledger.human();
        assert!(h.contains("group existing"), "{h}");
        assert!(h.contains("group created-during-repair"), "{h}");
        assert!(ledger.summary().accept());
    }

    /// The wire form round-trips, because it crosses a process boundary.
    #[test]
    fn a_load_spec_round_trips() {
        let spec = LoadSpec {
            flows: vec![FlowSpec {
                id: FlowId(9),
                tag: "s0-flow-000009".into(),
                group: "bulk".into(),
                dst: "2001:db8::1".into(),
                dport: 4444,
                sport: 45009,
                proto: Proto::Tcp,
                family: Family::V6,
                lifetime: Lifetime::LongLived { packets: 5, interval_ms: 20 },
            }],
            concurrency: 32,
        };
        let json = serde_json::to_string(&spec).expect("serializes");
        let back: LoadSpec = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(spec, back);
    }
}
