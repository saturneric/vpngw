//! Hand-built evidence, for testing the evidence system itself.
//!
//! Some things a verifier must catch cannot be produced by any kernel, real or fake, because
//! they are the controller *lying*: a generation published as converged while drift is still
//! recorded, an action whose success claim is contradicted by the next observation, a write
//! attributed to an action that had already finished. Those bundles are written here, by hand,
//! and every one of them is otherwise perfectly well-formed — correct sequence numbers, real
//! hashes, resolvable references — so that what fails is the invariant and not the reader.
//!
//! Runs built here declare [`EvidenceSource::Synthetic`], which a report prints on its first
//! line. A pass from synthetic evidence says the verifier's logic works; it says nothing about
//! any packet.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::control::device_setting_key;
use crate::ids::{DriftId, RunId, ScenarioId, Seed, SnapshotId, StableIdentity, StableKey};
use crate::records::{
    Cidr, DeviceRecord, DevicePresentRecord, DeviceStateRecord, DriftKind, DriftRecord, EgressRecord,
    EgressRef, Family, FirewallPresentRecord, FirewallSpecRecord, FirewallStateRecord,
    ObservedPeerRecord, PeerRecord, PlanRecord, RouteRecord, RoutingSpecRecord, RoutingStateRecord,
    RuleRecord, SelectorRecord, SetKindRecord, SetSpecRecord, SnapshotRecord, SteerRecord,
    UpstreamRecord, UpstreamStateRecord,
};
use crate::schema::{BuildInfo, Event, EvidenceSource, HostInfo, Origin, RunOutcome};
use crate::ids::{ActionId, DecisionId, FaultId, FlowId, MutationId};
use crate::sink::{ArtifactRef, PlanRef, SinkResult, SnapshotRequest, TraceSink};
use crate::writer::{EvidenceWriter, StartOpts};

/// The direct egress mark used by the sample plan.
pub const DIRECT_MARK: u32 = 0x1000_0001;
/// The `airvpn` upstream's mark.
pub const UPSTREAM_MARK: u32 = 0x1000_0002;
/// The `airvpn` upstream's routing table.
pub const UPSTREAM_TABLE: u32 = 0x2000_0001;
/// The kernel's main table, which is the direct path.
pub const MAIN_TABLE: u32 = 254;

fn cidr(s: &str) -> Cidr {
    let (a, p) = s.split_once('/').expect("cidr");
    Cidr::new(a.parse().expect("addr"), p.parse().expect("prefix"))
}

/// A small but realistic desired state: one upstream as the default egress, a direct carve-out
/// for private ranges, a resolver-populated direct set, and the kill-switch armed.
pub fn sample_plan() -> PlanRecord {
    PlanRecord {
        generation: 1,
        firewall: FirewallSpecRecord {
            wg: "wg0".into(),
            uplink: "eth0".into(),
            masquerade: vec!["eth0".into()],
            dns_port: 53,
            direct_mark: DIRECT_MARK,
            killswitch: true,
            mss_clamp: true,
            sets: vec![
                SetSpecRecord {
                    name: "via_airvpn4".into(),
                    family: Family::V4,
                    kind: SetKindRecord::Static {
                        nets: [cidr("203.0.113.0/24")].into_iter().collect(),
                    },
                    target: EgressRef::upstream("airvpn"),
                    mark: UPSTREAM_MARK,
                },
                SetSpecRecord {
                    name: "direct4".into(),
                    family: Family::V4,
                    kind: SetKindRecord::Static {
                        nets: [cidr("10.0.0.0/8"), cidr("192.168.0.0/16")].into_iter().collect(),
                    },
                    target: EgressRef::Direct,
                    mark: DIRECT_MARK,
                },
                SetSpecRecord {
                    name: "ddns4".into(),
                    family: Family::V4,
                    kind: SetKindRecord::Dynamic,
                    target: EgressRef::Direct,
                    mark: DIRECT_MARK,
                },
            ],
            // Upstream sets first, direct last: every match fires and the last write wins.
            steer_order: vec!["via_airvpn4".into(), "direct4".into(), "ddns4".into()],
            known_marks: vec![DIRECT_MARK, UPSTREAM_MARK],
            pin_default_flows: true,
        },
        routing: RoutingSpecRecord {
            rules: vec![
                RuleRecord {
                    selector: SelectorRecord::FwMark { mark: UPSTREAM_MARK },
                    table: UPSTREAM_TABLE,
                    priority: 100,
                },
                RuleRecord {
                    selector: SelectorRecord::FwMark { mark: DIRECT_MARK },
                    table: MAIN_TABLE,
                    priority: 100,
                },
                RuleRecord {
                    selector: SelectorRecord::Iif { iface: "wg0".into() },
                    table: UPSTREAM_TABLE,
                    priority: 200,
                },
            ],
            // Only the upstream's table is ours; `main` carries the host's own default route.
            routes: vec![RouteRecord {
                table: UPSTREAM_TABLE,
                oif: "wgvpn0".into(),
                family: Family::V4,
            }],
        },
        device: DeviceRecord {
            iface: "wg0".into(),
            public_key: "SERVERPUB".into(),
            listen_port: 51820,
            addrs: vec![cidr("10.8.0.1/24")],
            mtu: None,
            peers: vec![PeerRecord {
                public_key: "CLIENTPUB".into(),
                preshared_key: false,
                allowed_ips: [cidr("10.8.0.2/32")].into_iter().collect(),
            }],
        },
        upstreams: vec![UpstreamRecord {
            name: "airvpn".into(),
            iface: "wgvpn0".into(),
            public_key: "UPSTREAMPUB".into(),
            peer_public_key: "PROVIDERPUB".into(),
            preshared_key: false,
            endpoint: "vpn.example:51820".into(),
            keepalive: Some(25),
            addrs: vec![cidr("10.16.1.1/32")],
            mtu: None,
            mark: UPSTREAM_MARK,
            table: UPSTREAM_TABLE,
        }],
        egresses: vec![
            EgressRecord {
                target: EgressRef::Direct,
                mark: DIRECT_MARK,
                table: MAIN_TABLE,
                oif: "eth0".into(),
            },
            EgressRecord {
                target: EgressRef::upstream("airvpn"),
                mark: UPSTREAM_MARK,
                table: UPSTREAM_TABLE,
                oif: "wgvpn0".into(),
            },
        ],
        local_addrs: vec!["10.8.0.1".parse().expect("local addr")],
        default_egress: EgressRef::upstream("airvpn"),
    }
}

/// An observation that exactly satisfies a plan: the converged starting point.
pub fn converged_snapshot(plan: &PlanRecord) -> SnapshotRecord {
    let fw = &plan.firewall;
    let mut static_sets = BTreeMap::new();
    let mut dynamic_sets = BTreeSet::new();
    for s in &fw.sets {
        match &s.kind {
            SetKindRecord::Static { nets } => {
                static_sets.insert(s.name.clone(), nets.clone());
            }
            SetKindRecord::Dynamic => {
                dynamic_sets.insert(s.name.clone());
            }
        }
    }
    let mut chains: BTreeSet<String> =
        ["premark", "postnat", "dnsnat"].iter().map(|s| s.to_string()).collect();
    if fw.killswitch {
        chains.insert("killswitch".into());
    }
    if fw.mss_clamp {
        chains.insert("mssclamp".into());
    }

    SnapshotRecord {
        taken_monotonic_ns: 0,
        firewall: FirewallStateRecord::Present(Box::new(FirewallPresentRecord {
            chains,
            static_sets,
            dynamic_sets,
            premark_steering: fw
                .steer_order
                .iter()
                .map(|n| {
                    let s = fw.sets.iter().find(|s| &s.name == n).expect("steered set in plan");
                    SteerRecord { set: n.clone(), mark: s.mark }
                })
                .collect(),
            ct_restore_marks: Some(fw.known_marks.clone()),
            ct_save: true,
            ct_pin_default: fw.pin_default_flows,
            killswitch_rule: fw.killswitch,
            invalid_drop: fw.killswitch && fw.pin_default_flows,
            masquerade: fw.masquerade.clone(),
            dns_redirect: true,
            unknown_objects: Vec::new(),
        })),
        routing: RoutingStateRecord {
            rules: plan.routing.rules.clone(),
            routes: plan.routing.routes.clone(),
        },
        device: DeviceStateRecord::Present(Box::new(DevicePresentRecord {
            listen_port: Some(plan.device.listen_port),
            private_key_matches: true,
            addrs: plan.device.addrs.iter().copied().collect(),
            peers: plan
                .device
                .peers
                .iter()
                .map(|p| ObservedPeerRecord {
                    public_key: p.public_key.clone(),
                    preshared_key: p.preshared_key,
                    allowed_ips: p.allowed_ips.clone(),
                })
                .collect(),
        })),
        upstreams: plan
            .upstreams
            .iter()
            .map(|u| UpstreamStateRecord {
                name: u.name.clone(),
                present: true,
                private_key_matches: Some(true),
                addrs: u.addrs.iter().copied().collect(),
                peer_public_key: Some(u.peer_public_key.clone()),
                preshared_key: Some(u.preshared_key),
                endpoint: Some("198.51.100.7:51820".into()),
                handshake_age_secs: Some(5),
                tx_bytes: 1024,
                rx_bytes: 2048,
            })
            .collect(),
        resolver_listening: true,
    }
}

/// A drift record for a missing policy rule, with the identity the daemon would give it.
pub fn drift_policy_rule_missing(rule: &RuleRecord) -> DriftRecord {
    let subject = StableKey::of("policy-rule-missing").field("rule", rule.stable_key()).build();
    DriftRecord {
        id: DriftId::of(&subject),
        kind: DriftKind::PolicyRuleMissing,
        subject,
        detail: rule.to_string(),
        informational: false,
    }
}

/// A drift record for a missing default route.
pub fn drift_route_missing(route: &RouteRecord) -> DriftRecord {
    let subject = StableKey::of("default-route-missing").field("route", route.stable_key()).build();
    DriftRecord {
        id: DriftId::of(&subject),
        kind: DriftKind::DefaultRouteMissing,
        subject,
        detail: route.to_string(),
        informational: false,
    }
}

/// A drift record for a stale `wg0` setting.
pub fn drift_device_setting(iface: &str, setting: &str) -> DriftRecord {
    let subject = StableKey::of("device-setting-stale")
        .field("setting", setting)
        .field("iface", iface)
        .build();
    DriftRecord {
        id: DriftId::of(&subject),
        kind: DriftKind::DeviceSettingStale,
        subject,
        detail: format!("{setting} on {iface}"),
        informational: false,
    }
}

/// The managed-state subject of one device setting, for building matching projections.
pub fn device_subject(iface: &str, setting: &str) -> StableKey {
    device_setting_key(iface, setting)
}

/// Builds a bundle by hand.
///
/// Thin on purpose: it fixes the identity and provenance and hands out the writer, so a test
/// spells out the exact sequence of events it wants. A builder that assembled "a healthy run"
/// from a few parameters would hide the very structure the tests are about.
pub struct EvidenceBuilder {
    writer: EvidenceWriter,
}

impl EvidenceBuilder {
    /// Start a synthetic bundle with a fixed run id, so fixtures are byte-stable.
    pub fn start(root: impl AsRef<Path>, scenario: &str) -> SinkResult<EvidenceBuilder> {
        Self::start_with(root, scenario, "0123456789abcdef0123456789abcdef", Seed(42))
    }

    /// Start a bundle that claims a different provenance.
    ///
    /// Provenance is not decoration: `INV-SNAPSHOT-FIDELITY` is graded only for a real kernel,
    /// and everything else falls to `INV-SNAPSHOT-CONSISTENCY`. Testing both sides of that split
    /// needs a hand-built run that says it came off a kernel — which is exactly the claim the
    /// verifier is trusting, and therefore exactly what the negative tests must be able to make.
    pub fn start_as(
        root: impl AsRef<Path>,
        scenario: &str,
        source: EvidenceSource,
    ) -> SinkResult<EvidenceBuilder> {
        Self::start_full(root, scenario, "0123456789abcdef0123456789abcdef", Seed(42), source)
    }

    pub fn start_with(
        root: impl AsRef<Path>,
        scenario: &str,
        run_id: &str,
        seed: Seed,
    ) -> SinkResult<EvidenceBuilder> {
        Self::start_full(
            root,
            scenario,
            run_id,
            seed,
            EvidenceSource::Synthetic { builder: "EvidenceBuilder".into() },
        )
    }

    fn start_full(
        root: impl AsRef<Path>,
        scenario: &str,
        run_id: &str,
        seed: Seed,
        source: EvidenceSource,
    ) -> SinkResult<EvidenceBuilder> {
        let opts = StartOpts {
            run_id: RunId(run_id.to_string()),
            scenario_id: ScenarioId::new(scenario),
            seed,
            source,
            software: BuildInfo { version: "test".into(), git_sha: "test".into() },
            harness_rev: "test".into(),
            host: HostInfo { kernel: "test".into(), hostname: "test".into() },
            stream: "main".into(),
            segment: None,
        };
        Ok(EvidenceBuilder { writer: EvidenceWriter::start(root, opts)? })
    }

    pub fn writer(&self) -> &EvidenceWriter {
        &self.writer
    }

    /// Emit one event from the controller.
    pub fn controller(&self, generation: u64, event: Event) -> SinkResult<u64> {
        self.writer.emit(Origin::Controller, Some(generation), event)
    }

    /// Emit one event from an observer or the harness.
    pub fn observed(&self, origin: Origin, generation: u64, event: Event) -> SinkResult<u64> {
        self.writer.emit(origin, Some(generation), event)
    }

    /// Record a plan and return the id-bearing reference.
    pub fn plan(&self, plan: &PlanRecord) -> SinkResult<crate::sink::PlanRef> {
        self.writer.plan(plan.generation, &|| plan.clone())
    }

    /// Record an observation.
    pub fn snapshot(
        &self,
        purpose: crate::schema::SnapshotPurpose,
        pass: Option<u64>,
        caused_by: Option<crate::ids::DecisionId>,
        record: &SnapshotRecord,
    ) -> SinkResult<SnapshotId> {
        self.writer.snapshot(crate::sink::SnapshotRequest {
            purpose,
            pass,
            caused_by,
            record: &|| record.clone(),
        })
    }

    /// Seal the bundle.
    pub fn finish(self, converged_at_end: bool) -> SinkResult<crate::bundle::Meta> {
        self.writer.finish(RunOutcome::Completed, converged_at_end)
    }
}

/// A sink that stops being able to record, part-way through a run.
///
/// Disk-full is the failure this stands in for, and it is the one that matters most: a run whose
/// evidence stopped halfway is a run nobody verified, and the bundle must say so rather than
/// looking merely short. Every later call fails, `finish` seals the bundle as
/// [`crate::bundle::BundleStatus::Unverifiable`], and the reader refuses it — so the verdict is
/// `InvalidEvidence`, never a pass.
///
/// The trigger is an event *type name* (`"kernel_write"`, `"action_completed"`, …), so a
/// scenario can put the failure exactly where it wants: after a mutation has happened but before
/// anything recorded that it succeeded is the interesting case.
pub struct PoisonAfter {
    inner: Arc<EvidenceWriter>,
    after: &'static str,
    fired: AtomicBool,
}

impl PoisonAfter {
    pub fn new(inner: Arc<EvidenceWriter>, after: &'static str) -> PoisonAfter {
        PoisonAfter { inner, after, fired: AtomicBool::new(false) }
    }

    fn arm_if(&self, type_name: &str) {
        if type_name == self.after && !self.fired.swap(true, Ordering::SeqCst) {
            self.inner.poison(format!("injected failure after {type_name}"));
        }
    }
}

impl TraceSink for PoisonAfter {
    fn emit(
        &self,
        origin: Origin,
        desired_generation: Option<u64>,
        event: Event,
    ) -> SinkResult<u64> {
        let name = event.type_name();
        let seq = self.inner.emit(origin, desired_generation, event)?;
        self.arm_if(name);
        Ok(seq)
    }

    fn snapshot(&self, req: SnapshotRequest<'_>) -> SinkResult<SnapshotId> {
        self.inner.snapshot(req)
    }

    fn plan(&self, generation: u64, record: &dyn Fn() -> PlanRecord) -> SinkResult<PlanRef> {
        self.inner.plan(generation, record)
    }

    fn artifact(&self, name: &str, bytes: &[u8]) -> SinkResult<ArtifactRef> {
        self.inner.artifact(name, bytes)
    }

    fn alloc_decision(&self) -> DecisionId {
        self.inner.alloc_decision()
    }
    fn alloc_action(&self) -> ActionId {
        self.inner.alloc_action()
    }
    fn alloc_flow(&self) -> FlowId {
        self.inner.alloc_flow()
    }
    fn alloc_mutation(&self) -> MutationId {
        self.inner.alloc_mutation()
    }
    fn alloc_fault(&self) -> FaultId {
        self.inner.alloc_fault()
    }

    fn elapsed_ns(&self) -> u64 {
        TraceSink::elapsed_ns(self.inner.as_ref())
    }
}
