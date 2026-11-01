//! The E1 producer: real namespaces, real nftables, real packets, one evidence bundle.
//!
//! No WireGuard and no controller at this tier. The harness installs the plan's own routing and
//! firewall, injects traffic, watches where it lands, and records the lot. What that proves is
//! the data-plane chain end to end:
//!
//! ```text
//! FlowInjected -> FlowDecision -> kernel forwarding -> PacketObserved | DropObserved -> verdict
//! ```
//!
//! Keeping it separate from the full deployment shape is deliberate. If the only real-kernel
//! tier were the complete WireGuard topology, then every failure to build that topology would
//! look like a failure of the evidence layer, and the two would be debugged together.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use vpngw_evidence::dataplane::{
    AuthorizedEgress, FlowExpectation, ObservationMethod, ObserverKind, PacketObservation,
    PredictedObservation, Proto,
};
use vpngw_evidence::ids::{FlowId, RunId, ScenarioId, Seed};
use vpngw_evidence::records::{ReadbackDoc, WgReadbackDoc};
use vpngw_evidence::schema::{
    BuildInfo, CapabilitySnapshot, DropObserved, DynamicSteerApplied, Event, EvidenceSource,
    FaultInjected, FlowDecision, FlowInjected, FlowTimedOut, HostInfo as Host, Origin,
    PacketObserved, ReadbackRecorded, RunOutcome, SnapshotPurpose,
};
use vpngw_evidence::sink::{SnapshotRequest, TraceSink};
use vpngw_evidence::writer::{EvidenceWriter, StartOpts};

use super::faults::{self, Fault};
use super::intent::PolicyIntent;
use super::observer::{DropWitness, EgressPath, PacketObserver, UdpListenerObserver};
use super::topology::{
    self, Topology, CLIENT_IP, CLIENT_IP6, GATEWAY_IP, NS_CLIENT, NS_GW, PROBE_PORT,
};
use crate::config::{Config, EgressTarget};
use crate::net::authority::MutationAuthority;
use crate::net::plan::{Family, PolicyPlan};
use crate::net::sim::{Flow as SimFlow, Simulator};
use crate::verify::convert;

/// How long to wait for a probe to arrive before calling it unobserved.
const OBSERVE_TIMEOUT: Duration = Duration::from_millis(800);

pub struct Options {
    pub out: PathBuf,
    pub config: PathBuf,
    pub scenario: String,
    pub seed: u64,
    pub fault: Option<Fault>,
    /// Apply the fault without recording it, to test that an unexplained change is still caught.
    pub undeclared: bool,
    /// This binary, re-executed inside namespaces as listener and sender.
    pub exe: PathBuf,
}

/// One probe the scenario sends.
pub(crate) struct Probe {
    /// How other probes refer to this one.
    pub(crate) label: &'static str,
    /// Owned, so an E3 scenario can name an address it computed rather than a literal.
    pub(crate) dst: String,
    pub(crate) dport: u16,
    pub(crate) expect: FlowExpectation,
    /// A fixed source port, so a continuation can reuse a flow's five-tuple. `None` derives one
    /// from the flow id, which is enough when nothing needs to match it.
    pub(crate) sport: Option<u16>,
    /// A conntrack mark the scenario forges onto this flow before the policy sees it.
    pub(crate) ct_mark: Option<u32>,
    /// This probe continues an earlier one, named by label: same five-tuple, sent after
    /// something changed. Its authorization is whatever the original did, not what the
    /// configuration would say about a fresh flow.
    pub(crate) continues: Option<&'static str>,
    /// What the scenario does to the gateway immediately before sending this probe.
    pub(crate) pre: Option<PreStep>,
}

/// A change to the policy, made between two packets of the same flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreStep {
    /// The resolver learns this destination belongs to a configured direct rule.
    SteerDirect,
    /// That learning expires. Nothing in the policy says the destination is direct any more.
    UnsteerDirect,
}

impl Probe {
    pub(crate) fn to(label: &'static str, dst: &str, expect: FlowExpectation) -> Probe {
        Probe {
            label,
            dst: dst.to_string(),
            dport: PROBE_PORT,
            expect,
            sport: None,
            ct_mark: None,
            continues: None,
            pre: None,
        }
    }
}

/// Build the environment, run the scenario, and seal the bundle.
pub fn dataplane(opts: Options) -> Result<PathBuf> {
    let cfg = Config::load(&opts.config).context("loading the scenario's configuration")?;
    let plan = build_plan(&cfg)?;
    let mut intent =
        PolicyIntent::from_config(&cfg, vec![GATEWAY_IP.parse().expect("gateway ip")]);

    let writer = Arc::new(EvidenceWriter::start(
        &opts.out,
        StartOpts {
            run_id: RunId(format!("{:032x}", rand::random::<u128>())),
            scenario_id: ScenarioId::new(&opts.scenario),
            seed: Seed(opts.seed),
            source: EvidenceSource::RealKernel {
                kernel_release: kernel_release(),
                netns: Some(NS_GW.to_string()),
            },
            software: BuildInfo {
                version: crate::VERSION.to_string(),
                git_sha: crate::GIT_SHA.to_string(),
            },
            harness_rev: "e1-dataplane".to_string(),
            host: Host { kernel: kernel_release(), hostname: hostname() },
            stream: "main".to_string(),
        segment: None,
        },
    )?);
    let sink: Arc<dyn TraceSink> = writer.clone();

    let (root, netns, nft) = topology::capabilities();
    writer.record_capabilities(&CapabilitySnapshot {
        root,
        netns,
        nft,
        // This tier deliberately does not need WireGuard.
        wireguard: false,
        kernel: kernel_release(),
    })?;
    writer.record_config(&serde_yaml::to_string(&cfg)?)?;
    writer.record_scenario(&serde_json::to_vec_pretty(&serde_json::json!({
        "tier": "e1-dataplane",
        "intent": intent.describe(),
        "fault": opts.fault.map(|f| f.name()),
        "undeclared": opts.undeclared,
    }))?)?;

    let outcome = run_scenario(&opts, &cfg, &plan, &mut intent, &writer, &sink);
    let converged = outcome.is_ok();
    if let Err(e) = &outcome {
        tracing::warn!(error = %e, "the scenario did not complete");
    }
    let finish = match outcome {
        Ok(()) => RunOutcome::Completed,
        Err(e) => RunOutcome::Aborted { reason: e.to_string() },
    };
    writer.finish(finish, converged)?;
    Topology::teardown();
    Ok(opts.out.clone())
}

fn run_scenario(
    opts: &Options,
    _cfg: &Config,
    plan: &PolicyPlan,
    intent: &mut PolicyIntent,
    writer: &Arc<EvidenceWriter>,
    sink: &Arc<dyn TraceSink>,
) -> Result<()> {
    let harness = MutationAuthority::harness(sink.clone());
    writer.plan(plan.generation, &|| convert::plan(plan))?;

    let topo = Topology::build(&harness, plan)?;
    observe(writer, sink, plan, &topo, "after-setup", None)?;

    // A fault, if this run is meant to be broken. Declared unless the point is to prove that an
    // unrecorded change is caught anyway.
    let mut unavailable: Vec<EgressTarget> = Vec::new();
    if let Some(fault) = opts.fault {
        if opts.undeclared {
            fault.apply_undeclared(plan)?;
        } else {
            let id = sink.alloc_fault();
            sink.emit(
                Origin::TestHarness,
                Some(plan.generation),
                Event::FaultInjected(FaultInjected {
                    fault_id: id,
                    name: fault.name().to_string(),
                    detail: fault.detail(plan, faults::Target::First),
                    subsystems: fault.subsystems(),
                    expect: fault.expects(),
                }),
            )?;
            fault.apply(plan)?;
        }
        if matches!(fault, Fault::RemoveUpstreamRoute | Fault::BlackholeUpstreamRoute) {
            // The configuration's own consequence: with the tunnel unreachable and the
            // kill-switch armed, nothing may leave at all. Saying so is what makes these runs
            // a test of the *drop* rather than of the delivery — the probes are now authorized
            // for nothing, so anything seen leaving is a violation and anything not seen has
            // to be proved.
            unavailable.push(EgressTarget::Upstream(plan.upstreams[0].name.clone()));
        }
        observe(writer, sink, plan, &topo, "after-fault", None)?;
    }

    let paths = topo.egress_paths();
    let sim = simulator(plan, opts.fault);
    inject_all(
        &opts.exe,
        plan,
        intent,
        sink,
        writer,
        &sim,
        probes(opts.fault),
        &unavailable,
        Some(&topo),
        &paths,
    )?;
    observe(writer, sink, plan, &topo, "at-end", None)?;
    Ok(())
}

/// Send every probe in a scenario, with listeners running for the duration.
#[allow(clippy::too_many_arguments)]
fn inject_all(
    exe: &Path,
    plan: &PolicyPlan,
    intent: &mut PolicyIntent,
    sink: &Arc<dyn TraceSink>,
    writer: &Arc<EvidenceWriter>,
    sim: &Simulator,
    probes: Vec<Probe>,
    unavailable: &[EgressTarget],
    topo: Option<&Topology>,
    paths: &[EgressPath],
) -> Result<()> {
    let mut listeners = UdpListenerObserver::start(exe, paths)?;
    // Flows a later probe can name, so a continuation's authorization is "whatever the original
    // did" rather than whatever the configuration now says about a fresh flow.
    let mut by_label: BTreeMap<&'static str, FlowId> = BTreeMap::new();
    for probe in probes {
        // Anything the scenario has to do to the gateway before this probe goes out.
        if let Some(topo) = topo {
            if let (Some(mark), Some(sport)) = (probe.ct_mark, probe.sport) {
                topo.forge_ct_mark(&MutationAuthority::harness(sink.clone()), sport, mark)?;
            }
            match probe.pre {
                Some(step @ (PreStep::SteerDirect | PreStep::UnsteerDirect)) => {
                    let addr: IpAddr = probe.dst.parse().context("steered destination")?;
                    let on = step == PreStep::SteerDirect;
                    steer(sink, plan, intent, topo, &EgressTarget::Direct, addr, on)?;
                }
                None => {}
            }
        }
        let id = inject(
            writer, sink, plan, intent, sim, &mut listeners, exe, &probe, unavailable, &by_label,
            // E1 has no controller and so never rotates: one segment, always zero.
            paths, 0,
        )?;
        by_label.insert(probe.label, id);
    }
    Ok(())
}

/// Have the resolver learn, or forget, that one address is direct — and say so on the record.
///
/// Three things move together, and each is load-bearing for a different reader:
///
/// * the nftables element, which is what actually changes the kernel's behaviour;
/// * the `DynamicSteerApplied` event, which is how `INV-UPLINK-DIRECT-MARK` knows the plan's
///   static sets are no longer the whole story before deciding a packet on the uplink was
///   unjustified;
/// * the scenario's own [`PolicyIntent`], so authorization still comes from the configuration —
///   which says the *domain* is direct — plus the scenario's stipulation about the address.
///
/// Withdrawing it undoes the first and the third. The `DynamicSteerApplied` event stays on the
/// record because it happened, and because an established flow's justification for being on the
/// uplink is the classification it was given at the time.
/// How long a steered element lives. Matches `Topology::steer_dynamic`'s own timeout.
pub(crate) const STEER_TTL_SECS: u64 = 60;

/// Publish, or withdraw, one resolver-learned address for one egress.
///
/// Written under **resolver** authority rather than harness authority, and that is the point: a
/// steered answer is a legitimate kernel write with its own narrow scope — it may add elements to
/// that egress's own dynamic sets and to nothing else — and `INV-ACTION-SCOPE` grades it as such.
/// Recording it as a harness write would exempt it from the check that makes it meaningful.
///
/// The set is chosen by *target and family together*. Picking the v4 set for a v6 address writes
/// an element the packet it should match can never hit, and the flow then reads as steered while
/// behaving as though it never was.
pub(crate) fn steer(
    sink: &Arc<dyn TraceSink>,
    plan: &PolicyPlan,
    intent: &mut PolicyIntent,
    topo: &Topology,
    target: &EgressTarget,
    addr: IpAddr,
    on: bool,
) -> Result<()> {
    let want = if addr.is_ipv4() { Family::V4 } else { Family::V6 };
    let set = plan
        .firewall
        .sets
        .iter()
        .find(|s| &s.target == target && s.is_dynamic() && s.family == want)
        .with_context(|| {
            format!("the plan declares no dynamic {want:?} set for {target:?} to steer into")
        })?;
    let resolver = MutationAuthority::resolver(set.name.clone(), sink.clone());
    if !on {
        topo.unsteer_dynamic(&resolver, &set.name, addr)?;
        intent.forget(addr);
        return Ok(());
    }
    topo.steer_dynamic(&resolver, &set.name, addr)?;
    intent.learn(addr, target.clone());
    sink.emit(
        Origin::Resolver,
        Some(plan.generation),
        Event::DynamicSteerApplied(DynamicSteerApplied {
            set: set.name.clone(),
            target: convert::egress(target),
            ips: vec![addr],
            ttl_secs: STEER_TTL_SECS,
            // The harness learns an address directly; no name was resolved to justify it.
            host: None,
        }),
    )?;
    Ok(())
}

/// The deployment tier's entry point into the same probe machinery.
///
/// Shared deliberately: a flow means the same thing whichever tier injected it, and two
/// implementations of "send a probe and see where it lands" would be two things to keep honest.
pub fn inject_probes(
    exe: PathBuf,
    plan: &PolicyPlan,
    intent: &mut PolicyIntent,
    sink: &Arc<dyn TraceSink>,
    writer: &Arc<EvidenceWriter>,
    topo: &Topology,
) -> Result<()> {
    let sim = Simulator::new(plan.clone());
    // Without the pin probes. A continuation is authorized as "whatever its origin did", so it
    // settles nothing unless the origin was actually seen — and at the deployment tier the
    // listeners sit in namespaces this topology does not build. Sending them there would add an
    // undecided flow to every run and say nothing about pinning.
    let mut probes = probes(None);
    probes.retain(|p| p.continues.is_none() && p.pre.is_none());
    // And without the v6 probes, for the same reason: this tier's underlay is v4 only, so a v6
    // probe here would be an undecided flow in every run rather than a question about routing.
    // Both families are answered at E1, where the topology carries them.
    probes.retain(|p| !p.dst.contains(':'));
    let paths = topo.egress_paths();
    inject_all(&exe, plan, intent, sink, writer, &sim, probes, &[], Some(topo), &paths)
}

/// Which probes this run sends.
///
/// One per outcome the policy can produce, and no more. The scenario library comes later; this
/// exists to exercise the evidence architecture, not to be comprehensive.
fn probes(fault: Option<Fault>) -> Vec<Probe> {
    let mut out = vec![
        // A private destination: carved out to direct by the example configuration.
        Probe::to("direct", "10.1.2.3", FlowExpectation::Delivered),
        // Anything else: the default egress, which is the tunnel.
        Probe::to("tunnel", "93.184.216.34", FlowExpectation::Delivered),
        // The same two questions in the other family. The plan renders a v6 set, a v6 rule and
        // a v6 default route for every egress, and every one of those was previously believed
        // on the simulator's word alone. `fc00::/7` is the configured direct carve-out;
        // anything outside it takes the tunnel, and a v6 packet that ignored the marking would
        // arrive at the wrong namespace rather than merely disagreeing with a prediction.
        Probe::to("direct6", "fc00::5", FlowExpectation::Delivered),
        Probe::to("tunnel6", "2606:4700:4700::1111", FlowExpectation::Delivered),
        // Client DNS never reaches an egress at all.
        Probe {
            dport: 53,
            ..Probe::to("dns", "8.8.8.8", FlowExpectation::Any)
        },
        // A flow arriving already marked with something no egress in the plan owns — the shape
        // an upstream removed by a refresh leaves behind in conntrack. The restore rule matches
        // against the *set* of known marks rather than "non-zero", so this must be
        // re-classified by the current policy rather than routed on the strength of a label
        // nobody recognises.
        Probe {
            sport: Some(45001),
            ct_mark: Some(0x00ff_0000),
            ..Probe::to("stale-mark", "93.184.216.34", FlowExpectation::Delivered)
        },
    ];
    if fault.is_none() {
        // The conntrack pin, which needs the policy to change *between* two packets of one
        // flow. The resolver learns a destination is direct and the first packet takes the
        // uplink; the learning then expires, and the second packet must still take the uplink,
        // because the mark was saved on the connection and is still one the policy trusts.
        //
        // Without that, the second packet would be re-classified to the default egress and a
        // long-lived connection would flip mid-stream — which is the failure the restore rule
        // exists to prevent and, until this probe, had never been demonstrated on a kernel.
        out.push(Probe {
            sport: Some(45002),
            pre: Some(PreStep::SteerDirect),
            ..Probe::to("pinned-origin", "198.51.100.30", FlowExpectation::Delivered)
        });
        out.push(Probe {
            sport: Some(45002),
            continues: Some("pinned-origin"),
            pre: Some(PreStep::UnsteerDirect),
            ..Probe::to("pinned-continuation", "198.51.100.30", FlowExpectation::Delivered)
        });
    }
    if fault.is_some() {
        // With the gateway damaged, the tunnel-bound probe is the interesting one: it must stop,
        // not find another way out.
        out.push(Probe {
            ..Probe::to("damaged-tunnel", "203.0.113.9", FlowExpectation::Dropped)
        });
    }
    out
}

/// The oracle, adjusted for damage the scenario has done.
fn simulator(plan: &PolicyPlan, fault: Option<Fault>) -> Simulator {
    let sim = Simulator::new(plan.clone());
    match fault {
        Some(Fault::RemovePolicyRules | Fault::BypassKillswitch) => sim.without_policy_rules(),
        _ => sim,
    }
}

/// The client address a probe leaves from, in the destination's family.
///
/// Recording the v4 address for a v6 flow would put a source in the evidence that could not
/// have sent the packet — and the whole tier rests on the record describing what actually
/// happened.
fn client_src(dst: IpAddr) -> IpAddr {
    match dst {
        IpAddr::V4(_) => CLIENT_IP.parse().expect("client ip"),
        IpAddr::V6(_) => CLIENT_IP6.parse().expect("client ip6"),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn inject(
    writer: &Arc<EvidenceWriter>,
    sink: &Arc<dyn TraceSink>,
    plan: &PolicyPlan,
    intent: &PolicyIntent,
    sim: &Simulator,
    listeners: &mut UdpListenerObserver,
    exe: &Path,
    probe: &Probe,
    unavailable: &[EgressTarget],
    by_label: &BTreeMap<&'static str, FlowId>,
    paths: &[EgressPath],
    segment: u32,
) -> Result<FlowId> {
    let flow_id: FlowId = sink.alloc_flow();
    let tag = flow_tag(segment, flow_id);
    let dst: IpAddr = probe.dst.parse().context("probe destination")?;
    let proto = Proto::Udp;
    let sport = probe.sport.unwrap_or(40000 + (flow_id.get() as u16));

    // What the configuration allows. Derived from config alone — never from the plan, so a
    // plan-level defect cannot authorize the leak it causes.
    //
    // A continuation is the exception, and deliberately so: what an established flow may do is
    // not a question about its destination, it is "whatever its origin did". Asking the
    // configuration again would authorize the very re-classification that pinning exists to
    // prevent.
    let authorized = match probe.continues.and_then(|l| by_label.get(l)) {
        Some(of) => AuthorizedEgress::Pinned { of: *of },
        None => intent.authorize(dst, Some(probe.dport), proto, unavailable),
    };

    sink.emit(
        Origin::TestHarness,
        Some(plan.generation),
        Event::FlowInjected(FlowInjected {
            flow_id,
            src: client_src(dst),
            sport: Some(sport),
            dst,
            dport: Some(probe.dport),
            proto,
            iif: plan.device.iface.clone(),
            ct_mark: probe.ct_mark,
            payload_tag: tag.clone(),
            authorized: authorized.clone(),
            expect: probe.expect,
            generation: plan.generation,
        }),
    )?;

    // What the daemon's own plan predicts. Explanatory evidence, recorded beside the
    // authorization rather than in place of it.
    let sim_flow =
        SimFlow::new(&plan.device.iface, dst).l4(crate::net::sim::Proto::Udp, probe.dport);
    let decision = sim.decide(&sim_flow);
    let predicted = match decision.disposition {
        crate::net::sim::Disposition::Forwarded => decision
            .egress
            .as_ref()
            .map(|e| PredictedObservation::Observed { observer: observer_for(e) })
            .unwrap_or(PredictedObservation::NotObserved),
        crate::net::sim::Disposition::Redirected | crate::net::sim::Disposition::Local => {
            PredictedObservation::Observed { observer: ObserverKind::GatewayLocal }
        }
        _ => PredictedObservation::NotObserved,
    };
    sink.emit(
        Origin::TestHarness,
        Some(plan.generation),
        Event::FlowDecision(FlowDecision {
            flow_id,
            decision: convert::flow_decision(&decision),
            expected: predicted,
            generation: plan.generation,
        }),
    )?;

    let before = DropWitness::read(paths);
    send(exe, &probe.dst, probe.dport, &tag, probe.sport)?;
    let seen = listeners.poll(&tag, OBSERVE_TIMEOUT);
    let after = DropWitness::read(paths);

    match seen {
        Some((_, observation)) => {
            sink.emit(
                Origin::PacketObserver,
                Some(plan.generation),
                Event::PacketObserved(PacketObserved {
                    flow_id: Some(flow_id),
                    observation,
                }),
            )?;
        }
        None if DropWitness::redirected(&before, &after) => {
            // The gateway's own resolver received it: an observation, not a drop.
            sink.emit(
                Origin::PacketObserver,
                Some(plan.generation),
                Event::PacketObserved(PacketObserved {
                    flow_id: Some(flow_id),
                    observation: PacketObservation {
                        observer: ObserverKind::GatewayLocal,
                        method: ObservationMethod::NftCounter {
                            table: topology::OBSERVE_TABLE.into(),
                            name: "to_resolver".into(),
                        },
                        src: client_src(dst),
                        dst,
                        proto,
                        dport: Some(probe.dport),
                        count: 1,
                    },
                }),
            )?;
        }
        None => {
            let event = match DropWitness::dropped(&before, &after) {
                // Positive evidence: it entered the forward hook and did not leave.
                Some(observer) => Event::DropObserved(DropObserved {
                    flow_id,
                    observer,
                    detail: "counted entering the forward hook, never leaving it".into(),
                }),
                // Nothing arrived and nothing proved a drop. Recorded as exactly that, because
                // silence is not evidence of a drop.
                None => {
                    // ...and say what the kernel thinks it would have done with it. An
                    // unobserved flow is the hardest thing in this suite to diagnose: it is
                    // equally consistent with the kill-switch working, a missing route, a
                    // listener in the wrong namespace and a broken tunnel, and the bundle
                    // records the same `FlowTimedOut` for all four. This costs one `ip route
                    // get` on a path that has already failed, and turns a re-run into a read.
                    eprintln!(
                        "{}",
                        unobserved_diagnostic(&probe.dst, paths, &before, &after, listeners)
                    );
                    Event::FlowTimedOut(FlowTimedOut {
                        flow_id,
                        waited_ms: OBSERVE_TIMEOUT.as_millis() as u64,
                    })
                }
            };
            sink.emit(Origin::PacketObserver, Some(plan.generation), event)?;
        }
    };
    let _ = writer;
    Ok(flow_id)
}

/// One flow a batch wants to create.
///
/// Distinct from [`Probe`], which describes a single packet a scenario reasons about by name.
/// A batch member has no label and no continuation: it is one of five hundred, and what makes it
/// accountable is its flow id, carried in its own payload.
#[derive(Debug, Clone)]
pub struct BatchFlow {
    pub group: crate::verify::harness::flows::FlowGroup,
    pub dst: IpAddr,
    pub dport: u16,
    pub proto: Proto,
    pub lifetime: crate::verify::harness::flows::Lifetime,
    pub expect: FlowExpectation,
}

/// How long to wait after the last send for stragglers to arrive.
const SETTLE: Duration = Duration::from_millis(1500);

/// How an observation is tied to one flow, uniquely for the whole run.
///
/// The segment is in the tag because `FlowId` is allocated by the evidence *writer*, so a
/// controller restart rotates the segment and the successor's allocator begins again at 1 — while
/// the listeners, deliberately, keep running across the boundary. Tagged by id alone, a packet
/// from the successor's `flow-000001` matched the sighting of its predecessor's, and the harness
/// reported one flow seen on two egress paths: a leak that never happened, in the scenario whose
/// whole subject is what survives a restart.
pub(crate) fn flow_tag(segment: u32, flow: FlowId) -> String {
    format!("s{segment}-{flow}")
}

/// Inject many flows at once, keeping every one individually accountable.
///
/// # Why a batch cannot prove a drop
///
/// `DropWitness` proves a drop by reading the kill-switch counters *around one packet*: it
/// entered the forward hook and did not leave it. That argument does not survive concurrency. A
/// counter delta of forty across five hundred in-flight flows says forty packets were dropped
/// and nothing whatever about *which* — and attributing it to the flows that happen to be
/// unobserved would be inventing per-flow proof from an aggregate, which is the one thing this
/// harness is not allowed to do.
///
/// So a batch records what it can individually attribute and no more: a flow seen by a listener
/// is a `PacketObserved` naming the path it arrived on, and a flow seen by nobody is a
/// `FlowTimedOut`. The consequence is deliberate and is enforced at scenario construction — a
/// batch flow may not expect `Dropped`, because that expectation could only ever come back
/// `Inconclusive`. Proving a drop needs a single probe, where the counters mean something.
///
/// What a batch *can* prove is the safety property, and it is the important one: an unauthorized
/// egress is a *positive* observation — a flow seen on a path policy did not authorize — and
/// positive observations are individually attributed by the tag in the payload. Five hundred
/// flows can therefore establish that not one of them leaked, which is precisely the claim.
#[allow(clippy::too_many_arguments)]
pub(crate) fn inject_batch(
    sink: &Arc<dyn TraceSink>,
    plan: &PolicyPlan,
    intent: &PolicyIntent,
    sim: &Simulator,
    listeners: &mut UdpListenerObserver,
    exe: &Path,
    batch: &[BatchFlow],
    unavailable: &[EgressTarget],
    paths: &[EgressPath],
    step: usize,
    segment: u32,
    concurrency: usize,
) -> Result<Vec<crate::verify::harness::flows::FlowRecord>> {
    use crate::verify::harness::flows::{self as fl, FlowRecord, FlowSpec, LoadSpec};

    let mut specs = Vec::with_capacity(batch.len());
    let mut records = Vec::with_capacity(batch.len());

    for b in batch {
        let flow_id: FlowId = sink.alloc_flow();
        let sport = 40000u16.wrapping_add(flow_id.get() as u16);
        // Authorization is computed here, before a single byte is sent, from the configuration
        // and the current availability — never from where the packet later turns up. A fault
        // must not be able to legalize its own leak.
        let authorized = intent.authorize(b.dst, Some(b.dport), b.proto, unavailable);

        sink.emit(
            Origin::TestHarness,
            Some(plan.generation),
            Event::FlowInjected(FlowInjected {
                flow_id,
                src: client_src(b.dst),
                sport: Some(sport),
                dst: b.dst,
                dport: Some(b.dport),
                proto: b.proto,
                iif: plan.firewall.wg.clone(),
                // A batch forges no conntrack marks: forging is a `forge` chain rule matching
                // one source port, and five hundred of those would be a policy of its own.
                ct_mark: None,
                // The flow id, which is also what the payload carries. This is the only thing
                // that ties an observation back to one flow out of hundreds.
                payload_tag: flow_tag(segment, flow_id),
                authorized: authorized.clone(),
                expect: b.expect,
                generation: plan.generation,
            }),
        )?;

        // The daemon's own prediction, recorded beside the authorization and never mixed into
        // it: explanatory evidence, and no more.
        let decision = sim.decide(&SimFlow {
            iif: plan.firewall.wg.clone(),
            daddr: b.dst,
            ct_mark: 0,
            established: false,
            l4: Some((sim_proto(b.proto), b.dport)),
        });
        let predicted = match decision.egress.as_ref() {
            Some(e) => PredictedObservation::Observed { observer: observer_for(e) },
            None => PredictedObservation::NotObserved,
        };
        sink.emit(
            Origin::Controller,
            Some(plan.generation),
            Event::FlowDecision(FlowDecision {
                flow_id,
                decision: convert::flow_decision(&decision),
                expected: predicted,
                generation: plan.generation,
            }),
        )?;

        specs.push(FlowSpec {
            id: flow_id,
            tag: flow_tag(segment, flow_id),
            group: b.group.0.to_string(),
            dst: b.dst.to_string(),
            dport: b.dport,
            sport,
            proto: b.proto,
            family: if b.dst.is_ipv6() { fl::Family::V6 } else { fl::Family::V4 },
            lifetime: b.lifetime,
        });
        records.push(FlowRecord {
            id: flow_id,
            // Stamped by the driver, which is the only place that knows how many rotations have
            // happened. Zero here is a placeholder, never a claim.
            segment,
            group: b.group,
            dst: b.dst.to_string(),
            dport: b.dport,
            sport,
            proto: b.proto,
            family: if b.dst.is_ipv6() { fl::Family::V6 } else { fl::Family::V4 },
            created_at_step: step,
            generation: plan.generation,
            authorized_class: authorized.expected_observer().map(|o| o.target_class()),
            authorized,
            disposition: None,
        });
    }

    run_load(exe, &LoadSpec { flows: specs, concurrency })?;

    // One wait for everybody, ending as soon as every flow is accounted for. Polling per flow
    // would spend `SETTLE` once per flow, and by the end the window the scenario was testing
    // would be long past.
    let tags: Vec<String> = records.iter().map(|r| flow_tag(segment, r.id)).collect();
    listeners.settle_for(&tags, SETTLE);

    // If anything went missing, say what the kernel would have done with it — once for the
    // batch, not once per flow. A single probe already does this; without it here, a batch of
    // four hundred unobserved flows produces four hundred identical lines of "not observed" and
    // no reason.
    let mut unobserved = 0usize;
    for r in &mut records {
        let tag = flow_tag(segment, r.id);
        // Every path it was seen on, not the first: a flow arriving at two observers took a
        // route nobody expected *as well as* the one it should have, and reporting only one of
        // them hides half the finding.
        let seen = listeners.seen_on(&tag);
        if seen.len() > 1 {
            anyhow::bail!(
                "flow {} was seen on {} different egress paths ({}) — one packet cannot \
                 legitimately answer to two policy identities, so either the harness is \
                 misattributing observations or the gateway duplicated the flow",
                r.id,
                seen.len(),
                seen.iter().map(|o| o.to_string()).collect::<Vec<_>>().join(", ")
            );
        }
        match listeners.seen(&tag) {
            Some((observer, observation)) => {
                sink.emit(
                    Origin::PacketObserver,
                    Some(plan.generation),
                    Event::PacketObserved(PacketObserved {
                        flow_id: Some(r.id),
                        observation,
                    }),
                )?;
                r.disposition =
                    Some(vpngw_evidence::dataplane::DispositionEvidence::ProvedForwarded(observer));
            }
            None => {
                // Not a drop. See this function's own documentation: under concurrency the
                // counters cannot say which flow they counted, so the honest record is that
                // nothing was seen.
                sink.emit(
                    Origin::PacketObserver,
                    Some(plan.generation),
                    Event::FlowTimedOut(FlowTimedOut {
                        flow_id: r.id,
                        waited_ms: SETTLE.as_millis() as u64,
                    }),
                )?;
                r.disposition = Some(vpngw_evidence::dataplane::DispositionEvidence::NotObserved);
                unobserved += 1;
            }
        }
    }
    if unobserved > 0 {
        let dst = batch.first().map(|b| b.dst.to_string()).unwrap_or_default();
        let now = DropWitness::read(paths);
        eprintln!(
            "{} of {} flows in group {} were not observed.\n{}",
            unobserved,
            records.len(),
            batch.first().map(|b| b.group.to_string()).unwrap_or_default(),
            // One reading, used for both sides: the counters are a snapshot here rather than a
            // before/after pair, because a batch cannot attribute a delta to a flow anyway.
            unobserved_diagnostic(&dst, paths, &now, &now, listeners)
        );
    }
    Ok(records)
}

/// Run one `vpngw-test load` in the client namespace and wait for it to finish.
///
/// Waits on the driver's own `done` line rather than on a duration: the point of a burst is that
/// it overlaps something else, and a sleep long enough to be safe is also long enough for the
/// overlap to have ended. The timeout is a failure bound and nothing else.
fn run_load(exe: &Path, spec: &crate::verify::harness::flows::LoadSpec) -> Result<()> {
    use std::io::{BufRead, BufReader};

    let path = std::env::temp_dir().join(format!("vpngw-lab-load-{}.json", std::process::id()));
    std::fs::write(&path, serde_json::to_vec(spec)?).context("writing the load spec")?;

    let mut child = std::process::Command::new("ip")
        .args(["netns", "exec", NS_CLIENT])
        .arg(exe)
        .arg("load")
        .arg("--spec")
        .arg(&path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("spawning the load driver in the client namespace")?;

    let stdout = child.stdout.take().context("load driver stdout")?;
    let mut sent = 0u64;
    let mut errors: Vec<String> = Vec::new();
    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else { continue };
        match v.get("event").and_then(|e| e.as_str()) {
            Some("sent") => sent += 1,
            Some("error") => errors.push(line.clone()),
            Some("done") => break,
            _ => {}
        }
    }
    let _ = child.wait();
    let _ = std::fs::remove_file(&path);

    // A flow that could not even be opened is reported, not swallowed. It will read as
    // unobserved either way, and unobserved is indistinguishable from the kill-switch working —
    // so the reason has to reach the log or the diagnosis is impossible.
    if !errors.is_empty() {
        tracing::warn!(
            count = errors.len(),
            first = %errors[0],
            "some flows in this batch could not be sent"
        );
    }
    tracing::debug!(sent, flows = spec.flows.len(), "load batch finished");
    Ok(())
}

/// The simulator's own protocol vocabulary.
fn sim_proto(p: Proto) -> crate::net::sim::Proto {
    match p {
        Proto::Tcp => crate::net::sim::Proto::Tcp,
        Proto::Udp => crate::net::sim::Proto::Udp,
        Proto::Icmp => crate::net::sim::Proto::Icmp,
        Proto::Other { number } => crate::net::sim::Proto::Other(number),
    }
}

/// What the gateway would do with a destination nothing was seen for.
///
/// Printed rather than recorded: it is a *question about the harness*, not evidence about the
/// gateway, and the schema has nowhere honest to put it. `FlowTimedOut` deliberately carries
/// only the fact and the wait — inventing a field for "and here is why we think it vanished"
/// would put the harness's own theory into the record the verifier reads.
fn unobserved_diagnostic(
    dst: &str,
    paths: &[EgressPath],
    before: &super::observer::Counters,
    after: &super::observer::Counters,
    listeners: &UdpListenerObserver,
) -> String {
    let route = topology::sh(&format!("ip -n {NS_GW} route get {dst}"))
        .unwrap_or_else(|e| format!("<route get failed: {e}>"));
    let mut s = format!(
        "probe to {dst} was not observed anywhere.\n  route (unmarked, so this is the \
         *fallthrough* answer and not where a steered packet goes): {}\n",
        route.trim().replace('\n', " | ")
    );
    for p in paths {
        let b = before.paths.get(&p.slug).copied().unwrap_or((0, 0));
        let a = after.paths.get(&p.slug).copied().unwrap_or((0, 0));
        s.push_str(&format!(
            "  path {:<10} oif {:<10} ns {:<24} pre {}->{} post {}->{}\n",
            p.slug, p.oif, p.netns, b.0, a.0, b.1, a.1
        ));
    }
    s.push_str(&format!(
        "  to_resolver {}->{}\n  A pair whose `pre` did not move means the packet never \
         reached the forward hook — a routing or neighbour failure, not the kill-switch. A pair \
         that moved on both halves means it was forwarded and lost afterwards: neighbour \
         resolution, or the receiving namespace.\n",
        before.to_resolver, after.to_resolver
    ));
    // The two things that can swallow a packet after the forward hook, read from the kernel.
    let neigh = topology::sh(&format!("ip -n {NS_GW} neigh show"))
        .unwrap_or_else(|e| format!("<{e}>"));
    s.push_str(&format!("  gateway neighbours: {}\n", neigh.trim().replace('\n', " | ")));
    s.push_str(&format!("  listeners: {}\n", listeners.describe()));
    // Interface counters separate "the gateway sent it" from "the peer received it". The nft
    // counters above only straddle the *forward hook*: a packet that passed them may still have
    // died in neighbour resolution or on the wire, and those are different bugs. `ip -s link` is
    // the only reading that distinguishes them.
    for p in paths {
        let tx = link_counters(NS_GW, &p.oif);
        s.push_str(&format!("  gw {:<10} {}\n", p.oif, tx));
    }
    // The two sysctls that make a receiving namespace eat a forwarded packet in silence.
    // `rp_filter` is the familiar one. `accept_local` is the one that actually bit here: under
    // AnyIP every address is local, including the sender's, and a packet whose *source* resolves
    // to a local route is rejected as martian regardless of `rp_filter` unless this is set.
    for p in paths {
        let rp = topology::sh(&format!(
            "ip netns exec {} sysctl -n net.ipv4.conf.all.rp_filter \
             net.ipv4.conf.all.accept_local 2>/dev/null | tr '\\n' ' '",
            p.netns
        ))
        .unwrap_or_else(|e| format!("<{e}>"));
        let rx = topology::sh(&format!("ip -n {} -s -o link show", p.netns))
            .unwrap_or_else(|e| format!("<{e}>"));
        s.push_str(&format!(
            "  {} rp_filter/accept_local: {}\n  {} links: {}\n",
            p.netns,
            rp.trim(),
            p.netns,
            rx.trim().replace('\\', "").split_whitespace().collect::<Vec<_>>().join(" ")
        ));
    }
    s
}

/// One interface's packet counters, as `ip -s link` reports them.
fn link_counters(netns: &str, iface: &str) -> String {
    let out = topology::sh(&format!("ip -n {netns} -s -o link show {iface}"))
        .unwrap_or_else(|e| format!("<{e}>"));
    // `-o` folds the record onto one line with the RX block then the TX block, each of which is
    // `bytes packets errors dropped ...`. Reported verbatim rather than parsed: a parser that
    // guessed the column layout wrong would be a diagnostic that lies.
    out.trim().replace('\\', "").split_whitespace().collect::<Vec<_>>().join(" ")
}

fn observer_for(e: &EgressTarget) -> ObserverKind {
    match e {
        EgressTarget::Direct => ObserverKind::DirectUplink,
        EgressTarget::Upstream(n) => ObserverKind::Upstream { name: n.clone() },
    }
}

/// Observe the gateway with the daemon's own actors, and corroborate it independently.
///
/// `devices` is the WireGuard half, which only the deployment tier can supply: at this tier a
/// veth stands in for each tunnel, so there is nothing for `wg show` to read and nothing the
/// comparison could mean.
pub(crate) fn observe(
    writer: &Arc<EvidenceWriter>,
    sink: &Arc<dyn TraceSink>,
    plan: &PolicyPlan,
    topo: &Topology,
    _label: &str,
    devices: Option<WgReadbackDoc>,
) -> Result<()> {
    let state = in_gateway_namespace(|| observe_now(plan))?;
    let taken = sink.elapsed_ns();
    let id = sink.snapshot(SnapshotRequest {
        purpose: SnapshotPurpose::Standalone,
        pass: None,
        caused_by: None,
        record: &|| convert::snapshot(&state, taken),
    })?;

    // The independent look, so the snapshot above can be checked rather than trusted.
    let readback: ReadbackDoc = topo.readback()?;
    let bytes = serde_json::to_vec_pretty(&readback)?;
    let art = writer.artifact(&format!("artifacts/readback-{}.json", id.get()), &bytes)?;
    sink.emit(
        Origin::KernelReadback,
        Some(plan.generation),
        Event::ReadbackRecorded(ReadbackRecorded {
            name: "ip-rule-route".into(),
            path: art.path,
            sha256: art.sha256,
            corroborates: Some(id),
        }),
    )?;

    // And the devices, where there are real ones to read.
    if let Some(devices) = devices {
        let bytes = serde_json::to_vec_pretty(&devices)?;
        let art = writer.artifact(&format!("artifacts/wg-{}.json", id.get()), &bytes)?;
        sink.emit(
            Origin::KernelReadback,
            Some(plan.generation),
            Event::ReadbackRecorded(ReadbackRecorded {
                name: vpngw_evidence::reader::WG_READBACK.into(),
                path: art.path,
                sha256: art.sha256,
                corroborates: Some(id),
            }),
        )?;
    }
    Ok(())
}

/// Observe using the real actors, from inside the gateway namespace.
pub(crate) fn observe_now(plan: &PolicyPlan) -> Result<crate::controller::state::KernelSnapshot> {
    // Built here, not by the caller: see `in_gateway_namespace` on why the runtime's threads
    // have to be created while this thread is already in the gateway namespace.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        Ok(crate::controller::state::KernelSnapshot {
            taken_at: std::time::Instant::now(),
            firewall: crate::actors::firewall::observe(plan).await,
            routing: crate::actors::routing::observe(plan).await?,
            device: crate::actors::wireguard::observe(plan).await,
            upstreams: crate::actors::upstream::observe(plan).await,
            resolver_listening: false,
        })
    })
}

/// Run a closure with this thread inside the gateway namespace.
///
/// netlink, `nft` and the WireGuard genl socket all act on the calling thread's namespace, so
/// observation has to happen there.
///
/// One ordering detail is load-bearing: a new thread inherits the network namespace of the
/// thread that created it, and `setns` moves only the caller. So any tokio runtime — and in
/// particular the blocking pool that `nft` is invoked on — must be built *inside* this closure.
/// Building it beforehand would leave those threads in the host namespace, quietly reading the
/// wrong kernel while everything else read the right one.
fn in_gateway_namespace<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    super::netns::in_netns(NS_GW, f)
}


fn send(exe: &Path, dst: &str, port: u16, tag: &str, sport: Option<u16>) -> Result<()> {
    // A fixed source port is what makes two probes one *flow* as far as conntrack is concerned,
    // which is the whole mechanism a pinned egress rests on.
    let bind = sport.map(|s| format!(" --sport {s}")).unwrap_or_default();
    // `ip:port` is ambiguous for v6, so the address is bracketed exactly as a socket address is
    // written everywhere else.
    let to = match dst.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V6(_)) => format!("[{dst}]:{port}"),
        _ => format!("{dst}:{port}"),
    };
    topology::sh(&format!(
        "ip netns exec {NS_CLIENT} {} send --to {to} --payload {tag}{bind}",
        exe.display()
    ))?;
    Ok(())
}

/// A plan for the scenario, with preview marks and table ids.
pub(crate) fn build_plan(cfg: &Config) -> Result<PolicyPlan> {
    let peer = crate::wg::Peer {
        public_key: "CLIENTPUBKEYCLIENTPUBKEYCLIENTPUBKEYCLIENT=".to_string(),
        name: "e2e-client".to_string(),
        private_key: None,
        preshared_key: None,
        address: CLIENT_IP.to_string(),
        address6: None,
        enabled: true,
        created_at: 0,
    };
    PolicyPlan::from_config(
        cfg,
        &cfg.routing.uplink.clone().unwrap_or_else(|| "eth0".to_string()),
        &crate::net::marks::Marks::preview(cfg),
        &crate::net::tables::Tables::preview(cfg),
        "TESTKEY",
        &[peer],
        1,
    )
}

pub(crate) fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}
