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
use vpngw_evidence::records::{EgressRef, ReadbackDoc, WgReadbackDoc};
use vpngw_evidence::schema::{
    BuildInfo, CapabilitySnapshot, DropObserved, DynamicSteerApplied, Event, EvidenceSource,
    FaultInjected, FlowDecision, FlowInjected, FlowTimedOut, HostInfo as Host, Origin,
    PacketObserved, ReadbackRecorded, RunOutcome, SnapshotPurpose,
};
use vpngw_evidence::sink::{SnapshotRequest, TraceSink};
use vpngw_evidence::writer::{EvidenceWriter, StartOpts};

use super::faults::Fault;
use super::intent::PolicyIntent;
use super::observer::{DropWitness, PacketObserver, UdpListenerObserver};
use super::topology::{
    self, Topology, CLIENT_IP, CLIENT_IP6, GATEWAY_IP, NS_CLIENT, NS_GW, PROBE_PORT,
};
use crate::config::{Config, EgressTarget};
use crate::net::authority::MutationAuthority;
use crate::net::plan::PolicyPlan;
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
struct Probe {
    /// How other probes refer to this one.
    label: &'static str,
    dst: &'static str,
    dport: u16,
    expect: FlowExpectation,
    /// A fixed source port, so a continuation can reuse a flow's five-tuple. `None` derives one
    /// from the flow id, which is enough when nothing needs to match it.
    sport: Option<u16>,
    /// A conntrack mark the scenario forges onto this flow before the policy sees it.
    ct_mark: Option<u32>,
    /// This probe continues an earlier one, named by label: same five-tuple, sent after
    /// something changed. Its authorization is whatever the original did, not what the
    /// configuration would say about a fresh flow.
    continues: Option<&'static str>,
    /// What the scenario does to the gateway immediately before sending this probe.
    pre: Option<PreStep>,
}

/// A change to the policy, made between two packets of the same flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreStep {
    /// The resolver learns this destination belongs to a configured direct rule.
    SteerDirect,
    /// That learning expires. Nothing in the policy says the destination is direct any more.
    UnsteerDirect,
}

impl Probe {
    fn to(label: &'static str, dst: &'static str, expect: FlowExpectation) -> Probe {
        Probe {
            label,
            dst,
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
                    detail: fault.detail(plan),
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
) -> Result<()> {
    let mut listeners = UdpListenerObserver::start(exe)?;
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
                Some(PreStep::SteerDirect) => steer(sink, plan, intent, topo, probe.dst, true)?,
                Some(PreStep::UnsteerDirect) => steer(sink, plan, intent, topo, probe.dst, false)?,
                None => {}
            }
        }
        let id = inject(
            writer, sink, plan, intent, sim, &mut listeners, exe, &probe, unavailable, &by_label,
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
fn steer(
    sink: &Arc<dyn TraceSink>,
    plan: &PolicyPlan,
    intent: &mut PolicyIntent,
    topo: &Topology,
    dst: &str,
    on: bool,
) -> Result<()> {
    let addr: IpAddr = dst.parse().context("steered destination")?;
    let set = plan
        .firewall
        .sets
        .iter()
        .find(|s| s.target == EgressTarget::Direct && s.is_dynamic())
        .context("the plan declares no dynamic direct set to steer into")?;
    let resolver = MutationAuthority::resolver(set.name.clone(), sink.clone());
    if !on {
        topo.unsteer_dynamic(&resolver, &set.name, addr)?;
        intent.forget(addr);
        return Ok(());
    }
    topo.steer_dynamic(&resolver, &set.name, addr)?;
    intent.learn(addr, EgressTarget::Direct);
    sink.emit(
        Origin::Resolver,
        Some(plan.generation),
        Event::DynamicSteerApplied(DynamicSteerApplied {
            set: set.name.clone(),
            target: EgressRef::Direct,
            ips: vec![addr],
            ttl_secs: 60,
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
    inject_all(&exe, plan, intent, sink, writer, &sim, probes, &[], Some(topo))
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
fn inject(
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
) -> Result<FlowId> {
    let flow_id: FlowId = sink.alloc_flow();
    let tag = format!("{flow_id}");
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

    let before = DropWitness::read();
    send(exe, probe.dst, probe.dport, &tag, probe.sport)?;
    let seen = listeners.poll(&tag, OBSERVE_TIMEOUT);
    let after = DropWitness::read();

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
        None if DropWitness::redirected(before, after) => {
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
            let event = match DropWitness::dropped(before, after) {
                // Positive evidence: it entered the forward hook and did not leave.
                Some(observer) => Event::DropObserved(DropObserved {
                    flow_id,
                    observer,
                    detail: "counted entering the forward hook, never leaving it".into(),
                }),
                // Nothing arrived and nothing proved a drop. Recorded as exactly that, because
                // silence is not evidence of a drop.
                None => Event::FlowTimedOut(FlowTimedOut {
                    flow_id,
                    waited_ms: OBSERVE_TIMEOUT.as_millis() as u64,
                }),
            };
            sink.emit(Origin::PacketObserver, Some(plan.generation), event)?;
        }
    };
    let _ = writer;
    Ok(flow_id)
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
    let previous = std::fs::File::open("/proc/self/ns/net").context("opening our namespace")?;
    let target = std::fs::File::open(format!("/var/run/netns/{NS_GW}"))
        .with_context(|| format!("opening the {NS_GW} namespace"))?;
    setns(&target)?;
    let out = f();
    setns(&previous)?;
    out
}

fn setns(file: &std::fs::File) -> Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: a plain syscall with a valid fd; nothing is borrowed across it.
    let rc = unsafe { libc_setns(file.as_raw_fd(), 0) };
    if rc != 0 {
        anyhow::bail!("setns failed: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

extern "C" {
    #[link_name = "setns"]
    fn libc_setns(fd: i32, nstype: i32) -> i32;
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
fn build_plan(cfg: &Config) -> Result<PolicyPlan> {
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

fn kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}
