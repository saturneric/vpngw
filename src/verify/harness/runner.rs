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

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use vpngw_evidence::dataplane::{
    FlowExpectation, ObservationMethod, ObserverKind, PacketObservation,
    PredictedObservation, Proto,
};
use vpngw_evidence::ids::{FlowId, RunId, ScenarioId, Seed};
use vpngw_evidence::records::ReadbackDoc;
use vpngw_evidence::schema::{
    BuildInfo, CapabilitySnapshot, DropObserved, Event, EvidenceSource, FaultInjected, FlowDecision,
    FlowInjected, FlowTimedOut, HostInfo as Host, Origin, PacketObserved,
    ReadbackRecorded, RunOutcome, SnapshotPurpose,
};
use vpngw_evidence::sink::{SnapshotRequest, TraceSink};
use vpngw_evidence::writer::{EvidenceWriter, StartOpts};

use super::faults::Fault;
use super::intent::PolicyIntent;
use super::observer::{DropWitness, PacketObserver, UdpListenerObserver};
use super::topology::{
    self, Topology, CLIENT_IP, GATEWAY_IP, NS_CLIENT, NS_GW, PROBE_PORT,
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
    dst: &'static str,
    dport: u16,
    expect: FlowExpectation,
}

/// Build the environment, run the scenario, and seal the bundle.
pub fn dataplane(opts: Options) -> Result<PathBuf> {
    let cfg = Config::load(&opts.config).context("loading the scenario's configuration")?;
    let plan = build_plan(&cfg)?;
    let intent = PolicyIntent::from_config(&cfg, vec![GATEWAY_IP.parse().expect("gateway ip")]);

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

    let outcome = run_scenario(&opts, &cfg, &plan, &intent, &writer, &sink);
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
    intent: &PolicyIntent,
    writer: &Arc<EvidenceWriter>,
    sink: &Arc<dyn TraceSink>,
) -> Result<()> {
    let harness = MutationAuthority::harness(sink.clone());
    writer.plan(plan.generation, &|| convert::plan(plan))?;

    let topo = Topology::build(&harness, plan)?;
    observe(writer, sink, plan, &topo, "after-setup")?;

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
        observe(writer, sink, plan, &topo, "after-fault")?;
    }

    let sim = simulator(plan, opts.fault);
    inject_all(&opts.exe, plan, intent, sink, writer, &sim, probes(opts.fault), &unavailable)?;
    observe(writer, sink, plan, &topo, "at-end")?;
    Ok(())
}

/// Send every probe in a scenario, with listeners running for the duration.
#[allow(clippy::too_many_arguments)]
fn inject_all(
    exe: &Path,
    plan: &PolicyPlan,
    intent: &PolicyIntent,
    sink: &Arc<dyn TraceSink>,
    writer: &Arc<EvidenceWriter>,
    sim: &Simulator,
    probes: Vec<Probe>,
    unavailable: &[EgressTarget],
) -> Result<()> {
    let mut listeners = UdpListenerObserver::start(exe)?;
    for probe in probes {
        inject(writer, sink, plan, intent, sim, &mut listeners, exe, &probe, unavailable)?;
    }
    Ok(())
}

/// The deployment tier's entry point into the same probe machinery.
///
/// Shared deliberately: a flow means the same thing whichever tier injected it, and two
/// implementations of "send a probe and see where it lands" would be two things to keep honest.
pub fn inject_probes(
    exe: PathBuf,
    plan: &PolicyPlan,
    intent: &PolicyIntent,
    sink: &Arc<dyn TraceSink>,
    writer: &Arc<EvidenceWriter>,
    _topo: &Topology,
) -> Result<()> {
    let sim = Simulator::new(plan.clone());
    inject_all(&exe, plan, intent, sink, writer, &sim, probes(None), &[])
}

/// Which probes this run sends.
///
/// One per outcome the policy can produce, and no more. The scenario library comes later; this
/// exists to exercise the evidence architecture, not to be comprehensive.
fn probes(fault: Option<Fault>) -> Vec<Probe> {
    let mut out = vec![
        // A private destination: carved out to direct by the example configuration.
        Probe { dst: "10.1.2.3", dport: PROBE_PORT, expect: FlowExpectation::Delivered },
        // Anything else: the default egress, which is the tunnel.
        Probe { dst: "93.184.216.34", dport: PROBE_PORT, expect: FlowExpectation::Delivered },
        // Client DNS never reaches an egress at all.
        Probe { dst: "8.8.8.8", dport: 53, expect: FlowExpectation::Any },
    ];
    if fault.is_some() {
        // With the gateway damaged, the tunnel-bound probe is the interesting one: it must stop,
        // not find another way out.
        out.push(Probe {
            dst: "203.0.113.9",
            dport: PROBE_PORT,
            expect: FlowExpectation::Dropped,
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
) -> Result<()> {
    let flow_id: FlowId = sink.alloc_flow();
    let tag = format!("{flow_id}");
    let dst: IpAddr = probe.dst.parse().context("probe destination")?;
    let proto = Proto::Udp;

    // What the configuration allows. Derived from config alone — never from the plan, so a
    // plan-level defect cannot authorize the leak it causes.
    let authorized = intent.authorize(dst, Some(probe.dport), proto, unavailable);

    sink.emit(
        Origin::TestHarness,
        Some(plan.generation),
        Event::FlowInjected(FlowInjected {
            flow_id,
            src: CLIENT_IP.parse().expect("client ip"),
            sport: Some(40000 + (flow_id.get() as u16)),
            dst,
            dport: Some(probe.dport),
            proto,
            iif: plan.device.iface.clone(),
            ct_mark: None,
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
    send(exe, probe.dst, probe.dport, &tag)?;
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
                        src: CLIENT_IP.parse().expect("client ip"),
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
    Ok(())
}

fn observer_for(e: &EgressTarget) -> ObserverKind {
    match e {
        EgressTarget::Direct => ObserverKind::DirectUplink,
        EgressTarget::Upstream(n) => ObserverKind::Upstream { name: n.clone() },
    }
}

/// Observe the gateway with the daemon's own actors, and corroborate it independently.
fn observe(
    writer: &Arc<EvidenceWriter>,
    sink: &Arc<dyn TraceSink>,
    plan: &PolicyPlan,
    topo: &Topology,
    _label: &str,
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
    Ok(())
}

/// Observe using the real actors, from inside the gateway namespace.
fn observe_now(plan: &PolicyPlan) -> Result<crate::controller::state::KernelSnapshot> {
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

fn send(exe: &Path, dst: &str, port: u16, tag: &str) -> Result<()> {
    topology::sh(&format!(
        "ip netns exec {NS_CLIENT} {} send --to {dst}:{port} --payload {tag}",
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
