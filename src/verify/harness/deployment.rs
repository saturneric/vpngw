//! The E2 producer: the real controller, creating real WireGuard devices.
//!
//! The gateway namespace starts with **no** `wg0` and no `wgvpn0`. The controller creates both,
//! addresses them, sets their keys and installs their peers — which is the only way to exercise
//! `RestoreDevice` and `RestoreUpstream` against a kernel that will actually refuse a mistake.
//! A veth cannot stand in here: `Device::get` fails on one, so the upstream actor would never
//! converge, and the run would be testing the harness rather than the daemon.
//!
//! ```text
//!  client ns              gateway ns  (controller runs here)        provider / uplink
//!  10.8.0.2 ─ wg0c ═══════ wg0 (created by the controller)
//!            (real WireGuard, over the cl0 veth)
//!                          eth0 ⇄ eth0u ─────────────────────────  192.168.1.1  direct path
//!                          wgvpn0 (created by the controller) ═══  10.16.1.2    tunnel path
//!                          up0  ⇄ up0u  (carries the encrypted upstream tunnel)
//! ```
//!
//! Both receiving namespaces carry an AnyIP local route, so one listener each stands in for
//! everything reachable that way.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use vpngw_evidence::schema::{
    BuildInfo, CapabilitySnapshot, EvidenceSource, HostInfo, RunOutcome,
};
use vpngw_evidence::ids::{RunId, ScenarioId, Seed};
use vpngw_evidence::sink::TraceSink;
use vpngw_evidence::writer::{EvidenceWriter, StartOpts};

use super::topology::{self, sh, NS_CLIENT, NS_GW, NS_UPLINK, NS_UPSTREAM};
use crate::config::Config;
use crate::net::plan::PolicyPlan;
use crate::wg::keys::KeyPair;

/// The gateway's tunnel-side address towards the provider.
const GW_UPLINK_TO_PROVIDER: &str = "192.168.2.1";
/// The provider's address, which the upstream tunnel dials.
const PROVIDER_ADDR: &str = "192.168.2.2";
/// The provider's WireGuard listen port.
const PROVIDER_PORT: u16 = 51821;
/// The client's address on the veth carrying its tunnel to the gateway.
const CLIENT_UNDERLAY: &str = "10.99.0.2";
/// The gateway's address on that same veth.
const GW_UNDERLAY: &str = "10.99.0.1";

/// Every key a run needs, generated fresh so no fixture ever carries real material.
pub struct Keys {
    pub server: KeyPair,
    pub client: KeyPair,
    pub upstream: KeyPair,
    pub provider: KeyPair,
}

impl Keys {
    pub fn generate() -> Keys {
        Keys {
            server: KeyPair::generate(),
            client: KeyPair::generate(),
            upstream: KeyPair::generate(),
            provider: KeyPair::generate(),
        }
    }
}

pub struct Options {
    pub out: PathBuf,
    pub config: PathBuf,
    pub scenario: String,
    pub seed: u64,
    /// This binary, re-executed inside namespaces to listen and to send.
    pub exe: PathBuf,
}

/// Whether this environment can create WireGuard interfaces at all.
pub fn wireguard_available() -> bool {
    // Creating one is the only honest test: the module may be built in, loadable, or absent.
    let probe = "vpngw-wgprobe";
    let ok = sh(&format!("ip link add {probe} type wireguard")).is_ok();
    if ok {
        let _ = sh(&format!("ip link del {probe}"));
    }
    ok
}

/// Build the underlay, the client tunnel and the provider, ready for the controller.
///
/// Everything the *controller* is responsible for is deliberately absent: `wg0` and `wgvpn0` do
/// not exist when this returns.
pub fn build_underlay(keys: &Keys, plan: &PolicyPlan) -> Result<()> {
    topology::Topology::teardown();
    let wg = &plan.device.iface;
    let uplink = &plan.firewall.uplink;
    let listen = plan.device.listen_port;

    let mut s = String::from("set -e\n");
    for ns in [NS_CLIENT, NS_GW, NS_UPLINK, NS_UPSTREAM] {
        s.push_str(&format!("ip netns add {ns}\n"));
        s.push_str(&format!("ip -n {ns} link set lo up\n"));
    }

    // The underlay the client's tunnel runs over.
    s.push_str("ip link add cl0 type veth peer name cl0c\n");
    s.push_str(&format!("ip link set cl0 netns {NS_GW}\n"));
    s.push_str(&format!("ip link set cl0c netns {NS_CLIENT}\n"));
    s.push_str(&format!("ip -n {NS_GW} addr add {GW_UNDERLAY}/24 dev cl0\n"));
    s.push_str(&format!("ip -n {NS_GW} link set cl0 up\n"));
    s.push_str(&format!("ip -n {NS_CLIENT} addr add {CLIENT_UNDERLAY}/24 dev cl0c\n"));
    s.push_str(&format!("ip -n {NS_CLIENT} link set cl0c up\n"));

    // The direct path.
    s.push_str(&format!("ip link add {uplink} type veth peer name {uplink}u\n"));
    s.push_str(&format!("ip link set {uplink} netns {NS_GW}\n"));
    s.push_str(&format!("ip link set {uplink}u netns {NS_UPLINK}\n"));
    s.push_str(&format!("ip -n {NS_GW} addr add 192.168.1.50/24 dev {uplink}\n"));
    s.push_str(&format!("ip -n {NS_GW} link set {uplink} up\n"));
    s.push_str(&format!("ip -n {NS_UPLINK} addr add 192.168.1.1/24 dev {uplink}u\n"));
    s.push_str(&format!("ip -n {NS_UPLINK} link set {uplink}u up\n"));
    s.push_str(&format!("ip -n {NS_GW} route add default via 192.168.1.1 dev {uplink}\n"));

    // The underlay the provider tunnel runs over.
    s.push_str("ip link add up0 type veth peer name up0u\n");
    s.push_str(&format!("ip link set up0 netns {NS_GW}\n"));
    s.push_str(&format!("ip link set up0u netns {NS_UPSTREAM}\n"));
    s.push_str(&format!("ip -n {NS_GW} addr add {GW_UPLINK_TO_PROVIDER}/24 dev up0\n"));
    s.push_str(&format!("ip -n {NS_GW} link set up0 up\n"));
    s.push_str(&format!("ip -n {NS_UPSTREAM} addr add {PROVIDER_ADDR}/24 dev up0u\n"));
    s.push_str(&format!("ip -n {NS_UPSTREAM} link set up0u up\n"));

    for ns in [NS_UPLINK, NS_UPSTREAM] {
        s.push_str(&format!("ip -n {ns} route add local 0.0.0.0/0 dev lo\n"));
    }
    s.push_str(&format!("ip netns exec {NS_GW} sysctl -qw net.ipv4.ip_forward=1\n"));
    s.push_str(&format!("ip netns exec {NS_GW} sysctl -qw net.ipv4.conf.all.rp_filter=0\n"));
    s.push_str(&format!("ip netns exec {NS_GW} sysctl -qw net.ipv4.conf.default.rp_filter=0\n"));
    sh(&s)?;

    // The client's own tunnel to the gateway. Real WireGuard, configured with `wg`.
    let client_conf = tmp_file(
        "vpngw-e2e-client.conf",
        &format!(
            "[Interface]\nPrivateKey = {}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\n\
             Endpoint = {GW_UNDERLAY}:{listen}\nPersistentKeepalive = 5\n",
            keys.client.private, keys.server.public
        ),
    )?;
    sh(&format!(
        "set -e
         ip -n {NS_CLIENT} link add {wg}c type wireguard
         ip netns exec {NS_CLIENT} wg setconf {wg}c {client_conf}
         ip -n {NS_CLIENT} addr add 10.8.0.2/24 dev {wg}c
         ip -n {NS_CLIENT} link set {wg}c up
         ip -n {NS_CLIENT} route add default dev {wg}c"
    ))?;

    // The provider's end of the upstream tunnel.
    let provider_conf = tmp_file(
        "vpngw-e2e-provider.conf",
        &format!(
            "[Interface]\nPrivateKey = {}\nListenPort = {PROVIDER_PORT}\n\n\
             [Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\n",
            keys.provider.private, keys.upstream.public
        ),
    )?;
    sh(&format!(
        "set -e
         ip -n {NS_UPSTREAM} link add wgprov type wireguard
         ip netns exec {NS_UPSTREAM} wg setconf wgprov {provider_conf}
         ip -n {NS_UPSTREAM} addr add 10.16.1.2/24 dev wgprov
         ip -n {NS_UPSTREAM} link set wgprov up"
    ))?;
    Ok(())
}

/// A configuration wired for this topology, with freshly generated keys.
pub fn scenario_config(base: &std::path::Path, keys: &Keys) -> Result<Config> {
    let mut cfg = Config::load(base).context("loading the base configuration")?;
    cfg.server.wg.private_key =
        crate::config::Key::Literal(keys.server.private.clone());
    cfg.routing.uplink = Some("eth0".to_string());
    let up = cfg.upstreams.get_mut(0).context("the scenario needs one upstream")?;
    up.private_key = crate::config::Key::Literal(keys.upstream.private.clone());
    up.peer_public_key = keys.provider.public.clone();
    up.preshared_key = None;
    // An address, not a hostname: this tier is not testing DNS.
    up.endpoint = format!("{PROVIDER_ADDR}:{PROVIDER_PORT}");
    Ok(cfg)
}

/// The client peer the controller should install on `wg0`.
pub fn client_peer(keys: &Keys) -> crate::wg::Peer {
    crate::wg::Peer {
        public_key: keys.client.public.clone(),
        name: "e2e-client".to_string(),
        private_key: None,
        preshared_key: None,
        address: "10.8.0.2".to_string(),
        address6: None,
        enabled: true,
        created_at: 0,
    }
}

/// Open a bundle for a deployment-tier run.
pub fn start_bundle(opts: &Options, cfg: &Config) -> Result<Arc<EvidenceWriter>> {
    let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let writer = Arc::new(EvidenceWriter::start(
        &opts.out,
        StartOpts {
            run_id: RunId(format!("{:032x}", rand::random::<u128>())),
            scenario_id: ScenarioId::new(&opts.scenario),
            seed: Seed(opts.seed),
            source: EvidenceSource::RealKernel {
                kernel_release: kernel_release.clone(),
                netns: Some(NS_GW.to_string()),
            },
            software: BuildInfo {
                version: crate::VERSION.to_string(),
                git_sha: crate::GIT_SHA.to_string(),
            },
            harness_rev: "e2-deployment".to_string(),
            host: HostInfo {
                kernel: kernel_release.clone(),
                hostname: std::fs::read_to_string("/proc/sys/kernel/hostname")
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
            },
            stream: "main".to_string(),
        },
    )?);

    let (root, netns, nft) = topology::capabilities();
    writer.record_capabilities(&CapabilitySnapshot {
        root,
        netns,
        nft,
        wireguard: wireguard_available(),
        kernel: kernel_release,
    })?;
    writer.record_config(&serde_yaml::to_string(cfg)?)?;
    Ok(writer)
}

/// Seal a bundle.
pub fn finish(writer: &Arc<EvidenceWriter>, outcome: RunOutcome, converged: bool) -> Result<()> {
    writer.finish(outcome, converged)?;
    Ok(())
}

fn tmp_file(name: &str, body: &str) -> Result<String> {
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, body).with_context(|| format!("writing {name}"))?;
    Ok(path.display().to_string())
}

/// A plan for this topology, with preview marks and table ids and the client peer.
pub fn build_plan(cfg: &Config, keys: &Keys) -> Result<PolicyPlan> {
    PolicyPlan::from_config(
        cfg,
        "eth0",
        &crate::net::marks::Marks::preview(cfg),
        &crate::net::tables::Tables::preview(cfg),
        &keys.server.private,
        &[client_peer(keys)],
        1,
    )
}

/// The sink, as the controller wants it.
pub fn sink(writer: &Arc<EvidenceWriter>) -> Arc<dyn TraceSink> {
    writer.clone()
}

/// Run the deployment scenario: build the underlay, let the controller build the rest, inject
/// traffic, and seal the bundle.
///
/// The controller runs *in this process*, inside the gateway namespace. One process means one
/// event stream, so the harness's flows and the controller's decisions interleave truthfully
/// rather than having to be stitched together by timestamp afterwards.
pub fn run(opts: Options) -> Result<PathBuf> {
    let keys = Keys::generate();
    let cfg = scenario_config(&opts.config, &keys)?;
    let plan = build_plan(&cfg, &keys)?;

    let writer = start_bundle(&opts, &cfg)?;
    let sink = sink(&writer);
    let intent = super::intent::PolicyIntent::from_config(&cfg, vec![gateway_ip(&plan)]);
    writer.record_scenario(&serde_json::to_vec_pretty(&serde_json::json!({
        "tier": "e2-deployment",
        "intent": intent.describe(),
        "note": "wg0 and the upstream tunnel are created by the controller, not the harness",
    }))?)?;

    build_underlay(&keys, &plan)?;

    // Everything from here happens inside the gateway namespace: netlink, nft and the
    // WireGuard genl socket all act on the calling thread's namespace.
    let outcome = enter_gateway(|| drive_controller(&plan, &sink));

    // With the data plane up, send traffic through it. The observation table goes on *after*
    // the controller has built the gateway, so it watches the real thing rather than a
    // half-configured one.
    let traffic = outcome.as_ref().ok().map(|()| {
        run_traffic(&opts, &plan, &intent, &writer, &sink)
    });
    if let Some(Err(e)) = &traffic {
        tracing::warn!(error = %e, "traffic could not be injected");
    }

    let converged = outcome.is_ok();
    let finish_outcome = match &outcome {
        Ok(()) => RunOutcome::Completed,
        Err(e) => RunOutcome::Aborted { reason: e.to_string() },
    };
    finish(&writer, finish_outcome, converged)?;
    topology::Topology::teardown();
    outcome.map(|()| opts.out.clone()).or(Ok(opts.out))
}

/// Start the real controller and wait for it to converge on a kernel that has nothing yet.
fn drive_controller(plan: &PolicyPlan, sink: &Arc<dyn TraceSink>) -> Result<()> {
    // Built here, not by the caller: see `enter_gateway` on why the runtime's threads have to
    // be created while this thread is already in the gateway namespace.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let kernel = Arc::new(crate::actors::RealKernel::new(Arc::new(
            std::sync::atomic::AtomicBool::new(true),
        )));
        let build: crate::controller::PlanBuilder = {
            let plan = plan.clone();
            Arc::new(move |generation| Ok(PolicyPlan { generation, ..plan.clone() }))
        };
        // Startup *is* the first reconcile pass, so this is where `wg0` and the upstream tunnel
        // come into existence — and where the fail-closed ordering is exercised for real.
        let handle =
            crate::controller::start_traced(kernel, plan.clone(), build, sink.clone()).await?;
        let status = handle.status();
        anyhow::ensure!(
            status.observed_generation == status.desired_generation,
            "the controller did not converge: {:?}",
            status.drift
        );
        Ok(())
    })
}

/// Inject the scenario's probes and record where they went.
fn run_traffic(
    opts: &Options,
    plan: &PolicyPlan,
    intent: &super::intent::PolicyIntent,
    writer: &Arc<EvidenceWriter>,
    sink: &Arc<dyn TraceSink>,
) -> Result<()> {
    let harness = crate::net::authority::MutationAuthority::harness(sink.clone());
    let topo = topology::Topology {
        wg: plan.device.iface.clone(),
        uplink: plan.firewall.uplink.clone(),
        tunnel: plan.upstreams[0].iface.clone(),
        dns_port: plan.firewall.dns_port,
    };
    // The counters straddling the forward hook, so a drop can be proved rather than inferred.
    enter_gateway(|| topo.install_observers(&harness))?;
    super::runner::inject_probes(opts.exe.clone(), plan, intent, sink, writer, &topo)
}

fn gateway_ip(plan: &PolicyPlan) -> std::net::IpAddr {
    plan.device.addrs.first().map(|n| n.addr()).unwrap_or(std::net::IpAddr::from([10, 8, 0, 1]))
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
fn enter_gateway<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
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
