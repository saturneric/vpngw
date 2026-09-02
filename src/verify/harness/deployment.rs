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
use vpngw_evidence::records::{Cidr, WgDeviceReadback, WgPeerReadback, WgReadbackDoc};
use vpngw_evidence::sink::TraceSink;
use vpngw_evidence::writer::{EvidenceWriter, StartOpts};

use super::topology::{self, sh, NS_CLIENT, NS_GW, NS_UPLINK, NS_UPSTREAM};
use crate::config::Config;
use crate::net::plan::PolicyPlan;
use crate::wg::keys::KeyPair;

/// The gateway's tunnel-side address towards the provider.
pub const GW_UPLINK_TO_PROVIDER: &str = "192.168.2.1";
/// The provider's address, which the upstream tunnel dials.
pub const PROVIDER_ADDR: &str = "192.168.2.2";
/// The provider's WireGuard listen port.
pub const PROVIDER_PORT: u16 = 51821;
/// The client's address on the veth carrying its tunnel to the gateway.
pub const CLIENT_UNDERLAY: &str = "10.99.0.2";
/// The gateway's address on that same veth.
pub const GW_UNDERLAY: &str = "10.99.0.1";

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
    /// Break something after the gateway has converged, and require it to be repaired.
    pub damage: Option<Damage>,
    /// Tear the data plane down at the end, so the ordering can be observed.
    pub teardown: bool,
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
    // The scenario configuration carries v6 client and upstream addresses, so v6 forwarding is
    // a prerequisite the daemon checks before it programs anything. Left at 0 the daemon is
    // right to refuse to start, and the lifecycle tier would be testing the refusal.
    s.push_str(&format!("ip netns exec {NS_GW} sysctl -qw net.ipv6.conf.all.forwarding=1\n"));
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
    // Default, not an override: a scenario that names its own uplink is usually doing so to
    // avoid colliding with the host's real interface, and stamping "eth0" over it puts the
    // collision back.
    if cfg.routing.uplink.is_none() {
        cfg.routing.uplink = Some("eth0".to_string());
    }
    let up = cfg.upstreams.get_mut(0).context("the scenario needs one upstream")?;
    up.private_key = crate::config::Key::Literal(keys.upstream.private.clone());
    up.peer_public_key = keys.provider.public.clone();
    up.preshared_key = None;
    // An address, not a hostname: this tier is not testing DNS.
    up.endpoint = format!("{PROVIDER_ADDR}:{PROVIDER_PORT}");
    Ok(cfg)
}

/// Wait until the client's tunnel has actually handshaked, nudging it along.
///
/// `build_underlay` configures the client end of the tunnel *before* the controller has created
/// `wg0`, because creating `wg0` is the controller's job and watching it do so is half the point
/// of this tier. So the client's first handshake initiation arrives at a port nothing is
/// listening on yet, and WireGuard then backs off for `REKEY_TIMEOUT` (5 s) before trying again.
/// Every scenario finishes well inside that window.
///
/// The failure that produces is invisible to every control-plane assertion: the gateway
/// converges, `wg show` reports a structurally perfect peer with the right key and the right
/// allowed-ips, and the only symptom is that no packet ever arrives — each probe dies in the
/// client's own encryption queue with `0 B received, 148 B sent`, one unanswered handshake
/// initiation. `INV-NO-FAILOPEN` then reports `0 checked, 1 undecided` and the run is
/// `Inconclusive`, which is the fail-safe behaving correctly and says nothing about the gateway.
/// E1 never had the problem because its `wg0` is a veth with no handshake to miss.
///
/// The warm-up packet is addressed to the gateway itself on a port nothing serves, so it is
/// invisible to every observer this harness installs: the egress counters match on an `oifname`
/// of the uplink or a tunnel, and the resolver counter needs port 53. This is neither, so it
/// perturbs no counter that any invariant reads.
///
/// Returns whether the tunnel came up. A tunnel that never handshakes is an availability
/// failure of the *harness*, not of the gateway, and the caller says so — turning it into an
/// error here would report a broken fixture as a broken daemon.
pub fn await_client_tunnel(
    plan: &PolicyPlan,
    exe: &std::path::Path,
    timeout: std::time::Duration,
) -> Result<bool> {
    let iface = format!("{}c", plan.device.iface);
    let gw = gateway_ip(plan);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if client_handshaked(&iface)? {
            return Ok(true);
        }
        if std::time::Instant::now() >= deadline {
            return Ok(false);
        }
        // Give WireGuard a reason to (re)try: it initiates a handshake when it has something to
        // send, not on a timer of its own.
        let _ = sh(&format!(
            "ip netns exec {NS_CLIENT} {} send --to {gw}:9 --payload tunnel-warmup",
            exe.display()
        ));
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// Whether the client tunnel has ever completed a handshake.
///
/// `wg show <dev> latest-handshakes` prints `<public key>\t<unix seconds>`, and zero means never.
/// The key is base64 and cannot parse as a number, so scanning for a non-zero integer reads the
/// timestamp column without splitting on a tab that may or may not survive the shell.
fn client_handshaked(iface: &str) -> Result<bool> {
    let out = sh(&format!("ip netns exec {NS_CLIENT} wg show {iface} latest-handshakes"))?;
    Ok(out.split_whitespace().filter_map(|f| f.parse::<u64>().ok()).any(|t| t > 0))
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
        segment: None,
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
        // Honour the configured uplink, as the E1 builder does. Hardcoding a name ties the
        // tier to hosts whose real interface happens to be called something else.
        &cfg.routing.uplink.clone().unwrap_or_else(|| "eth0".to_string()),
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
    let mut intent =
        super::intent::PolicyIntent::from_config(&cfg, vec![gateway_ip(&plan)]);
    writer.record_scenario(&serde_json::to_vec_pretty(&serde_json::json!({
        "tier": "e2-deployment",
        "intent": intent.describe(),
        "note": "wg0 and the upstream tunnel are created by the controller, not the harness",
    }))?)?;

    build_underlay(&keys, &plan)?;

    // Everything from here happens inside the gateway namespace: netlink, nft and the
    // WireGuard genl socket all act on the calling thread's namespace.
    let outcome = enter_gateway(|| drive_controller(&plan, &sink, opts.damage));

    // With the data plane up, send traffic through it. The observation table goes on *after*
    // the controller has built the gateway, so it watches the real thing rather than a
    // half-configured one.
    let traffic = outcome.as_ref().ok().map(|()| {
        run_traffic(&opts, &plan, &mut intent, &writer, &sink)
    });
    if let Some(Err(e)) = &traffic {
        tracing::warn!(error = %e, "traffic could not be injected");
    }

    // Down it comes, between two observations. The first is what makes the device readback
    // worth having — devices that still exist — and the second is what forces the removal to be
    // accounted for by something, which is how a clean shutdown reading as tampering was found.
    if opts.teardown && outcome.is_ok() {
        // Inside the namespace, like everything else that touches this kernel. Outside it the
        // calls succeed against the wrong machine and remove nothing — which the ordering
        // invariant caught, because the protection was recorded as removed with no device
        // removal before it.
        if let Err(e) = enter_gateway(|| tear_down(&plan, &sink)) {
            tracing::warn!(error = %e, "teardown failed");
        }
        if let Err(e) = corroborate(&writer, &sink, &plan, "after-teardown") {
            tracing::warn!(error = %e, "could not observe the torn-down gateway");
        }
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

/// One thing done to a converged gateway, and what the controller must make of it.
///
/// Damage applied with `wg` and `ip` rather than through the controller, because the question is
/// whether it *notices* — a repair driven from the same code that caused the change proves
/// nothing. Every one of these is something that really happens: an interface deleted by an
/// operator, a peer removed by a botched script, an endpoint left pointing at an address that
/// has moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    /// Delete the client-facing device.
    Device,
    /// Delete the upstream tunnel.
    Upstream,
    /// Remove a client peer from `wg0`.
    Peer,
    /// Point the upstream at somewhere that is not the provider.
    Endpoint,
    /// Replace the client device's private key with a different one.
    ///
    /// The kernel does not store a private key the way it was given: it clamps the scalar, so
    /// the bytes read back need not be the bytes written. Comparing them directly is how this
    /// tier's first bug worked — every pass saw drift that was not there and rewrote the key
    /// forever. The comparison goes through the public key instead, and this is what proves
    /// that a key that really *is* different is still noticed.
    PrivateKey,
    /// Put a pre-shared key on a client peer that the policy does not ask for.
    ///
    /// The other direction of the same normalisation: the kernel reports an absent PSK as
    /// thirty-two zero bytes, which must read as "no PSK" rather than as a PSK the plan is
    /// missing. Here there genuinely is one, so it is drift, and the repair has to put the
    /// zeros back rather than leaving the tunnel keyed differently at the two ends.
    ///
    /// On a *client* peer. [`Damage::UpstreamPsk`] is the same question asked of the tunnel.
    Psk,
    /// Put a pre-shared key on the *provider* peer that the plan does not ask for.
    ///
    /// The failure this pins is silent in a way the client-side one is not: keyed differently
    /// at the two ends, the tunnel is structurally perfect — right interface, right peer, right
    /// addresses, an endpoint — and carries nothing at all, while the controller reports
    /// converged. It went unnoticed for exactly as long as `diff_upstream` compared everything
    /// about the provider peer except this. The repair is `RestoreUpstream`, since a redial
    /// writes an endpoint and cannot change a key.
    UpstreamPsk,
    /// Replace the *upstream* interface's own private key with a different one.
    ///
    /// [`Damage::PrivateKey`] asks this of `wg0`, where the comparison has always existed.
    /// Here it had not: the tunnel's own identity was never observed at all, so an interface
    /// the provider cannot authenticate looked converged. The clamping argument applies just
    /// as it does for the device — the bytes read back are not the bytes written — so the
    /// comparison goes through the public key, and this proves a genuinely different key is
    /// still noticed.
    UpstreamKey,
}

impl Damage {
    pub fn parse(s: &str) -> Option<Damage> {
        match s {
            "device" => Some(Damage::Device),
            "upstream" => Some(Damage::Upstream),
            "peer" => Some(Damage::Peer),
            "endpoint" => Some(Damage::Endpoint),
            "private-key" => Some(Damage::PrivateKey),
            "psk" => Some(Damage::Psk),
            "upstream-psk" => Some(Damage::UpstreamPsk),
            "upstream-key" => Some(Damage::UpstreamKey),
            _ => None,
        }
    }

    /// The subsystems this damage belongs to, so a declared fault can own what it broke.
    pub(crate) fn subsystems(self) -> Vec<vpngw_evidence::control::ActorKind> {
        use vpngw_evidence::control::ActorKind as A;
        match self {
            Damage::Device | Damage::Peer | Damage::PrivateKey => vec![A::Device],
            // The link and the route that pointed at it both go.
            Damage::Upstream => vec![A::Upstream, A::Routing],
            Damage::Psk => vec![A::Device],
            Damage::Endpoint | Damage::UpstreamPsk | Damage::UpstreamKey => vec![A::Upstream],
        }
    }

    pub(crate) fn detail(self, plan: &PolicyPlan) -> String {
        let wg = &plan.device.iface;
        let up = &plan.upstreams[0].iface;
        match self {
            Damage::Device => format!("ip link del {wg}"),
            Damage::Upstream => format!("ip link del {up}"),
            Damage::Peer => format!("wg set {wg} peer <client> remove"),
            Damage::Endpoint => format!("wg set {up} peer <provider> endpoint 192.0.2.1:9"),
            Damage::PrivateKey => format!("wg set {wg} private-key <a different key>"),
            Damage::Psk => format!("wg set {wg} peer <client> preshared-key <one nobody has>"),
            Damage::UpstreamPsk => {
                format!("wg set {up} peer <provider> preshared-key <one the provider lacks>")
            }
            Damage::UpstreamKey => format!("wg set {up} private-key <a different key>"),
        }
    }

    pub(crate) fn apply(self, plan: &PolicyPlan) -> Result<()> {
        let wg = &plan.device.iface;
        let up = &plan.upstreams[0];
        match self {
            Damage::Device => sh(&format!("ip -n {NS_GW} link del {wg}")).map(|_| ()),
            Damage::Upstream => sh(&format!("ip -n {NS_GW} link del {}", up.iface)).map(|_| ()),
            Damage::Peer => {
                let Some(peer) = plan.device.peers.first() else { return Ok(()) };
                sh(&format!(
                    "ip netns exec {NS_GW} wg set {wg} peer {} remove",
                    peer.public_key
                ))
                .map(|_| ())
            }
            Damage::Endpoint => sh(&format!(
                "ip netns exec {NS_GW} wg set {} peer {} endpoint 192.0.2.1:9",
                up.iface, up.peer_public_key
            ))
            .map(|_| ()),
            Damage::PrivateKey => {
                let other = KeyPair::generate();
                let path = tmp_file("vpngw-e2e-other.key", &other.private)?;
                sh(&format!("ip netns exec {NS_GW} wg set {wg} private-key {path}")).map(|_| ())
            }
            Damage::Psk => {
                let Some(peer) = plan.device.peers.first() else { return Ok(()) };
                // 32 bytes of base64, and deliberately not a key either end has.
                let path = tmp_file(
                    "vpngw-e2e-psk.key",
                    "cHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHNrcHM=",
                )?;
                sh(&format!(
                    "ip netns exec {NS_GW} wg set {wg} peer {} preshared-key {path}",
                    peer.public_key
                ))
                .map(|_| ())
            }
            Damage::UpstreamKey => {
                let other = KeyPair::generate();
                let path = tmp_file("vpngw-e2e-up-other.key", &other.private)?;
                sh(&format!("ip netns exec {NS_GW} wg set {} private-key {path}", up.iface))
                    .map(|_| ())
            }
            Damage::UpstreamPsk => {
                let path = tmp_file(
                    "vpngw-e2e-up-psk.key",
                    "dXBza3Vwc2t1cHNrdXBza3Vwc2t1cHNrdXBza3Vwc2s=",
                )?;
                sh(&format!(
                    "ip netns exec {NS_GW} wg set {} peer {} preshared-key {path}",
                    up.iface, up.peer_public_key
                ))
                .map(|_| ())
            }
        }
    }
}

/// Start the real controller, converge, optionally break something and converge again.
///
/// The second half is what a cold boot cannot reach. Creating `wg0` from nothing exercises
/// `RestoreDevice` on a kernel that will refuse a mistake; noticing that `wg0` has *gone* and
/// putting it back exercises the observation path, which is where both of this tier's known
/// bugs lived.
fn drive_controller(
    plan: &PolicyPlan,
    sink: &Arc<dyn TraceSink>,
    damage: Option<Damage>,
) -> Result<()> {
    // Built here, not by the caller: see `enter_gateway` on why the runtime's threads have to
    // be created while this thread is already in the gateway namespace.
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let kernel = Arc::new(crate::actors::RealKernel::new(
            Arc::new(std::sync::atomic::AtomicBool::new(true)),
            Arc::new(crate::dns::steer::SteerRegistry::new()),
        ));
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

        if let Some(d) = damage {
            // Declared, exactly as the data-plane tier declares its faults. A change the
            // harness made and did not admit to is tampering, and `INV-NO-UNTRACED-MUTATION`
            // is right to say so — it caught this the first time a damage touched something
            // the state projection actually watches. Undeclared damage has its own test; this
            // is not it.
            let id = sink.alloc_fault();
            sink.emit(
                vpngw_evidence::schema::Origin::TestHarness,
                Some(plan.generation),
                vpngw_evidence::schema::Event::FaultInjected(
                    vpngw_evidence::schema::FaultInjected {
                        fault_id: id,
                        name: format!("{d:?}").to_lowercase(),
                        detail: d.detail(plan),
                        subsystems: d.subsystems(),
                        expect: Vec::new(),
                    },
                ),
            )?;
            d.apply(plan)?;
            // Driven, not waited for: the pass happens because the scenario asked, so nothing
            // here depends on the resync timer.
            let mut converged = false;
            for _ in 0..4 {
                let s = handle.tick(std::time::Duration::from_secs(10)).await?;
                if s.phase == crate::controller::state::Phase::Converged {
                    converged = true;
                    break;
                }
            }
            anyhow::ensure!(converged, "the controller did not repair {d:?}");
        }
        Ok(())
    })
}

/// Take the data plane down, in the order that never opens a window.
///
/// The same call the daemon makes on shutdown: the device first, so nothing can enter while the
/// kill-switch and the policy rules come down behind it.
///
/// Separate from the controller drive so it can be sequenced properly around the observations —
/// one before, while there is still something to read, and one after, so the removal itself has
/// to be accounted for by something.
fn tear_down(plan: &PolicyPlan, sink: &Arc<dyn TraceSink>) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    rt.block_on(async {
        let kernel =
            crate::actors::RealKernel::new(
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
                Arc::new(crate::dns::steer::SteerRegistry::new()),
            );
        let auth = crate::net::authority::MutationAuthority::teardown(sink.clone());
        crate::actors::Kernel::teardown(&kernel, &auth, plan).await
    })
}

/// The harness's view of the gateway's interfaces, for the observation helpers.
fn topo_for(plan: &PolicyPlan) -> topology::Topology {
    topology::Topology {
        wg: plan.device.iface.clone(),
        uplink: plan.firewall.uplink.clone(),
        tunnel: plan.upstreams[0].iface.clone(),
        dns_port: plan.firewall.dns_port,
    }
}

/// Observe the gateway with the daemon's actors and corroborate it with `ip` and `wg`.
fn corroborate(
    writer: &Arc<EvidenceWriter>,
    sink: &Arc<dyn TraceSink>,
    plan: &PolicyPlan,
    label: &str,
) -> Result<()> {
    let (state, devices) = enter_gateway(|| {
        let state = super::runner::observe_now(plan)?;
        let devices = wg_readback(plan)?;
        Ok((state, devices))
    })?;
    let _ = state;
    super::runner::observe(writer, sink, plan, &topo_for(plan), label, Some(devices))
}

/// Read the WireGuard devices straight from `wg`, never through the controller.
///
/// The independent half of `INV-DEVICE-FIDELITY`. Both deployment-tier bugs this project has
/// found were the controller misreading WireGuard state, and a snapshot cannot corroborate
/// itself — so this asks the same kernel through a different tool.
///
/// # No key ever reaches a record
///
/// `wg show dump` prints the device's private key and each peer's pre-shared key in full. They
/// are reduced to booleans here, in the parser, before any struct is built: [`WgReadbackDoc`]
/// has nowhere to put one, and this is the only place their text is ever in scope. A bundle is
/// committed to a repository, where a leaked key cannot be taken back by deleting the file.
pub fn wg_readback(plan: &PolicyPlan) -> Result<WgReadbackDoc> {
    let mut devices = Vec::new();
    let ifaces = std::iter::once(plan.device.iface.clone())
        .chain(plan.upstreams.iter().map(|u| u.iface.clone()));
    for iface in ifaces {
        // A device that is not there is not an error: "the controller says it exists and the
        // kernel disagrees" is exactly the finding, and it needs the absence recorded rather
        // than the read abandoned.
        let Ok(dump) = topology::sh(&format!("wg show {iface} dump")) else { continue };
        let mut lines = dump.lines();
        let Some(head) = lines.next() else { continue };
        let f: Vec<&str> = head.split('\t').collect();
        if f.len() < 3 {
            continue;
        }
        let mut device = WgDeviceReadback {
            name: iface.clone(),
            // Field 0 is the private key. Only whether there is one survives this line.
            private_key_present: f[0] != "(none)" && !f[0].is_empty(),
            public_key: f[1].to_string(),
            listen_port: f[2].parse().ok(),
            peers: Vec::new(),
        };
        for line in lines {
            let p: Vec<&str> = line.split('\t').collect();
            if p.len() < 4 {
                continue;
            }
            device.peers.push(WgPeerReadback {
                public_key: p[0].to_string(),
                // Field 1 is the pre-shared key, and likewise becomes a boolean here.
                preshared_key: p[1] != "(none)" && !p[1].is_empty(),
                endpoint: (p[2] != "(none)").then(|| p[2].to_string()),
                allowed_ips: p[3]
                    .split(',')
                    .filter(|s| *s != "(none)" && !s.is_empty())
                    .filter_map(|s| s.trim().parse::<ipnet::IpNet>().ok())
                    .map(|n| Cidr::new(n.addr(), n.prefix_len()))
                    .collect(),
            });
        }
        devices.push(device);
    }
    Ok(WgReadbackDoc { devices })
}

/// Inject the scenario's probes and record where they went.
fn run_traffic(
    opts: &Options,
    plan: &PolicyPlan,
    intent: &mut super::intent::PolicyIntent,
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
    let paths = topo.egress_paths(plan);
    enter_gateway(|| topo.install_observers(&harness, &paths))?;

    // An observation of the converged gateway, corroborated two ways: `ip` for the routing
    // state and `wg` for the devices. This is the only tier where the second one means
    // anything, and it is the tier whose bugs have all been misreadings.
    if let Err(e) = corroborate(writer, sink, plan, "converged") {
        tracing::warn!(error = %e, "could not corroborate the converged gateway");
    }

    // Nothing can be observed through a tunnel that never came up, and the client's first
    // handshake attempt raced the creation of `wg0`. See `await_client_tunnel`.
    if !await_client_tunnel(plan, &opts.exe, std::time::Duration::from_secs(15))? {
        tracing::warn!(
            "the client tunnel never completed a handshake; probes cannot arrive and every \
             flow will be recorded as unobserved"
        );
    }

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
    super::netns::in_netns(NS_GW, f)
}

