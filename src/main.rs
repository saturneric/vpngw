//! `vpngw` — a personal VPN gateway daemon.
//!
//! One process that owns three planes and programs the Linux kernel to move packets:
//!   * device plane  — a WireGuard server interface for the user's devices
//!   * traffic plane — a WireGuard client to the upstream provider + split routing
//!   * resolver plane — a filtering DNS server that also drives per-domain routing
//!
//! The app is a *control plane*: it configures kernel WireGuard, nftables and policy
//! routing via netlink, and answers DNS. The kernel forwards at native speed.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tracing::{error, info, warn};
use tracing_subscriber::{prelude::*, EnvFilter};

use vpngw_evidence::bundle::BundleLayout;
use vpngw_evidence::ids::{RunId, ScenarioId, Seed};
use vpngw_evidence::schema::{
    BuildInfo, CapabilitySnapshot, EvidenceSource, HostInfo, RunOutcome,
};
use vpngw_evidence::sink::{NoopSink, TraceSink};
use vpngw_evidence::writer::{EvidenceWriter, StartOpts};

use vpngw::config::{self, Config};
use vpngw::{actors, api, controller, dns, net, platform, ruleset, state, trace};

/// `--version` string: crate version plus the git sha embedded by `build.rs`.
const LONG_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("VPNGW_GIT_SHA"), ")");

#[derive(Debug, Parser)]
#[command(name = "vpngw", version = LONG_VERSION, about = "Personal VPN gateway daemon")]
struct Cli {
    /// Path to the YAML configuration file.
    #[arg(short, long, default_value = "/etc/vpngw/config.yaml", env = "VPNGW_CONFIG")]
    config: PathBuf,

    /// Validate the configuration and exit without touching the kernel.
    #[arg(long)]
    check: bool,

    /// Probe the running daemon's `/api/health` on the configured UI port and exit 0 if
    /// healthy, 1 otherwise. Self-contained (no curl needed) — used as the container
    /// `HEALTHCHECK` and by the upgrade script. Does not touch the kernel.
    #[arg(long)]
    health_check: bool,

    /// Tear the nftables table (NAT + kill-switch) down on *any* exit. By default only
    /// an interactive Ctrl-C tears down; a SIGTERM restart/upgrade keeps the kernel data
    /// plane in place so forwarded traffic doesn't drop during the swap. Set this to
    /// fully remove the gateway's firewall when the process stops.
    #[arg(long, env = "VPNGW_TEARDOWN_ON_EXIT")]
    teardown_on_exit: bool,

    /// Print the nftables ruleset that would be applied, then exit.
    #[arg(long)]
    dump_nft: bool,

    /// Report what this platform can do, what it is configured to do, and exit.
    ///
    /// Three different problems, kept apart: a kernel that cannot implement something
    /// (exit 4), a host that can but is not set up for it (exit 5), and drift in state this
    /// daemon owns — which is not reported here at all, because it is repaired continuously
    /// rather than being a reason not to start. Touches nothing.
    #[arg(long)]
    doctor: bool,

    /// Report which egress a destination would take, and why, then exit.
    ///
    /// Answers "why did this go out the wrong way?" from the config alone — no kernel, no
    /// running daemon. Replays the same policy plan the daemon programs, printing every stage
    /// of the decision: classification, mark, matched rule, table, egress, interface, outcome.
    #[arg(long, value_name = "IP")]
    explain_route: Option<std::net::IpAddr>,

    /// With `--explain-route`: treat the flow as already established and pinned to this
    /// conntrack mark, to see how an existing connection would be handled.
    #[arg(long, value_name = "MARK", default_value_t = 0, requires = "explain_route")]
    pinned_mark: u32,

    /// With `--explain-route`: the destination port, so DNS interception can be shown.
    #[arg(long = "port", value_name = "PORT", requires = "explain_route")]
    explain_port: Option<u16>,

    /// Run only the DNS resolver plane (no kernel/WireGuard). For local testing.
    #[arg(long)]
    dns_only: bool,

    /// Skip all kernel programming (WireGuard/routing/firewall); run DNS + API only.
    /// For local development on a host without NET_ADMIN.
    #[arg(long)]
    no_kernel: bool,

    /// Record a verification evidence bundle into this directory.
    ///
    /// The daemon behaves identically either way; this only decides whether what it wanted,
    /// saw, decided and did is written down. The directory must not already contain a run.
    #[arg(long, value_name = "DIR", env = "VPNGW_EVIDENCE_DIR")]
    evidence_dir: Option<PathBuf>,

    /// Scenario name recorded in the evidence bundle.
    #[arg(long, value_name = "NAME", default_value = "daemon")]
    scenario_id: String,

    /// Seed recorded in the evidence bundle, so a run can be reproduced.
    #[arg(long, value_name = "N", default_value_t = 0)]
    seed: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();

    let mut cfg = Config::load(&cli.config)?;

    // A health probe must be quiet (it runs every interval as the container HEALTHCHECK)
    // and fast — handle it before the startup banner and without touching the kernel.
    if cli.health_check {
        return health_check(&cfg).await;
    }

    info!(path = %cli.config.display(), "loaded configuration");
    log_summary(&cfg);

    // Evidence, if this run is being recorded. `NoopSink` otherwise, and the daemon cannot
    // tell the difference: every code path below is the same either way.
    let evidence_writer = match &cli.evidence_dir {
        Some(dir) => {
            let writer = Arc::new(start_evidence(dir, &cli, &cfg)?);
            info!(dir = %dir.display(), run = %writer.run_id(), "recording verification evidence");
            Some(writer)
        }
        None => None,
    };
    let evidence: Arc<dyn TraceSink> = match &evidence_writer {
        Some(w) => w.clone(),
        None => Arc::new(NoopSink),
    };

    // `--check` stays offline and fast (used in CI/pre-flight): validate only, no rule-set
    // fetch.
    if cli.check {
        info!("configuration OK (--check)");
        return Ok(());
    }

    // Merge external sing-box rule-sets into the routing rules before anything reads them.
    // Keep the unmerged config so the periodic refresh can re-merge fresh copies later.
    // On a blocking thread: `resolve_into` does synchronous HTTP with retries and sleeps, so
    // on a cold cache behind a throttling CDN it can run for minutes. Left on the runtime it
    // would block every worker before the kernel is programmed at all.
    let base_cfg = Arc::new(cfg.clone());
    cfg = tokio::task::spawn_blocking(move || {
        ruleset::resolve_into(&mut cfg);
        cfg
    })
    .await?;

    if let Some(dst) = cli.explain_route {
        print!("{}", net::sim::explain(&cfg, dst, cli.pinned_mark, cli.explain_port)?);
        return Ok(());
    }

    if cli.doctor {
        let report = platform::probe(&cfg);
        print!("{}", report.human());
        return match report.blocking() {
            Some(block) => std::process::exit(block.exit_code() as i32),
            None => Ok(()),
        };
    }

    if cli.dump_nft {
        let uplink = net::routing::uplink(&cfg).unwrap_or_else(|_| "eth0".to_string());
        print!("{}", net::firewall::ruleset(&preview_plan(&cfg, &uplink)?.firewall));
        return Ok(());
    }

    // Rule-sets are merged in; freeze the config as the shared, read-only runtime view.
    let cfg = Arc::new(cfg);

    // Live traffic tracer: the resolver feeds it per-device queries + IP→host labels.
    let tracker = trace::Tracker::new();

    if cli.dns_only {
        let routes = dns::spawn(&cfg, tracker.clone(), evidence.clone()).await?;
        spawn_ruleset_refresh(base_cfg.clone(), cfg.clone(), routes, None, None);
        info!("resolver-only mode; Ctrl-C or SIGTERM to exit");
        // SIGTERM as well as SIGINT: under Docker this mode was killed ungracefully, since
        // only `ctrl_c` was awaited.
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
        return Ok(());
    }

    // Open the mutable state store (peers, persisted server key).
    let store = state::Store::open(&cfg.state_dir)?;
    // Give any pre-v6 peers (NULL address6) an IPv6 host now that a v6 range is configured,
    // so their regenerated configs and the interface's allowed-ips carry IPv6.
    match store.backfill_ipv6(&cfg) {
        Ok(n) if n > 0 => info!(peers = n, "assigned IPv6 addresses to existing peers"),
        Ok(_) => {}
        Err(e) => warn!(error = %e, "IPv6 backfill failed"),
    }

    // The flag the controller observes for resolver liveness, instead of being probed with a
    // fresh TCP connection every check. Declared here because the controller is built with it;
    // it is raised further down, once the resolver is actually listening.
    let resolver_up = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let store = Arc::new(tokio::sync::Mutex::new(store));

    // The controller owns the kernel from here. Startup is simply its first reconcile pass,
    // so the fail-closed ordering (firewall before anything can forward, `wg0` last) applies
    // to a cold boot exactly as it does to drift repair — there is only one code path.
    let ctrl = if cli.no_kernel {
        warn!("--no-kernel: skipping WireGuard/routing/firewall (dev mode)");
        None
    } else {
        // Before anything is programmed. A kernel that cannot finish the job, or a host not
        // set up for it, must stop the daemon *here* — the state this design exists to avoid is
        // a half-configured data plane, and the way to reach one is to start building and
        // discover the problem three actions in.
        //
        // Recorded into the bundle first, so a run that refused to start still explains why.
        let platform = platform::probe(&cfg);
        if let Some(w) = evidence_writer.as_ref() {
            if let Ok(bytes) = serde_json::to_vec_pretty(&platform) {
                if let Err(e) = w.artifact("platform.json", &bytes) {
                    warn!(error = %e, "could not record the platform report");
                }
            }
        }
        if let Some(block) = platform.blocking() {
            error!("this machine cannot run the configured gateway; nothing has been changed");
            eprint!("{}", platform.human());
            std::process::exit(block.exit_code() as i32);
        }

        // The physical uplink: the firewall needs it for source NAT and the kill-switch.
        // Forwarding and rp_filter sysctls belong to Docker's compose `sysctls:` block, not
        // the daemon — under bridge mode `/proc/sys` is read-only, so it could not set them,
        // which is also why a wrong one is reported above as the operator's to fix.
        let uplink = net::routing::uplink(&cfg)?;
        // Auto-allocated, persisted, collision-free marks and table ids shared by every plane.
        let (marks, tables) = {
            let store = store.lock().await;
            (
                net::marks::Marks::resolve(&cfg, &store).await?,
                net::tables::Tables::resolve(&cfg, &store).await?,
            )
        };

        // Desired state is rebuilt from the store on demand, so a peer change becomes a new
        // generation the controller converges on — not a side-channel poke at the kernel.
        let build: controller::PlanBuilder = {
            let (cfg, uplink, marks, tables, store) =
                (cfg.clone(), uplink.clone(), marks.clone(), tables.clone(), store.clone());
            Arc::new(move |generation| {
                let store = store.blocking_lock();
                let key = store.server_private_key(&cfg)?;
                let peers = store.list_peers()?;
                net::plan::PolicyPlan::from_config(
                    &cfg, &uplink, &marks, &tables, &key, &peers, generation,
                )
            })
        };

        let plan = {
            let store = store.lock().await;
            let key = store.server_private_key(&cfg)?;
            let peers = store.list_peers()?;
            net::plan::PolicyPlan::from_config(
                &cfg, &uplink, &marks, &tables, &key, &peers, 1,
            )?
        };
        let kernel = Arc::new(actors::RealKernel::new(resolver_up.clone()));
        Some(controller::start_traced(kernel, plan, build, evidence.clone()).await?)
    };

    // Resolver plane: DNS server (DoH forward + domain steering).
    //
    // *After* the controller, not before: it binds the gateway's own address, and that address
    // exists because the first reconcile pass created `wg0` and put it there. Started first, a
    // genuinely cold boot — a fresh container, or any machine where the interface is not
    // already up — died here with `Cannot assign requested address` before programming
    // anything. Nothing in the reverse direction wants the resolver early: `resolver_listening`
    // is reported in health, and gates nothing. `start_traced` has already failed the process
    // if the pass did not converge, so by this line the address is there.
    let routes = dns::spawn(&cfg, tracker.clone(), evidence.clone()).await?;
    resolver_up.store(true, std::sync::atomic::Ordering::Relaxed);

    // Periodically re-fetch rule-sets, hot-swap the DNS steering table, and hand the
    // controller a new desired state when the resulting policy actually differs.
    spawn_ruleset_refresh(base_cfg.clone(), cfg.clone(), routes, ctrl.clone(), Some(store.clone()));

    // Live throughput meter: samples per-device WireGuard counters once a second.
    let meter = trace::meter::spawn(cfg.clone());

    // Management API + web UI (serves until SIGINT/SIGTERM; reports which one).
    let reason = api::serve(cfg.clone(), store, tracker, meter, ctrl.clone()).await?;

    // Tear the kernel data plane down only when we are really going away: an interactive
    // Ctrl-C, or an explicit --teardown-on-exit. A SIGTERM restart or upgrade leaves it in
    // place so forwarded traffic keeps flowing until the incoming process converges over it.
    // Read while the controller still has something to report: after a teardown its status
    // describes a gateway that no longer exists.
    let converged = ctrl.as_ref().is_some_and(|c| c.status().healthy());

    if let Some(ctrl) = &ctrl {
        if cli.teardown_on_exit || reason == api::ShutdownReason::Interactive {
            match ctrl.teardown().await {
                Ok(()) => info!("kernel data plane torn down (network restored)"),
                Err(e) => warn!(error = %e, "teardown failed"),
            }
        } else {
            info!("leaving kernel data plane in place for a seamless restart");
        }
    }

    // Sealed *after* the teardown, because the teardown is part of the run. Sealed first, the
    // writer is already poisoned when the removals happen, and the bundle silently ends one
    // step before the most safety-critical sequence in it: the order the data plane comes down
    // in. `INV-TEARDOWN-ORDER` had nothing to read from a real daemon until this moved.
    if let Some(w) = evidence_writer.as_ref() {
        if let Err(e) = w.finish(RunOutcome::Completed, converged) {
            warn!(error = %e, "could not seal the evidence bundle");
        } else if let Some(dir) = &cli.evidence_dir {
            // Verify what was just written, and print the verdict beside the operational
            // result. A `PASS` on its own would read as "the daemon succeeded", which is a
            // different claim: a run that failed safely and never converged is an honest pass.
            let report = vpngw_evidence::invariants::verify_bundle(dir);
            info!("evidence sealed at {}\n{}", dir.display(), report.summary_block());
        }
    }
    info!("shutting down");
    Ok(())
}

/// Spawn the background rule-set refresh loop, if any rule-sets are configured.
///
/// Each tick re-fetches every rule-set from a fresh clone of the *unmerged* config (the merge
/// appends, so it must never run twice on the same value), hot-swaps the DNS steering table so
/// domain changes take effect on the next query, and hands the controller a new desired state.
///
/// It never touches the kernel itself. Deciding what the kernel needs is the controller's job,
/// and routing a rule-set change through the same diff means it converges by the same path —
/// and with the same fail-closed ordering — as everything else. It also means a refresh that
/// changes no CIDRs and no domains costs nothing: the controller compares plan fingerprints.
fn spawn_ruleset_refresh(
    base: Arc<Config>,
    initial: Arc<Config>,
    routes: dns::RouteHandle,
    ctrl: Option<controller::Handle>,
    store: Option<Arc<tokio::sync::Mutex<state::Store>>>,
) {
    let Some(interval) = ruleset::min_refresh(&base) else {
        return; // no rule-sets → nothing to refresh
    };
    let _ = initial;
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // the first tick fires immediately — the initial merge already ran
        loop {
            ticker.tick().await;
            // Re-merge on a blocking thread: the fetch and decode are synchronous I/O.
            let base2 = base.clone();
            let merged = match tokio::task::spawn_blocking(move || {
                let mut c = (*base2).clone();
                ruleset::resolve_into(&mut c);
                c
            })
            .await
            {
                Ok(c) => c,
                Err(e) => {
                    warn!(error = %e, "rule-set refresh task panicked; retrying next tick");
                    continue;
                }
            };

            // Hot-swap the domain steering table so new or removed domains take effect live.
            // A poisoned lock is recovered rather than skipped: the value behind it is an
            // immutable `Arc` that a panicking reader cannot have left half-written.
            let built = Arc::new(dns::build_routes(&merged));
            match routes.write() {
                Ok(mut guard) => *guard = built,
                Err(poisoned) => *poisoned.into_inner() = built,
            }

            // Hand the controller the new desired state.
            if let (Some(ctrl), Some(store)) = (&ctrl, &store) {
                let generation = ctrl.status().desired_generation + 1;
                let plan = {
                    let store = store.lock().await;
                    rebuild_plan(&merged, generation, &store)
                };
                match plan {
                    Ok(p) => ctrl.notify(controller::Event::PlanChanged(Box::new(p))),
                    Err(e) => warn!(error = %e, "could not rebuild the plan after a refresh"),
                }
            }
            info!("rule-sets refreshed");
        }
    });
}

/// Rebuild the desired state from a merged config, reusing the marks and table ids already
/// persisted for this gateway so a refresh never renumbers a live egress.
fn rebuild_plan(
    cfg: &Config,
    generation: u64,
    store: &state::Store,
) -> Result<net::plan::PolicyPlan> {
    let uplink = net::routing::uplink(cfg)?;
    let marks = net::marks::Marks::from_store(cfg, store)?;
    let tables = net::tables::Tables::from_store(cfg, store)?;
    let key = store.server_private_key(cfg)?;
    let peers = store.list_peers()?;
    net::plan::PolicyPlan::from_config(cfg, &uplink, &marks, &tables, &key, &peers, generation)
}

/// A side-effect-free plan for `--dump-nft` and `--explain-route`: preview marks and table ids,
/// no store, no kernel. Only the structure of the ruleset matters there.
fn preview_plan(cfg: &Config, uplink: &str) -> Result<net::plan::PolicyPlan> {
    net::plan::PolicyPlan::from_config(
        cfg,
        uplink,
        &net::marks::Marks::preview(cfg),
        &net::tables::Tables::preview(cfg),
        "PREVIEW",
        &[],
        0,
    )
}

/// Probe the running daemon's `/api/health` over loopback and map the result to an exit
/// code (Ok = healthy/200, Err = anything else). A tiny raw HTTP/1.0 client so the
/// container `HEALTHCHECK` needs no curl/wget and the runtime image stays minimal.
async fn health_check(cfg: &Config) -> Result<()> {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let addr = std::net::SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), cfg.ui.listen.port());
    let timeout = Duration::from_secs(3);

    let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| anyhow::anyhow!("timed out connecting to {addr}"))??;
    stream
        .write_all(b"GET /api/health HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut buf = Vec::new();
    tokio::time::timeout(timeout, stream.read_to_end(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("timed out reading health response"))??;

    let status = String::from_utf8_lossy(&buf);
    let line = status.lines().next().unwrap_or_default();
    if line.contains(" 200 ") {
        info!("health OK");
        Ok(())
    } else {
        anyhow::bail!("unhealthy: {}", if line.is_empty() { "empty response" } else { line });
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_env("VPNGW_LOG")
        .unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_target(false)
                .with_writer(std::io::stderr), // keep stdout clean for --dump-nft
        )
        .init();
}

fn log_summary(cfg: &Config) {
    info!(
        wg = %cfg.server.wg.interface,
        addr = %cfg.server.wg.address,
        port = cfg.server.wg.listen_port,
        "device plane"
    );
    for up in &cfg.upstreams {
        info!(
            name = %up.name,
            iface = %up.interface,
            endpoint = %up.endpoint,
            "traffic plane (upstream)"
        );
    }
    info!(
        default = %cfg.default_egress().as_str(),
        direct_cidrs = cfg.routing.cidrs_to(config::EgressTarget::Direct).count(),
        direct_domains = cfg.routing.domains_to(config::EgressTarget::Direct).count(),
        rules = cfg.routing.rules.len(),
        "routing policy"
    );
    info!(
        listen = %cfg.dns_listen(),
        upstreams = cfg.dns.upstreams.len(),
        "resolver plane"
    );
    info!(ui = %cfg.ui.listen, "management api");
}

/// Open an evidence bundle for this run.
///
/// Records identity, what the environment can actually do, and the configuration the run was
/// driven by — before anything is programmed, so a bundle explains itself even if the daemon
/// falls over on its first pass.
fn start_evidence(dir: &std::path::Path, cli: &Cli, cfg: &Config) -> Result<EvidenceWriter> {
    let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let opts = StartOpts {
        run_id: RunId(format!("{:032x}", rand::random::<u128>())),
        scenario_id: ScenarioId::new(&cli.scenario_id),
        seed: Seed(cli.seed),
        source: EvidenceSource::RealKernel {
            kernel_release: kernel_release.clone(),
            netns: std::fs::read_link("/proc/self/ns/net")
                .ok()
                .map(|p| p.display().to_string()),
        },
        software: BuildInfo {
            version: vpngw::VERSION.to_string(),
            git_sha: vpngw::GIT_SHA.to_string(),
        },
        harness_rev: String::from("daemon"),
        host: HostInfo {
            kernel: kernel_release.clone(),
            hostname: std::fs::read_to_string("/proc/sys/kernel/hostname")
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
        },
        stream: String::from("main"),
    };
    let _ = BundleLayout::new(dir);
    let writer = EvidenceWriter::start(dir, opts)?;
    writer.record_capabilities(&CapabilitySnapshot {
        root: nix_geteuid_is_root(),
        netns: true,
        nft: which("nft"),
        wireguard: std::path::Path::new("/sys/module/wireguard").exists(),
        kernel: kernel_release,
    })?;
    // `Key` and `Secret` render as `<redacted>` wherever they serialize, so this carries no
    // key material by construction rather than by remembering to strip it.
    writer.record_config(&serde_yaml::to_string(cfg)?)?;
    Ok(writer)
}

/// Whether this process is running as root, without pulling in a crate for one syscall.
fn nix_geteuid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .is_some_and(|euid| euid == "0")
        })
        .unwrap_or(false)
}

/// Whether a binary is on `PATH`.
fn which(bin: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|d| d.join(bin).exists())
        })
        .unwrap_or(false)
}
