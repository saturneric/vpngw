//! `vpngw` — a personal VPN gateway daemon.
//!
//! One process that owns three planes and programs the Linux kernel to move packets:
//!   * device plane  — a WireGuard server interface for the user's devices
//!   * traffic plane — a WireGuard client to the upstream provider + split routing
//!   * resolver plane — a filtering DNS server that also drives per-domain routing
//!
//! The app is a *control plane*: it configures kernel WireGuard, nftables and policy
//! routing via netlink, and answers DNS. The kernel forwards at native speed.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tracing::{info, warn};
use tracing_subscriber::{prelude::*, EnvFilter};

use vpngw::config::{self, Config};
use vpngw::{api, dns, net, ruleset, state, trace, wg};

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

    /// Run only the DNS resolver plane (no kernel/WireGuard). For local testing.
    #[arg(long)]
    dns_only: bool,

    /// Skip all kernel programming (WireGuard/routing/firewall); run DNS + API only.
    /// For local development on a host without NET_ADMIN.
    #[arg(long)]
    no_kernel: bool,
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

    // `--check` stays offline and fast (used in CI/pre-flight): validate only, no rule-set
    // fetch.
    if cli.check {
        info!("configuration OK (--check)");
        return Ok(());
    }

    // Merge external sing-box rule-sets into the routing rules before anything reads them.
    // Keep the unmerged config so the periodic refresh can re-merge fresh copies later.
    let base_cfg = Arc::new(cfg.clone());
    ruleset::resolve_into(&mut cfg);

    if cli.dump_nft {
        let uplink = net::routing::uplink(&cfg).unwrap_or_else(|_| "eth0".to_string());
        print!("{}", net::firewall::ruleset(&cfg, &uplink, &net::marks::Marks::preview(&cfg)));
        return Ok(());
    }

    // Rule-sets are merged in; freeze the config as the shared, read-only runtime view.
    let cfg = Arc::new(cfg);

    // Live traffic tracer: the resolver feeds it per-device queries + IP→host labels.
    let tracker = trace::Tracker::new();

    if cli.dns_only {
        let routes = dns::spawn(&cfg, tracker.clone()).await?;
        spawn_ruleset_refresh(base_cfg.clone(), cfg.clone(), routes, None);
        info!("resolver-only mode; Ctrl-C to exit");
        tokio::signal::ctrl_c().await?;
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

    // Kept for a full teardown on exit: the fwmarks identify the policy rules to remove.
    // `fw_ctx` carries the uplink + marks so the rule-set refresh can re-apply the firewall
    // when a rule-set's CIDRs change.
    let mut fw_ctx: Option<(String, net::marks::Marks)> = None;
    let marks = if cli.no_kernel {
        warn!("--no-kernel: skipping WireGuard/routing/firewall (dev mode)");
        None
    } else {
        // Detect the physical uplink up front: needed by the firewall (source NAT + kill-switch).
        let uplink = net::routing::uplink(&cfg)?;
        // Forwarding + reverse-path-filtering sysctls are owned by Docker's compose `sysctls:`
        // block (all namespaced `net.*`, applied at container init), not the daemon: under bridge
        // mode `/proc/sys` is read-only, so the daemon can't write them anyway.
        // Device plane: bring up wg0 and sync peers. (Requires NET_ADMIN + wireguard module.)
        wg::server::apply(&cfg, &store).await?;
        // Auto-allocate the (persisted, conflict-free) fwmarks and routing-table ids the
        // next two planes share.
        let marks = net::marks::Marks::resolve(&cfg, &store).await?;
        let tables = net::tables::Tables::resolve(&cfg, &store).await?;
        // Traffic plane: upstream tunnel + policy routing + nftables (marking, NAT, kill-switch).
        wg::upstream::apply(&cfg).await?;
        net::routing::apply(&cfg, &marks, &tables).await?;
        net::firewall::apply(&cfg, &uplink, &marks)?;
        fw_ctx = Some((uplink, marks.clone()));
        Some(marks)
    };

    // Resolver plane: DNS server (DoH forward + direct-domain routing).
    let routes = dns::spawn(&cfg, tracker.clone()).await?;
    // Periodically re-fetch rule-sets and hot-swap the steering table (and, on a CIDR
    // change, re-apply the firewall).
    spawn_ruleset_refresh(base_cfg.clone(), cfg.clone(), routes, fw_ctx);

    // Live throughput meter: samples per-device WireGuard counters once a second.
    let meter = trace::meter::spawn(cfg.clone());

    // Management API + web UI (serves until SIGINT/SIGTERM; reports which one).
    let store = Arc::new(tokio::sync::Mutex::new(store));
    let reason = api::serve(cfg.clone(), store, tracker, meter).await?;

    // Tear our nftables table down only when we're really going away: an interactive
    // Ctrl-C, or an explicit --teardown-on-exit. A SIGTERM restart/upgrade leaves the
    // kernel data plane (interfaces, routing, NAT, kill-switch) in place so forwarded
    // traffic keeps flowing until the incoming process re-applies idempotently over it.
    if let Some(marks) = &marks {
        if cli.teardown_on_exit || reason == api::ShutdownReason::Interactive {
            if let Err(e) = net::firewall::teardown(&cfg) {
                warn!(error = %e, "nftables teardown failed");
            } else {
                info!("firewall torn down (network restored)");
            }
            // Also remove the policy `ip rule`s we installed, so a full teardown leaves no
            // fwmark/iif rules behind (they're otherwise never torn down).
            if let Err(e) = net::routing::teardown(&cfg, marks).await {
                warn!(error = %e, "policy-rule teardown failed");
            }
        } else {
            info!("leaving kernel data plane in place for a seamless restart");
        }
    }
    info!("shutting down");
    Ok(())
}

/// The set of direct-egress CIDRs in a (merged) config — used to detect when a rule-set
/// refresh changed the static direct sets and the firewall must be re-applied.
fn direct_cidrs(cfg: &Config) -> BTreeSet<String> {
    cfg.routing.cidrs_to(config::EgressTarget::Direct).cloned().collect()
}

/// Spawn the background rule-set refresh loop, if any rule-sets are configured. On each tick
/// it re-fetches every rule-set (from a fresh clone of the unmerged `base` config), hot-swaps
/// the DNS steering table, and — only when the direct CIDR set actually changed — re-applies
/// the firewall (`fw` carries the uplink + marks; `None` under `--no-kernel`/`--dns-only`).
fn spawn_ruleset_refresh(
    base: Arc<Config>,
    initial: Arc<Config>,
    routes: dns::RouteHandle,
    fw: Option<(String, net::marks::Marks)>,
) {
    let Some(interval) = ruleset::min_refresh(&base) else {
        return; // no rule-sets → nothing to refresh
    };
    tokio::spawn(async move {
        let mut prev_cidrs = direct_cidrs(&initial);
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await; // the first tick fires immediately — the initial merge already ran
        loop {
            ticker.tick().await;
            // Re-merge on a blocking thread (the fetch/decode is synchronous I/O).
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

            // Hot-swap the domain steering table so new/removed domains take effect live.
            match routes.write() {
                Ok(mut guard) => *guard = Arc::new(dns::build_routes(&merged)),
                Err(e) => warn!(error = %e, "routes lock poisoned; skipping swap"),
            }

            // Static direct CIDRs only change for IP-bearing rule-sets (geoip); re-apply the
            // firewall just when they do, to avoid needlessly resetting the dynamic sets.
            if let Some((uplink, marks)) = &fw {
                let new_cidrs = direct_cidrs(&merged);
                if new_cidrs != prev_cidrs {
                    match net::firewall::apply(&merged, uplink, marks) {
                        Ok(()) => info!(cidrs = new_cidrs.len(), "rule-set CIDRs changed; firewall re-applied"),
                        Err(e) => warn!(error = %e, "firewall re-apply after rule-set refresh failed"),
                    }
                    prev_cidrs = new_cidrs;
                }
            }
            info!("rule-sets refreshed");
        }
    });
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
