//! Cross-plane health checks: is each of the three planes the daemon programs actually
//! up right now? Shared by the `/api/health` endpoint (which the upgrade orchestrator
//! and the Docker `HEALTHCHECK` poll) so "the new version is working" has one truthful
//! definition.
//!
//! These checks are deliberately **cheap and side-effect-free** — they read kernel/nft
//! state and confirm the resolver socket is bound, but never trigger upstream egress.
//! The deep end-to-end probe (real DNS resolution + a canary fetch through the tunnel)
//! lives in `scripts/update.sh`, not here, so polling health can't hammer the upstream.

use std::time::Duration;

use serde::Serialize;
use tokio::time::timeout;

use crate::config::Config;

/// Per-plane health, an overall verdict, and the running build id.
#[derive(Debug, Clone, Serialize)]
pub struct Health {
    /// True only when every plane below is up.
    pub healthy: bool,
    pub version: &'static str,
    pub git_sha: &'static str,
    pub planes: Planes,
}

/// One boolean per plane the daemon owns.
#[derive(Debug, Clone, Serialize)]
pub struct Planes {
    /// Device plane: the `wg0` server interface is present and queryable.
    pub device: bool,
    /// Traffic plane: every configured upstream `wgvpn*` interface exists.
    pub traffic: bool,
    /// Firewall plane: the `inet vpngw` nftables table is installed.
    pub firewall: bool,
    /// Resolver plane: the DNS listener is bound and accepting connections.
    pub resolver: bool,
}

/// How long to wait for the resolver's TCP listener before calling it down.
const RESOLVER_PROBE_TIMEOUT: Duration = Duration::from_millis(750);

/// Run all plane checks and combine them into an overall verdict.
pub async fn check(cfg: &Config) -> Health {
    let device = crate::wg::server::stats(cfg).is_ok();
    let traffic = upstreams_present(cfg).await;
    let firewall = crate::net::firewall::is_present();
    let resolver = resolver_listening(cfg).await;
    Health {
        healthy: device && traffic && firewall && resolver,
        version: crate::VERSION,
        git_sha: crate::GIT_SHA,
        planes: Planes {
            device,
            traffic,
            firewall,
            resolver,
        },
    }
}

/// True when every configured upstream interface exists in the kernel. With no upstreams
/// configured this is trivially true (a direct-only gateway has no traffic plane to check).
async fn upstreams_present(cfg: &Config) -> bool {
    if cfg.upstreams.is_empty() {
        return true;
    }
    let handle = match crate::netlink::connect() {
        Ok(h) => h,
        Err(_) => return false,
    };
    for up in &cfg.upstreams {
        match crate::netlink::link_index(&handle, &up.interface).await {
            Ok(Some(_)) => {}
            _ => return false,
        }
    }
    true
}

/// True when the DNS resolver's TCP listener accepts a connection — proof the in-process
/// resolver is up and holding its socket, without issuing an actual (upstream-hitting)
/// query. The resolver binds both UDP and TCP on the gateway address(es) at `dns.port`.
async fn resolver_listening(cfg: &Config) -> bool {
    matches!(
        timeout(RESOLVER_PROBE_TIMEOUT, tokio::net::TcpStream::connect(cfg.dns_listen())).await,
        Ok(Ok(_))
    )
}
