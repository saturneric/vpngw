//! Management REST API + embedded web UI.
//!
//! All device management (add/remove/enable/config/QR) goes through here; the static
//! config file only holds infrastructure settings. After any peer change we re-sync
//! the running `wg0` interface so the kernel matches the store.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rust_embed::Embed;
use serde::Deserialize;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::config::Config;
use crate::state::Store;
use crate::trace::{EgressMap, Meter, Tracker};

pub mod config;
pub mod rules;

#[derive(Clone)]
pub struct AppState {
    cfg: Arc<Config>,
    store: Arc<Mutex<Store>>,
    tracker: Arc<Tracker>,
    meter: Meter,
    /// The controller, when the kernel planes are running. `None` under `--no-kernel`.
    ctrl: Option<crate::controller::Handle>,
    /// The operational recorder, when one is running. `None` for `--evidence-dir` and for a run
    /// that is not recording at all.
    evidence: Option<Arc<crate::verify::operational::OperationalSink>>,
    /// Recent controller activity. Always present: it does not depend on evidence recording.
    events: Arc<crate::controller::events::EventRing>,
    /// The compiled routing of the current generation, as one immutable snapshot.
    rules: crate::net::effective::RulesHandle,
    /// What the resolver has steered, so a lookup answers the way a real packet would be routed.
    steer: Arc<crate::dns::steer::SteerRegistry>,
    /// The file the daemon was started from, and the unmerged configuration it holds.
    config_path: Arc<std::path::PathBuf>,
    base: crate::config::ConfigHandle,
    /// Bearer token required on `/api/*`, or `None` when auth is explicitly disabled.
    token: Option<Arc<str>>,
}

/// Everything the API serves, gathered so adding a view does not mean another positional
/// argument at four call sites.
pub struct Services {
    pub cfg: Arc<Config>,
    pub store: Arc<Mutex<Store>>,
    pub tracker: Arc<Tracker>,
    pub meter: Meter,
    /// The controller, when the kernel planes are running. `None` under `--no-kernel`.
    pub ctrl: Option<crate::controller::Handle>,
    /// The operational recorder, when one is running.
    pub evidence: Option<Arc<crate::verify::operational::OperationalSink>>,
    pub events: Arc<crate::controller::events::EventRing>,
    pub rules: crate::net::effective::RulesHandle,
    pub steer: Arc<crate::dns::steer::SteerRegistry>,
    pub config_path: Arc<std::path::PathBuf>,
    pub base: crate::config::ConfigHandle,
}

impl AppState {
    /// Assemble the shared state, reading the API token from the store (generating and
    /// persisting an `auto` one on first boot).
    pub async fn new(svc: Services) -> anyhow::Result<AppState> {
        let Services {
            cfg,
            store,
            tracker,
            meter,
            ctrl,
            evidence,
            events,
            rules,
            steer,
            config_path,
            base,
        } = svc;
        let token = store.lock().await.api_token(&cfg)?.map(Arc::from);
        Ok(AppState {
            cfg,
            store,
            tracker,
            meter,
            ctrl,
            evidence,
            events,
            rules,
            steer,
            config_path,
            base,
            token,
        })
    }
}

/// Why the management server stopped — decides whether the caller tears the kernel
/// firewall down on the way out (see `main`). An upgrade/restart must keep the kernel
/// data plane in place so forwarded traffic never drops during the swap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownReason {
    /// SIGINT (Ctrl-C): an interactive session is quitting — restore the network by
    /// tearing our nftables table (NAT + kill-switch) back down.
    Interactive,
    /// SIGTERM (`docker stop` / `systemctl restart`): a restart or upgrade is in
    /// flight — leave the kernel data plane (interfaces, routing, NAT, kill-switch)
    /// untouched so packets keep flowing until the new process re-applies over it.
    Restart,
}

/// Serve the API + UI until SIGINT or SIGTERM, returning which one stopped it.
pub async fn serve(svc: Services) -> anyhow::Result<ShutdownReason> {
    let listen = svc.cfg.ui.listen;
    let state = AppState::new(svc).await?;
    match &state.token {
        Some(t) => info!(token = %t, "API bearer token (send as `Authorization: Bearer <token>`)"),
        None => warn!(
            "ui.token is empty: the management API is UNAUTHENTICATED. Anyone who can reach \
             {listen} can read every peer's private key and create new peers."
        ),
    }

    let app = router(state);

    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| anyhow::anyhow!("binding API {listen}: {e}"))?;
    info!(listen = %listen, "management API + UI up");

    // Capture *which* signal ended the server so the caller can decide whether to
    // tear the kernel firewall down. Default to `Restart` (keep state) — the safe,
    // fail-closed choice if we somehow exit without observing a signal.
    let reason = Arc::new(std::sync::Mutex::new(ShutdownReason::Restart));
    let observed = reason.clone();
    // Fires the moment a shutdown signal is observed, so the outer select can cap how
    // long we wait for connections to drain. Idle HTTP/1.1 keep-alive connections from
    // an open UI tab (or the ~1/s status/meter polling) would otherwise hold axum's
    // graceful shutdown open until Docker escalates to SIGKILL at `stop_grace_period`.
    let signalled = Arc::new(tokio::sync::Notify::new());
    let signalled_tx = signalled.clone();
    let server = axum::serve(listener, app).with_graceful_shutdown(async move {
        let mut sigterm = match tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        ) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "cannot install SIGTERM handler; SIGINT only");
                let _ = tokio::signal::ctrl_c().await;
                *observed.lock().unwrap() = ShutdownReason::Interactive;
                signalled_tx.notify_one();
                return;
            }
        };
        let r = tokio::select! {
            _ = tokio::signal::ctrl_c() => ShutdownReason::Interactive,
            _ = sigterm.recv() => ShutdownReason::Restart,
        };
        *observed.lock().unwrap() = r;
        signalled_tx.notify_one();
    });
    // `WithGracefulShutdown` is `IntoFuture`, not `Future` — `select!` needs a real future.
    let server = std::future::IntoFuture::into_future(server);

    // Bound the drain: once the signal fires, give in-flight requests a short grace to
    // finish, then stop waiting on idle keep-alive connections and return. Dropping the
    // server future closes those connections — this keeps us well inside Docker's
    // `stop_grace_period` so the process exits on its own rather than via SIGKILL.
    const DRAIN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);
    tokio::select! {
        res = server => res?,
        _ = async {
            signalled.notified().await;
            tokio::time::sleep(DRAIN_DEADLINE).await;
        } => warn!(
            grace = ?DRAIN_DEADLINE,
            "graceful drain deadline reached; closing remaining connections"
        ),
    }
    let r = *reason.lock().unwrap();
    info!(reason = ?r, "management server stopped");
    Ok(r)
}


/// Build the API + UI router. Split out from [`serve`] so the whole HTTP surface can be
/// driven directly in tests (via `tower`'s `oneshot`) without binding a socket.
pub fn router(state: AppState) -> Router {
    // `/api/health` sits outside the token gate: it is what the container HEALTHCHECK and
    // `--health-check` poll, and neither has anywhere to get a token from. It exposes only
    // per-plane liveness booleans and the build id — no peer data, no key material, and no
    // way to change anything.
    let public = Router::new().route("/api/health", get(health));

    let guarded = Router::new()
        .route("/api/version", get(version))
        .route("/api/controller", get(controller_status))
        .route("/api/evidence", get(evidence_status))
        .route("/api/controller/events", get(controller_events))
        .route("/api/status", get(status))
        .route("/api/rules", get(rules))
        .route("/api/rules/lookup", get(rules_lookup))
        .route("/api/plan", get(effective_plan))
        .route("/api/config", get(config_view))
        .route("/api/config/validate", post(config_validate))
        .route("/api/config/apply", post(config_apply))
        .route("/api/peers", get(list_peers).post(create_peer))
        .route("/api/peers/{pubkey}", axum::routing::delete(delete_peer))
        .route("/api/peers/{pubkey}/enabled", post(set_enabled))
        .route("/api/peers/{pubkey}/config", get(peer_config))
        .route("/api/peers/{pubkey}/qr", get(peer_qr))
        .route("/api/peers/{pubkey}/dns", get(peer_dns))
        .route("/api/wg/stats", get(wg_stats))
        .route("/api/connections", get(connections))
        .route("/api/traffic", get(traffic))
        // `route_layer` runs only for paths that matched a route in *this* router, so the
        // public health route and the SPA fallback stay reachable without a token.
        .route_layer(axum::middleware::from_fn_with_state(state.clone(), require_token));

    public
        .merge(guarded)
        .with_state(state)
        // Everything else is the embedded React UI (see the `web/` project). Unauthenticated:
        // it is a static bundle holding no data of its own, and gating it would only stop the
        // page that asks for the token from loading.
        .fallback(static_asset)
}

/// Reject any `/api/*` request without the configured bearer token.
///
/// Compared in constant time so a wrong token leaks nothing through timing. Skipped entirely
/// when no token is configured, which the startup log calls out loudly.
async fn require_token(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Some(expected) = st.token.as_deref() else { return next.run(req).await };

    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or_default();

    if constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
        next.run(req).await
    } else {
        // A fixed delay on failure. The token is 256 bits, so this is not what makes guessing
        // infeasible — it caps the rate at which a scanner can generate log noise and burn
        // connections.
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        (StatusCode::UNAUTHORIZED, "missing or invalid bearer token").into_response()
    }
}

/// Byte comparison that does not short-circuit on the first mismatch.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// --- error helper ---

/// An API error and the status it maps to.
///
/// Everything used to become a 500 carrying the raw `anyhow` message, so "no such peer" was
/// indistinguishable from a database failure and internal detail (SQLite messages, on-disk
/// paths) leaked into responses. Client mistakes now get a 4xx and a fixed message; genuine
/// internal failures keep the 500 and are logged rather than echoed.
struct ApiError {
    status: StatusCode,
    message: String,
    /// The underlying error, logged but never sent to the client.
    source: Option<anyhow::Error>,
}

impl ApiError {
    fn not_found(what: &str) -> ApiError {
        ApiError { status: StatusCode::NOT_FOUND, message: what.to_string(), source: None }
    }

    /// A caller's mistake, told to them plainly. Carries no `source`, because there is no
    /// internal detail behind it worth logging or leaking.
    fn bad_request(what: String) -> ApiError {
        ApiError { status: StatusCode::BAD_REQUEST, message: what, source: None }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Some(e) = &self.source {
            warn!(status = %self.status, error = %format!("{e:#}"), "api request failed");
        }
        (self.status, self.message).into_response()
    }
}

impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(e: E) -> Self {
        ApiError {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "internal error".to_string(),
            source: Some(e.into()),
        }
    }
}

type ApiResult<T> = Result<T, ApiError>;

// --- embedded web UI ---

/// The built React app (`web/dist`), baked into the binary at compile time by build.rs.
#[derive(Embed)]
#[folder = "web/dist"]
struct WebAssets;

/// Serve a static asset by path; fall back to `index.html` so client-side routes and
/// deep links resolve to the SPA (standard single-page-app behaviour).
async fn static_asset(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };

    match WebAssets::get(path) {
        Some(content) => {
            let mime = mime_guess::from_path(path).first_or_octet_stream();
            ([(header::CONTENT_TYPE, mime.as_ref())], content.data).into_response()
        }
        None => match WebAssets::get("index.html") {
            Some(index) => (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                index.data,
            )
                .into_response(),
            None => (StatusCode::NOT_FOUND, "web UI not built").into_response(),
        },
    }
}

// --- handlers ---

/// Liveness/readiness gate: 200 when all three planes are up, 503 otherwise. The body
/// carries per-plane detail plus the running build id. Unauthenticated and cheap — this
/// is what `scripts/update.sh` and the Docker `HEALTHCHECK` poll to decide a rollout.
async fn health(State(st): State<AppState>) -> Response {
    // Reads the controller's published observation rather than inspecting the kernel again.
    let status = st.ctrl.as_ref().map(|c| c.status());
    let h = crate::health::from_status(status.as_ref());
    let code = if h.healthy { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (code, Json(h)).into_response()
}

/// The controller's full status: generations, phase, outstanding drift, failed actions, and
/// per-upstream evidence. The diagnostic view behind `/api/health`'s single boolean.
async fn controller_status(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    match st.ctrl.as_ref() {
        Some(c) => Ok(Json(serde_json::to_value(c.status())?)),
        None => Ok(Json(serde_json::json!({
            "phase": "disabled",
            "detail": "running with --no-kernel; no kernel state is managed",
        }))),
    }
}

/// The configuration as it is on disk, with every secret redacted.
///
/// The *unmerged* one: what `config.yaml` actually contains, before rule-sets are folded in.
/// Serving the merged form would hand an operator tens of thousands of generated CIDRs and, if
/// they saved it, freeze a snapshot of a remote rule-set into their own file.
async fn config_view(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let generation = st.rules.current().generation;
    let view = config::view(&st.config_path, &st.base.current(), generation)?;
    Ok(Json(serde_json::to_value(view)?))
}

/// Check a configuration without changing anything.
///
/// Runs every step `apply` does short of writing: parse, restore secrets, validate, merge
/// rule-sets and compile a plan. So "valid" here means the controller could actually converge on
/// it, not merely that it parsed.
async fn config_validate(
    State(st): State<AppState>,
    Json(body): Json<config::Submission>,
) -> ApiResult<Json<serde_json::Value>> {
    let outcome = config::apply(apply_ctx(&st, false), &body.yaml)
        .await
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    Ok(Json(serde_json::to_value(outcome)?))
}

/// Put a configuration into force.
///
/// The file is written only after the plan builds, because the next start reads that file and a
/// daemon that refuses to boot is worse than a change that was rejected.
async fn config_apply(
    State(st): State<AppState>,
    Json(body): Json<config::Submission>,
) -> ApiResult<Json<serde_json::Value>> {
    let outcome = config::apply(apply_ctx(&st, true), &body.yaml)
        .await
        .map_err(|e| ApiError::bad_request(format!("{e:#}")))?;
    Ok(Json(serde_json::to_value(outcome)?))
}

fn apply_ctx(st: &AppState, commit: bool) -> config::ApplyCtx<'_> {
    config::ApplyCtx {
        path: &st.config_path,
        base: &st.base,
        rules: &st.rules,
        store: &st.store,
        ctrl: st.ctrl.as_ref(),
        commit,
    }
}

/// The compiled desired state: what the controller is actually trying to enforce.
///
/// Serialized as a `PlanRecord`, never as the `PolicyPlan` itself. That type holds the device
/// and upstream private keys in the clear and has no `Serialize` at all; the projection in
/// `verify::convert` derives public keys and reduces pre-shared keys to booleans, which is the
/// same redaction the evidence bundle relies on. Reaching for a hand-rolled DTO here would mean
/// a second place that has to remember not to leak a key.
///
/// The interesting fields are the *compiled* ones — fwmarks, routing table ids, the set names and
/// the order they are evaluated in. None of those appear in `config.yaml`: they are allocated at
/// runtime and persisted, and they are what an operator needs when correlating against `ip rule`
/// or `nft list ruleset`.
async fn effective_plan(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let eff = st.rules.current();
    match &eff.plan {
        Some(plan) => {
            let record = crate::verify::convert::plan(plan);
            Ok(Json(serde_json::json!({
                "generation": eff.generation,
                // Content-addressed, and the same function the evidence writer uses.
                // `PolicyPlan::fingerprint` is a `DefaultHasher` value: fine for an in-process
                // comparison, meaningless as an identity shown to a human or compared across
                // builds, since it is not stable between Rust releases.
                "identity": vpngw_evidence::hash::content_hash(&record).ok(),
                "plan": record,
            })))
        }
        None => Ok(Json(serde_json::json!({
            "generation": eff.generation,
            "detail": "no plan is compiled; running with --no-kernel",
        }))),
    }
}

/// Recent controller activity, oldest first.
///
/// A bounded in-memory ring, not a log and not the evidence bundle: it answers "why does the
/// gateway look like this" over the last few minutes. Independent of recording, so it keeps
/// working when evidence is disabled or has degraded.
async fn controller_events(State(st): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "events": st.events.recent(200) }))
}

/// Live recording state.
///
/// Read from the recorder's own counters, never from the bundle's `meta.json` — that file is
/// written once when a segment opens and describes it at t=0 until the segment is sealed, so
/// anything reading it mid-run reports a bundle that no longer exists.
///
/// Authenticated: it exposes container paths and a run id. And it is deliberately *not* wired
/// into `/api/health` — a disk problem must not make the container healthcheck restart a gateway
/// that is otherwise converged and forwarding.
async fn evidence_status(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    match st.evidence.as_ref() {
        Some(sink) => Ok(Json(serde_json::to_value(sink.status())?)),
        None => Ok(Json(serde_json::json!({
            "phase": "disabled",
            "detail": "not recording; set --evidence-root (VPNGW_EVIDENCE_ROOT) to record \
                       rotating verification evidence",
        }))),
    }
}

/// The running build (version + git sha). Lets the orchestrator confirm the live process
/// is actually the freshly-deployed one, not a stale survivor of a failed swap.
async fn version() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "version": crate::VERSION, "git_sha": crate::GIT_SHA }))
}

/// The gateway at a glance, read from the generation that is actually in force.
///
/// Every routing fact here comes from one [`net::effective::EffectiveRules`] snapshot rather
/// than from the startup `Arc<Config>`. That Arc never changes, so before this the dashboard
/// kept describing the default egress, upstreams and resolver of the configuration the process
/// booted with — which a rule-set refresh, and now a `/api/config/apply`, can both have
/// replaced. Peer material still reads `st.cfg`: the address a client config is rendered
/// against is `restart_required`, so the startup snapshot is the honest source for it.
async fn status(State(st): State<AppState>) -> ApiResult<Json<serde_json::Value>> {
    let eff = st.rules.current();
    let cfg = &eff.config;
    let store = st.store.lock().await;
    let peers = store.list_peers()?;
    let uplink = crate::net::routing::uplink(cfg).unwrap_or_else(|_| "unknown".into());
    let default_egress = cfg.default_egress();
    // Backward-compatible single-endpoint field: the default egress's endpoint.
    let upstream_endpoint = match &default_egress {
        crate::config::EgressTarget::Direct => "direct".to_string(),
        crate::config::EgressTarget::Upstream(name) => {
            cfg.upstream(name).map(|u| u.endpoint.clone()).unwrap_or_default()
        }
    };
    // Table ids are auto-allocated at runtime and persisted; surface the resolved value
    // (null until the traffic plane has allocated one, e.g. --no-kernel dev mode).
    let mut upstreams = Vec::with_capacity(cfg.upstreams.len());
    for u in &cfg.upstreams {
        upstreams.push(serde_json::json!({
            "name": u.name,
            "endpoint": u.endpoint,
            "table": store.get_table(&u.name)?,
        }));
    }
    let (gw_ip, gw_prefix) = cfg.gateway4();
    Ok(Json(serde_json::json!({
        "generation": eff.generation,
        "wg_interface": cfg.server.wg.interface,
        "wg_address": format!("{gw_ip}/{gw_prefix}"),
        "upstream_endpoint": upstream_endpoint,
        "upstreams": upstreams,
        "default_egress": default_egress.as_str(),
        "uplink": uplink,
        "dns_listen": cfg.dns_listen(),
        "dns_upstreams": cfg.dns.upstreams,
        "direct_domains": cfg.routing.domains_to(crate::config::EgressTarget::Direct).count(),
        "direct_cidrs": cfg.routing.cidrs_to(crate::config::EgressTarget::Direct).count(),
        "routing_rules": cfg.routing.rules.len(),
        "peers_total": peers.len(),
        "peers_enabled": peers.iter().filter(|p| p.enabled).count(),
    })))
}

/// The full routing table as the daemon sees it *after* rule-set resolution: the resolved
/// default egress, the uplink used for direct traffic, and every carve-out rule with its
/// effective matchers (hand-listed entries plus everything merged in from its `.srs`
/// rule-sets at startup). `st.cfg` is the startup snapshot, so this reflects the routing in
/// force — the live rule-set refresh hot-swaps the DNS steering table but not this Arc.
async fn rules(
    State(st): State<AppState>,
    Query(q): Query<RulesQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    // One snapshot, taken once. Every field of the response comes from it, so a rule-set refresh
    // landing mid-request cannot produce a page mixing one generation's matchers with another's
    // compiled plan — which is what reading `st.cfg` used to do, silently, from the first
    // refresh onwards.
    let eff = st.rules.current();
    let query = rules::Query {
        q: q.q.filter(|s| !s.is_empty()),
        action: q.action.filter(|s| !s.is_empty()),
        origin: q.origin.filter(|s| !s.is_empty()),
        upstream: q.upstream.filter(|s| !s.is_empty()),
        kind: q.kind.filter(|s| !s.is_empty()),
        offset: q.offset.unwrap_or(0),
        limit: q.limit.unwrap_or(rules::DEFAULT_LIMIT),
    };
    let page = rules::page(&eff, st.steer.revision(), &query);
    let uplink = crate::net::routing::uplink(&eff.config).unwrap_or_else(|_| "unknown".into());
    let mut body = serde_json::to_value(page)?;
    if let Some(map) = body.as_object_mut() {
        map.insert("uplink".into(), serde_json::json!(uplink));
    }
    Ok(Json(body))
}

/// Where would this destination actually go, and why.
///
/// Uses the production matchers rather than re-deriving anything: the same `Simulator` that backs
/// `--explain-route` for an address, and the resolver's own steering table for a name. Operators
/// will treat this as authoritative, so it had better be.
///
/// A bare `dst` is routed to whichever matcher can answer for it — an address has nothing to say
/// to the domain table and a name has nothing to say to the packet layer. Supplying `domain` and
/// `ip` together asks the more interesting question, which is whether the two agree.
async fn rules_lookup(
    State(st): State<AppState>,
    Query(q): Query<LookupQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let eff = st.rules.current();
    let (mut domain, mut ip) = (q.domain.filter(|s| !s.is_empty()), None);
    if let Some(raw) = q.ip.filter(|s| !s.is_empty()) {
        ip = Some(
            raw.parse()
                .map_err(|_| ApiError::bad_request(format!("{raw:?} is not an IP address")))?,
        );
    }
    if let Some(dst) = q.dst.filter(|s| !s.is_empty()) {
        let (d, i) = rules::classify_target(&dst);
        domain = domain.or(d);
        ip = ip.or(i);
    }
    if domain.is_none() && ip.is_none() {
        return Err(ApiError::bad_request(
            "give a destination: ?dst=<ip|domain>, or ?domain=&ip= to compare both".to_string(),
        ));
    }
    let answer = rules::lookup(&eff, domain.as_deref(), ip, &st.steer);
    Ok(Json(serde_json::to_value(answer)?))
}

#[derive(Debug, Deserialize)]
struct RulesQuery {
    q: Option<String>,
    action: Option<String>,
    origin: Option<String>,
    upstream: Option<String>,
    kind: Option<String>,
    offset: Option<usize>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct LookupQuery {
    dst: Option<String>,
    domain: Option<String>,
    ip: Option<String>,
}

/// A peer as the listing exposes it: everything the UI needs, minus the key material.
///
/// The listing used to serialize the full `Peer`, handing out every device's private key and
/// pre-shared key on a single request. Nothing needs them in bulk — the one legitimate use is
/// showing a single device's config or QR, which `/config` and `/qr` serve individually — so
/// the blast radius of the listing is now just metadata.
#[derive(serde::Serialize)]
struct PeerSummary {
    public_key: String,
    name: String,
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    address6: Option<String>,
    enabled: bool,
    created_at: i64,
    /// Whether the gateway holds this peer's private key, i.e. whether it can render a
    /// client config for it. Lets the UI decide what to offer without seeing the key.
    has_private_key: bool,
}

impl From<crate::wg::Peer> for PeerSummary {
    fn from(p: crate::wg::Peer) -> PeerSummary {
        PeerSummary {
            public_key: p.public_key,
            name: p.name,
            address: p.address,
            address6: p.address6,
            enabled: p.enabled,
            created_at: p.created_at,
            has_private_key: p.private_key.is_some(),
        }
    }
}

async fn list_peers(State(st): State<AppState>) -> ApiResult<Json<Vec<PeerSummary>>> {
    let peers = st.store.lock().await.list_peers()?;
    Ok(Json(peers.into_iter().map(PeerSummary::from).collect()))
}

#[derive(Deserialize)]
struct CreateReq {
    name: String,
}

/// Longest accepted device name. Names are displayed in the UI and used to derive the
/// downloaded config's filename; unbounded input was accepted before.
const MAX_PEER_NAME: usize = 64;

fn validate_name(name: &str) -> Result<String, ApiError> {
    let name = name.trim();
    if name.is_empty() {
        return Err(ApiError {
            status: StatusCode::BAD_REQUEST,
            message: "device name must not be empty".into(),
            source: None,
        });
    }
    if name.chars().count() > MAX_PEER_NAME {
        return Err(ApiError {
            status: StatusCode::BAD_REQUEST,
            message: format!("device name must be at most {MAX_PEER_NAME} characters"),
            source: None,
        });
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(ApiError {
            status: StatusCode::BAD_REQUEST,
            message: "device name must not contain control characters".into(),
            source: None,
        });
    }
    Ok(name.to_string())
}

/// The one response that carries key material: a newly created peer, so the caller can build
/// its client config. A dedicated type rather than the internal `Peer`, so a field added to the
/// stored struct later cannot silently start appearing in API responses.
#[derive(serde::Serialize)]
pub struct PeerCreated {
    pub public_key: String,
    pub name: String,
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address6: Option<String>,
    pub enabled: bool,
    pub created_at: i64,
    /// Present exactly once, here. Every other endpoint returns [`PeerSummary`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
}

impl From<crate::wg::Peer> for PeerCreated {
    fn from(p: crate::wg::Peer) -> PeerCreated {
        PeerCreated {
            public_key: p.public_key,
            name: p.name,
            address: p.address,
            address6: p.address6,
            enabled: p.enabled,
            created_at: p.created_at,
            private_key: p.private_key,
            preshared_key: p.preshared_key,
        }
    }
}

async fn create_peer(
    State(st): State<AppState>,
    Json(req): Json<CreateReq>,
) -> ApiResult<Json<PeerCreated>> {
    let peer = {
        let store = st.store.lock().await;
        store.create_peer(&st.cfg, &validate_name(&req.name)?)?
    };
    // The one response that has to carry key material: the caller needs it to build a client
    // config, and it is never retrievable in bulk afterwards.
    resync(&st).await?;
    Ok(Json(PeerCreated::from(peer)))
}

async fn delete_peer(
    State(st): State<AppState>,
    Path(pubkey): Path<String>,
) -> ApiResult<StatusCode> {
    st.store.lock().await.delete_peer(&pubkey)?;
    resync(&st).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct EnabledReq {
    enabled: bool,
}

async fn set_enabled(
    State(st): State<AppState>,
    Path(pubkey): Path<String>,
    Json(req): Json<EnabledReq>,
) -> ApiResult<StatusCode> {
    st.store.lock().await.set_enabled(&pubkey, req.enabled)?;
    resync(&st).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn peer_config(
    State(st): State<AppState>,
    Path(pubkey): Path<String>,
) -> ApiResult<Response> {
    let store = st.store.lock().await;
    let peer = store
        .get_peer(&pubkey)?
        .ok_or_else(|| ApiError::not_found("no such peer"))?;
    let key = store.server_private_key(&st.cfg)?;
    let conf = peer.client_config(&st.cfg, &key)?;
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], conf).into_response())
}

async fn peer_qr(State(st): State<AppState>, Path(pubkey): Path<String>) -> ApiResult<Response> {
    let store = st.store.lock().await;
    let peer = store
        .get_peer(&pubkey)?
        .ok_or_else(|| ApiError::not_found("no such peer"))?;
    let key = store.server_private_key(&st.cfg)?;
    let svg = peer.client_config_qr_svg(&st.cfg, &key)?;
    Ok(([(header::CONTENT_TYPE, "image/svg+xml")], svg).into_response())
}

/// Live per-peer WireGuard stats (handshake/transfer). Empty if the interface isn't up
/// (e.g. `--no-kernel` dev mode).
async fn wg_stats(State(st): State<AppState>) -> Json<Vec<crate::wg::server::PeerStat>> {
    Json(crate::wg::server::stats(&st.cfg).unwrap_or_default())
}

/// Live active connections across all devices, each attributed to its device and
/// labelled with its destination hostname where the resolver has seen it and the egress
/// it was routed through. Read from the kernel conntrack table on demand; empty if
/// conntrack is unavailable.
async fn connections(State(st): State<AppState>) -> ApiResult<Json<Vec<crate::trace::Connection>>> {
    let store = st.store.lock().await;
    let peers = store.list_peers()?;
    let egress = egress_map(&st.cfg, &store)?;
    let online = online_peers(&st.cfg);
    Ok(Json(crate::trace::connections(&peers, &st.tracker, &egress, &online)))
}

/// Public keys of peers that count as currently connected: a WireGuard handshake within
/// the last 3 minutes (matching the web UI's online window in `format.ts`). Used to drop
/// disconnected devices from the live-connection list — conntrack keeps their flows for a
/// long time after they stop handshaking. Empty if the interface isn't up (`--no-kernel`).
fn online_peers(cfg: &Config) -> std::collections::HashSet<String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    crate::wg::server::stats(cfg)
        .unwrap_or_default()
        .into_iter()
        .filter(|s| s.last_handshake_secs.is_some_and(|h| now - h < 180))
        .map(|s| s.public_key)
        .collect()
}

/// Reconstruct the fwmark→egress map from the fwmarks persisted in the store (the same
/// values `net::marks` allocated and the firewall stamps onto each flow's ct mark). Read
/// straight from the store so no netlink or running interface is needed. The direct slot
/// name comes from `net::marks::DIRECT_SLOT` rather than a duplicated literal: the two must
/// agree or every direct flow is mis-attributed, and a rename would not have caught it.
fn egress_map(cfg: &Config, store: &Store) -> anyhow::Result<EgressMap> {
    let mut marks: Vec<(u32, String)> = Vec::new();
    use crate::net::marks::DIRECT_SLOT;
    if let Some(m) = store.get_fwmark(DIRECT_SLOT)? {
        marks.push((m, DIRECT_SLOT.to_string()));
    }
    for u in &cfg.upstreams {
        if let Some(m) = store.get_fwmark(&u.name)? {
            marks.push((m, u.name.clone()));
        }
    }
    Ok(EgressMap::new(cfg.default_egress().as_str().to_string(), marks))
}

/// Current up/down throughput, in aggregate and per device (sampled once a second).
async fn traffic(State(st): State<AppState>) -> Json<crate::trace::meter::Snapshot> {
    Json(st.meter.snapshot())
}

/// Recent DNS lookups made by one device (newest last).
async fn peer_dns(
    State(st): State<AppState>,
    Path(pubkey): Path<String>,
) -> ApiResult<Json<Vec<crate::trace::QueryRecord>>> {
    let peer = st
        .store
        .lock()
        .await
        .get_peer(&pubkey)?
        .ok_or_else(|| ApiError::not_found("no such peer"))?;
    Ok(Json(crate::trace::device_queries(&peer, &st.tracker)))
}

/// How long an API mutation waits for the kernel to catch up before answering.
const CONVERGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Tell the controller the peer set changed, and wait for it to converge.
///
/// The store row is already committed when this runs, so the question is only whether the
/// kernel matches yet. Answering 2xx regardless — as this used to — told the operator a device
/// was added and working when the interface had not been touched at all. Now the response
/// distinguishes the two: 2xx means live, 503 means recorded and still converging.
async fn resync(st: &AppState) -> ApiResult<()> {
    let Some(ctrl) = st.ctrl.as_ref() else { return Ok(()) }; // --no-kernel: nothing to converge
    let target = ctrl.status().desired_generation + 1;
    ctrl.notify(crate::controller::Event::PeersChanged);
    if ctrl.wait_converged(target, CONVERGE_TIMEOUT).await {
        return Ok(());
    }
    warn!("peer change did not reach the kernel within the timeout");
    Err(ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        message: "change saved; the WireGuard interface has not caught up yet".to_string(),
        source: None,
    })
}
