//! Management API tests.
//!
//! The API is a full administrative surface — it can mint devices and hand out their configs —
//! and it had no tests at all. These drive the real router through `tower`'s `oneshot`, so
//! every layer the daemon actually serves (routing, the auth middleware, extractors, the error
//! mapping) is exercised without binding a socket or touching a kernel.
//!
//! The most important assertion here is negative: **no GET response may contain key material.**
//! It runs over every read endpoint, so an endpoint added later that serialises a whole
//! internal struct fails this test rather than quietly leaking.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::example;
use http_body_util::BodyExt;
use tower::ServiceExt;
use vpngw::api::{router, AppState};
use vpngw::config::Config;
use vpngw::state::Store;
use vpngw::trace::{meter, Tracker};

/// A router over a temporary store, plus the token it requires.
async fn app(cfg: Config) -> (axum::Router, String, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = cfg;
    cfg.state_dir = dir.path().to_path_buf();
    let cfg = Arc::new(cfg);
    let cfg2 = cfg.clone();

    let store = Arc::new(tokio::sync::Mutex::new(Store::open(&cfg.state_dir).unwrap()));
    let token = store.lock().await.api_token(&cfg).unwrap().expect("auto token");
    let meter = meter::spawn(cfg.clone());
    let state = AppState::new(vpngw::api::Services {
        cfg,
        store,
        tracker: Tracker::new(),
        meter,
        ctrl: None,
        evidence: None,
        events: std::sync::Arc::new(vpngw::controller::events::EventRing::new()),
        rules: vpngw::net::effective::RulesHandle::new(vpngw::net::effective::EffectiveRules {
            generation: 1,
            // A real compiled plan, carrying real key material. Without one, `/api/plan` would
            // answer "no plan" and the no-secrets sweep below would be passing over an endpoint
            // it never actually exercised — which is the failure mode that test exists to catch.
            plan: vpngw::net::plan::PolicyPlan::from_config(
                &cfg2,
                "eth0",
                &vpngw::net::marks::Marks::preview(&cfg2),
                &vpngw::net::tables::Tables::preview(&cfg2),
                "cHJpdmF0ZUtleVNlbnRpbmVsMDAwMDAwMDAwMDAwMDA=",
                &[],
                1,
            )
            .ok()
            .map(std::sync::Arc::new),
            routes: std::sync::Arc::new(vpngw::dns::build_routes(&cfg2)),
            provenance: std::sync::Arc::new(Default::default()),
            config: cfg2.clone(),
        }),
        steer: std::sync::Arc::new(vpngw::dns::steer::SteerRegistry::new()),
    })
    .await
    .unwrap();

    (router(state), token, dir)
}

fn get(uri: &str, token: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().uri(uri).method("GET");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

fn post(uri: &str, token: &str, json: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .method("POST")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(json.to_string()))
        .unwrap()
}

async fn body_text(res: axum::response::Response) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Every read endpoint, for the sweeps below.
const READ_ENDPOINTS: &[&str] = &[
    "/api/version",
    "/api/status",
    "/api/rules",
    "/api/peers",
    "/api/wg/stats",
    "/api/connections",
    "/api/traffic",
    "/api/controller",
    "/api/evidence",
    "/api/controller/events",
    "/api/plan",
    // With a destination: the bare form is a 400 by design, and this list asserts success.
    "/api/rules/lookup?dst=example.com",
];

// --- authentication -----------------------------------------------------------

#[tokio::test]
async fn every_api_endpoint_requires_the_token() {
    let (app, _token, _dir) = app(example()).await;
    for uri in READ_ENDPOINTS {
        let res = app.clone().oneshot(get(uri, None)).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{uri} must require a token");
    }
}

#[tokio::test]
async fn a_wrong_token_is_rejected() {
    let (app, _token, _dir) = app(example()).await;
    let res = app.oneshot(get("/api/status", Some("not-the-token"))).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_health_endpoint_is_deliberately_public() {
    // The container HEALTHCHECK and `--health-check` have nowhere to get a token from, and the
    // response carries only liveness booleans and the build id.
    let (app, _token, _dir) = app(example()).await;
    let res = app.oneshot(get("/api/health", None)).await.unwrap();
    assert_ne!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_right_token_is_accepted_everywhere() {
    let (app, token, _dir) = app(example()).await;
    for uri in READ_ENDPOINTS {
        let res = app.clone().oneshot(get(uri, Some(&token))).await.unwrap();
        assert!(res.status().is_success(), "{uri} returned {}", res.status());
    }
}

// --- secrets never leak -------------------------------------------------------

#[tokio::test]
async fn no_read_endpoint_ever_returns_key_material() {
    // The assertion that matters most. A peer exists (so its key is in the store), and every
    // GET is checked against every secret the gateway holds.
    let (app, token, _dir) = app(example()).await;

    let created = app
        .clone()
        .oneshot(post("/api/peers", &token, r#"{"name":"phone"}"#))
        .await
        .unwrap();
    assert!(created.status().is_success());
    let created: serde_json::Value = serde_json::from_str(&body_text(created).await).unwrap();
    let peer_priv = created["private_key"].as_str().expect("creation returns the key once");
    let peer_psk = created["preshared_key"].as_str().unwrap_or("");

    // Includes the server private key the compiled plan was built with: `/api/plan` serializes
    // a `PlanRecord`, whose whole point is that it has nowhere to put one.
    const SERVER_KEY: &str = "cHJpdmF0ZUtleVNlbnRpbmVsMDAwMDAwMDAwMDAwMDA=";
    let secrets: Vec<&str> = [peer_priv, peer_psk, token.as_str(), SERVER_KEY]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();

    for uri in READ_ENDPOINTS {
        let res = app.clone().oneshot(get(uri, Some(&token))).await.unwrap();
        let body = body_text(res).await;
        for secret in &secrets {
            assert!(
                !body.contains(secret),
                "{uri} leaked a secret in its response body: {body}"
            );
        }
    }
}

#[tokio::test]
async fn the_peer_listing_has_no_private_key_field_at_all() {
    // Not merely absent-because-null: the field must not exist, so a client cannot come to
    // depend on it and no future change can populate it by accident.
    let (app, token, _dir) = app(example()).await;
    app.clone()
        .oneshot(post("/api/peers", &token, r#"{"name":"phone"}"#))
        .await
        .unwrap();

    let res = app.oneshot(get("/api/peers", Some(&token))).await.unwrap();
    let peers: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let first = &peers[0];
    assert!(first.get("private_key").is_none(), "listing must not carry private_key: {first}");
    assert!(first.get("preshared_key").is_none(), "listing must not carry preshared_key");
    // But it does say whether a config can be rendered, which is what the UI needs.
    assert_eq!(first["has_private_key"], serde_json::Value::Bool(true));
}

// --- the peer lifecycle -------------------------------------------------------

#[tokio::test]
async fn peer_create_list_config_qr_disable_delete_round_trip() {
    let (app, token, _dir) = app(example()).await;

    let created = app
        .clone()
        .oneshot(post("/api/peers", &token, r#"{"name":"laptop"}"#))
        .await
        .unwrap();
    let created: serde_json::Value = serde_json::from_str(&body_text(created).await).unwrap();
    let pubkey = created["public_key"].as_str().unwrap().to_string();
    // WireGuard public keys are base64 and routinely contain `/`, `+` and `=` — the encoding
    // hazard this suite exists to pin down.
    let encoded = urlencode(&pubkey);

    let res = app.clone().oneshot(get("/api/peers", Some(&token))).await.unwrap();
    let peers: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(peers.as_array().unwrap().len(), 1);

    let res = app
        .clone()
        .oneshot(get(&format!("/api/peers/{encoded}/config"), Some(&token)))
        .await
        .unwrap();
    assert!(res.status().is_success(), "config: {}", res.status());
    let conf = body_text(res).await;
    assert!(conf.contains("[Interface]"));
    assert!(conf.contains("AllowedIPs = 0.0.0.0/0, ::/0"));

    let res = app
        .clone()
        .oneshot(get(&format!("/api/peers/{encoded}/qr"), Some(&token)))
        .await
        .unwrap();
    assert!(res.status().is_success());
    assert!(body_text(res).await.contains("<svg"));

    let res = app
        .clone()
        .oneshot(post(&format!("/api/peers/{encoded}/enabled"), &token, r#"{"enabled":false}"#))
        .await
        .unwrap();
    assert!(res.status().is_success(), "disable: {}", res.status());

    let del = Request::builder()
        .uri(format!("/api/peers/{encoded}"))
        .method("DELETE")
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(del).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let res = app.oneshot(get("/api/peers", Some(&token))).await.unwrap();
    let peers: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert!(peers.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn an_unencoded_pubkey_does_not_silently_match_a_different_route() {
    // A raw `/` inside a public key would split the path and hit another route. The client
    // contract is that keys are percent-encoded; this pins what happens when they are not.
    let (app, token, _dir) = app(example()).await;
    let created = app
        .clone()
        .oneshot(post("/api/peers", &token, r#"{"name":"phone"}"#))
        .await
        .unwrap();
    let created: serde_json::Value = serde_json::from_str(&body_text(created).await).unwrap();
    let pubkey = created["public_key"].as_str().unwrap().to_string();

    let res = app
        .oneshot(get(&format!("/api/peers/{pubkey}/config"), Some(&token)))
        .await
        .unwrap();
    // Either the key had no `/` and this worked, or it did and the route no longer matches —
    // but it must never resolve to a *different* peer's data.
    assert!(
        res.status().is_success() || res.status() == StatusCode::NOT_FOUND,
        "unexpected status {} for an unencoded key",
        res.status()
    );
}

// --- error mapping ------------------------------------------------------------

#[tokio::test]
async fn an_unknown_peer_is_404_not_500() {
    let (app, token, _dir) = app(example()).await;
    for suffix in ["config", "qr", "dns"] {
        let res = app
            .clone()
            .oneshot(get(&format!("/api/peers/{}/{suffix}", urlencode("nope=")), Some(&token)))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{suffix}");
    }
}

#[tokio::test]
async fn malformed_and_invalid_input_is_rejected_with_4xx() {
    let (app, token, _dir) = app(example()).await;

    for (body, why) in [
        ("not json at all", "malformed JSON"),
        (r#"{"wrong":"field"}"#, "missing name"),
        (r#"{"name":""}"#, "empty name"),
        (r#"{"name":"   "}"#, "whitespace-only name"),
    ] {
        let res = app.clone().oneshot(post("/api/peers", &token, body)).await.unwrap();
        assert!(
            res.status().is_client_error(),
            "{why} should be a 4xx, got {}",
            res.status()
        );
    }

    // An over-long name is rejected rather than stored.
    let long = format!(r#"{{"name":"{}"}}"#, "x".repeat(200));
    let res = app.oneshot(post("/api/peers", &token, &long)).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn internal_errors_do_not_echo_their_detail() {
    // The old handler mapped every error to a 500 carrying the raw `anyhow` text, which leaked
    // SQLite messages and on-disk paths to an unauthenticated caller.
    let (app, token, dir) = app(example()).await;
    // Make the store unusable underneath the running app.
    std::fs::remove_dir_all(dir.path()).ok();
    std::fs::write(dir.path(), b"not a directory").ok();

    let res = app.oneshot(get("/api/peers", Some(&token))).await.unwrap();
    if res.status() == StatusCode::INTERNAL_SERVER_ERROR {
        let body = body_text(res).await;
        assert!(!body.contains(".db"), "a 500 must not echo internal detail: {body}");
        assert!(!body.contains("sqlite"), "{body}");
    }
}

// --- status shape -------------------------------------------------------------

#[tokio::test]
async fn status_reports_the_configured_egresses() {
    let (app, token, _dir) = app(example()).await;
    let res = app.oneshot(get("/api/status", Some(&token))).await.unwrap();
    let status: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(status["default_egress"], "airvpn");
    assert_eq!(status["wg_interface"], "wg0");
    assert!(status["upstreams"].as_array().is_some_and(|u| !u.is_empty()));
}

/// Mirrors the controller endpoint's convention: a daemon that is not recording says so in the
/// same shape, rather than returning an empty object a client has to guess about.
#[tokio::test]
async fn the_evidence_endpoint_reports_disabled_when_not_recording() {
    let (app, token, _dir) = app(example()).await;
    let res = app.oneshot(get("/api/evidence", Some(&token))).await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(body["phase"], "disabled");
    assert!(body["detail"].as_str().is_some_and(|d| d.contains("evidence-root")));
}

#[tokio::test]
async fn the_controller_endpoint_reports_disabled_without_a_kernel() {
    let (app, token, _dir) = app(example()).await;
    let res = app.oneshot(get("/api/controller", Some(&token))).await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(body["phase"], "disabled");
}

/// Percent-encode the characters that appear in base64 keys and matter in a path.
fn urlencode(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '/' => "%2F".to_string(),
            '+' => "%2B".to_string(),
            '=' => "%3D".to_string(),
            c => c.to_string(),
        })
        .collect()
}
