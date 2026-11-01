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

use crate::common;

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

/// The configuration as it exists on disk, with real secrets rather than their redaction.
fn disk_config(cfg: &Config) -> String {
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(&serde_yaml::to_string(cfg).unwrap()).unwrap();
    doc["server"]["wg"]["private_key"] = "cHJpdmF0ZUtleVNlbnRpbmVsMDAwMDAwMDAwMDAwMDA=".into();
    if let Some(list) = doc["upstreams"].as_sequence_mut() {
        for up in list.iter_mut() {
            up["private_key"] = "dXBzdHJlYW1LZXkwMDAwMDAwMDAwMDAwMDAwMDAwMDA=".into();
            up["preshared_key"] = serde_yaml::Value::Null;
        }
    }
    serde_yaml::to_string(&doc).unwrap()
}

/// A router over a temporary store.
async fn app(cfg: Config) -> (axum::Router, tempfile::TempDir) {
    let (router, _store, dir) = app_with_store(cfg).await;
    (router, dir)
}

/// Same, keeping a handle on the store so a test can arrange state the API cannot (a
/// registered passkey without a browser to register it).
async fn app_with_store(
    cfg: Config,
) -> (axum::Router, Arc<tokio::sync::Mutex<Store>>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = cfg;
    cfg.state_dir = dir.path().to_path_buf();
    let cfg = Arc::new(cfg);
    let cfg2 = cfg.clone();

    // A realistic file: the one on disk holds real key material, which is precisely what
    // `serde_yaml::to_string(&cfg)` cannot produce — `Key` and `Secret` redact themselves.
    // Writing the redacted rendering here would make the config tests pass against a file that
    // never occurs in production.
    let config_file = dir.path().join("config.yaml");
    std::fs::write(&config_file, disk_config(&cfg)).unwrap();

    let store = Arc::new(tokio::sync::Mutex::new(Store::open(&cfg.state_dir).unwrap()));
    let meter = meter::spawn(cfg.clone());
    let state = AppState::new(vpngw::api::Services {
        cfg,
        store: store.clone(),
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
        // A real file in the temp dir, so the config endpoints exercise the writability check
        // rather than always taking the "missing" branch.
        config_path: std::sync::Arc::new(config_file.clone()),
        base: vpngw::config::ConfigHandle::new(cfg2.clone()),
    })
    .await
    .unwrap();

    (router(state), store, dir)
}

fn get(uri: &str) -> Request<Body> {
    Request::builder().uri(uri).method("GET").body(Body::empty()).unwrap()
}

fn post(uri: &str, json: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .method("POST")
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
    "/api/traffic/history",
    "/api/traffic/history?window=24h",
    "/api/controller",
    "/api/evidence",
    "/api/controller/events",
    "/api/plan",
    // With a destination: the bare form is a 400 by design, and this list asserts success.
    "/api/rules/lookup?dst=example.com",
    // Addresses, one per `Reason` shape: a static carve-out, a default-egress address, and both
    // halves at once. A set-matched address used to answer 500, because `Reason` was an
    // internally tagged enum that serde cannot encode once a variant carries a value.
    "/api/rules/lookup?ip=10.1.2.3",
    "/api/rules/lookup?ip=93.184.216.34",
    "/api/rules/lookup?domain=example.com&ip=192.168.1.1",
    "/api/config",
];

// --- reachability ---------------------------------------------------------------

/// The API is unauthenticated by design (it is reached only over the tunnel), so every read
/// endpoint answers a bare request — including health, which the HEALTHCHECK polls.
#[tokio::test]
async fn every_read_endpoint_answers() {
    let (app, _dir) = app(example()).await;
    for uri in READ_ENDPOINTS.iter().chain(&["/api/health"]) {
        let res = app.clone().oneshot(get(uri)).await.unwrap();
        assert!(res.status().is_success(), "{uri} returned {}", res.status());
    }
}

// --- configuration ------------------------------------------------------------

#[tokio::test]
async fn the_config_endpoint_redacts_every_secret() {
    let (app, _dir) = app(example()).await;
    let res = app.oneshot(get("/api/config")).await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let yaml = body["yaml"].as_str().expect("the document");

    assert!(yaml.contains("<redacted>"), "secrets are replaced, not omitted: {yaml}");
    assert!(body["path"].as_str().is_some_and(|p| p.ends_with("config.yaml")));
    assert!(body["writable"].as_bool().is_some());
}

/// The hazard this whole feature turns on: `Key` reads the redaction sentinel back as a
/// *literal key*, so a document that has been to a client and back would replace the server's
/// private key with the string `<redacted>` and break the next handshake.
#[tokio::test]
async fn applying_an_unedited_config_keeps_the_secrets_it_never_showed() {
    let (app, dir) = app(example()).await;

    let res = app.clone().oneshot(get("/api/config")).await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let yaml = body["yaml"].as_str().expect("the document").to_string();
    assert!(yaml.contains("<redacted>"));

    let submission = serde_json::json!({ "yaml": yaml }).to_string();
    let res = app
        .clone()
        .oneshot(post("/api/config/apply", &submission))
        .await
        .unwrap();
    let out: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(out["applied"], true, "{out}");

    // The file on disk must still hold the real key, not the sentinel.
    let written = std::fs::read_to_string(dir.path().join("config.yaml")).expect("written");
    assert!(
        !written.contains("<redacted>"),
        "the sentinel was written through as a literal key: {written}"
    );
    // And it must still load.
    let reloaded = vpngw::config::Config::load(&dir.path().join("config.yaml"));
    assert!(reloaded.is_ok(), "the written config must still parse: {reloaded:?}");
}

/// A dry run checks everything and writes nothing.
#[tokio::test]
async fn validating_a_config_changes_nothing_on_disk() {
    let (app, dir) = app(example()).await;
    let path = dir.path().join("config.yaml");
    let before = std::fs::read_to_string(&path).expect("config");

    let res = app.clone().oneshot(get("/api/config")).await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let yaml = body["yaml"].as_str().expect("the document").to_string();

    let submission = serde_json::json!({ "yaml": yaml }).to_string();
    let res = app
        .oneshot(post("/api/config/validate", &submission))
        .await
        .unwrap();
    let out: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["applied"], false, "a dry run must not write");
    assert_eq!(std::fs::read_to_string(&path).expect("config"), before);
}

/// A configuration that does not parse or does not validate is refused, and the file is left
/// exactly as it was — the next start reads that file, so a bad write is a refusal to boot.
#[tokio::test]
async fn a_broken_config_is_refused_and_nothing_is_written() {
    let (app, dir) = app(example()).await;
    let path = dir.path().join("config.yaml");
    let before = std::fs::read_to_string(&path).expect("config");

    for bad in [
        "this: is: not: yaml:",
        "server:\n  wg:\n    interface: wg0\n",       // missing required fields
        "made_up_key: 1\n",                             // deny_unknown_fields
    ] {
        let submission = serde_json::json!({ "yaml": bad }).to_string();
        let res = app
            .clone()
            .oneshot(post("/api/config/apply", &submission))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{bad:?} should be refused");
        assert_eq!(
            std::fs::read_to_string(&path).expect("config"),
            before,
            "{bad:?} must leave the file untouched"
        );
    }
}

/// Changes the running process cannot adopt are reported rather than silently claimed.
#[tokio::test]
async fn a_change_needing_a_restart_says_so() {
    let (app, _dir) = app(example()).await;
    let res = app.clone().oneshot(get("/api/config")).await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let yaml = body["yaml"].as_str().expect("the document").to_string();

    let mut cfg: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
    cfg["dns"]["port"] = serde_yaml::Value::from(5354u32);

    let submission =
        serde_json::json!({ "yaml": serde_yaml::to_string(&cfg).unwrap() }).to_string();
    let res = app
        .oneshot(post("/api/config/validate", &submission))
        .await
        .unwrap();
    let out: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let need = out["restart_required"].as_array().expect("a list");
    assert!(
        need.iter().any(|v| v == "dns.port"),
        "the resolver's port cannot move under a running process: {out}"
    );
}

// --- secrets never leak -------------------------------------------------------

#[tokio::test]
async fn no_read_endpoint_ever_returns_key_material() {
    // The assertion that matters most. A peer exists (so its key is in the store), and every
    // GET is checked against every secret the gateway holds.
    let (app, _dir) = app(example()).await;

    let created = app
        .clone()
        .oneshot(post("/api/peers", r#"{"name":"phone"}"#))
        .await
        .unwrap();
    assert!(created.status().is_success());
    let created: serde_json::Value = serde_json::from_str(&body_text(created).await).unwrap();
    let peer_priv = created["private_key"].as_str().expect("creation returns the key once");
    let peer_psk = created["preshared_key"].as_str().unwrap_or("");

    // Includes the server private key the compiled plan was built with: `/api/plan` serializes
    // a `PlanRecord`, whose whole point is that it has nowhere to put one.
    const SERVER_KEY: &str = "cHJpdmF0ZUtleVNlbnRpbmVsMDAwMDAwMDAwMDAwMDA=";
    let secrets: Vec<&str> = [peer_priv, peer_psk, SERVER_KEY]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();

    for uri in READ_ENDPOINTS {
        let res = app.clone().oneshot(get(uri)).await.unwrap();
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
    let (app, _dir) = app(example()).await;
    app.clone()
        .oneshot(post("/api/peers", r#"{"name":"phone"}"#))
        .await
        .unwrap();

    let res = app.oneshot(get("/api/peers")).await.unwrap();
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
    let (app, _dir) = app(example()).await;

    let created = app
        .clone()
        .oneshot(post("/api/peers", r#"{"name":"laptop"}"#))
        .await
        .unwrap();
    let created: serde_json::Value = serde_json::from_str(&body_text(created).await).unwrap();
    let pubkey = created["public_key"].as_str().unwrap().to_string();
    // WireGuard public keys are base64 and routinely contain `/`, `+` and `=` — the encoding
    // hazard this suite exists to pin down.
    let encoded = urlencode(&pubkey);

    let res = app.clone().oneshot(get("/api/peers")).await.unwrap();
    let peers: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(peers.as_array().unwrap().len(), 1);

    let res = app
        .clone()
        .oneshot(get(&format!("/api/peers/{encoded}/config")))
        .await
        .unwrap();
    assert!(res.status().is_success(), "config: {}", res.status());
    let conf = body_text(res).await;
    assert!(conf.contains("[Interface]"));
    assert!(conf.contains("AllowedIPs = 0.0.0.0/0, ::/0"));

    let res = app
        .clone()
        .oneshot(get(&format!("/api/peers/{encoded}/qr")))
        .await
        .unwrap();
    assert!(res.status().is_success());
    assert!(body_text(res).await.contains("<svg"));

    let res = app
        .clone()
        .oneshot(post(&format!("/api/peers/{encoded}/enabled"), r#"{"enabled":false}"#))
        .await
        .unwrap();
    assert!(res.status().is_success(), "disable: {}", res.status());

    // Rename: validated like a new name, and a no-op for the kernel.
    let patch = |uri: String, json: &str| {
        Request::builder()
            .uri(uri)
            .method("PATCH")
            .header("content-type", "application/json")
            .body(Body::from(json.to_string()))
            .unwrap()
    };
    let res = app
        .clone()
        .oneshot(patch(format!("/api/peers/{encoded}"), r#"{"name":"work laptop"}"#))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let res = app.clone().oneshot(get("/api/peers")).await.unwrap();
    let peers: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(peers[0]["name"], "work laptop");
    let res = app
        .clone()
        .oneshot(patch(format!("/api/peers/{encoded}"), r#"{"name":"   "}"#))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = app
        .clone()
        .oneshot(patch(format!("/api/peers/{}", urlencode("nope=")), r#"{"name":"x"}"#))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    let del = Request::builder()
        .uri(format!("/api/peers/{encoded}"))
        .method("DELETE")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(del).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);

    let res = app.oneshot(get("/api/peers")).await.unwrap();
    let peers: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert!(peers.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn an_unencoded_pubkey_does_not_silently_match_a_different_route() {
    // A raw `/` inside a public key would split the path and hit another route. The client
    // contract is that keys are percent-encoded; this pins what happens when they are not.
    let (app, _dir) = app(example()).await;
    let created = app
        .clone()
        .oneshot(post("/api/peers", r#"{"name":"phone"}"#))
        .await
        .unwrap();
    let created: serde_json::Value = serde_json::from_str(&body_text(created).await).unwrap();
    let pubkey = created["public_key"].as_str().unwrap().to_string();

    let res = app
        .oneshot(get(&format!("/api/peers/{pubkey}/config")))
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
    let (app, _dir) = app(example()).await;
    for suffix in ["config", "qr", "dns"] {
        let res = app
            .clone()
            .oneshot(get(&format!("/api/peers/{}/{suffix}", urlencode("nope="))))
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{suffix}");
    }
}

#[tokio::test]
async fn malformed_and_invalid_input_is_rejected_with_4xx() {
    let (app, _dir) = app(example()).await;

    for (body, why) in [
        ("not json at all", "malformed JSON"),
        (r#"{"wrong":"field"}"#, "missing name"),
        (r#"{"name":""}"#, "empty name"),
        (r#"{"name":"   "}"#, "whitespace-only name"),
    ] {
        let res = app.clone().oneshot(post("/api/peers", body)).await.unwrap();
        assert!(
            res.status().is_client_error(),
            "{why} should be a 4xx, got {}",
            res.status()
        );
    }

    // An over-long name is rejected rather than stored.
    let long = format!(r#"{{"name":"{}"}}"#, "x".repeat(200));
    let res = app.oneshot(post("/api/peers", &long)).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn internal_errors_do_not_echo_their_detail() {
    // The old handler mapped every error to a 500 carrying the raw `anyhow` text, which leaked
    // SQLite messages and on-disk paths to an unauthenticated caller.
    let (app, dir) = app(example()).await;
    // Make the store unusable underneath the running app.
    std::fs::remove_dir_all(dir.path()).ok();
    std::fs::write(dir.path(), b"not a directory").ok();

    let res = app.oneshot(get("/api/peers")).await.unwrap();
    if res.status() == StatusCode::INTERNAL_SERVER_ERROR {
        let body = body_text(res).await;
        assert!(!body.contains(".db"), "a 500 must not echo internal detail: {body}");
        assert!(!body.contains("sqlite"), "{body}");
    }
}

// --- status shape -------------------------------------------------------------

#[tokio::test]
async fn status_reports_the_configured_egresses() {
    let (app, _dir) = app(example()).await;
    let res = app.oneshot(get("/api/status")).await.unwrap();
    let status: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(status["default_egress"], "airvpn");
    assert_eq!(status["wg_interface"], "wg0");
    assert!(status["upstreams"].as_array().is_some_and(|u| !u.is_empty()));
}

/// The dashboard must describe the configuration in force, not the one the process booted with.
///
/// `/api/status` used to read the startup `Arc<Config>`, which nothing ever replaces. That was
/// invisible while the only thing that could change a routing decision was a 24 h rule-set
/// refresh; with `/api/config/apply` it is immediate and user-facing — change the default egress
/// and the dashboard would keep naming the old one until a restart, while the resolver and the
/// kernel had already moved. It now reads the same `EffectiveRules` snapshot the Rules tab does.
#[tokio::test]
async fn status_follows_an_applied_change_rather_than_the_startup_config() {
    let (app, _dir) = app(example()).await;

    let res = app.clone().oneshot(get("/api/status")).await.unwrap();
    let before: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(before["default_egress"], "airvpn");

    // Take the document the API serves and change one routing decision in it.
    let res = app.clone().oneshot(get("/api/config")).await.unwrap();
    let view: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(view["yaml"].as_str().expect("the document")).unwrap();
    doc["routing"]["default"] = "direct".into();
    let submission =
        serde_json::json!({ "yaml": serde_yaml::to_string(&doc).unwrap() }).to_string();

    let res = app
        .clone()
        .oneshot(post("/api/config/apply", &submission))
        .await
        .unwrap();
    let out: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(out["applied"], true, "{out}");

    let res = app.oneshot(get("/api/status")).await.unwrap();
    let after: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(after["default_egress"], "direct", "the dashboard still shows the old egress");
    assert_eq!(after["upstream_endpoint"], "direct");
}

/// Mirrors the controller endpoint's convention: a daemon that is not recording says so in the
/// same shape, rather than returning an empty object a client has to guess about.
#[tokio::test]
async fn the_evidence_endpoint_reports_disabled_when_not_recording() {
    let (app, _dir) = app(example()).await;
    let res = app.oneshot(get("/api/evidence")).await.unwrap();
    let body: serde_json::Value = serde_json::from_str(&body_text(res).await).unwrap();
    assert_eq!(body["phase"], "disabled");
    assert!(body["detail"].as_str().is_some_and(|d| d.contains("evidence-root")));
}

#[tokio::test]
async fn the_controller_endpoint_reports_disabled_without_a_kernel() {
    let (app, _dir) = app(example()).await;
    let res = app.oneshot(get("/api/controller")).await.unwrap();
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

// --- passkey login ---------------------------------------------------------------

fn with_passkeys() -> Config {
    let mut cfg = example();
    cfg.ui.passkey = Some(vpngw::config::PasskeyConfig {
        rp_id: "example.com".into(),
        origin: "https://vpngw.example.com".into(),
    });
    cfg
}

async fn json_of(res: axum::response::Response) -> serde_json::Value {
    serde_json::from_str(&body_text(res).await).unwrap()
}

/// Turning passkeys on must not lock anyone out: until one is registered the API stays open,
/// and the first registration needs no session.
#[tokio::test]
async fn passkeys_gate_nothing_until_one_is_registered() {
    let (app, _dir) = app(with_passkeys()).await;
    let st = json_of(app.clone().oneshot(get("/api/auth/status")).await.unwrap()).await;
    assert_eq!(st["available"], true);
    assert_eq!(st["enrolled"], false);

    let res = app.clone().oneshot(get("/api/status")).await.unwrap();
    assert!(res.status().is_success());

    let res = app
        .clone()
        .oneshot(post("/api/auth/register/start", r#"{"name":"phone"}"#))
        .await
        .unwrap();
    assert!(res.status().is_success(), "first registration is open: {}", res.status());
    let body = json_of(res).await;
    assert!(body["id"].as_str().is_some());
    assert!(body["options"]["publicKey"]["challenge"].as_str().is_some());
}

/// Once a passkey exists, everything guarded needs a session — and health, the login flow and
/// the static UI do not, or nobody could log in.
#[tokio::test]
async fn a_registered_passkey_gates_the_api_behind_a_session() {
    let (app, store, _dir) = app_with_store(with_passkeys()).await;
    store.lock().await.add_passkey("cred", "phone", "{}", 0).unwrap();

    for uri in READ_ENDPOINTS {
        let res = app.clone().oneshot(get(uri)).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{uri} must need a session");
    }
    for uri in ["/api/health", "/api/auth/status", "/"] {
        let res = app.clone().oneshot(get(uri)).await.unwrap();
        assert_ne!(res.status(), StatusCode::UNAUTHORIZED, "{uri} must stay reachable");
    }
    let res = app
        .clone()
        .oneshot(post("/api/auth/register/start", r#"{"name":"thief"}"#))
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "a second passkey needs a session");

    // A valid session opens it; a made-up one does not.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    store
        .lock()
        .await
        .create_session(&vpngw::api::auth::hash_token("good"), now, now + 60)
        .unwrap();
    let with_cookie = |uri: &str, token: &str| {
        Request::builder()
            .uri(uri)
            .header("cookie", format!("{}={token}", vpngw::api::auth::COOKIE))
            .body(Body::empty())
            .unwrap()
    };
    let res = app.clone().oneshot(with_cookie("/api/status", "good")).await.unwrap();
    assert!(res.status().is_success(), "{}", res.status());
    let res = app.clone().oneshot(with_cookie("/api/status", "forged")).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let st = json_of(app.clone().oneshot(with_cookie("/api/auth/status", "good")).await.unwrap()).await;
    assert_eq!(st["enrolled"], true);
    assert_eq!(st["authenticated"], true);

    // Logging out ends it.
    let out = Request::builder()
        .uri("/api/auth/logout")
        .method("POST")
        .header("cookie", format!("{}=good", vpngw::api::auth::COOKIE))
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(out).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    assert!(res.headers()["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    let res = app.oneshot(with_cookie("/api/status", "good")).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

/// Without `ui.passkey`, a stray credential row changes nothing and the ceremonies say why.
#[tokio::test]
async fn without_passkey_config_the_api_stays_open() {
    let (app, store, _dir) = app_with_store(example()).await;
    store.lock().await.add_passkey("cred", "phone", "{}", 0).unwrap();
    let res = app.clone().oneshot(get("/api/status")).await.unwrap();
    assert!(res.status().is_success());
    let res = app.oneshot(post("/api/auth/login/start", "{}")).await.unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}
