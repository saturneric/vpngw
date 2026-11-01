//! Opt-in passkey login.
//!
//! Off unless `ui.passkey` is configured, and open even then until the first passkey is
//! registered — so turning it on can never lock the operator out of a gateway they have not
//! enrolled on yet. Once a credential exists, every guarded `/api/*` route needs a session
//! cookie, which only a passkey login (or the registration that created the credential) issues.
//!
//! One operator, many passkeys: every credential belongs to the same fixed user handle, so a
//! phone and a laptop are two keys for one account, not two accounts.
//!
//! WebAuthn needs a secure context and a domain-name RP id, so this assumes a TLS reverse proxy
//! in front of `ui.listen` (see `config::PasskeyConfig`). Recovery from a lost passkey is
//! `vpngw --reset-passkeys`, which needs a shell on the host.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::*;

use super::{ApiError, ApiResult, AppState};
use crate::config::PasskeyConfig;

pub const COOKIE: &str = "vpngw_session";
const SESSION_SECS: i64 = 30 * 86_400;
/// How long a started ceremony waits for its finish call — WebAuthn's own default timeout.
const CEREMONY_TTL: Duration = Duration::from_secs(300);
/// The one operator every passkey belongs to.
const OPERATOR: Uuid = Uuid::from_u128(0x7670_6e67_772d_6f70_6572_6174_6f72_0001);

/// A ceremony between its start and finish calls. Held in memory only: a restart in between
/// simply means starting again.
enum Pending {
    Register { name: String, state: PasskeyRegistration },
    Login(PasskeyAuthentication),
}

pub struct Auth {
    /// `None` when `ui.passkey` is unset: the API is open and the UI offers nothing.
    webauthn: Option<Webauthn>,
    pending: Mutex<HashMap<String, (Instant, Pending)>>,
}

/// Build the relying party for a configuration — also what `Config::validate` runs, so a
/// configuration that could not be served is refused before it is written.
pub fn relying_party(p: &PasskeyConfig) -> anyhow::Result<Webauthn> {
    let origin = Url::parse(&p.origin)
        .with_context(|| format!("ui.passkey.origin {:?} is not a URL", p.origin))?;
    if origin.scheme() != "https" && origin.host_str() != Some("localhost") {
        anyhow::bail!(
            "ui.passkey.origin must be https:// (browsers allow passkeys only in a secure context)"
        );
    }
    WebauthnBuilder::new(&p.rp_id, &origin)
        .map_err(|e| {
            anyhow!("ui.passkey.rp_id {:?} must be the origin's host or a parent of it: {e}", p.rp_id)
        })?
        .rp_name("vpngw")
        .build()
        .map_err(|e| anyhow!("building the passkey relying party: {e}"))
}

impl Auth {
    pub fn new(cfg: Option<&PasskeyConfig>) -> anyhow::Result<Auth> {
        Ok(Auth {
            webauthn: cfg.map(relying_party).transpose()?,
            pending: Mutex::new(HashMap::new()),
        })
    }

    pub fn configured(&self) -> bool {
        self.webauthn.is_some()
    }

    fn put(&self, p: Pending) -> String {
        let id = random_token();
        let mut map = self.pending.lock().unwrap();
        map.retain(|_, (at, _)| at.elapsed() < CEREMONY_TTL);
        map.insert(id.clone(), (Instant::now(), p));
        id
    }

    fn take(&self, id: &str) -> Option<Pending> {
        let (at, p) = self.pending.lock().unwrap().remove(id)?;
        (at.elapsed() < CEREMONY_TTL).then_some(p)
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

/// Sessions are stored by hash, so the database never holds a usable cookie.
pub fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn session_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| kv.trim().strip_prefix(&format!("{COOKIE}=")).map(str::to_string))
        .filter(|t| !t.is_empty())
}

async fn has_session(st: &AppState, headers: &HeaderMap) -> ApiResult<bool> {
    let Some(token) = session_cookie(headers) else { return Ok(false) };
    Ok(st.store.lock().await.session_valid(&hash_token(&token), now())?)
}

/// Whether a request must be refused: passkeys are configured, at least one is registered,
/// and the request carries no valid session.
async fn locked(st: &AppState, headers: &HeaderMap) -> ApiResult<bool> {
    if !st.auth.configured() {
        return Ok(false);
    }
    if st.store.lock().await.passkey_count()? == 0 {
        return Ok(false);
    }
    Ok(!has_session(st, headers).await?)
}

fn unauthorized() -> ApiError {
    ApiError { status: StatusCode::UNAUTHORIZED, message: "log in with a passkey".into(), source: None }
}

fn not_configured() -> ApiError {
    ApiError {
        status: StatusCode::NOT_FOUND,
        message: "passkeys are not configured (set ui.passkey)".into(),
        source: None,
    }
}

/// Middleware for every guarded route.
pub(super) async fn gate(
    State(st): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    match locked(&st, req.headers()).await {
        Ok(false) => next.run(req).await,
        Ok(true) => unauthorized().into_response(),
        Err(e) => e.into_response(),
    }
}

/// Start a session and say so in a cookie the page script cannot read.
async fn issue_session(st: &AppState) -> ApiResult<HeaderValue> {
    let token = random_token();
    let t = now();
    st.store.lock().await.create_session(&hash_token(&token), t, t + SESSION_SECS)?;
    Ok(HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={SESSION_SECS}"
    ))?)
}

fn load(st_rows: &[crate::state::StoredPasskey]) -> ApiResult<Vec<(String, Passkey)>> {
    st_rows
        .iter()
        .map(|r| {
            let pk: Passkey = serde_json::from_str(&r.data)
                .with_context(|| format!("stored passkey {} is unreadable", r.id))?;
            Ok((r.id.clone(), pk))
        })
        .collect()
}

fn webauthn_err(e: WebauthnError) -> ApiError {
    // The library's error says which check failed (origin, challenge, signature, counter), which
    // is what someone debugging a reverse-proxy origin mismatch needs to see.
    ApiError::bad_request(format!("passkey verification failed: {e}"))
}

// --- handlers ---

#[derive(Serialize)]
pub(super) struct AuthStatus {
    /// `ui.passkey` is configured.
    available: bool,
    /// At least one passkey is registered, so the API is gated.
    enrolled: bool,
    /// This request carries a valid session.
    authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
}

pub(super) async fn status(State(st): State<AppState>, headers: HeaderMap) -> ApiResult<Json<AuthStatus>> {
    let enrolled = st.auth.configured() && st.store.lock().await.passkey_count()? > 0;
    Ok(Json(AuthStatus {
        available: st.auth.configured(),
        enrolled,
        authenticated: has_session(&st, &headers).await?,
        origin: st.cfg.ui.passkey.as_ref().map(|p| p.origin.clone()),
    }))
}

#[derive(Serialize)]
pub(super) struct Ceremony<T> {
    /// Echoed back to the matching finish call.
    id: String,
    options: T,
}

#[derive(Deserialize)]
pub(super) struct RegisterStart {
    name: String,
}

pub(super) async fn register_start(
    State(st): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterStart>,
) -> ApiResult<Json<Ceremony<CreationChallengeResponse>>> {
    let wa = st.auth.webauthn.as_ref().ok_or_else(not_configured)?;
    // The first passkey may be registered by anyone who can reach the API — which, before it
    // exists, is everyone anyway. Every later one needs a session.
    if locked(&st, &headers).await? {
        return Err(unauthorized());
    }
    let name = super::validate_name(&req.name)?;
    let existing = load(&st.store.lock().await.passkeys()?)?;
    let exclude: Vec<CredentialID> = existing.iter().map(|(_, p)| p.cred_id().clone()).collect();
    let (options, state) = wa
        .start_passkey_registration(OPERATOR, "operator", "vpngw operator", Some(exclude))
        .map_err(webauthn_err)?;
    let id = st.auth.put(Pending::Register { name, state });
    Ok(Json(Ceremony { id, options }))
}

#[derive(Deserialize)]
pub(super) struct RegisterFinish {
    id: String,
    credential: RegisterPublicKeyCredential,
}

#[derive(Serialize)]
pub(super) struct PasskeyView {
    id: String,
    name: String,
    created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used_at: Option<i64>,
}

pub(super) async fn register_finish(
    State(st): State<AppState>,
    Json(req): Json<RegisterFinish>,
) -> ApiResult<Response> {
    let wa = st.auth.webauthn.as_ref().ok_or_else(not_configured)?;
    let Some(Pending::Register { name, state }) = st.auth.take(&req.id) else {
        return Err(ApiError::bad_request("registration expired; start again".into()));
    };
    let passkey = wa.finish_passkey_registration(&req.credential, &state).map_err(webauthn_err)?;
    let id = URL_SAFE_NO_PAD.encode(passkey.cred_id());
    let t = now();
    st.store.lock().await.add_passkey(&id, &name, &serde_json::to_string(&passkey)?, t)?;
    tracing::info!(passkey = %name, "passkey registered");
    // Whoever just enrolled is, by construction, holding the passkey: log them in rather than
    // making them prove it twice.
    let cookie = issue_session(&st).await?;
    let body = Json(PasskeyView { id, name, created_at: t, last_used_at: None });
    Ok(([(header::SET_COOKIE, cookie)], body).into_response())
}

pub(super) async fn login_start(
    State(st): State<AppState>,
) -> ApiResult<Json<Ceremony<RequestChallengeResponse>>> {
    let wa = st.auth.webauthn.as_ref().ok_or_else(not_configured)?;
    let keys: Vec<Passkey> =
        load(&st.store.lock().await.passkeys()?)?.into_iter().map(|(_, p)| p).collect();
    if keys.is_empty() {
        return Err(ApiError::bad_request("no passkey is registered".into()));
    }
    let (options, state) = wa.start_passkey_authentication(&keys).map_err(webauthn_err)?;
    let id = st.auth.put(Pending::Login(state));
    Ok(Json(Ceremony { id, options }))
}

#[derive(Deserialize)]
pub(super) struct LoginFinish {
    id: String,
    credential: PublicKeyCredential,
}

pub(super) async fn login_finish(
    State(st): State<AppState>,
    Json(req): Json<LoginFinish>,
) -> ApiResult<Response> {
    let wa = st.auth.webauthn.as_ref().ok_or_else(not_configured)?;
    let Some(Pending::Login(state)) = st.auth.take(&req.id) else {
        return Err(ApiError::bad_request("login expired; start again".into()));
    };
    let result = wa.finish_passkey_authentication(&req.credential, &state).map_err(webauthn_err)?;
    {
        let store = st.store.lock().await;
        let id = URL_SAFE_NO_PAD.encode(result.cred_id());
        let mut keys = load(&store.passkeys()?)?;
        if let Some((_, pk)) = keys.iter_mut().find(|(k, _)| *k == id) {
            // Persist the advanced signature counter, which is how a cloned authenticator is
            // eventually noticed.
            pk.update_credential(&result);
            store.touch_passkey(&id, &serde_json::to_string(pk)?, now())?;
        }
    }
    let cookie = issue_session(&st).await?;
    Ok(([(header::SET_COOKIE, cookie)], StatusCode::NO_CONTENT).into_response())
}

pub(super) async fn logout(State(st): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(token) = session_cookie(&headers) {
        st.store.lock().await.delete_session(&hash_token(&token))?;
    }
    let expired = HeaderValue::from_str(&format!(
        "{COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0"
    ))?;
    Ok(([(header::SET_COOKIE, expired)], StatusCode::NO_CONTENT).into_response())
}

pub(super) async fn list(State(st): State<AppState>) -> ApiResult<Json<Vec<PasskeyView>>> {
    let rows = st.store.lock().await.passkeys()?;
    Ok(Json(
        rows.into_iter()
            .map(|r| PasskeyView {
                id: r.id,
                name: r.name,
                created_at: r.created_at,
                last_used_at: r.last_used_at,
            })
            .collect(),
    ))
}

/// Remove a passkey. Removing the last one reopens the API, which the UI warns about first.
pub(super) async fn remove(State(st): State<AppState>, Path(id): Path<String>) -> ApiResult<StatusCode> {
    if !st.store.lock().await.delete_passkey(&id)? {
        return Err(ApiError::not_found("no such passkey"));
    }
    tracing::info!(passkey = %id, "passkey removed");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_session_cookie_is_found_among_others() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("a=1; vpngw_session=tok; b=2"));
        assert_eq!(session_cookie(&h).as_deref(), Some("tok"));
        h.insert(header::COOKIE, HeaderValue::from_static("vpngw_session="));
        assert_eq!(session_cookie(&h), None, "an empty cookie is no session");
    }

    #[test]
    fn a_relying_party_needs_https_and_a_matching_rp_id() {
        let ok = PasskeyConfig { rp_id: "example.com".into(), origin: "https://vpngw.example.com".into() };
        assert!(relying_party(&ok).is_ok());
        let http = PasskeyConfig { rp_id: "example.com".into(), origin: "http://vpngw.example.com".into() };
        assert!(relying_party(&http).is_err());
        let other = PasskeyConfig { rp_id: "other.org".into(), origin: "https://vpngw.example.com".into() };
        assert!(relying_party(&other).is_err());
    }

    #[test]
    fn ceremonies_are_single_use() {
        let p = PasskeyConfig { rp_id: "example.com".into(), origin: "https://example.com".into() };
        let a = Auth::new(Some(&p)).unwrap();
        let (_, state) = a
            .webauthn
            .as_ref()
            .unwrap()
            .start_passkey_registration(OPERATOR, "operator", "operator", None)
            .unwrap();
        let id = a.put(Pending::Register { name: "phone".into(), state });
        assert!(a.take(&id).is_some());
        assert!(a.take(&id).is_none(), "a finished ceremony cannot be replayed");
    }
}
