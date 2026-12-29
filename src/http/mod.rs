//! Axum HTTP and Unix-socket server hosting Smart HTTP Git, `/api/v1/auth/*`, `/api/v1/veco/*`, and `/api/v1/*` compat shim.

pub mod api_auth;
pub mod api_compat;
pub mod api_radicle_seed;
mod api_tracker;
pub mod api_veco;
pub mod api_workspace;
pub mod metrics;
pub mod ratelimit;
pub mod raw;
pub mod schema;
pub mod smart_git;

use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use ipnet::IpNet;
use oath::config::parse_ip_or_cidr;
use oath::proxy::{AuthScheme, parse_authorization_header, resolve_client_ip};
use serde_json::json;
use tokio::sync::Semaphore;

use crate::auth::{
    AuthMethod, AuthService, CliLoginStore, ExternalAuthAdapter, JwtEngine, Principal,
    SshChallengeStore,
};
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::EventBus;
use crate::git::RepoManager;
use crate::radicle::RadicleEngine;
use crate::store::{StateStore, TokenScope};

/// Marker extension distinguishing trusted local Unix-socket requests from TCP requests.
#[derive(Debug, Clone, Copy)]
pub struct ViaUnixSocket(pub bool);

/// Marker extension carrying the TCP peer IP address when available.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeerIp(pub Option<IpAddr>);

/// Extracted authentication principal and the mechanism that produced it.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Authenticated or anonymous principal.
    pub principal: Principal,
    /// Mechanism used to authenticate this request.
    pub method: AuthMethod,
    /// Expiration timestamp (Unix seconds) when authenticated via an expiring JWT or PAT.
    pub expires_at: Option<i64>,
    /// Token JTI when authenticated via JWT.
    pub jti: Option<String>,
    /// External/forwarded group memberships when available.
    pub groups: Vec<String>,
}

/// Shared application state injected into all Axum handlers.
#[derive(Clone)]
pub struct AppState {
    /// Loaded veco configuration.
    pub config: VecoConfig,
    /// Persistent state store.
    pub store: StateStore,
    /// Local authentication service.
    pub auth: AuthService,
    /// Post-quantum Compact JWS signer, verifier, and token revocation ledger.
    pub jwt: JwtEngine,
    /// Optional trusted reverse-proxy / Kanidm login adapter.
    pub external_auth: ExternalAuthAdapter,
    /// In-memory 60-second single-use store for `--web` CLI login codes.
    pub cli_logins: CliLoginStore,
    /// In-memory 60-second single-use store for `--ssh` login challenges.
    pub ssh_challenges: SshChallengeStore,
    /// Bare repository and folder manager.
    pub repos: RepoManager,
    /// Native Radicle COB and P2P sync engine.
    pub radicle: RadicleEngine,
    /// In-process event bus.
    pub bus: EventBus,
    /// Prometheus atomic metrics registry.
    pub metrics: Arc<metrics::MetricsRegistry>,
    /// Per-IP sliding-window rate limiter and auth brute-force guard.
    pub ratelimit: Arc<ratelimit::RateLimiter>,
    /// Concurrency limit for spawned Smart HTTP Git subprocesses.
    pub git_semaphore: Arc<Semaphore>,
    /// Concurrency limit for in-process repository archive generation.
    pub archive_semaphore: Arc<Semaphore>,
    /// Concurrency limit for active SSE event subscribers.
    pub sse_semaphore: Arc<Semaphore>,
    /// Concurrency limit for in-process `jj-lib` revset evaluations.
    pub revset_semaphore: Arc<Semaphore>,
    /// Optional RFC 8693 token exchanger for proxying Git LFS batch requests.
    pub lfs_exchanger: Option<Arc<oath::client::TokenExchanger>>,
    /// Bounded cache of per-caller RFC 8693 token exchangers for LFS proxy requests.
    pub lfs_caller_cache: Arc<
        tokio::sync::RwLock<std::collections::HashMap<String, Arc<oath::client::TokenExchanger>>>,
    >,
}

const MAX_CONCURRENT_GIT_PROCS: usize = 64;
const MAX_CONCURRENT_ARCHIVES: usize = 16;
const MAX_CONCURRENT_SSE_SUBSCRIBERS: usize = 256;
const MAX_CONCURRENT_REVSETS: usize = 8;
const API_REQUEST_TIMEOUT_SECS: u64 = 30;

impl AppState {
    /// Constructs an `AppState`, validating auth and CI configuration and loading JWS keys.
    pub fn try_new(config: VecoConfig, store: StateStore, bus: EventBus) -> Result<Self> {
        config.auth.validate()?;
        config.ci.validate()?;
        config.lfs.validate()?;
        config.webhooks.validate()?;
        config.backup.validate()?;
        config.radicle.validate()?;
        let jwt = JwtEngine::from_config(config.auth.token.as_ref(), &config.state_dir)?;
        let auth = AuthService::new(store.clone());
        let external_auth = ExternalAuthAdapter::new(config.auth.clone(), store.clone());
        let repos = RepoManager::new(config.clone(), store.clone(), bus.clone());
        let radicle = RadicleEngine::new(config.clone(), store.clone());
        let metrics = metrics::MetricsRegistry::new();
        let ratelimit = ratelimit::RateLimiter::new(
            config.server.rate_limit_rpm,
            config.server.auth_max_failures_per_min,
        );
        let lfs_exchanger = if let Some(exchange_url) = config.effective_lfs_token_exchange_url()
            && let Some(subject_token) = config.load_lfs_token()?
        {
            let audience = config.effective_lfs_token_audience();
            let exchanger = oath::client::TokenExchanger::new(
                exchange_url.trim(),
                subject_token,
                audience,
                None,
            )
            .map_err(|e| VecoError::Internal(format!("initializing LFS token exchanger: {e}")))?;
            Some(Arc::new(exchanger))
        } else {
            None
        };
        Ok(Self {
            config,
            store,
            auth,
            jwt,
            external_auth,
            cli_logins: CliLoginStore::new(),
            ssh_challenges: SshChallengeStore::new(),
            repos,
            radicle,
            bus,
            metrics,
            ratelimit,
            git_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_GIT_PROCS)),
            archive_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ARCHIVES)),
            sse_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_SSE_SUBSCRIBERS)),
            revset_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_REVSETS)),
            lfs_exchanger,
            lfs_caller_cache: Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new())),
        })
    }

    /// Constructs an `AppState` from valid configuration, store, and event bus.
    pub fn new(config: VecoConfig, store: StateStore, bus: EventBus) -> Self {
        Self::try_new(config, store, bus).expect("valid veco auth configuration")
    }
}

/// Wrapper converting `VecoError` into JSON HTTP error responses.
pub struct ApiError(pub VecoError);

impl From<VecoError> for ApiError {
    fn from(value: VecoError) -> Self {
        Self(value)
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(value: serde_json::Error) -> Self {
        Self(VecoError::SerdeJson(value))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let code = self.0.code();
        let body = json!({
            "error": code,
            "message": self.0.to_string(),
            "code": code,
            "status": status.as_u16(),
        });
        (status, axum::Json(body)).into_response()
    }
}

/// Extracts the authenticated `Principal` without peer IP context (Unix socket or legacy callers).
pub fn extract_principal(
    headers: &HeaderMap,
    via_unix_socket: bool,
    state: &AppState,
) -> Result<Principal> {
    Ok(extract_auth_context(headers, via_unix_socket, None, state)?.principal)
}

/// Extracts the authenticated `Principal` with TCP peer IP context.
pub fn extract_principal_with_peer(
    headers: &HeaderMap,
    via_unix_socket: bool,
    peer_ip: Option<IpAddr>,
    state: &AppState,
) -> Result<Principal> {
    Ok(extract_auth_context(headers, via_unix_socket, peer_ip, state)?.principal)
}

/// Evaluates unified authentication precedence: strict `Authorization` -> `[auth.proxy]` -> anonymous.
pub fn extract_auth_context(
    headers: &HeaderMap,
    via_unix_socket: bool,
    peer_ip: Option<IpAddr>,
    state: &AppState,
) -> Result<AuthContext> {
    if let Some(auth_res) = parse_authorization_header(headers) {
        let scheme = auth_res
            .map_err(|()| VecoError::Unauthorized("malformed Authorization header".into()))?;
        let token = match scheme {
            AuthScheme::Bearer(tok) | AuthScheme::Token(tok) => tok.to_string(),
            AuthScheme::Basic { user, pass } => {
                let candidate = if !pass.is_empty() { pass } else { user };
                if candidate.is_empty() {
                    return Err(VecoError::Unauthorized(
                        "empty Basic auth credential".into(),
                    ));
                }
                candidate
            }
        };
        return authenticate_bearer_or_pat(token, state);
    }

    if let Some((principal, groups)) =
        state
            .external_auth
            .extract_from_headers_with_groups(headers, via_unix_socket, peer_ip)?
    {
        return Ok(AuthContext {
            principal,
            method: AuthMethod::Proxy,
            expires_at: None,
            jti: None,
            groups,
        });
    }

    Ok(AuthContext {
        principal: Principal::Anonymous,
        method: AuthMethod::Anonymous,
        expires_at: None,
        jti: None,
        groups: Vec::new(),
    })
}

fn authenticate_bearer_or_pat(token: String, state: &AppState) -> Result<AuthContext> {
    if token.starts_with("veco_") {
        let (principal, expires_at) = state.auth.authenticate_token_with_expiry(&token)?;
        return Ok(AuthContext {
            principal,
            method: AuthMethod::Pat,
            expires_at,
            jti: None,
            groups: Vec::new(),
        });
    }

    if token.split('.').count() == 3 {
        let verified = state.jwt.verify(&token)?;
        let exp = verified.claims.exp as i64;
        let jti = (!verified.claims.jti.is_empty()).then_some(verified.claims.jti.clone());
        let groups: Vec<String> = verified
            .claims
            .servworks
            .extra
            .get("groups")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        if verified.claims.sub.len() > 256
            || verified
                .claims
                .sub
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(VecoError::Unauthorized("invalid JWT subject".into()));
        }
        let seg = crate::path::Segment::parse(&verified.claims.sub)
            .map_err(|_| VecoError::Unauthorized("invalid JWT subject".into()))?;
        let username = seg.to_lower();

        if state.store.get_org(&username)?.is_some() {
            return Err(VecoError::Unauthorized(
                "JWT subject conflicts with organization namespace".into(),
            ));
        }

        let sw = verified.claims.servworks;
        let is_admin = sw.admin;

        let (token_scopes, repo_grants) = if is_admin {
            (None, None)
        } else if let Some(vc) = sw.veco {
            let scopes = if vc.scopes.is_empty() {
                None
            } else {
                let parsed: Result<Vec<TokenScope>> =
                    vc.scopes.iter().map(|s| TokenScope::parse(s)).collect();
                Some(parsed.map_err(|e| VecoError::Unauthorized(e.to_string()))?)
            };
            let repos = if vc.repos.is_empty() {
                None
            } else {
                Some(vc.repos)
            };
            (scopes, repos)
        } else {
            (None, None)
        };

        // Provision external JWT users and sync admin changes on unscoped tokens.
        if let Some(existing) = state.store.get_user(&username)? {
            if existing.external
                && token_scopes.is_none()
                && repo_grants.is_none()
                && existing.is_admin != is_admin
            {
                state.store.update_user(&username, |u| {
                    u.is_admin = is_admin;
                    Ok(())
                })?;
            }
        } else if let Err(err) = state
            .store
            .create_user(&username, None, None, is_admin, true)
            && state.store.get_user(&username)?.is_none()
        {
            return Err(VecoError::Unauthorized(format!(
                "failed to provision JWT user: {err}"
            )));
        }

        return Ok(AuthContext {
            principal: Principal::User {
                username,
                is_admin,
                token_scopes,
                repo_grants,
            },
            method: AuthMethod::Jwt,
            expires_at: Some(exp),
            jti,
            groups,
        });
    }

    let (principal, expires_at) = state.auth.authenticate_token_with_expiry(&token)?;
    Ok(AuthContext {
        principal,
        method: AuthMethod::Pat,
        expires_at,
        jti: None,
        groups: Vec::new(),
    })
}

/// Builds the complete Axum router combining `/health`, `/healthz`, `/readyz`, `/metrics`, `/api/v1/auth/*`, `/api/v1/veco/*`, `/api/v1/*`, and Smart HTTP Git fallback.
pub fn build_router(state: AppState, via_unix_socket: bool) -> Router {
    let compat_api = api_compat::router()
        .layer(middleware::from_fn(api_timeout_middleware))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024 * 1024));

    let json_api = Router::new()
        .route("/health", get(healthz_handler))
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .route("/metrics", get(metrics::metrics_handler))
        .route("/api/v1/schema", get(schema_handler))
        .merge(api_auth::router())
        .merge(api_veco::router())
        .merge(api_radicle_seed::router(state.clone()))
        .merge(api_tracker::router())
        .layer(middleware::from_fn(api_timeout_middleware))
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024));

    Router::new()
        .merge(api_veco::sse_router())
        .merge(json_api)
        .merge(compat_api)
        .fallback(smart_git_fallback)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            rate_limit_and_metrics_middleware,
        ))
        .layer(Extension(ViaUnixSocket(via_unix_socket)))
        .with_state(state)
}

async fn schema_handler(State(state): State<AppState>) -> axum::Json<serde_json::Value> {
    axum::Json(schema::build_openapi_schema(&state.config.domain))
}

async fn healthz_handler() -> Response {
    (
        StatusCode::OK,
        axum::Json(json!({
            "status": "ok",
            "service": "veco",
            "version": env!("CARGO_PKG_VERSION"),
        })),
    )
        .into_response()
}

async fn readyz_handler(State(state): State<AppState>) -> Response {
    let state_ok = state.config.state_dir.is_dir() && state.store.list_repos().is_ok();
    let repos_ok = state.config.repos_dir.is_dir();
    let ready = state_ok && repos_ok;
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        axum::Json(json!({
            "status": if ready { "ready" } else { "degraded" },
            "service": "veco",
            "version": env!("CARGO_PKG_VERSION"),
            "checks": {
                "state_store": if state_ok { "ok" } else { "error" },
                "repos_dir": if repos_ok { "ok" } else { "error" },
            },
        })),
    )
        .into_response()
}

async fn api_timeout_middleware(req: Request<Body>, next: Next) -> Response {
    let path = req.uri().path();
    if path.ends_with("/-/archive") || (path.contains("/releases/") && path.ends_with("/assets")) {
        return next.run(req).await;
    }
    let timeout_secs = if path.starts_with("/rad/") {
        60
    } else if path.starts_with("/api/v1/veco/rad/connect")
        || path.starts_with("/api/v1/veco/rad/seed")
        || path.starts_with("/api/v1/veco/rad/fetch")
        || path.ends_with("/-/rad/sync")
        || path.ends_with("/-/rad/publish")
        || path.ends_with("/import")
    {
        180
    } else {
        API_REQUEST_TIMEOUT_SECS
    };
    match tokio::time::timeout(Duration::from_secs(timeout_secs), next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            axum::Json(json!({
                "error": "timeout",
                "message": "request timed out",
                "code": "timeout",
                "status": 504,
            })),
        )
            .into_response(),
    }
}

/// Returns whether the request carries `Sec-Fetch-Site: cross-site`.
pub fn is_cross_site_request(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"))
}

/// Resolves the canonical client IP or peer key for rate limiting and per-IP quotas.
pub fn resolve_peer_key(headers: &HeaderMap, peer_ip: Option<IpAddr>, state: &AppState) -> String {
    let trusted_proxies = state
        .config
        .auth
        .proxy
        .as_ref()
        .map(|p| p.trusted_proxies.as_slice())
        .unwrap_or(&[]);
    extract_peer_key(headers, peer_ip, trusted_proxies)
}

async fn rate_limit_and_metrics_middleware(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    state.metrics.inc_http_request();
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    req.extensions_mut().insert(PeerIp(peer_ip));

    let had_auth_header = req.headers().contains_key(header::AUTHORIZATION);
    let had_proxy_secret_header = req.headers().contains_key("x-proxy-secret")
        || req.headers().contains_key("x-veco-proxy-secret");
    let has_cookie_header = req.headers().contains_key(header::COOKIE);
    let has_proxy_user_header = state.config.auth.proxy_enabled()
        && req
            .headers()
            .contains_key(state.config.auth.proxy_user_header());
    let is_auth_exchange_path = matches!(
        req.uri().path(),
        "/api/v1/auth/cli-exchange" | "/api/v1/auth/ssh/verify"
    );

    let peer_key = resolve_peer_key(req.headers(), peer_ip, &state);

    if !via_unix.0
        && let Err(retry_secs) = state.ratelimit.check_request(&peer_key)
    {
        state.metrics.inc_http_rate_limited();
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            axum::Json(json!({
                "error": "rate_limited",
                "message": "rate limit exceeded",
                "code": "rate_limited",
                "status": 429,
                "retry_after_secs": retry_secs,
            })),
        )
            .into_response();
        if let Ok(val) = HeaderValue::from_str(&retry_secs.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return resp;
    }

    let is_state_changing = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if is_state_changing
        && is_cross_site_request(req.headers())
        && !had_auth_header
        && (has_proxy_user_header || has_cookie_header)
    {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({
                "error": "forbidden",
                "message": "cross-site state-changing request rejected",
                "code": "forbidden",
                "status": 403,
            })),
        )
            .into_response();
    }

    let trace_ctx = oath::observability::TraceContext::from_headers_or_new(req.headers());
    let mut resp = next.run(req).await;
    if let Ok(tp) = HeaderValue::from_str(&trace_ctx.to_header_value()) {
        resp.headers_mut().insert("traceparent", tp);
    }
    if !via_unix.0
        && resp.status() == StatusCode::UNAUTHORIZED
        && (had_auth_header || had_proxy_secret_header || is_auth_exchange_path)
    {
        state.metrics.inc_http_auth_failure();
        state.ratelimit.record_auth_failure(&peer_key);
    }
    resp
}

fn extract_peer_key(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    trusted_proxies: &[String],
) -> String {
    let Some(peer) = peer_ip else {
        return "tcp-client".to_string();
    };
    let trusted_nets: Vec<IpNet> = trusted_proxies
        .iter()
        .filter_map(|entry| parse_ip_or_cidr(entry).ok())
        .collect();
    if headers.contains_key("x-forwarded-for") {
        return resolve_client_ip(Some(peer), headers, &trusted_nets).to_string();
    }
    let canon_peer = peer.to_canonical();
    if trusted_nets.iter().any(|net| net.contains(&canon_peer))
        && let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return real_ip
            .parse::<IpAddr>()
            .map(|ip| ip.to_canonical().to_string())
            .unwrap_or_else(|_| real_ip.to_string());
    }
    canon_peer.to_string()
}

async fn smart_git_fallback(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let query = uri.query().map(ToString::to_string);
    let headers = req.headers().clone();
    let body = req.into_body();
    smart_git::handle_smart_git(
        state, method, path, query, headers, via_unix.0, peer_ip.0, body,
    )
    .await
}

/// Serves the HTTP API and Smart HTTP Git over a TCP listener.
pub async fn serve_tcp(state: AppState, listener: tokio::net::TcpListener) -> Result<()> {
    let app = build_router(state, false);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|e| VecoError::Internal(format!("HTTP TCP server error: {e}")))
}

/// Serves the HTTP API and Smart HTTP Git over a TCP listener with graceful shutdown.
pub async fn serve_tcp_with_shutdown<F>(
    state: AppState,
    listener: tokio::net::TcpListener,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let app = build_router(state, false);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await
    .map_err(|e| VecoError::Internal(format!("HTTP TCP server error: {e}")))
}

/// Serves the HTTP JSON API over a local Unix domain socket.
#[cfg(unix)]
pub async fn serve_unix(state: AppState, socket_path: &Path) -> Result<()> {
    serve_unix_with_shutdown(state, socket_path, std::future::pending()).await
}

/// Serves the HTTP JSON API over a local Unix domain socket with graceful shutdown and socket cleanup.
#[cfg(unix)]
pub async fn serve_unix_with_shutdown<F>(
    state: AppState,
    socket_path: &Path,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }
    let listener = tokio::net::UnixListener::bind(socket_path)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660));
    }
    let app = build_router(state, true);
    let res = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| VecoError::Internal(format!("HTTP Unix server error: {e}")));
    let _ = fs::remove_file(socket_path);
    res
}
