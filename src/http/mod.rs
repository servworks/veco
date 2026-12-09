//! Axum HTTP and Unix-socket server hosting Smart HTTP Git, `/api/v1/veco/*`, and `/api/v1/*` compat shim.

pub mod api_compat;
pub mod api_veco;
pub mod smart_git;

use std::fs;
use std::path::Path;

use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde_json::json;

use crate::auth::external::parse_forwarded_groups;
use crate::auth::{AuthService, ExternalAuthAdapter, ExternalLoginHeaders, Principal};
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::EventBus;
use crate::git::RepoManager;
use crate::radicle::RadicleEngine;
use crate::store::StateStore;

/// Marker extension distinguishing trusted local Unix-socket requests from TCP requests.
#[derive(Debug, Clone, Copy)]
pub struct ViaUnixSocket(pub bool);

/// Shared application state injected into all Axum handlers.
#[derive(Clone)]
pub struct AppState {
    /// Loaded veco configuration.
    pub config: VecoConfig,
    /// Persistent state store.
    pub store: StateStore,
    /// Local authentication service.
    pub auth: AuthService,
    /// Optional external OIDC/Kanidm login adapter.
    pub external_auth: ExternalAuthAdapter,
    /// Bare repository and folder manager.
    pub repos: RepoManager,
    /// Native Radicle COB and P2P sync engine.
    pub radicle: RadicleEngine,
    /// In-process event bus.
    pub bus: EventBus,
}

impl AppState {
    /// Constructs an `AppState` from configuration, store, and event bus.
    pub fn new(config: VecoConfig, store: StateStore, bus: EventBus) -> Self {
        let auth = AuthService::new(store.clone());
        let external_auth = ExternalAuthAdapter::new(config.auth.clone(), store.clone());
        let repos = RepoManager::new(config.clone(), store.clone(), bus.clone());
        let radicle = RadicleEngine::new(config.clone(), store.clone());
        Self {
            config,
            store,
            auth,
            external_auth,
            repos,
            radicle,
            bus,
        }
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
        let body = json!({
            "error": self.0.to_string(),
            "code": self.0.code(),
            "status": status.as_u16(),
        });
        (status, axum::Json(body)).into_response()
    }
}

/// Extracts the authenticated `Principal` from `Authorization` (Bearer/token/Basic) or external OIDC proxy headers.
pub fn extract_principal(
    headers: &HeaderMap,
    via_unix_socket: bool,
    state: &AppState,
) -> Result<Principal> {
    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = auth_val.trim();
        if let Some(tok) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
            .or_else(|| trimmed.strip_prefix("token "))
            .or_else(|| trimmed.strip_prefix("Token "))
        {
            return state.auth.authenticate_token(tok);
        }
        if let Some(b64) = trimmed
            .strip_prefix("Basic ")
            .or_else(|| trimmed.strip_prefix("basic "))
        {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| VecoError::Unauthorized("invalid Basic auth header".into()))?;
            let creds = String::from_utf8(decoded)
                .map_err(|_| VecoError::Unauthorized("non-UTF8 Basic auth".into()))?;
            let (user_part, pass_part) = creds.split_once(':').unwrap_or((&creds, ""));
            // Support either `username:PAT` or `PAT:` (token in username slot).
            let token_candidate = if !pass_part.is_empty() {
                pass_part
            } else {
                user_part
            };
            return state.auth.authenticate_token(token_candidate);
        }
    }

    if state.config.auth.external_login
        && let Some(fwd_user) = headers
            .get("x-forwarded-preferred-username")
            .and_then(|v| v.to_str().ok())
    {
        let groups = headers
            .get("x-forwarded-groups")
            .and_then(|v| v.to_str().ok())
            .map(parse_forwarded_groups)
            .unwrap_or_default();
        let email = headers
            .get("x-forwarded-email")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let display_name = headers
            .get("x-forwarded-user")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let proxy_secret = headers
            .get("x-veco-proxy-secret")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        return state.external_auth.authenticate(&ExternalLoginHeaders {
            username: fwd_user.to_string(),
            email,
            display_name,
            groups,
            proxy_secret,
            via_unix_socket,
        });
    }

    Ok(Principal::Anonymous)
}

/// Builds the complete Axum router combining `/api/v1/veco/*`, `/api/v1/*`, and Smart HTTP Git fallback.
pub fn build_router(state: AppState, via_unix_socket: bool) -> Router {
    let json_api = Router::new()
        .merge(api_veco::router())
        .merge(api_compat::router())
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024));

    Router::new()
        .merge(json_api)
        .fallback(smart_git_fallback)
        .layer(Extension(ViaUnixSocket(via_unix_socket)))
        .with_state(state)
}

async fn smart_git_fallback(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_string();
    let query = uri.query().map(ToString::to_string);
    let headers = req.headers().clone();
    let body = req.into_body();
    smart_git::handle_smart_git(state, method, path, query, headers, via_unix.0, body).await
}

/// Serves the HTTP API and Smart HTTP Git over a TCP listener.
pub async fn serve_tcp(state: AppState, listener: tokio::net::TcpListener) -> Result<()> {
    let app = build_router(state, false);
    axum::serve(listener, app)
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
    axum::serve(listener, app)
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
