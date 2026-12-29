//! Prometheus text exposition metrics registry (`GET /metrics`).

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};

use crate::auth::Principal;
use crate::auth::external::canonicalize_ip;
use crate::error::VecoError;
use crate::http::{
    ApiError, AppState, PeerIp, ViaUnixSocket, extract_principal_with_peer, resolve_peer_key,
};
use crate::store::MirrorSyncState;

/// In-memory atomic counters shared across HTTP, SSH, and event pipelines.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    /// Total HTTP requests served.
    pub http_requests_total: AtomicU64,
    /// Total HTTP authentication failures.
    pub http_auth_failures_total: AtomicU64,
    /// Total HTTP requests rejected with 429 Too Many Requests.
    pub http_rate_limited_total: AtomicU64,
    /// Total SSH connections accepted.
    pub ssh_connections_total: AtomicU64,
    /// Total SSH authentication failures.
    pub ssh_auth_failures_total: AtomicU64,
    /// Total Git push events observed.
    pub pushes_total: AtomicU64,
}

impl MetricsRegistry {
    /// Creates a new zeroed metrics registry.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Increments the total HTTP request counter.
    pub fn inc_http_request(&self) {
        self.http_requests_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the HTTP authentication failure counter.
    pub fn inc_http_auth_failure(&self) {
        self.http_auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the HTTP rate-limited response counter.
    pub fn inc_http_rate_limited(&self) {
        self.http_rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the SSH connection counter.
    pub fn inc_ssh_connection(&self) {
        self.ssh_connections_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the SSH auth failure counter.
    pub fn inc_ssh_auth_failure(&self) {
        self.ssh_auth_failures_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the total push event counter.
    pub fn inc_push(&self) {
        self.pushes_total.fetch_add(1, Ordering::Relaxed);
    }
}

/// Renders Prometheus text format metrics for `GET /metrics` (restricted to Unix socket, loopback peer, or admin auth).
pub async fn metrics_handler(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> Response {
    let effective_is_loopback = peer_ip.0.is_some_and(|ip| {
        if !canonicalize_ip(ip).is_loopback() {
            return false;
        }
        let key = resolve_peer_key(&headers, Some(ip), &state);
        key.parse::<IpAddr>()
            .is_ok_and(|resolved| canonicalize_ip(resolved).is_loopback())
    });

    if !via_unix.0 && !effective_is_loopback {
        match extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state) {
            Ok(p) if p.is_admin() => {}
            Ok(Principal::Anonymous) => {
                return ApiError(VecoError::Unauthorized("authentication required".into()))
                    .into_response();
            }
            Ok(_) => {
                return ApiError(VecoError::Forbidden(
                    "administrator privileges required for /metrics".into(),
                ))
                .into_response();
            }
            Err(e) => return ApiError(e).into_response(),
        }
    }

    let users = state.store.list_users().map(|v| v.len()).unwrap_or(0);
    let orgs = state.store.list_orgs().map(|v| v.len()).unwrap_or(0);
    let repos = state.store.list_repos().unwrap_or_default();
    let repo_count = repos.len();
    let diverged_mirrors = repos
        .iter()
        .flat_map(|r| r.mirrors.iter())
        .filter(|m| m.state == MirrorSyncState::Diverged)
        .count();
    let trash_count = state.store.list_trash().map(|v| v.len()).unwrap_or(0);
    let rad_online = u8::from(state.radicle.node_online());
    let rad_status = if state.config.radicle.enabled {
        let rad = state.radicle.clone();
        tokio::task::spawn_blocking(move || rad.status(None))
            .await
            .ok()
            .and_then(std::result::Result::ok)
    } else {
        None
    };
    let (
        rad_in_peers,
        rad_out_peers,
        rad_local_seeded,
        rad_ext_seeded,
        rad_storage_bytes,
        rad_routing_entries,
    ) = match rad_status {
        Some(s) => (
            s.inbound_peers,
            s.outbound_peers,
            s.seeded_repos.saturating_sub(s.external_seeded_repos),
            s.external_seeded_repos,
            s.storage_bytes,
            s.routing_entries,
        ),
        None => (0, 0, 0, 0, 0, 0),
    };

    let m = &state.metrics;
    let body = format!(
        "# HELP veco_http_requests_total Total HTTP requests served.\n\
         # TYPE veco_http_requests_total counter\n\
         veco_http_requests_total {}\n\
         # HELP veco_http_auth_failures_total Total failed HTTP authentication attempts.\n\
         # TYPE veco_http_auth_failures_total counter\n\
         veco_http_auth_failures_total {}\n\
         # HELP veco_http_rate_limited_total Total HTTP requests rejected by rate limiting.\n\
         # TYPE veco_http_rate_limited_total counter\n\
         veco_http_rate_limited_total {}\n\
         # HELP veco_ssh_connections_total Total SSH sessions handled.\n\
         # TYPE veco_ssh_connections_total counter\n\
         veco_ssh_connections_total {}\n\
         # HELP veco_ssh_auth_failures_total Total failed SSH public-key authentication attempts.\n\
         # TYPE veco_ssh_auth_failures_total counter\n\
         veco_ssh_auth_failures_total {}\n\
         # HELP veco_pushes_total Total Git push events processed.\n\
         # TYPE veco_pushes_total counter\n\
         veco_pushes_total {}\n\
         # HELP veco_users_total Registered users.\n\
         # TYPE veco_users_total gauge\n\
         veco_users_total {users}\n\
         # HELP veco_orgs_total Registered organizations.\n\
         # TYPE veco_orgs_total gauge\n\
         veco_orgs_total {orgs}\n\
         # HELP veco_repos_total Active repositories.\n\
         # TYPE veco_repos_total gauge\n\
         veco_repos_total {repo_count}\n\
         # HELP veco_trash_total Repositories currently in trash.\n\
         # TYPE veco_trash_total gauge\n\
         veco_trash_total {trash_count}\n\
         # HELP veco_mirrors_diverged_total Mirror links currently in diverged state.\n\
         # TYPE veco_mirrors_diverged_total gauge\n\
         veco_mirrors_diverged_total {diverged_mirrors}\n\
         # HELP veco_radicle_node_online Whether the local radicle-node socket is reachable (1/0).\n\
         # TYPE veco_radicle_node_online gauge\n\
         veco_radicle_node_online {rad_online}\n\
         # HELP veco_radicle_peers_connected Connected Radicle peer sessions by direction.\n\
         # TYPE veco_radicle_peers_connected gauge\n\
         veco_radicle_peers_connected{{link=\"inbound\"}} {rad_in_peers}\n\
         veco_radicle_peers_connected{{link=\"outbound\"}} {rad_out_peers}\n\
         # HELP veco_radicle_seeded_repos Radicle seeded repositories by origin.\n\
         # TYPE veco_radicle_seeded_repos gauge\n\
         veco_radicle_seeded_repos{{kind=\"local\"}} {rad_local_seeded}\n\
         veco_radicle_seeded_repos{{kind=\"external\"}} {rad_ext_seeded}\n\
         # HELP veco_radicle_storage_bytes Total disk usage of RAD_HOME/storage in bytes.\n\
         # TYPE veco_radicle_storage_bytes gauge\n\
         veco_radicle_storage_bytes {rad_storage_bytes}\n\
         # HELP veco_radicle_routing_entries Number of routing entries known to the Radicle node.\n\
         # TYPE veco_radicle_routing_entries gauge\n\
         veco_radicle_routing_entries {rad_routing_entries}\n",
        m.http_requests_total.load(Ordering::Relaxed),
        m.http_auth_failures_total.load(Ordering::Relaxed),
        m.http_rate_limited_total.load(Ordering::Relaxed),
        m.ssh_connections_total.load(Ordering::Relaxed),
        m.ssh_auth_failures_total.load(Ordering::Relaxed),
        m.pushes_total.load(Ordering::Relaxed),
    );

    let mut resp = body.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}
