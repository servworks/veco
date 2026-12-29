//! Public `radicle-httpd`-compatible HTTP seed JSON API, sandboxed raw file access, and archive streaming.

use std::collections::BTreeSet;
use std::str::FromStr;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use radicle::cob::issue::Issues;
use radicle::cob::patch::Patches;
use radicle::cob::store::access::ReadOnly;
use radicle::identity::doc::GetPayload as _;
use radicle::identity::{Did, RepoId};
use radicle::node::NodeId;
use radicle::storage::{ReadRepository as _, ReadStorage as _, WriteRepository as _};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::Principal;
use crate::error::{Result, VecoError};
use crate::git::archive::{ArchiveFormat, build_archive_bytes, validate_archive_ref};
use crate::git::read::{diff_revs, list_commits, list_tree, read_blob};
use crate::http::{ApiError, AppState, PeerIp, ViaUnixSocket, extract_principal_with_peer};
use crate::radicle::node::ensure_profile;

/// Builds the `radicle-httpd`-compatible public seed router with CORS support.
pub fn router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/api/v1/radicle", get(seed_root))
        .route("/api/v1/node", get(seed_node))
        .route("/api/v1/stats", get(seed_stats))
        .route("/api/v1/nodes/{nid}", get(seed_peer_node))
        .route("/api/v1/nodes/{nid}/inventory", get(seed_peer_inventory))
        .route("/api/v1/delegates/{did}/repos", get(seed_delegate_repos))
        .route("/api/v1/projects", get(seed_list_repos))
        .route("/api/v1/projects/{rid}", get(seed_get_repo))
        .route("/api/v1/radicle/repos", get(seed_list_repos))
        .route("/api/v1/radicle/repos/{rid}", get(seed_get_repo))
        .route(
            "/api/v1/radicle/repos/{rid}/readme",
            get(seed_repo_readme_head),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/readme/{sha}",
            get(seed_repo_readme),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/tree/{sha}",
            get(seed_repo_tree_root),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/tree/{sha}/{*path}",
            get(seed_repo_tree),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/blob/{sha}/{*path}",
            get(seed_repo_blob),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/commits",
            get(seed_repo_commits),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/commits/{sha}",
            get(seed_repo_commit_detail),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/diff/{base}/{head}",
            get(seed_repo_diff),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/remotes",
            get(seed_repo_remotes),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/remotes/{did}",
            get(seed_repo_remote_one),
        )
        .route("/api/v1/radicle/repos/{rid}/issues", get(seed_repo_issues))
        .route(
            "/api/v1/radicle/repos/{rid}/issues/{id}",
            get(seed_repo_issue_one),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/patches",
            get(seed_repo_patches),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/patches/{id}",
            get(seed_repo_patch_one),
        )
        .route(
            "/api/v1/radicle/repos/{rid}/activity",
            get(seed_repo_activity),
        )
        .route("/raw/{rid}/head/{*path}", get(seed_raw_head))
        .route("/raw/{rid}/{sha}/{*path}", get(seed_raw_sha))
        .route("/rad/{rid}/archive/{*ref_spec}", get(seed_archive))
        .layer(middleware::from_fn_with_state(
            state,
            radicle_cors_middleware,
        ))
}

async fn radicle_cors_middleware(
    State(state): State<AppState>,
    req: axum::extract::Request<Body>,
    next: Next,
) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let allow_origin = resolve_cors_origin(
        origin.as_deref(),
        &state.config.radicle.web.cors_allow_origins,
    );

    if req.method() == Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        apply_cors_headers(resp.headers_mut(), allow_origin.as_deref());
        return resp;
    }

    let mut resp = next.run(req).await;
    apply_cors_headers(resp.headers_mut(), allow_origin.as_deref());
    resp
}

fn resolve_cors_origin(origin: Option<&str>, allowed: &[String]) -> Option<String> {
    if allowed.iter().any(|a| a.trim() == "*") {
        return Some("*".to_string());
    }
    let req_origin = origin?;
    allowed
        .iter()
        .find(|a| a.trim().eq_ignore_ascii_case(req_origin))
        .cloned()
}

fn apply_cors_headers(headers: &mut HeaderMap, allow_origin: Option<&str>) {
    if let Some(val) = allow_origin
        && let Ok(hv) = HeaderValue::from_str(val)
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, HEAD, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type"),
        );
    }
}

fn ensure_seed_web_enabled(
    state: &AppState,
    headers: &HeaderMap,
    via_unix: bool,
    peer_ip: Option<std::net::IpAddr>,
) -> Result<Principal> {
    if !state.config.radicle.enabled || !state.config.radicle.web.enabled {
        return Err(VecoError::NotFound(
            "radicle HTTP seed API is disabled".into(),
        ));
    }
    let caller = extract_principal_with_peer(headers, via_unix, peer_ip, state)?;
    if matches!(caller, Principal::Anonymous) && !state.config.radicle.web.public_read {
        return Err(VecoError::Unauthorized("authentication required".into()));
    }
    Ok(caller)
}

fn parse_rid(raw: &str) -> Result<RepoId> {
    let stripped = raw.trim().strip_suffix(".git").unwrap_or(raw.trim());
    RepoId::from_str(stripped)
        .map_err(|e| VecoError::InvalidInput(format!("invalid Radicle RID '{raw}': {e}")))
}

fn open_authorized_storage_repo(
    cfg: &crate::config::VecoConfig,
    rid: RepoId,
    is_admin: bool,
) -> Result<(
    radicle::Profile,
    radicle::storage::git::Repository,
    std::path::PathBuf,
)> {
    let profile = ensure_profile(cfg)?;
    let path = profile.storage.path_of(&rid);
    if !path.exists() {
        return Err(VecoError::NotFound(format!(
            "radicle repository not found: {rid}"
        )));
    }
    let stored = profile
        .storage
        .repository(rid)
        .map_err(|e| VecoError::NotFound(format!("radicle repository not found: {e}")))?;
    let doc = stored
        .identity_doc()
        .map_err(|e| VecoError::Radicle(format!("failed to load identity doc: {e}")))?;
    if !doc.is_public() && !is_admin {
        return Err(VecoError::Forbidden("private radicle repository".into()));
    }
    Ok((profile, stored, path))
}

fn build_seed_repo_json(
    profile: &radicle::Profile,
    stored: &radicle::storage::git::Repository,
    routing_seeding_count: usize,
) -> Result<Value> {
    let doc = stored
        .identity_doc()
        .map_err(|e| VecoError::Radicle(format!("failed to load identity doc: {e}")))?;
    let proj = doc.project().and_then(std::result::Result::ok);
    let head = stored.canonical_head().ok().map(|(_, oid)| oid.to_string());
    let delegates: Vec<String> = doc.delegates().iter().map(ToString::to_string).collect();
    let visibility = if doc.is_public() {
        json!({ "type": "public" })
    } else {
        json!({ "type": "private" })
    };
    let issues_open = count_native_issues(stored);
    let patches_open = count_native_patches(stored);
    let project_payload = proj.as_ref().map(|p| {
        json!({
            "name": p.name().to_string(),
            "description": p.description().to_string(),
            "defaultBranch": p.default_branch().to_string(),
        })
    });
    let remotes_count = stored.remote_ids().map(Iterator::count).unwrap_or(0);
    let _ = profile;
    Ok(json!({
        "rid": stored.id.to_string(),
        "payloads": {
            "xyz.radicle.project": project_payload,
        },
        "delegates": delegates,
        "threshold": doc.threshold(),
        "visibility": visibility,
        "head": head,
        "seeding": routing_seeding_count.max(1),
        "remotes": remotes_count,
        "issues": { "open": issues_open },
        "patches": { "open": patches_open },
    }))
}

fn count_native_issues(stored: &radicle::storage::git::Repository) -> usize {
    let Ok(issues) = Issues::open(stored, ReadOnly) else {
        return 0;
    };
    let Ok(all) = issues.all() else {
        return 0;
    };
    all.flatten()
        .filter(|(_, issue)| matches!(issue.state(), radicle::cob::issue::State::Open))
        .count()
}

fn count_native_patches(stored: &radicle::storage::git::Repository) -> usize {
    let Ok(patches) = Patches::open(stored, ReadOnly) else {
        return 0;
    };
    let Ok(all) = patches.all() else {
        return 0;
    };
    all.flatten().filter(|(_, patch)| patch.is_open()).count()
}

async fn seed_root(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let nid = tokio::task::spawn_blocking(move || rad.nid())
        .await
        .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(json!({
        "message": "Welcome to veco radicle-httpd API",
        "service": "radicle-httpd",
        "version": env!("CARGO_PKG_VERSION"),
        "nid": nid,
        "path": "/api/v1",
        "links": [
            { "href": "/api/v1/node", "rel": "node", "type": "GET" },
            { "href": "/api/v1/stats", "rel": "stats", "type": "GET" },
            { "href": "/api/v1/radicle/repos", "rel": "repos", "type": "GET" },
            { "href": "/api/v1/projects", "rel": "projects", "type": "GET" },
        ]
    })))
}

async fn seed_node(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let cfg = state.config.clone();
    let status = tokio::task::spawn_blocking(move || rad.status(None))
        .await
        .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    let alias = cfg
        .radicle
        .alias
        .clone()
        .unwrap_or_else(|| cfg.domain.clone());
    Ok(Json(json!({
        "id": status.nid,
        "alias": alias,
        "version": env!("CARGO_PKG_VERSION"),
        "state": if status.node_online { "running" } else { "stopped" },
        "config": {
            "alias": alias,
            "externalAddresses": status.external_addresses,
            "network": "main",
            "relay": status.relay,
            "seedingPolicy": {
                "default": status.seeding_policy,
                "scope": status.seeding_scope,
            },
            "web": {
                "pinned": { "repositories": cfg.radicle.web.pinned_repos },
                "description": cfg.radicle.web.description,
                "bannerUrl": cfg.radicle.web.banner_url,
                "avatarUrl": cfg.radicle.web.avatar_url,
            }
        }
    })))
}

async fn seed_stats(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rad = state.radicle.clone();
    let repos = tokio::task::spawn_blocking(move || rad.list_seeded_repos())
        .await
        .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    let count = repos
        .iter()
        .filter(|r| r.in_storage && (is_admin || r.visibility != "private"))
        .count();
    Ok(Json(json!({
        "repos": { "total": count }
    })))
}

async fn seed_peer_node(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(nid_raw): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let info = tokio::task::spawn_blocking(move || rad.peer_node_info(&nid_raw))
        .await
        .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(info))
}

async fn seed_peer_inventory(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(nid_raw): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let inv = tokio::task::spawn_blocking(move || rad.peer_inventory(&nid_raw))
        .await
        .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(json!(inv)))
}

#[derive(Deserialize, Default)]
struct RepoListQuery {
    #[serde(default)]
    show: Option<String>,
    #[serde(default)]
    page: Option<usize>,
    #[serde(default, rename = "perPage")]
    per_page: Option<usize>,
    #[serde(default)]
    delegate: Option<String>,
}

async fn seed_list_repos(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<RepoListQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let cfg = state.config.clone();
    let rad = state.radicle.clone();
    let items = tokio::task::spawn_blocking(move || -> Result<Vec<Value>> {
        let profile = ensure_profile(&cfg)?;
        let pinned_set: BTreeSet<String> = cfg
            .radicle
            .web
            .pinned_repos
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let show_pinned = q.show.as_deref() == Some("pinned");
        let delegate_filter = q
            .delegate
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let mut list = Vec::new();
        for info in profile.storage.repositories().unwrap_or_default() {
            if !info.doc.is_public() && !is_admin {
                continue;
            }
            let rid_str = info.rid.to_string();
            if show_pinned && !pinned_set.contains(&rid_str) {
                continue;
            }
            if let Some(ref did_f) = delegate_filter {
                let norm = did_f.strip_prefix("did:key:").unwrap_or(did_f);
                let has_del = info.doc.delegates().iter().any(|d| {
                    let s = d.to_string();
                    s == *did_f || s.strip_prefix("did:key:") == Some(norm)
                });
                if !has_del {
                    continue;
                }
            }
            if let Ok(stored) = profile.storage.repository(info.rid) {
                let count = rad.routing_seed_count(info.rid);
                if let Ok(val) = build_seed_repo_json(&profile, &stored, count) {
                    list.push(val);
                }
            }
        }
        let page = q.page.unwrap_or(0);
        let per_page = q.per_page.unwrap_or(50).clamp(1, 200);
        let start = page.saturating_mul(per_page);
        let paged = list.into_iter().skip(start).take(per_page).collect();
        Ok(paged)
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(Value::Array(items)))
}

async fn seed_delegate_repos(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(did): Path<String>,
    Query(mut q): Query<RepoListQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    q.delegate = Some(did);
    seed_list_repos(
        State(state),
        Extension(via_unix),
        Extension(peer_ip),
        headers,
        Query(q),
    )
    .await
}

async fn seed_get_repo(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid_raw): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let rad = state.radicle.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (profile, stored, _) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let count = rad.routing_seed_count(rid);
        build_seed_repo_json(&profile, &stored, count)
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

fn resolve_storage_rev(
    stored: &radicle::storage::git::Repository,
    sha_or_ref: Option<&str>,
) -> Result<String> {
    if let Some(raw) = sha_or_ref
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "head" && *s != "HEAD")
    {
        return Ok(raw.to_string());
    }
    if let Ok((_, oid)) = stored.canonical_head() {
        return Ok(oid.to_string());
    }
    if let Ok(doc) = stored.identity_doc()
        && let Some(Ok(proj)) = doc.project()
    {
        let branch = proj.default_branch().to_string();
        for delegate in doc.delegates().iter() {
            let nid = delegate.as_key().to_string();
            let full = format!("refs/namespaces/{nid}/refs/heads/{branch}");
            if stored.raw().find_reference(&full).is_ok() {
                return Ok(full);
            }
        }
    }
    Err(VecoError::NotFound(
        "repository has no resolvable HEAD".into(),
    ))
}

async fn seed_repo_readme_head(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid_raw): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    seed_repo_readme(
        State(state),
        Extension(via_unix),
        Extension(peer_ip),
        headers,
        Path((rid_raw, "head".to_string())),
    )
    .await
}

async fn seed_repo_readme(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, sha)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, stored, path) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let rev = resolve_storage_rev(&stored, Some(&sha))?;
        let entries = list_tree(&path, Some(&rev), None)?;
        let readme = entries.into_iter().find(|e| {
            let lower = e.name.to_ascii_lowercase();
            lower == "readme.md"
                || lower == "readme"
                || lower == "readme.txt"
                || lower == "readme.rst"
        });
        let Some(entry) = readme else {
            return Err(VecoError::NotFound("README not found".into()));
        };
        let blob = read_blob(&path, Some(&rev), &entry.path)?;
        Ok(json!({
            "path": entry.path,
            "oid": blob.oid,
            "content": blob.text.unwrap_or_default(),
        }))
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_tree_root(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, sha)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    seed_repo_tree(
        State(state),
        Extension(via_unix),
        Extension(peer_ip),
        headers,
        Path((rid_raw, sha, String::new())),
    )
    .await
}

async fn seed_repo_tree(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, sha, subpath)): Path<(String, String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, stored, path) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let rev = resolve_storage_rev(&stored, Some(&sha))?;
        let sub = subpath.trim_matches('/');
        let entries = list_tree(&path, Some(&rev), (!sub.is_empty()).then_some(sub))?;
        Ok(json!({
            "path": sub,
            "rev": rev,
            "entries": entries,
        }))
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_blob(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, sha, subpath)): Path<(String, String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, stored, path) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let rev = resolve_storage_rev(&stored, Some(&sha))?;
        let blob = read_blob(&path, Some(&rev), subpath.trim_matches('/'))?;
        Ok(serde_json::to_value(blob)?)
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

#[derive(Deserialize, Default)]
struct CommitsQuery {
    #[serde(default)]
    parent: Option<String>,
    #[serde(default)]
    rev: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default, rename = "perPage")]
    per_page: Option<usize>,
}

async fn seed_repo_commits(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid_raw): Path<String>,
    Query(q): Query<CommitsQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, stored, path) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let target = q.parent.as_deref().or(q.rev.as_deref());
        let rev = resolve_storage_rev(&stored, target)?;
        let limit = q.limit.or(q.per_page).unwrap_or(50).clamp(1, 200);
        let commits = list_commits(&path, Some(&rev), limit, 0, None)?;
        Ok(serde_json::to_value(commits)?)
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_commit_detail(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, sha)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, _, path) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let detail = crate::git::read::get_commit_detail(&path, &sha)?;
        Ok(serde_json::to_value(detail)?)
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_diff(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, base, head)): Path<(String, String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, _, path) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let diff = diff_revs(&path, &base, &head)?;
        Ok(serde_json::to_value(diff)?)
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_remotes(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid_raw): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (profile, stored, _) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let doc = stored
            .identity_doc()
            .map_err(|e| VecoError::Radicle(format!("identity doc error: {e}")))?;
        let delegate_nids: BTreeSet<String> = doc
            .delegates()
            .iter()
            .map(|d| d.as_key().to_string())
            .collect();
        let mut out = Vec::new();
        if let Ok(remotes) = stored.remotes() {
            for (nid, remote) in remotes.flatten() {
                let nid_str = nid.to_string();
                let heads: serde_json::Map<String, Value> = remote
                    .refs
                    .iter()
                    .filter_map(|(r, oid)| {
                        r.as_str()
                            .strip_prefix("refs/heads/")
                            .map(|b| (b.to_string(), Value::String(oid.to_string())))
                    })
                    .collect();
                let aliases = profile.aliases();
                let alias = radicle::node::AliasStore::alias(&aliases, &nid).map(|a| a.to_string());
                out.push(json!({
                    "id": nid_str,
                    "did": Did::from(nid).to_string(),
                    "alias": alias,
                    "delegate": delegate_nids.contains(&nid_str),
                    "heads": heads,
                }));
            }
        }
        Ok(Value::Array(out))
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_remote_one(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, did_raw)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let Json(Value::Array(all)) = seed_repo_remotes(
        State(state),
        Extension(via_unix),
        Extension(peer_ip),
        headers,
        Path(rid_raw),
    )
    .await?
    else {
        return Err(VecoError::NotFound("remote not found".into()).into());
    };
    let needle = did_raw
        .trim()
        .strip_prefix("did:key:")
        .unwrap_or(did_raw.trim());
    let found = all
        .into_iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(needle))
        .ok_or_else(|| VecoError::NotFound(format!("remote not found: {did_raw}")))?;
    Ok(Json(found))
}

fn serialize_native_issue(
    id: &radicle::cob::ObjectId,
    issue: &radicle::cob::issue::Issue,
) -> Value {
    let comments: Vec<Value> = issue
        .comments()
        .map(|(cid, c)| {
            json!({
                "id": cid.to_string(),
                "author": Did::from(c.author()).to_string(),
                "body": c.body(),
                "timestamp": c.timestamp().as_secs(),
                "replyTo": c.reply_to().map(|r| r.to_string()),
            })
        })
        .collect();
    let labels: Vec<String> = issue.labels().map(ToString::to_string).collect();
    let assignees: Vec<String> = issue.assignees().map(ToString::to_string).collect();
    json!({
        "id": id.to_string(),
        "title": issue.title(),
        "description": issue.description(),
        "author": issue.author().id().to_string(),
        "state": issue.state().to_string(),
        "labels": labels,
        "assignees": assignees,
        "timestamp": issue.timestamp().as_secs(),
        "discussion": comments,
    })
}

fn serialize_native_patch(
    id: &radicle::cob::ObjectId,
    patch: &radicle::cob::patch::Patch,
) -> Value {
    let revisions: Vec<Value> = patch
        .revisions()
        .map(|(rev_id, rev)| {
            let reviews: Vec<Value> = rev
                .reviews()
                .map(|(author, r)| {
                    json!({
                        "author": author.to_string(),
                        "verdict": r.verdict().map(|v| v.to_string()),
                        "summary": r.summary(),
                        "timestamp": r.timestamp().as_secs(),
                    })
                })
                .collect();
            json!({
                "id": rev_id.to_string(),
                "author": rev.author().id().to_string(),
                "description": rev.description(),
                "base": rev.base().to_string(),
                "oid": rev.head().to_string(),
                "timestamp": rev.timestamp().as_secs(),
                "reviews": reviews,
            })
        })
        .collect();
    let merges: Vec<Value> = patch
        .merges()
        .map(|(nid, m)| {
            json!({
                "author": Did::from(*nid).to_string(),
                "revision": m.revision.to_string(),
                "commit": m.commit.to_string(),
                "timestamp": m.timestamp.as_secs(),
            })
        })
        .collect();
    let labels: Vec<String> = patch.labels().map(ToString::to_string).collect();
    json!({
        "id": id.to_string(),
        "title": patch.title(),
        "description": patch.description(),
        "author": patch.author().id().to_string(),
        "state": patch.state().to_string(),
        "target": format!("{:?}", patch.target()),
        "labels": labels,
        "revisions": revisions,
        "merges": merges,
    })
}

async fn seed_repo_issues(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid_raw): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, stored, _) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let mut out = Vec::new();
        if let Ok(issues) = Issues::open(&stored, ReadOnly)
            && let Ok(all) = issues.all()
        {
            for (id, issue) in all.flatten() {
                out.push(serialize_native_issue(&id, &issue));
            }
        }
        Ok(Value::Array(out))
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_issue_one(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, id_raw)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, stored, _) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let oid = radicle::cob::ObjectId::from_str(id_raw.trim())
            .map_err(|e| VecoError::InvalidInput(format!("invalid issue OID: {e}")))?;
        let issues = Issues::open(&stored, ReadOnly)
            .map_err(|e| VecoError::Radicle(format!("failed to open issues: {e}")))?;
        let issue = issues
            .get(&oid)
            .map_err(|e| VecoError::Radicle(format!("failed to read issue: {e}")))?
            .ok_or_else(|| VecoError::NotFound(format!("issue not found: {id_raw}")))?;
        Ok(serialize_native_issue(&oid, &issue))
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_patches(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid_raw): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, stored, _) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let mut out = Vec::new();
        if let Ok(patches) = Patches::open(&stored, ReadOnly)
            && let Ok(all) = patches.all()
        {
            for (id, patch) in all.flatten() {
                out.push(serialize_native_patch(&id, &patch));
            }
        }
        Ok(Value::Array(out))
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_patch_one(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, id_raw)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, stored, _) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let oid = radicle::cob::ObjectId::from_str(id_raw.trim())
            .map_err(|e| VecoError::InvalidInput(format!("invalid patch OID: {e}")))?;
        let patches = Patches::open(&stored, ReadOnly)
            .map_err(|e| VecoError::Radicle(format!("failed to open patches: {e}")))?;
        let patch = patches
            .get(&oid)
            .map_err(|e| VecoError::Radicle(format!("failed to read patch: {e}")))?
            .ok_or_else(|| VecoError::NotFound(format!("patch not found: {id_raw}")))?;
        Ok(serialize_native_patch(&oid, &patch))
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_repo_activity(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid_raw): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rid = parse_rid(&rid_raw)?;
    let cfg = state.config.clone();
    let val = tokio::task::spawn_blocking(move || -> Result<Value> {
        let (_, stored, path) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let rev = resolve_storage_rev(&stored, None)?;
        let commits = list_commits(&path, Some(&rev), 200, 0, None)?;
        let timestamps: Vec<i64> = commits.iter().map(|c| c.committed_at.timestamp()).collect();
        Ok(json!({ "activity": timestamps }))
    })
    .await
    .map_err(|e| VecoError::Internal(format!("join error: {e}")))??;
    Ok(Json(val))
}

async fn seed_raw_head(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, subpath)): Path<(String, String)>,
) -> Response {
    seed_raw_sha(
        State(state),
        Extension(via_unix),
        Extension(peer_ip),
        headers,
        Path((rid_raw, "head".to_string(), subpath)),
    )
    .await
}

async fn seed_raw_sha(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, sha, subpath)): Path<(String, String, String)>,
) -> Response {
    let caller = match ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0) {
        Ok(p) => p,
        Err(e) => return ApiError(e).into_response(),
    };
    let is_admin = caller.is_admin();
    let rid = match parse_rid(&rid_raw) {
        Ok(r) => r,
        Err(e) => return ApiError(e).into_response(),
    };
    let cfg = state.config.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, String)> {
        let (_, stored, path) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let rev = resolve_storage_rev(&stored, Some(&sha))?;
        let clean = subpath.trim_matches('/');
        let blob = read_blob(&path, Some(&rev), clean)?;
        let bytes = if let Some(text) = blob.text {
            text.into_bytes()
        } else {
            // Read raw bytes via git cat-file for binary assets.
            let out = std::process::Command::new("git")
                .arg("--git-dir")
                .arg(&path)
                .args(["cat-file", "blob", &blob.oid])
                .output()?;
            if !out.status.success() {
                return Err(VecoError::NotFound("blob not found".into()));
            }
            out.stdout
        };
        Ok((bytes, clean.to_string()))
    })
    .await;

    let (bytes, clean_path) = match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return ApiError(e).into_response(),
        Err(e) => return ApiError(VecoError::Internal(e.to_string())).into_response(),
    };

    let ctype = guess_content_type(&clean_path);
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("sandbox"),
    );
    resp.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    resp
}

async fn seed_archive(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((rid_raw, ref_spec)): Path<(String, String)>,
) -> Response {
    let caller = match ensure_seed_web_enabled(&state, &headers, via_unix.0, peer_ip.0) {
        Ok(p) => p,
        Err(e) => return ApiError(e).into_response(),
    };
    let is_admin = caller.is_admin();
    let rid = match parse_rid(&rid_raw) {
        Ok(r) => r,
        Err(e) => return ApiError(e).into_response(),
    };
    let (rev_raw, fmt, ext) = if let Some(s) = ref_spec.strip_suffix(".tar.gz") {
        (s.to_string(), ArchiveFormat::TarGz, "tar.gz")
    } else if let Some(s) = ref_spec.strip_suffix(".zip") {
        (s.to_string(), ArchiveFormat::Zip, "zip")
    } else {
        (ref_spec.clone(), ArchiveFormat::TarGz, "tar.gz")
    };
    let cfg = state.config.clone();
    let rid_label = rid.canonical();
    let rid_label_bg = rid_label.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let (_, stored, path) = open_authorized_storage_repo(&cfg, rid, is_admin)?;
        let rev = resolve_storage_rev(&stored, Some(&rev_raw))?;
        validate_archive_ref(&path, Some(&rev))?;
        let prefix = format!("{rid_label_bg}/");
        build_archive_bytes(&path, Some(&rev), &prefix, fmt)
    })
    .await;

    let bytes = match res {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => return ApiError(e).into_response(),
        Err(e) => return ApiError(VecoError::Internal(e.to_string())).into_response(),
    };

    let ctype = if ext == "zip" {
        "application/zip"
    } else {
        "application/gzip"
    };
    let mut resp = Response::new(Body::from(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    resp.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{rid_label}.{ext}\""))
            .unwrap_or_else(|_| HeaderValue::from_static("attachment")),
    );
    resp
}

fn guess_content_type(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".svg") {
        "image/svg+xml"
    } else if lower.ends_with(".json") {
        "application/json"
    } else if lower.ends_with(".md") || lower.ends_with(".txt") {
        "text/plain; charset=utf-8"
    } else {
        "application/octet-stream"
    }
}

/// Ensures `NodeId` stays imported for callers parsing peer IDs.
#[allow(dead_code)]
pub(crate) fn parse_peer_nid(raw: &str) -> Result<NodeId> {
    let stripped = raw.trim().strip_prefix("did:key:").unwrap_or(raw.trim());
    NodeId::from_str(stripped)
        .map_err(|e| VecoError::InvalidInput(format!("invalid NodeId '{raw}': {e}")))
}
