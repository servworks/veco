//! Workspace, social, intelligence, ecosystem integration, and DX HTTP routes under `/api/v1/veco/*`.

use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::acl::{AclEngine, Policy};
use crate::auth::Principal;
use crate::error::{Result, VecoError};
use crate::git::read::{open_gix, resolve_commit_oid};
use crate::http::api_veco::{authorize, require_self_or_admin, sanitize_repo_record};
use crate::http::{ApiError, AppState, PeerIp, ViaUnixSocket, extract_principal_with_peer};
use crate::integrations::{CastIntegration, GateIntegration};
use crate::intel::SymbolSearchOptions;
use crate::path::{NamespacePath, RepoPath};
use crate::social::{
    CreateCollectionReq, FollowKind, SocialEngine, UpdateCollectionReq, UpdateProfileReq,
};
use crate::store::TokenScope;
use crate::workspace::activity::{ActivityIndexStore, ActivityKind, ResolvedPin, WorkspaceEngine};
use crate::workspace::dx::{
    BulkActionKind, build_palette_index, compare_multi_repos, execute_bulk_action, open_permalink,
};
use crate::workspace::personal::{PersonalStateStore, PinnedItem, RecentWorkItem};
use crate::workspace::snippets::{SnippetFile, SnippetStore, SnippetVisibility};

const COMPUTE_TIMEOUT_SECS: u64 = 20;

/// Builds the `/api/v1/veco/*` router covering workspace, social, intel, Cast, snippets, and DX endpoints.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/veco/dashboard", get(get_dashboard))
        .route("/api/v1/veco/feed", get(get_feed))
        .route("/api/v1/veco/inbox", get(get_inbox))
        .route("/api/v1/veco/inbox/read", post(mark_inbox_read))
        .route("/api/v1/veco/review-queue", get(get_review_queue))
        .route(
            "/api/v1/veco/workspace/reconcile",
            post(reconcile_workspace),
        )
        .route("/api/v1/veco/workspace/pins", get(list_pins).post(add_pin))
        .route("/api/v1/veco/workspace/pins/{target}", delete(remove_pin))
        .route(
            "/api/v1/veco/workspace/saved-searches",
            get(list_saved_searches).post(add_saved_search),
        )
        .route(
            "/api/v1/veco/workspace/saved-searches/{id}",
            delete(remove_saved_search),
        )
        .route("/api/v1/veco/workspace/recent", post(touch_recent))
        .route(
            "/api/v1/veco/workspace/notes",
            get(list_notes).post(upsert_note),
        )
        .route("/api/v1/veco/workspace/notes/{id}", delete(delete_note))
        .route(
            "/api/v1/veco/workspace/bookmarks",
            get(list_bookmarks).post(add_bookmark),
        )
        .route(
            "/api/v1/veco/workspace/bookmarks/{id}",
            delete(delete_bookmark),
        )
        .route(
            "/api/v1/veco/users/{username}/profile",
            get(get_user_profile).patch(patch_user_profile),
        )
        .route(
            "/api/v1/veco/users/{username}/gate-link",
            post(link_user_gate_profile),
        )
        .route(
            "/api/v1/veco/users/{username}/follows",
            get(list_user_follows),
        )
        .route(
            "/api/v1/veco/follow/{kind}/{target}",
            post(follow_target).delete(unfollow_target),
        )
        .route(
            "/api/v1/veco/collections",
            get(list_collections).post(create_collection),
        )
        .route(
            "/api/v1/veco/collections/{id}",
            get(get_collection)
                .patch(update_collection)
                .delete(delete_collection),
        )
        .route(
            "/api/v1/veco/collections/{id}/repos",
            post(add_collection_repo).delete(remove_collection_repo),
        )
        .route("/api/v1/veco/discover/trending", get(discover_trending))
        .route(
            "/api/v1/veco/endorsements",
            get(list_endorsements).post(create_endorsement),
        )
        .route("/api/v1/veco/endorsements/{id}", delete(revoke_endorsement))
        .route("/api/v1/veco/intel/deps", get(intel_deps))
        .route("/api/v1/veco/intel/symbols", get(intel_symbols))
        .route("/api/v1/veco/cast/jobs/{id}/log", get(cast_job_log))
        .route(
            "/api/v1/veco/cast/runs/{id}/rebuild",
            post(cast_run_rebuild),
        )
        .route(
            "/api/v1/veco/snippets",
            get(list_snippets).post(create_snippet),
        )
        .route(
            "/api/v1/veco/snippets/{id}",
            get(get_snippet)
                .patch(update_snippet)
                .delete(delete_snippet),
        )
        .route("/api/v1/veco/palette", get(get_palette))
        .route("/api/v1/veco/templates", get(list_templates))
        .route(
            "/api/v1/veco/permalink/{repo_uuid}/{commit_oid}/{*file_path}",
            get(get_permalink),
        )
        .route("/api/v1/veco/repos/compare", post(compare_repos))
        .route("/api/v1/veco/repos/bulk", post(bulk_repos))
}

fn require_authenticated_user(principal: &Principal) -> Result<String> {
    match principal {
        Principal::User { username, .. } => Ok(username.clone()),
        Principal::Anonymous => Err(VecoError::Unauthorized("authentication required".into())),
        Principal::DeployKey { .. } | Principal::Service { .. } => {
            Err(VecoError::Forbidden("user authentication required".into()))
        }
    }
}

fn require_writable_user(principal: &Principal) -> Result<String> {
    match principal {
        Principal::User {
            username,
            token_scopes,
            ..
        } => {
            if let Some(scopes) = token_scopes
                && !scopes.is_empty()
                && scopes.iter().all(|s| {
                    matches!(
                        s,
                        TokenScope::Read | TokenScope::RepoRead | TokenScope::DeskWrite
                    )
                })
            {
                return Err(VecoError::Forbidden(
                    "read-only tokens cannot perform this mutation".into(),
                ));
            }
            Ok(username.clone())
        }
        Principal::Anonymous => Err(VecoError::Unauthorized("authentication required".into())),
        Principal::DeployKey { .. } | Principal::Service { .. } => {
            Err(VecoError::Forbidden("user authentication required".into()))
        }
    }
}

fn resolve_readable_repo(
    state: &AppState,
    principal: &Principal,
    repo_uuid: Option<Uuid>,
    repo_path: Option<&str>,
) -> Result<(RepoPath, crate::store::RepoRecord)> {
    let rec = if let Some(uid) = repo_uuid {
        state
            .store
            .get_repo_by_uuid(uid)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {uid}")))?
    } else if let Some(raw) = repo_path.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(uid) = Uuid::parse_str(raw) {
            state
                .store
                .get_repo_by_uuid(uid)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {uid}")))?
        } else {
            let rp = RepoPath::parse(raw)?.parent_repo();
            state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?
        }
    } else {
        return Err(VecoError::InvalidInput(
            "expected 'repo_uuid' or 'repo_path'".into(),
        ));
    };
    let rp = RepoPath::parse(&rec.path)?;
    authorize(state, principal, "repo:read", &rp, None)?;
    Ok((rp, rec))
}

fn parse_uuid(label: &str, raw: &str) -> Result<Uuid> {
    Uuid::parse_str(raw.trim())
        .map_err(|_| VecoError::InvalidInput(format!("invalid {label} UUID: {raw}")))
}

// -----------------------------------------------------------------------------
// Phase 1: Personal Workspace, Feed, Inbox, Review Queue
// -----------------------------------------------------------------------------

async fn get_dashboard(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_authenticated_user(&principal)?;
    let cfg = state.config.clone();
    let store = state.store.clone();
    let resp = tokio::time::timeout(
        Duration::from_secs(COMPUTE_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || WorkspaceEngine::dashboard(&cfg, &store, &principal)),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("dashboard computation timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("dashboard task failed: {e}")))??;
    Ok(Json(serde_json::to_value(resp)?))
}

#[derive(Deserialize, Default)]
struct FeedQuery {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    repo: Option<String>,
}

async fn get_feed(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<FeedQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_authenticated_user(&principal)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let items = WorkspaceEngine::feed(
        &state.config,
        &state.store,
        &principal,
        limit,
        q.repo.as_deref(),
    )?;
    Ok(Json(serde_json::to_value(items)?))
}

#[derive(Deserialize, Default)]
struct InboxQuery {
    #[serde(default)]
    unread: Option<bool>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn get_inbox(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<InboxQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_authenticated_user(&principal)?;
    let kind_filter = q
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ActivityKind::parse)
        .transpose()?;
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let resp = WorkspaceEngine::inbox(
        &state.config,
        &state.store,
        &principal,
        q.unread.unwrap_or(false),
        kind_filter,
        limit,
    )?;
    Ok(Json(serde_json::to_value(resp)?))
}

#[derive(Deserialize, Default)]
struct MarkInboxReadReq {
    #[serde(default)]
    ids: Option<Vec<String>>,
    #[serde(default)]
    all: Option<bool>,
}

async fn mark_inbox_read(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<MarkInboxReadReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let read_state = WorkspaceEngine::mark_inbox_read(
        &state.store,
        &username,
        req.ids,
        req.all.unwrap_or(false),
    )?;
    Ok(Json(serde_json::to_value(read_state)?))
}

async fn get_review_queue(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_authenticated_user(&principal)?;
    let cfg = state.config.clone();
    let store = state.store.clone();
    let resp = tokio::time::timeout(
        Duration::from_secs(COMPUTE_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || {
            WorkspaceEngine::review_queue(&cfg, &store, &principal)
        }),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("review queue computation timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("review queue task failed: {e}")))??;
    Ok(Json(serde_json::to_value(resp)?))
}

async fn reconcile_workspace(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_writable_user(&principal)?;
    let cfg = state.config.clone();
    let store = state.store.clone();
    let count = tokio::time::timeout(
        Duration::from_secs(COMPUTE_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || ActivityIndexStore::reconcile(&cfg, &store)),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("workspace reconciliation timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("workspace reconciliation task failed: {e}")))??;
    Ok(Json(json!({ "reconciled": count })))
}

async fn list_pins(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_authenticated_user(&principal)?;
    let visible = WorkspaceEngine::visible_repos_map(&state.config, &state.store, &principal)?;
    let personal = PersonalStateStore::load(&state.store, &username)?;
    let user_lower = username.to_ascii_lowercase();

    let mut resolved = Vec::new();
    for pin in &personal.pins {
        match pin {
            PinnedItem::Repo {
                repo_uuid,
                pinned_at,
            } => {
                if let Some(repo) = visible.get(repo_uuid) {
                    resolved.push(ResolvedPin::Repo {
                        repo_uuid: *repo_uuid,
                        repo_path: repo.path.clone(),
                        description: repo.description.clone(),
                        private: repo.private,
                        pinned_at: *pinned_at,
                    });
                }
            }
            PinnedItem::Folder { path, pinned_at } => {
                if let Ok(ns) = NamespacePath::parse(path) {
                    let count = visible
                        .values()
                        .filter(|r| {
                            RepoPath::parse(&r.path)
                                .ok()
                                .is_some_and(|rp| rp.is_under_namespace(&ns))
                        })
                        .count();
                    let owns_ns = principal.is_admin() || ns.owner().to_lower() == user_lower;
                    if count > 0 || owns_ns {
                        resolved.push(ResolvedPin::Folder {
                            path: ns.canonical(),
                            visible_repo_count: count,
                            pinned_at: *pinned_at,
                        });
                    }
                }
            }
        }
    }
    Ok(Json(serde_json::to_value(resolved)?))
}

#[derive(Deserialize)]
struct AddPinReq {
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    repo_uuid: Option<Uuid>,
    #[serde(default)]
    repo_path: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    folder: Option<String>,
}

async fn add_pin(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<AddPinReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;

    let is_folder = req
        .kind
        .as_deref()
        .is_some_and(|k| k.trim().eq_ignore_ascii_case("folder"))
        || (req.repo_uuid.is_none()
            && req.repo_path.is_none()
            && req.repo.is_none()
            && (req.folder.is_some() || req.path.is_some()));

    let item = if is_folder {
        let raw_folder = req
            .folder
            .as_deref()
            .or(req.path.as_deref())
            .ok_or_else(|| VecoError::InvalidInput("missing folder 'path'".into()))?;
        let ns = NamespacePath::parse(raw_folder)?;
        PinnedItem::Folder {
            path: ns.canonical(),
            pinned_at: Utc::now(),
        }
    } else {
        let (_, rec) = resolve_readable_repo(
            &state,
            &principal,
            req.repo_uuid,
            req.repo_path.as_deref().or(req.repo.as_deref()),
        )?;
        PinnedItem::Repo {
            repo_uuid: rec.uuid,
            pinned_at: Utc::now(),
        }
    };

    let pins = WorkspaceEngine::add_pin(&state.store, &username, item)?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(pins)?)))
}

async fn remove_pin(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(target): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let pins = match WorkspaceEngine::remove_pin(&state.store, &username, &target) {
        Ok(pins) => pins,
        Err(VecoError::NotFound(_)) => {
            if let Ok(rp) = RepoPath::parse(&target)
                && let Some(rec) = state.store.get_repo_by_path(&rp)?
            {
                WorkspaceEngine::remove_pin(&state.store, &username, &rec.uuid.to_string())?
            } else {
                return Err(VecoError::NotFound(format!("pin not found: {target}")).into());
            }
        }
        Err(e) => return Err(e.into()),
    };
    Ok(Json(serde_json::to_value(pins)?))
}

async fn list_saved_searches(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_authenticated_user(&principal)?;
    let personal = PersonalStateStore::load(&state.store, &username)?;
    Ok(Json(serde_json::to_value(personal.saved_searches)?))
}

#[derive(Deserialize)]
struct AddSavedSearchReq {
    name: String,
    query: String,
    #[serde(default)]
    repo_filter: Option<String>,
    #[serde(default)]
    commits: bool,
    #[serde(default)]
    regex: bool,
}

async fn add_saved_search(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<AddSavedSearchReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let saved = WorkspaceEngine::add_saved_search(
        &state.store,
        &username,
        req.name,
        req.query,
        req.repo_filter,
        req.commits,
        req.regex,
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(saved)?)))
}

async fn remove_saved_search(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let removed = WorkspaceEngine::remove_saved_search(&state.store, &username, &id)?;
    Ok(Json(serde_json::to_value(removed)?))
}

#[derive(Deserialize)]
struct TouchRecentReq {
    #[serde(default)]
    repo_uuid: Option<Uuid>,
    #[serde(default)]
    repo_path: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    file_path: Option<String>,
    #[serde(default)]
    target_id: Option<String>,
}

async fn touch_recent(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<TouchRecentReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let (_, rec) = resolve_readable_repo(
        &state,
        &principal,
        req.repo_uuid,
        req.repo_path.as_deref().or(req.repo.as_deref()),
    )?;
    let kind = req
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("repo")
        .to_string();
    let recent = WorkspaceEngine::touch_recent_work(
        &state.store,
        &username,
        RecentWorkItem {
            repo_uuid: rec.uuid,
            kind,
            branch: req.branch,
            file_path: req.file_path,
            target_id: req.target_id,
            touched_at: Utc::now(),
        },
    )?;
    Ok(Json(serde_json::to_value(recent)?))
}

async fn list_notes(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_authenticated_user(&principal)?;
    let personal = PersonalStateStore::load(&state.store, &username)?;
    let visible = WorkspaceEngine::visible_repos_map(&state.config, &state.store, &principal)?;
    let notes = personal
        .notes
        .into_iter()
        .filter(|n| n.repo_uuid.is_none_or(|id| visible.contains_key(&id)))
        .collect::<Vec<_>>();
    Ok(Json(serde_json::to_value(notes)?))
}

#[derive(Deserialize)]
struct UpsertNoteReq {
    #[serde(default)]
    id: Option<String>,
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    repo_uuid: Option<Uuid>,
    #[serde(default)]
    repo_path: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    target_ref: Option<String>,
    #[serde(default)]
    file_path: Option<String>,
}

async fn upsert_note(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<UpsertNoteReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let repo_hint = req.repo_path.as_deref().or(req.repo.as_deref());
    let repo_uuid = if req.repo_uuid.is_some() || repo_hint.is_some() {
        let (_, rec) = resolve_readable_repo(&state, &principal, req.repo_uuid, repo_hint)?;
        Some(rec.uuid)
    } else {
        None
    };
    let note = WorkspaceEngine::upsert_note(
        &state.store,
        &username,
        req.id,
        req.title,
        req.body,
        repo_uuid,
        req.target_ref,
        req.file_path,
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(note)?)))
}

async fn delete_note(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let removed = WorkspaceEngine::delete_note(&state.store, &username, &id)?;
    Ok(Json(serde_json::to_value(removed)?))
}

async fn list_bookmarks(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_authenticated_user(&principal)?;
    let personal = PersonalStateStore::load(&state.store, &username)?;
    let visible = WorkspaceEngine::visible_repos_map(&state.config, &state.store, &principal)?;
    let mut items = Vec::new();
    for bookmark in personal.bookmarks {
        if let Some(repo) = visible.get(&bookmark.repo_uuid) {
            let mut item = serde_json::to_value(bookmark)?;
            item["repo_path"] = json!(repo.path);
            items.push(item);
        }
    }
    Ok(Json(Value::Array(items)))
}

#[derive(Deserialize)]
struct AddBookmarkReq {
    title: String,
    #[serde(default)]
    repo_uuid: Option<Uuid>,
    #[serde(default)]
    repo_path: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    commit_oid: Option<String>,
    #[serde(default)]
    ref_name: Option<String>,
    #[serde(default)]
    file_path: Option<String>,
    #[serde(default)]
    start_line: Option<u32>,
    #[serde(default)]
    end_line: Option<u32>,
}

async fn add_bookmark(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<AddBookmarkReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let (rp, rec) = resolve_readable_repo(
        &state,
        &principal,
        req.repo_uuid,
        req.repo_path.as_deref().or(req.repo.as_deref()),
    )?;
    let commit_oid = match req
        .commit_oid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(oid) => oid.to_string(),
        None => {
            let bare = rp.bare_disk_path(&state.config.repos_dir);
            let gix_repo = open_gix(&bare)?;
            let target_ref = req
                .ref_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&rec.default_branch);
            resolve_commit_oid(&gix_repo, Some(target_ref))?
                .ok_or_else(|| VecoError::NotFound(format!("revision not found: {target_ref}")))?
                .to_string()
        }
    };
    let bookmark = WorkspaceEngine::add_bookmark(
        &state.store,
        &username,
        req.title,
        rec.uuid,
        commit_oid,
        req.ref_name,
        req.file_path,
        req.start_line,
        req.end_line,
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(bookmark)?)))
}

async fn delete_bookmark(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let removed = WorkspaceEngine::delete_bookmark(&state.store, &username, &id)?;
    Ok(Json(serde_json::to_value(removed)?))
}

// -----------------------------------------------------------------------------
// Phase 2: Developer Profiles, Follows, Collections, Discovery, Endorsements
// -----------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct ProfileQuery {
    #[serde(default)]
    days: Option<usize>,
    #[serde(default)]
    public_only: bool,
}

async fn get_user_profile(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Query(q): Query<ProfileQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let viewer = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let days = q.days.unwrap_or(90);
    let own = viewer.username() == Some(&username);
    let cfg = state.config.clone();
    let store = state.store.clone();
    let profile = tokio::time::timeout(
        Duration::from_secs(COMPUTE_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || {
            SocialEngine::developer_profile_scoped(
                &cfg,
                &store,
                &viewer,
                &username,
                days,
                q.public_only,
            )
        }),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("developer profile query timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("developer profile task failed: {e}")))??;
    let mut result = serde_json::to_value(&profile)?;
    if own {
        let user = state.store.get_user(&profile.user.username)?;
        let gate = GateIntegration::profile_status(&state.config, user.as_ref());
        result["gate_linked"] = json!(gate.linked);
    }
    Ok(Json(result))
}

async fn patch_user_profile(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(req): Json<UpdateProfileReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_self_or_admin(&caller, &username)?;
    require_writable_user(&caller)?;
    let updated = SocialEngine::update_profile(&state.store, &username, req)?;
    Ok(Json(serde_json::to_value(updated)?))
}

#[derive(Deserialize)]
struct GateLinkReq {
    gate_subject: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
}

async fn link_user_gate_profile(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(req): Json<GateLinkReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_self_or_admin(&caller, &username)?;
    require_writable_user(&caller)?;
    let updated = GateIntegration::link_gate_profile(
        &state.store,
        &username,
        &req.gate_subject,
        req.display_name.as_deref(),
        req.email.as_deref(),
        req.avatar_url.as_deref(),
    )?;
    Ok(Json(serde_json::to_value(updated)?))
}

async fn list_user_follows(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _viewer = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let user = state
        .store
        .get_user(&username)?
        .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
    let followers = SocialEngine::list_followers(&state.store, FollowKind::User, &user.username)?;
    let following = SocialEngine::list_following(&state.store, &user.username)?;
    Ok(Json(json!({
        "username": user.username,
        "followers": followers,
        "following": following,
    })))
}

async fn follow_target(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((kind_raw, target)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let kind = FollowKind::parse(&kind_raw)?;
    let edge = SocialEngine::follow(&state.store, &username, kind, &target)?;
    Ok(Json(serde_json::to_value(edge)?))
}

async fn unfollow_target(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((kind_raw, target)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let kind = FollowKind::parse(&kind_raw)?;
    let removed = SocialEngine::unfollow(&state.store, &username, kind, &target)?;
    Ok(Json(json!({
        "unfollowed": removed,
        "target_kind": kind,
        "target": target,
    })))
}

#[derive(Deserialize, Default)]
struct OwnerQuery {
    #[serde(default)]
    owner: Option<String>,
}

async fn list_collections(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<OwnerQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let viewer = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let list =
        SocialEngine::list_collections(&state.config, &state.store, &viewer, q.owner.as_deref())?;
    Ok(Json(serde_json::to_value(list)?))
}

#[derive(Deserialize)]
struct CreateCollectionApiReq {
    slug: String,
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    public: bool,
    #[serde(default)]
    repo_uuids: Vec<Uuid>,
    #[serde(default)]
    repo_paths: Vec<String>,
}

async fn create_collection(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<CreateCollectionApiReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let mut repo_uuids = Vec::with_capacity(req.repo_uuids.len() + req.repo_paths.len());
    for uid in req.repo_uuids {
        let (_, rec) = resolve_readable_repo(&state, &principal, Some(uid), None)?;
        repo_uuids.push(rec.uuid);
    }
    for path in &req.repo_paths {
        let (_, rec) = resolve_readable_repo(&state, &principal, None, Some(path))?;
        repo_uuids.push(rec.uuid);
    }
    let col = SocialEngine::create_collection(
        &state.store,
        &username,
        CreateCollectionReq {
            slug: req.slug,
            title: req.title,
            description: req.description,
            public: req.public,
            repo_uuids,
        },
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(col)?)))
}

async fn get_collection(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<OwnerQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let viewer = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let col = SocialEngine::get_collection(
        &state.config,
        &state.store,
        &viewer,
        q.owner.as_deref(),
        &id,
    )?;
    Ok(Json(serde_json::to_value(col)?))
}

async fn update_collection(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<OwnerQuery>,
    Json(req): Json<UpdateCollectionReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    if let Some(ref uuids) = req.repo_uuids {
        for uid in uuids {
            let _ = resolve_readable_repo(&state, &principal, Some(*uid), None)?;
        }
    }
    let owner_hint = q
        .owner
        .as_deref()
        .or_else(|| (!principal.is_admin()).then_some(username.as_str()));
    let col = SocialEngine::update_collection(
        &state.store,
        &username,
        principal.is_admin(),
        &id,
        owner_hint,
        req,
    )?;
    Ok(Json(serde_json::to_value(col)?))
}

async fn delete_collection(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<OwnerQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let owner_hint = q
        .owner
        .as_deref()
        .or_else(|| (!principal.is_admin()).then_some(username.as_str()));
    let removed = SocialEngine::delete_collection(
        &state.store,
        &username,
        principal.is_admin(),
        &id,
        owner_hint,
    )?;
    Ok(Json(serde_json::to_value(removed)?))
}

#[derive(Deserialize)]
struct CollectionRepoReq {
    #[serde(default)]
    repo_uuid: Option<Uuid>,
    #[serde(default)]
    repo_path: Option<String>,
    #[serde(default)]
    repo: Option<String>,
}

fn resolve_collection_uuid(
    state: &AppState,
    id_or_slug: &str,
    owner_hint: Option<&str>,
) -> Result<Uuid> {
    if let Ok(uuid) = Uuid::parse_str(id_or_slug.trim()) {
        return Ok(uuid);
    }
    let social = SocialEngine::load_state(&state.store)?;
    let slug_lc = id_or_slug.trim().to_ascii_lowercase();
    let owner_lc = owner_hint.map(|o| o.trim().to_ascii_lowercase());
    let matches: Vec<Uuid> = social
        .collections
        .iter()
        .filter(|c| c.slug == slug_lc && owner_lc.as_ref().is_none_or(|o| c.owner == *o))
        .map(|c| c.id)
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(VecoError::NotFound(format!(
            "collection not found: {id_or_slug}"
        ))),
        _ => Err(VecoError::Conflict(format!(
            "ambiguous collection slug '{id_or_slug}'; supply collection UUID or ?owner="
        ))),
    }
}

async fn add_collection_repo(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<OwnerQuery>,
    Json(req): Json<CollectionRepoReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let owner_hint = q
        .owner
        .as_deref()
        .or_else(|| (!principal.is_admin()).then_some(username.as_str()));
    let col_uuid = resolve_collection_uuid(&state, &id, owner_hint)?;
    let (_, rec) = resolve_readable_repo(
        &state,
        &principal,
        req.repo_uuid,
        req.repo_path.as_deref().or(req.repo.as_deref()),
    )?;
    let col = SocialEngine::add_repo_to_collection(
        &state.store,
        &username,
        principal.is_admin(),
        col_uuid,
        rec.uuid,
    )?;
    Ok(Json(serde_json::to_value(col)?))
}

#[derive(Deserialize, Default)]
struct CollectionRepoQuery {
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    repo_uuid: Option<Uuid>,
    #[serde(default)]
    repo_path: Option<String>,
    #[serde(default)]
    repo: Option<String>,
}

async fn remove_collection_repo(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<CollectionRepoQuery>,
    body: Bytes,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let owner_hint = q
        .owner
        .as_deref()
        .or_else(|| (!principal.is_admin()).then_some(username.as_str()));
    let col_uuid = resolve_collection_uuid(&state, &id, owner_hint)?;
    let req: CollectionRepoReq = if body.is_empty() {
        CollectionRepoReq {
            repo_uuid: q.repo_uuid,
            repo_path: q.repo_path,
            repo: q.repo,
        }
    } else {
        serde_json::from_slice(&body)?
    };
    let repo_uuid = if let Some(uid) = req.repo_uuid {
        uid
    } else if let Some(raw) = req
        .repo_path
        .as_deref()
        .or(req.repo.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Ok(uid) = Uuid::parse_str(raw) {
            uid
        } else {
            let rp = RepoPath::parse(raw)?.parent_repo();
            state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?
                .uuid
        }
    } else {
        return Err(VecoError::InvalidInput("expected 'repo_uuid' or 'repo_path'".into()).into());
    };
    let col = SocialEngine::remove_repo_from_collection(
        &state.store,
        &username,
        principal.is_admin(),
        col_uuid,
        repo_uuid,
    )?;
    Ok(Json(serde_json::to_value(col)?))
}

#[derive(Deserialize, Default)]
struct TrendingQuery {
    #[serde(default)]
    days: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn discover_trending(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<TrendingQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let viewer = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let days = q.days.unwrap_or(30);
    let limit = q.limit.unwrap_or(20);
    let cfg = state.config.clone();
    let store = state.store.clone();
    let report = tokio::time::timeout(
        Duration::from_secs(COMPUTE_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || {
            SocialEngine::trending(&cfg, &store, &viewer, days, limit)
        }),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("trending discovery timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("trending discovery task failed: {e}")))??;
    Ok(Json(serde_json::to_value(report)?))
}

#[derive(Deserialize, Default)]
struct EndorsementsQuery {
    #[serde(default)]
    to_user: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    include_revoked: Option<bool>,
}

async fn list_endorsements(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<EndorsementsQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let viewer = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let repo_filter = match q.repo.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let (_, rec) = resolve_readable_repo(&state, &viewer, None, Some(raw))?;
            Some(rec.uuid)
        }
        None => None,
    };
    let raw_list = SocialEngine::list_endorsements(
        &state.store,
        q.to_user.as_deref(),
        repo_filter,
        q.include_revoked.unwrap_or(false),
    )?;
    let visible = WorkspaceEngine::visible_repos_map(&state.config, &state.store, &viewer)?;
    let anon = matches!(viewer, Principal::Anonymous);
    let filtered: Vec<_> = raw_list
        .into_iter()
        .filter(|e| match e.repo_uuid {
            None => true,
            Some(uid) => visible.get(&uid).is_some_and(|r| !(anon && r.private)),
        })
        .collect();
    Ok(Json(serde_json::to_value(filtered)?))
}

#[derive(Deserialize)]
struct CreateEndorsementReq {
    to_user: String,
    #[serde(default)]
    repo_uuid: Option<Uuid>,
    #[serde(default)]
    repo_path: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    note: String,
}

async fn create_endorsement(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<CreateEndorsementReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let repo_hint = req.repo_path.as_deref().or(req.repo.as_deref());
    let repo_uuid = if req.repo_uuid.is_some() || repo_hint.is_some() {
        let (_, rec) = resolve_readable_repo(&state, &principal, req.repo_uuid, repo_hint)?;
        Some(rec.uuid)
    } else {
        None
    };
    let end = SocialEngine::endorse_contributor(
        &state.store,
        &username,
        &req.to_user,
        repo_uuid,
        &req.note,
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(end)?)))
}

async fn revoke_endorsement(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let username = require_writable_user(&principal)?;
    let end_id = parse_uuid("endorsement", &id)?;
    let revoked =
        SocialEngine::revoke_endorsement(&state.store, &username, principal.is_admin(), end_id)?;
    Ok(Json(serde_json::to_value(revoked)?))
}

// -----------------------------------------------------------------------------
// Phase 4: Global Repository Intelligence
// -----------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct IntelDepsQuery {
    #[serde(default)]
    repo: Option<String>,
}

async fn intel_deps(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<IntelDepsQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let viewer = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let repo_filter = q
        .repo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(RepoPath::parse)
        .transpose()?;
    let cfg = state.config.clone();
    let store = state.store.clone();
    let graph = tokio::time::timeout(
        Duration::from_secs(COMPUTE_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || {
            let policy = Policy::load_or_default(&cfg.policy_path())?;
            let acl = AclEngine::new(policy, store.clone());
            crate::intel::dependency_graph(&cfg, &store, &acl, &viewer, repo_filter.as_ref())
        }),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("dependency graph computation timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("dependency graph task failed: {e}")))??;
    Ok(Json(serde_json::to_value(graph)?))
}

#[derive(Deserialize, Default)]
struct IntelSymbolsQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    rev: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn intel_symbols(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<IntelSymbolsQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let viewer = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let repo_filter = q
        .repo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(RepoPath::parse)
        .transpose()?;
    let opts = SymbolSearchOptions {
        query: q.q.unwrap_or_default(),
        kind: q.kind,
        repo_filter,
        rev: q.rev,
        limit: q.limit.unwrap_or(100),
        ..Default::default()
    };
    let cfg = state.config.clone();
    let store = state.store.clone();
    let hits = tokio::time::timeout(
        Duration::from_secs(COMPUTE_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || {
            let policy = Policy::load_or_default(&cfg.policy_path())?;
            let acl = AclEngine::new(policy, store.clone());
            crate::intel::search_symbols(&cfg, &store, &acl, &viewer, &opts)
        }),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("symbol search timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("symbol search task failed: {e}")))??;
    Ok(Json(serde_json::to_value(hits)?))
}

// -----------------------------------------------------------------------------
// Phase 5: Direct Cast CI Endpoints
// -----------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct CastRepoQuery {
    run_id: Option<String>,
    #[serde(default)]
    repo: Option<String>,
}

async fn cast_job_log(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<CastRepoQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_authenticated_user(&principal)?;
    let rp = RepoPath::parse(
        q.repo
            .as_deref()
            .ok_or_else(|| VecoError::InvalidInput("repo is required".into()))?,
    )?;
    let run = q
        .run_id
        .as_deref()
        .ok_or_else(|| VecoError::InvalidInput("run_id is required".into()))?;
    authorize(&state, &principal, "repo:read", &rp, None)?;
    CastIntegration::verify_run(&state.config, &rp, run, Some(&id)).await?;
    let report = CastIntegration::fetch_job_log(&state.config, &id).await?;
    Ok(Json(serde_json::to_value(report)?))
}

async fn cast_run_rebuild(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<CastRepoQuery>,
    body: Bytes,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_writable_user(&principal)?;
    let parsed_body: Option<Value> = if body.is_empty() {
        None
    } else {
        Some(serde_json::from_slice(&body)?)
    };
    let repo_from_body = parsed_body.as_ref().and_then(|v| {
        v.get("repo")
            .or_else(|| v.get("repo_path"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    });
    let repo_opt = q
        .repo
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(repo_from_body);
    let rp = RepoPath::parse(
        &repo_opt.ok_or_else(|| VecoError::InvalidInput("repo is required".into()))?,
    )?;
    authorize(&state, &principal, "repo:write", &rp, None)?;
    CastIntegration::verify_run(&state.config, &rp, &id, None).await?;
    let report = CastIntegration::trigger_rebuild(&state.config, &id).await?;
    Ok(Json(serde_json::to_value(report)?))
}

// -----------------------------------------------------------------------------
// Phase 6: Snippets, Command Palette, Templates, Permalinks, Compare & Bulk
// -----------------------------------------------------------------------------

async fn list_snippets(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<OwnerQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let items = SnippetStore::list_visible(&state.store, &principal, q.owner.as_deref())?;
    Ok(Json(serde_json::to_value(items)?))
}

#[derive(Deserialize)]
struct CreateSnippetReq {
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    visibility: SnippetVisibility,
    files: Vec<SnippetFile>,
}

async fn create_snippet(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<CreateSnippetReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_writable_user(&principal)?;
    let snippet = SnippetStore::create(
        &state.store,
        &principal,
        req.title,
        req.description,
        req.visibility,
        req.files,
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(snippet)?)))
}

async fn get_snippet(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let uuid = parse_uuid("snippet", &id)?;
    let snippet = SnippetStore::get_visible(&state.store, &principal, uuid)?;
    Ok(Json(serde_json::to_value(snippet)?))
}

#[derive(Deserialize, Default)]
struct UpdateSnippetReq {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    visibility: Option<SnippetVisibility>,
    #[serde(default)]
    files: Option<Vec<SnippetFile>>,
}

async fn update_snippet(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateSnippetReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_writable_user(&principal)?;
    let uuid = parse_uuid("snippet", &id)?;
    let snippet = SnippetStore::update(
        &state.store,
        &principal,
        uuid,
        req.title,
        req.description,
        req.visibility,
        req.files,
    )?;
    Ok(Json(serde_json::to_value(snippet)?))
}

async fn delete_snippet(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_writable_user(&principal)?;
    let uuid = parse_uuid("snippet", &id)?;
    let removed = SnippetStore::delete(&state.store, &principal, uuid)?;
    Ok(Json(serde_json::to_value(removed)?))
}

#[derive(Deserialize, Default)]
struct PaletteQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn get_palette(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<PaletteQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let query = q.q.unwrap_or_default();
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let cfg = state.config.clone();
    let store = state.store.clone();
    let entries = tokio::time::timeout(
        Duration::from_secs(COMPUTE_TIMEOUT_SECS),
        tokio::task::spawn_blocking(move || {
            build_palette_index(&cfg, &store, &principal, &query, limit)
        }),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("palette search timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("palette search task failed: {e}")))??;
    Ok(Json(serde_json::to_value(entries)?))
}

async fn list_templates(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let visible = WorkspaceEngine::visible_repos_map(&state.config, &state.store, &principal)?;
    let mut templates = Vec::new();
    for rec in visible.into_values() {
        if !rec.is_template {
            continue;
        }
        if let Ok(rp) = RepoPath::parse(&rec.path) {
            templates.push(sanitize_repo_record(&state, &principal, &rp, rec)?);
        }
    }
    templates.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(Json(serde_json::to_value(templates)?))
}

async fn get_permalink(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((repo_uuid_raw, commit_oid, file_path)): Path<(String, String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let repo_uuid = parse_uuid("repository", &repo_uuid_raw)?;
    let opened = open_permalink(
        &state.config,
        &state.store,
        &principal,
        repo_uuid,
        &commit_oid,
        &file_path,
    )?;
    Ok(Json(serde_json::to_value(opened)?))
}

#[derive(Deserialize)]
struct CompareReposReq {
    repos: Vec<String>,
}

async fn compare_repos(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<CompareReposReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let rows = compare_multi_repos(&state.config, &state.store, &principal, &req.repos)?;
    Ok(Json(serde_json::to_value(rows)?))
}

#[derive(Deserialize)]
struct BulkReposReq {
    repos: Vec<String>,
    action: BulkActionKind,
    #[serde(default)]
    dry_run: bool,
}

async fn bulk_repos(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<BulkReposReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_writable_user(&principal)?;
    let report = execute_bulk_action(
        &state.config,
        &state.store,
        &state.bus,
        &principal,
        &req.repos,
        &req.action,
        req.dry_run,
    )?;
    Ok(Json(serde_json::to_value(report)?))
}
