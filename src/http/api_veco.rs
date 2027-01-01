//! Full native `/api/v1/veco/*` JSON API mirroring all veco CLI subsystems 1:1.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;

use crate::acl::{
    AclEngine, AuditFilter, AuditLog, AuthzRequest, DecisionReason, Effect, Policy, PolicyRule,
};
use crate::auth::{Principal, VecoRepoPerm};
use crate::error::{Result, VecoError};
use crate::events::VecoEvent;
use crate::git::archive::{ArchiveFormat, build_archive_bytes, validate_archive_ref};
use crate::git::highlight::highlight_source;
use crate::git::lang::LanguageRegistry;
use crate::git::merge::MergeStrategy;
use crate::git::read::{
    aggregate_activity_heatmap, blame_file, build_commit_graph, build_repo_pulse,
    build_treemap_with_registry, compare_revs, diff_revs, get_commit_detail, list_branches,
    list_commits, list_tags, list_tree, read_blob,
};
use crate::git::search::{SearchOptions, SearchTarget, search_repos};
use crate::git::summary::build_repo_summary_with_registry;
use crate::git::symbols::extract_symbols_with_registry;
use crate::git::write::{
    CommitAuthor, FileWriteRequest, create_branch, create_release, create_tag, delete_branch,
    delete_file_in_bare_repo, delete_release, delete_tag, list_releases, wiki_delete, wiki_get,
    wiki_list, wiki_save, write_file_in_bare_repo,
};
use crate::http::api_tracker::{self, Scope};
use crate::http::{
    ApiError, AppState, PeerIp, ViaUnixSocket, extract_auth_context, extract_principal_with_peer,
};
use crate::path::{NamespacePath, RepoPath};
use crate::radicle::{CobStore, IssueState, NewPatchRequest, PatchState, ReviewVerdict};
use crate::store::{
    MirrorDirection, OrgRole, OrgVisibility, SshKeyKind, TeamPermission, TokenScope,
};
use uuid::Uuid;

/// Builds the streaming SSE `/api/v1/veco/events` router (kept outside non-streaming request timeouts).
pub fn sse_router() -> Router<AppState> {
    Router::new().route("/api/v1/veco/events", get(sse_events))
}

/// Builds the full `/api/v1/veco/*` JSON API router.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/veco/health", get(health))
        .route("/api/v1/veco/schema", get(openapi_schema))
        .route("/api/v1/veco/languages", get(list_languages))
        .route("/api/v1/veco/internal/event", post(ingest_internal_event))
        .route("/api/v1/veco/whoami", get(whoami))
        .route("/api/v1/veco/users", get(list_users).post(create_user))
        .route(
            "/api/v1/veco/users/{username}",
            get(get_user).delete(delete_user),
        )
        .route(
            "/api/v1/veco/users/{username}/keys",
            get(list_user_keys).post(add_user_key),
        )
        .route(
            "/api/v1/veco/users/{username}/keys/{id}",
            delete(delete_user_key),
        )
        .route(
            "/api/v1/veco/users/{username}/gpg",
            get(list_user_gpg_keys)
                .post(add_user_gpg_key)
                .delete(delete_user_gpg_key_query),
        )
        .route(
            "/api/v1/veco/users/{username}/gpg/{id}",
            delete(delete_user_gpg_key),
        )
        .route("/api/v1/veco/ssh-keys/{id}", delete(delete_ssh_key_by_id))
        .route(
            "/api/v1/veco/deploy-keys/{id}",
            delete(delete_deploy_key_by_id),
        )
        .route("/api/v1/veco/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/veco/tokens/{id}", delete(revoke_token))
        .route("/api/v1/veco/orgs", get(list_orgs).post(create_org))
        .route(
            "/api/v1/veco/orgs/{name}",
            get(get_org).patch(edit_org).delete(delete_org),
        )
        .route("/api/v1/veco/orgs/{name}/members", post(add_org_member))
        .route(
            "/api/v1/veco/orgs/{name}/members/{username}",
            delete(remove_org_member),
        )
        .route("/api/v1/veco/orgs/{name}/teams", post(create_org_team))
        .route(
            "/api/v1/veco/orgs/{name}/teams/{team}",
            delete(delete_org_team),
        )
        .route(
            "/api/v1/veco/orgs/{name}/teams/{team}/members",
            post(add_org_team_member),
        )
        .route(
            "/api/v1/veco/orgs/{name}/teams/{team}/members/{username}",
            delete(remove_org_team_member),
        )
        .route("/api/v1/veco/repos", get(list_repos).post(create_repo))
        .route("/api/v1/veco/trash", get(list_trash))
        .route("/api/v1/veco/trash/{id}/restore", post(restore_trash))
        .route("/api/v1/veco/trash/{id}/purge", delete(purge_trash))
        .route(
            "/api/v1/veco/folders",
            get(list_folders).post(mkdir_folder).delete(rm_folder),
        )
        .route("/api/v1/veco/folders/mv", post(mv_folder))
        .route("/api/v1/veco/acl/check", post(acl_check))
        .route("/api/v1/veco/acl/effective", post(acl_effective))
        .route("/api/v1/veco/acl/grant", post(acl_grant))
        .route("/api/v1/veco/acl/revoke", post(acl_revoke))
        .route("/api/v1/veco/acl/rules/{id}", delete(acl_revoke_path))
        .route(
            "/api/v1/veco/acl/policy",
            get(acl_policy_get).put(acl_policy_put),
        )
        .route(
            "/api/v1/veco/acl/policy/validate",
            post(acl_policy_validate),
        )
        .route("/api/v1/veco/acl/policy/diff", post(acl_policy_diff))
        .route("/api/v1/veco/acl/audit", get(acl_audit))
        .route("/api/v1/veco/search", get(code_search))
        .route("/api/v1/veco/activity/heatmap", get(activity_heatmap))
        .route("/api/v1/veco/rad/status", get(rad_status))
        .route("/api/v1/veco/rad/seeds", get(rad_seeds))
        .route("/api/v1/veco/rad/nid", get(rad_nid))
        .route("/api/v1/veco/rad/sessions", get(rad_sessions))
        .route("/api/v1/veco/rad/connect", post(rad_connect))
        .route("/api/v1/veco/rad/disconnect", post(rad_disconnect))
        .route("/api/v1/veco/rad/repos", get(rad_repos))
        .route("/api/v1/veco/rad/repos/{rid}/seeds", get(rad_repo_seeds))
        .route(
            "/api/v1/veco/rad/repos/{rid}/import",
            post(rad_import_external),
        )
        .route("/api/v1/veco/rad/routing", get(rad_routing))
        .route("/api/v1/veco/rad/debug", get(rad_debug))
        .route("/api/v1/veco/rad/seed", post(rad_seed_external))
        .route("/api/v1/veco/rad/seed/{rid}", delete(rad_unseed_external))
        .route("/api/v1/veco/rad/fetch", post(rad_fetch_rid))
        .route("/api/v1/veco/rad/reconcile", post(rad_reconcile))
        .route("/api/v1/veco/rad/following", get(rad_following))
        .route("/api/v1/veco/rad/follow", post(rad_follow_peer))
        .route("/api/v1/veco/rad/follow/{nid}", delete(rad_unfollow_peer))
        .route("/api/v1/veco/rad/block", post(rad_block_peer))
        .route("/api/v1/veco/rad/inventory", post(rad_announce_inventory))
        .route("/api/v1/veco/mirrors", get(list_all_mirrors))
        .route("/api/v1/veco/mirrors/probe", post(probe_mirror_url))
        .route(
            "/api/v1/veco/mirrors/namespace/{owner}",
            post(set_mirror_namespace_handler),
        )
        .route("/api/v1/veco/webhooks/replay", post(replay_webhook_global))
        .route("/api/v1/veco/doctor", get(doctor_check))
        .route("/api/v1/veco/stats", get(storage_stats))
        .route("/api/v1/veco/maint/gc", post(maint_gc))
        .route("/api/v1/veco/maint/fsck", post(maint_fsck))
        .route("/api/v1/veco/maint/commit-graph", post(maint_commit_graph))
        .route("/api/v1/veco/maint/stats", get(storage_stats))
        .route("/api/v1/veco/maint/trash-prune", post(maint_trash_prune))
        .route("/api/v1/veco/maint/backup", post(maint_backup))
        .merge(crate::http::api_workspace::router())
        .route(
            "/api/v1/veco/repo/{*rest}",
            get(repo_ops_get)
                .post(repo_ops_post)
                .delete(repo_ops_delete),
        )
}

async fn health(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "ok": true,
        "name": "veco",
        "domain": state.config.domain,
        "radicle_online": state.radicle.node_online(),
    }))
}

async fn openapi_schema(State(state): State<AppState>) -> Json<Value> {
    Json(crate::http::schema::build_openapi_schema(
        &state.config.domain,
    ))
}

async fn list_languages(
    State(state): State<AppState>,
) -> std::result::Result<Json<Value>, ApiError> {
    let reg = LanguageRegistry::load(&state.config.state_dir)?;
    let items: Vec<Value> = reg
        .list()
        .iter()
        .map(|l| {
            json!({
                "id": l.id,
                "name": l.name,
                "color": l.color,
                "extensions": l.extensions,
                "filenames": l.filenames,
                "aliases": l.aliases,
                "scope": l.scope,
                "has_grammar": l.has_grammar(),
            })
        })
        .collect();
    Ok(Json(Value::Array(items)))
}

async fn ingest_internal_event(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Json(event): Json<VecoEvent>,
) -> std::result::Result<StatusCode, ApiError> {
    if !via_unix.0 {
        return Err(
            VecoError::Forbidden("internal event endpoint requires Unix socket".into()).into(),
        );
    }
    if matches!(event, VecoEvent::Push { .. }) {
        state.metrics.inc_push();
    }
    state.bus.publish(event);
    Ok(StatusCode::ACCEPTED)
}

async fn whoami(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Principal>, ApiError> {
    Ok(Json(extract_principal_with_peer(
        &headers, via_unix.0, peer_ip.0, &state,
    )?))
}

#[derive(Deserialize, Default)]
struct SseEventQuery {
    #[serde(default)]
    repo: Option<String>,
    #[serde(default, rename = "type")]
    event_type: Option<String>,
}

async fn sse_events(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<SseEventQuery>,
) -> std::result::Result<Sse<impl Stream<Item = std::result::Result<SseEvent, Infallible>>>, ApiError>
{
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let permit = state
        .sse_semaphore
        .clone()
        .try_acquire_owned()
        .map_err(|_| VecoError::ServiceUnavailable("too many concurrent SSE subscribers".into()))?;
    let repo_filter = q
        .repo
        .map(|s| s.trim().trim_matches('/').to_ascii_lowercase());
    let type_filters: Vec<String> = q
        .event_type
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let rx = state.bus.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |item| {
        let _keep_permit = &permit;
        let ev = item.ok()?;
        let kind = ev.kind_name();
        if !type_filters.is_empty() && !type_filters.iter().any(|t| t == kind) {
            return None;
        }

        if let VecoEvent::Radicle {
            kind: ref rad_kind,
            ref rid,
            ..
        } = ev
        {
            let public_allowed = state.config.radicle.enabled
                && state.config.radicle.web.enabled
                && state.config.radicle.web.public_read;
            if !public_allowed {
                match &principal {
                    Principal::Anonymous
                    | Principal::DeployKey { .. }
                    | Principal::User {
                        repo_grants: Some(_),
                        ..
                    } => return None,
                    Principal::User {
                        token_scopes: Some(scopes),
                        ..
                    } if !scopes.iter().any(|s| {
                        matches!(
                            s,
                            TokenScope::Admin
                                | TokenScope::RepoRead
                                | TokenScope::RepoWrite
                                | TokenScope::RadicleAdmin
                        )
                    }) =>
                    {
                        return None;
                    }
                    _ => {}
                }
            }
            if !principal.is_admin() {
                if matches!(rad_kind.as_str(), "peer_connected" | "peer_disconnected") {
                    return None;
                }
                let rid_str = rid.as_deref()?;
                let parsed_rid = std::str::FromStr::from_str(rid_str).ok()?;
                if !state.radicle.is_rid_public_cached(parsed_rid) {
                    return None;
                }
            }
            if let Some(ref rf) = repo_filter
                && !rid
                    .as_deref()
                    .is_some_and(|r| r.to_ascii_lowercase().contains(rf))
            {
                return None;
            }
            let data = serde_json::to_string(&ev).ok()?;
            return Some(Ok(SseEvent::default().event(kind).data(data)));
        }

        let resolved_path = match ev.repo_path() {
            Some(p) => p.to_string(),
            None => {
                state
                    .store
                    .get_repo_by_uuid(ev.repo_uuid())
                    .ok()
                    .flatten()?
                    .path
            }
        };

        if let Some(ref rf) = repo_filter {
            let lower = resolved_path.to_ascii_lowercase();
            let prefix = format!("{rf}/");
            if lower != *rf && !lower.starts_with(&prefix) {
                return None;
            }
        }

        let rp = RepoPath::parse(&resolved_path).ok()?;
        let policy = Policy::load_or_default(&state.config.policy_path()).ok()?;
        let acl = AclEngine::new(policy, state.store.clone());
        let repo_rec = state.store.get_repo_by_uuid(ev.repo_uuid()).ok().flatten();
        let allowed = acl
            .evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: "repo:read".to_string(),
                path: rp,
                ref_name: None,
                repo: repo_rec,
            })
            .is_ok_and(|d| d.allowed);
        if !allowed {
            return None;
        }

        let data = serde_json::to_string(&ev).ok()?;
        Some(Ok(SseEvent::default().event(kind).data(data)))
    });

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keepalive"),
    ))
}

// -----------------------------------------------------------------------------
// Users, Tokens, Orgs
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
struct CreateUserReq {
    username: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    is_admin: bool,
}

fn sanitize_user(u: &crate::store::UserRecord, caller: &Principal) -> Value {
    let full_access = caller.is_admin()
        || caller
            .username()
            .is_some_and(|me| me.eq_ignore_ascii_case(&u.username));
    if full_access {
        serde_json::to_value(u).unwrap_or(Value::Null)
    } else {
        json!({
            "username": u.username,
            "display_name": u.display_name,
            "created_at": u.created_at,
        })
    }
}

fn sanitize_token(t: &crate::store::TokenRecord) -> Value {
    json!({
        "id": t.id,
        "name": t.name,
        "username": t.username,
        "prefix": t.prefix,
        "scopes": t.scopes,
        "repos": t.repo_grants,
        "expires_at": t.expires_at,
        "created_at": t.created_at,
        "last_used": t.last_used,
    })
}

fn org_visible_to(org: &crate::store::OrgRecord, caller: &Principal) -> bool {
    if caller.is_admin() {
        return true;
    }
    match org.visibility {
        OrgVisibility::Public => true,
        OrgVisibility::Limited => caller.username().is_some(),
        OrgVisibility::Private => caller.username().is_some_and(|u| {
            org.members
                .iter()
                .any(|m| m.username.eq_ignore_ascii_case(u))
        }),
    }
}

async fn list_users(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let users: Vec<Value> = state
        .store
        .list_users()?
        .iter()
        .map(|u| sanitize_user(u, &caller))
        .collect();
    Ok(Json(Value::Array(users)))
}

fn container_repo_visible(state: &AppState, caller: &Principal, canonical: &str) -> bool {
    let Ok(rp) = RepoPath::parse(canonical) else {
        return false;
    };
    let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) else {
        return false;
    };
    let Ok(policy) = Policy::load_or_default(&state.config.policy_path()) else {
        return false;
    };
    let acl = AclEngine::new(policy, state.store.clone());
    acl.evaluate(&AuthzRequest {
        principal: caller.clone(),
        action: "repo:read".into(),
        path: rp,
        ref_name: None,
        repo: Some(rec),
    })
    .is_ok_and(|d| d.allowed)
}

async fn get_user(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let u = state
        .store
        .get_user(&username)?
        .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
    let mut val = sanitize_user(&u, &caller);
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "has_repo".into(),
            Value::Bool(container_repo_visible(&state, &caller, &u.username)),
        );
    }
    Ok(Json(val))
}

async fn create_user(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<CreateUserReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let u = state.store.create_user(
        &req.username,
        req.display_name.as_deref(),
        req.email.as_deref(),
        req.is_admin,
        false,
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(u)?)))
}

async fn delete_user(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let u = state.store.delete_user(&username)?;
    Ok(Json(serde_json::to_value(u)?))
}

#[derive(Deserialize)]
struct AddSshKeyReq {
    #[serde(default = "default_key_title")]
    title: String,
    key: String,
}

fn default_key_title() -> String {
    "default".to_string()
}

pub(crate) fn require_self_or_admin(caller: &Principal, username: &str) -> Result<()> {
    if caller.is_admin() {
        return Ok(());
    }
    match caller.username() {
        Some(me) if me.eq_ignore_ascii_case(username) => Ok(()),
        Some(_) => Err(VecoError::Forbidden(
            "cannot manage another user's SSH keys".into(),
        )),
        None => Err(VecoError::Unauthorized("authentication required".into())),
    }
}

async fn list_user_keys(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_self_or_admin(&caller, &username)?;
    require_unrestricted_user_key_access(&caller, "list")?;
    let keys: Vec<_> = state
        .store
        .list_ssh_keys()?
        .into_iter()
        .filter(|k| {
            matches!(&k.kind, SshKeyKind::User { username: u } if u.eq_ignore_ascii_case(&username))
        })
        .collect();
    Ok(Json(serde_json::to_value(keys)?))
}

fn require_unrestricted_user_key_access(caller: &Principal, op: &str) -> Result<()> {
    let Principal::User {
        token_scopes,
        repo_grants,
        ..
    } = caller
    else {
        return Err(VecoError::Unauthorized("authentication required".into()));
    };
    if let Some(scopes) = token_scopes
        && !scopes.contains(&TokenScope::Admin)
    {
        return Err(VecoError::Forbidden(format!(
            "scoped tokens cannot {op} user SSH keys"
        )));
    }
    if repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
        return Err(VecoError::Forbidden(format!(
            "repo-scoped tokens cannot {op} user SSH keys"
        )));
    }
    Ok(())
}

async fn add_user_key(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(req): Json<AddSshKeyReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    require_self_or_admin(&ctx.principal, &username)?;
    let effective_admin = ctx.principal.is_admin();
    let Principal::User {
        token_scopes,
        repo_grants,
        ..
    } = &ctx.principal
    else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    if let Some(scopes) = token_scopes
        && !scopes.contains(&TokenScope::Admin)
    {
        return Err(
            VecoError::Forbidden("scoped tokens cannot register user SSH keys".into()).into(),
        );
    }
    let key_expires_at = if let Some(caller_exp) = ctx.expires_at {
        if caller_exp <= chrono::Utc::now().timestamp() {
            return Err(VecoError::Unauthorized("caller token expired".into()).into());
        }
        Some(
            chrono::DateTime::from_timestamp(caller_exp, 0)
                .ok_or_else(|| VecoError::Internal("invalid caller expiration timestamp".into()))?,
        )
    } else {
        None
    };
    let rec = state.auth.add_user_ssh_key_full(
        &username,
        &req.title,
        &req.key,
        if effective_admin {
            None
        } else {
            repo_grants.clone()
        },
        None,
        Some(effective_admin),
        key_expires_at,
        ctx.jti.clone(),
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(rec)?)))
}

#[derive(Deserialize)]
struct AddGpgKeyReq {
    key_id: String,
    #[serde(alias = "public_key")]
    key: String,
}

#[derive(Deserialize, Default)]
struct DeleteGpgKeyQuery {
    #[serde(default)]
    id: Option<String>,
}

async fn list_user_gpg_keys(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_self_or_admin(&caller, &username)?;
    let user = state
        .store
        .get_user(&username)?
        .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
    Ok(Json(serde_json::to_value(user.gpg_keys)?))
}

async fn add_user_gpg_key(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Json(req): Json<AddGpgKeyReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_self_or_admin(&caller, &username)?;
    require_unrestricted_user_key_access(&caller, "add GPG")?;
    let rec = state
        .store
        .add_user_gpg_key(&username, &req.key_id, &req.key)?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(rec)?)))
}

async fn delete_user_gpg_key(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((username, id)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_self_or_admin(&caller, &username)?;
    require_unrestricted_user_key_access(&caller, "delete GPG")?;
    let removed = state.store.remove_user_gpg_key(&username, &id)?;
    Ok(Json(serde_json::to_value(removed)?))
}

async fn delete_user_gpg_key_query(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(username): Path<String>,
    Query(q): Query<DeleteGpgKeyQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let id =
        q.id.ok_or_else(|| VecoError::InvalidInput("missing ?id=<key_id>".into()))?;
    delete_user_gpg_key(
        State(state),
        Extension(via_unix),
        Extension(peer_ip),
        headers,
        Path((username, id)),
    )
    .await
}

async fn delete_user_key(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((username, id)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    require_self_or_admin(&caller, &username)?;
    require_unrestricted_user_key_access(&caller, "delete")?;
    let target = state
        .store
        .list_ssh_keys()?
        .into_iter()
        .find(|k| {
            (k.id.to_string() == id || k.fingerprint == id)
                && matches!(&k.kind, SshKeyKind::User { username: u } if u.eq_ignore_ascii_case(&username))
        })
        .ok_or_else(|| VecoError::NotFound(format!("SSH key not found: {id}")))?;
    let removed = state.store.delete_ssh_key(&target.id.to_string())?;
    Ok(Json(serde_json::to_value(removed)?))
}

async fn delete_ssh_key_by_id(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let target = state
        .store
        .list_ssh_keys()?
        .into_iter()
        .find(|k| k.id.to_string() == id || k.fingerprint == id)
        .ok_or_else(|| VecoError::NotFound(format!("SSH key not found: {id}")))?;
    match &target.kind {
        SshKeyKind::User { username } => {
            require_self_or_admin(&caller, username)?;
            require_unrestricted_user_key_access(&caller, "delete")?;
        }
        SshKeyKind::Deploy { repo_uuid, .. } => {
            let rec = state
                .store
                .get_repo_by_uuid(*repo_uuid)?
                .ok_or_else(|| VecoError::NotFound("owning repository not found".into()))?;
            let rp = RepoPath::parse(&rec.path)?;
            authorize(&state, &caller, "repo:admin", &rp, None)?;
        }
    }
    let removed = state.store.delete_ssh_key(&target.id.to_string())?;
    Ok(Json(serde_json::to_value(removed)?))
}

async fn delete_deploy_key_by_id(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let target = state
        .store
        .list_ssh_keys()?
        .into_iter()
        .find(|k| {
            (k.id.to_string() == id || k.fingerprint == id)
                && matches!(k.kind, SshKeyKind::Deploy { .. })
        })
        .ok_or_else(|| VecoError::NotFound(format!("deploy key not found: {id}")))?;
    if let SshKeyKind::Deploy { repo_uuid, .. } = target.kind {
        let rec = state
            .store
            .get_repo_by_uuid(repo_uuid)?
            .ok_or_else(|| VecoError::NotFound("owning repository not found".into()))?;
        let rp = RepoPath::parse(&rec.path)?;
        authorize(&state, &caller, "repo:admin", &rp, None)?;
    }
    let removed = state.store.delete_ssh_key(&target.id.to_string())?;
    Ok(Json(serde_json::to_value(removed)?))
}

#[derive(Deserialize)]
struct CreateTokenReq {
    name: String,
    scopes: Vec<String>,
    #[serde(default)]
    repos: BTreeMap<String, VecoRepoPerm>,
    #[serde(default)]
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(default)]
    expires_in_days: Option<u32>,
}

#[derive(Deserialize, Default)]
struct ListTokensQuery {
    #[serde(default)]
    scope: Option<String>,
}

async fn list_tokens(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<ListTokensQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let p = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let can_list_all = p.is_admin();
    let Principal::User { username, .. } = p else {
        return Err(VecoError::Unauthorized("login required".into()).into());
    };
    let scope_filter = q
        .scope
        .as_deref()
        .map(|s| s.trim().trim_matches('/').to_owned())
        .filter(|s| !s.is_empty());
    let tokens: Vec<Value> = state
        .store
        .list_tokens()?
        .iter()
        .filter(|t| can_list_all || t.username == username)
        .filter(|t| {
            let Some(ref sf) = scope_filter else {
                return true;
            };
            let Some(ref grants) = t.repo_grants else {
                return false;
            };
            grants
                .keys()
                .any(|pat| pat == sf || oath::claims::glob_matches(pat, sf))
        })
        .map(sanitize_token)
        .collect();
    Ok(Json(Value::Array(tokens)))
}

async fn create_token(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<CreateTokenReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = ctx.principal.is_admin();
    let Principal::User {
        username,
        token_scopes,
        repo_grants,
        ..
    } = ctx.principal
    else {
        return Err(VecoError::Unauthorized("login required".into()).into());
    };
    if !is_admin && repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
        return Err(VecoError::Forbidden("repo-scoped tokens cannot create PATs".into()).into());
    }
    // Require admin token scope when creating tokens via PAT.
    if let Some(ref caller_scopes) = token_scopes
        && !caller_scopes.contains(&TokenScope::Admin)
    {
        return Err(VecoError::Forbidden(
            "creating tokens via PAT requires admin token scope".into(),
        )
        .into());
    }
    let requested_exp = req.expires_at.or_else(|| {
        req.expires_in_days
            .filter(|&d| d > 0)
            .map(|d| chrono::Utc::now() + chrono::Duration::days(i64::from(d)))
    });
    let effective_expires_at = match (requested_exp, ctx.expires_at) {
        (req_exp, Some(caller_ts)) => {
            if caller_ts <= chrono::Utc::now().timestamp() {
                return Err(VecoError::Unauthorized("caller token expired".into()).into());
            }
            let caller_dt = chrono::DateTime::from_timestamp(caller_ts, 0)
                .ok_or_else(|| VecoError::Internal("invalid caller expiration timestamp".into()))?;
            Some(match req_exp {
                Some(dt) => dt.min(caller_dt),
                None => caller_dt,
            })
        }
        (req_exp, None) => req_exp,
    };
    let scopes: Result<Vec<TokenScope>> = req.scopes.iter().map(|s| TokenScope::parse(s)).collect();
    let repo_grants = if req.repos.is_empty() {
        None
    } else {
        Some(req.repos)
    };
    let (raw, rec) = state.auth.create_token_with_grants(
        &username,
        &req.name,
        scopes?,
        effective_expires_at,
        Some(is_admin),
        repo_grants,
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "token": raw, "record": sanitize_token(&rec) })),
    ))
}

async fn revoke_token(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let p = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let can_admin = p.is_admin();
    let Principal::User {
        username,
        token_scopes,
        repo_grants,
        ..
    } = p
    else {
        return Err(VecoError::Unauthorized("login required".into()).into());
    };
    if !can_admin && repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
        return Err(VecoError::Forbidden("repo-scoped tokens cannot revoke PATs".into()).into());
    }
    if let Some(ref caller_scopes) = token_scopes
        && !caller_scopes.contains(&TokenScope::Admin)
    {
        return Err(VecoError::Forbidden(
            "revoking tokens via PAT requires admin token scope".into(),
        )
        .into());
    }
    let tok = state
        .store
        .list_tokens()?
        .into_iter()
        .find(|t| t.id.to_string() == id || t.prefix == id)
        .ok_or_else(|| VecoError::NotFound(format!("token not found: {id}")))?;
    if !can_admin && tok.username != username {
        return Err(VecoError::Forbidden("cannot revoke another user's token".into()).into());
    }
    let removed = state.store.revoke_token(&tok.id.to_string())?;
    Ok(Json(sanitize_token(&removed)))
}

#[derive(Deserialize)]
struct CreateOrgReq {
    name: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    visibility: OrgVisibility,
}

#[derive(Deserialize)]
struct OrgMemberReq {
    username: String,
    #[serde(default)]
    role: OrgRole,
}

#[derive(Deserialize)]
struct OrgTeamReq {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    permission: TeamPermission,
}

async fn list_orgs(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let visible: Vec<_> = state
        .store
        .list_orgs()?
        .into_iter()
        .filter(|o| org_visible_to(o, &caller))
        .collect();
    Ok(Json(serde_json::to_value(visible)?))
}

async fn get_org(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let org = state
        .store
        .get_org(&name)?
        .ok_or_else(|| VecoError::NotFound(format!("org not found: {name}")))?;
    if !org_visible_to(&org, &caller) {
        return Err(VecoError::NotFound(format!("org not found: {name}")).into());
    }
    let mut val = serde_json::to_value(&org)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "has_repo".into(),
            Value::Bool(container_repo_visible(&state, &caller, &org.name)),
        );
    }
    Ok(Json(val))
}

async fn create_org(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<CreateOrgReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let p = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = p.is_admin();
    let Principal::User {
        username,
        token_scopes,
        repo_grants,
        ..
    } = p
    else {
        return Err(VecoError::Unauthorized("login required".into()).into());
    };
    if !is_admin && repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
        return Err(
            VecoError::Forbidden("repo-scoped tokens cannot create organizations".into()).into(),
        );
    }
    if let Some(ref scopes) = token_scopes
        && !scopes.iter().any(|s| s.allows_action("org:create"))
    {
        return Err(VecoError::Forbidden("token scope denies org creation".into()).into());
    }
    let org = state.store.create_org(
        &req.name,
        req.display_name.as_deref(),
        req.description.as_deref(),
        req.visibility,
        Some(&username),
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(org)?)))
}

#[derive(Deserialize)]
struct EditOrgReq {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    visibility: Option<OrgVisibility>,
}

async fn edit_org(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<EditOrgReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = caller.is_admin();
    let Principal::User {
        ref username,
        ref token_scopes,
        ref repo_grants,
        ..
    } = caller
    else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    if !is_admin && repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
        return Err(
            VecoError::Forbidden("repo-scoped tokens cannot edit organizations".into()).into(),
        );
    }
    if let Some(scopes) = token_scopes
        && !scopes
            .iter()
            .any(|s| matches!(s, TokenScope::OrgAdmin | TokenScope::Admin))
    {
        return Err(VecoError::Forbidden("token scope denies org editing".into()).into());
    }
    let org = state
        .store
        .get_org(&name)?
        .ok_or_else(|| VecoError::NotFound(format!("org not found: {name}")))?;
    let is_owner = org
        .members
        .iter()
        .any(|m| m.username.eq_ignore_ascii_case(username) && m.role == OrgRole::Owner);
    if !is_admin && !is_owner {
        return Err(VecoError::Forbidden("organization owner or admin required".into()).into());
    }
    let updated = state.store.update_org(
        &name,
        req.display_name.as_deref(),
        req.description.as_deref(),
        req.visibility,
    )?;
    Ok(Json(serde_json::to_value(updated)?))
}

async fn delete_org(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let removed = state.store.delete_org(&name)?;
    Ok(Json(serde_json::to_value(removed)?))
}

async fn add_org_member(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<OrgMemberReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let org = state.store.add_org_member(&name, &req.username, req.role)?;
    Ok(Json(serde_json::to_value(org)?))
}

async fn create_org_team(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<OrgTeamReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let team = state.store.create_org_team(
        &name,
        &req.name,
        req.description.as_deref(),
        req.permission,
    )?;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(team)?)))
}

async fn remove_org_member(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((name, username)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let org = state.store.remove_org_member(&name, &username)?;
    Ok(Json(serde_json::to_value(org)?))
}

async fn delete_org_team(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((name, team)): Path<(String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let removed = state.store.delete_org_team(&name, &team)?;
    Ok(Json(serde_json::to_value(removed)?))
}

#[derive(Deserialize)]
struct TeamMemberReq {
    username: String,
}

async fn add_org_team_member(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((name, team)): Path<(String, String)>,
    Json(req): Json<TeamMemberReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let updated = state.store.add_team_member(&name, &team, &req.username)?;
    Ok(Json(serde_json::to_value(updated)?))
}

async fn remove_org_team_member(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path((name, team, username)): Path<(String, String, String)>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let updated = state.store.remove_team_member(&name, &team, &username)?;
    Ok(Json(serde_json::to_value(updated)?))
}

// -----------------------------------------------------------------------------
// Repos, Trash & Folders
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
struct RepoListQuery {
    #[serde(default)]
    namespace: Option<String>,
}

#[derive(Deserialize)]
struct CreateRepoReq {
    path: String,
    #[serde(default)]
    private: Option<bool>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    default_branch: Option<String>,
    #[serde(default)]
    template: Option<String>,
}

async fn list_repos(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Query(q): Query<RepoListQuery>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());

    let raw = match q.namespace {
        Some(ns) => state
            .store
            .list_repos_in_subtree(&NamespacePath::parse(&ns)?)?,
        None => state.store.list_repos()?,
    };
    let mut visible = Vec::new();
    for r in raw {
        if let Ok(rp) = RepoPath::parse(&r.path)
            && acl
                .evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: "repo:read".into(),
                    path: rp.clone(),
                    ref_name: None,
                    repo: Some(r.clone()),
                })?
                .allowed
        {
            let mut sanitized = r;
            if !principal.is_admin()
                && !acl
                    .evaluate(&AuthzRequest {
                        principal: principal.clone(),
                        action: "webhook:admin".into(),
                        path: rp.clone(),
                        ref_name: None,
                        repo: None,
                    })?
                    .allowed
            {
                sanitized.webhooks.clear();
            }
            if !principal.is_admin()
                && !acl
                    .evaluate(&AuthzRequest {
                        principal: principal.clone(),
                        action: "mirror:admin".into(),
                        path: rp,
                        ref_name: None,
                        repo: None,
                    })?
                    .allowed
            {
                sanitized.mirrors.clear();
            }
            visible.push(sanitized);
        }
    }
    visible.sort_by(|a, b| {
        b.last_activity_at()
            .cmp(&a.last_activity_at())
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(Json(serde_json::to_value(visible)?))
}

async fn create_repo(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<CreateRepoReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let rp = RepoPath::parse(&req.path)?;
    authorize(&state, &principal, "repo:create", &rp, None)?;
    let rec = if let Some(ref tmpl_raw) = req.template {
        let tmpl = RepoPath::parse(tmpl_raw)?;
        authorize(&state, &principal, "repo:read", &tmpl, None)?;
        let actor = principal.username().unwrap_or("veco").to_string();
        let author = CommitAuthor {
            name: actor.clone(),
            email: format!("{actor}@{}", state.config.domain),
        };
        state.repos.create_from_template(
            &tmpl,
            &rp,
            req.private,
            req.description.as_deref(),
            req.default_branch.as_deref(),
            &author,
        )?
    } else {
        state.repos.create_repo(
            &rp,
            req.private,
            req.description.as_deref(),
            req.default_branch.as_deref(),
        )?
    };
    Ok((StatusCode::CREATED, Json(serde_json::to_value(rec)?)))
}

async fn list_trash(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());
    let mut visible = Vec::new();
    for e in state.store.list_trash()? {
        if let Ok(rp) = RepoPath::parse(&e.original_path)
            && acl
                .evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: "repo:restore".into(),
                    path: rp,
                    ref_name: None,
                    repo: None,
                })?
                .allowed
        {
            visible.push(e);
        }
    }
    Ok(Json(serde_json::to_value(visible)?))
}

#[derive(Deserialize, Default)]
struct RestoreReq {
    #[serde(default)]
    to: Option<String>,
}

async fn restore_trash(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<RestoreReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let entry = state
        .store
        .find_trash(&id)?
        .ok_or_else(|| VecoError::NotFound(format!("trash entry not found: {id}")))?;
    let target = body
        .and_then(|b| b.0.to)
        .as_deref()
        .map(RepoPath::parse)
        .transpose()?;
    let orig_path = RepoPath::parse(&entry.original_path)?;
    authorize(&state, &principal, "repo:restore", &orig_path, None)?;
    if let Some(ref dst) = target
        && dst.canonical() != orig_path.canonical()
    {
        authorize(&state, &principal, "repo:create", dst, None)?;
    }
    let rec = state.repos.restore_repo(&id, target.as_ref())?;
    let effective_rp = target.as_ref().unwrap_or(&orig_path);
    let sanitized = sanitize_repo_record(&state, &principal, effective_rp, rec)?;
    Ok(Json(serde_json::to_value(sanitized)?))
}

async fn purge_trash(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let entry = state
        .store
        .find_trash(&id)?
        .ok_or_else(|| VecoError::NotFound(format!("trash entry not found: {id}")))?;
    let rp = RepoPath::parse(&entry.original_path)?;
    authorize(&state, &principal, "repo:purge", &rp, None)?;
    let purged = state.repos.purge_trash(&id)?;
    Ok(Json(serde_json::to_value(purged)?))
}

#[derive(Deserialize)]
struct FolderQuery {
    #[serde(default)]
    path: Option<String>,
}

#[derive(Deserialize)]
struct MkdirReq {
    path: String,
}

async fn list_folders(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<FolderQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());

    let ns = q.path.as_deref().map(NamespacePath::parse).transpose()?;
    let raw = state.repos.folder_ls(ns.as_ref())?;
    let mut visible = Vec::new();
    for entry in raw {
        if entry.kind == "repo" {
            if let Ok(rp) = RepoPath::parse(&entry.path)
                && acl
                    .evaluate(&AuthzRequest {
                        principal: principal.clone(),
                        action: "repo:read".into(),
                        path: rp,
                        ref_name: None,
                        repo: None,
                    })?
                    .allowed
            {
                visible.push(entry);
            }
        } else if let Ok(sub_ns) = NamespacePath::parse(&entry.path) {
            let synthetic = RepoPath::parse(&format!("{}/placeholder", sub_ns.canonical()))?;
            let direct_ok = acl
                .evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: "folder:read".into(),
                    path: synthetic,
                    ref_name: None,
                    repo: None,
                })?
                .allowed;
            let has_visible_repo = if direct_ok {
                true
            } else {
                state
                    .store
                    .list_repos_in_subtree(&sub_ns)?
                    .into_iter()
                    .any(|r| {
                        RepoPath::parse(&r.path).is_ok_and(|rp| {
                            acl.evaluate(&AuthzRequest {
                                principal: principal.clone(),
                                action: "repo:read".into(),
                                path: rp,
                                ref_name: None,
                                repo: Some(r),
                            })
                            .is_ok_and(|d| d.allowed)
                        })
                    })
            };
            if has_visible_repo {
                visible.push(entry);
            }
        }
    }
    Ok(Json(serde_json::to_value(visible)?))
}

async fn mkdir_folder(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<MkdirReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let ns = NamespacePath::parse(&req.path)?;
    let synthetic_rp = RepoPath::parse(&format!("{}/placeholder", ns.canonical()))?;
    authorize(&state, &principal, "folder:create", &synthetic_rp, None)?;
    let disk = state.repos.folder_mkdir(&ns)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "path": ns.canonical(), "disk_path": disk })),
    ))
}

#[derive(Deserialize)]
struct MoveFolderReq {
    src: String,
    dst: String,
}

async fn mv_folder(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<MoveFolderReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let from = NamespacePath::parse(&req.src)?;
    let to = NamespacePath::parse(&req.dst)?;
    let src_rp = RepoPath::parse(&format!("{}/placeholder", from.canonical()))?;
    let dst_rp = RepoPath::parse(&format!("{}/placeholder", to.canonical()))?;
    authorize(&state, &principal, "folder:move", &src_rp, None)?;
    authorize(&state, &principal, "folder:create", &dst_rp, None)?;
    let moved_repos = state.repos.folder_mv(&from, &to)?;
    Ok(Json(json!({
        "from": from.canonical(),
        "to": to.canonical(),
        "moved_repos": moved_repos,
    })))
}

async fn rm_folder(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<FolderQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let raw = q
        .path
        .as_deref()
        .ok_or_else(|| VecoError::InvalidInput("missing ?path=<folder>".into()))?;
    let ns = NamespacePath::parse(raw)?;
    let synthetic_rp = RepoPath::parse(&format!("{}/placeholder", ns.canonical()))?;
    authorize(&state, &principal, "folder:delete", &synthetic_rp, None)?;
    state.repos.folder_rm(&ns)?;
    Ok(Json(json!({ "removed": ns.canonical() })))
}

// -----------------------------------------------------------------------------
// ACL, Search, Radicle Global
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
struct AclCheckReq {
    principal: String,
    action: String,
    path: String,
    #[serde(default)]
    ref_name: Option<String>,
}

async fn acl_check(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<AclCheckReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let eval_principal = if caller.is_admin() {
        crate::cli::acl::resolve_principal(&req.principal, &state.store)?
    } else {
        if matches!(caller, Principal::Anonymous) {
            return Err(VecoError::Unauthorized("authentication required".into()).into());
        }
        let requested = crate::cli::acl::resolve_principal(&req.principal, &state.store)?;
        let same_user = caller
            .username()
            .zip(requested.username())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
        if !same_user {
            return Err(VecoError::Forbidden(
                "checking permissions for another principal requires admin privileges".into(),
            )
            .into());
        }
        caller.clone()
    };
    let rp = RepoPath::parse(&req.path)?;
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());
    let mut dec = acl.evaluate(&AuthzRequest {
        principal: eval_principal.clone(),
        action: req.action,
        path: rp.clone(),
        ref_name: req.ref_name,
        repo: None,
    })?;
    if !caller.is_admin() {
        let can_read_repo = acl
            .evaluate(&AuthzRequest {
                principal: eval_principal,
                action: "repo:read".into(),
                path: rp,
                ref_name: None,
                repo: None,
            })?
            .allowed;
        if !can_read_repo {
            dec.trace.clear();
            dec.requirements = Default::default();
            if !dec.allowed && dec.reason == DecisionReason::ArchivedLock {
                dec.reason = DecisionReason::DefaultDeny;
            }
        }
    }
    Ok(Json(serde_json::to_value(dec)?))
}

#[derive(Deserialize)]
struct AclEffectiveReq {
    principal: String,
    path: String,
    #[serde(default)]
    ref_name: Option<String>,
}

async fn acl_effective(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<AclEffectiveReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let eval_principal = if caller.is_admin() {
        crate::cli::acl::resolve_principal(&req.principal, &state.store)?
    } else {
        if matches!(caller, Principal::Anonymous) {
            return Err(VecoError::Unauthorized("authentication required".into()).into());
        }
        let requested = crate::cli::acl::resolve_principal(&req.principal, &state.store)?;
        let same_user = caller
            .username()
            .zip(requested.username())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
        if !same_user {
            return Err(VecoError::Forbidden(
                "checking permissions for another principal requires admin privileges".into(),
            )
            .into());
        }
        caller
    };
    let rp = RepoPath::parse(&req.path)?;
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());
    let map = acl.effective_permissions(&eval_principal, &rp, req.ref_name)?;
    Ok(Json(serde_json::to_value(map)?))
}

#[derive(Deserialize)]
struct AclGrantReq {
    id: String,
    principals: Vec<String>,
    paths: Vec<String>,
    actions: Vec<String>,
    #[serde(default)]
    refs: Vec<String>,
    #[serde(default)]
    deny: bool,
    #[serde(default)]
    bypass: Vec<String>,
}

async fn acl_grant(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<AclGrantReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rule = crate::acl::PolicyRule {
        id: req.id,
        principals: req.principals,
        paths: req.paths,
        refs: req.refs,
        actions: req.actions,
        effect: if req.deny {
            crate::acl::Effect::Deny
        } else {
            crate::acl::Effect::Allow
        },
        bypass: req.bypass,
        require_approvals: None,
        require_ci: None,
        require_signed_commits: None,
        require_codeowners: None,
        commit_message_regex: None,
    };
    Policy::mutate_locked(&state.config.state_dir, &state.config.policy_path(), |p| {
        p.upsert_rule(rule.clone())
    })?;
    Ok(Json(serde_json::to_value(rule)?))
}

#[derive(Deserialize)]
struct AclRevokeReq {
    id: String,
}

async fn acl_revoke(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<AclRevokeReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let removed =
        Policy::mutate_locked(&state.config.state_dir, &state.config.policy_path(), |p| {
            p.remove_rule(&req.id)
        })?;
    Ok(Json(serde_json::to_value(removed)?))
}

async fn acl_revoke_path(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    acl_revoke(
        State(state),
        Extension(via_unix),
        Extension(peer_ip),
        headers,
        Json(AclRevokeReq { id }),
    )
    .await
}

#[derive(Deserialize, Default)]
struct PolicyValidateReq {
    #[serde(default)]
    toml: Option<String>,
}

async fn acl_policy_validate(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    body: Option<Json<PolicyValidateReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let policy = match body.and_then(|b| b.0.toml) {
        Some(raw) => Policy::from_toml(&raw)?,
        None => Policy::load_or_default(&state.config.policy_path())?,
    };
    Ok(Json(json!({
        "valid": true,
        "rules": policy.rules.len(),
        "groups": policy.groups.len(),
    })))
}

async fn acl_policy_diff(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<PolicyPutReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let current = Policy::load_or_default(&state.config.policy_path())?.to_toml()?;
    let candidate = Policy::from_toml(&req.toml)?.to_toml()?;
    let diff = crate::cli::acl::simple_line_diff(&current, &candidate);
    Ok(Json(json!({
        "changed": current != candidate,
        "diff": diff,
    })))
}

async fn acl_policy_get(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    Ok(Json(json!({
        "policy": policy,
        "toml": policy.to_toml()?,
    })))
}

#[derive(Deserialize)]
struct PolicyPutReq {
    toml: String,
}

async fn acl_policy_put(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<PolicyPutReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let policy = Policy::from_toml(&req.toml)?;
    policy.save_locked(&state.config.state_dir, &state.config.policy_path())?;
    Ok(Json(serde_json::to_value(policy)?))
}

#[derive(Deserialize)]
struct AuditQueryParams {
    #[serde(default)]
    principal: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    denied_only: bool,
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    50
}

async fn acl_audit(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<AuditQueryParams>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let entries = AuditLog::new(&state.config.state_dir).query(&AuditFilter {
        principal: q.principal,
        path: q.path,
        action: q.action,
        denied_only: q.denied_only,
        limit: q.limit.clamp(1, 500),
    })?;
    Ok(Json(serde_json::to_value(entries)?))
}

#[derive(Deserialize)]
struct CodeSearchParams {
    q: String,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    commits: bool,
    #[serde(default)]
    regex: bool,
    #[serde(default = "default_limit")]
    limit: usize,
}

async fn code_search(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(params): Query<CodeSearchParams>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());

    let candidate_repos = match params.repo {
        Some(ref p) => {
            let rp = RepoPath::parse(p)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            vec![rec]
        }
        None => state.store.list_repos()?,
    };

    let mut targets = Vec::new();
    for rec in candidate_repos {
        if let Ok(rp) = RepoPath::parse(&rec.path)
            && acl
                .evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: "repo:read".into(),
                    path: rp.clone(),
                    ref_name: None,
                    repo: Some(rec.clone()),
                })?
                .allowed
        {
            let disk = rp.bare_disk_path(&state.config.repos_dir);
            if disk.exists() {
                targets.push(SearchTarget {
                    repo_path: rec.path,
                    bare_dir: disk,
                });
            }
        }
    }

    let opts = SearchOptions {
        query: params.q,
        is_regex: params.regex,
        search_commits: params.commits,
        rev: None,
        limit: params.limit.clamp(1, 500),
    };
    let hits = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::task::spawn_blocking(move || search_repos(&targets, &opts)),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("code search timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("code search task failed: {e}")))??;
    Ok(Json(serde_json::to_value(hits)?))
}

#[derive(Deserialize, Default)]
struct ActivityHeatmapParams {
    #[serde(default)]
    public_only: bool,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    days: Option<u32>,
}

async fn activity_heatmap(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(params): Query<ActivityHeatmapParams>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());

    let owner_clean = params
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let mut candidate_repos = match owner_clean.as_deref() {
        Some(ns) => state
            .store
            .list_repos_in_subtree(&NamespacePath::parse(ns)?)?,
        None => state.store.list_repos()?,
    };
    candidate_repos.sort_by_key(|a| std::cmp::Reverse(a.last_activity_at()));

    let mut bare_dirs = Vec::new();
    for rec in candidate_repos {
        if params.public_only && rec.private {
            continue;
        }
        if bare_dirs.len() >= 30 {
            break;
        }
        if let Ok(rp) = RepoPath::parse(&rec.path)
            && acl
                .evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: "repo:read".into(),
                    path: rp.clone(),
                    ref_name: None,
                    repo: Some(rec),
                })?
                .allowed
        {
            let disk = rp.bare_disk_path(&state.config.repos_dir);
            if disk.exists() {
                bare_dirs.push(disk);
            }
        }
    }

    let days = params.days.unwrap_or(365).clamp(7, 365);
    let owner_for_task = owner_clean.clone();
    let heatmap = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::task::spawn_blocking(move || {
            let mut dailies = Vec::with_capacity(bare_dirs.len());
            for bare in &bare_dirs {
                if let Ok(pulse) = build_repo_pulse(bare, None, days) {
                    dailies.push(pulse.daily);
                }
            }
            aggregate_activity_heatmap(owner_for_task, days, &dailies)
        }),
    )
    .await
    .map_err(|_| VecoError::ServiceUnavailable("activity heatmap timed out".into()))?
    .map_err(|e| VecoError::Internal(format!("activity heatmap task failed: {e}")))?;

    Ok(Json(serde_json::to_value(heatmap)?))
}

fn ensure_radicle_read_access(
    state: &AppState,
    headers: &HeaderMap,
    via_unix: bool,
    peer_ip: Option<IpAddr>,
) -> Result<Principal> {
    let caller = extract_principal_with_peer(headers, via_unix, peer_ip, state)?;
    let public_allowed = state.config.radicle.enabled
        && state.config.radicle.web.enabled
        && state.config.radicle.web.public_read;
    if !public_allowed {
        match &caller {
            Principal::Anonymous => {
                return Err(VecoError::Unauthorized("authentication required".into()));
            }
            Principal::DeployKey { .. }
            | Principal::User {
                repo_grants: Some(_),
                ..
            } => {
                return Err(VecoError::Forbidden(
                    "scoped tokens cannot access node-wide radicle endpoints".into(),
                ));
            }
            Principal::User {
                token_scopes: Some(scopes),
                ..
            } if !scopes.iter().any(|s| {
                matches!(
                    s,
                    TokenScope::Admin
                        | TokenScope::RepoRead
                        | TokenScope::RepoWrite
                        | TokenScope::RadicleAdmin
                )
            }) =>
            {
                return Err(VecoError::Forbidden(
                    "token lacks read scope for radicle endpoints".into(),
                ));
            }
            _ => {}
        }
    }
    Ok(caller)
}

fn serialize_radicle_status_for_caller(
    status: &crate::radicle::RadicleStatus,
    is_admin: bool,
) -> Result<Value> {
    if is_admin {
        Ok(serde_json::to_value(status)?)
    } else {
        Ok(json!({
            "enabled": status.enabled,
            "nid": status.nid,
            "node_online": status.node_online,
            "seeds": Vec::<String>::new(),
            "repo": status.repo,
            "seeding_policy": status.seeding_policy,
            "seeding_scope": status.seeding_scope,
            "external_addresses": status.external_addresses,
            "relay": status.relay,
            "onion_mode": status.onion_mode,
            "i2p_mode": status.i2p_mode,
            "connected_peers": status.connected_peers,
            "inbound_peers": status.inbound_peers,
            "outbound_peers": status.outbound_peers,
            "seeded_repos": status.seeded_repos,
            "external_seeded_repos": status.external_seeded_repos,
            "followed_peers": 0,
            "routing_entries": status.routing_entries,
            "pinned_repos": status.pinned_repos,
        }))
    }
}

async fn rad_status(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_radicle_read_access(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rad = state.radicle.clone();
    let status = tokio::task::spawn_blocking(move || rad.status_for_caller(None, is_admin))
        .await
        .map_err(|e| VecoError::Internal(format!("radicle status join error: {e}")))??;
    Ok(Json(serialize_radicle_status_for_caller(
        &status, is_admin,
    )?))
}

fn require_radicle_node_admin(
    state: &AppState,
    headers: &HeaderMap,
    via_unix: bool,
    peer_ip: Option<IpAddr>,
) -> Result<Principal> {
    let p = extract_principal_with_peer(headers, via_unix, peer_ip, state)?;
    if matches!(p, Principal::Anonymous) {
        return Err(VecoError::Unauthorized("authentication required".into()));
    }
    if p.is_admin() {
        return Ok(p);
    }
    Err(VecoError::Forbidden(
        "radicle node administration requires administrator privileges".into(),
    ))
}

async fn rad_sessions(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let sessions = tokio::task::spawn_blocking(move || rad.list_sessions())
        .await
        .map_err(|e| VecoError::Internal(format!("radicle sessions join error: {e}")))??;
    Ok(Json(serde_json::to_value(sessions)?))
}

#[derive(Deserialize)]
struct RadConnectReq {
    addr: String,
    #[serde(default)]
    persistent: bool,
}

async fn rad_connect(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<RadConnectReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let addr = req.addr;
    let persistent = req.persistent;
    let sess = tokio::task::spawn_blocking(move || rad.connect_peer_opts(&addr, persistent))
        .await
        .map_err(|e| VecoError::Internal(format!("radicle connect join error: {e}")))??;
    Ok(Json(serde_json::to_value(sess)?))
}

#[derive(Deserialize)]
struct RadDisconnectReq {
    nid: String,
}

async fn rad_disconnect(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<RadDisconnectReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let nid = req.nid.clone();
    match tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || rad.disconnect_peer(&nid)),
    )
    .await
    {
        Ok(Ok(res)) => res?,
        Ok(Err(e)) => {
            return Err(VecoError::Internal(format!("radicle disconnect join error: {e}")).into());
        }
        Err(_) => {
            return Err(VecoError::Radicle("disconnect timed out waiting for peer".into()).into());
        }
    }
    Ok(Json(json!({ "disconnected": req.nid })))
}

async fn rad_repos(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_radicle_read_access(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rad = state.radicle.clone();
    let mut repos = tokio::task::spawn_blocking(move || rad.list_seeded_repos())
        .await
        .map_err(|e| VecoError::Internal(format!("radicle repos join error: {e}")))??;
    if !is_admin {
        repos.retain(|r| r.visibility != "private");
    }
    Ok(Json(serde_json::to_value(repos)?))
}

#[derive(Deserialize)]
struct RadSeedReq {
    rid: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    fetch: bool,
}

async fn rad_seed_external(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<RadSeedReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let scope = crate::radicle::sync::parse_rad_scope(req.scope.as_deref())?;
    let rad = state.radicle.clone();
    let rid = req.rid;
    let fetch = req.fetch;
    let (repo, fetch_report) =
        tokio::task::spawn_blocking(move || rad.seed_external(&rid, scope, fetch))
            .await
            .map_err(|e| VecoError::Internal(format!("radicle seed join error: {e}")))??;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "repo": repo, "fetch": fetch_report })),
    ))
}

async fn rad_unseed_external(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let rid_clone = rid.clone();
    let removed = tokio::task::spawn_blocking(move || rad.unseed_external(&rid_clone))
        .await
        .map_err(|e| VecoError::Internal(format!("radicle unseed join error: {e}")))??;
    Ok(Json(json!({ "rid": rid, "unseeded": removed })))
}

#[derive(Deserialize)]
struct RadFetchReq {
    rid: String,
    #[serde(default)]
    from: Option<String>,
}

async fn rad_fetch_rid(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<RadFetchReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let rid = req.rid;
    let from = req.from;
    let report = tokio::task::spawn_blocking(move || rad.fetch_rid(&rid, from.as_deref()))
        .await
        .map_err(|e| VecoError::Internal(format!("radicle fetch join error: {e}")))??;
    Ok(Json(serde_json::to_value(report)?))
}

#[derive(Deserialize, Default)]
struct RadReconcileReq {
    #[serde(default)]
    reinit_missing: bool,
}

async fn rad_reconcile(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    body: Option<Json<RadReconcileReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let reinit_missing = body.map(|b| b.0.reinit_missing).unwrap_or(false);
    let rad = state.radicle.clone();
    let report = tokio::task::spawn_blocking(move || rad.reconcile_published_repos(reinit_missing))
        .await
        .map_err(|e| VecoError::Internal(format!("radicle reconcile join error: {e}")))??;
    Ok(Json(serde_json::to_value(report)?))
}

async fn rad_following(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let list = tokio::task::spawn_blocking(move || rad.list_followed_peers())
        .await
        .map_err(|e| VecoError::Internal(format!("radicle following join error: {e}")))??;
    Ok(Json(serde_json::to_value(list)?))
}

#[derive(Deserialize)]
struct RadFollowReq {
    nid: String,
    #[serde(default)]
    alias: Option<String>,
}

async fn rad_follow_peer(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<RadFollowReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let entry =
        tokio::task::spawn_blocking(move || rad.follow_peer(&req.nid, req.alias.as_deref()))
            .await
            .map_err(|e| VecoError::Internal(format!("radicle follow join error: {e}")))??;
    Ok(Json(serde_json::to_value(entry)?))
}

async fn rad_unfollow_peer(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(nid): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let nid_clone = nid.clone();
    let removed = tokio::task::spawn_blocking(move || rad.unfollow_peer(&nid_clone))
        .await
        .map_err(|e| VecoError::Internal(format!("radicle unfollow join error: {e}")))??;
    Ok(Json(json!({ "nid": nid, "unfollowed": removed })))
}

#[derive(Deserialize)]
struct RadBlockReq {
    nid: String,
}

async fn rad_block_peer(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<RadBlockReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let entry = tokio::task::spawn_blocking(move || rad.block_peer(&req.nid))
        .await
        .map_err(|e| VecoError::Internal(format!("radicle block join error: {e}")))??;
    Ok(Json(serde_json::to_value(entry)?))
}

async fn rad_announce_inventory(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let announced = tokio::task::spawn_blocking(move || rad.announce_inventory())
        .await
        .map_err(|e| VecoError::Internal(format!("radicle inventory join error: {e}")))??;
    Ok(Json(json!({ "announced": announced })))
}

async fn rad_seeds(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    Ok(Json(serde_json::to_value(
        &state.config.radicle.default_seeds,
    )?))
}

async fn rad_nid(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = ensure_radicle_read_access(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let nid = tokio::task::spawn_blocking(move || rad.nid())
        .await
        .map_err(|e| VecoError::Internal(format!("radicle nid join error: {e}")))??;
    Ok(Json(json!({ "nid": nid })))
}

async fn rad_repo_seeds(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_radicle_read_access(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rad = state.radicle.clone();
    let seeds = tokio::task::spawn_blocking(move || rad.repo_seeds_for(&rid, is_admin))
        .await
        .map_err(|e| VecoError::Internal(format!("radicle repo_seeds join error: {e}")))??;
    Ok(Json(serde_json::to_value(seeds)?))
}

#[derive(Deserialize, Default)]
struct RadRoutingQuery {
    #[serde(default)]
    rid: Option<String>,
    #[serde(default)]
    nid: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn rad_routing(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<RadRoutingQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = ensure_radicle_read_access(&state, &headers, via_unix.0, peer_ip.0)?;
    let is_admin = caller.is_admin();
    let rad = state.radicle.clone();
    let limit = q.limit.unwrap_or(100);
    let entries = tokio::task::spawn_blocking(move || {
        rad.routing_table_for(q.rid.as_deref(), q.nid.as_deref(), limit, is_admin)
    })
    .await
    .map_err(|e| VecoError::Internal(format!("radicle routing join error: {e}")))??;
    Ok(Json(serde_json::to_value(entries)?))
}

async fn rad_debug(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let _ = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let rad = state.radicle.clone();
    let info = tokio::task::spawn_blocking(move || rad.debug_info())
        .await
        .map_err(|e| VecoError::Internal(format!("radicle debug join error: {e}")))??;
    Ok(Json(info))
}

#[derive(Deserialize)]
struct RadImportReq {
    target_path: String,
    #[serde(default)]
    private: bool,
}

async fn rad_import_external(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rid): Path<String>,
    Json(req): Json<RadImportReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let caller = require_radicle_node_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let target_rp = RepoPath::parse(&req.target_path)?;
    authorize(&state, &caller, "repo:create", &target_rp, None)?;
    let rad = state.radicle.clone();
    let bus = state.bus.clone();
    let private = req.private;
    let allow_private = caller.is_admin();
    let rec = tokio::task::spawn_blocking(move || {
        rad.import_external_rid(&rid, &target_rp, private, allow_private, bus)
    })
    .await
    .map_err(|e| VecoError::Internal(format!("radicle import join error: {e}")))??;
    Ok((StatusCode::CREATED, Json(serde_json::to_value(rec)?)))
}

async fn list_all_mirrors(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let eng = crate::mirror::MirrorEngine::new(state.config.clone(), state.store.clone());
    let mut visible = Vec::new();
    for (repo_path, link) in eng.list_mirrors(None)? {
        if let Ok(rp) = RepoPath::parse(&repo_path)
            && authorize(&state, &caller, "mirror:admin", &rp, None).is_ok()
        {
            visible.push((repo_path, link));
        }
    }
    Ok(Json(serde_json::to_value(visible)?))
}

async fn doctor_check(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    Ok(Json(serde_json::to_value(crate::maint::run_doctor(
        &state.config,
        &state.store,
    )?)?))
}

async fn storage_stats(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    Ok(Json(serde_json::to_value(crate::maint::compute_stats(
        &state.config,
        &state.store,
    )?)?))
}

#[derive(Deserialize, Default)]
struct MaintRepoReq {
    #[serde(default)]
    repo: Option<String>,
}

fn authorize_maint_repo(
    state: &AppState,
    headers: &HeaderMap,
    via_unix: bool,
    peer_ip: Option<IpAddr>,
    repo: Option<&str>,
) -> Result<Option<RepoPath>> {
    if let Some(r) = repo {
        let caller = extract_principal_with_peer(headers, via_unix, peer_ip, state)?;
        let rp = RepoPath::parse(r)?;
        authorize(state, &caller, "repo:admin", &rp, None)?;
        Ok(Some(rp))
    } else {
        require_admin(state, headers, via_unix, peer_ip)?;
        Ok(None)
    }
}

async fn maint_gc(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    body: Option<Json<MaintRepoReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    let repo_str = body.and_then(|b| b.0.repo);
    let rp = authorize_maint_repo(&state, &headers, via_unix.0, peer_ip.0, repo_str.as_deref())?;
    let cfg = state.config.clone();
    let store = state.store.clone();
    let res = tokio::task::spawn_blocking(move || crate::maint::run_gc(&cfg, &store, rp.as_ref()))
        .await
        .map_err(|e| VecoError::Internal(format!("gc join error: {e}")))??;
    Ok(Json(serde_json::to_value(res)?))
}

async fn maint_fsck(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    body: Option<Json<MaintRepoReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    let repo_str = body.and_then(|b| b.0.repo);
    let rp = authorize_maint_repo(&state, &headers, via_unix.0, peer_ip.0, repo_str.as_deref())?;
    let cfg = state.config.clone();
    let store = state.store.clone();
    let res =
        tokio::task::spawn_blocking(move || crate::maint::run_fsck(&cfg, &store, rp.as_ref()))
            .await
            .map_err(|e| VecoError::Internal(format!("fsck join error: {e}")))??;
    Ok(Json(serde_json::to_value(res)?))
}

async fn maint_commit_graph(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    body: Option<Json<MaintRepoReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    let repo_str = body.and_then(|b| b.0.repo);
    let rp = authorize_maint_repo(&state, &headers, via_unix.0, peer_ip.0, repo_str.as_deref())?;
    let cfg = state.config.clone();
    let store = state.store.clone();
    let res = tokio::task::spawn_blocking(move || {
        crate::maint::run_commit_graph(&cfg, &store, rp.as_ref())
    })
    .await
    .map_err(|e| VecoError::Internal(format!("commit-graph join error: {e}")))??;
    Ok(Json(serde_json::to_value(res)?))
}

#[derive(Deserialize, Default)]
struct MaintTrashPruneReq {
    #[serde(default)]
    days: Option<u64>,
}

async fn maint_trash_prune(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    body: Option<Json<MaintTrashPruneReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let days = body.and_then(|b| b.0.days);
    let purged = crate::maint::prune_trash(&state.config, &state.store, days)?;
    Ok(Json(json!({ "purged": purged, "count": purged.len() })))
}

#[derive(Deserialize, Default)]
struct MaintBackupReq {
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    upload_s3: bool,
}

async fn maint_backup(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    body: Option<Json<MaintBackupReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let filename = match req.filename {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed == "."
                || trimmed == ".."
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(VecoError::InvalidInput(
                    "backup filename must match [A-Za-z0-9._-]+ and not be '.' or '..'".into(),
                )
                .into());
            }
            trimmed.to_string()
        }
        None => {
            let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
            format!("veco-{stamp}.tar.gz")
        }
    };
    let output = state.config.state_dir.join("backups").join(filename);
    let mut rep = crate::maint::create_verified_backup(&state.config, &output)?;
    if req.upload_s3
        && let Some(ref s3_cfg) = state.config.backup.s3
    {
        let uri = crate::maint::upload_backup_to_s3(s3_cfg, &output, &rep.sha256).await?;
        rep.s3_uri = Some(uri);
    }
    Ok(Json(serde_json::to_value(rep)?))
}

#[derive(Deserialize)]
struct ProbeMirrorReq {
    url: String,
}

async fn probe_mirror_url(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<ProbeMirrorReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    require_admin(&state, &headers, via_unix.0, peer_ip.0)?;
    let eng = crate::mirror::MirrorEngine::new(state.config.clone(), state.store.clone());
    Ok(Json(serde_json::to_value(eng.probe(&req.url).await?)?))
}

#[derive(Deserialize)]
struct ReplayWebhookGlobalReq {
    delivery_id: String,
}

async fn replay_webhook_global(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<ReplayWebhookGlobalReq>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let del_id = Uuid::parse_str(req.delivery_id.trim()).map_err(|_| {
        VecoError::InvalidInput(format!("invalid delivery UUID: {}", req.delivery_id))
    })?;
    let eng = crate::webhooks::WebhookEngine::new(state.config.clone(), state.store.clone());
    let orig = eng
        .list_deliveries(None, 0)?
        .into_iter()
        .find(|d| d.id == del_id)
        .ok_or_else(|| VecoError::NotFound(format!("delivery not found: {del_id}")))?;
    let rec = state
        .store
        .get_repo_by_uuid(orig.repo_uuid)?
        .ok_or_else(|| VecoError::NotFound("owning repository not found".into()))?;
    let rp = RepoPath::parse(&rec.path)?;
    authorize(&state, &caller, "webhook:admin", &rp, None)?;
    Ok(Json(serde_json::to_value(
        eng.replay_delivery(orig.repo_uuid, del_id).await?,
    )?))
}

// -----------------------------------------------------------------------------
// Nested-path repository wildcard endpoints (`/api/v1/veco/repo/<owner/.../repo>/-/<op>`)
// -----------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct RepoOpQuery {
    #[serde(default)]
    rev: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    base: Option<String>,
    #[serde(default)]
    head: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    skip: Option<usize>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    highlight: Option<String>,
    #[serde(default)]
    revset: Option<String>,
    #[serde(default)]
    days: Option<u32>,
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    commit: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    patch_number: Option<u64>,
    #[serde(default)]
    start_line: Option<u32>,
    #[serde(default)]
    end_line: Option<u32>,
    #[serde(default)]
    max_commits: Option<usize>,
    #[serde(default)]
    top_hotspots: Option<usize>,
    #[serde(default)]
    from_rev: Option<String>,
    #[serde(default)]
    to_rev: Option<String>,
    #[serde(default)]
    from_base: Option<String>,
    #[serde(default)]
    from_head: Option<String>,
    #[serde(default)]
    to_base: Option<String>,
    #[serde(default)]
    to_head: Option<String>,
    #[serde(default)]
    change_id: Option<String>,
    #[serde(default)]
    slug: Option<String>,
}

fn split_repo_op(rest: &str) -> Result<(RepoPath, &str)> {
    let trimmed = rest.trim_matches('/');
    if let Some((repo_str, op)) = trimmed.split_once("/-/") {
        Ok((RepoPath::parse(repo_str)?, op))
    } else {
        Ok((RepoPath::parse(trimmed)?, "info"))
    }
}

async fn repo_ops_get(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rest): Path<String>,
    Query(q): Query<RepoOpQuery>,
) -> std::result::Result<Response, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let (rp, op) = split_repo_op(&rest)?;
    authorize(&state, &principal, "repo:read", &rp, None)?;
    let bare = rp.bare_disk_path(&state.config.repos_dir);

    match op {
        "watch/preset" => {
            let username = require_user_principal(&principal)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let personal = crate::workspace::PersonalStateStore::load(&state.store, &username)?;
            let preset = crate::workspace::WorkspaceEngine::effective_watch_preset(
                &personal, &rec, &username,
            )
            .unwrap_or(crate::workspace::WatchPreset::Ignore);
            Ok(Json(preset).into_response())
        }
        "info" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let sanitized = sanitize_repo_record(&state, &principal, &rp, rec)?;
            Ok(Json(sanitized).into_response())
        }
        "summary" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let sanitized = sanitize_repo_record(&state, &principal, &rp, rec.clone())?;
            let reg = LanguageRegistry::load(&state.config.state_dir)?;
            let mut summary = build_repo_summary_with_registry(&bare, sanitized, &reg)?;
            let tip_key = crate::git::summary::language_cache_key(
                summary
                    .latest_commit
                    .as_ref()
                    .map(|c| c.oid.as_str())
                    .unwrap_or("empty"),
            );
            let lang_bytes: std::collections::BTreeMap<String, (String, u64)> = summary
                .languages
                .iter()
                .map(|l| (l.language.clone(), (l.color.clone(), l.bytes)))
                .collect();
            let (top_lang, top_color) =
                match crate::git::summary::select_primary_language(&lang_bytes) {
                    Some((lang, color)) => (Some(lang), Some(color)),
                    None => (None, None),
                };
            let latest_pushed_at =
                crate::git::summary::detect_latest_commit_time(&bare, &rec.default_branch);
            if rec.primary_language_oid.as_deref() != Some(tip_key.as_str())
                || rec.pushed_at != latest_pushed_at
            {
                let _ = state.store.set_repo_language_cache(
                    rec.uuid,
                    top_lang.clone(),
                    top_color.clone(),
                    Some(tip_key.clone()),
                    latest_pushed_at,
                );
                summary.repo.primary_language = top_lang;
                summary.repo.primary_language_color = top_color;
                summary.repo.primary_language_oid = Some(tip_key);
                summary.repo.pushed_at = latest_pushed_at;
            }
            if let Some(ref mut rel) = summary.latest_release {
                let one = std::slice::from_mut(rel);
                crate::git::write::hydrate_release_links(one, &rec.release_links);
                crate::git::write::hydrate_release_meta(one, &rec.release_meta);
            }
            let policy = Policy::load_or_default(&state.config.policy_path())?;
            let canonical = rec.path.clone();
            let acl = AclEngine::new(policy.clone(), state.store.clone());
            let can_admin = acl
                .evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: "repo:admin".into(),
                    path: rp.clone(),
                    ref_name: None,
                    repo: Some(rec.clone()),
                })?
                .allowed;
            let can_write = can_admin
                || acl
                    .evaluate(&AuthzRequest {
                        principal: principal.clone(),
                        action: "repo:write".into(),
                        path: rp.clone(),
                        ref_name: None,
                        repo: Some(rec.clone()),
                    })?
                    .allowed;
            let mut val = serde_json::to_value(summary)?;
            if let Some(repo_obj) = val.get_mut("repo").and_then(Value::as_object_mut) {
                if can_write {
                    repo_obj.insert(
                        "collaborators".to_string(),
                        Value::Array(list_repo_collaborators(&policy, &canonical, can_admin)),
                    );
                }
                repo_obj.insert(
                    "branch_protections".to_string(),
                    Value::Array(list_repo_branch_protections(&policy, &canonical)),
                );
            }
            Ok(Json(val).into_response())
        }
        "collaborators" => {
            authorize(&state, &principal, "repo:write", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let policy = Policy::load_or_default(&state.config.policy_path())?;
            let can_admin = AclEngine::new(policy.clone(), state.store.clone())
                .evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: "repo:admin".into(),
                    path: rp.clone(),
                    ref_name: None,
                    repo: Some(rec.clone()),
                })?
                .allowed;
            Ok(Json(list_repo_collaborators(&policy, &rec.path, can_admin)).into_response())
        }
        "branch-protections" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let policy = Policy::load_or_default(&state.config.policy_path())?;
            Ok(Json(list_repo_branch_protections(&policy, &rec.path)).into_response())
        }
        "templates" => {
            let rev = q.rev.clone();
            let bare_c = bare.clone();
            let templates = tokio::task::spawn_blocking(move || {
                crate::git::read::discover_templates(&bare_c, rev.as_deref())
            })
            .await
            .map_err(|e| VecoError::Internal(format!("templates join error: {e}")))??;
            Ok(Json(templates).into_response())
        }
        "forks" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let policy = Policy::load_or_default(&state.config.policy_path())?;
            let engine = AclEngine::new(policy, state.store.clone());
            let mut forks = Vec::new();
            for candidate in state.store.list_repos()? {
                if candidate.forked_from != Some(rec.uuid) {
                    continue;
                }
                let Ok(cand_rp) = RepoPath::parse(&candidate.path) else {
                    continue;
                };
                if engine
                    .evaluate(&AuthzRequest {
                        principal: principal.clone(),
                        action: "repo:read".to_string(),
                        path: cand_rp.clone(),
                        ref_name: None,
                        repo: Some(candidate.clone()),
                    })
                    .is_ok_and(|d| d.allowed)
                    && let Ok(sanitized) =
                        sanitize_repo_record(&state, &principal, &cand_rp, candidate)
                {
                    forks.push(sanitized);
                }
            }
            Ok(Json(forks).into_response())
        }
        "lfs/locks" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let locks: Vec<Value> = state
                .store
                .list_lfs_locks(rec.uuid)?
                .into_iter()
                .map(|l| {
                    json!({
                        "id": l.id,
                        "path": l.path,
                        "locked_at": l.locked_at.to_rfc3339(),
                        "owner": { "name": l.owner },
                    })
                })
                .collect();
            Ok(Json(locks).into_response())
        }
        "deploy-keys" => {
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let keys: Vec<_> = state
                .store
                .list_ssh_keys()?
                .into_iter()
                .filter(
                    |k| matches!(k.kind, SshKeyKind::Deploy { repo_uuid, .. } if repo_uuid == rec.uuid),
                )
                .collect();
            Ok(Json(keys).into_response())
        }
        "branches" => Ok(Json(list_branches(&bare)?).into_response()),
        "tags" => {
            let bare_c = bare.clone();
            let store_c = state.store.clone();
            let tags =
                tokio::task::spawn_blocking(move || -> Result<Vec<crate::git::read::TagInfo>> {
                    let mut tags = list_tags(&bare_c)?;
                    crate::git::verify::verify_tags_in_bare_repo(&bare_c, &mut tags, &store_c)?;
                    Ok(tags)
                })
                .await
                .map_err(|e| VecoError::Internal(format!("tags verification join error: {e}")))??;
            Ok(Json(tags).into_response())
        }
        "commits" => {
            let limit = q.limit.unwrap_or(30).clamp(1, 500);
            let skip = q.skip.unwrap_or(0);
            if let Some(rs) = q.revset.as_deref().map(str::trim).filter(|s| !s.is_empty())
                && let Some(rec) = state.store.get_repo_by_path(&rp)?
            {
                let permit = state
                    .revset_semaphore
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| {
                        VecoError::ServiceUnavailable("too many concurrent revset queries".into())
                    })?;
                let sd = state.config.state_dir.clone();
                let bare_c = bare.clone();
                let def_br = rec.default_branch.clone();
                let rev_owned = q.rev.clone();
                let path_owned = q.path.clone();
                let rs_owned = rs.to_string();
                let list = tokio::time::timeout(
                    crate::jj::DEFAULT_REVSET_TIMEOUT + Duration::from_secs(1),
                    tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        crate::jj::revset::list_commits_revset_jj(
                            &sd,
                            &bare_c,
                            rec.uuid,
                            Some(&def_br),
                            rev_owned.as_deref(),
                            path_owned.as_deref(),
                            &rs_owned,
                            limit,
                            skip,
                        )
                    }),
                )
                .await
                .map_err(|_| VecoError::ServiceUnavailable("revset evaluation timed out".into()))?
                .map_err(|e| VecoError::Internal(format!("jj commits revset join error: {e}")))??;
                return Ok(Json(list).into_response());
            }
            Ok(Json(list_commits(
                &bare,
                q.rev.as_deref(),
                limit,
                skip,
                q.path.as_deref(),
            )?)
            .into_response())
        }
        "graph" => {
            let limit = q.limit.unwrap_or(100).clamp(1, 300);
            if let Some(rec) = state.store.get_repo_by_path(&rp)? {
                let permit = state
                    .revset_semaphore
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| {
                        VecoError::ServiceUnavailable("too many concurrent revset queries".into())
                    })?;
                let sd = state.config.state_dir.clone();
                let bare_c = bare.clone();
                let def_br = rec.default_branch.clone();
                let rev_owned = q.rev.clone();
                let rs_owned = q.revset.clone();
                let graph = tokio::time::timeout(
                    crate::jj::DEFAULT_REVSET_TIMEOUT + Duration::from_secs(1),
                    tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        crate::jj::revset::build_commit_graph_jj(
                            &sd,
                            &bare_c,
                            rec.uuid,
                            Some(&def_br),
                            rev_owned.as_deref(),
                            limit,
                            rs_owned.as_deref(),
                        )
                    }),
                )
                .await
                .map_err(|_| VecoError::ServiceUnavailable("revset evaluation timed out".into()))?
                .map_err(|e| VecoError::Internal(format!("jj graph join error: {e}")))??;
                return Ok(Json(graph).into_response());
            }
            Ok(Json(build_commit_graph(
                &bare,
                q.rev.as_deref(),
                limit,
                q.revset.as_deref(),
            )?)
            .into_response())
        }
        "symbols" => {
            let file = q
                .path
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?path=<file>".into()))?;
            let reg = LanguageRegistry::load(&state.config.state_dir)?;
            Ok(Json(extract_symbols_with_registry(
                &bare,
                q.rev.as_deref(),
                file,
                &reg,
            )?)
            .into_response())
        }
        "treemap" => {
            let reg = LanguageRegistry::load(&state.config.state_dir)?;
            Ok(Json(build_treemap_with_registry(&bare, q.rev.as_deref(), &reg)?).into_response())
        }
        "pulse" => Ok(Json(build_repo_pulse(
            &bare,
            q.rev.as_deref(),
            q.days.unwrap_or(365),
        )?)
        .into_response()),
        "commit" => {
            let rev = q.rev.as_deref().unwrap_or("HEAD").to_string();
            let rec_opt = state.store.get_repo_by_path(&rp)?;
            let mut hydrated_meta: Option<crate::jj::JjCommitMeta> = None;
            let mut detail = match get_commit_detail(&bare, &rev) {
                Ok(d) => d,
                Err(VecoError::NotFound(_)) if rec_opt.is_some() => {
                    let rec_uuid = rec_opt.as_ref().expect("checked").uuid;
                    let sd = state.config.state_dir.clone();
                    let bare_c = bare.clone();
                    let rev_c = rev.clone();
                    let resolved = tokio::task::spawn_blocking(move || {
                        crate::jj::resolve_and_inspect_commit(&sd, &bare_c, rec_uuid, &rev_c)
                    })
                    .await
                    .map_err(|e| VecoError::Internal(format!("jj lookup join error: {e}")))??;
                    let meta = resolved
                        .ok_or_else(|| VecoError::NotFound(format!("commit not found: {rev}")))?;
                    let oid = meta.commit_oid.clone();
                    hydrated_meta = Some(meta);
                    get_commit_detail(&bare, &oid)?
                }
                Err(e) => return Err(e.into()),
            };
            if hydrated_meta.is_none()
                && let Some(ref rec) = rec_opt
            {
                let sd = state.config.state_dir.clone();
                let bare_c = bare.clone();
                let oid_c = detail.commit.oid.clone();
                let rec_uuid = rec.uuid;
                if let Ok(Ok(meta)) = tokio::task::spawn_blocking(move || {
                    crate::jj::inspect_commit(&sd, &bare_c, rec_uuid, &oid_c)
                })
                .await
                {
                    hydrated_meta = Some(meta);
                }
            }
            if let Some(meta) = hydrated_meta {
                detail.commit.change_id = Some(meta.change_id);
                detail.commit.change_id_prefix_len = Some(meta.change_id_prefix_len);
                detail.commit.is_empty = meta.is_empty;
                detail.commit.has_conflict = meta.has_conflict;
                detail.commit.divergent = meta.divergent;
                if meta.has_conflict
                    && let Some(ref rec) = rec_opt
                {
                    let sd = state.config.state_dir.clone();
                    let bare_c = bare.clone();
                    let oid_c = detail.commit.oid.clone();
                    let rec_uuid = rec.uuid;
                    if let Ok(Ok(conflicts)) = tokio::task::spawn_blocking(move || {
                        crate::jj::inspect_commit_conflicts(&sd, &bare_c, rec_uuid, &oid_c)
                    })
                    .await
                    {
                        detail.jj_conflicts = conflicts;
                    }
                }
            }
            detail.signature =
                crate::git::verify::verify_commit_at_rev(&bare, &detail.commit.oid, &state.store)
                    .ok();
            Ok(Json(detail).into_response())
        }
        "verify" => {
            let rev = q.rev.as_deref().unwrap_or("HEAD");
            let sig = crate::git::verify::verify_object_at_rev(&bare, rev, &state.store)?;
            Ok(Json(sig).into_response())
        }
        "tree" => Ok(Json(list_tree(&bare, q.rev.as_deref(), q.path.as_deref())?).into_response()),
        "blob" => {
            let file = q
                .path
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?path=<file>".into()))?;
            let mut blob = read_blob(&bare, q.rev.as_deref(), file)?;
            let reg = LanguageRegistry::load(&state.config.state_dir)?;
            if let Some(lang) = reg.detect_for_path(file, None) {
                blob.language = Some(lang.name.clone());
                blob.language_color = Some(lang.color.clone());
                if let (Some(mode), Some(text)) = (q.highlight.as_deref(), blob.text.as_deref()) {
                    let want_html =
                        mode.eq_ignore_ascii_case("html") || mode.eq_ignore_ascii_case("both");
                    let out = highlight_source(lang, text, want_html)?;
                    if mode.eq_ignore_ascii_case("tokens")
                        || mode.eq_ignore_ascii_case("both")
                        || mode.eq_ignore_ascii_case("true")
                    {
                        blob.highlight_spans = Some(out.spans);
                    }
                    if want_html {
                        blob.highlight_html = out.html;
                    }
                }
            }
            Ok(Json(blob).into_response())
        }
        "blame" => {
            let file = q
                .path
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?path=<file>".into()))?;
            Ok(Json(blame_file(&bare, q.rev.as_deref(), file)?).into_response())
        }
        "diff" => {
            let base = q
                .base
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?base=".into()))?;
            let head = q
                .head
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?head=".into()))?;
            Ok(Json(diff_revs(&bare, base, head)?).into_response())
        }
        "compare" => {
            let base = q
                .base
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?base=".into()))?
                .to_string();
            let head = q
                .head
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?head=".into()))?
                .to_string();
            let res = match compare_revs(&bare, &base, &head) {
                Ok(r) => r,
                Err(VecoError::NotFound(_)) => {
                    if let Some(rec) = state.store.get_repo_by_path(&rp)? {
                        let sd = state.config.state_dir.clone();
                        let bare_c = bare.clone();
                        let base_c = base.clone();
                        let head_c = head.clone();
                        let (resolved_base, resolved_head) =
                            tokio::task::spawn_blocking(move || {
                                let b =
                                    crate::jj::resolve_change_id(&sd, &bare_c, rec.uuid, &base_c)?
                                        .unwrap_or(base_c);
                                let h =
                                    crate::jj::resolve_change_id(&sd, &bare_c, rec.uuid, &head_c)?
                                        .unwrap_or(head_c);
                                Ok::<_, VecoError>((b, h))
                            })
                            .await
                            .map_err(|e| {
                                VecoError::Internal(format!("jj compare join error: {e}"))
                            })??;
                        compare_revs(&bare, &resolved_base, &resolved_head)?
                    } else {
                        return Err(VecoError::NotFound(format!(
                            "revisions not found: {base}..{head}"
                        ))
                        .into());
                    }
                }
                Err(e) => return Err(e.into()),
            };
            Ok(Json(res).into_response())
        }
        "archive" => {
            let permit = state
                .archive_semaphore
                .clone()
                .try_acquire_owned()
                .map_err(|_| {
                    VecoError::ServiceUnavailable("too many concurrent archive downloads".into())
                })?;
            let fmt = ArchiveFormat::parse(q.format.as_deref().unwrap_or("tar.gz"))?;
            let rev_owned = q.rev.clone();
            let repo_name = rp.name().as_str().to_string();
            let bare_owned = bare.clone();
            let bytes = tokio::time::timeout(
                Duration::from_secs(60),
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    validate_archive_ref(&bare_owned, rev_owned.as_deref())?;
                    build_archive_bytes(&bare_owned, rev_owned.as_deref(), &repo_name, fmt)
                }),
            )
            .await
            .map_err(|_| VecoError::ServiceUnavailable("archive generation timed out".into()))?
            .map_err(|e| VecoError::Internal(format!("archive task failed: {e}")))??;

            let safe_rev: String = q
                .rev
                .as_deref()
                .unwrap_or("HEAD")
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                        c
                    } else {
                        '_'
                    }
                })
                .take(64)
                .collect();
            let filename = format!("{}-{}.{}", rp.name().as_str(), safe_rev, fmt.extension());
            let mut resp = Response::new(Body::from(bytes));
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(fmt.content_type()),
            );
            if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{filename}\"")) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
            }
            Ok(resp)
        }
        "releases" => {
            let mut releases = list_releases(&bare)?;
            if let Some(rec) = state.store.get_repo_by_path(&rp)? {
                crate::git::write::hydrate_release_links(&mut releases, &rec.release_links);
                crate::git::write::hydrate_release_meta(&mut releases, &rec.release_meta);
            }
            Ok(Json(releases).into_response())
        }
        "releases/links" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let links: Vec<_> = rec
                .release_links
                .into_iter()
                .filter(|l| q.tag.as_deref().is_none_or(|t| l.tag == t))
                .collect();
            Ok(Json(links).into_response())
        }
        "wiki" => {
            let wiki_dir = rp
                .parent_repo()
                .wiki_repo()
                .bare_disk_path(&state.config.repos_dir);
            if let Some(slug) = q.path {
                Ok(
                    Json(json!({ "slug": slug, "content": wiki_get(&wiki_dir, &slug)? }))
                        .into_response(),
                )
            } else {
                Ok(Json(wiki_list(&wiki_dir)?).into_response())
            }
        }
        "wiki/history" => {
            let slug = q
                .slug
                .as_deref()
                .or(q.path.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("missing ?slug=<page>".into()))?
                .to_string();
            let limit = q.limit.unwrap_or(30).clamp(1, 200);
            let diff_commit = q.commit.clone().or(q.rev.clone());
            let wiki_dir = rp
                .parent_repo()
                .wiki_repo()
                .bare_disk_path(&state.config.repos_dir);
            let report = tokio::task::spawn_blocking(move || {
                crate::git::write::wiki_page_history(
                    &wiki_dir,
                    &slug,
                    limit,
                    diff_commit.as_deref(),
                )
            })
            .await
            .map_err(|e| VecoError::Internal(format!("wiki history join error: {e}")))??;
            Ok(Json(report).into_response())
        }
        other if other.starts_with("attachments/") => {
            let rest_att = &other["attachments/".len()..];
            let Some((att_id, att_name)) = rest_att.split_once('/') else {
                return Err(VecoError::InvalidInput("invalid attachment path".into()).into());
            };
            let uid = Uuid::parse_str(att_id)
                .map_err(|_| VecoError::InvalidInput("invalid attachment id".into()))?;
            let safe_name = sanitize_attachment_filename(att_name)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let disk_path = state
                .config
                .state_dir
                .join("attachments")
                .join(rec.uuid.to_string())
                .join(format!("{}-{safe_name}", uid.simple()));
            if !disk_path.is_file() {
                return Err(VecoError::NotFound("attachment not found".into()).into());
            }
            let data = tokio::fs::read(&disk_path).await.map_err(VecoError::from)?;
            let ct = guess_safe_attachment_mime(&safe_name);
            let disp = if ct.starts_with("image/") {
                format!("inline; filename=\"{safe_name}\"")
            } else {
                format!("attachment; filename=\"{safe_name}\"")
            };
            let mut resp = axum::response::Response::new(axum::body::Body::from(data));
            let hdrs = resp.headers_mut();
            if let Ok(v) = axum::http::HeaderValue::from_str(ct) {
                hdrs.insert(axum::http::header::CONTENT_TYPE, v);
            }
            if let Ok(v) = axum::http::HeaderValue::from_str(&disp) {
                hdrs.insert(axum::http::header::CONTENT_DISPOSITION, v);
            }
            hdrs.insert(
                axum::http::header::CONTENT_SECURITY_POLICY,
                axum::http::HeaderValue::from_static("default-src 'none'; sandbox"),
            );
            hdrs.insert(
                axum::http::header::X_CONTENT_TYPE_OPTIONS,
                axum::http::HeaderValue::from_static("nosniff"),
            );
            hdrs.insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("private, no-store"),
            );
            Ok(resp)
        }
        "issues" => {
            if let Some(id) = q.id {
                return Ok(Json(CobStore::get_issue(&bare, &id)?).into_response());
            }
            let filter = match q.state.as_deref() {
                Some("open") => Some(IssueState::Open),
                Some("closed") => Some(IssueState::Closed),
                _ => None,
            };
            Ok(Json(CobStore::list_issues(&bare, filter)?).into_response())
        }
        "patches" => {
            if let Some(id) = q.id {
                return Ok(Json(CobStore::get_patch(&bare, &id)?).into_response());
            }
            let filter = match q.state.as_deref() {
                Some("open") => Some(PatchState::Open),
                Some("draft") => Some(PatchState::Draft),
                Some("merged") => Some(PatchState::Merged),
                Some("archived") => Some(PatchState::Archived),
                _ => None,
            };
            Ok(Json(CobStore::list_patches(&bare, filter)?).into_response())
        }
        "patches/diff" => {
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<patch>".into()))?;
            Ok(Json(CobStore::diff_patch(&bare, id)?).into_response())
        }
        "patches/mergeable" => {
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<patch>".into()))?;
            Ok(Json(CobStore::check_mergeable(&bare, id)?).into_response())
        }
        "rad" => {
            let public_allowed = state.config.radicle.enabled
                && state.config.radicle.web.enabled
                && state.config.radicle.web.public_read;
            if !public_allowed && matches!(principal, Principal::Anonymous) {
                return Err(VecoError::Unauthorized("authentication required".into()).into());
            }
            let rad = state.radicle.clone();
            let rp_c = rp.clone();
            let is_admin = principal.is_admin();
            let st =
                tokio::task::spawn_blocking(move || rad.status_for_caller(Some(&rp_c), is_admin))
                    .await
                    .map_err(|e| {
                        VecoError::Internal(format!("radicle status join error: {e}"))
                    })??;
            Ok(Json(serialize_radicle_status_for_caller(&st, is_admin)?).into_response())
        }
        "mirrors" => {
            authorize(&state, &principal, "mirror:admin", &rp, None)?;
            let eng = crate::mirror::MirrorEngine::new(state.config.clone(), state.store.clone());
            Ok(Json(eng.list_mirrors(Some(&rp))?).into_response())
        }
        "webhooks" => {
            authorize(&state, &principal, "webhook:admin", &rp, None)?;
            let eng =
                crate::webhooks::WebhookEngine::new(state.config.clone(), state.store.clone());
            Ok(Json(eng.list_webhooks(&rp)?).into_response())
        }
        "webhooks/deliveries" => {
            authorize(&state, &principal, "webhook:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let eng =
                crate::webhooks::WebhookEngine::new(state.config.clone(), state.store.clone());
            Ok(
                Json(eng.list_deliveries(Some(rec.uuid), q.limit.unwrap_or(50).clamp(1, 500))?)
                    .into_response(),
            )
        }
        "ci" => {
            let eng = crate::ci::CiEngine::new(
                state.config.clone(),
                state.store.clone(),
                state.bus.clone(),
            );
            Ok(Json(eng.list_statuses(&rp, q.rev.as_deref())?).into_response())
        }
        "raw" => {
            let file = q
                .path
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?path=<file>".into()))?;
            let is_private = state
                .store
                .get_repo_by_path(&rp)?
                .is_some_and(|r| r.private);
            Ok(crate::http::raw::serve_raw_blob(
                &bare,
                q.rev.as_deref(),
                file,
                &headers,
                is_private,
            )?)
        }
        "badge/ci.svg" | "badge/release.svg" | "badge/issues.svg" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let kind = op
                .strip_prefix("badge/")
                .and_then(|s| s.strip_suffix(".svg"))
                .unwrap_or("");
            Ok(crate::http::raw::build_repo_badge(&bare, &rec, kind)?)
        }
        "feed/commits.atom" | "feed/releases.atom" | "feed/issues.atom" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let kind = op
                .strip_prefix("feed/")
                .and_then(|s| s.strip_suffix(".atom"))
                .unwrap_or("");
            Ok(crate::http::raw::build_repo_feed(
                &bare,
                &rec,
                &state.config.domain,
                kind,
            )?)
        }
        "related" => {
            let limit = q.limit.unwrap_or(10).clamp(1, 50);
            Ok(Json(crate::social::SocialEngine::related_projects(
                &state.config,
                &state.store,
                &principal,
                &rp,
                limit,
            )?)
            .into_response())
        }
        "reputation" => Ok(Json(crate::social::SocialEngine::repo_reputation(
            &state.config,
            &state.store,
            &principal,
            &rp,
        )?)
        .into_response()),
        "patches/stack" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let target_branch = match q.id.as_deref() {
                Some(pid) => CobStore::get_patch(&bare, pid)?.base_branch,
                None => rec.default_branch.clone(),
            };
            let policy = Policy::load_or_default(&state.config.policy_path())?;
            let acl = AclEngine::new(policy, state.store.clone());
            let dec = acl.evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: "patch:merge".into(),
                path: rp.clone(),
                ref_name: Some(format!("refs/heads/{target_branch}")),
                repo: Some(rec.clone()),
            })?;
            Ok(Json(crate::review::build_patch_stack(
                &bare,
                q.id.as_deref(),
                Some(&dec.requirements),
                &rec.ci_statuses,
            )?)
            .into_response())
        }
        "patches/changes" => {
            let username = require_user_principal(&principal)?;
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<patch>".into()))?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            Ok(Json(crate::review::changes_since_last_review(
                &state.config,
                &state.store,
                &username,
                rec.uuid,
                &bare,
                id,
            )?)
            .into_response())
        }
        "patches/pending" => {
            let username = require_user_principal(&principal)?;
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<patch>".into()))?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            Ok(Json(crate::review::list_pending_comments(
                &state.store,
                &username,
                rec.uuid,
                &bare,
                id,
            )?)
            .into_response())
        }
        "patches/reviewers/suggest" => {
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<patch>".into()))?;
            let limit = q.limit.unwrap_or(5).clamp(1, 20);
            Ok(Json(crate::review::suggest_reviewers(
                &state.config,
                &state.store,
                &rp,
                &bare,
                id,
                limit,
            )?)
            .into_response())
        }
        "patches/timeline" => {
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<patch>".into()))?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            Ok(Json(crate::review::patch_timeline(&rec, &bare, id)?).into_response())
        }
        "patches/readiness" => {
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<patch>".into()))?;
            Ok(Json(crate::review::merge_readiness(
                &state.config,
                &state.store,
                &rp,
                &bare,
                id,
                &principal,
            )?)
            .into_response())
        }
        "patches/conflicts" => {
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<patch>".into()))?
                    .to_string();
            let bare_c = bare.clone();
            let id_c = id.clone();
            let report = tokio::task::spawn_blocking(move || {
                crate::review::inspect_conflicts(&bare_c, &id_c)
            })
            .await
            .map_err(|e| VecoError::Internal(format!("conflicts join error: {e}")))??;
            let mut val = serde_json::to_value(&report)?;
            if let Some(rec) = state.store.get_repo_by_path(&rp)?
                && let Ok(patch) = CobStore::get_patch(&bare, &id)
            {
                let sd = state.config.state_dir.clone();
                let bare_c = bare.clone();
                let base_b = patch.base_branch.clone();
                let head_o = patch.head_oid.clone();
                let _permit =
                    state.revset_semaphore.acquire().await.map_err(|_| {
                        VecoError::Internal("jj concurrency semaphore closed".into())
                    })?;
                if let Ok(Ok(Ok(mut jj_confs))) = tokio::time::timeout(
                    crate::jj::DEFAULT_REVSET_TIMEOUT,
                    tokio::task::spawn_blocking(move || {
                        let mut confs = crate::jj::inspect_merge_conflicts_jj(
                            &sd, &bare_c, rec.uuid, &base_b, &head_o,
                        )?;
                        if confs.is_empty() {
                            confs = crate::jj::inspect_commit_conflicts(
                                &sd, &bare_c, rec.uuid, &head_o,
                            )?;
                        }
                        Ok::<_, VecoError>(confs)
                    }),
                )
                .await
                    && let Some(obj) = val.as_object_mut()
                {
                    if !jj_confs.is_empty() {
                        obj.insert("has_conflicts".into(), serde_json::Value::Bool(true));
                    }
                    obj.insert(
                        "jj_conflicts".into(),
                        serde_json::to_value(std::mem::take(&mut jj_confs))?,
                    );
                }
            }
            Ok(Json(val).into_response())
        }
        "patches/interdiff" => {
            let id =
                q.id.as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<patch>".into()))?
                    .to_string();
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let sd = state.config.state_dir.clone();
            let bare_c = bare.clone();
            let from_rev = q.from_rev.clone().or_else(|| q.from.clone());
            let to_rev = q.to_rev.clone().or_else(|| q.to.clone());
            let _permit = state
                .revset_semaphore
                .acquire()
                .await
                .map_err(|_| VecoError::Internal("jj concurrency semaphore closed".into()))?;
            let res = tokio::time::timeout(
                crate::jj::DEFAULT_REVSET_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    crate::jj::patch_interdiff(
                        &sd,
                        &bare_c,
                        rec.uuid,
                        &id,
                        from_rev.as_deref(),
                        to_rev.as_deref(),
                    )
                }),
            )
            .await
            .map_err(|_| VecoError::Internal("jj interdiff timed out".into()))?
            .map_err(|e| VecoError::Internal(format!("jj interdiff join error: {e}")))??;
            Ok(Json(res).into_response())
        }
        "interdiff" => {
            let from_base = q
                .from_base
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("missing ?from_base=".into()))?
                .to_string();
            let from_head = q
                .from_head
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("missing ?from_head=".into()))?
                .to_string();
            let to_base = q
                .to_base
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("missing ?to_base=".into()))?
                .to_string();
            let to_head = q
                .to_head
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("missing ?to_head=".into()))?
                .to_string();
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let sd = state.config.state_dir.clone();
            let bare_c = bare.clone();
            let _permit = state
                .revset_semaphore
                .acquire()
                .await
                .map_err(|_| VecoError::Internal("jj concurrency semaphore closed".into()))?;
            let res = tokio::time::timeout(
                crate::jj::DEFAULT_REVSET_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    crate::jj::compute_interdiff(
                        &sd, &bare_c, rec.uuid, &from_base, &from_head, &to_base, &to_head,
                    )
                }),
            )
            .await
            .map_err(|_| VecoError::Internal("jj interdiff timed out".into()))?
            .map_err(|e| VecoError::Internal(format!("jj interdiff join error: {e}")))??;
            Ok(Json(res).into_response())
        }
        "jj/evolog" => {
            let spec = q
                .change_id
                .as_deref()
                .or(q.rev.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("missing ?change_id=<id>".into()))?
                .to_string();
            let limit = q.limit.unwrap_or(50).clamp(1, 200);
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let sd = state.config.state_dir.clone();
            let bare_c = bare.clone();
            let _permit = state
                .revset_semaphore
                .acquire()
                .await
                .map_err(|_| VecoError::Internal("jj concurrency semaphore closed".into()))?;
            let report = tokio::time::timeout(
                crate::jj::DEFAULT_REVSET_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    crate::jj::get_evolog(&sd, &bare_c, rec.uuid, &spec, limit)
                }),
            )
            .await
            .map_err(|_| VecoError::Internal("jj evolog timed out".into()))?
            .map_err(|e| VecoError::Internal(format!("jj evolog join error: {e}")))??;
            Ok(Json(report).into_response())
        }
        "jj/ops" => {
            let limit = q.limit.unwrap_or(50).clamp(1, 200);
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let sd = state.config.state_dir.clone();
            let bare_c = bare.clone();
            let _permit = state
                .revset_semaphore
                .acquire()
                .await
                .map_err(|_| VecoError::Internal("jj concurrency semaphore closed".into()))?;
            let ops = tokio::time::timeout(
                crate::jj::DEFAULT_REVSET_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    crate::jj::list_ops(&sd, &bare_c, rec.uuid, limit)
                }),
            )
            .await
            .map_err(|_| VecoError::Internal("jj ops timed out".into()))?
            .map_err(|e| VecoError::Internal(format!("jj ops join error: {e}")))??;
            Ok(Json(ops).into_response())
        }
        "jj/conflicts" => {
            let rev = q
                .rev
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("HEAD")
                .to_string();
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let sd = state.config.state_dir.clone();
            let bare_c = bare.clone();
            let _permit = state
                .revset_semaphore
                .acquire()
                .await
                .map_err(|_| VecoError::Internal("jj concurrency semaphore closed".into()))?;
            let confs = tokio::time::timeout(
                crate::jj::DEFAULT_REVSET_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    crate::jj::inspect_commit_conflicts(&sd, &bare_c, rec.uuid, &rev)
                }),
            )
            .await
            .map_err(|_| VecoError::Internal("jj conflicts timed out".into()))?
            .map_err(|e| VecoError::Internal(format!("jj conflicts join error: {e}")))??;
            Ok(Json(confs).into_response())
        }
        "evolution" => {
            let file = q
                .path
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?path=<file>".into()))?;
            let limit = q.limit.unwrap_or(200);
            Ok(Json(crate::intel::file_evolution(
                &bare,
                q.rev.as_deref(),
                file,
                limit,
            )?)
            .into_response())
        }
        "ownership" => {
            let max_commits = q.max_commits.or(q.limit).unwrap_or(500);
            let top_hotspots = q.top_hotspots.unwrap_or(25);
            Ok(Json(crate::intel::repo_ownership_and_churn(
                &bare,
                q.rev.as_deref(),
                max_commits,
                top_hotspots,
            )?)
            .into_response())
        }
        "deps" => {
            let policy = Policy::load_or_default(&state.config.policy_path())?;
            let acl = AclEngine::new(policy, state.store.clone());
            Ok(Json(crate::intel::dependency_graph(
                &state.config,
                &state.store,
                &acl,
                &principal,
                Some(&rp),
            )?)
            .into_response())
        }
        "references" => {
            let policy = Policy::load_or_default(&state.config.policy_path())?;
            let acl = AclEngine::new(policy, state.store.clone());
            let max_commits = q.max_commits.or(q.limit).unwrap_or(200);
            Ok(Json(crate::intel::linked_references(
                &state.config,
                &state.store,
                &acl,
                &principal,
                &rp,
                max_commits,
            )?)
            .into_response())
        }
        "releases/compare" => {
            let from_ref = q
                .from
                .as_deref()
                .or(q.base.as_deref())
                .ok_or_else(|| VecoError::InvalidInput("missing ?from=<ref>".into()))?;
            let to_ref =
                q.to.as_deref()
                    .or(q.head.as_deref())
                    .ok_or_else(|| VecoError::InvalidInput("missing ?to=<ref>".into()))?;
            Ok(Json(crate::intel::compare_releases(&bare, from_ref, to_ref)?).into_response())
        }
        "health" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            Ok(Json(crate::intel::repo_health(&bare, &rec, q.rev.as_deref())?).into_response())
        }
        "trace" => {
            let cfg = state.config.clone();
            let store = state.store.clone();
            let principal_owned = principal.clone();
            let rp_owned = rp.clone();
            let rev_owned = q.rev.clone().or_else(|| q.commit.clone());
            let handle = tokio::runtime::Handle::current();
            let report = tokio::time::timeout(
                Duration::from_secs(20),
                tokio::task::spawn_blocking(move || {
                    handle.block_on(crate::integrations::trace_commit(
                        &cfg,
                        &store,
                        &principal_owned,
                        &rp_owned,
                        rev_owned.as_deref(),
                    ))
                }),
            )
            .await
            .map_err(|_| VecoError::ServiceUnavailable("commit trace timed out".into()))?
            .map_err(|e| VecoError::Internal(format!("commit trace task failed: {e}")))??;
            Ok(Json(report).into_response())
        }
        "deployments" => {
            let commit_filter = q.commit.as_deref().or(q.rev.as_deref());
            Ok(Json(crate::integrations::CastIntegration::list_deployments(
                &state.store,
                &rp,
                commit_filter,
            )?)
            .into_response())
        }
        "artifacts" => {
            let target_ref = q
                .commit
                .as_deref()
                .or(q.rev.as_deref())
                .or(q.tag.as_deref())
                .unwrap_or("HEAD");
            let commit_oid = crate::git::read::open_gix(&bare)
                .ok()
                .and_then(|gix_repo| {
                    crate::git::read::resolve_commit_oid(&gix_repo, Some(target_ref))
                        .ok()
                        .flatten()
                })
                .map(|oid| oid.to_string())
                .unwrap_or_else(|| target_ref.to_string());
            Ok(Json(
                crate::integrations::BankIntegration::fetch_commit_artifacts(
                    &state.config,
                    &state.store,
                    &rp,
                    &commit_oid,
                    q.tag.as_deref(),
                )
                .await?,
            )
            .into_response())
        }
        "rad/availability" => {
            let cfg = state.config.clone();
            let store = state.store.clone();
            let rp_c = rp.clone();
            let avail = tokio::task::spawn_blocking(move || {
                crate::integrations::radicle_availability(&cfg, &store, &rp_c)
            })
            .await
            .map_err(|e| VecoError::Internal(format!("radicle availability join error: {e}")))??;
            Ok(Json(avail).into_response())
        }
        "rad/seeds" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let Some(rid) = rec.rid.or(rec.radicle.rid) else {
                return Ok(Json(json!([])).into_response());
            };
            let rad = state.radicle.clone();
            let seeds = tokio::task::spawn_blocking(move || rad.repo_seeds(&rid))
                .await
                .map_err(|e| VecoError::Internal(format!("radicle seeds join error: {e}")))??;
            Ok(Json(seeds).into_response())
        }
        "rad/proposals" => {
            let rad = state.radicle.clone();
            let rp_c = rp.clone();
            let proposals = tokio::task::spawn_blocking(move || rad.list_identity_proposals(&rp_c))
                .await
                .map_err(|e| VecoError::Internal(format!("radicle proposals join error: {e}")))??;
            Ok(Json(proposals).into_response())
        }
        "commands" => {
            let default_branch = state.store.get_repo_by_path(&rp)?.map(|r| r.default_branch);
            let branch = q
                .branch
                .as_deref()
                .or(q.rev.as_deref())
                .or(default_branch.as_deref());
            Ok(Json(crate::workspace::dx::copy_ready_git_commands(
                &state.config,
                &rp.canonical(),
                branch,
                q.patch_number,
            ))
            .into_response())
        }
        "permalink" => {
            let file = q
                .path
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?path=<file>".into()))?;
            Ok(Json(crate::workspace::dx::resolve_permalink(
                &state.config,
                &state.store,
                &principal,
                &rp,
                q.rev.as_deref(),
                file,
                q.start_line,
                q.end_line,
            )?)
            .into_response())
        }
        other => {
            let scope = Scope {
                state: &state,
                principal: &principal,
                rp: &rp,
                bare: &bare,
            };
            let (id, branch) = (q.id.as_deref(), q.branch.as_deref());
            let value =
                api_tracker::repo_get(&scope, other, id, branch, q.state.as_deref(), q.limit)
                    .await?;
            Ok(Json(value).into_response())
        }
    }
}

async fn repo_ops_post(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rest): Path<String>,
    Json(body): Json<Value>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let (rp, op) = split_repo_op(&rest)?;
    let bare = rp.bare_disk_path(&state.config.repos_dir);
    let actor = principal.username().unwrap_or("anonymous").to_string();
    let author = CommitAuthor {
        name: actor.clone(),
        email: format!("{actor}@{}", state.config.domain),
    };
    let scope = Scope {
        state: &state,
        principal: &principal,
        rp: &rp,
        bare: &bare,
    };

    match op {
        "file" => {
            let branch = str_field(&body, "branch")?;
            authorize(
                &state,
                &principal,
                "ref:push",
                &rp,
                Some(&format!("refs/heads/{branch}")),
            )?;
            let res = write_file_in_bare_repo(
                &bare,
                &FileWriteRequest {
                    branch,
                    file_path: str_field(&body, "path")?,
                    content: str_field(&body, "content")?.into_bytes(),
                    message: body
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("update file")
                        .to_string(),
                    author,
                    expected_old_oid: body
                        .get("expected_old_oid")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    mode: body
                        .get("mode")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                },
            )?;
            publish_api_push(&state, &rp, &actor, &res.full_ref, &res.commit_oid);
            if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
                let _ = crate::git::summary::refresh_repo_language_cache(
                    &state.config,
                    &state.store,
                    &rec,
                );
            }
            Ok(Json(serde_json::to_value(res)?))
        }
        "branch" => {
            let name = str_field(&body, "name")?;
            let target = body.get("target").and_then(Value::as_str).unwrap_or("HEAD");
            authorize(
                &state,
                &principal,
                "ref:push",
                &rp,
                Some(&format!("refs/heads/{name}")),
            )?;
            let oid = create_branch(&bare, &name, target)?;
            publish_api_push(&state, &rp, &actor, &format!("refs/heads/{name}"), &oid);
            Ok(Json(json!({ "branch": name, "oid": oid })))
        }
        "tag" => {
            let name = str_field(&body, "name")?;
            let target = body.get("target").and_then(Value::as_str).unwrap_or("HEAD");
            let message = body.get("message").and_then(Value::as_str);
            authorize(
                &state,
                &principal,
                "tag:create",
                &rp,
                Some(&format!("refs/tags/{name}")),
            )?;
            let oid = create_tag(&bare, &name, target, message, &author)?;
            publish_api_push(&state, &rp, &actor, &format!("refs/tags/{name}"), &oid);
            Ok(Json(json!({ "tag": name, "oid": oid })))
        }
        "release" => {
            authorize(&state, &principal, "release:write", &rp, None)?;
            let tag = str_field(&body, "tag")?;
            let draft = body.get("draft").and_then(Value::as_bool).unwrap_or(false);
            let prerelease = body
                .get("prerelease")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut rel = create_release(
                &bare,
                &tag,
                body.get("target").and_then(Value::as_str).unwrap_or("HEAD"),
                &str_field(&body, "title")?,
                body.get("body").and_then(Value::as_str).unwrap_or(""),
                &author,
            )?;
            rel.draft = draft;
            rel.prerelease = prerelease;
            if let Some(rec) = state.store.get_repo_by_path(&rp)? {
                let tag_key = rel.tag.clone();
                let meta = crate::store::ReleaseMeta { draft, prerelease };
                state.store.update_repo(rec.uuid, |r| {
                    if meta.draft || meta.prerelease {
                        r.release_meta.insert(tag_key, meta);
                    } else {
                        r.release_meta.remove(&tag_key);
                    }
                    Ok(())
                })?;
                spawn_jj_sync(&state, &rp, rec.uuid, &actor);
            }
            Ok(Json(serde_json::to_value(rel)?))
        }
        "release/edit" => {
            authorize(&state, &principal, "release:write", &rp, None)?;
            let tag = str_field(&body, "tag")?;
            let mut rel = crate::git::write::edit_release(
                &bare,
                &tag,
                &str_field(&body, "title")?,
                body.get("body").and_then(Value::as_str).unwrap_or(""),
                &author,
            )?;
            let draft_opt = body.get("draft").and_then(Value::as_bool);
            let pre_opt = body.get("prerelease").and_then(Value::as_bool);
            if let Some(rec) = state.store.get_repo_by_path(&rp)? {
                let tag_key = rel.tag.clone();
                let updated = state.store.update_repo(rec.uuid, |r| {
                    let mut meta = r.release_meta.get(&tag_key).cloned().unwrap_or_default();
                    if let Some(d) = draft_opt {
                        meta.draft = d;
                    }
                    if let Some(p) = pre_opt {
                        meta.prerelease = p;
                    }
                    if meta.draft || meta.prerelease {
                        r.release_meta.insert(tag_key.clone(), meta);
                    } else {
                        r.release_meta.remove(&tag_key);
                    }
                    Ok(())
                })?;
                let one = std::slice::from_mut(&mut rel);
                crate::git::write::hydrate_release_links(one, &updated.release_links);
                crate::git::write::hydrate_release_meta(one, &updated.release_meta);
                spawn_jj_sync(&state, &rp, rec.uuid, &actor);
            }
            Ok(Json(serde_json::to_value(rel)?))
        }
        "releases/links" => {
            authorize(&state, &principal, "release:write", &rp, None)?;
            let tag = str_field(&body, "tag")?;
            let name = str_field(&body, "name")?;
            let url = str_field(&body, "url")?;
            crate::git::write::validate_release_link_url(&url)?;
            if !list_releases(&bare)?.iter().any(|r| r.tag == tag) {
                return Err(VecoError::NotFound(format!("release not found: {tag}")).into());
            }
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let link = crate::store::ReleaseAssetLink {
                tag: tag.clone(),
                name: name.trim().to_string(),
                url: url.trim().to_string(),
                sha256: body
                    .get("sha256")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty()),
                size: body.get("size").and_then(Value::as_u64),
                content_type: body
                    .get("content_type")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                platform: body
                    .get("platform")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                created_at: chrono::Utc::now(),
            };
            state.store.update_repo(rec.uuid, |r| {
                r.release_links
                    .retain(|l| !(l.tag == link.tag && l.name == link.name));
                r.release_links.push(link.clone());
                Ok(())
            })?;
            Ok(Json(serde_json::to_value(link)?))
        }
        "wiki" => {
            authorize(&state, &principal, "wiki:write", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let wiki_dir = state.repos.ensure_wiki_repo(&rp)?;
            let res = wiki_save(
                &wiki_dir,
                &rec.default_branch,
                &str_field(&body, "slug")?,
                &str_field(&body, "content")?,
                body.get("message").and_then(Value::as_str),
                &author,
            )?;
            Ok(Json(serde_json::to_value(res)?))
        }
        "issues" => {
            authorize(&state, &principal, "issue:write", &rp, None)?;
            let milestone = scope.new_item_milestone(&body)?;
            let mut issue = CobStore::create_issue(
                &bare,
                &str_field(&body, "title")?,
                body.get("body").and_then(Value::as_str).unwrap_or(""),
                str_vec_field(&body, "labels"),
                str_vec_field(&body, "assignees"),
                &author,
            )?;
            if milestone.is_some() {
                issue = CobStore::set_issue_milestone(&bare, &issue.id, milestone, &author)?;
            }
            publish_api_cob(&state, &rp, "issue", &issue.id, "create", &actor);
            Ok(Json(serde_json::to_value(issue)?))
        }
        "issues/comment" => {
            authorize(&state, &principal, "issue:write", &rp, None)?;
            let target = CobStore::get_issue(&bare, &str_field(&body, "id")?)?;
            scope.check_unlocked(target.locked)?;
            let issue = CobStore::comment_issue(
                &bare,
                &target.id,
                &str_field(&body, "body")?,
                None,
                &author,
            )?;
            publish_api_cob(&state, &rp, "issue", &issue.id, "comment", &actor);
            Ok(Json(serde_json::to_value(issue)?))
        }
        "issues/edit" => {
            authorize(&state, &principal, "issue:write", &rp, None)?;
            let issue = CobStore::edit_issue(
                &bare,
                &str_field(&body, "id")?,
                body.get("title")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                body.get("body")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                &author,
            )?;
            publish_api_cob(&state, &rp, "issue", &issue.id, "edit", &actor);
            Ok(Json(serde_json::to_value(issue)?))
        }
        "issues/label" => {
            authorize(&state, &principal, "issue:write", &rp, None)?;
            let issue = CobStore::label_issue(
                &bare,
                &str_field(&body, "id")?,
                str_vec_field(&body, "add"),
                str_vec_field(&body, "remove"),
                &author,
            )?;
            publish_api_cob(&state, &rp, "issue", &issue.id, "label", &actor);
            Ok(Json(serde_json::to_value(issue)?))
        }
        "issues/assign" => {
            authorize(&state, &principal, "issue:write", &rp, None)?;
            let issue = CobStore::assign_issue(
                &bare,
                &str_field(&body, "id")?,
                str_vec_field(&body, "add"),
                str_vec_field(&body, "remove"),
                &author,
            )?;
            publish_api_cob(&state, &rp, "issue", &issue.id, "assign", &actor);
            Ok(Json(serde_json::to_value(issue)?))
        }
        "issues/state" => {
            authorize(&state, &principal, "issue:write", &rp, None)?;
            let raw_state = str_field(&body, "state")?;
            let next_state = match raw_state.to_ascii_lowercase().as_str() {
                "open" => IssueState::Open,
                "closed" | "close" => IssueState::Closed,
                other => {
                    return Err(
                        VecoError::InvalidInput(format!("invalid issue state: {other}")).into(),
                    );
                }
            };
            let id = str_field(&body, "id")?;
            let reason = body.get("reason").and_then(Value::as_str);
            let issue = match (next_state, reason) {
                (IssueState::Closed, Some(reason)) => {
                    CobStore::close_issue(&bare, &id, Some(reason.to_string()), &author)?
                }
                _ => CobStore::set_issue_state(&bare, &id, next_state, &author)?,
            };
            publish_api_cob(&state, &rp, "issue", &issue.id, &raw_state, &actor);
            Ok(Json(serde_json::to_value(issue)?))
        }
        "issues/react" => {
            authorize(&state, &principal, "issue:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let target = CobStore::get_issue(&bare, &id)?;
            scope.check_unlocked(target.locked)?;
            let emoji = str_field(&body, "emoji")?;
            let add = body.get("add").and_then(Value::as_bool).unwrap_or(true);
            let comment_id = body
                .get("comment_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let issue = CobStore::react_issue(&bare, &target.id, comment_id, &emoji, add, &author)?;
            publish_api_cob(&state, &rp, "issue", &issue.id, "react", &actor);
            Ok(Json(serde_json::to_value(issue)?))
        }
        "patches" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let milestone = scope.new_item_milestone(&body)?;
            let reviewers = str_vec_field(&body, "reviewers");
            let base_branch = body
                .get("base")
                .or_else(|| body.get("base_branch"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&rec.default_branch)
                .to_string();
            let head_branch = body
                .get("head")
                .or_else(|| body.get("head_branch"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("missing 'head' branch".into()))?
                .to_string();
            let description = body
                .get("body")
                .or_else(|| body.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let req = NewPatchRequest {
                title: str_field(&body, "title")?,
                description,
                base_branch,
                head_branch: head_branch.clone(),
                labels: str_vec_field(&body, "labels"),
                draft: body.get("draft").and_then(Value::as_bool).unwrap_or(false),
                author: author.clone(),
            };
            let head_repo_spec = body
                .get("head_repo")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mut patch = if let Some(fork_spec) = head_repo_spec {
                let fork_rp = RepoPath::parse(fork_spec)?;
                if fork_rp.canonical() == rp.canonical() {
                    CobStore::create_patch(&bare, &req)?
                } else {
                    authorize(&state, &principal, "repo:read", &fork_rp, None)?;
                    let fork_rec = state.store.get_repo_by_path(&fork_rp)?.ok_or_else(|| {
                        VecoError::NotFound(format!("source fork not found: {fork_rp}"))
                    })?;
                    let fork_bare = fork_rp.bare_disk_path(&state.config.repos_dir);
                    let fetched_oid = crate::review::fetch_fork_branch_into_repo(
                        &bare,
                        &fork_bare,
                        &head_branch,
                        &Uuid::new_v4().simple().to_string(),
                    )?;
                    CobStore::create_cross_fork_patch(
                        &bare,
                        &req,
                        fork_rec.uuid,
                        fork_rec.path,
                        fetched_oid,
                    )?
                }
            } else {
                CobStore::create_patch(&bare, &req)?
            };
            if milestone.is_some() {
                patch = CobStore::set_patch_milestone(&bare, &patch.id, milestone, &author)?;
            }
            if !reviewers.is_empty() {
                patch = CobStore::request_patch_reviewers(
                    &bare,
                    &patch.id,
                    reviewers,
                    Vec::new(),
                    &author,
                )?;
            }
            if let Ok(with_owners) =
                crate::review::auto_request_codeowners(&state.store, &bare, &patch, &author)
            {
                patch = with_owners;
            }
            publish_api_cob(&state, &rp, "patch", &patch.id, "create", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/react" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let target = CobStore::get_patch(&bare, &id)?;
            scope.check_unlocked(target.locked)?;
            let emoji = str_field(&body, "emoji")?;
            let add = body.get("add").and_then(Value::as_bool).unwrap_or(true);
            let comment_id = body
                .get("comment_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let patch = CobStore::react_patch(&bare, &target.id, comment_id, &emoji, add, &author)?;
            publish_api_cob(&state, &rp, "patch", &patch.id, "react", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/revert" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let patch = CobStore::get_patch(&bare, &id)?;
            let revert_branch = crate::review::generate_revert_branch_name(&patch)?;
            authorize(
                &state,
                &principal,
                "ref:push",
                &rp,
                Some(&format!("refs/heads/{revert_branch}")),
            )?;
            let title = body
                .get("title")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let draft = body.get("draft").and_then(Value::as_bool).unwrap_or(false);
            let bare_c = bare.clone();
            let author_c = author.clone();
            let branch_c = revert_branch.clone();
            let revert_patch = tokio::task::spawn_blocking(move || {
                crate::review::revert_merged_patch_on_branch(
                    &bare_c,
                    &patch,
                    &branch_c,
                    title.as_deref(),
                    draft,
                    &author_c,
                )
            })
            .await
            .map_err(|e| VecoError::Internal(format!("patch revert join error: {e}")))??;
            publish_api_push(
                &state,
                &rp,
                &actor,
                &format!("refs/heads/{}", revert_patch.head_branch),
                &revert_patch.head_oid,
            );
            publish_api_cob(&state, &rp, "patch", &revert_patch.id, "create", &actor);
            Ok(Json(serde_json::to_value(revert_patch)?))
        }
        "commit/cherry-pick" => {
            let rev = str_field(&body, "rev")?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let target_branch = body
                .get("target_branch")
                .or_else(|| body.get("branch"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&rec.default_branch)
                .to_string();
            let dec = authorize(
                &state,
                &principal,
                "ref:push",
                &rp,
                Some(&format!("refs/heads/{target_branch}")),
            )?;
            if dec.requirements.require_approvals > 0
                || dec.requirements.require_ci
                || dec.requirements.require_signed_commits
                || dec.requirements.require_codeowners
            {
                return Err(VecoError::Forbidden(
                    "cannot cherry-pick directly onto protected branch".into(),
                )
                .into());
            }
            let message = body
                .get("message")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let lint_pats: Vec<String> = dec
                .requirements
                .all_commit_message_regexes(state.config.limits.commit_message_regex.as_deref())
                .into_iter()
                .map(ToString::to_string)
                .collect();
            let bare_c = bare.clone();
            let target_c = target_branch.clone();
            let author_c = author.clone();
            let res = tokio::task::spawn_blocking(move || {
                if !lint_pats.is_empty() {
                    let effective_subject = message
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|m| m.lines().next())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| {
                            crate::git::read::get_commit_detail(&bare_c, &rev)
                                .map(|d| d.commit.subject)
                                .unwrap_or_default()
                        });
                    enforce_commit_subject_regexes(&effective_subject, &lint_pats)?;
                }
                crate::git::write::cherry_pick_commit_in_bare_repo(
                    &bare_c,
                    &rev,
                    &target_c,
                    message.as_deref(),
                    &author_c,
                )
            })
            .await
            .map_err(|e| VecoError::Internal(format!("cherry-pick join error: {e}")))??;
            publish_api_push(
                &state,
                &rp,
                &actor,
                &format!("refs/heads/{}", res.branch),
                &res.commit_oid,
            );
            Ok(Json(serde_json::to_value(res)?))
        }
        "commit/revert" => {
            let rev = str_field(&body, "rev")?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let target_branch = body
                .get("target_branch")
                .or_else(|| body.get("branch"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&rec.default_branch)
                .to_string();
            let dec = authorize(
                &state,
                &principal,
                "ref:push",
                &rp,
                Some(&format!("refs/heads/{target_branch}")),
            )?;
            if dec.requirements.require_approvals > 0
                || dec.requirements.require_ci
                || dec.requirements.require_signed_commits
                || dec.requirements.require_codeowners
            {
                return Err(VecoError::Forbidden(
                    "cannot revert directly onto protected branch".into(),
                )
                .into());
            }
            let message = body
                .get("message")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let lint_pats: Vec<String> = dec
                .requirements
                .all_commit_message_regexes(state.config.limits.commit_message_regex.as_deref())
                .into_iter()
                .map(ToString::to_string)
                .collect();
            let bare_c = bare.clone();
            let target_c = target_branch.clone();
            let author_c = author.clone();
            let res = tokio::task::spawn_blocking(move || {
                if !lint_pats.is_empty() {
                    let effective_subject = message
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|m| m.lines().next())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| {
                            let orig = crate::git::read::get_commit_detail(&bare_c, &rev)
                                .map(|d| d.commit.subject)
                                .unwrap_or_else(|_| "commit".to_string());
                            format!("Revert \"{orig}\"")
                        });
                    enforce_commit_subject_regexes(&effective_subject, &lint_pats)?;
                }
                crate::git::write::revert_commit_in_bare_repo(
                    &bare_c,
                    &rev,
                    &target_c,
                    message.as_deref(),
                    &author_c,
                )
            })
            .await
            .map_err(|e| VecoError::Internal(format!("commit revert join error: {e}")))??;
            publish_api_push(
                &state,
                &rp,
                &actor,
                &format!("refs/heads/{}", res.branch),
                &res.commit_oid,
            );
            Ok(Json(serde_json::to_value(res)?))
        }
        "commit-files" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let branch = body
                .get("branch")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&rec.default_branch)
                .to_string();
            let dec = authorize(
                &state,
                &principal,
                "ref:push",
                &rp,
                Some(&format!("refs/heads/{branch}")),
            )?;
            if dec.requirements.require_approvals > 0
                || dec.requirements.require_ci
                || dec.requirements.require_signed_commits
                || dec.requirements.require_codeowners
            {
                return Err(VecoError::Forbidden(
                    "cannot commit files directly to protected branch".into(),
                )
                .into());
            }
            let message = body
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let expected_old_oid = body
                .get("expected_old_oid")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let raw_ops = body
                .get("operations")
                .and_then(Value::as_array)
                .ok_or_else(|| VecoError::InvalidInput("missing 'operations' array".into()))?;
            let lint_pats: Vec<String> = dec
                .requirements
                .all_commit_message_regexes(state.config.limits.commit_message_regex.as_deref())
                .into_iter()
                .map(ToString::to_string)
                .collect();
            if !lint_pats.is_empty() {
                let effective_subject = if message.trim().is_empty() {
                    format!("Update {} file(s)", raw_ops.len())
                } else {
                    message.lines().next().unwrap_or("").trim().to_string()
                };
                enforce_commit_subject_regexes(&effective_subject, &lint_pats)?;
            }
            let mut ops = Vec::with_capacity(raw_ops.len());
            for item in raw_ops {
                let action = str_field(item, "action")?;
                let path = str_field(item, "path")?;
                let old_path = item
                    .get("old_path")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let mode = item
                    .get("mode")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                let content = match item.get("content").and_then(Value::as_str) {
                    Some(raw_c) => {
                        let enc = item
                            .get("encoding")
                            .and_then(Value::as_str)
                            .unwrap_or("utf8")
                            .trim();
                        if enc.eq_ignore_ascii_case("base64") {
                            let clean: String =
                                raw_c.chars().filter(|c| !c.is_whitespace()).collect();
                            Some(
                                base64::Engine::decode(
                                    &base64::engine::general_purpose::STANDARD,
                                    clean,
                                )
                                .map_err(|e| {
                                    VecoError::InvalidInput(format!("invalid base64: {e}"))
                                })?,
                            )
                        } else if enc.eq_ignore_ascii_case("utf8")
                            || enc.eq_ignore_ascii_case("utf-8")
                        {
                            Some(raw_c.as_bytes().to_vec())
                        } else {
                            return Err(VecoError::InvalidInput(format!(
                                "unsupported encoding '{enc}' (expected 'utf8' or 'base64')"
                            ))
                            .into());
                        }
                    }
                    None => None,
                };
                ops.push(crate::git::write::MultiFileOp {
                    action,
                    path,
                    old_path,
                    content,
                    mode,
                });
            }
            let bare_c = bare.clone();
            let branch_c = branch.clone();
            let author_c = author.clone();
            let res = tokio::task::spawn_blocking(move || {
                crate::git::write::write_files_in_bare_repo(
                    &bare_c,
                    &branch_c,
                    &message,
                    &ops,
                    &author_c,
                    expected_old_oid.as_deref(),
                )
            })
            .await
            .map_err(|e| VecoError::Internal(format!("commit-files join error: {e}")))??;
            publish_api_push(
                &state,
                &rp,
                &actor,
                &format!("refs/heads/{}", res.branch),
                &res.commit_oid,
            );
            Ok(Json(serde_json::to_value(res)?))
        }
        "attachments" => {
            if matches!(principal, Principal::Anonymous) {
                return Err(VecoError::Unauthorized(
                    "authentication required to upload attachments".into(),
                )
                .into());
            }
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            if rec.archived {
                return Err(VecoError::Locked("repository is archived".into()).into());
            }
            let policy = Policy::load_or_default(&state.config.policy_path())?;
            let engine = AclEngine::new(policy, state.store.clone());
            let mut permitted_action: Option<&'static str> = None;
            for act in ["issue:write", "patch:write", "wiki:write", "repo:write"] {
                let dec = engine.evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: act.to_string(),
                    path: rp.clone(),
                    ref_name: None,
                    repo: Some(rec.clone()),
                })?;
                if dec.allowed {
                    permitted_action = Some(act);
                    break;
                }
            }
            if let Some(act) = permitted_action {
                authorize(&state, &principal, act, &rp, None)?;
            } else {
                authorize(&state, &principal, "issue:write", &rp, None)?;
            }
            let raw_name = str_field(&body, "filename")?;
            let safe_name = sanitize_attachment_filename(&raw_name)?;
            let b64 = str_field(&body, "content_base64")?;
            let clean_b64: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, clean_b64)
                    .map_err(|e| {
                        VecoError::InvalidInput(format!("invalid base64 attachment: {e}"))
                    })?;
            const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;
            if bytes.is_empty() || bytes.len() > MAX_ATTACHMENT_BYTES {
                return Err(VecoError::InvalidInput(
                    "attachment size must be between 1 byte and 10 MiB".into(),
                )
                .into());
            }
            let requested_ct = body
                .get("content_type")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            let ct = resolve_safe_attachment_mime(&safe_name, requested_ct.as_deref())?;
            let digest = {
                use sha2::Digest as _;
                hex::encode(sha2::Sha256::digest(&bytes))
            };
            let id = Uuid::new_v4();
            let dir = state
                .config
                .state_dir
                .join("attachments")
                .join(rec.uuid.to_string());
            std::fs::create_dir_all(&dir).map_err(VecoError::from)?;
            let disk_path = dir.join(format!("{}-{safe_name}", id.simple()));
            crate::store::write_atomic(&disk_path, &bytes, false)?;
            let url = format!(
                "/api/v1/veco/repo/{}/-/attachments/{id}/{safe_name}",
                rec.path
            );
            Ok(Json(json!({
                "id": id.to_string(),
                "filename": safe_name,
                "content_type": ct,
                "size": bytes.len(),
                "sha256": digest,
                "url": url,
            })))
        }
        "patches/review" => {
            authorize(&state, &principal, "patch:review", &rp, None)?;
            let verdict = ReviewVerdict::parse(&str_field(&body, "verdict")?)?;
            let patch = CobStore::review_patch(
                &bare,
                &str_field(&body, "id")?,
                verdict,
                body.get("summary").and_then(Value::as_str).unwrap_or(""),
                &author,
            )?;
            publish_api_cob(&state, &rp, "patch", &patch.id, "review", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/comment" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let location = match (
                body.get("file_path").and_then(Value::as_str),
                body.get("line").and_then(Value::as_u64),
            ) {
                (Some(fp), Some(ln)) => Some(crate::radicle::CommentLocation {
                    file_path: fp.to_string(),
                    line: ln as u32,
                    end_line: body
                        .get("end_line")
                        .and_then(Value::as_u64)
                        .map(|n| n as u32),
                    side: body
                        .get("side")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    commit_oid: body
                        .get("commit_oid")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                    suggestion: body
                        .get("suggestion")
                        .and_then(Value::as_str)
                        .map(ToString::to_string),
                }),
                _ => None,
            };
            let target = CobStore::get_patch(&bare, &str_field(&body, "id")?)?;
            scope.check_unlocked(target.locked)?;
            let patch = CobStore::comment_patch_inline(
                &bare,
                &target.id,
                &str_field(&body, "body")?,
                body.get("reply_to")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                location,
                &author,
            )?;
            publish_api_cob(&state, &rp, "patch", &patch.id, "comment", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/update" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let preview = CobStore::get_patch(&bare, &id)?;
            if preview.head_repo_uuid.is_some() {
                return Err(VecoError::Conflict(
                    "cross-fork patches must be updated by pushing to their source fork".into(),
                )
                .into());
            }
            let head = body
                .get("head")
                .and_then(Value::as_str)
                .unwrap_or(&preview.head_branch);
            let desc = body
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("updated revision");
            let patch = CobStore::add_patch_revision(&bare, &id, head, desc, &author)?;
            publish_api_cob(&state, &rp, "patch", &patch.id, "synchronize", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/state" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let raw_state = str_field(&body, "state")?;
            let next_state = match raw_state.to_ascii_lowercase().as_str() {
                "open" => PatchState::Open,
                "draft" => PatchState::Draft,
                "archived" | "closed" | "close" => PatchState::Archived,
                other => {
                    return Err(
                        VecoError::InvalidInput(format!("invalid patch state: {other}")).into(),
                    );
                }
            };
            let patch =
                CobStore::set_patch_state(&bare, &str_field(&body, "id")?, next_state, &author)?;
            publish_api_cob(&state, &rp, "patch", &patch.id, &raw_state, &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/merge" => {
            authorize(&state, &principal, "repo:read", &rp, None)?;
            let id = str_field(&body, "id")?;
            let strat = MergeStrategy::parse(
                body.get("strategy")
                    .and_then(Value::as_str)
                    .unwrap_or("merge"),
            )?;
            let preview = CobStore::get_patch(&bare, &id)?;
            let dec = authorize(
                &state,
                &principal,
                "patch:merge",
                &rp,
                Some(&format!("refs/heads/{}", preview.base_branch)),
            )?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            if dec.requirements.require_signed_commits {
                let repo = crate::git::read::open_gix(&bare)?;
                let base_ref = format!("refs/heads/{}", preview.base_branch);
                if let Some(base_oid) = crate::git::write::resolve_exact_ref(&repo, &base_ref)? {
                    crate::git::merge::verify_range_signatures(
                        &bare,
                        &base_oid,
                        &preview.head_oid,
                        &state.store,
                    )?;
                }
            }
            if dec.requirements.require_codeowners {
                let co_eval =
                    crate::review::evaluate_codeowners_for_patch(&state.store, &bare, &preview)?;
                if !co_eval.satisfied {
                    return Err(VecoError::Forbidden(format!(
                        "CODEOWNERS approval required from: {}",
                        co_eval.missing_owners.join(", ")
                    ))
                    .into());
                }
            }
            let delete_branch = body
                .get("delete_branch")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if delete_branch && preview.head_repo_uuid.is_none() {
                if preview.head_branch == rec.default_branch {
                    return Err(VecoError::Forbidden(
                        "cannot delete repository default branch during patch merge".into(),
                    )
                    .into());
                }
                authorize(
                    &state,
                    &principal,
                    "ref:delete",
                    &rp,
                    Some(&format!("refs/heads/{}", preview.head_branch)),
                )?;
            }
            let (merged, res) = CobStore::merge_patch_with_store(
                &bare,
                &id,
                strat,
                &author,
                dec.requirements,
                rec.ci_statuses.clone(),
                delete_branch,
                Some(&state.store),
            )?;
            let _ = crate::review::retarget_stack_children(&bare, &merged, &author);
            let _ =
                crate::git::summary::refresh_repo_language_cache(&state.config, &state.store, &rec);
            publish_api_push(&state, &rp, &actor, &res.full_ref, &res.commit_oid);
            publish_api_cob(&state, &rp, "patch", &merged.id, "merge", &actor);
            Ok(Json(json!({ "patch": merged, "merge": res })))
        }
        "deploy-keys" => {
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let title = body
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("deploy");
            let writable = body
                .get("writable")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let dk =
                state
                    .auth
                    .add_deploy_key(rec.uuid, title, &str_field(&body, "key")?, writable)?;
            Ok(Json(serde_json::to_value(dk)?))
        }
        "settings" => {
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let new_default_branch = body
                .get("default_branch")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let Some(ref br) = new_default_branch {
                crate::git::write::validate_ref_short_name(br)?;
                let out = std::process::Command::new("git")
                    .env_remove("VECO_PROXY_SECRET")
                    .env_remove("VECO_CAST_TOKEN")
                    .env_remove("VECO_MUROS_TOKEN")
                    .arg("--git-dir")
                    .arg(&bare)
                    .args(["symbolic-ref", "HEAD", &format!("refs/heads/{br}")])
                    .output()
                    .map_err(VecoError::Io)?;
                if !out.status.success() {
                    return Err(VecoError::Git(format!(
                        "failed to set default branch '{br}': {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ))
                    .into());
                }
            }
            if let Some(new_priv) = body.get("private").and_then(Value::as_bool)
                && new_priv != rec.private
                && (rec.radicle.published || rec.radicle.rid.is_some() || rec.rid.is_some())
            {
                let rad = state.radicle.clone();
                let rp_unpub = rp.clone();
                tokio::task::spawn_blocking(move || rad.unpublish(&rp_unpub))
                    .await
                    .map_err(|e| {
                        VecoError::Internal(format!("radicle unpublish join error: {e}"))
                    })??;
            }
            let website_update = match body.get("website").and_then(Value::as_str) {
                Some(raw) => {
                    let trimmed = raw.trim();
                    if trimmed.len() > 512 || trimmed.chars().any(|c| c.is_control()) {
                        return Err(VecoError::InvalidInput(
                            "repository website URL must be at most 512 printable characters"
                                .into(),
                        )
                        .into());
                    }
                    if !trimmed.is_empty() {
                        let parsed = reqwest::Url::parse(trimmed).map_err(|e| {
                            VecoError::InvalidInput(format!("invalid repository website URL: {e}"))
                        })?;
                        if !matches!(parsed.scheme(), "http" | "https") {
                            return Err(VecoError::InvalidInput(
                                "repository website URL must use http or https".into(),
                            )
                            .into());
                        }
                        if parsed.host_str().is_none() {
                            return Err(VecoError::InvalidInput(
                                "repository website URL missing host".into(),
                            )
                            .into());
                        }
                        if !parsed.username().is_empty() || parsed.password().is_some() {
                            return Err(VecoError::InvalidInput(
                                "repository website URL must not contain userinfo".into(),
                            )
                            .into());
                        }
                    }
                    Some(trimmed.to_string())
                }
                None => None,
            };
            let updated = state.store.update_repo(rec.uuid, |r| {
                if let Some(desc) = body.get("description").and_then(Value::as_str) {
                    r.description = desc.to_string();
                }
                if let Some(ref site) = website_update {
                    r.website = site.clone();
                }
                if let Some(priv_flag) = body.get("private").and_then(Value::as_bool) {
                    r.private = priv_flag;
                }
                if let Some(ref br) = new_default_branch {
                    r.default_branch = br.clone();
                }
                if let Some(arr) = body.get("topics").and_then(Value::as_array) {
                    r.topics = arr
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
                if let Some(tmpl) = body.get("is_template").and_then(Value::as_bool) {
                    r.is_template = tmpl;
                }
                Ok(())
            })?;
            if updated.radicle.published
                && (!updated.private
                    || (state.config.radicle.allow_private_publish
                        && updated.radicle.private_federation))
                && (body.get("description").is_some() || new_default_branch.is_some())
            {
                let rad = state.radicle.clone();
                let rp_meta = rp.clone();
                let _ =
                    tokio::task::spawn_blocking(move || rad.sync_project_metadata(&rp_meta)).await;
            }
            let sanitized = sanitize_repo_record(&state, &principal, &rp, updated)?;
            Ok(Json(serde_json::to_value(sanitized)?))
        }
        "mv" => {
            let dst = RepoPath::parse(&str_field(&body, "dst")?)?;
            authorize(&state, &principal, "repo:mv", &rp, None)?;
            authorize(&state, &principal, "repo:create", &dst, None)?;
            let rec = state.repos.move_repo(&rp, &dst)?;
            let sanitized = sanitize_repo_record(&state, &principal, &dst, rec)?;
            Ok(Json(serde_json::to_value(sanitized)?))
        }
        "fork" => {
            let dst = RepoPath::parse(&str_field(&body, "dst")?)?;
            authorize(&state, &principal, "repo:read", &rp, None)?;
            authorize(&state, &principal, "repo:create", &dst, None)?;
            let priv_opt = body.get("private").and_then(Value::as_bool);
            let rec = state.repos.fork_repo(&rp, &dst, priv_opt)?;
            Ok(Json(serde_json::to_value(rec)?))
        }
        "sync-fork" => {
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            authorize(
                &state,
                &principal,
                "ref:push",
                &rp,
                Some(&format!("refs/heads/{}", rec.default_branch)),
            )?;
            if let Some(up_uuid) = rec.forked_from
                && let Some(up_rec) = state.store.get_repo_by_uuid(up_uuid)?
                && let Ok(up_rp) = RepoPath::parse(&up_rec.path)
            {
                authorize(&state, &principal, "repo:read", &up_rp, None)?;
            }
            let report = state.repos.sync_fork(&rp)?;
            Ok(Json(serde_json::to_value(report)?))
        }
        "star" => {
            authorize(&state, &principal, "repo:read", &rp, None)?;
            require_writable_user_for_reaction(&principal)?;
            let starred = body.get("starred").and_then(Value::as_bool).unwrap_or(true);
            let rec = state.repos.set_star(&rp, &actor, starred)?;
            let sanitized = sanitize_repo_record(&state, &principal, &rp, rec)?;
            Ok(Json(serde_json::to_value(sanitized)?))
        }
        "watch" => {
            authorize(&state, &principal, "repo:read", &rp, None)?;
            require_writable_user_for_reaction(&principal)?;
            let watching = body
                .get("watching")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let rec = state.repos.set_watch(&rp, &actor, watching)?;
            let sanitized = sanitize_repo_record(&state, &principal, &rp, rec)?;
            Ok(Json(serde_json::to_value(sanitized)?))
        }
        "archive-toggle" => {
            authorize(&state, &principal, "repo:archive", &rp, None)?;
            let archived = body
                .get("archived")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let rec = state.repos.set_archived(&rp, archived)?;
            let sanitized = sanitize_repo_record(&state, &principal, &rp, rec)?;
            Ok(Json(serde_json::to_value(sanitized)?))
        }
        "trash" => {
            authorize(&state, &principal, "repo:trash", &rp, None)?;
            let entry = state.repos.trash_repo(&rp, &principal.label())?;
            Ok(Json(serde_json::to_value(entry)?))
        }
        "rad/publish" => {
            authorize(&state, &principal, "radicle:admin", &rp, None)?;
            let scope =
                crate::radicle::sync::parse_rad_scope(body.get("scope").and_then(Value::as_str))?;
            let rad = state.radicle.clone();
            let rp_c = rp.clone();
            let rec = tokio::task::spawn_blocking(move || rad.publish_with_scope(&rp_c, scope))
                .await
                .map_err(|e| VecoError::Internal(format!("radicle publish join error: {e}")))??;
            Ok(Json(serde_json::to_value(rec)?))
        }
        "rad/unpublish" => {
            authorize(&state, &principal, "radicle:admin", &rp, None)?;
            let rad = state.radicle.clone();
            let rp_c = rp.clone();
            let rec = tokio::task::spawn_blocking(move || rad.unpublish(&rp_c))
                .await
                .map_err(|e| VecoError::Internal(format!("radicle unpublish join error: {e}")))??;
            Ok(Json(serde_json::to_value(rec)?))
        }
        "rad/sync" => {
            authorize(&state, &principal, "radicle:admin", &rp, None)?;
            let scope =
                crate::radicle::sync::parse_rad_scope(body.get("scope").and_then(Value::as_str))?;
            let confirm = body
                .get("confirm")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let rad = state.radicle.clone();
            let rp_c = rp.clone();
            let report =
                tokio::task::spawn_blocking(move || rad.sync_with_options(&rp_c, scope, confirm))
                    .await
                    .map_err(|e| VecoError::Internal(format!("radicle sync join error: {e}")))??;
            Ok(Json(serde_json::to_value(report)?))
        }
        "rad/delegates" => {
            authorize(&state, &principal, "radicle:admin", &rp, None)?;
            let add = body
                .get("add")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let remove = body
                .get("remove")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let (add, remove) = if add.is_none() && remove.is_none() {
                match (
                    body.get("action").and_then(Value::as_str),
                    body.get("did").and_then(Value::as_str),
                ) {
                    (Some("remove" | "rm" | "delete"), Some(d)) => (None, Some(d.to_string())),
                    (_, Some(d)) => (Some(d.to_string()), None),
                    _ => (None, None),
                }
            } else {
                (add, remove)
            };
            let rad = state.radicle.clone();
            let rp_c = rp.clone();
            let delegates = tokio::task::spawn_blocking(move || {
                rad.update_delegates(&rp_c, add.as_deref(), remove.as_deref())
            })
            .await
            .map_err(|e| VecoError::Internal(format!("radicle delegates join error: {e}")))??;
            Ok(Json(serde_json::to_value(delegates)?))
        }
        "rad/threshold" => {
            authorize(&state, &principal, "radicle:admin", &rp, None)?;
            let threshold = body
                .get("threshold")
                .and_then(Value::as_u64)
                .ok_or_else(|| VecoError::InvalidInput("missing integer 'threshold'".into()))?
                as usize;
            let rad = state.radicle.clone();
            let rp_c = rp.clone();
            let res = tokio::task::spawn_blocking(move || rad.update_threshold(&rp_c, threshold))
                .await
                .map_err(|e| VecoError::Internal(format!("radicle threshold join error: {e}")))??;
            Ok(Json(res))
        }
        "rad/proposals" => {
            authorize(&state, &principal, "radicle:admin", &rp, None)?;
            let revision_id = str_field(&body, "revision_id")?;
            let action = str_field(&body, "action")?;
            let rad = state.radicle.clone();
            let rp_c = rp.clone();
            let prop = tokio::task::spawn_blocking(move || {
                rad.act_identity_proposal(&rp_c, &revision_id, &action)
            })
            .await
            .map_err(|e| VecoError::Internal(format!("radicle proposal join error: {e}")))??;
            Ok(Json(serde_json::to_value(prop)?))
        }
        "rad/allow" => {
            authorize(&state, &principal, "radicle:admin", &rp, None)?;
            let add = body
                .get("add")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let remove = body
                .get("remove")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let rad = state.radicle.clone();
            let rp_c = rp.clone();
            let allow = tokio::task::spawn_blocking(move || {
                rad.update_private_allow(&rp_c, add.as_deref(), remove.as_deref())
            })
            .await
            .map_err(|e| VecoError::Internal(format!("radicle allow join error: {e}")))??;
            Ok(Json(serde_json::to_value(allow)?))
        }
        "webhooks" => {
            authorize(&state, &principal, "webhook:admin", &rp, None)?;
            let eng =
                crate::webhooks::WebhookEngine::new(state.config.clone(), state.store.clone());
            let wh = eng.add_webhook(
                &rp,
                &str_field(&body, "url")?,
                str_vec_field(&body, "events"),
                body.get("secret")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
            )?;
            Ok(Json(serde_json::to_value(wh)?))
        }
        "webhooks/test" => {
            authorize(&state, &principal, "webhook:admin", &rp, None)?;
            let id_raw = str_field(&body, "id")?;
            let wh_id = Uuid::parse_str(&id_raw)
                .map_err(|_| VecoError::InvalidInput(format!("invalid webhook UUID: {id_raw}")))?;
            let eng =
                crate::webhooks::WebhookEngine::new(state.config.clone(), state.store.clone());
            Ok(Json(serde_json::to_value(
                eng.test_webhook(&rp, wh_id).await?,
            )?))
        }
        "webhooks/replay" => {
            authorize(&state, &principal, "webhook:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let id_raw = str_field(&body, "delivery_id")?;
            let del_id = Uuid::parse_str(&id_raw)
                .map_err(|_| VecoError::InvalidInput(format!("invalid delivery UUID: {id_raw}")))?;
            let eng =
                crate::webhooks::WebhookEngine::new(state.config.clone(), state.store.clone());
            Ok(Json(serde_json::to_value(
                eng.replay_delivery(rec.uuid, del_id).await?,
            )?))
        }
        "mirrors" => {
            authorize(&state, &principal, "mirror:admin", &rp, None)?;
            let direction = match body
                .get("direction")
                .and_then(Value::as_str)
                .unwrap_or("both")
                .to_ascii_lowercase()
                .as_str()
            {
                "push" => MirrorDirection::Push,
                "pull" => MirrorDirection::Pull,
                "both" | "two_way" | "two-way" | "bidirectional" => MirrorDirection::TwoWay,
                other => {
                    return Err(VecoError::InvalidInput(format!(
                        "invalid mirror direction: {other}"
                    ))
                    .into());
                }
            };
            let eng = crate::mirror::MirrorEngine::new(state.config.clone(), state.store.clone());
            let link = eng.add_mirror(
                &rp,
                &str_field(&body, "name")?,
                &str_field(&body, "url")?,
                direction,
            )?;
            Ok(Json(serde_json::to_value(link)?))
        }
        "mirrors/probe" => {
            authorize(&state, &principal, "mirror:admin", &rp, None)?;
            let eng = crate::mirror::MirrorEngine::new(state.config.clone(), state.store.clone());
            Ok(Json(serde_json::to_value(
                eng.probe(&str_field(&body, "url")?).await?,
            )?))
        }
        "mirrors/sync" => {
            authorize(&state, &principal, "mirror:admin", &rp, None)?;
            let eng = crate::mirror::MirrorEngine::new(state.config.clone(), state.store.clone());
            Ok(Json(serde_json::to_value(eng.sync_repo(&rp)?)?))
        }
        "collaborators" => {
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let username = str_field(&body, "username")?;
            let username = username.trim();
            if username.is_empty() {
                return Err(VecoError::InvalidInput("username is required".into()).into());
            }
            if state.store.get_user(username)?.is_none() {
                return Err(VecoError::NotFound(format!("user not found: {username}")).into());
            }
            let perm = body
                .get("permission")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "write".to_string());
            let actions = collaborator_actions(&perm)?;
            let canonical = rec.path;
            let rule_id = format!("collab:{canonical}:{}", username.to_ascii_lowercase());
            Policy::mutate_locked(
                &state.config.state_dir,
                &state.config.policy_path(),
                |policy| {
                    policy.rules.retain(|r| r.id != rule_id);
                    policy.rules.push(PolicyRule {
                        id: rule_id.clone(),
                        principals: vec![format!("user:{username}")],
                        paths: vec![canonical],
                        refs: Vec::new(),
                        actions,
                        effect: Effect::Allow,
                        bypass: Vec::new(),
                        require_approvals: None,
                        require_ci: None,
                        require_signed_commits: None,
                        require_codeowners: None,
                        commit_message_regex: None,
                    });
                    Ok(())
                },
            )?;
            Ok(Json(json!({
                "username": username,
                "permission": perm,
                "rule_id": rule_id,
            })))
        }
        "branch-protections" => {
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let raw_pattern = body
                .get("branch_pattern")
                .or_else(|| body.get("pattern"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("branch_pattern is required".into()))?;
            let pattern = raw_pattern
                .strip_prefix("refs/heads/")
                .unwrap_or(raw_pattern);
            let block_force_push = body
                .get("block_force_push")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let require_approvals_raw = body
                .get("require_approvals")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let require_approvals = u32::try_from(require_approvals_raw)
                .map_err(|_| VecoError::InvalidInput("require_approvals out of range".into()))?;
            if require_approvals > 100 {
                return Err(VecoError::InvalidInput(
                    "require_approvals must be at most 100".into(),
                )
                .into());
            }
            let require_ci = body
                .get("require_ci")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let require_signed_commits = body
                .get("require_signed_commits")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let require_codeowners = body
                .get("require_codeowners")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let commit_message_regex = body
                .get("commit_message_regex")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            if let Some(ref pat) = commit_message_regex {
                regex::Regex::new(pat).map_err(|e| {
                    VecoError::InvalidInput(format!("invalid commit_message_regex '{pat}': {e}"))
                })?;
            }
            if !block_force_push
                && require_approvals == 0
                && !require_ci
                && !require_signed_commits
                && !require_codeowners
                && commit_message_regex.is_none()
            {
                return Err(VecoError::InvalidInput(
                    "branch protection must enable at least one enforcement option".into(),
                )
                .into());
            }
            let ref_glob = if raw_pattern.starts_with("refs/") {
                raw_pattern.to_string()
            } else {
                format!("refs/heads/{pattern}")
            };
            let canonical = rec.path;
            let slug = sanitize_protection_slug(pattern)?;
            let id = format!("protect:{canonical}:{slug}");
            let deny_id = format!("protect-deny:{canonical}:{slug}");
            let req_id = format!("protect-req:{canonical}:{slug}");
            let regex_for_rule = commit_message_regex.clone();
            Policy::mutate_locked(
                &state.config.state_dir,
                &state.config.policy_path(),
                |policy| {
                    policy.rules.retain(|r| r.id != deny_id && r.id != req_id);
                    if block_force_push {
                        policy.rules.push(PolicyRule {
                            id: deny_id,
                            principals: vec!["*".to_string()],
                            paths: vec![canonical.clone()],
                            refs: vec![ref_glob.clone()],
                            actions: vec!["ref:force-push".to_string(), "ref:delete".to_string()],
                            effect: Effect::Deny,
                            bypass: vec!["@admins".to_string()],
                            require_approvals: None,
                            require_ci: None,
                            require_signed_commits: None,
                            require_codeowners: None,
                            commit_message_regex: None,
                        });
                    }
                    if require_approvals > 0
                        || require_ci
                        || require_signed_commits
                        || require_codeowners
                        || regex_for_rule.is_some()
                    {
                        policy.rules.push(PolicyRule {
                            id: req_id,
                            principals: vec!["*".to_string()],
                            paths: vec![canonical],
                            refs: vec![ref_glob],
                            actions: vec![
                                "ref:push".to_string(),
                                "ref:force-push".to_string(),
                                "patch:merge".to_string(),
                            ],
                            effect: Effect::Allow,
                            bypass: Vec::new(),
                            require_approvals: (require_approvals > 0).then_some(require_approvals),
                            require_ci: require_ci.then_some(true),
                            require_signed_commits: require_signed_commits.then_some(true),
                            require_codeowners: require_codeowners.then_some(true),
                            commit_message_regex: regex_for_rule,
                        });
                    }
                    Ok(())
                },
            )?;
            Ok(Json(json!({
                "id": id,
                "branch_pattern": pattern,
                "block_force_push": block_force_push,
                "require_approvals": require_approvals,
                "require_ci": require_ci,
                "require_signed_commits": require_signed_commits,
                "require_codeowners": require_codeowners,
                "commit_message_regex": commit_message_regex,
            })))
        }
        "ci/trigger" => {
            authorize(&state, &principal, "repo:write", &rp, None)?;
            let rec = state.store.get_repo_by_path(&rp)?;
            let default_ref = rec
                .as_ref()
                .map(|r| format!("refs/heads/{}", r.default_branch))
                .unwrap_or_else(|| "refs/heads/main".to_string());
            let raw_ref = body
                .get("ref_name")
                .or_else(|| body.get("ref"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let gix_repo = crate::git::read::open_gix(&bare)?;
            let (ref_name, resolved_oid) = match raw_ref {
                None | Some("HEAD") => {
                    let oid = crate::git::read::resolve_commit_oid(&gix_repo, Some(&default_ref))?;
                    (default_ref, oid)
                }
                Some(r) if r.starts_with("refs/") => {
                    let oid = crate::git::read::resolve_commit_oid(&gix_repo, Some(r))?;
                    (r.to_string(), oid)
                }
                Some(r) => {
                    let head_ref = format!("refs/heads/{r}");
                    if let Some(oid) =
                        crate::git::read::resolve_commit_oid(&gix_repo, Some(&head_ref))?
                    {
                        (head_ref, Some(oid))
                    } else {
                        let tag_ref = format!("refs/tags/{r}");
                        if let Some(oid) =
                            crate::git::read::resolve_commit_oid(&gix_repo, Some(&tag_ref))?
                        {
                            (tag_ref, Some(oid))
                        } else {
                            (head_ref, None)
                        }
                    }
                }
            };
            let commit = match body
                .get("commit")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(c) => c.to_string(),
                None => resolved_oid
                    .ok_or_else(|| VecoError::NotFound(format!("ref not found: {ref_name}")))?
                    .to_string(),
            };
            let eng = crate::ci::CiEngine::new(
                state.config.clone(),
                state.store.clone(),
                state.bus.clone(),
            );
            let report = eng.trigger(&rp, &commit, &ref_name, &actor).await?;
            Ok(Json(serde_json::to_value(report)?))
        }
        "ci/status" => {
            authorize(&state, &principal, "repo:write", &rp, None)?;
            let eng = crate::ci::CiEngine::new(
                state.config.clone(),
                state.store.clone(),
                state.bus.clone(),
            );
            let rec = eng.record_status(
                &rp,
                &str_field(&body, "commit")?,
                body.get("context")
                    .and_then(Value::as_str)
                    .unwrap_or("cast"),
                &str_field(&body, "state")?,
                body.get("target_url")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                body.get("description")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            )?;
            Ok(Json(serde_json::to_value(rec)?))
        }
        "watch/preset" => {
            authorize(&state, &principal, "repo:read", &rp, None)?;
            require_writable_user_for_reaction(&principal)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let preset = if let Some(val) = body.get("preset") {
                if let Some(s) = val.as_str() {
                    crate::workspace::WatchPreset::parse_simple(s)?
                } else {
                    serde_json::from_value::<crate::workspace::WatchPreset>(val.clone())?
                }
            } else if body.get("mode").is_some() {
                serde_json::from_value::<crate::workspace::WatchPreset>(body.clone())?
            } else {
                return Err(
                    VecoError::InvalidInput("missing 'preset' or 'mode' field".into()).into(),
                );
            };
            let saved = crate::workspace::WorkspaceEngine::set_watch_preset(
                &state.store,
                &actor,
                rec.uuid,
                preset,
            )?;
            Ok(Json(serde_json::to_value(saved)?))
        }
        "patches/stack" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let change_id = body
                .get("change_id")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let stack_id = body
                .get("stack_id")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let stack_parent_change_id = body
                .get("stack_parent_change_id")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let patch = CobStore::set_patch_stack(
                &bare,
                &id,
                change_id,
                stack_id,
                stack_parent_change_id,
                &author,
            )?;
            publish_api_cob(&state, &rp, "patch", &patch.id, "stack", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/stack/sync" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let base_branch = body
                .get("base_branch")
                .or_else(|| body.get("base"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&rec.default_branch)
                .to_string();
            let draft = body.get("draft").and_then(Value::as_bool).unwrap_or(false);
            let branches_filter: Option<Vec<String>> = body
                .get("branches")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                })
                .filter(|v| !v.is_empty());
            let sd = state.config.state_dir.clone();
            let bare_c = bare.clone();
            let author_c = author.clone();
            let report = tokio::task::spawn_blocking(move || {
                crate::review::sync_patch_stack(
                    &sd,
                    &bare_c,
                    rec.uuid,
                    &base_branch,
                    draft,
                    branches_filter.as_deref(),
                    &author_c,
                )
            })
            .await
            .map_err(|e| VecoError::Internal(format!("stack sync join error: {e}")))??;
            for p in &report.created {
                publish_api_cob(&state, &rp, "patch", &p.id, "create", &actor);
            }
            Ok(Json(serde_json::to_value(report)?))
        }
        "patches/stack/restack" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let target = body
                .get("stack_id")
                .or_else(|| body.get("patch_id"))
                .or_else(|| body.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("stack_id or patch_id is required".into()))?
                .to_string();
            let preview_all = CobStore::list_patches(&bare, None)?;
            let anchor = preview_all
                .iter()
                .find(|p| p.stack_id.as_deref() == Some(target.as_str()))
                .cloned()
                .or_else(|| CobStore::get_patch(&bare, &target).ok())
                .ok_or_else(|| {
                    VecoError::NotFound(format!("stack or patch not found: {target}"))
                })?;
            let preview_stack =
                crate::review::build_patch_stack(&bare, Some(&anchor.id), None, &[])?;
            if preview_stack.has_cycle {
                return Err(VecoError::Conflict(
                    "cannot restack patch stack containing a dependency cycle".into(),
                )
                .into());
            }
            for node in &preview_stack.nodes {
                if matches!(node.state, PatchState::Open | PatchState::Draft) {
                    if node.head_branch == rec.default_branch
                        || node.head_branch == node.base_branch
                    {
                        return Err(VecoError::Forbidden(format!(
                            "cannot force-rebase protected or default branch '{}'",
                            node.head_branch
                        ))
                        .into());
                    }
                    authorize(
                        &state,
                        &principal,
                        "ref:force-push",
                        &rp,
                        Some(&format!("refs/heads/{}", node.head_branch)),
                    )?;
                }
            }
            let sd = state.config.state_dir.clone();
            let bare_c = bare.clone();
            let author_c = author.clone();
            let report = tokio::task::spawn_blocking(move || {
                crate::review::restack_patch_stack(&sd, &bare_c, rec.uuid, &target, &author_c)
            })
            .await
            .map_err(|e| VecoError::Internal(format!("stack restack join error: {e}")))??;
            for item in &report.restacked {
                publish_api_cob(&state, &rp, "patch", &item.patch_id, "synchronize", &actor);
                if item.new_head_oid != item.old_head_oid {
                    publish_api_push(
                        &state,
                        &rp,
                        &actor,
                        &format!("refs/heads/{}", item.head_branch),
                        &item.new_head_oid,
                    );
                }
            }
            Ok(Json(serde_json::to_value(report)?))
        }
        "patches/stack/merge" => {
            authorize(&state, &principal, "repo:read", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let target = body
                .get("stack_id")
                .or_else(|| body.get("patch_id"))
                .or_else(|| body.get("id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("stack_id or patch_id is required".into()))?
                .to_string();
            let strat = MergeStrategy::parse(
                body.get("strategy")
                    .and_then(Value::as_str)
                    .unwrap_or("rebase"),
            )?;
            let delete_branches = body
                .get("delete_branches")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let preview_all = CobStore::list_patches(&bare, None)?;
            let anchor = preview_all
                .iter()
                .find(|p| p.stack_id.as_deref() == Some(target.as_str()))
                .cloned()
                .or_else(|| CobStore::get_patch(&bare, &target).ok())
                .ok_or_else(|| {
                    VecoError::NotFound(format!("stack or patch not found: {target}"))
                })?;
            let preview_stack =
                crate::review::build_patch_stack(&bare, Some(&anchor.id), None, &[])?;
            if preview_stack.has_cycle {
                return Err(VecoError::Conflict(
                    "cannot merge patch stack containing a dependency cycle".into(),
                )
                .into());
            }
            let mut target_branches: std::collections::BTreeSet<String> = preview_stack
                .nodes
                .iter()
                .filter(|n| matches!(n.state, PatchState::Open | PatchState::Draft))
                .map(|n| n.base_branch.clone())
                .collect();
            if target_branches.is_empty() {
                target_branches.insert(rec.default_branch.clone());
            }
            let mut reqs_by_branch = std::collections::BTreeMap::new();
            for br in &target_branches {
                let dec = authorize(
                    &state,
                    &principal,
                    "patch:merge",
                    &rp,
                    Some(&format!("refs/heads/{br}")),
                )?;
                reqs_by_branch.insert(br.clone(), dec.requirements);
            }
            let mut restack_allowed = std::collections::BTreeSet::new();
            for node in &preview_stack.nodes {
                if matches!(node.state, PatchState::Open | PatchState::Draft)
                    && node.head_branch != rec.default_branch
                    && authorize(
                        &state,
                        &principal,
                        "ref:force-push",
                        &rp,
                        Some(&format!("refs/heads/{}", node.head_branch)),
                    )
                    .is_ok()
                {
                    restack_allowed.insert(node.head_branch.clone());
                }
            }
            if delete_branches {
                for node in &preview_stack.nodes {
                    if node.head_branch == rec.default_branch {
                        return Err(VecoError::Forbidden(
                            "cannot delete repository default branch during stack merge".into(),
                        )
                        .into());
                    }
                    authorize(
                        &state,
                        &principal,
                        "ref:delete",
                        &rp,
                        Some(&format!("refs/heads/{}", node.head_branch)),
                    )?;
                }
            }
            let gix_repo = crate::git::read::open_gix(&bare)?;
            for node in &preview_stack.nodes {
                if matches!(node.state, PatchState::Open | PatchState::Draft) {
                    if reqs_by_branch
                        .get(&node.base_branch)
                        .is_some_and(|r| r.require_signed_commits)
                        && let Some(base_oid) = crate::git::write::resolve_exact_ref(
                            &gix_repo,
                            &format!("refs/heads/{}", node.base_branch),
                        )?
                    {
                        crate::git::merge::verify_range_signatures(
                            &bare,
                            &base_oid,
                            &node.head_oid,
                            &state.store,
                        )?;
                    }
                    if reqs_by_branch
                        .get(&node.base_branch)
                        .is_some_and(|r| r.require_codeowners)
                        && let Ok(patch_full) = CobStore::get_patch(&bare, &node.patch_id)
                    {
                        let co_eval = crate::review::evaluate_codeowners_for_patch(
                            &state.store,
                            &bare,
                            &patch_full,
                        )?;
                        if !co_eval.satisfied {
                            return Err(VecoError::Forbidden(format!(
                                "patch !{} requires CODEOWNERS approval from: {}",
                                node.number,
                                co_eval.missing_owners.join(", ")
                            ))
                            .into());
                        }
                    }
                }
            }
            let sd = state.config.state_dir.clone();
            let bare_c = bare.clone();
            let author_c = author.clone();
            let ci_statuses = rec.ci_statuses.clone();
            let default_br = rec.default_branch.clone();
            let report = tokio::task::spawn_blocking(move || {
                crate::review::merge_patch_stack(
                    &sd,
                    &bare_c,
                    rec.uuid,
                    &target,
                    strat,
                    delete_branches,
                    &ci_statuses,
                    &reqs_by_branch,
                    &default_br,
                    &restack_allowed,
                    &author_c,
                )
            })
            .await
            .map_err(|e| VecoError::Internal(format!("stack merge join error: {e}")))??;
            for item in &report.merged {
                publish_api_cob(&state, &rp, "patch", &item.patch_id, "merge", &actor);
                if let Ok(p) = CobStore::get_patch(&bare, &item.patch_id) {
                    publish_api_push(
                        &state,
                        &rp,
                        &actor,
                        &format!("refs/heads/{}", p.base_branch),
                        &item.commit_oid,
                    );
                }
            }
            Ok(Json(serde_json::to_value(report)?))
        }
        "jj/undo" => {
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let dry_run = body
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if rec.archived && !dry_run {
                return Err(
                    VecoError::Forbidden("repository is archived and read-only".into()).into(),
                );
            }
            let op_id = body
                .get("op_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let sd = state.config.state_dir.clone();
            let bare_c = bare.clone();
            let actor_c = actor.clone();
            let email_c = author.email.clone();
            let report = tokio::task::spawn_blocking(move || {
                crate::jj::undo_op(
                    &sd,
                    &bare_c,
                    rec.uuid,
                    op_id.as_deref(),
                    dry_run,
                    &actor_c,
                    &email_c,
                )
            })
            .await
            .map_err(|e| VecoError::Internal(format!("jj undo join error: {e}")))??;
            if !dry_run {
                for delta in &report.bookmark_changes {
                    let oid = delta
                        .to_oid
                        .as_deref()
                        .unwrap_or("0000000000000000000000000000000000000000");
                    publish_api_push(
                        &state,
                        &rp,
                        &actor,
                        &format!("refs/heads/{}", delta.name),
                        oid,
                    );
                }
            }
            Ok(Json(serde_json::to_value(report)?))
        }
        "patches/reviewers" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let patch = CobStore::request_patch_reviewers(
                &bare,
                &id,
                str_vec_field(&body, "add"),
                str_vec_field(&body, "remove"),
                &author,
            )?;
            publish_api_cob(&state, &rp, "patch", &patch.id, "reviewers", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/resolve-thread" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let comment_id = str_field(&body, "comment_id")?;
            let resolved = body
                .get("resolved")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let patch = CobStore::resolve_patch_thread(&bare, &id, &comment_id, resolved, &author)?;
            publish_api_cob(&state, &rp, "patch", &patch.id, "resolve_thread", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/review-file" => {
            authorize(&state, &principal, "repo:read", &rp, None)?;
            let username = require_user_principal(&principal)?;
            let id = str_field(&body, "id")?;
            let file_path = body
                .get("file_path")
                .or_else(|| body.get("path"))
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    VecoError::InvalidInput("missing string field 'file_path'".into())
                })?;
            let reviewed = body
                .get("reviewed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let progress = crate::review::mark_file_reviewed(
                &state.config,
                &state.store,
                &username,
                rec.uuid,
                &bare,
                &id,
                file_path,
                reviewed,
            )?;
            Ok(Json(serde_json::to_value(progress)?))
        }
        "patches/pending" => {
            authorize(&state, &principal, "repo:read", &rp, None)?;
            let username = require_user_principal(&principal)?;
            let id = str_field(&body, "id")?;
            let comment_body = str_field(&body, "body")?;
            let reply_to = body
                .get("reply_to")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let location = if let Some(loc_val) = body.get("location") {
                if loc_val.is_null() {
                    None
                } else {
                    Some(serde_json::from_value::<crate::radicle::CommentLocation>(
                        loc_val.clone(),
                    )?)
                }
            } else {
                match (
                    body.get("file_path").and_then(Value::as_str),
                    body.get("line").and_then(Value::as_u64),
                ) {
                    (Some(fp), Some(ln)) => Some(crate::radicle::CommentLocation {
                        file_path: fp.to_string(),
                        line: ln as u32,
                        end_line: body
                            .get("end_line")
                            .and_then(Value::as_u64)
                            .map(|n| n as u32),
                        side: body
                            .get("side")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        commit_oid: body
                            .get("commit_oid")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        suggestion: body
                            .get("suggestion")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                    }),
                    _ => None,
                }
            };
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let pending = crate::review::add_pending_comment(
                &state.store,
                &username,
                rec.uuid,
                &bare,
                &id,
                &comment_body,
                reply_to,
                location,
            )?;
            Ok(Json(serde_json::to_value(pending)?))
        }
        "patches/pending/submit" => {
            authorize(&state, &principal, "patch:review", &rp, None)?;
            let _username = require_user_principal(&principal)?;
            let id = str_field(&body, "id")?;
            scope.check_unlocked(CobStore::get_patch(&bare, &id)?.locked)?;
            let verdict = ReviewVerdict::parse(
                body.get("verdict")
                    .and_then(Value::as_str)
                    .unwrap_or("comment"),
            )?;
            let summary = body.get("summary").and_then(Value::as_str).unwrap_or("");
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let submitted = crate::review::submit_pending_review(
                &state.config,
                &state.store,
                &state.bus,
                &rec,
                &bare,
                &id,
                verdict,
                summary,
                &author,
            )?;
            Ok(Json(serde_json::to_value(submitted)?))
        }
        "patches/pending/discard" => {
            authorize(&state, &principal, "repo:read", &rp, None)?;
            let username = require_user_principal(&principal)?;
            let id = str_field(&body, "id")?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let discarded = crate::review::discard_pending_comments(
                &state.store,
                &username,
                rec.uuid,
                &bare,
                &id,
            )?;
            Ok(Json(json!({ "discarded": discarded })))
        }
        "patches/apply-suggestion" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let patch = CobStore::get_patch(&bare, &id)?;
            if patch.head_repo_uuid.is_some() {
                return Err(VecoError::Conflict(
                    "cannot apply suggestion directly to a cross-fork patch".into(),
                )
                .into());
            }
            let head = format!("refs/heads/{}", patch.head_branch);
            let decision = authorize(&state, &principal, "ref:push", &rp, Some(&head))?;
            if decision.requirements.require_approvals > 0
                || decision.requirements.require_ci
                || decision.requirements.require_signed_commits
                || decision.requirements.require_codeowners
            {
                return Err(
                    VecoError::Forbidden("cannot edit protected branch directly".into()).into(),
                );
            }
            let id = patch.id;
            let comment_id = str_field(&body, "comment_id")?;
            let message = body.get("message").and_then(Value::as_str);
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let applied = crate::review::apply_suggestion(
                &state.bus,
                &rec,
                &bare,
                &id,
                &comment_id,
                message,
                &author,
            )?;
            Ok(Json(serde_json::to_value(applied)?))
        }
        "patches/resolve-conflicts" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let patch = CobStore::get_patch(&bare, &id)?;
            if patch.head_repo_uuid.is_some() {
                return Err(VecoError::Conflict(
                    "cross-fork patch conflicts must be resolved in the source fork".into(),
                )
                .into());
            }
            let head = format!("refs/heads/{}", patch.head_branch);
            let decision = authorize(&state, &principal, "ref:push", &rp, Some(&head))?;
            if decision.requirements.require_approvals > 0
                || decision.requirements.require_ci
                || decision.requirements.require_signed_commits
                || decision.requirements.require_codeowners
            {
                return Err(
                    VecoError::Forbidden("cannot edit protected branch directly".into()).into(),
                );
            }
            let id = patch.id;
            let raw_res = body
                .get("resolutions")
                .cloned()
                .ok_or_else(|| VecoError::InvalidInput("missing 'resolutions' map".into()))?;
            let resolutions: std::collections::BTreeMap<String, String> =
                serde_json::from_value(raw_res)?;
            let patch = crate::review::resolve_conflicts_at(
                &bare,
                &id,
                resolutions,
                &author,
                body.get("base_oid").and_then(Value::as_str),
                body.get("head_oid").and_then(Value::as_str),
            )?;
            publish_api_push(&state, &rp, &actor, &head, &patch.head_oid);
            publish_api_cob(&state, &rp, "patch", &patch.id, "synchronize", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/auto-merge" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let strategy = MergeStrategy::parse(
                body.get("strategy")
                    .and_then(Value::as_str)
                    .unwrap_or("merge"),
            )?;
            let patch = if enabled {
                crate::review::MergeQueueEngine::schedule(
                    &state.config,
                    &state.store,
                    &rp,
                    &id,
                    strategy,
                    &principal,
                    &author,
                    true,
                )?
            } else {
                crate::review::MergeQueueEngine::cancel(
                    &state.config,
                    &state.store,
                    &rp,
                    &id,
                    &principal,
                    &author,
                )?
            };
            publish_api_cob(&state, &rp, "patch", &patch.id, "auto_merge", &actor);
            if body
                .get("try_now")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                let outcome = crate::review::MergeQueueEngine::try_auto_merge(
                    &state.config,
                    &state.store,
                    &state.bus,
                    &rp,
                    &id,
                    &principal,
                    &author,
                )?;
                return Ok(Json(serde_json::to_value(outcome)?));
            }
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/queue" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let strategy = MergeStrategy::parse(
                body.get("strategy")
                    .and_then(Value::as_str)
                    .unwrap_or("merge"),
            )?;
            let patch = crate::review::MergeQueueEngine::enqueue_patch(
                &state.config,
                &state.store,
                &bare,
                &rp,
                &id,
                strategy,
                &principal,
                &author,
            )?;
            publish_api_cob(&state, &rp, "patch", &patch.id, "queue", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "patches/queue/process" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let outcome = crate::review::MergeQueueEngine::process_queue_item(
                &state.config,
                &state.store,
                &state.bus,
                &rp,
                &id,
                &principal,
                &author,
            )?;
            Ok(Json(serde_json::to_value(outcome)?))
        }
        "patches/queue/dequeue" => {
            authorize(&state, &principal, "patch:write", &rp, None)?;
            let id = str_field(&body, "id")?;
            let patch = crate::review::MergeQueueEngine::cancel(
                &state.config,
                &state.store,
                &rp,
                &id,
                &principal,
                &author,
            )?;
            publish_api_cob(&state, &rp, "patch", &patch.id, "dequeue", &actor);
            Ok(Json(serde_json::to_value(patch)?))
        }
        "deployments" => {
            authorize(&state, &principal, "repo:write", &rp, None)?;
            let commit_oid = body
                .get("commit_oid")
                .or_else(|| body.get("commit"))
                .and_then(Value::as_str)
                .ok_or_else(|| VecoError::InvalidInput("missing string field 'commit_oid'".into()))?
                .to_string();
            let dep = crate::store::DeploymentRecord {
                id: body
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                environment: str_field(&body, "environment")?,
                commit_oid,
                ref_name: body
                    .get("ref_name")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                status: body
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("pending")
                    .to_string(),
                url: body
                    .get("url")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                actor: actor.clone(),
                cast_run_id: body
                    .get("cast_run_id")
                    .and_then(Value::as_str)
                    .map(ToString::to_string),
                deployed_at: chrono::Utc::now(),
            };
            let saved =
                crate::integrations::CastIntegration::record_deployment(&state.store, &rp, dep)?;
            Ok(Json(serde_json::to_value(saved)?))
        }
        "template" => {
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let enabled = body
                .get("is_template")
                .or_else(|| body.get("enabled"))
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let updated = state.store.update_repo(rec.uuid, |r| {
                r.is_template = enabled;
                Ok(())
            })?;
            let sanitized = sanitize_repo_record(&state, &principal, &rp, updated)?;
            Ok(Json(serde_json::to_value(sanitized)?))
        }
        other => Ok(Json(api_tracker::repo_post(&scope, other, &body).await?)),
    }
}

async fn repo_ops_delete(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(rest): Path<String>,
    Query(q): Query<RepoOpQuery>,
    body: Option<Json<Value>>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let (rp, op) = split_repo_op(&rest)?;
    let bare = rp.bare_disk_path(&state.config.repos_dir);
    let actor = principal.username().unwrap_or("anonymous").to_string();
    let author = CommitAuthor {
        name: actor.clone(),
        email: format!("{actor}@{}", state.config.domain),
    };

    match op {
        "file" => {
            let branch = q.rev.as_deref().unwrap_or("main");
            let file = q
                .path
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?path=".into()))?;
            let message = body
                .as_ref()
                .and_then(|b| b.get("message"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("delete file");
            authorize(
                &state,
                &principal,
                "ref:push",
                &rp,
                Some(&format!("refs/heads/{branch}")),
            )?;
            let res = delete_file_in_bare_repo(&bare, branch, file, message, &author, None)?;
            if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
                let _ = crate::git::summary::refresh_repo_language_cache(
                    &state.config,
                    &state.store,
                    &rec,
                );
            }
            Ok(Json(serde_json::to_value(res)?))
        }
        "branch" => {
            let name = q
                .rev
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?rev=<branch>".into()))?;
            authorize(
                &state,
                &principal,
                "ref:delete",
                &rp,
                Some(&format!("refs/heads/{name}")),
            )?;
            delete_branch(&bare, name)?;
            if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
                spawn_jj_sync(&state, &rp, rec.uuid, &actor);
            }
            Ok(Json(json!({ "deleted": name })))
        }
        "tag" => {
            let name = q
                .rev
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?rev=<tag>".into()))?;
            authorize(
                &state,
                &principal,
                "tag:delete",
                &rp,
                Some(&format!("refs/tags/{name}")),
            )?;
            delete_tag(&bare, name)?;
            if let Some(rec) = state.store.get_repo_by_path(&rp)? {
                state.store.update_repo(rec.uuid, |r| {
                    r.release_links.retain(|l| l.tag != name);
                    r.release_meta.remove(name);
                    Ok(())
                })?;
                spawn_jj_sync(&state, &rp, rec.uuid, &actor);
            }
            Ok(Json(json!({ "deleted": name })))
        }
        "release" => {
            let tag = q
                .rev
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?rev=<tag>".into()))?;
            authorize(&state, &principal, "release:write", &rp, None)?;
            delete_release(&bare, tag)?;
            if let Some(rec) = state.store.get_repo_by_path(&rp)? {
                state.store.update_repo(rec.uuid, |r| {
                    r.release_links.retain(|l| l.tag != tag);
                    r.release_meta.remove(tag);
                    Ok(())
                })?;
                spawn_jj_sync(&state, &rp, rec.uuid, &actor);
            }
            Ok(Json(json!({ "deleted": tag })))
        }
        "releases/links" => {
            let tag = q
                .tag
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?tag=<tag>".into()))?;
            let name = q
                .name
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?name=<asset>".into()))?;
            authorize(&state, &principal, "release:write", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let mut removed = None;
            state.store.update_repo(rec.uuid, |r| {
                let pos = r
                    .release_links
                    .iter()
                    .position(|l| l.tag == tag && l.name == name)
                    .ok_or_else(|| {
                        VecoError::NotFound(format!("release link not found: {tag}/{name}"))
                    })?;
                removed = Some(r.release_links.remove(pos));
                Ok(())
            })?;
            Ok(Json(serde_json::to_value(removed)?))
        }
        "wiki" => {
            let slug = q
                .path
                .as_deref()
                .ok_or_else(|| VecoError::InvalidInput("missing ?path=<slug>".into()))?;
            authorize(&state, &principal, "wiki:write", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let wiki_dir = rp
                .parent_repo()
                .wiki_repo()
                .bare_disk_path(&state.config.repos_dir);
            let res = wiki_delete(&wiki_dir, &rec.default_branch, slug, &author)?;
            Ok(Json(serde_json::to_value(res)?))
        }
        "deploy-keys" => {
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<key_id>".into()))?;
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let target = state
                .store
                .list_ssh_keys()?
                .into_iter()
                .find(|k| {
                    (k.id.to_string() == id || k.fingerprint == id)
                        && matches!(k.kind, SshKeyKind::Deploy { repo_uuid, .. } if repo_uuid == rec.uuid)
                })
                .ok_or_else(|| VecoError::NotFound(format!("deploy key not found: {id}")))?;
            let removed = state.store.delete_ssh_key(&target.id.to_string())?;
            Ok(Json(serde_json::to_value(removed)?))
        }
        "webhooks" => {
            let id_raw =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<webhook_uuid>".into()))?;
            let wh_id = Uuid::parse_str(id_raw)
                .map_err(|_| VecoError::InvalidInput(format!("invalid webhook UUID: {id_raw}")))?;
            authorize(&state, &principal, "webhook:admin", &rp, None)?;
            let eng =
                crate::webhooks::WebhookEngine::new(state.config.clone(), state.store.clone());
            Ok(Json(serde_json::to_value(eng.remove_webhook(&rp, wh_id)?)?))
        }
        "mirrors" => {
            let id =
                q.id.as_deref()
                    .ok_or_else(|| VecoError::InvalidInput("missing ?id=<name_or_uuid>".into()))?;
            authorize(&state, &principal, "mirror:admin", &rp, None)?;
            let eng = crate::mirror::MirrorEngine::new(state.config.clone(), state.store.clone());
            Ok(Json(serde_json::to_value(eng.remove_mirror(&rp, id)?)?))
        }
        other if other == "collaborators" || other.starts_with("collaborators/") => {
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let username = other
                .strip_prefix("collaborators/")
                .filter(|s| !s.is_empty())
                .or(q.name.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("missing collaborator username".into()))?;
            let canonical = rec.path;
            let rule_id = format!("collab:{canonical}:{}", username.to_ascii_lowercase());
            Policy::mutate_locked(
                &state.config.state_dir,
                &state.config.policy_path(),
                |policy| {
                    let before = policy.rules.len();
                    policy.rules.retain(|r| r.id != rule_id);
                    if policy.rules.len() == before {
                        return Err(VecoError::NotFound(format!(
                            "collaborator not found: {username}"
                        )));
                    }
                    Ok(())
                },
            )?;
            Ok(Json(json!({ "username": username, "deleted": true })))
        }
        other if other == "branch-protections" || other.starts_with("branch-protections/") => {
            authorize(&state, &principal, "repo:admin", &rp, None)?;
            let rec = state
                .store
                .get_repo_by_path(&rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            let raw_id = other
                .strip_prefix("branch-protections/")
                .filter(|s| !s.is_empty())
                .or(q.id.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("missing branch protection id".into()))?;
            let canonical = rec.path;
            let prefix = format!("protect:{canonical}:");
            let slug = raw_id
                .strip_prefix(&prefix)
                .or_else(|| {
                    if !raw_id.contains(':') {
                        Some(raw_id)
                    } else {
                        None
                    }
                })
                .ok_or_else(|| {
                    VecoError::NotFound(format!("branch protection not found: {raw_id}"))
                })?;
            let deny_id = format!("protect-deny:{canonical}:{slug}");
            let req_id = format!("protect-req:{canonical}:{slug}");
            Policy::mutate_locked(
                &state.config.state_dir,
                &state.config.policy_path(),
                |policy| {
                    let before = policy.rules.len();
                    policy.rules.retain(|r| r.id != deny_id && r.id != req_id);
                    if policy.rules.len() == before {
                        return Err(VecoError::NotFound(format!(
                            "branch protection not found: {raw_id}"
                        )));
                    }
                    Ok(())
                },
            )?;
            Ok(Json(
                json!({ "id": format!("{prefix}{slug}"), "deleted": true }),
            ))
        }
        other => {
            let scope = Scope {
                state: &state,
                principal: &principal,
                rp: &rp,
                bare: &bare,
            };
            let name = q.name.as_deref();
            Ok(Json(api_tracker::repo_delete(&scope, other, name)?))
        }
    }
}

fn require_mirror_namespace_auth(principal: &Principal, is_org: bool) -> Result<()> {
    match principal {
        Principal::Anonymous => Err(VecoError::Unauthorized("authentication required".into())),
        Principal::DeployKey { .. } | Principal::Service { .. } => Err(VecoError::Forbidden(
            "only user principals can update mirror namespaces".into(),
        )),
        Principal::User {
            is_admin,
            token_scopes,
            repo_grants,
            ..
        } => {
            if *is_admin {
                return Ok(());
            }
            if repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
                return Err(VecoError::Forbidden(
                    "repository-scoped tokens cannot update mirror namespaces".into(),
                ));
            }
            if let Some(scopes) = token_scopes {
                let allowed = if is_org {
                    scopes.iter().any(|s| {
                        matches!(
                            s,
                            TokenScope::Admin | TokenScope::MirrorAdmin | TokenScope::OrgAdmin
                        )
                    })
                } else {
                    scopes.iter().any(|s| {
                        matches!(
                            s,
                            TokenScope::Admin | TokenScope::MirrorAdmin | TokenScope::Write
                        )
                    })
                };
                if !allowed {
                    return Err(VecoError::Forbidden(
                        "token lacks scope to update mirror namespace".into(),
                    ));
                }
            }
            Ok(())
        }
    }
}

async fn set_mirror_namespace_handler(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(owner): Path<String>,
    Json(body): Json<Value>,
) -> std::result::Result<Json<Value>, ApiError> {
    let caller = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let ns_raw = body
        .get("namespace")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if ns_raw.len() > 256 || ns_raw.chars().any(|c| c.is_control()) {
        return Err(VecoError::InvalidInput(
            "mirror namespace must be at most 256 printable characters".into(),
        )
        .into());
    }
    let ns_opt = (!ns_raw.is_empty()).then(|| ns_raw.to_string());
    if state.store.get_user(&owner)?.is_some() {
        require_mirror_namespace_auth(&caller, false)?;
        require_self_or_admin(&caller, &owner)?;
        let updated = state.store.update_user(&owner, |u| {
            u.mirror_namespace = ns_opt.clone();
            Ok(())
        })?;
        return Ok(Json(json!({
            "owner": owner,
            "kind": "user",
            "namespace": updated.mirror_namespace,
        })));
    }
    if let Some(org) = state.store.get_org(&owner)? {
        require_mirror_namespace_auth(&caller, true)?;
        let is_org_owner = caller.is_admin()
            || caller.username().is_some_and(|u| {
                org.members.iter().any(|m| {
                    m.username.eq_ignore_ascii_case(u) && m.role == crate::store::OrgRole::Owner
                })
            });
        if !is_org_owner {
            return Err(VecoError::Forbidden(format!(
                "only organization owners or admins can update mirror namespace for '{owner}'"
            ))
            .into());
        }
        let updated = state.store.set_org_mirror_namespace(&owner, ns_opt)?;
        return Ok(Json(json!({
            "owner": owner,
            "kind": "org",
            "namespace": updated.mirror_namespace,
        })));
    }
    Err(VecoError::NotFound(format!("owner not found: {owner}")).into())
}

fn collaborator_actions(permission: &str) -> Result<Vec<String>> {
    match permission {
        "read" => Ok(vec![
            "repo:read".into(),
            "issue:read".into(),
            "patch:read".into(),
            "release:read".into(),
        ]),
        "write" => Ok(vec![
            "repo:read".into(),
            "repo:write".into(),
            "ref:push".into(),
            "tag:create".into(),
            "issue:*".into(),
            "patch:*".into(),
            "release:read".into(),
            "wiki:write".into(),
        ]),
        "admin" => Ok(vec![
            "repo:*".into(),
            "ref:*".into(),
            "tag:*".into(),
            "issue:*".into(),
            "patch:*".into(),
            "release:*".into(),
            "webhook:*".into(),
            "mirror:admin".into(),
            "radicle:admin".into(),
            "wiki:*".into(),
        ]),
        other => Err(VecoError::InvalidInput(format!(
            "invalid collaborator permission '{other}' (expected read, write, or admin)"
        ))),
    }
}

fn infer_collaborator_permission(actions: &[String]) -> &'static str {
    if actions.iter().any(|a| a == "*" || a == "repo:*") {
        "admin"
    } else if actions
        .iter()
        .any(|a| a == "repo:write" || a == "ref:push" || a == "patch:*")
    {
        "write"
    } else {
        "read"
    }
}

fn list_repo_collaborators(policy: &Policy, canonical: &str, include_rule_id: bool) -> Vec<Value> {
    let prefix = format!("collab:{canonical}:");
    let mut out = Vec::new();
    for rule in &policy.rules {
        if rule.id.starts_with(&prefix) && rule.effect == Effect::Allow {
            let username = rule
                .principals
                .first()
                .and_then(|p| p.strip_prefix("user:"))
                .or_else(|| rule.id.strip_prefix(&prefix))
                .unwrap_or("");
            if !username.is_empty() {
                let mut entry = json!({
                    "username": username,
                    "permission": infer_collaborator_permission(&rule.actions),
                });
                if include_rule_id && let Some(obj) = entry.as_object_mut() {
                    obj.insert("rule_id".to_string(), Value::String(rule.id.clone()));
                }
                out.push(entry);
            }
        }
    }
    out
}

fn sanitize_protection_slug(pattern: &str) -> Result<String> {
    let mut slug = String::new();
    for b in pattern.trim().as_bytes() {
        let c = *b as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '*') {
            slug.push(c);
        } else {
            slug.push_str(&format!("~{b:02x}"));
        }
    }
    if slug.is_empty() || slug.len() > 128 {
        return Err(VecoError::InvalidInput(format!(
            "invalid branch protection pattern: {pattern}"
        )));
    }
    Ok(slug)
}

fn sanitize_attachment_filename(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 160
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.chars().any(char::is_control)
    {
        return Err(VecoError::InvalidInput(format!(
            "invalid attachment filename: '{raw}'"
        )));
    }
    let clean: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        return Err(VecoError::InvalidInput(
            "invalid attachment filename".into(),
        ));
    }
    Ok(clean)
}

fn guess_safe_attachment_mime(filename: &str) -> &'static str {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if lower.ends_with(".gif") {
        "image/gif"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else if lower.ends_with(".pdf") {
        "application/pdf"
    } else if lower.ends_with(".txt") || lower.ends_with(".log") {
        "text/plain; charset=utf-8"
    } else if lower.ends_with(".md") {
        "text/markdown; charset=utf-8"
    } else if lower.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}

fn resolve_safe_attachment_mime(filename: &str, requested: Option<&str>) -> Result<&'static str> {
    if let Some(req) = requested {
        let base = req.split(';').next().unwrap_or(req).trim();
        if matches!(
            base,
            "text/html"
                | "application/xhtml+xml"
                | "image/svg+xml"
                | "application/javascript"
                | "text/javascript"
        ) {
            return Err(VecoError::InvalidInput(format!(
                "disallowed active content type for attachment: {base}"
            )));
        }
    }
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".html")
        || lower.ends_with(".htm")
        || lower.ends_with(".svg")
        || lower.ends_with(".xhtml")
        || lower.ends_with(".js")
        || lower.ends_with(".mjs")
    {
        return Err(VecoError::InvalidInput(format!(
            "disallowed active file extension for attachment: {filename}"
        )));
    }
    Ok(guess_safe_attachment_mime(filename))
}

fn enforce_commit_subject_regexes(subject: &str, patterns: &[String]) -> Result<()> {
    for pat in patterns {
        let re = regex::Regex::new(pat).map_err(|e| {
            VecoError::InvalidInput(format!("invalid commit_message_regex '{pat}': {e}"))
        })?;
        if !re.is_match(subject) {
            return Err(VecoError::Forbidden(format!(
                "commit subject '{subject}' does not match policy regex '{pat}'"
            )));
        }
    }
    Ok(())
}

struct BranchProtectionEntry {
    pattern: String,
    block_force_push: bool,
    require_approvals: u32,
    require_ci: bool,
    require_signed: bool,
    require_codeowners: bool,
    commit_message_regex: Option<String>,
}

fn list_repo_branch_protections(policy: &Policy, canonical: &str) -> Vec<Value> {
    let deny_prefix = format!("protect-deny:{canonical}:");
    let req_prefix = format!("protect-req:{canonical}:");
    let mut grouped: std::collections::BTreeMap<String, BranchProtectionEntry> =
        std::collections::BTreeMap::new();
    for rule in &policy.rules {
        if let Some(slug) = rule.id.strip_prefix(&deny_prefix) {
            let pat = rule
                .refs
                .first()
                .map(|r| r.strip_prefix("refs/heads/").unwrap_or(r).to_string())
                .unwrap_or_else(|| slug.to_string());
            let entry = grouped
                .entry(slug.to_string())
                .or_insert_with(|| BranchProtectionEntry {
                    pattern: pat,
                    block_force_push: false,
                    require_approvals: 0,
                    require_ci: false,
                    require_signed: false,
                    require_codeowners: false,
                    commit_message_regex: None,
                });
            entry.block_force_push = true;
        } else if let Some(slug) = rule.id.strip_prefix(&req_prefix) {
            let pat = rule
                .refs
                .first()
                .map(|r| r.strip_prefix("refs/heads/").unwrap_or(r).to_string())
                .unwrap_or_else(|| slug.to_string());
            let entry = grouped
                .entry(slug.to_string())
                .or_insert_with(|| BranchProtectionEntry {
                    pattern: pat,
                    block_force_push: false,
                    require_approvals: 0,
                    require_ci: false,
                    require_signed: false,
                    require_codeowners: false,
                    commit_message_regex: None,
                });
            entry.require_approvals = entry
                .require_approvals
                .max(rule.require_approvals.unwrap_or(0));
            entry.require_ci |= rule.require_ci == Some(true);
            entry.require_signed |= rule.require_signed_commits == Some(true);
            entry.require_codeowners |= rule.require_codeowners == Some(true);
            if let Some(ref re) = rule.commit_message_regex {
                entry.commit_message_regex = Some(re.clone());
            }
        }
    }
    grouped
        .into_iter()
        .map(|(slug, e)| {
            json!({
                "id": format!("protect:{canonical}:{slug}"),
                "branch_pattern": e.pattern,
                "block_force_push": e.block_force_push,
                "require_approvals": e.require_approvals,
                "require_ci": e.require_ci,
                "require_signed_commits": e.require_signed,
                "require_codeowners": e.require_codeowners,
                "commit_message_regex": e.commit_message_regex,
            })
        })
        .collect()
}

pub(super) fn spawn_jj_sync(state: &AppState, rp: &RepoPath, repo_uuid: Uuid, actor: &str) {
    let sd = state.config.state_dir.clone();
    let bare = rp.parent_repo().bare_disk_path(&state.config.repos_dir);
    let actor_owned = actor.to_string();
    let email = format!("{actor}@{}", state.config.domain);
    tokio::task::spawn_blocking(move || {
        let _ = crate::jj::store::sync_from_git(&sd, &bare, repo_uuid, &actor_owned, &email);
    });
}

pub(super) fn publish_api_push(
    state: &AppState,
    rp: &RepoPath,
    actor: &str,
    full_ref: &str,
    new_oid: &str,
) {
    state.metrics.inc_push();
    if let Ok(Some(rec)) = state.store.get_repo_by_path(rp) {
        spawn_jj_sync(state, rp, rec.uuid, actor);
        state.bus.publish(VecoEvent::Push {
            repo_uuid: rec.uuid,
            repo_path: rec.path,
            actor: actor.to_string(),
            updates: vec![crate::events::RefUpdate {
                old_oid: "0000000000000000000000000000000000000000".to_string(),
                new_oid: new_oid.to_string(),
                ref_name: full_ref.to_string(),
            }],
            ci_skip: false,
            push_options: Vec::new(),
        });
    }
}

pub(super) fn publish_api_cob(
    state: &AppState,
    rp: &RepoPath,
    kind: &str,
    object_id: &str,
    action: &str,
    actor: &str,
) {
    if let Ok(Some(rec)) = state.store.get_repo_by_path(rp) {
        state.bus.publish(VecoEvent::CobChanged {
            repo_uuid: rec.uuid,
            kind: kind.to_string(),
            object_id: object_id.to_string(),
            action: action.to_string(),
            actor: actor.to_string(),
        });
    }
}

pub(super) fn str_field(body: &Value, key: &str) -> Result<String> {
    body.get(key)
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| VecoError::InvalidInput(format!("missing string field '{key}'")))
}

pub(super) fn str_vec_field(body: &Value, key: &str) -> Vec<String> {
    body.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn sanitize_repo_record(
    state: &AppState,
    principal: &Principal,
    rp: &RepoPath,
    mut rec: crate::store::RepoRecord,
) -> Result<crate::store::RepoRecord> {
    if !principal.is_admin() {
        let policy = Policy::load_or_default(&state.config.policy_path())?;
        let acl = AclEngine::new(policy, state.store.clone());
        if !acl
            .evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: "webhook:admin".into(),
                path: rp.clone(),
                ref_name: None,
                repo: Some(rec.clone()),
            })?
            .allowed
        {
            rec.webhooks.clear();
        }
        if !acl
            .evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: "mirror:admin".into(),
                path: rp.clone(),
                ref_name: None,
                repo: Some(rec.clone()),
            })?
            .allowed
        {
            rec.mirrors.clear();
        }
    }
    Ok(rec)
}

fn require_user_principal(principal: &Principal) -> Result<String> {
    match principal {
        Principal::User { username, .. } => Ok(username.clone()),
        Principal::Anonymous => Err(VecoError::Unauthorized("authentication required".into())),
        Principal::DeployKey { .. } | Principal::Service { .. } => {
            Err(VecoError::Forbidden("user authentication required".into()))
        }
    }
}

pub(crate) fn require_writable_user_for_reaction(principal: &Principal) -> Result<()> {
    match principal {
        Principal::Anonymous => Err(VecoError::Unauthorized("authentication required".into())),
        Principal::User { token_scopes, .. } => {
            if let Some(scopes) = token_scopes
                && !scopes.iter().any(|s| {
                    matches!(
                        s,
                        TokenScope::Admin | TokenScope::Write | TokenScope::RepoWrite
                    )
                })
            {
                return Err(VecoError::Forbidden(
                    "read-only tokens cannot star or watch repositories".into(),
                ));
            }
            Ok(())
        }
        Principal::DeployKey { .. } | Principal::Service { .. } => Err(VecoError::Forbidden(
            "only user principals can star or watch repositories".into(),
        )),
    }
}

fn require_admin(
    state: &AppState,
    headers: &HeaderMap,
    via_unix: bool,
    peer_ip: Option<IpAddr>,
) -> Result<Principal> {
    let p = extract_principal_with_peer(headers, via_unix, peer_ip, state)?;
    if matches!(p, Principal::Anonymous) {
        return Err(VecoError::Unauthorized("authentication required".into()));
    }
    if !p.is_admin() {
        return Err(VecoError::Forbidden(
            "administrator privileges required".into(),
        ));
    }
    Ok(p)
}

pub(crate) fn authorize(
    state: &AppState,
    principal: &Principal,
    action: &str,
    rp: &RepoPath,
    ref_name: Option<&str>,
) -> Result<crate::acl::Decision> {
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let dec = AclEngine::new(policy, state.store.clone()).evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: action.to_string(),
        path: rp.clone(),
        ref_name: ref_name.map(ToString::to_string),
        repo: None,
    })?;
    let _ =
        AuditLog::new(&state.config.state_dir).record(&principal.label(), action, ref_name, &dec);
    if !dec.allowed {
        if matches!(principal, Principal::Anonymous) {
            return Err(VecoError::Unauthorized("authentication required".into()));
        }
        return Err(match dec.reason {
            crate::acl::DecisionReason::ArchivedLock => {
                VecoError::Locked("repository is archived".into())
            }
            _ => VecoError::Forbidden(format!("denied ({:?})", dec.reason)),
        });
    }
    Ok(dec)
}
