//! Standard Gitea/Forgejo-compatible `/api/v1/*` API surface (repos, tags, issues, comments, commit statuses, releases, assets).

use std::collections::HashMap;
use std::path::PathBuf;

use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::acl::{AclEngine, AuditLog, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::ci::CiEngine;
use crate::error::{Result, VecoError};
use crate::git::merge::MergeStrategy;
use crate::git::read::{
    list_branches, list_tags, list_tree, open_gix, read_blob, resolve_commit_oid,
};
use crate::git::write::{
    CommitAuthor, FileWriteRequest, ReleaseInfo, create_release, delete_file_in_bare_repo,
    hydrate_release_links, list_releases, validate_release_link_url, write_file_in_bare_repo,
};
use crate::http::{ApiError, AppState, PeerIp, ViaUnixSocket, extract_principal_with_peer};
use crate::path::RepoPath;
use crate::radicle::{
    CobComment, CobStore, Issue, IssueState, NewPatchRequest, Patch, PatchReview, PatchState,
    ReviewVerdict,
};
use crate::store::{
    CiStatusRecord, LabelRecord, MilestoneRecord, OrgRecord, OrgVisibility, ReleaseAssetLink,
    RepoRecord, SshKeyKind, SshKeyRecord, WebhookConfig,
};

/// Builds the `/api/v1/*` Gitea-compatibility router.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/user", get(get_current_user))
        .route("/api/v1/user/repos", post(create_user_repo))
        .route(
            "/api/v1/user/keys",
            get(list_user_keys_compat).post(create_user_key_compat),
        )
        .route("/api/v1/user/keys/{id}", delete(delete_user_key_compat))
        .route("/api/v1/user/orgs", get(list_user_orgs_compat))
        .route("/api/v1/orgs/{org}", get(get_org_compat))
        .route(
            "/api/v1/orgs/{org}/repos",
            get(list_org_repos_compat).post(create_org_repo),
        )
        .route("/api/v1/repos/search", get(search_repos_compat))
        .route(
            "/api/v1/repos/{*path}",
            get(repo_wildcard_get)
                .post(repo_wildcard_post)
                .patch(repo_wildcard_patch)
                .put(repo_wildcard_put)
                .delete(repo_wildcard_delete),
        )
}

#[derive(Debug, Deserialize)]
struct CreateRepoPayload {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    private: Option<bool>,
    #[serde(default)]
    default_branch: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    page: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct CreateIssuePayload {
    title: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default)]
    assignees: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PatchIssuePayload {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateStatusPayload {
    state: String,
    #[serde(default)]
    context: Option<String>,
    #[serde(default)]
    target_url: Option<String>,
    #[serde(default)]
    description: String,
}

#[derive(Debug, Deserialize)]
struct CreateCommentPayload {
    body: String,
}

#[derive(Debug, Deserialize)]
struct CreateReleasePayload {
    #[serde(alias = "tag")]
    tag_name: String,
    #[serde(default)]
    target_commitish: Option<String>,
    #[serde(default, alias = "title")]
    name: Option<String>,
    #[serde(default)]
    body: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

#[derive(Debug, Default, Deserialize)]
struct CreateAssetJsonPayload {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, alias = "url")]
    external_url: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    platform: Option<String>,
}

#[derive(Debug, Serialize)]
struct CompatRepo {
    id: String,
    name: String,
    full_name: String,
    description: String,
    private: bool,
    archived: bool,
    default_branch: String,
    clone_url: String,
    ssh_url: String,
    html_url: String,
    stars_count: usize,
    watchers_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pushed_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
    owner: Value,
}

fn to_compat_repo(rec: &RepoRecord, domain: &str, ssh_user: &str) -> CompatRepo {
    let parts: Vec<&str> = rec.path.split('/').collect();
    let owner = parts.first().copied().unwrap_or("");
    let name = parts.last().copied().unwrap_or(&rec.path);
    CompatRepo {
        id: rec.uuid.to_string(),
        name: name.to_string(),
        full_name: rec.path.clone(),
        description: rec.description.clone(),
        private: rec.private,
        archived: rec.archived,
        default_branch: rec.default_branch.clone(),
        clone_url: format!("https://{domain}/{}.git", rec.path),
        ssh_url: format!("ssh://{ssh_user}@{domain}/{}.git", rec.path),
        html_url: format!("https://{domain}/{}", rec.path),
        stars_count: rec.stars.len(),
        watchers_count: rec.watchers.len(),
        pushed_at: rec.pushed_at,
        updated_at: rec.last_activity_at(),
        owner: json!({
            "login": owner,
            "username": owner,
        }),
    }
}

fn to_compat_issue(issue: &Issue) -> Value {
    json!({
        "id": issue.id,
        "number": issue.number,
        "title": issue.title,
        "body": issue.description,
        "state": match issue.state {
            IssueState::Open => "open",
            IssueState::Closed => "closed",
        },
        "user": { "login": issue.author, "username": issue.author },
        "labels": issue.labels.iter().map(|l| json!({ "name": l })).collect::<Vec<_>>(),
        "assignees": issue.assignees.iter().map(|a| json!({ "login": a })).collect::<Vec<_>>(),
        "comments": issue.comments.len(),
        "created_at": issue.created_at,
        "updated_at": issue.updated_at,
    })
}

fn to_compat_comment(comment: &CobComment) -> Value {
    json!({
        "id": comment.id,
        "body": comment.body,
        "user": { "login": comment.author, "username": comment.author },
        "created_at": comment.created_at,
        "updated_at": comment.edited_at.unwrap_or(comment.created_at),
    })
}

fn to_compat_pull(patch: &Patch, domain: &str, repo_canonical: &str) -> Value {
    let state = match patch.state {
        PatchState::Open | PatchState::Draft => "open",
        PatchState::Merged | PatchState::Archived => "closed",
    };
    let merged = patch.state == PatchState::Merged;
    let merged_at = patch.merges.last().map(|m| m.merged_at);
    let merge_commit_sha = patch.merges.last().map(|m| m.commit_oid.clone());
    json!({
        "id": patch.id,
        "number": patch.number,
        "title": patch.title,
        "body": patch.description,
        "state": state,
        "draft": patch.state == PatchState::Draft,
        "merged": merged,
        "merged_at": merged_at,
        "merge_commit_sha": merge_commit_sha,
        "user": { "login": patch.author, "username": patch.author },
        "base": {
            "ref": patch.base_branch,
            "sha": patch.base_oid,
            "label": patch.base_branch,
        },
        "head": {
            "ref": patch.head_branch,
            "sha": patch.head_oid,
            "label": patch.head_repo_path.as_ref().map(|p| format!("{p}:{}", patch.head_branch)).unwrap_or_else(|| patch.head_branch.clone()),
            "repo_path": patch.head_repo_path,
        },
        "labels": patch.labels.iter().map(|l| json!({ "name": l })).collect::<Vec<_>>(),
        "comments": patch.comments.len(),
        "html_url": format!("https://{domain}/{repo_canonical}/pulls/{}", patch.number),
        "created_at": patch.created_at,
        "updated_at": patch.updated_at,
    })
}

fn to_compat_review(rev: &PatchReview) -> Value {
    let state = match rev.verdict {
        ReviewVerdict::Accept => "APPROVED",
        ReviewVerdict::Reject => "REQUEST_CHANGES",
        ReviewVerdict::Comment => "COMMENT",
    };
    json!({
        "id": rev.id,
        "user": { "login": rev.reviewer, "username": rev.reviewer },
        "body": rev.summary,
        "state": state,
        "commit_id": rev.revision_id,
        "submitted_at": rev.created_at,
    })
}

fn to_compat_hook(hook: &WebhookConfig) -> Value {
    json!({
        "id": hook.id.to_string(),
        "type": "gitea",
        "active": hook.active,
        "events": hook.events,
        "config": {
            "url": hook.url,
            "content_type": hook.content_type,
        },
        "created_at": hook.created_at,
        "updated_at": hook.created_at,
    })
}

fn to_compat_key(key: &SshKeyRecord) -> Value {
    let read_only = match &key.kind {
        SshKeyKind::Deploy { writable, .. } => !writable,
        SshKeyKind::User { .. } => false,
    };
    json!({
        "id": key.id.to_string(),
        "title": key.title,
        "key": key.public_key,
        "fingerprint": key.fingerprint,
        "read_only": read_only,
        "created_at": key.created_at,
    })
}

fn to_compat_label(label: &LabelRecord, idx: usize) -> Value {
    json!({
        "id": idx + 1,
        "name": label.name,
        "color": label.color,
        "description": label.description,
    })
}

fn to_compat_milestone(m: &MilestoneRecord, idx: usize) -> Value {
    json!({
        "id": idx + 1,
        "title": m.title,
        "description": m.description,
        "state": if m.closed { "closed" } else { "open" },
        "due_on": m.due_on.map(|d| format!("{d}T00:00:00Z")),
        "created_at": m.created_at,
    })
}

fn to_compat_org(org: &OrgRecord) -> Value {
    let vis = match org.visibility {
        OrgVisibility::Public => "public",
        OrgVisibility::Limited => "limited",
        OrgVisibility::Private => "private",
    };
    json!({
        "id": org.name,
        "username": org.name,
        "name": org.name,
        "full_name": org.display_name,
        "description": org.description,
        "visibility": vis,
    })
}

async fn list_user_keys_compat(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let Principal::User { username, .. } = principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    let keys: Vec<Value> = state
        .store
        .list_ssh_keys()?
        .into_iter()
        .filter(|k| matches!(&k.kind, SshKeyKind::User { username: u, .. } if u.eq_ignore_ascii_case(&username)))
        .map(|k| to_compat_key(&k))
        .collect();
    Ok(Json(Value::Array(keys)))
}

async fn create_user_key_compat(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let ctx = crate::http::extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let Principal::User {
        ref username,
        ref token_scopes,
        ref repo_grants,
        ..
    } = ctx.principal
    else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    if let Some(scopes) = token_scopes
        && !scopes.contains(&crate::store::TokenScope::Admin)
    {
        return Err(
            VecoError::Forbidden("scoped tokens cannot register user SSH keys".into()).into(),
        );
    }
    if repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
        return Err(VecoError::Forbidden(
            "repo-scoped tokens cannot register user SSH keys".into(),
        )
        .into());
    }
    let key_expires_at = if let Some(caller_exp) = ctx.expires_at {
        if caller_exp <= chrono::Utc::now().timestamp() {
            return Err(VecoError::Unauthorized("token has expired".into()).into());
        }
        chrono::DateTime::from_timestamp(caller_exp, 0)
    } else {
        None
    };
    let effective_admin = ctx.principal.is_admin();
    let title = body
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VecoError::InvalidInput("title is required".into()))?;
    let key = body
        .get("key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VecoError::InvalidInput("key is required".into()))?;
    let rec = state.auth.add_user_ssh_key_full(
        username,
        title,
        key,
        repo_grants.clone(),
        token_scopes.clone(),
        if effective_admin { None } else { Some(false) },
        key_expires_at,
        ctx.jti.clone(),
    )?;
    Ok((StatusCode::CREATED, Json(to_compat_key(&rec))))
}

async fn delete_user_key_compat(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> std::result::Result<StatusCode, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let Principal::User {
        ref username,
        ref token_scopes,
        ref repo_grants,
        ..
    } = principal
    else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    if let Some(scopes) = token_scopes
        && !scopes.contains(&crate::store::TokenScope::Admin)
    {
        return Err(
            VecoError::Forbidden("scoped tokens cannot delete user SSH keys".into()).into(),
        );
    }
    if repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
        return Err(
            VecoError::Forbidden("repo-scoped tokens cannot delete user SSH keys".into()).into(),
        );
    }
    let existing = state
        .store
        .list_ssh_keys()?
        .into_iter()
        .find(|k| {
            matches!(k.kind, SshKeyKind::User { .. })
                && (k.id.to_string() == id || k.fingerprint == id)
        })
        .ok_or_else(|| VecoError::NotFound(format!("SSH key not found: {id}")))?;
    let owns = matches!(&existing.kind, SshKeyKind::User { username: u, .. } if u.eq_ignore_ascii_case(username));
    if !owns && !principal.is_admin() {
        return Err(VecoError::Forbidden("cannot delete another user's SSH key".into()).into());
    }
    state.store.delete_ssh_key(&existing.id.to_string())?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_user_orgs_compat(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let Principal::User { username, .. } = principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    let orgs: Vec<Value> = state
        .store
        .list_orgs()?
        .into_iter()
        .filter(|o| {
            o.members
                .iter()
                .any(|m| m.username.eq_ignore_ascii_case(&username))
        })
        .map(|o| to_compat_org(&o))
        .collect();
    Ok(Json(Value::Array(orgs)))
}

async fn get_org_compat(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(org_name): Path<String>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let org = state
        .store
        .get_org(&org_name)?
        .ok_or_else(|| VecoError::NotFound(format!("organization not found: {org_name}")))?;
    let visible = match org.visibility {
        OrgVisibility::Public => true,
        OrgVisibility::Limited => !matches!(principal, Principal::Anonymous),
        OrgVisibility::Private => {
            principal.is_admin()
                || principal.username().is_some_and(|u| {
                    org.members
                        .iter()
                        .any(|m| m.username.eq_ignore_ascii_case(u))
                })
        }
    };
    if !visible {
        return Err(VecoError::NotFound(format!("organization not found: {org_name}")).into());
    }
    Ok(Json(to_compat_org(&org)))
}

async fn list_org_repos_compat(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(org_name): Path<String>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let org = state
        .store
        .get_org(&org_name)?
        .ok_or_else(|| VecoError::NotFound(format!("organization not found: {org_name}")))?;
    let visible = match org.visibility {
        OrgVisibility::Public => true,
        OrgVisibility::Limited => !matches!(principal, Principal::Anonymous),
        OrgVisibility::Private => {
            principal.is_admin()
                || principal.username().is_some_and(|u| {
                    org.members
                        .iter()
                        .any(|m| m.username.eq_ignore_ascii_case(u))
                })
        }
    };
    if !visible {
        return Err(VecoError::NotFound(format!("organization not found: {org_name}")).into());
    }
    let prefix = format!("{}/", org.name);
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());
    let mut repos = Vec::new();
    for rec in state.store.list_repos()? {
        if !rec.path.starts_with(&prefix) {
            continue;
        }
        if let Ok(rp) = RepoPath::parse(&rec.path)
            && acl
                .evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: "repo:read".into(),
                    path: rp,
                    ref_name: None,
                    repo: Some(rec.clone()),
                })?
                .allowed
        {
            repos.push(serde_json::to_value(to_compat_repo(
                &rec,
                &state.config.domain,
                &state.config.server.ssh_user,
            ))?);
        }
    }
    Ok(Json(Value::Array(repos)))
}

fn to_compat_status(status: &CiStatusRecord, id: usize) -> Value {
    json!({
        "id": id,
        "status": status.state,
        "state": status.state,
        "context": status.context,
        "target_url": status.target_url.clone().unwrap_or_default(),
        "description": status.description,
        "created_at": status.updated_at,
        "updated_at": status.updated_at,
    })
}

/// Computes a deterministic positive 53-bit integer ID for a release tag name.
fn release_id_for_tag(tag: &str) -> u64 {
    let digest = Sha256::digest(tag.as_bytes());
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&digest[..8]);
    let val = u64::from_be_bytes(raw) & 0x001F_FFFF_FFFF_FFFF;
    if val == 0 { 1 } else { val }
}

fn to_compat_asset(link: &ReleaseAssetLink, id: usize) -> Value {
    json!({
        "id": id,
        "name": link.name,
        "size": link.size.unwrap_or(0),
        "browser_download_url": link.url,
        "sha256": link.sha256,
        "content_type": link.content_type,
        "platform": link.platform,
        "created_at": link.created_at,
    })
}

fn to_compat_release(rel: &ReleaseInfo, domain: &str, repo_canonical: &str) -> Value {
    let assets: Vec<Value> = rel
        .links
        .iter()
        .enumerate()
        .map(|(i, l)| to_compat_asset(l, i + 1))
        .collect();
    json!({
        "id": release_id_for_tag(&rel.tag),
        "tag_name": rel.tag,
        "target_commitish": rel.target_commit_oid,
        "name": rel.title,
        "body": rel.body,
        "draft": rel.draft,
        "prerelease": rel.prerelease,
        "author": { "login": rel.author, "username": rel.author },
        "created_at": rel.created_at,
        "published_at": rel.created_at,
        "html_url": format!("https://{domain}/{repo_canonical}/releases/tag/{}", rel.tag),
        "assets": assets,
    })
}

async fn get_current_user(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = principal.is_admin();
    let Principal::User { username, .. } = principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    let user = state
        .store
        .get_user(&username)?
        .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
    Ok(Json(json!({
        "login": user.username,
        "username": user.username,
        "full_name": user.display_name,
        "email": user.email,
        "is_admin": is_admin,
        "created": user.created_at,
    })))
}

async fn create_user_repo(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(payload): Json<CreateRepoPayload>,
) -> std::result::Result<(StatusCode, Json<CompatRepo>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let Principal::User { ref username, .. } = principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    let rp = RepoPath::parse(&format!("{username}/{}", payload.name))?;
    check_acl(&state, &principal, "repo:create", &rp)?;
    let rec = state.repos.create_repo(
        &rp,
        payload.private,
        Some(&payload.description),
        payload.default_branch.as_deref(),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(to_compat_repo(
            &rec,
            &state.config.domain,
            &state.config.server.ssh_user,
        )),
    ))
}

async fn create_org_repo(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(org): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<CreateRepoPayload>,
) -> std::result::Result<(StatusCode, Json<CompatRepo>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let rp = RepoPath::parse(&format!("{org}/{}", payload.name))?;
    check_acl(&state, &principal, "repo:create", &rp)?;
    let rec = state.repos.create_repo(
        &rp,
        payload.private,
        Some(&payload.description),
        payload.default_branch.as_deref(),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(to_compat_repo(
            &rec,
            &state.config.domain,
            &state.config.server.ssh_user,
        )),
    ))
}

async fn search_repos_compat(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Query(q): Query<SearchQuery>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());

    let needle = q.q.trim().to_ascii_lowercase();
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let page = q.page.unwrap_or(1).max(1);
    let skip = (page - 1).saturating_mul(limit);

    let mut visible = Vec::new();
    for rec in state.store.list_repos()? {
        if !needle.is_empty()
            && !rec.path.to_ascii_lowercase().contains(&needle)
            && !rec.description.to_ascii_lowercase().contains(&needle)
        {
            continue;
        }
        if let Ok(rp) = RepoPath::parse(&rec.path)
            && acl
                .evaluate(&AuthzRequest {
                    principal: principal.clone(),
                    action: "repo:read".into(),
                    path: rp,
                    ref_name: None,
                    repo: Some(rec.clone()),
                })?
                .allowed
        {
            visible.push(to_compat_repo(
                &rec,
                &state.config.domain,
                &state.config.server.ssh_user,
            ));
        }
    }

    let slice: Vec<_> = visible.into_iter().skip(skip).take(limit).collect();
    Ok(Json(json!({
        "ok": true,
        "data": slice,
    })))
}

async fn repo_wildcard_get(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(raw_path): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> std::result::Result<Response, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let decoded = decode_compat_path(&raw_path);
    let trimmed = decoded.as_str();

    // GET /api/v1/repos/{*repo}/contents (root tree)
    if let Some(repo_str) = trimmed
        .strip_suffix("/contents")
        .filter(|s| s.contains('/'))
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "repo:read", &rp)?;
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let rev = query.get("ref").map(String::as_str);
        let entries = list_tree(&bare, rev, None)?;
        let out: Vec<Value> = entries
            .into_iter()
            .map(|e| {
                json!({
                    "type": if e.kind == "tree" { "dir" } else { "file" },
                    "name": e.name,
                    "path": e.path,
                    "sha": e.oid,
                    "size": e.size,
                })
            })
            .collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    // GET /api/v1/repos/{*repo}/contents/{*file}
    if let Some((repo_str, file_path)) =
        split_compat_repo_subpath(&state.store, trimmed, "/contents/")
    {
        let rp = RepoPath::parse(&repo_str)?;
        check_acl(&state, &principal, "repo:read", &rp)?;
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let rev = query.get("ref").map(String::as_str);
        if let Ok(blob) = read_blob(&bare, rev, &file_path) {
            let encoded = BASE64_STANDARD.encode(&blob.bytes);
            let name = file_path.rsplit('/').next().unwrap_or(&file_path);
            return Ok(Json(json!({
                "type": "file",
                "encoding": "base64",
                "size": blob.size,
                "name": name,
                "path": file_path,
                "sha": blob.oid,
                "content": encoded,
            }))
            .into_response());
        }
        let entries = list_tree(&bare, rev, Some(&file_path))?;
        let out: Vec<Value> = entries
            .into_iter()
            .map(|e| {
                json!({
                    "type": if e.kind == "tree" { "dir" } else { "file" },
                    "name": e.name,
                    "path": e.path,
                    "sha": e.oid,
                    "size": e.size,
                })
            })
            .collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    // GET /api/v1/repos/{*repo}/pulls/{index}/reviews
    if let Some(prefix) = trimmed.strip_suffix("/reviews")
        && let Some((repo_str, index)) = prefix.rsplit_once("/pulls/")
        && repo_str.contains('/')
        && !index.is_empty()
        && !index.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "patch:read", &rp)?;
        let patch = CobStore::get_patch(&rp.bare_disk_path(&state.config.repos_dir), index)?;
        let out: Vec<Value> = patch.reviews.iter().map(to_compat_review).collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    // GET /api/v1/repos/{*repo}/pulls/{index}
    if let Some((repo_str, index)) = trimmed.rsplit_once("/pulls/")
        && repo_str.contains('/')
        && !index.is_empty()
        && !index.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "patch:read", &rp)?;
        let patch = CobStore::get_patch(&rp.bare_disk_path(&state.config.repos_dir), index)?;
        return Ok(Json(to_compat_pull(
            &patch,
            &state.config.domain,
            &rp.canonical(),
        ))
        .into_response());
    }

    // GET /api/v1/repos/{*repo}/pulls
    if let Some(repo_str) = trimmed.strip_suffix("/pulls").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "patch:read", &rp)?;
        let state_filter = query.get("state").map(|s| s.to_ascii_lowercase());
        let mut patches =
            CobStore::list_patches(&rp.bare_disk_path(&state.config.repos_dir), None)?;
        match state_filter.as_deref() {
            Some("open") | None => {
                patches.retain(|p| matches!(p.state, PatchState::Open | PatchState::Draft));
            }
            Some("closed") => {
                patches.retain(|p| matches!(p.state, PatchState::Merged | PatchState::Archived));
            }
            _ => {}
        }
        let canonical = rp.canonical();
        let out: Vec<Value> = patches
            .iter()
            .map(|p| to_compat_pull(p, &state.config.domain, &canonical))
            .collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    // GET /api/v1/repos/{*repo}/branches/{*branch}
    if let Some((repo_str, branch_name)) =
        split_compat_repo_subpath(&state.store, trimmed, "/branches/")
    {
        let rp = RepoPath::parse(&repo_str)?;
        check_acl(&state, &principal, "repo:read", &rp)?;
        let branches = list_branches(&rp.bare_disk_path(&state.config.repos_dir))?;
        let br = branches
            .into_iter()
            .find(|b| b.name == branch_name)
            .ok_or_else(|| VecoError::NotFound(format!("branch not found: {branch_name}")))?;
        return Ok(Json(json!({
            "name": br.name,
            "commit": { "id": br.commit_oid, "message": br.subject, "timestamp": br.timestamp },
        }))
        .into_response());
    }

    // GET /api/v1/repos/{*repo}/branches
    if let Some(repo_str) = trimmed
        .strip_suffix("/branches")
        .filter(|s| s.contains('/'))
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "repo:read", &rp)?;
        let branches = list_branches(&rp.bare_disk_path(&state.config.repos_dir))?;
        let out: Vec<Value> = branches
            .into_iter()
            .map(|b| {
                json!({
                    "name": b.name,
                    "commit": { "id": b.commit_oid, "message": b.subject, "timestamp": b.timestamp },
                })
            })
            .collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    // GET /api/v1/repos/{*repo}/hooks
    if let Some(repo_str) = trimmed.strip_suffix("/hooks").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "webhook:admin", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let out: Vec<Value> = rec.webhooks.iter().map(to_compat_hook).collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    // GET /api/v1/repos/{*repo}/keys
    if let Some(repo_str) = trimmed.strip_suffix("/keys").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "repo:admin", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let out: Vec<Value> = state
            .store
            .list_ssh_keys()?
            .into_iter()
            .filter(
                |k| matches!(k.kind, SshKeyKind::Deploy { repo_uuid, .. } if repo_uuid == rec.uuid),
            )
            .map(|k| to_compat_key(&k))
            .collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    // GET /api/v1/repos/{*repo}/labels
    if let Some(repo_str) = trimmed.strip_suffix("/labels").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "issue:read", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let out: Vec<Value> = rec
            .labels
            .iter()
            .enumerate()
            .map(|(i, l)| to_compat_label(l, i))
            .collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    // GET /api/v1/repos/{*repo}/milestones
    if let Some(repo_str) = trimmed
        .strip_suffix("/milestones")
        .filter(|s| s.contains('/'))
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "issue:read", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let out: Vec<Value> = rec
            .milestones
            .iter()
            .enumerate()
            .map(|(i, m)| to_compat_milestone(m, i))
            .collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    if let Some((prefix, asset_name)) = trimmed.rsplit_once("/assets/")
        && let Some((repo_str, release_id)) = prefix.rsplit_once("/releases/")
        && repo_str.contains('/')
        && !release_id.is_empty()
        && !release_id.contains('/')
        && !asset_name.is_empty()
        && !asset_name.contains('/')
    {
        return download_release_asset_compat(&state, &principal, repo_str, release_id, asset_name);
    }

    if let Some(prefix) = trimmed.strip_suffix("/statuses")
        && let Some((repo_str, ref_spec)) = prefix.rsplit_once("/commits/")
        && repo_str.contains('/')
        && !ref_spec.is_empty()
    {
        return Ok(
            list_commit_statuses_compat(&state, &principal, repo_str, ref_spec)?.into_response(),
        );
    }

    if let Some((repo_str, ref_spec)) = trimmed.rsplit_once("/statuses/")
        && repo_str.contains('/')
        && !ref_spec.is_empty()
        && !ref_spec.contains('/')
    {
        return Ok(
            list_commit_statuses_compat(&state, &principal, repo_str, ref_spec)?.into_response(),
        );
    }

    if let Some((repo_str, tag)) = trimmed.rsplit_once("/releases/tags/")
        && repo_str.contains('/')
        && !tag.is_empty()
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "release:read", &rp)?;
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let mut releases = list_releases(&bare)?;
        if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
            hydrate_release_links(&mut releases, &rec.release_links);
            crate::git::write::hydrate_release_meta(&mut releases, &rec.release_meta);
        }
        let rel = releases
            .into_iter()
            .find(|r| r.tag == tag)
            .ok_or_else(|| VecoError::NotFound(format!("release not found: {tag}")))?;
        return Ok(Json(to_compat_release(
            &rel,
            &state.config.domain,
            &rp.canonical(),
        ))
        .into_response());
    }

    if let Some(repo_str) = trimmed
        .strip_suffix("/releases")
        .filter(|s| s.contains('/'))
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "release:read", &rp)?;
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let mut releases = list_releases(&bare)?;
        if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
            hydrate_release_links(&mut releases, &rec.release_links);
            crate::git::write::hydrate_release_meta(&mut releases, &rec.release_meta);
        }
        let canonical = rp.canonical();
        let out: Vec<Value> = releases
            .iter()
            .map(|r| to_compat_release(r, &state.config.domain, &canonical))
            .collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    if let Some(repo_str) = trimmed.strip_suffix("/tags").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "repo:read", &rp)?;
        let tags = list_tags(&rp.bare_disk_path(&state.config.repos_dir))?;
        let out: Vec<Value> = tags
            .into_iter()
            .map(|t| {
                json!({
                    "name": t.name,
                    "id": t.tag_oid,
                    "commit": { "sha": t.target_commit_oid, "created": t.timestamp },
                    "message": t.message,
                })
            })
            .collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    if let Some(repo_str) = trimmed.strip_suffix("/issues").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "issue:read", &rp)?;
        let issues = CobStore::list_issues(&rp.bare_disk_path(&state.config.repos_dir), None)?;
        let out: Vec<Value> = issues.iter().map(to_compat_issue).collect();
        return Ok(Json(Value::Array(out)).into_response());
    }

    let rp = RepoPath::parse(trimmed)?;
    check_acl(&state, &principal, "repo:read", &rp)?;
    let rec = state
        .store
        .get_repo_by_path(&rp)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
    Ok(Json(serde_json::to_value(to_compat_repo(
        &rec,
        &state.config.domain,
        &state.config.server.ssh_user,
    ))?)
    .into_response())
}

fn download_release_asset_compat(
    state: &AppState,
    principal: &Principal,
    repo_str: &str,
    release_id: &str,
    asset_name: &str,
) -> std::result::Result<Response, ApiError> {
    let rp = RepoPath::parse(repo_str)?;
    check_acl(state, principal, "release:read", &rp)?;
    let safe_name = sanitize_asset_filename(asset_name)?;
    let bare = rp.bare_disk_path(&state.config.repos_dir);
    let releases = list_releases(&bare)?;
    let rel = releases
        .into_iter()
        .find(|r| r.tag == release_id || release_id_for_tag(&r.tag).to_string() == release_id)
        .ok_or_else(|| VecoError::NotFound(format!("release not found: {release_id}")))?;

    let disk_path = release_asset_disk_path(&state.config.state_dir, &rp, &rel.tag, &safe_name);
    let rec = state.store.get_repo_by_path(&rp)?;
    let matching_link = rec.as_ref().and_then(|r| {
        r.release_links
            .iter()
            .find(|l| l.tag == rel.tag && l.name == safe_name)
    });

    if disk_path.is_file() {
        let data = std::fs::read(&disk_path).map_err(VecoError::from)?;
        let ct = matching_link
            .and_then(|l| l.content_type.as_deref())
            .and_then(|s| HeaderValue::from_str(s).ok())
            .unwrap_or_else(|| HeaderValue::from_static("application/octet-stream"));
        let mut resp = Response::new(Body::from(data));
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
        if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
            resp.headers_mut().insert(header::CONTENT_DISPOSITION, disp);
        }
        if let Some(sha) = matching_link.and_then(|l| l.sha256.as_deref())
            && let Ok(val) = HeaderValue::from_str(sha)
        {
            resp.headers_mut().insert("x-checksum-sha256", val);
        }
        return Ok(resp);
    }

    if let Some(link) = matching_link
        && let Ok(loc) = HeaderValue::from_str(&link.url)
    {
        return Ok((StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, loc)]).into_response());
    }

    Err(VecoError::NotFound(format!("release asset not found: {safe_name}")).into())
}

fn list_commit_statuses_compat(
    state: &AppState,
    principal: &Principal,
    repo_str: &str,
    ref_spec: &str,
) -> std::result::Result<Json<Value>, ApiError> {
    let rp = RepoPath::parse(repo_str)?;
    check_acl(state, principal, "repo:read", &rp)?;
    let bare = rp.bare_disk_path(&state.config.repos_dir);
    let resolved_sha =
        if (7..=64).contains(&ref_spec.len()) && ref_spec.bytes().all(|b| b.is_ascii_hexdigit()) {
            ref_spec.to_ascii_lowercase()
        } else {
            let repo = open_gix(&bare)?;
            resolve_commit_oid(&repo, Some(ref_spec))?
                .ok_or_else(|| VecoError::NotFound(format!("ref not found: {ref_spec}")))?
                .to_string()
        };
    let ci = CiEngine::new(state.config.clone(), state.store.clone(), state.bus.clone());
    let statuses = ci.list_statuses(&rp, Some(&resolved_sha))?;
    let out: Vec<Value> = statuses
        .iter()
        .enumerate()
        .map(|(i, s)| to_compat_status(s, i + 1))
        .collect();
    Ok(Json(Value::Array(out)))
}

fn check_unlocked(
    state: &AppState,
    principal: &Principal,
    rp: &RepoPath,
    locked: bool,
) -> Result<()> {
    if locked && check_acl(state, principal, "repo:write", rp).is_err() {
        return Err(VecoError::Locked("conversation is locked".into()));
    }
    Ok(())
}

async fn repo_wildcard_post(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(raw_path): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let decoded = decode_compat_path(&raw_path);
    let trimmed = decoded.as_str();
    let actor = principal.username().unwrap_or("anonymous").to_string();
    let author = CommitAuthor {
        name: actor.clone(),
        email: format!("{actor}@{}", state.config.domain),
    };

    // POST /api/v1/repos/{*repo}/contents/{*file}
    if let Some((repo_str, file_path)) =
        split_compat_repo_subpath(&state.store, trimmed, "/contents/")
    {
        return write_compat_content(
            &state, &principal, &repo_str, &file_path, &author, &body, false,
        );
    }

    // POST /api/v1/repos/{*repo}/pulls/{index}/merge
    if let Some(prefix) = trimmed.strip_suffix("/merge")
        && let Some((repo_str, index)) = prefix.rsplit_once("/pulls/")
        && repo_str.contains('/')
        && !index.is_empty()
        && !index.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let preview = CobStore::get_patch(&bare, index)?;
        let policy = Policy::load_or_default(&state.config.policy_path())?;
        let acl = AclEngine::new(policy, state.store.clone());
        let dec = acl.evaluate(&AuthzRequest {
            principal: principal.clone(),
            action: "patch:merge".into(),
            path: rp.clone(),
            ref_name: Some(format!("refs/heads/{}", preview.base_branch)),
            repo: None,
        })?;
        if !dec.allowed {
            return Err(if matches!(principal, Principal::Anonymous) {
                VecoError::Unauthorized("authentication required".into())
            } else if dec.reason == crate::acl::DecisionReason::ArchivedLock {
                VecoError::Locked("repository is archived".into())
            } else {
                VecoError::Forbidden(format!("denied ({:?})", dec.reason))
            }
            .into());
        }
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let push_dec = acl.evaluate(&AuthzRequest {
            principal: principal.clone(),
            action: "ref:push".into(),
            path: rp.clone(),
            ref_name: Some(format!("refs/heads/{}", preview.base_branch)),
            repo: Some(rec.clone()),
        })?;
        let merged_reqs = crate::acl::BranchRequirements {
            require_approvals: dec
                .requirements
                .require_approvals
                .max(push_dec.requirements.require_approvals),
            require_ci: dec.requirements.require_ci || push_dec.requirements.require_ci,
            require_signed_commits: dec.requirements.require_signed_commits
                || push_dec.requirements.require_signed_commits,
            require_codeowners: dec.requirements.require_codeowners
                || push_dec.requirements.require_codeowners,
            commit_message_regex: dec
                .requirements
                .commit_message_regex
                .or(push_dec.requirements.commit_message_regex),
            commit_message_regexes: dec
                .requirements
                .commit_message_regexes
                .into_iter()
                .chain(push_dec.requirements.commit_message_regexes)
                .collect(),
        };
        if merged_reqs.require_signed_commits {
            let repo = open_gix(&bare)?;
            if let Some(base_oid) = crate::git::write::resolve_exact_ref(
                &repo,
                &format!("refs/heads/{}", preview.base_branch),
            )? {
                crate::git::merge::verify_range_signatures(
                    &bare,
                    &base_oid,
                    &preview.head_oid,
                    &state.store,
                )?;
            }
        }
        if merged_reqs.require_codeowners {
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
        let payload: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
        let strat_str = payload
            .get("Do")
            .or_else(|| payload.get("strategy"))
            .and_then(Value::as_str)
            .unwrap_or("merge");
        let strat = MergeStrategy::parse(match strat_str {
            "rebase-merge" => "rebase",
            other => other,
        })?;
        let delete_branch = payload
            .get("delete_branch_after_merge")
            .or_else(|| payload.get("delete_branch"))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if delete_branch && preview.head_repo_uuid.is_none() {
            if preview.head_branch == rec.default_branch {
                return Err(VecoError::Forbidden("cannot delete default branch".into()).into());
            }
            check_ref_acl(
                &state,
                &principal,
                "ref:delete",
                &rp,
                &format!("refs/heads/{}", preview.head_branch),
                false,
            )?;
        }
        let (merged, res) = CobStore::merge_patch_with_store(
            &bare,
            &preview.id,
            strat,
            &author,
            merged_reqs,
            rec.ci_statuses.clone(),
            delete_branch,
            Some(&state.store),
        )?;
        let _ = crate::review::retarget_stack_children(&bare, &merged, &author);
        crate::http::api_veco::publish_api_push(
            &state,
            &rp,
            &actor,
            &format!("refs/heads/{}", merged.base_branch),
            &res.commit_oid,
        );
        state.bus.publish(crate::events::VecoEvent::CobChanged {
            repo_uuid: rec.uuid,
            kind: "patch".into(),
            object_id: merged.id.clone(),
            action: "merge".into(),
            actor,
        });
        return Ok((
            StatusCode::OK,
            Json(json!({ "merged": true, "sha": res.commit_oid })),
        ));
    }

    // POST /api/v1/repos/{*repo}/pulls/{index}/reviews
    if let Some(prefix) = trimmed.strip_suffix("/reviews")
        && let Some((repo_str, index)) = prefix.rsplit_once("/pulls/")
        && repo_str.contains('/')
        && !index.is_empty()
        && !index.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "patch:review", &rp)?;
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|e| VecoError::InvalidInput(format!("invalid review payload: {e}")))?;
        let ev = payload
            .get("event")
            .or_else(|| payload.get("verdict"))
            .and_then(Value::as_str)
            .unwrap_or("COMMENT");
        let verdict = match ev.trim().to_ascii_uppercase().as_str() {
            "APPROVED" | "APPROVE" | "ACCEPT" => ReviewVerdict::Accept,
            "REQUEST_CHANGES" | "REJECT" => ReviewVerdict::Reject,
            _ => ReviewVerdict::Comment,
        };
        let summary = payload
            .get("body")
            .or_else(|| payload.get("summary"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let preview = CobStore::get_patch(&bare, index)?;
        check_unlocked(&state, &principal, &rp, preview.locked)?;
        let patch = CobStore::review_patch(&bare, &preview.id, verdict, summary, &author)?;
        if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
            state.bus.publish(crate::events::VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "review".into(),
                actor,
            });
        }
        let latest = patch
            .reviews
            .last()
            .map(to_compat_review)
            .unwrap_or_else(|| json!({}));
        return Ok((StatusCode::OK, Json(latest)));
    }

    // POST /api/v1/repos/{*repo}/pulls
    if let Some(repo_str) = trimmed.strip_suffix("/pulls").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "patch:write", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|e| VecoError::InvalidInput(format!("invalid pull payload: {e}")))?;
        let title = payload
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VecoError::InvalidInput("title is required".into()))?
            .to_string();
        let description = payload
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let base_branch = payload
            .get("base")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&rec.default_branch)
            .to_string();
        let raw_head = payload
            .get("head")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VecoError::InvalidInput("head is required".into()))?;
        let (fork_spec, head_branch) = if let Some(hr) = payload
            .get("head_repo")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            (Some(hr.to_string()), raw_head.to_string())
        } else if let Some((owner_or_repo, br)) = raw_head.split_once(':') {
            let fork_path = if owner_or_repo.contains('/') {
                owner_or_repo.to_string()
            } else {
                let canon = rp.canonical();
                let repo_name = canon.rsplit('/').next().unwrap_or("");
                format!("{owner_or_repo}/{repo_name}")
            };
            (Some(fork_path), br.to_string())
        } else {
            (None, raw_head.to_string())
        };
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let req = NewPatchRequest {
            title,
            description,
            base_branch,
            head_branch: head_branch.clone(),
            labels: Vec::new(),
            draft: payload
                .get("draft")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            author: author.clone(),
        };
        let mut patch = if let Some(fspec) = fork_spec {
            let fork_rp = RepoPath::parse(&fspec)?;
            if fork_rp.canonical() == rp.canonical() {
                CobStore::create_patch(&bare, &req)?
            } else {
                check_acl(&state, &principal, "repo:read", &fork_rp)?;
                let fork_rec = state
                    .store
                    .get_repo_by_path(&fork_rp)?
                    .ok_or_else(|| VecoError::NotFound(format!("fork not found: {fork_rp}")))?;
                let fork_bare = fork_rp.bare_disk_path(&state.config.repos_dir);
                let fetched_oid = crate::review::fetch_fork_branch_into_repo(
                    &bare,
                    &fork_bare,
                    &head_branch,
                    &uuid::Uuid::new_v4().simple().to_string(),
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
        if let Ok(with_owners) =
            crate::review::auto_request_codeowners(&state.store, &bare, &patch, &author)
        {
            patch = with_owners;
        }
        state.bus.publish(crate::events::VecoEvent::CobChanged {
            repo_uuid: rec.uuid,
            kind: "patch".into(),
            object_id: patch.id.clone(),
            action: "create".into(),
            actor,
        });
        return Ok((
            StatusCode::CREATED,
            Json(to_compat_pull(
                &patch,
                &state.config.domain,
                &rp.canonical(),
            )),
        ));
    }

    // POST /api/v1/repos/{*repo}/hooks
    if let Some(repo_str) = trimmed.strip_suffix("/hooks").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "webhook:admin", &rp)?;
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|e| VecoError::InvalidInput(format!("invalid hook payload: {e}")))?;
        let url = payload
            .get("config")
            .and_then(|c| c.get("url"))
            .or_else(|| payload.get("url"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VecoError::InvalidInput("config.url is required".into()))?;
        let events: Vec<String> = payload
            .get("events")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .filter(|v: &Vec<String>| !v.is_empty())
            .unwrap_or_else(|| vec!["push".to_string()]);
        let secret = payload
            .get("config")
            .and_then(|c| c.get("secret"))
            .or_else(|| payload.get("secret"))
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let engine = crate::webhooks::WebhookEngine::new(state.config.clone(), state.store.clone());
        let hook = engine.add_webhook(&rp, url, events, secret)?;
        return Ok((StatusCode::CREATED, Json(to_compat_hook(&hook))));
    }

    // POST /api/v1/repos/{*repo}/keys
    if let Some(repo_str) = trimmed.strip_suffix("/keys").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "repo:admin", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|e| VecoError::InvalidInput(format!("invalid key payload: {e}")))?;
        let title = payload
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VecoError::InvalidInput("title is required".into()))?;
        let key = payload
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VecoError::InvalidInput("key is required".into()))?;
        let read_only = payload
            .get("read_only")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let added = state
            .auth
            .add_deploy_key(rec.uuid, title, key, !read_only)?;
        return Ok((StatusCode::CREATED, Json(to_compat_key(&added))));
    }

    // POST /api/v1/repos/{*repo}/labels
    if let Some(repo_str) = trimmed.strip_suffix("/labels").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "issue:write", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|e| VecoError::InvalidInput(format!("invalid label payload: {e}")))?;
        let name = payload
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VecoError::InvalidInput("name is required".into()))?
            .to_string();
        let color = payload
            .get("color")
            .and_then(Value::as_str)
            .unwrap_or("6366f1")
            .trim()
            .trim_start_matches('#')
            .to_ascii_lowercase();
        let description = payload
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let new_label = LabelRecord {
            name: name.clone(),
            color,
            description,
        };
        let mut idx = 0usize;
        state.store.update_repo(rec.uuid, |r| {
            if let Some(pos) = r
                .labels
                .iter()
                .position(|l| l.name.eq_ignore_ascii_case(&name))
            {
                r.labels[pos] = new_label.clone();
                idx = pos;
            } else {
                idx = r.labels.len();
                r.labels.push(new_label.clone());
            }
            Ok(())
        })?;
        return Ok((StatusCode::CREATED, Json(to_compat_label(&new_label, idx))));
    }

    // POST /api/v1/repos/{*repo}/milestones
    if let Some(repo_str) = trimmed
        .strip_suffix("/milestones")
        .filter(|s| s.contains('/'))
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "issue:write", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|e| VecoError::InvalidInput(format!("invalid milestone payload: {e}")))?;
        let title = payload
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VecoError::InvalidInput("title is required".into()))?
            .to_string();
        let description = payload
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let due_on = payload
            .get("due_on")
            .and_then(Value::as_str)
            .and_then(|s| s.get(..10))
            .and_then(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok());
        let closed = payload
            .get("state")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("closed"));
        let new_m = MilestoneRecord {
            title: title.clone(),
            description,
            due_on,
            closed,
            created_at: Utc::now(),
        };
        let mut idx = 0usize;
        state.store.update_repo(rec.uuid, |r| {
            if let Some(pos) = r
                .milestones
                .iter()
                .position(|m| m.title.eq_ignore_ascii_case(&title))
            {
                r.milestones[pos] = new_m.clone();
                idx = pos;
            } else {
                idx = r.milestones.len();
                r.milestones.push(new_m.clone());
            }
            Ok(())
        })?;
        return Ok((StatusCode::CREATED, Json(to_compat_milestone(&new_m, idx))));
    }

    // POST /api/v1/repos/{owner}/.../{repo}/statuses/{sha}
    if let Some((repo_str, sha)) = trimmed.rsplit_once("/statuses/")
        && repo_str.contains('/')
        && !sha.is_empty()
        && !sha.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "repo:write", &rp)?;
        let payload: CreateStatusPayload = serde_json::from_slice(&body)
            .map_err(|e| VecoError::InvalidInput(format!("invalid status payload: {e}")))?;
        let context = payload
            .context
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let ci = CiEngine::new(state.config.clone(), state.store.clone(), state.bus.clone());
        let rec = ci.record_status(
            &rp,
            sha,
            context,
            &payload.state,
            payload.target_url,
            &payload.description,
        )?;
        return Ok((StatusCode::CREATED, Json(to_compat_status(&rec, 1))));
    }

    // POST /api/v1/repos/{owner}/.../{repo}/issues/{index}/comments
    if let Some(prefix) = trimmed.strip_suffix("/comments")
        && let Some((repo_str, index)) = prefix.rsplit_once("/issues/")
        && repo_str.contains('/')
        && !index.is_empty()
        && !index.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        let payload: CreateCommentPayload = serde_json::from_slice(&body)
            .map_err(|e| VecoError::InvalidInput(format!("invalid comment payload: {e}")))?;
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let target_issue_id = if let Ok(num) = index.parse::<u64>() {
            CobStore::list_issues(&bare, None)?
                .into_iter()
                .find(|i| i.number == num)
                .map(|i| i.id)
        } else {
            CobStore::get_issue(&bare, index).ok().map(|i| i.id)
        };
        if let Some(issue_id) = target_issue_id {
            check_acl(&state, &principal, "issue:write", &rp)?;
            let locked = CobStore::get_issue(&bare, &issue_id)?.locked;
            check_unlocked(&state, &principal, &rp, locked)?;
            let issue = CobStore::comment_issue(&bare, &issue_id, &payload.body, None, &author)?;
            if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
                state.bus.publish(crate::events::VecoEvent::CobChanged {
                    repo_uuid: rec.uuid,
                    kind: "issue".into(),
                    object_id: issue.id.clone(),
                    action: "comment".into(),
                    actor,
                });
            }
            let comment = issue
                .comments
                .last()
                .ok_or_else(|| VecoError::Internal("comment was not persisted".into()))?;
            return Ok((StatusCode::CREATED, Json(to_compat_comment(comment))));
        }
        let target_patch_id = if let Ok(num) = index.parse::<u64>() {
            CobStore::list_patches(&bare, None)?
                .into_iter()
                .find(|p| p.number == num)
                .map(|p| p.id)
        } else {
            CobStore::get_patch(&bare, index).ok().map(|p| p.id)
        };
        if let Some(patch_id) = target_patch_id {
            check_acl(&state, &principal, "patch:write", &rp)?;
            let locked = CobStore::get_patch(&bare, &patch_id)?.locked;
            check_unlocked(&state, &principal, &rp, locked)?;
            let patch = CobStore::comment_patch(&bare, &patch_id, &payload.body, None, &author)?;
            if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
                state.bus.publish(crate::events::VecoEvent::CobChanged {
                    repo_uuid: rec.uuid,
                    kind: "patch".into(),
                    object_id: patch.id.clone(),
                    action: "comment".into(),
                    actor,
                });
            }
            let comment = patch
                .comments
                .last()
                .ok_or_else(|| VecoError::Internal("comment was not persisted".into()))?;
            return Ok((StatusCode::CREATED, Json(to_compat_comment(comment))));
        }
        check_acl(&state, &principal, "issue:write", &rp)?;
        return Err(VecoError::NotFound(format!("issue or patch not found: {index}")).into());
    }

    // POST /api/v1/repos/{owner}/.../{repo}/releases/{id}/assets
    if let Some(prefix) = trimmed.strip_suffix("/assets")
        && let Some((repo_str, release_id)) = prefix.rsplit_once("/releases/")
        && repo_str.contains('/')
        && !release_id.is_empty()
        && !release_id.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "release:write", &rp)?;
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let releases = list_releases(&bare)?;
        let rel = releases
            .into_iter()
            .find(|r| r.tag == release_id || release_id_for_tag(&r.tag).to_string() == release_id)
            .ok_or_else(|| VecoError::NotFound(format!("release not found: {release_id}")))?;

        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;

        let content_type_hdr = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let link = if content_type_hdr
            .to_ascii_lowercase()
            .starts_with("multipart/form-data")
        {
            let (part_filename, part_ct, file_bytes) =
                parse_multipart_attachment(content_type_hdr, &body)?;
            let raw_name = query
                .get("name")
                .cloned()
                .or(part_filename)
                .ok_or_else(|| {
                    VecoError::InvalidInput("multipart release asset requires a filename".into())
                })?;
            let safe_name = sanitize_asset_filename(&raw_name)?;
            let sha256 = hex::encode(Sha256::digest(&file_bytes));
            let disk_path =
                release_asset_disk_path(&state.config.state_dir, &rp, &rel.tag, &safe_name);
            crate::store::write_atomic(&disk_path, &file_bytes, false)?;
            let rel_id_num = release_id_for_tag(&rel.tag);
            let download_url = format!(
                "https://{}/api/v1/repos/{}/releases/{rel_id_num}/assets/{}",
                state.config.domain,
                rp.canonical(),
                crate::cli::client::url_encode(&safe_name)
            );
            ReleaseAssetLink {
                tag: rel.tag.clone(),
                name: safe_name,
                url: download_url,
                sha256: Some(sha256),
                size: Some(file_bytes.len() as u64),
                content_type: part_ct.or_else(|| Some("application/octet-stream".to_string())),
                platform: query
                    .get("platform")
                    .cloned()
                    .filter(|s| !s.trim().is_empty()),
                created_at: chrono::Utc::now(),
            }
        } else {
            let json_body: CreateAssetJsonPayload = if body.is_empty() {
                CreateAssetJsonPayload::default()
            } else {
                serde_json::from_slice(&body).unwrap_or_default()
            };

            let external_url = query
                .get("external_url")
                .or_else(|| query.get("url"))
                .cloned()
                .or(json_body.external_url)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    VecoError::InvalidInput(
                        "release asset registration requires multipart/form-data upload or ?external_url=..."
                            .into(),
                    )
                })?;
            validate_release_link_url(&external_url)?;

            let name = query
                .get("name")
                .cloned()
                .or(json_body.name)
                .or_else(|| {
                    url::Url::parse(&external_url).ok().and_then(|u| {
                        u.path_segments()
                            .and_then(|mut s| s.next_back())
                            .map(ToOwned::to_owned)
                    })
                })
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VecoError::InvalidInput("release asset name is required".into()))?;

            let sha256 = query
                .get("sha256")
                .cloned()
                .or(json_body.sha256)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let size = query
                .get("size")
                .and_then(|s| s.parse::<u64>().ok())
                .or(json_body.size);
            let content_type = query
                .get("content_type")
                .cloned()
                .or(json_body.content_type)
                .filter(|s| !s.trim().is_empty());
            let platform = query
                .get("platform")
                .cloned()
                .or(json_body.platform)
                .filter(|s| !s.trim().is_empty());

            ReleaseAssetLink {
                tag: rel.tag.clone(),
                name,
                url: external_url,
                sha256,
                size,
                content_type,
                platform,
                created_at: chrono::Utc::now(),
            }
        };
        let mut asset_idx = 1usize;
        state.store.update_repo(rec.uuid, |r| {
            r.release_links
                .retain(|l| !(l.tag == link.tag && l.name == link.name));
            r.release_links.push(link.clone());
            asset_idx = r.release_links.iter().filter(|l| l.tag == link.tag).count();
            Ok(())
        })?;
        return Ok((StatusCode::CREATED, Json(to_compat_asset(&link, asset_idx))));
    }

    // POST /api/v1/repos/{owner}/.../{repo}/releases
    if let Some(repo_str) = trimmed
        .strip_suffix("/releases")
        .filter(|s| s.contains('/'))
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "release:write", &rp)?;
        let payload: CreateReleasePayload = serde_json::from_slice(&body)
            .map_err(|e| VecoError::InvalidInput(format!("invalid release payload: {e}")))?;
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let target = payload
            .target_commitish
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("HEAD");
        let title = payload
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&payload.tag_name);
        let mut rel = create_release(
            &bare,
            &payload.tag_name,
            target,
            title,
            &payload.body,
            &author,
        )?;
        rel.draft = payload.draft;
        rel.prerelease = payload.prerelease;
        if let Some(rec) = state.store.get_repo_by_path(&rp)? {
            let tag_key = rel.tag.clone();
            let meta = crate::store::ReleaseMeta {
                draft: payload.draft,
                prerelease: payload.prerelease,
            };
            state.store.update_repo(rec.uuid, |r| {
                if meta.draft || meta.prerelease {
                    r.release_meta.insert(tag_key, meta);
                } else {
                    r.release_meta.remove(&tag_key);
                }
                Ok(())
            })?;
        }
        return Ok((
            StatusCode::CREATED,
            Json(to_compat_release(
                &rel,
                &state.config.domain,
                &rp.canonical(),
            )),
        ));
    }

    // POST /api/v1/repos/{owner}/.../{repo}/issues
    let Some(repo_str) = trimmed.strip_suffix("/issues").filter(|s| s.contains('/')) else {
        return Err(VecoError::NotFound(format!("unsupported endpoint: {trimmed}")).into());
    };
    let rp = RepoPath::parse(repo_str)?;
    check_acl(&state, &principal, "issue:write", &rp)?;
    let payload: CreateIssuePayload = serde_json::from_slice(&body)
        .map_err(|e| VecoError::InvalidInput(format!("invalid issue payload: {e}")))?;

    let issue = CobStore::create_issue(
        &rp.bare_disk_path(&state.config.repos_dir),
        &payload.title,
        &payload.body,
        payload.labels,
        payload.assignees,
        &author,
    )?;
    if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
        state.bus.publish(crate::events::VecoEvent::CobChanged {
            repo_uuid: rec.uuid,
            kind: "issue".into(),
            object_id: issue.id.clone(),
            action: "create".into(),
            actor,
        });
    }
    Ok((StatusCode::CREATED, Json(to_compat_issue(&issue))))
}

async fn repo_wildcard_patch(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(raw_path): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<Value>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let decoded = decode_compat_path(&raw_path);
    let trimmed = decoded.as_str();
    let actor = principal.username().unwrap_or("anonymous").to_string();
    let author = CommitAuthor {
        name: actor.clone(),
        email: format!("{actor}@{}", state.config.domain),
    };

    // PATCH /api/v1/repos/{*repo}/pulls/{index}
    if let Some((repo_str, pull_num)) = trimmed.rsplit_once("/pulls/")
        && repo_str.contains('/')
        && !pull_num.is_empty()
        && !pull_num.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "patch:write", &rp)?;
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        let title = payload
            .get("title")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let desc = payload
            .get("body")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let base = payload
            .get("base")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        let mut patch = if title.is_some() || desc.is_some() || base.is_some() {
            CobStore::edit_patch(&bare, pull_num, title, desc, base, &author)?
        } else {
            CobStore::get_patch(&bare, pull_num)?
        };
        if let Some(st) = payload.get("state").and_then(Value::as_str) {
            if patch.state == PatchState::Merged {
                return Err(VecoError::Conflict(
                    "cannot change state of a merged pull request".into(),
                )
                .into());
            }
            let target = match st.to_ascii_lowercase().as_str() {
                "open" => PatchState::Open,
                "closed" | "archived" => PatchState::Archived,
                "draft" => PatchState::Draft,
                other => {
                    return Err(
                        VecoError::InvalidInput(format!("invalid pull state: {other}")).into(),
                    );
                }
            };
            patch = CobStore::set_patch_state(&bare, &patch.id, target, &author)?;
        }
        if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
            state.bus.publish(crate::events::VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "edit".into(),
                actor,
            });
        }
        return Ok(Json(to_compat_pull(
            &patch,
            &state.config.domain,
            &rp.canonical(),
        )));
    }

    let Some((repo_str, issue_num)) = trimmed.rsplit_once("/issues/") else {
        return Err(VecoError::NotFound(format!("unsupported patch endpoint: {trimmed}")).into());
    };
    let rp = RepoPath::parse(repo_str)?;
    check_acl(&state, &principal, "issue:write", &rp)?;
    let parsed: PatchIssuePayload = serde_json::from_value(payload)
        .map_err(|e| VecoError::InvalidInput(format!("invalid issue patch payload: {e}")))?;
    let bare = rp.bare_disk_path(&state.config.repos_dir);

    let mut issue = if parsed.title.is_some() || parsed.body.is_some() {
        CobStore::edit_issue(&bare, issue_num, parsed.title, parsed.body, &author)?
    } else {
        CobStore::get_issue(&bare, issue_num)?
    };

    if let Some(st) = parsed.state {
        let target = match st.to_ascii_lowercase().as_str() {
            "open" => IssueState::Open,
            "closed" => IssueState::Closed,
            other => {
                return Err(
                    VecoError::InvalidInput(format!("invalid issue state: {other}")).into(),
                );
            }
        };
        issue = CobStore::set_issue_state(&bare, &issue.id, target, &author)?;
    }

    if let Ok(Some(rec)) = state.store.get_repo_by_path(&rp) {
        state.bus.publish(crate::events::VecoEvent::CobChanged {
            repo_uuid: rec.uuid,
            kind: "issue".into(),
            object_id: issue.id.clone(),
            action: "edit".into(),
            actor,
        });
    }
    Ok(Json(to_compat_issue(&issue)))
}

async fn repo_wildcard_put(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(raw_path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let decoded = decode_compat_path(&raw_path);
    let trimmed = decoded.as_str();
    let actor = principal.username().unwrap_or("anonymous").to_string();
    let author = CommitAuthor {
        name: actor.clone(),
        email: format!("{actor}@{}", state.config.domain),
    };
    if let Some((repo_str, file_path)) =
        split_compat_repo_subpath(&state.store, trimmed, "/contents/")
    {
        return write_compat_content(
            &state, &principal, &repo_str, &file_path, &author, &body, true,
        );
    }
    Err(VecoError::NotFound(format!("unsupported put endpoint: {trimmed}")).into())
}

async fn repo_wildcard_delete(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(raw_path): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Response, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let decoded = decode_compat_path(&raw_path);
    let trimmed = decoded.as_str();
    let actor = principal.username().unwrap_or("anonymous").to_string();
    let author = CommitAuthor {
        name: actor.clone(),
        email: format!("{actor}@{}", state.config.domain),
    };

    // DELETE /api/v1/repos/{*repo}/contents/{*file}
    if let Some((repo_str, file_path)) =
        split_compat_repo_subpath(&state.store, trimmed, "/contents/")
    {
        let rp = RepoPath::parse(&repo_str)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let payload: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
        let branch = payload
            .get("branch")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&rec.default_branch)
            .to_string();
        check_ref_acl(
            &state,
            &principal,
            "ref:push",
            &rp,
            &format!("refs/heads/{branch}"),
            true,
        )?;
        let message = payload
            .get("message")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("Delete {file_path}"));
        let bare = rp.bare_disk_path(&state.config.repos_dir);
        if let Some(expected_sha) = payload
            .get("sha")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let existing = read_blob(&bare, Some(&branch), &file_path)?;
            if existing.oid != expected_sha {
                return Err(VecoError::Conflict(format!(
                    "file sha mismatch: expected {expected_sha}, found {}",
                    existing.oid
                ))
                .into());
            }
        }
        let res = delete_file_in_bare_repo(&bare, &branch, &file_path, &message, &author, None)?;
        crate::http::api_veco::publish_api_push(
            &state,
            &rp,
            &actor,
            &format!("refs/heads/{branch}"),
            &res.commit_oid,
        );
        return Ok((
            StatusCode::OK,
            Json(json!({ "content": null, "commit": { "sha": res.commit_oid } })),
        )
            .into_response());
    }

    // DELETE /api/v1/repos/{*repo}/hooks/{id}
    if let Some((repo_str, hook_id)) = trimmed.rsplit_once("/hooks/")
        && repo_str.contains('/')
        && !hook_id.is_empty()
        && !hook_id.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "webhook:admin", &rp)?;
        let uid = uuid::Uuid::parse_str(hook_id)
            .map_err(|_| VecoError::InvalidInput(format!("invalid webhook id: {hook_id}")))?;
        let engine = crate::webhooks::WebhookEngine::new(state.config.clone(), state.store.clone());
        engine.remove_webhook(&rp, uid)?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    // DELETE /api/v1/repos/{*repo}/keys/{id}
    if let Some((repo_str, key_id)) = trimmed.rsplit_once("/keys/")
        && repo_str.contains('/')
        && !key_id.is_empty()
        && !key_id.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "repo:admin", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let target = state
            .store
            .list_ssh_keys()?
            .into_iter()
            .find(|k| {
                (k.id.to_string() == key_id || k.fingerprint == key_id)
                    && matches!(k.kind, SshKeyKind::Deploy { repo_uuid, .. } if repo_uuid == rec.uuid)
            })
            .ok_or_else(|| VecoError::NotFound(format!("deploy key not found: {key_id}")))?;
        state.store.delete_ssh_key(&target.id.to_string())?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    // DELETE /api/v1/repos/{*repo}/labels/{id}
    if let Some((repo_str, id_or_name)) = trimmed.rsplit_once("/labels/")
        && repo_str.contains('/')
        && !id_or_name.is_empty()
        && !id_or_name.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "issue:write", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        state.store.update_repo(rec.uuid, |r| {
            let pos = id_or_name
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .filter(|&i| i < r.labels.len())
                .or_else(|| {
                    r.labels
                        .iter()
                        .position(|l| l.name.eq_ignore_ascii_case(id_or_name))
                })
                .ok_or_else(|| VecoError::NotFound(format!("label not found: {id_or_name}")))?;
            r.labels.remove(pos);
            Ok(())
        })?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    // DELETE /api/v1/repos/{*repo}/milestones/{id}
    if let Some((repo_str, id_or_title)) = trimmed.rsplit_once("/milestones/")
        && repo_str.contains('/')
        && !id_or_title.is_empty()
        && !id_or_title.contains('/')
    {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "issue:write", &rp)?;
        let rec = state
            .store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        state.store.update_repo(rec.uuid, |r| {
            let pos = id_or_title
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .filter(|&i| i < r.milestones.len())
                .or_else(|| {
                    r.milestones
                        .iter()
                        .position(|m| m.title.eq_ignore_ascii_case(id_or_title))
                })
                .ok_or_else(|| {
                    VecoError::NotFound(format!("milestone not found: {id_or_title}"))
                })?;
            r.milestones.remove(pos);
            Ok(())
        })?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    Err(VecoError::NotFound(format!("unsupported delete endpoint: {trimmed}")).into())
}

fn split_compat_repo_subpath(
    store: &crate::store::StateStore,
    trimmed: &str,
    marker: &str,
) -> Option<(String, String)> {
    let mut search_start = 0usize;
    while let Some(rel) = trimmed[search_start..].find(marker) {
        let idx = search_start + rel;
        let repo_part = &trimmed[..idx];
        let sub_part = &trimmed[idx + marker.len()..];
        if repo_part.contains('/')
            && !sub_part.is_empty()
            && let Ok(rp) = RepoPath::parse(repo_part)
            && store.get_repo_by_path(&rp).ok().flatten().is_some()
        {
            return Some((repo_part.to_string(), sub_part.to_string()));
        }
        search_start = idx + 1;
    }
    let (repo_part, sub_part) = trimmed.split_once(marker)?;
    if repo_part.contains('/') && !sub_part.is_empty() {
        Some((repo_part.to_string(), sub_part.to_string()))
    } else {
        None
    }
}

fn write_compat_content(
    state: &AppState,
    principal: &Principal,
    repo_str: &str,
    file_path: &str,
    author: &CommitAuthor,
    body: &Bytes,
    allow_update: bool,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let rp = RepoPath::parse(repo_str)?;
    let rec = state
        .store
        .get_repo_by_path(&rp)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
    let payload: Value = serde_json::from_slice(body)
        .map_err(|e| VecoError::InvalidInput(format!("invalid contents payload: {e}")))?;
    let branch = payload
        .get("branch")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&rec.default_branch)
        .to_string();
    check_ref_acl(
        state,
        principal,
        "ref:push",
        &rp,
        &format!("refs/heads/{branch}"),
        true,
    )?;
    let b64 = payload
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| VecoError::InvalidInput("content (base64) is required".into()))?;
    let clean_b64: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    let content = BASE64_STANDARD
        .decode(&clean_b64)
        .map_err(|e| VecoError::InvalidInput(format!("invalid base64 content: {e}")))?;
    let message = payload
        .get("message")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("Update {file_path}"));
    let bare = rp.bare_disk_path(&state.config.repos_dir);
    let existing_blob = read_blob(&bare, Some(&branch), file_path).ok();
    let exists = existing_blob.is_some();
    if !allow_update && exists {
        return Err(VecoError::Conflict(format!("file already exists: {file_path}")).into());
    }
    if let Some(expected_sha) = payload
        .get("sha")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match &existing_blob {
            Some(b) if b.oid == expected_sha => {}
            Some(b) => {
                return Err(VecoError::Conflict(format!(
                    "file sha mismatch: expected {expected_sha}, found {}",
                    b.oid
                ))
                .into());
            }
            None => {
                return Err(VecoError::NotFound(format!("file not found: {file_path}")).into());
            }
        }
    }
    let res = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: branch.clone(),
            file_path: file_path.to_string(),
            content,
            message,
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )?;
    crate::http::api_veco::publish_api_push(
        state,
        &rp,
        &author.name,
        &format!("refs/heads/{branch}"),
        &res.commit_oid,
    );
    let status = if exists {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    let blob_sha = read_blob(&bare, Some(&branch), file_path)
        .map(|b| b.oid)
        .unwrap_or_default();
    Ok((
        status,
        Json(json!({
            "content": { "path": file_path, "sha": blob_sha },
            "commit": { "sha": res.commit_oid },
        })),
    ))
}

fn check_ref_acl(
    state: &AppState,
    principal: &Principal,
    action: &str,
    rp: &RepoPath,
    ref_name: &str,
    reject_protected_direct_write: bool,
) -> Result<()> {
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());
    let dec = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: action.to_string(),
        path: rp.clone(),
        ref_name: Some(ref_name.to_string()),
        repo: None,
    })?;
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
    if reject_protected_direct_write
        && (dec.requirements.require_approvals > 0
            || dec.requirements.require_ci
            || dec.requirements.require_signed_commits
            || dec.requirements.require_codeowners)
    {
        return Err(VecoError::Forbidden(
            "cannot edit protected branch directly".into(),
        ));
    }
    Ok(())
}

fn check_acl(state: &AppState, principal: &Principal, action: &str, rp: &RepoPath) -> Result<()> {
    let policy = Policy::load_or_default(&state.config.policy_path())?;
    let acl = AclEngine::new(policy, state.store.clone());
    let dec = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: action.to_string(),
        path: rp.clone(),
        ref_name: None,
        repo: None,
    })?;
    let _ = AuditLog::new(&state.config.state_dir).record(&principal.label(), action, None, &dec);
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
    Ok(())
}

fn decode_compat_path(raw: &str) -> String {
    raw.replace("%2F", "/")
        .replace("%2f", "/")
        .trim_matches('/')
        .to_string()
}

fn sanitize_asset_filename(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return Err(VecoError::InvalidInput(format!(
            "invalid release asset filename: '{raw}'"
        )));
    }
    Ok(trimmed.to_string())
}

fn sanitize_tag_dir(tag: &str) -> String {
    tag.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn release_asset_disk_path(
    state_dir: &std::path::Path,
    rp: &RepoPath,
    tag: &str,
    safe_name: &str,
) -> PathBuf {
    let mut path = state_dir.join("release_assets");
    for seg in rp.canonical().split('/') {
        path.push(seg);
    }
    path.push(sanitize_tag_dir(tag));
    path.push(safe_name);
    path
}

fn parse_multipart_attachment(
    content_type: &str,
    body: &[u8],
) -> Result<(Option<String>, Option<String>, Vec<u8>)> {
    let boundary = content_type
        .split(';')
        .skip(1)
        .find_map(|param| {
            let (k, v) = param.split_once('=')?;
            if k.trim().eq_ignore_ascii_case("boundary") {
                Some(v.trim().trim_matches('"').to_string())
            } else {
                None
            }
        })
        .filter(|b| !b.is_empty())
        .ok_or_else(|| VecoError::InvalidInput("multipart/form-data missing boundary".into()))?;

    let delimiter = format!("--{boundary}").into_bytes();
    let mut positions = Vec::new();
    let mut idx = 0usize;
    while idx + delimiter.len() <= body.len() {
        if let Some(rel) = body[idx..]
            .windows(delimiter.len())
            .position(|w| w == delimiter.as_slice())
        {
            let pos = idx + rel;
            positions.push(pos);
            idx = pos + delimiter.len();
        } else {
            break;
        }
    }
    if positions.len() < 2 {
        return Err(VecoError::InvalidInput(
            "malformed multipart/form-data payload".into(),
        ));
    }

    let mut fallback: Option<(Option<String>, Option<String>, Vec<u8>)> = None;
    for win in positions.windows(2) {
        let mut part = &body[win[0] + delimiter.len()..win[1]];
        if part.starts_with(b"--") {
            break;
        }
        if let Some(stripped) = part.strip_prefix(b"\r\n") {
            part = stripped;
        } else if let Some(stripped) = part.strip_prefix(b"\n") {
            part = stripped;
        }
        let (hdr_bytes, mut content) =
            if let Some(sep) = part.windows(4).position(|w| w == b"\r\n\r\n") {
                (&part[..sep], &part[sep + 4..])
            } else if let Some(sep) = part.windows(2).position(|w| w == b"\n\n") {
                (&part[..sep], &part[sep + 2..])
            } else {
                continue;
            };
        if let Some(stripped) = content.strip_suffix(b"\r\n") {
            content = stripped;
        } else if let Some(stripped) = content.strip_suffix(b"\n") {
            content = stripped;
        }

        let hdr_text = String::from_utf8_lossy(hdr_bytes);
        let mut field_name = None;
        let mut filename = None;
        let mut part_ct = None;
        for line in hdr_text.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                if key == "content-disposition" {
                    for param in v.split(';').skip(1) {
                        if let Some((pk, pv)) = param.split_once('=') {
                            let val = pv.trim().trim_matches('"').to_string();
                            if pk.trim().eq_ignore_ascii_case("name") {
                                field_name = Some(val);
                            } else if pk.trim().eq_ignore_ascii_case("filename") {
                                filename = Some(val);
                            }
                        }
                    }
                } else if key == "content-type" {
                    let trimmed_ct = v.trim();
                    if !trimmed_ct.is_empty() {
                        part_ct = Some(trimmed_ct.to_string());
                    }
                }
            }
        }

        let entry = (filename.clone(), part_ct, content.to_vec());
        if field_name.as_deref() == Some("attachment") {
            return Ok(entry);
        }
        let replace_fallback = fallback.is_none()
            || (filename.is_some() && fallback.as_ref().is_some_and(|(f, _, _)| f.is_none()));
        if replace_fallback {
            fallback = Some(entry);
        }
    }

    fallback.ok_or_else(|| {
        VecoError::InvalidInput("multipart/form-data payload contained no file attachment".into())
    })
}
