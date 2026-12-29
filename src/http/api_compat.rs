//! Standard Gitea/Forgejo-compatible `/api/v1/*` API surface (repos, tags, issues, comments, commit statuses, releases, assets).

use std::collections::HashMap;
use std::path::PathBuf;

use axum::Json;
use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::acl::{AclEngine, AuditLog, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::ci::CiEngine;
use crate::error::{Result, VecoError};
use crate::git::read::{list_tags, open_gix, resolve_commit_oid};
use crate::git::write::{
    CommitAuthor, ReleaseInfo, create_release, hydrate_release_links, list_releases,
    validate_release_link_url,
};
use crate::http::{ApiError, AppState, PeerIp, ViaUnixSocket, extract_principal_with_peer};
use crate::path::RepoPath;
use crate::radicle::{CobComment, CobStore, Issue, IssueState};
use crate::store::{CiStatusRecord, ReleaseAssetLink, RepoRecord};

/// Builds the `/api/v1/*` Gitea-compatibility router.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/user", get(get_current_user))
        .route("/api/v1/user/repos", post(create_user_repo))
        .route("/api/v1/orgs/{org}/repos", post(create_org_repo))
        .route("/api/v1/repos/search", get(search_repos_compat))
        .route(
            "/api/v1/repos/{*path}",
            get(repo_wildcard_get)
                .post(repo_wildcard_post)
                .patch(repo_wildcard_patch),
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
        "updated_at": comment.created_at,
    })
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
    headers: HeaderMap,
) -> std::result::Result<Response, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let decoded = decode_compat_path(&raw_path);
    let trimmed = decoded.as_str();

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
    Json(payload): Json<PatchIssuePayload>,
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let decoded = decode_compat_path(&raw_path);
    let trimmed = decoded.as_str();
    let Some((repo_str, issue_num)) = trimmed.rsplit_once("/issues/") else {
        return Err(VecoError::NotFound(format!("unsupported patch endpoint: {trimmed}")).into());
    };
    let rp = RepoPath::parse(repo_str)?;
    check_acl(&state, &principal, "issue:write", &rp)?;

    let actor = principal.username().unwrap_or("anonymous").to_string();
    let author = CommitAuthor {
        name: actor.clone(),
        email: format!("{actor}@{}", state.config.domain),
    };
    let bare = rp.bare_disk_path(&state.config.repos_dir);

    let mut issue = if payload.title.is_some() || payload.body.is_some() {
        CobStore::edit_issue(&bare, issue_num, payload.title, payload.body, &author)?
    } else {
        CobStore::get_issue(&bare, issue_num)?
    };

    if let Some(st) = payload.state {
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
