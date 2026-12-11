//! Compact 8-endpoint Gitea-compatible `/api/v1/*` shim for `work.bresilla.com` and `search.bresilla.com`.

use axum::Json;
use axum::Router;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::acl::{AclEngine, AuditLog, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::error::{Result, VecoError};
use crate::git::read::list_tags;
use crate::git::write::CommitAuthor;
use crate::http::{ApiError, AppState, PeerIp, ViaUnixSocket, extract_principal_with_peer};
use crate::path::RepoPath;
use crate::radicle::{CobStore, Issue, IssueState};
use crate::store::RepoRecord;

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
) -> std::result::Result<Json<Value>, ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let trimmed = raw_path.trim_matches('/');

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
        return Ok(Json(Value::Array(out)));
    }

    if let Some(repo_str) = trimmed.strip_suffix("/issues").filter(|s| s.contains('/')) {
        let rp = RepoPath::parse(repo_str)?;
        check_acl(&state, &principal, "issue:read", &rp)?;
        let issues = CobStore::list_issues(&rp.bare_disk_path(&state.config.repos_dir), None)?;
        let out: Vec<Value> = issues.iter().map(to_compat_issue).collect();
        return Ok(Json(Value::Array(out)));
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
    ))?))
}

async fn repo_wildcard_post(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    Path(raw_path): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<CreateIssuePayload>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let principal = extract_principal_with_peer(&headers, via_unix.0, peer_ip.0, &state)?;
    let trimmed = raw_path.trim_matches('/');
    let Some(repo_str) = trimmed.strip_suffix("/issues").filter(|s| s.contains('/')) else {
        return Err(VecoError::NotFound(format!("unsupported endpoint: {trimmed}")).into());
    };
    let rp = RepoPath::parse(repo_str)?;
    check_acl(&state, &principal, "issue:write", &rp)?;

    let actor = principal.username().unwrap_or("anonymous").to_string();
    let author = CommitAuthor {
        name: actor.clone(),
        email: format!("{actor}@{}", state.config.domain),
    };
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
    let trimmed = raw_path.trim_matches('/');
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
