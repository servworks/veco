//! Unified `/api/v1/auth/*` and `/api/v1/tokens*` HTTP endpoints.

use std::collections::BTreeMap;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use oath::claims::{Audience, ReadWriteAdmin, ServworksClaims, VecoAccess};
use oath::token::{
    REVOCATION_SIGNATURE_HEADER, RevocationWebhookPayload, TokenExchangeResponse,
    verify_revocation_webhook,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::jwt::{VecoJwtClaims, parse_jwt_alg};
use crate::auth::{AuthMethod, CliLoginGrant, Principal, VecoRepoPerm};
use crate::error::{Result, VecoError};
use crate::http::{
    ApiError, AppState, PeerIp, ViaUnixSocket, extract_auth_context, resolve_peer_key,
};
use crate::store::{SshKeyKind, TokenScope};

/// Default lifetime (30 days) for tokens minted by `--web` and `--ssh` login flows.
const DEFAULT_LOGIN_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;

/// Builds the unified `/api/v1/auth/*` and `/api/v1/tokens*` router.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/auth/whoami", get(auth_whoami))
        .route("/api/v1/auth/cli-login", get(cli_login))
        .route("/api/v1/auth/cli-exchange", post(cli_exchange))
        .route(
            "/api/v1/auth/ssh-keys",
            get(list_ssh_keys).post(add_ssh_key),
        )
        .route("/api/v1/auth/ssh-keys/{id}", delete(delete_ssh_key))
        .route("/api/v1/auth/ssh/challenge", post(ssh_challenge))
        .route("/api/v1/auth/ssh/verify", post(ssh_verify))
        .route(
            "/api/v1/tokens",
            get(list_jwt_tokens).post(create_jwt_token),
        )
        .route(
            "/api/v1/tokens/{jti}",
            get(get_jwt_token).delete(revoke_jwt_token),
        )
        .route("/api/v1/tokens/{jti}/rotate", post(rotate_jwt_token))
        .route("/api/v1/internal/revocations", post(internal_revocation))
}

async fn auth_whoami(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let Principal::User { username, .. } = &ctx.principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    let method = match ctx.method {
        AuthMethod::Jwt => "jwt",
        AuthMethod::Proxy => "proxy",
        AuthMethod::Pat => "pat",
        AuthMethod::Anonymous => {
            return Err(VecoError::Unauthorized("authentication required".into()).into());
        }
    };
    Ok(Json(json!({
        "sub": username,
        "admin": ctx.principal.is_admin(),
        "auth_method": method,
        "jti": ctx.jti,
        "exp": ctx.expires_at,
        "groups": ctx.groups,
        "service": "veco",
    })))
}

#[derive(Deserialize)]
struct CliLoginQuery {
    callback: String,
    state: String,
}

async fn cli_login(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<CliLoginQuery>,
) -> std::result::Result<Response, ApiError> {
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && sfs.trim().eq_ignore_ascii_case("cross-site")
    {
        return Err(VecoError::Forbidden("cross-site cli-login request rejected".into()).into());
    }

    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let Principal::User {
        username,
        token_scopes,
        repo_grants,
        ..
    } = ctx.principal.clone()
    else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };

    let mut callback_url = crate::auth::CliLoginStore::validate_callback_url(&q.callback)?;
    let code = state.cli_logins.issue(
        CliLoginGrant {
            sub: username,
            is_admin: ctx.principal.is_admin(),
            token_scopes,
            repo_grants,
            max_exp: ctx.expires_at,
            parent_jti: ctx.jti.clone(),
        },
        &q.state,
    )?;

    callback_url
        .query_pairs_mut()
        .append_pair("code", &code)
        .append_pair("state", &q.state);

    let location = HeaderValue::from_str(callback_url.as_str())
        .map_err(|_| VecoError::Internal("failed to encode redirect Location".into()))?;
    let mut resp = StatusCode::FOUND.into_response();
    resp.headers_mut().insert(header::LOCATION, location);
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    Ok(resp)
}

#[derive(Deserialize)]
struct CliExchangeReq {
    code: String,
    state: String,
}

async fn cli_exchange(
    State(state): State<AppState>,
    Json(req): Json<CliExchangeReq>,
) -> std::result::Result<Json<TokenExchangeResponse>, ApiError> {
    let grant = state.cli_logins.consume(&req.code, &req.state)?;
    if let Some(ref parent_jti) = grant.parent_jti
        && state.jwt.ledger().is_jti_revoked_chain(parent_jti)?
    {
        return Err(VecoError::Unauthorized("parent token has been revoked".into()).into());
    }
    let now = chrono::Utc::now().timestamp();
    let mut ttl_secs = DEFAULT_LOGIN_TOKEN_TTL_SECS;
    if let Some(caller_exp) = grant.max_exp {
        let remaining = caller_exp - now;
        if remaining <= 0 {
            return Err(VecoError::Unauthorized("caller token expired".into()).into());
        }
        ttl_secs = ttl_secs.min(remaining);
    }
    let veco_claims = build_veco_claims(grant.is_admin, grant.token_scopes, grant.repo_grants);
    let (token, entry) = state.jwt.mint_and_record_with_parent(
        &grant.sub,
        "cli-web-login",
        None,
        ttl_secs,
        grant.is_admin,
        veco_claims,
        None,
        None,
        grant.parent_jti,
    )?;
    Ok(Json(TokenExchangeResponse {
        token,
        jti: entry.jti,
        sub: entry.subject,
        alg: entry.alg,
        expires_at: u64::try_from(entry.expires_at).unwrap_or(0),
    }))
}

fn build_veco_claims(
    is_admin: bool,
    token_scopes: Option<Vec<TokenScope>>,
    repo_grants: Option<BTreeMap<String, VecoRepoPerm>>,
) -> Option<VecoJwtClaims> {
    if is_admin {
        return None;
    }
    let scopes: Vec<String> = token_scopes
        .unwrap_or_default()
        .into_iter()
        .map(scope_to_string)
        .collect();
    let repos = repo_grants.unwrap_or_default();
    if scopes.is_empty() && repos.is_empty() {
        None
    } else {
        Some(VecoJwtClaims { scopes, repos })
    }
}

fn scope_to_string(scope: TokenScope) -> String {
    match scope {
        TokenScope::Read => "read".to_string(),
        TokenScope::Write => "write".to_string(),
        TokenScope::Admin => "admin".to_string(),
        TokenScope::RepoRead => "repo:read".to_string(),
        TokenScope::RepoWrite => "repo:write".to_string(),
        TokenScope::DeskWrite => "desk:write".to_string(),
        TokenScope::IssueWrite => "issue:write".to_string(),
        TokenScope::PatchWrite => "patch:write".to_string(),
        TokenScope::OrgAdmin => "org:admin".to_string(),
        TokenScope::MirrorAdmin => "mirror:admin".to_string(),
        TokenScope::RadicleAdmin => "radicle:admin".to_string(),
        TokenScope::WebhookAdmin => "webhook:admin".to_string(),
    }
}

fn caller_servworks_claims(principal: &Principal) -> ServworksClaims {
    match principal {
        Principal::User {
            token_scopes,
            repo_grants,
            ..
        } => {
            let admin = principal.is_admin();
            let scopes: Vec<String> = token_scopes
                .as_ref()
                .map(|v| v.iter().copied().map(scope_to_string).collect())
                .unwrap_or_default();
            let repos = repo_grants.clone().unwrap_or_default();
            ServworksClaims {
                admin,
                veco: if scopes.is_empty() && repos.is_empty() {
                    None
                } else {
                    Some(VecoAccess { scopes, repos })
                },
                ..Default::default()
            }
        }
        _ => ServworksClaims::default(),
    }
}

#[derive(Deserialize)]
struct AuthAddSshKeyReq {
    name: String,
    public_key: String,
    #[serde(default)]
    claims: Option<ServworksClaims>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    repos: BTreeMap<String, ReadWriteAdmin>,
    #[serde(default)]
    expires_at: Option<chrono::DateTime<chrono::Utc>>,
}

async fn add_ssh_key(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<AuthAddSshKeyReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let caller_admin = ctx.principal.is_admin();
    let Principal::User {
        username,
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
        return Err(VecoError::Forbidden(
            "scoped personal access tokens cannot register user SSH keys".into(),
        )
        .into());
    }
    let name = req.name.trim();
    if name.is_empty() {
        return Err(VecoError::InvalidInput("SSH key name must be non-empty".into()).into());
    }

    // Merge optional explicit scoping from `claims`, `scopes`, and `repos`.
    let has_explicit_cap = req.claims.is_some() || !req.scopes.is_empty() || !req.repos.is_empty();
    let mut requested_claims = req.claims.clone().unwrap_or_default();
    if !req.scopes.is_empty() || !req.repos.is_empty() {
        let mut extra_veco = VecoAccess {
            scopes: req.scopes.clone(),
            repos: req.repos.clone(),
        };
        if let Some(existing) = requested_claims.veco.as_mut() {
            existing.merge_or(&extra_veco);
        } else {
            extra_veco.scopes.sort();
            extra_veco.scopes.dedup();
            requested_claims.veco = Some(extra_veco);
        }
    }

    let (effective_admin, effective_scopes, effective_repos) = if has_explicit_cap {
        let parsed_scopes: Option<Vec<TokenScope>> = match requested_claims.veco.as_ref() {
            Some(v) if !v.scopes.is_empty() => {
                let list: Result<Vec<TokenScope>> =
                    v.scopes.iter().map(|s| TokenScope::parse(s)).collect();
                Some(list?)
            }
            _ => None,
        };
        let requested_repos = requested_claims
            .veco
            .as_ref()
            .filter(|v| !v.repos.is_empty())
            .map(|v| v.repos.clone());

        if !caller_admin {
            if requested_claims.admin
                || parsed_scopes
                    .as_ref()
                    .is_some_and(|s| s.contains(&TokenScope::Admin))
            {
                return Err(VecoError::Forbidden(
                    "non-admin callers cannot register admin-scoped SSH keys".into(),
                )
                .into());
            }
            if token_scopes.is_none() {
                if let Some(holder_repos) = repo_grants.as_ref().filter(|g| !g.is_empty()) {
                    if let Some(ref req_repos) = requested_repos {
                        let holder_veco = VecoAccess {
                            scopes: Vec::new(),
                            repos: holder_repos.clone(),
                        };
                        let req_veco = VecoAccess {
                            scopes: Vec::new(),
                            repos: req_repos.clone(),
                        };
                        if !holder_veco.is_subset_of(false, &req_veco) {
                            return Err(VecoError::Forbidden(
                                "requested SSH key claims exceed caller permissions".into(),
                            )
                            .into());
                        }
                    }
                } else if requested_repos.is_some() {
                    return Err(VecoError::Forbidden(
                        "non-admin callers without explicit repo grants cannot register repo-granted SSH keys"
                            .into(),
                    )
                    .into());
                }
            } else {
                let holder = caller_servworks_claims(&ctx.principal);
                if !holder.is_subset_of(false, &requested_claims) {
                    return Err(VecoError::Forbidden(
                        "requested SSH key claims exceed caller permissions".into(),
                    )
                    .into());
                }
            }
        }
        let effective_repos = if caller_admin {
            requested_repos
        } else {
            requested_repos.or_else(|| repo_grants.clone())
        };
        let cap_admin = caller_admin
            && requested_claims.admin
            && parsed_scopes.is_none()
            && effective_repos.is_none();
        (cap_admin, parsed_scopes, effective_repos)
    } else {
        (
            caller_admin,
            None,
            if caller_admin {
                None
            } else {
                repo_grants.clone()
            },
        )
    };

    if state.store.get_user(username)?.is_none() {
        state
            .store
            .create_user(username, None, None, caller_admin, true)?;
    }

    let caller_exp_dt = if let Some(caller_exp) = ctx.expires_at {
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
    let key_expires_at = match (req.expires_at, caller_exp_dt) {
        (Some(req_dt), Some(call_dt)) => Some(req_dt.min(call_dt)),
        (Some(req_dt), None) => Some(req_dt),
        (None, Some(call_dt)) => Some(call_dt),
        (None, None) => None,
    };

    let rec = state.auth.add_user_ssh_key_full(
        username,
        name,
        &req.public_key,
        effective_repos,
        effective_scopes,
        Some(effective_admin),
        key_expires_at,
        ctx.jti.clone(),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": rec.id,
            "name": rec.title,
            "fingerprint": rec.fingerprint,
            "subject": username,
            "expires_at": rec.expires_at,
            "parent_jti": rec.parent_jti,
        })),
    ))
}

#[derive(Deserialize, Default)]
struct ListSshKeysQuery {
    #[serde(default)]
    subject: Option<String>,
}

async fn list_ssh_keys(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Query(q): Query<ListSshKeysQuery>,
) -> std::result::Result<Json<Value>, ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = ctx.principal.is_admin();
    let Principal::User {
        username,
        token_scopes,
        repo_grants,
        ..
    } = ctx.principal
    else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    if let Some(ref scopes) = token_scopes
        && !scopes.contains(&TokenScope::Admin)
    {
        return Err(VecoError::Forbidden("scoped tokens cannot list user SSH keys".into()).into());
    }
    if repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
        return Err(
            VecoError::Forbidden("repo-scoped tokens cannot list user SSH keys".into()).into(),
        );
    }

    let target_filter = if is_admin {
        q.subject.as_deref()
    } else {
        if let Some(ref requested) = q.subject
            && !requested.eq_ignore_ascii_case(&username)
        {
            return Err(VecoError::Forbidden("cannot list another user's SSH keys".into()).into());
        }
        Some(username.as_str())
    };

    let items: Vec<Value> = state
        .store
        .list_ssh_keys()?
        .into_iter()
        .filter_map(|k| match k.kind {
            SshKeyKind::User { username: owner } => {
                let keep = match target_filter {
                    Some(f) => owner.eq_ignore_ascii_case(f),
                    None => true,
                };
                if keep {
                    Some(json!({
                        "id": k.id,
                        "name": k.title,
                        "fingerprint": k.fingerprint,
                        "subject": owner,
                        "public_key": k.public_key,
                        "created_at": k.created_at,
                        "last_used": k.last_used,
                        "expires_at": k.expires_at,
                        "parent_jti": k.parent_jti,
                    }))
                } else {
                    None
                }
            }
            SshKeyKind::Deploy { .. } => None,
        })
        .collect();
    Ok(Json(json!({ "ssh_keys": items })))
}

async fn delete_ssh_key(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> std::result::Result<StatusCode, ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = ctx.principal.is_admin();
    let Principal::User {
        username,
        token_scopes,
        repo_grants,
        ..
    } = ctx.principal
    else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    if let Some(ref scopes) = token_scopes
        && !scopes.contains(&TokenScope::Admin)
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

    let target = state
        .store
        .list_ssh_keys()?
        .into_iter()
        .find(|k| {
            (k.id.to_string() == id || k.fingerprint == id)
                && matches!(k.kind, SshKeyKind::User { .. })
        })
        .ok_or_else(|| VecoError::NotFound(format!("SSH key not found: {id}")))?;

    let owner = match &target.kind {
        SshKeyKind::User { username: u } => u.clone(),
        SshKeyKind::Deploy { .. } => unreachable!(),
    };
    if !is_admin && !owner.eq_ignore_ascii_case(&username) {
        return Err(VecoError::Forbidden("cannot delete another user's SSH key".into()).into());
    }

    let _ = state.store.delete_ssh_key(&target.id.to_string())?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
struct SshChallengeReq {
    #[serde(default)]
    username: Option<String>,
}

async fn ssh_challenge(
    State(state): State<AppState>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    body: Option<Json<SshChallengeReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    let username = body.and_then(|b| b.0.username);
    let peer_key = resolve_peer_key(&headers, peer_ip.0, &state);
    let issued = state.ssh_challenges.issue_for_peer(username, &peer_key)?;
    Ok(Json(json!({
        "challenge_id": issued.challenge_id,
        "challenge": issued.challenge,
        "namespace": issued.namespace,
        "expires_in": issued.expires_in,
    })))
}

#[derive(Deserialize)]
struct SshVerifyReq {
    challenge_id: String,
    public_key: String,
    signature: String,
}

async fn ssh_verify(
    State(state): State<AppState>,
    Json(req): Json<SshVerifyReq>,
) -> std::result::Result<Json<TokenExchangeResponse>, ApiError> {
    let verified = state.ssh_challenges.verify_and_consume(
        &req.challenge_id,
        &req.public_key,
        &req.signature,
        &state.store,
    )?;
    if let Some(ref parent_jti) = verified.parent_jti
        && state.jwt.ledger().is_jti_revoked_chain(parent_jti)?
    {
        return Err(
            VecoError::Unauthorized("parent token for SSH key has been revoked".into()).into(),
        );
    }
    let now = chrono::Utc::now().timestamp();
    let mut ttl_secs = DEFAULT_LOGIN_TOKEN_TTL_SECS;
    if let Some(key_exp) = verified.expires_at {
        let remaining = key_exp.timestamp() - now;
        if remaining <= 0 {
            return Err(VecoError::Unauthorized("SSH public key expired".into()).into());
        }
        ttl_secs = ttl_secs.min(remaining);
    }
    let veco_claims = build_veco_claims(
        verified.is_admin,
        verified.token_scopes,
        verified.repo_grants,
    );
    let (token, entry) = state.jwt.mint_and_record_with_parent(
        &verified.username,
        "cli-ssh-login",
        None,
        ttl_secs,
        verified.is_admin,
        veco_claims,
        None,
        None,
        verified.parent_jti,
    )?;
    Ok(Json(TokenExchangeResponse {
        token,
        jti: entry.jti,
        sub: entry.subject,
        alg: entry.alg,
        expires_at: u64::try_from(entry.expires_at).unwrap_or(0),
    }))
}

// -----------------------------------------------------------------------------
// Admin & Self JWT Ledger CRUD (`/api/v1/tokens`)
// -----------------------------------------------------------------------------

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
        return Err(VecoError::Forbidden(format!("scoped tokens cannot {op}")));
    }
    if repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
        return Err(VecoError::Forbidden(format!(
            "repo-scoped tokens cannot {op}"
        )));
    }
    Ok(())
}

async fn list_jwt_tokens(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<Value>, ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = ctx.principal.is_admin();
    if !is_admin {
        require_unrestricted_user_key_access(&ctx.principal, "list JWT tokens")?;
    }
    let Principal::User { username, .. } = ctx.principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    let entries: Vec<_> = state
        .jwt
        .ledger()
        .list()?
        .into_iter()
        .filter(|e| is_admin || e.subject.eq_ignore_ascii_case(&username))
        .collect();
    Ok(Json(json!({ "tokens": entries })))
}

async fn get_jwt_token(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = ctx.principal.is_admin();
    if !is_admin {
        require_unrestricted_user_key_access(&ctx.principal, "view JWT tokens")?;
    }
    let Principal::User { username, .. } = ctx.principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    let entry = state
        .jwt
        .ledger()
        .get(&jti)?
        .ok_or_else(|| VecoError::NotFound(format!("token not found: {jti}")))?;
    if !is_admin && !entry.subject.eq_ignore_ascii_case(&username) {
        return Err(VecoError::Forbidden("cannot view another user's token".into()).into());
    }
    Ok(Json(serde_json::to_value(entry)?))
}

#[derive(Deserialize)]
struct CreateJwtTokenReq {
    #[serde(default)]
    sub: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<i64>,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    repos: BTreeMap<String, ReadWriteAdmin>,
    #[serde(default)]
    claims: Option<ServworksClaims>,
    #[serde(default)]
    audiences: Vec<String>,
    #[serde(default)]
    iss: Option<String>,
}

async fn create_jwt_token(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<CreateJwtTokenReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let Principal::User { username, .. } = &ctx.principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    if !ctx.principal.is_admin() {
        return Err(VecoError::Forbidden(
            "administrator privileges required to mint JWT tokens".into(),
        )
        .into());
    }
    let sub = req
        .sub
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(username.as_str())
        .to_string();
    let _ = crate::path::Segment::parse(&sub)
        .map_err(|_| VecoError::InvalidInput(format!("invalid subject: {sub}")))?;
    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("api-token")
        .to_string();
    let chosen_alg = req.alg.as_deref().map(parse_jwt_alg).transpose()?;
    let ttl_secs = req.ttl_seconds.unwrap_or(DEFAULT_LOGIN_TOKEN_TTL_SECS);
    if ttl_secs <= 0 {
        return Err(VecoError::InvalidInput("ttl_seconds must be positive".into()).into());
    }

    let mut effective_admin = req.admin;
    let mut scopes = req.scopes;
    let mut repos = req.repos;
    if let Some(c) = req.claims {
        effective_admin |= c.admin;
        if let Some(vc) = c.veco {
            for s in vc.scopes {
                if !scopes.contains(&s) {
                    scopes.push(s);
                }
            }
            for (pat, perm) in vc.repos {
                repos
                    .entry(pat)
                    .and_modify(|existing| existing.merge_or(&perm))
                    .or_insert(perm);
            }
        }
    }
    for s in &scopes {
        let _ = TokenScope::parse(s)?;
    }
    let veco_claims = if scopes.is_empty() && repos.is_empty() {
        None
    } else {
        Some(VecoJwtClaims { scopes, repos })
    };
    let aud_override = if req.audiences.is_empty() {
        None
    } else if req.audiences.len() == 1 {
        Some(Audience::One(req.audiences[0].clone()))
    } else {
        Some(Audience::Many(req.audiences))
    };

    let (token, entry) = state.jwt.mint_and_record_with_parent(
        &sub,
        &name,
        chosen_alg,
        ttl_secs,
        effective_admin,
        veco_claims,
        aud_override,
        req.iss,
        ctx.jti.clone(),
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "token": token,
            "jti": entry.jti,
            "sub": entry.subject,
            "name": entry.name,
            "alg": entry.alg,
            "admin": entry.admin,
            "expires_at": entry.expires_at,
        })),
    ))
}

#[derive(Deserialize, Default)]
struct RotateJwtTokenReq {
    #[serde(default)]
    ttl_seconds: Option<i64>,
}

async fn rotate_jwt_token(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(jti): Path<String>,
    body: Option<Json<RotateJwtTokenReq>>,
) -> std::result::Result<Json<Value>, ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = ctx.principal.is_admin();
    if !is_admin {
        require_unrestricted_user_key_access(&ctx.principal, "rotate JWT tokens")?;
    }
    let Principal::User { username, .. } = &ctx.principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    let existing = state
        .jwt
        .ledger()
        .get(&jti)?
        .ok_or_else(|| VecoError::NotFound(format!("token not found: {jti}")))?;
    if !is_admin && !existing.subject.eq_ignore_ascii_case(username) {
        return Err(VecoError::Forbidden("cannot rotate another user's token".into()).into());
    }
    if !is_admin && existing.admin {
        return Err(
            VecoError::Forbidden("non-admin caller cannot rotate admin token".into()).into(),
        );
    }
    if existing.revoked {
        return Err(VecoError::Conflict(format!("token already revoked: {jti}")).into());
    }
    let now = chrono::Utc::now().timestamp();
    if existing.expires_at <= now {
        return Err(VecoError::Conflict(format!("token already expired: {jti}")).into());
    }
    let existing_remaining = existing.expires_at - now;

    let req_ttl = body.and_then(|b| b.0.ttl_seconds);
    let mut ttl_secs = req_ttl.unwrap_or(DEFAULT_LOGIN_TOKEN_TTL_SECS);
    if ttl_secs <= 0 {
        return Err(VecoError::InvalidInput("ttl_seconds must be positive".into()).into());
    }
    if !is_admin {
        ttl_secs = ttl_secs.min(existing_remaining);
        if let Some(caller_exp) = ctx.expires_at {
            let caller_remaining = caller_exp - now;
            if caller_remaining <= 0 {
                return Err(VecoError::Unauthorized("caller token expired".into()).into());
            }
            ttl_secs = ttl_secs.min(caller_remaining);
        }
    }

    let alg = (!existing.alg.is_empty())
        .then(|| parse_jwt_alg(&existing.alg).ok())
        .flatten();
    let veco_claims = if existing.scopes.is_empty() && existing.repos.is_empty() {
        None
    } else {
        Some(VecoJwtClaims {
            scopes: existing.scopes.clone(),
            repos: existing.repos.clone(),
        })
    };
    let aud_override = if existing.audiences.is_empty() {
        None
    } else if existing.audiences.len() == 1 {
        Some(Audience::One(existing.audiences[0].clone()))
    } else {
        Some(Audience::Many(existing.audiences.clone()))
    };
    let rotated_admin = existing.admin && is_admin;
    let rotated_parent_jti = existing.parent_jti.clone();
    let (token, entry) = state.jwt.rotate_and_record(
        &jti,
        &existing.subject,
        &existing.name,
        alg,
        ttl_secs,
        rotated_admin,
        veco_claims,
        aud_override,
        None,
        rotated_parent_jti,
    )?;
    Ok(Json(json!({
        "token": token,
        "jti": entry.jti,
        "rotated_from": jti,
        "sub": entry.subject,
        "name": entry.name,
        "alg": entry.alg,
        "admin": entry.admin,
        "expires_at": entry.expires_at,
    })))
}

async fn revoke_jwt_token(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(jti): Path<String>,
) -> std::result::Result<Json<Value>, ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let is_admin = ctx.principal.is_admin();
    if !is_admin {
        require_unrestricted_user_key_access(&ctx.principal, "revoke JWT tokens")?;
    }
    let Principal::User { username, .. } = &ctx.principal else {
        return Err(VecoError::Unauthorized("authentication required".into()).into());
    };
    let existing = state.jwt.ledger().get(&jti)?;
    if !is_admin {
        let is_own = existing
            .as_ref()
            .is_some_and(|e| e.subject.eq_ignore_ascii_case(username))
            || ctx.jti.as_deref() == Some(jti.as_str());
        if !is_own {
            return Err(VecoError::Forbidden("cannot revoke another user's token".into()).into());
        }
    }
    let entry = state.jwt.ledger().revoke(&jti)?;
    Ok(Json(json!({
        "jti": entry.jti,
        "revoked": entry.revoked,
    })))
}

async fn internal_revocation(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    body: Bytes,
) -> std::result::Result<Json<Value>, ApiError> {
    if let Some(sig_hdr) = headers
        .get(REVOCATION_SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        let Some(secret) = state.jwt.revocation_webhook_secret()? else {
            return Err(VecoError::Unauthorized(
                "revocation webhook secret is not configured".into(),
            )
            .into());
        };
        if !verify_revocation_webhook(secret.as_bytes(), &body, sig_hdr) {
            return Err(
                VecoError::Unauthorized("invalid revocation webhook signature".into()).into(),
            );
        }
    } else {
        let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
        if matches!(ctx.principal, Principal::Anonymous) {
            return Err(VecoError::Unauthorized("authentication required".into()).into());
        }
        if !ctx.principal.is_admin() {
            return Err(VecoError::Forbidden(
                "administrator privileges required for /api/v1/internal/revocations".into(),
            )
            .into());
        }
    }

    let payload: RevocationWebhookPayload = serde_json::from_slice(&body)
        .map_err(|e| VecoError::InvalidInput(format!("invalid revocation payload: {e}")))?;
    let entry = state.jwt.ledger().revoke_tombstone(
        &payload.jti,
        payload.subject.as_deref(),
        payload.expires_at,
    )?;
    Ok(Json(json!({
        "status": "revoked",
        "jti": entry.jti,
        "revoked": entry.revoked,
    })))
}
