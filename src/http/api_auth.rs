//! Unified `/api/v1/auth/*` HTTP endpoints (`whoami`, `--web` CLI exchange, user SSH keys, `--ssh` login).

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use oath::token::{
    REVOCATION_SIGNATURE_HEADER, RevocationWebhookPayload, TokenExchangeResponse, WhoamiResponse,
    verify_revocation_webhook,
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::jwt::VecoJwtClaims;
use crate::auth::{AuthMethod, CliLoginGrant, Principal};
use crate::error::VecoError;
use crate::http::{
    ApiError, AppState, PeerIp, ViaUnixSocket, extract_auth_context, resolve_peer_key,
};
use crate::store::{SshKeyKind, TokenScope};

/// Default lifetime (30 days) for tokens minted by `--web` and `--ssh` login flows.
const DEFAULT_LOGIN_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;

/// Builds the unified `/api/v1/auth/*` router.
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
        .route("/api/v1/internal/revocations", post(internal_revocation))
}

async fn auth_whoami(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
) -> std::result::Result<Json<WhoamiResponse>, ApiError> {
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
    Ok(Json(WhoamiResponse {
        sub: username.clone(),
        admin: ctx.principal.is_admin(),
        auth_method: method.to_string(),
        service: "veco".to_string(),
    }))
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
    let (token, entry) = state.jwt.mint_and_record(
        &grant.sub,
        "cli-web-login",
        None,
        ttl_secs,
        grant.is_admin,
        veco_claims,
        None,
        None,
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
    repo_grants: Option<std::collections::BTreeMap<String, crate::auth::VecoRepoPerm>>,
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
        TokenScope::IssueWrite => "issue:write".to_string(),
        TokenScope::PatchWrite => "patch:write".to_string(),
        TokenScope::OrgAdmin => "org:admin".to_string(),
        TokenScope::MirrorAdmin => "mirror:admin".to_string(),
        TokenScope::RadicleAdmin => "radicle:admin".to_string(),
        TokenScope::WebhookAdmin => "webhook:admin".to_string(),
    }
}

#[derive(Deserialize)]
struct AuthAddSshKeyReq {
    name: String,
    public_key: String,
}

async fn add_ssh_key(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Json(req): Json<AuthAddSshKeyReq>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let ctx = extract_auth_context(&headers, via_unix.0, peer_ip.0, &state)?;
    let effective_admin = ctx.principal.is_admin();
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
    // Ensure JIT-authenticated users exist in StateStore before binding SSH key.
    if state.store.get_user(username)?.is_none() {
        state
            .store
            .create_user(username, None, None, effective_admin, true)?;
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
    let rec = state.auth.add_user_ssh_key_with_cap(
        username,
        name,
        &req.public_key,
        if effective_admin {
            None
        } else {
            repo_grants.clone()
        },
        Some(effective_admin),
        key_expires_at,
    )?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": rec.id,
            "name": rec.title,
            "fingerprint": rec.fingerprint,
            "subject": username,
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
                    }))
                } else {
                    None
                }
            }
            SshKeyKind::Deploy { .. } => None,
        })
        .collect();
    Ok(Json(Value::Array(items)))
}

async fn delete_ssh_key(
    State(state): State<AppState>,
    Extension(via_unix): Extension<ViaUnixSocket>,
    Extension(peer_ip): Extension<PeerIp>,
    headers: HeaderMap,
    Path(id): Path<String>,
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

    let removed = state.store.delete_ssh_key(&target.id.to_string())?;
    Ok(Json(json!({
        "id": removed.id,
        "name": removed.title,
        "fingerprint": removed.fingerprint,
        "subject": owner,
    })))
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
    let now = chrono::Utc::now().timestamp();
    let mut ttl_secs = DEFAULT_LOGIN_TOKEN_TTL_SECS;
    if let Some(key_exp) = verified.expires_at {
        let remaining = key_exp.timestamp() - now;
        if remaining <= 0 {
            return Err(VecoError::Unauthorized("SSH public key expired".into()).into());
        }
        ttl_secs = ttl_secs.min(remaining);
    }
    let veco_claims = verified
        .repo_grants
        .map(|repos| crate::auth::jwt::VecoJwtClaims {
            repos,
            scopes: Vec::new(),
        });
    let (token, entry) = state.jwt.mint_and_record(
        &verified.username,
        "cli-ssh-login",
        None,
        ttl_secs,
        verified.is_admin,
        veco_claims,
        None,
        None,
    )?;
    Ok(Json(TokenExchangeResponse {
        token,
        jti: entry.jti,
        sub: entry.subject,
        alg: entry.alg,
        expires_at: u64::try_from(entry.expires_at).unwrap_or(0),
    }))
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
