//! Streaming Smart HTTP Git transport (`info/refs`, `git-upload-pack`, `git-receive-pack`) with gzip and protocol v2.

use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use async_compression::tokio::bufread::GzipDecoder;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;
use radicle::storage::ReadStorage as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::OwnedSemaphorePermit;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::acl::{AclEngine, AuditLog, AuthzRequest, Policy};
use crate::auth::{AuthMethod, Principal};
use crate::error::VecoError;
use crate::hooks::{hook_env_vars, install_repo_hooks, validate_git_protocol};
use crate::http::{AppState, extract_auth_context, is_cross_site_request};
use crate::path::{RepoPath, Segment};

const MAX_LFS_BATCH_BODY_BYTES: usize = 64 * 1024;
const MAX_UPLOAD_PACK_BODY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_GIT_STDERR_BYTES: usize = 64 * 1024;

/// Dispatches Smart HTTP Git requests for arbitrary nested repository paths.
#[allow(clippy::too_many_arguments)]
pub async fn handle_smart_git(
    state: AppState,
    method: Method,
    raw_path: String,
    query: Option<String>,
    headers: HeaderMap,
    via_unix: bool,
    peer_ip: Option<IpAddr>,
    body: Body,
) -> Response {
    let trimmed = raw_path.trim_start_matches('/');

    if method == Method::GET
        && let Some(raw_resp) =
            crate::http::raw::handle_raw_shortcut(&state, &raw_path, &headers, via_unix, peer_ip)
    {
        return raw_resp;
    }

    if method == Method::POST
        && let Some(repo_part) = trimmed.strip_suffix("/info/lfs/objects/batch")
    {
        return handle_lfs_batch_redirect(state, repo_part, headers, via_unix, peer_ip, body).await;
    }

    if let Some((repo_part, lfs_sub)) = split_lfs_locks_route(trimmed) {
        return handle_lfs_locks(
            state, method, repo_part, lfs_sub, query, headers, via_unix, peer_ip, body,
        )
        .await;
    }

    let (repo_part, endpoint) = if let Some(prefix) = trimmed.strip_suffix("/info/refs") {
        (prefix, "info/refs")
    } else if let Some(prefix) = trimmed.strip_suffix("/git-upload-pack") {
        (prefix, "git-upload-pack")
    } else if let Some(prefix) = trimmed.strip_suffix("/git-receive-pack") {
        (prefix, "git-receive-pack")
    } else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };

    if state.config.radicle.enabled
        && state.config.radicle.web.enabled
        && let Some(rid) = parse_radicle_transport_rid(repo_part)
    {
        return handle_radicle_smart_git(
            state, method, rid, endpoint, query, headers, via_unix, peer_ip, body,
        )
        .await;
    }

    let rp = match RepoPath::parse_transport(repo_part) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };

    let service = match endpoint {
        "info/refs" => {
            if method != Method::GET {
                return (StatusCode::METHOD_NOT_ALLOWED, "GET required").into_response();
            }
            match extract_query_param(query.as_deref(), "service") {
                Some(s) if s == "git-upload-pack" || s == "git-receive-pack" => s,
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        "smart HTTP requires ?service=git-upload-pack|git-receive-pack",
                    )
                        .into_response();
                }
            }
        }
        "git-upload-pack" => {
            if method != Method::POST {
                return (StatusCode::METHOD_NOT_ALLOWED, "POST required").into_response();
            }
            "git-upload-pack".to_string()
        }
        "git-receive-pack" => {
            if method != Method::POST {
                return (StatusCode::METHOD_NOT_ALLOWED, "POST required").into_response();
            }
            "git-receive-pack".to_string()
        }
        _ => unreachable!(),
    };

    let ctx = match extract_auth_context(&headers, via_unix, peer_ip, &state) {
        Ok(c) => c,
        Err(_) => return unauthorized_challenge(),
    };
    let principal = ctx.principal;

    let policy = match Policy::load_or_default(&state.config.policy_path()) {
        Ok(p) => p,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let acl = AclEngine::new(policy, state.store.clone());
    let mut action = if service == "git-receive-pack" {
        "repo:write"
    } else {
        "repo:read"
    };
    let mut decision = match acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: action.to_string(),
        path: rp.clone(),
        ref_name: None,
        repo: None,
    }) {
        Ok(d) => d,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    if !decision.allowed && service == "git-receive-pack" && !rp.is_wiki() {
        match acl.evaluate(&AuthzRequest {
            principal: principal.clone(),
            action: "desk:write".to_string(),
            path: rp.clone(),
            ref_name: None,
            repo: None,
        }) {
            Ok(desk_dec) if desk_dec.allowed => {
                action = "desk:write";
                decision = desk_dec;
            }
            Ok(_) => {}
            Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        }
    }
    let _ =
        AuditLog::new(&state.config.state_dir).record(&principal.label(), action, None, &decision);

    if !decision.allowed {
        if matches!(principal, Principal::Anonymous) {
            return unauthorized_challenge();
        }
        let code = if decision.reason == crate::acl::DecisionReason::ArchivedLock {
            StatusCode::LOCKED
        } else {
            StatusCode::FORBIDDEN
        };
        return (code, format!("access denied: {:?}", decision.reason)).into_response();
    }

    let bare_dir = rp.bare_disk_path(&state.config.repos_dir);
    if !bare_dir.exists() {
        if service == "git-receive-pack" && state.config.server.push_to_create && !rp.is_wiki() {
            if method == Method::GET
                && ctx.method == AuthMethod::Proxy
                && is_cross_site_request(&headers)
            {
                return (
                    StatusCode::FORBIDDEN,
                    "cross-site push-to-create request rejected",
                )
                    .into_response();
            }
            let create_dec = match acl.evaluate(&AuthzRequest {
                principal: principal.clone(),
                action: "repo:create".to_string(),
                path: rp.clone(),
                ref_name: None,
                repo: None,
            }) {
                Ok(d) => d,
                Err(e) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
                }
            };
            let _ = AuditLog::new(&state.config.state_dir).record(
                &principal.label(),
                "repo:create",
                None,
                &create_dec,
            );
            if !create_dec.allowed {
                if matches!(principal, Principal::Anonymous) {
                    return unauthorized_challenge();
                }
                return (
                    StatusCode::FORBIDDEN,
                    format!("push-to-create denied: {:?}", create_dec.reason),
                )
                    .into_response();
            }
            match state.repos.create_repo(&rp, None, None, None) {
                Ok(_) => {}
                Err(VecoError::Conflict(_)) if bare_dir.exists() => {}
                Err(VecoError::NotFound(msg)) => {
                    return (StatusCode::NOT_FOUND, msg).into_response();
                }
                Err(e) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
                }
            }
        } else {
            return (StatusCode::NOT_FOUND, "repository not found").into_response();
        }
    }

    let git_protocol = headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .and_then(validate_git_protocol)
        .map(ToString::to_string);

    let envs = hook_env_vars(&state.config, &rp, &principal);

    if service == "git-receive-pack"
        && let Err(e) = install_repo_hooks(&bare_dir)
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    let permit = match state.git_semaphore.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "too many concurrent git subprocesses",
            )
                .into_response();
        }
    };

    let git_timeout = Duration::from_secs(state.config.server.git_http_timeout_secs);

    if endpoint == "info/refs" {
        let resp = serve_info_refs(
            &service,
            &bare_dir,
            &envs,
            git_protocol.as_deref(),
            git_timeout,
        )
        .await;
        drop(permit);
        return resp;
    }

    let max_body_bytes = if service == "git-upload-pack" {
        state
            .config
            .server
            .max_upload_bytes
            .min(MAX_UPLOAD_PACK_BODY_BYTES)
    } else {
        state.config.server.max_upload_bytes
    };

    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        && cl > max_body_bytes
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "upload exceeds allowed request body limit",
        )
            .into_response();
    }

    let is_gzip = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));

    serve_rpc_pack(
        &service,
        &bare_dir,
        &envs,
        git_protocol.as_deref(),
        body,
        is_gzip,
        max_body_bytes,
        git_timeout,
        permit,
    )
    .await
}

async fn serve_info_refs(
    service: &str,
    bare_dir: &std::path::Path,
    envs: &[(String, String)],
    git_protocol: Option<&str>,
    timeout: Duration,
) -> Response {
    let mut cmd = Command::new(service);
    cmd.env_remove("VECO_PROXY_SECRET")
        .env_remove("VECO_CAST_TOKEN")
        .env_remove("VECO_MUROS_TOKEN")
        .arg("--stateless-rpc")
        .arg("--advertise-refs")
        .arg(bare_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if let Some(proto) = git_protocol.and_then(validate_git_protocol) {
        cmd.env("GIT_PROTOCOL", proto);
    }

    let out = match tokio::time::timeout(timeout, cmd.output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(_) => {
            return (StatusCode::GATEWAY_TIMEOUT, "git info/refs timed out").into_response();
        }
    };
    if !out.status.success() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
            .into_response();
    }

    let mut payload = Vec::with_capacity(out.stdout.len() + 64);
    let pkt = format!("# service={service}\n");
    payload.extend_from_slice(format!("{:04x}{pkt}0000", pkt.len() + 4).as_bytes());
    payload.extend_from_slice(&out.stdout);

    let mut resp = Response::new(Body::from(payload));
    let ct = format!("application/x-{service}-advertisement");
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&ct).unwrap_or_else(|_| HeaderValue::from_static("text/plain")),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

#[allow(clippy::too_many_arguments)]
async fn serve_rpc_pack(
    service: &str,
    bare_dir: &std::path::Path,
    envs: &[(String, String)],
    git_protocol: Option<&str>,
    body: Body,
    is_gzip: bool,
    max_upload_bytes: u64,
    timeout: Duration,
    permit: OwnedSemaphorePermit,
) -> Response {
    let mut cmd = Command::new(service);
    cmd.env_remove("VECO_PROXY_SECRET")
        .env_remove("VECO_CAST_TOKEN")
        .env_remove("VECO_MUROS_TOKEN")
        .arg("--stateless-rpc")
        .arg(bare_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if let Some(proto) = git_protocol.and_then(validate_git_protocol) {
        cmd.env("GIT_PROTOCOL", proto);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let (Some(mut child_stdin), Some(child_stdout), Some(mut child_stderr)) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take())
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to attach git stdio pipes",
        )
            .into_response();
    };

    // Drain child stderr concurrently with a bounded capture buffer to avoid pipe deadlocks.
    let stderr_task = tokio::spawn(async move {
        let mut captured = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = child_stderr.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if captured.len() < MAX_GIT_STDERR_BYTES {
                let take = (MAX_GIT_STDERR_BYTES - captured.len()).min(n);
                captured.extend_from_slice(&buf[..take]);
            }
        }
        captured
    });

    // Stream request body (with optional transparent gzip decompression and byte cap) into git stdin.
    let write_task = tokio::spawn(async move {
        let data_stream = body.into_data_stream().map_err(std::io::Error::other);
        let stream_reader = StreamReader::new(data_stream);

        let mut written: u64 = 0;
        let mut buf = [0u8; 32768];
        if is_gzip {
            let mut decoder = GzipDecoder::new(BufReader::new(stream_reader));
            loop {
                let n = decoder.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                written += n as u64;
                if written > max_upload_bytes {
                    return Err(std::io::Error::other(VecoError::InvalidInput(
                        "upload exceeds max_upload_bytes".into(),
                    )));
                }
                child_stdin.write_all(&buf[..n]).await?;
            }
        } else {
            let mut reader = BufReader::new(stream_reader);
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                written += n as u64;
                if written > max_upload_bytes {
                    return Err(std::io::Error::other(VecoError::InvalidInput(
                        "upload exceeds max_upload_bytes".into(),
                    )));
                }
                child_stdin.write_all(&buf[..n]).await?;
            }
        }
        child_stdin.shutdown().await?;
        Ok::<(), std::io::Error>(())
    });

    // Guard child lifetime with timeout while streaming stdout and aborting immediately on input error.
    let (tx, rx) = tokio::io::duplex(65536);
    tokio::spawn(async move {
        let _permit = permit;
        let mut tx = tx;
        let mut out_reader = child_stdout;
        let write_abort = write_task.abort_handle();
        let stderr_abort = stderr_task.abort_handle();
        let work = async {
            let mut write_fut = std::pin::pin!(write_task);
            let mut copy_fut = std::pin::pin!(tokio::io::copy(&mut out_reader, &mut tx));
            let mut write_done = false;
            let mut copy_done = false;
            while !(write_done && copy_done) {
                tokio::select! {
                    w = &mut write_fut, if !write_done => {
                        write_done = true;
                        if matches!(w, Ok(Err(_)) | Err(_)) {
                            let _ = child.start_kill();
                            break;
                        }
                    }
                    c = &mut copy_fut, if !copy_done => {
                        copy_done = true;
                        if c.is_err() {
                            let _ = child.start_kill();
                            break;
                        }
                    }
                }
            }
            let _ = child.wait().await;
            let _ = stderr_task.await;
        };
        if tokio::time::timeout(timeout, work).await.is_err() {
            write_abort.abort();
            stderr_abort.abort();
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
    });

    let stream = ReaderStream::new(rx);
    let mut resp = Response::new(Body::from_stream(stream));
    let ct = format!("application/x-{service}-result");
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&ct)
            .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream")),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

fn split_lfs_locks_route(trimmed: &str) -> Option<(&str, &str)> {
    let idx = trimmed.find("/info/lfs/locks")?;
    let repo_part = &trimmed[..idx];
    let rest = &trimmed[idx + "/info/lfs/locks".len()..];
    if rest.is_empty() || rest == "/verify" || (rest.starts_with('/') && rest.ends_with("/unlock"))
    {
        Some((repo_part, rest))
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_lfs_locks(
    state: AppState,
    method: Method,
    repo_part: &str,
    subpath: &str,
    query: Option<String>,
    headers: HeaderMap,
    via_unix: bool,
    peer_ip: Option<IpAddr>,
    body: Body,
) -> Response {
    let rp = match RepoPath::parse_transport(repo_part) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let ctx = match extract_auth_context(&headers, via_unix, peer_ip, &state) {
        Ok(c) => c,
        Err(_) => return unauthorized_challenge(),
    };
    let principal = ctx.principal;
    let action = if method == Method::GET && subpath.is_empty() {
        "repo:read"
    } else {
        "repo:write"
    };
    let policy = match Policy::load_or_default(&state.config.policy_path()) {
        Ok(p) => p,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let engine = AclEngine::new(policy, state.store.clone());
    let dec = match engine.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: action.to_string(),
        path: rp.clone(),
        ref_name: None,
        repo: None,
    }) {
        Ok(d) => d,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    if !dec.allowed {
        if matches!(principal, Principal::Anonymous) {
            return unauthorized_challenge();
        }
        if dec.reason == crate::acl::DecisionReason::ArchivedLock {
            return (StatusCode::LOCKED, "repository is archived").into_response();
        }
        return (
            StatusCode::FORBIDDEN,
            format!("access denied: {:?}", dec.reason),
        )
            .into_response();
    }
    let repo = match state.store.get_repo_by_path(&rp) {
        Ok(Some(r)) => r,
        Ok(None) => return (StatusCode::NOT_FOUND, "repository not found").into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let lfs_json = |status: StatusCode, val: serde_json::Value| -> Response {
        let mut resp = (status, axum::Json(val)).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/vnd.git-lfs+json"),
        );
        resp
    };
    let fmt_lock = |l: &crate::store::LfsLockRecord| {
        serde_json::json!({
            "id": l.id,
            "path": l.path,
            "locked_at": l.locked_at.to_rfc3339(),
            "owner": { "name": l.owner },
        })
    };

    match (method, subpath) {
        (Method::GET, "") => {
            let path_filter = extract_query_param(query.as_deref(), "path");
            let id_filter = extract_query_param(query.as_deref(), "id");
            let limit = extract_query_param(query.as_deref(), "limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 500);
            let mut locks = match state.store.list_lfs_locks(repo.uuid) {
                Ok(l) => l,
                Err(e) => {
                    return lfs_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "message": e.to_string() }),
                    );
                }
            };
            if let Some(ref p) = path_filter {
                let norm = p.trim().trim_start_matches('/');
                locks.retain(|l| l.path == norm);
            }
            if let Some(ref id) = id_filter {
                locks.retain(|l| l.id == *id);
            }
            locks.truncate(limit);
            let items: Vec<_> = locks.iter().map(fmt_lock).collect();
            lfs_json(
                StatusCode::OK,
                serde_json::json!({ "locks": items, "next_cursor": "" }),
            )
        }
        (Method::POST, "") => {
            let bytes = match axum::body::to_bytes(body, 64 * 1024).await {
                Ok(b) => b,
                Err(_) => {
                    return lfs_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "message": "invalid request body" }),
                    );
                }
            };
            let payload: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                Err(e) => {
                    return lfs_json(
                        StatusCode::BAD_REQUEST,
                        serde_json::json!({ "message": format!("invalid json: {e}") }),
                    );
                }
            };
            let Some(path) = payload.get("path").and_then(serde_json::Value::as_str) else {
                return lfs_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "message": "path is required" }),
                );
            };
            let owner = principal
                .username()
                .map(ToString::to_string)
                .unwrap_or_else(|| principal.label());
            match state.store.create_lfs_lock(repo.uuid, path, &owner) {
                Ok((lock, true)) => lfs_json(
                    StatusCode::CREATED,
                    serde_json::json!({ "lock": fmt_lock(&lock) }),
                ),
                Ok((lock, false)) => lfs_json(
                    StatusCode::CONFLICT,
                    serde_json::json!({
                        "lock": fmt_lock(&lock),
                        "message": "already created lock",
                    }),
                ),
                Err(e) => lfs_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "message": e.to_string() }),
                ),
            }
        }
        (Method::POST, "/verify") => {
            let locks = match state.store.list_lfs_locks(repo.uuid) {
                Ok(l) => l,
                Err(e) => {
                    return lfs_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        serde_json::json!({ "message": e.to_string() }),
                    );
                }
            };
            let actor = principal
                .username()
                .map(ToString::to_string)
                .unwrap_or_else(|| principal.label());
            let mut ours = Vec::new();
            let mut theirs = Vec::new();
            for l in &locks {
                if l.owner.eq_ignore_ascii_case(&actor) {
                    ours.push(fmt_lock(l));
                } else {
                    theirs.push(fmt_lock(l));
                }
            }
            lfs_json(
                StatusCode::OK,
                serde_json::json!({
                    "ours": ours,
                    "theirs": theirs,
                    "next_cursor": "",
                }),
            )
        }
        (Method::POST, other) if other.starts_with('/') && other.ends_with("/unlock") => {
            let lock_id = other.trim_start_matches('/').trim_end_matches("/unlock");
            if lock_id.is_empty() || lock_id.contains('/') {
                return lfs_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "message": "invalid lock id" }),
                );
            }
            let bytes = axum::body::to_bytes(body, 16 * 1024)
                .await
                .unwrap_or_default();
            let force_req = serde_json::from_slice::<serde_json::Value>(&bytes)
                .ok()
                .and_then(|v| v.get("force").and_then(serde_json::Value::as_bool))
                .unwrap_or(false);
            let actor = principal
                .username()
                .map(ToString::to_string)
                .unwrap_or_else(|| principal.label());
            let can_force = if force_req {
                engine
                    .evaluate(&AuthzRequest {
                        principal: principal.clone(),
                        action: "repo:admin".to_string(),
                        path: rp.clone(),
                        ref_name: None,
                        repo: Some(repo.clone()),
                    })
                    .map(|d| d.allowed)
                    .unwrap_or(false)
            } else {
                false
            };
            if force_req && !can_force {
                return lfs_json(
                    StatusCode::FORBIDDEN,
                    serde_json::json!({ "message": "force unlock requires repo:admin" }),
                );
            }
            match state
                .store
                .delete_lfs_lock(repo.uuid, lock_id, &actor, can_force)
            {
                Ok(removed) => lfs_json(
                    StatusCode::OK,
                    serde_json::json!({ "lock": fmt_lock(&removed) }),
                ),
                Err(VecoError::NotFound(m)) => {
                    lfs_json(StatusCode::NOT_FOUND, serde_json::json!({ "message": m }))
                }
                Err(VecoError::Forbidden(m)) => {
                    lfs_json(StatusCode::FORBIDDEN, serde_json::json!({ "message": m }))
                }
                Err(e) => lfs_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "message": e.to_string() }),
                ),
            }
        }
        _ => (StatusCode::METHOD_NOT_ALLOWED, "method not allowed").into_response(),
    }
}

async fn handle_lfs_batch_redirect(
    state: AppState,
    repo_part: &str,
    headers: HeaderMap,
    via_unix: bool,
    peer_ip: Option<IpAddr>,
    body: Body,
) -> Response {
    let Some(lfs_endpoint) = state.config.effective_lfs_endpoint() else {
        return (StatusCode::NOT_FOUND, "Git LFS backend not configured").into_response();
    };
    let rp = match RepoPath::parse_transport(repo_part) {
        Ok(p) => p,
        Err(e) => return (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
    };
    let ctx = match extract_auth_context(&headers, via_unix, peer_ip, &state) {
        Ok(c) => c,
        Err(_) => return unauthorized_challenge(),
    };
    let principal = ctx.principal;

    let bytes = match axum::body::to_bytes(body, MAX_LFS_BATCH_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                "LFS batch request exceeds 64 KiB limit",
            )
                .into_response();
        }
    };
    let payload: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid LFS batch JSON").into_response(),
    };
    let action = match payload.get("operation").and_then(|v| v.as_str()) {
        Some("download") => "repo:read",
        Some("upload") => "repo:write",
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                "invalid LFS operation (expected download or upload)",
            )
                .into_response();
        }
    };

    let policy = match Policy::load_or_default(&state.config.policy_path()) {
        Ok(p) => p,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let acl = AclEngine::new(policy, state.store.clone());
    let decision = match acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: action.to_string(),
        path: rp.clone(),
        ref_name: None,
        repo: None,
    }) {
        Ok(d) => d,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let _ =
        AuditLog::new(&state.config.state_dir).record(&principal.label(), action, None, &decision);

    if !decision.allowed {
        if matches!(principal, Principal::Anonymous) {
            return unauthorized_challenge();
        }
        let code = if decision.reason == crate::acl::DecisionReason::ArchivedLock {
            StatusCode::LOCKED
        } else {
            StatusCode::FORBIDDEN
        };
        return (code, format!("access denied: {:?}", decision.reason)).into_response();
    }

    let rec = match state.store.get_repo_by_path(&rp) {
        Ok(Some(r))
            if RepoPath::parse(&r.path)
                .is_ok_and(|stored| stored.bare_disk_path(&state.config.repos_dir).exists()) =>
        {
            r
        }
        Ok(_) => {
            if matches!(principal, Principal::Anonymous) {
                return unauthorized_challenge();
            }
            return (StatusCode::NOT_FOUND, "repository not found").into_response();
        }
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let lfs_cache = state.config.effective_lfs_cache();
    if Segment::parse(lfs_cache).is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, "invalid lfs cache").into_response();
    }
    let slug = &rec.path;
    let target = format!(
        "{}/{lfs_cache}/lfs/{slug}/objects/batch",
        lfs_endpoint.trim_end_matches('/')
    );
    if state.config.lfs_proxy_enabled() {
        return proxy_lfs_batch_request(&state, &target, &headers, bytes).await;
    }
    match HeaderValue::from_str(&target) {
        Ok(loc) => (StatusCode::TEMPORARY_REDIRECT, [(header::LOCATION, loc)]).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "invalid lfs endpoint").into_response(),
    }
}

async fn proxy_lfs_batch_request(
    state: &AppState,
    target_url: &str,
    client_headers: &HeaderMap,
    body_bytes: axum::body::Bytes,
) -> Response {
    const MAX_LFS_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

    let upstream_token = if let Some(ref exchanger) = state.lfs_exchanger {
        match exchanger.get_token().await {
            Ok(tok) => tok,
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    format!("LFS token exchange failed: {e}"),
                )
                    .into_response();
            }
        }
    } else if let Some(exchange_url) = state.config.effective_lfs_token_exchange_url() {
        let subject_token = match oath::proxy::parse_authorization_header(client_headers) {
            Some(Ok(
                oath::proxy::AuthScheme::Bearer(tok) | oath::proxy::AuthScheme::Token(tok),
            )) => tok.to_string(),
            _ => {
                return (
                    StatusCode::BAD_GATEWAY,
                    "LFS token exchange requires lfs.token_file or caller Bearer token",
                )
                    .into_response();
            }
        };
        let audience = state.config.effective_lfs_token_audience();
        let cache_key = {
            use sha2::{Digest, Sha256};
            let mut h = Sha256::new();
            h.update(exchange_url.trim().as_bytes());
            h.update([0]);
            h.update(audience.as_bytes());
            h.update([0]);
            h.update(subject_token.as_bytes());
            hex::encode(h.finalize())
        };
        let exchanger = if let Some(cached) = state.lfs_caller_cache.read().await.get(&cache_key) {
            cached.clone()
        } else {
            let created = match oath::client::TokenExchanger::new(
                exchange_url.trim(),
                subject_token,
                audience,
                None,
            ) {
                Ok(ex) => std::sync::Arc::new(ex),
                Err(e) => {
                    return (
                        StatusCode::BAD_GATEWAY,
                        format!("LFS token exchange init failed: {e}"),
                    )
                        .into_response();
                }
            };
            let mut guard = state.lfs_caller_cache.write().await;
            if guard.len() >= 256 {
                guard.clear();
            }
            guard.insert(cache_key, created.clone());
            created
        };
        match exchanger.get_token().await {
            Ok(tok) => tok,
            Err(e) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    format!("LFS token exchange failed: {e}"),
                )
                    .into_response();
            }
        }
    } else {
        match state.config.load_lfs_token() {
            Ok(Some(tok)) => tok,
            Ok(None) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "LFS proxy enabled without configured token",
                )
                    .into_response();
            }
            Err(e) => {
                return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
            }
        }
    };

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("building LFS HTTP client: {e}"),
            )
                .into_response();
        }
    };

    let upstream = match client
        .post(target_url)
        .header(header::CONTENT_TYPE, "application/vnd.git-lfs+json")
        .header(header::ACCEPT, "application/vnd.git-lfs+json")
        .bearer_auth(upstream_token)
        .body(body_bytes.to_vec())
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_GATEWAY,
                format!("upstream LFS batch request failed: {e}"),
            )
                .into_response();
        }
    };

    let status =
        StatusCode::from_u16(upstream.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = upstream
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| HeaderValue::from_str(s).ok())
        .unwrap_or_else(|| HeaderValue::from_static("application/vnd.git-lfs+json"));

    let mut resp_bytes = Vec::new();
    let mut upstream = upstream;
    while let Ok(Some(chunk)) = upstream.chunk().await {
        if resp_bytes.len().saturating_add(chunk.len()) > MAX_LFS_RESPONSE_BYTES {
            return (
                StatusCode::BAD_GATEWAY,
                "upstream LFS batch response exceeded 8 MiB limit",
            )
                .into_response();
        }
        resp_bytes.extend_from_slice(&chunk);
    }

    let mut resp = Response::new(Body::from(resp_bytes));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, content_type);
    resp
}

fn unauthorized_challenge() -> Response {
    let mut resp = (StatusCode::UNAUTHORIZED, "authentication required").into_response();
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"veco\""),
    );
    resp
}

fn extract_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        let mut parts = pair.splitn(2, '=');
        if parts.next() == Some(key) {
            return parts.next().map(percent_decode_query);
        }
    }
    None
}

fn percent_decode_query(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex_str, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_radicle_transport_rid(repo_part: &str) -> Option<radicle::identity::RepoId> {
    let trimmed = repo_part.trim_matches('/');
    if trimmed.contains('/') {
        return None;
    }
    let stripped = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    if !stripped.starts_with("rad:z") && !stripped.starts_with('z') {
        return None;
    }
    stripped.parse::<radicle::identity::RepoId>().ok()
}

#[allow(clippy::too_many_arguments)]
async fn handle_radicle_smart_git(
    state: AppState,
    method: Method,
    rid: radicle::identity::RepoId,
    endpoint: &str,
    query: Option<String>,
    headers: HeaderMap,
    via_unix: bool,
    peer_ip: Option<IpAddr>,
    body: Body,
) -> Response {
    let service = match endpoint {
        "info/refs" => {
            if method != Method::GET {
                return (StatusCode::METHOD_NOT_ALLOWED, "GET required").into_response();
            }
            match extract_query_param(query.as_deref(), "service") {
                Some(s) if s == "git-upload-pack" => s,
                Some(s) if s == "git-receive-pack" => {
                    return (
                        StatusCode::FORBIDDEN,
                        "radicle RID Smart HTTP transport is read-only",
                    )
                        .into_response();
                }
                _ => {
                    return (
                        StatusCode::BAD_REQUEST,
                        "smart HTTP requires ?service=git-upload-pack",
                    )
                        .into_response();
                }
            }
        }
        "git-upload-pack" => {
            if method != Method::POST {
                return (StatusCode::METHOD_NOT_ALLOWED, "POST required").into_response();
            }
            "git-upload-pack".to_string()
        }
        "git-receive-pack" => {
            return (
                StatusCode::FORBIDDEN,
                "radicle RID Smart HTTP transport is read-only",
            )
                .into_response();
        }
        _ => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };

    let ctx = match extract_auth_context(&headers, via_unix, peer_ip, &state) {
        Ok(c) => c,
        Err(_) => return unauthorized_challenge(),
    };
    let is_admin = ctx.principal.is_admin();
    let is_anon = matches!(ctx.principal, Principal::Anonymous);
    if !state.config.radicle.web.public_read {
        if is_anon {
            return unauthorized_challenge();
        }
        let restricted = matches!(ctx.principal, Principal::DeployKey { .. })
            || matches!(
                ctx.principal,
                Principal::User {
                    repo_grants: Some(_),
                    ..
                }
            )
            || matches!(
                ctx.principal,
                Principal::User {
                    token_scopes: Some(ref scopes),
                    ..
                } if !scopes.iter().any(|s| matches!(
                    s,
                    crate::store::TokenScope::Admin
                        | crate::store::TokenScope::RepoRead
                        | crate::store::TokenScope::RepoWrite
                        | crate::store::TokenScope::RadicleAdmin
                ))
            );
        if restricted && !is_admin {
            return (StatusCode::FORBIDDEN, "node-wide radicle read denied").into_response();
        }
    }

    if endpoint == "git-upload-pack"
        && let Some(len) = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
        && len > MAX_UPLOAD_PACK_BODY_BYTES
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "git-upload-pack request body exceeds limit",
        )
            .into_response();
    }

    let cfg = state.config.clone();
    let check_res = tokio::task::spawn_blocking(
        move || -> crate::error::Result<(std::path::PathBuf, bool)> {
            let profile = crate::radicle::node::ensure_profile(&cfg)?;
            let storage_path = profile.storage.path_of(&rid);
            if !storage_path.exists() {
                return Err(VecoError::NotFound("radicle repo not found".into()));
            }
            let repo = radicle::storage::ReadStorage::repository(&profile.storage, rid)
                .map_err(|_| VecoError::NotFound("radicle repo not found".into()))?;
            let doc = radicle::storage::ReadRepository::identity_doc(&repo)
                .map_err(|e| VecoError::Radicle(format!("radicle identity doc unreadable: {e}")))?;
            Ok((storage_path, doc.is_public()))
        },
    )
    .await;

    let (storage_dir, is_public) = match check_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(VecoError::NotFound(_))) => {
            return (StatusCode::NOT_FOUND, "radicle repo not found").into_response();
        }
        Ok(Err(e)) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    if !is_public && !is_admin {
        return (StatusCode::NOT_FOUND, "radicle repo not found").into_response();
    }

    let git_protocol = headers
        .get("git-protocol")
        .and_then(|v| v.to_str().ok())
        .and_then(validate_git_protocol)
        .map(ToString::to_string);

    let permit = match state.git_semaphore.clone().try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "too many concurrent git subprocesses",
            )
                .into_response();
        }
    };

    let git_timeout = Duration::from_secs(state.config.server.git_http_timeout_secs);
    let envs: Vec<(String, String)> = Vec::new();

    if endpoint == "info/refs" {
        let resp = serve_info_refs(
            &service,
            &storage_dir,
            &envs,
            git_protocol.as_deref(),
            git_timeout,
        )
        .await;
        drop(permit);
        return resp;
    }

    let max_body_bytes = state
        .config
        .server
        .max_upload_bytes
        .min(MAX_UPLOAD_PACK_BODY_BYTES);
    let is_gzip = headers
        .get(header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));

    serve_rpc_pack(
        &service,
        &storage_dir,
        &envs,
        git_protocol.as_deref(),
        body,
        is_gzip,
        max_body_bytes,
        git_timeout,
        permit,
    )
    .await
}
