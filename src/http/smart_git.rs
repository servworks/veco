//! Streaming Smart HTTP Git transport (`info/refs`, `git-upload-pack`, `git-receive-pack`) with gzip and protocol v2.

use std::process::Stdio;
use std::time::Duration;

use async_compression::tokio::bufread::GzipDecoder;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::TryStreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::acl::{AclEngine, AuditLog, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::error::VecoError;
use crate::hooks::{hook_env_vars, install_repo_hooks};
use crate::http::{AppState, extract_principal};
use crate::path::RepoPath;

/// Dispatches Smart HTTP Git requests for arbitrary nested repository paths.
pub async fn handle_smart_git(
    state: AppState,
    method: Method,
    raw_path: String,
    query: Option<String>,
    headers: HeaderMap,
    via_unix: bool,
    body: Body,
) -> Response {
    let trimmed = raw_path.trim_start_matches('/');

    if method == Method::GET
        && let Some(raw_resp) =
            crate::http::raw::handle_raw_shortcut(&state, &raw_path, &headers, via_unix)
    {
        return raw_resp;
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

    let principal = match extract_principal(&headers, via_unix, &state) {
        Ok(p) => p,
        Err(_) => return unauthorized_challenge(),
    };

    let action = if service == "git-receive-pack" {
        "repo:write"
    } else {
        "repo:read"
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

    let bare_dir = rp.bare_disk_path(&state.config.repos_dir);
    if !bare_dir.exists() {
        if service == "git-receive-pack" && state.config.server.push_to_create && !rp.is_wiki() {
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
        .map(ToString::to_string);

    let envs = hook_env_vars(&state.config, &rp, &principal);

    if service == "git-receive-pack"
        && let Err(e) = install_repo_hooks(&bare_dir)
    {
        return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
    }

    if endpoint == "info/refs" {
        return serve_info_refs(&service, &bare_dir, &envs, git_protocol.as_deref()).await;
    }

    if let Some(cl) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        && cl > state.config.server.max_upload_bytes
    {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            "upload exceeds max_upload_bytes",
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
        state.config.server.max_upload_bytes,
        Duration::from_secs(state.config.server.git_http_timeout_secs),
    )
    .await
}

async fn serve_info_refs(
    service: &str,
    bare_dir: &std::path::Path,
    envs: &[(String, String)],
    git_protocol: Option<&str>,
) -> Response {
    let mut cmd = Command::new(service);
    cmd.arg("--stateless-rpc")
        .arg("--advertise-refs")
        .arg(bare_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if let Some(proto) = git_protocol {
        cmd.env("GIT_PROTOCOL", proto);
    }

    let out = match cmd.output().await {
        Ok(o) => o,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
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
) -> Response {
    let mut cmd = Command::new(service);
    cmd.arg("--stateless-rpc")
        .arg(bare_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if let Some(proto) = git_protocol {
        cmd.env("GIT_PROTOCOL", proto);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };

    let (Some(mut child_stdin), Some(child_stdout)) = (child.stdin.take(), child.stdout.take())
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to attach git stdio pipes",
        )
            .into_response();
    };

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

    // Wait for input streaming + guard child lifetime with timeout while streaming stdout.
    let (tx, rx) = tokio::io::duplex(65536);
    tokio::spawn(async move {
        let mut tx = tx;
        let mut out_reader = child_stdout;
        let work = async {
            let (copy_res, write_res) =
                tokio::join!(tokio::io::copy(&mut out_reader, &mut tx), write_task);
            if matches!(write_res, Ok(Err(_)) | Err(_)) {
                let _ = child.start_kill();
            }
            let _ = child.wait().await;
            copy_res
        };
        if tokio::time::timeout(timeout, work).await.is_err() {
            let _ = child.start_kill();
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
            return parts.next().map(ToString::to_string);
        }
    }
    None
}
