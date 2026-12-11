//! Unified XDG client configuration (`config.toml`), URL validation, TTY prompt, and `--web`/`--ssh` login helpers backed by `oath::client`.

use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oath::client::ClientApp;
use rand::RngCore;
use serde_json::{Value, json};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use crate::auth::constant_time_eq;
use crate::cli::client::RemoteClient;
use crate::error::{Result, VecoError};

pub use oath::client::{ClientConfig, ServerProfile};

/// Application metadata for `veco` client configuration (`VECO_*` env vars and XDG config path).
pub const VECO_APP: ClientApp = ClientApp::new("veco", "VECO");

/// Resolves the client config file path (`override_path` -> `VECO_CONFIG` -> `$XDG_CONFIG_HOME/veco/config.toml` -> `$HOME/.config/veco/config.toml`).
pub fn resolve_config_path(override_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        return Ok(p.to_path_buf());
    }
    VECO_APP
        .default_config_path()
        .map_err(|e| VecoError::InvalidInput(e.to_string()))
}

/// Loads the client configuration from `path`, returning an empty config if absent.
pub fn load_client_config(path: &Path) -> Result<ClientConfig> {
    ClientConfig::load(path).map_err(|e| VecoError::InvalidInput(e.to_string()))
}

/// Saves the client configuration atomically (`0600` in a `0700` dir), preserving symlinks.
pub fn save_client_config(cfg: &ClientConfig, path: &Path) -> Result<()> {
    cfg.save(path)
        .map_err(|e| VecoError::Internal(e.to_string()))
}

/// Selects a named server profile or the default server.
pub fn select_server_profile<'a>(
    cfg: &'a ClientConfig,
    requested: Option<&str>,
) -> Result<(String, &'a ServerProfile)> {
    let name = match requested {
        Some(n) => n,
        None => cfg.default_server.as_deref().ok_or_else(|| {
            VecoError::InvalidInput(
                "no default server configured; run `veco login` or pass --url / --server".into(),
            )
        })?,
    };
    let profile = cfg.servers.get(name).ok_or_else(|| {
        VecoError::NotFound(format!("server profile not found in config: {name}"))
    })?;
    Ok((name.to_string(), profile))
}

/// Validates a server URL via `oath::client::validate_server_url`.
pub fn validate_server_url(raw: &str, insecure_http: bool) -> Result<String> {
    let parsed = Url::parse(raw.trim())
        .map_err(|e| VecoError::InvalidInput(format!("invalid server URL '{raw}': {e}")))?;
    oath::client::validate_server_url(&parsed, insecure_http)
        .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Resolves a direct token argument using unified precedence (`-`, positional, env, hidden TTY prompt).
pub fn resolve_direct_login_token(
    positional: Option<&str>,
    env_token: Option<&str>,
) -> Result<Option<String>> {
    if let Some(arg) = positional {
        if arg == "-" {
            let mut line = String::new();
            io::stdin().lock().read_line(&mut line)?;
            let trimmed = line.trim();
            return Ok(if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            });
        }
        eprintln!(
            "warning: passing a token as a CLI argument may expose it in shell history; prefer '-' or VECO_TOKEN"
        );
        let trimmed = arg.trim();
        return Ok(if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        });
    }

    if let Some(tok) = env_token
        && !tok.trim().is_empty()
    {
        return Ok(Some(tok.trim().to_string()));
    }

    if io::stdin().is_terminal() {
        let entered = oath::client::read_hidden_line("Token (leave empty for anonymous): ")
            .map_err(|e| VecoError::Internal(e.to_string()))?;
        if entered.is_empty() {
            return Ok(None);
        }
        return Ok(Some(entered));
    }

    Ok(None)
}

/// Executes the browser `--web` login flow against `base_url`, returning the exchange response JSON.
pub async fn run_web_login(base_url: &str, insecure_http: bool) -> Result<Value> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let callback = format!("http://127.0.0.1:{port}/callback");

    let mut state_bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut state_bytes);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);

    let mut login_url = Url::parse(&format!(
        "{}/api/v1/auth/cli-login",
        base_url.trim_end_matches('/')
    ))
    .map_err(|e| VecoError::InvalidInput(format!("invalid server URL: {e}")))?;
    login_url
        .query_pairs_mut()
        .append_pair("callback", &callback)
        .append_pair("state", &state);

    eprintln!("Open the following URL in your browser to authenticate:");
    eprintln!("  {}", login_url.as_str());
    try_open_browser(login_url.as_str());

    let (code, returned_state) =
        tokio::time::timeout(Duration::from_secs(300), accept_loopback_callback(listener))
            .await
            .map_err(|_| {
                VecoError::Unauthorized("timed out waiting for browser callback".into())
            })??;

    if !constant_time_eq(state.as_bytes(), returned_state.as_bytes()) {
        return Err(VecoError::Unauthorized(
            "OAuth/web login state mismatch".into(),
        ));
    }

    let client = RemoteClient::try_new(base_url, None, insecure_http)?;
    client
        .post_json(
            "/api/v1/auth/cli-exchange",
            &json!({ "code": code, "state": state }),
        )
        .await
}

const MAX_CALLBACK_REQ_BYTES: usize = 8 * 1024;

async fn accept_loopback_callback(listener: tokio::net::TcpListener) -> Result<(String, String)> {
    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        let read_res = tokio::time::timeout(Duration::from_secs(5), async {
            while buf.len() < MAX_CALLBACK_REQ_BYTES {
                let to_read = (MAX_CALLBACK_REQ_BYTES - buf.len()).min(chunk.len());
                let n = stream.read(&mut chunk[..to_read]).await?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Ok::<(), io::Error>(())
        })
        .await;
        if !matches!(read_res, Ok(Ok(()))) || buf.is_empty() {
            continue;
        }

        let req_text = String::from_utf8_lossy(&buf);
        let request_line = req_text.lines().next().unwrap_or("");
        let target = request_line.split_whitespace().nth(1).unwrap_or("/");
        let Ok(parsed) = Url::parse(&format!("http://127.0.0.1{target}")) else {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            continue;
        };

        if parsed.path() != "/callback" {
            let _ = stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            continue;
        }

        let mut code = None;
        let mut state = None;
        for (k, v) in parsed.query_pairs() {
            if k == "code" {
                code = Some(v.into_owned());
            } else if k == "state" {
                state = Some(v.into_owned());
            }
        }

        let (Some(code), Some(state)) = (code, state) else {
            let body =
                "<html><body><h1>Login failed</h1><p>Missing code or state.</p></body></html>";
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return Err(VecoError::Unauthorized(
                "callback missing code or state".into(),
            ));
        };

        let body = "<html><body><h1>Login complete</h1><p>You may close this tab and return to your terminal.</p></body></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        return Ok((code, state));
    }
}

fn try_open_browser(url: &str) {
    let _ = Command::new("xdg-open")
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

/// Validates the server's SSH login challenge response before signing to prevent SSHSIG oracle abuse.
pub fn validate_ssh_challenge_response(challenge_resp: &Value) -> Result<(&str, &str, &str)> {
    let challenge_id = challenge_resp
        .get("challenge_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| VecoError::Internal("server response missing challenge_id".into()))?;
    let challenge = challenge_resp
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(|| VecoError::Internal("server response missing challenge".into()))?;
    let namespace = challenge_resp
        .get("namespace")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            VecoError::Unauthorized("server response missing SSH login namespace".into())
        })?;
    if namespace != crate::auth::ssh_login::SSH_LOGIN_NAMESPACE {
        return Err(VecoError::Unauthorized(format!(
            "refusing to sign unexpected SSH login namespace '{namespace}'"
        )));
    }
    if challenge.len() != 64 || !challenge.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VecoError::Unauthorized(
            "refusing to sign malformed SSH login challenge (expected 64 ASCII hex chars)".into(),
        ));
    }
    Ok((challenge_id, challenge, namespace))
}

/// Executes the OpenSSH `SSHSIG` `--ssh` login flow against `base_url`, returning the minted token JSON.
pub async fn run_ssh_login(
    base_url: &str,
    identity: Option<&Path>,
    insecure_http: bool,
) -> Result<Value> {
    let (key_path, pub_key_str) = resolve_ssh_identity(identity)?;
    let client = RemoteClient::try_new(base_url, None, insecure_http)?;

    let challenge_resp = client
        .post_json("/api/v1/auth/ssh/challenge", &json!({}))
        .await?;
    let (challenge_id, challenge, namespace) = validate_ssh_challenge_response(&challenge_resp)?;

    let signature = sign_ssh_challenge(&key_path, namespace, challenge)?;
    client
        .post_json(
            "/api/v1/auth/ssh/verify",
            &json!({
                "challenge_id": challenge_id,
                "public_key": pub_key_str,
                "signature": signature,
            }),
        )
        .await
}

/// Resolves an SSH identity path and its OpenSSH public key line.
pub fn resolve_ssh_identity(explicit: Option<&Path>) -> Result<(PathBuf, String)> {
    let key_path = match explicit {
        Some(p) => p.to_path_buf(),
        None => {
            oath::client::default_ssh_key_path().map_err(|e| VecoError::NotFound(e.to_string()))?
        }
    };

    if !key_path.exists() {
        return Err(VecoError::NotFound(format!(
            "SSH identity file not found: {}",
            key_path.display()
        )));
    }

    let pub_path = PathBuf::from(format!("{}.pub", key_path.display()));
    if pub_path.exists() {
        let raw = fs::read_to_string(&pub_path)?;
        let pk = PublicKey::from_openssh(raw.trim())
            .map_err(|e| VecoError::InvalidInput(format!("invalid public key: {e}")))?;
        return Ok((
            key_path,
            pk.to_openssh().map_err(|e| {
                VecoError::InvalidInput(format!("failed to encode public key: {e}"))
            })?,
        ));
    }

    if let Ok(priv_key) = PrivateKey::read_openssh_file(&key_path) {
        let pub_openssh = priv_key
            .public_key()
            .to_openssh()
            .map_err(|e| VecoError::InvalidInput(format!("failed to encode public key: {e}")))?;
        return Ok((key_path, pub_openssh));
    }

    let out = Command::new("ssh-keygen")
        .args(["-y", "-f"])
        .arg(&key_path)
        .output()?;
    if !out.status.success() {
        return Err(VecoError::InvalidInput(format!(
            "unable to read public key for {}",
            key_path.display()
        )));
    }
    let pk = PublicKey::from_openssh(String::from_utf8_lossy(&out.stdout).trim())
        .map_err(|e| VecoError::InvalidInput(format!("invalid public key: {e}")))?;
    Ok((
        key_path,
        pk.to_openssh()
            .map_err(|e| VecoError::InvalidInput(format!("failed to encode public key: {e}")))?,
    ))
}

/// Produces an OpenSSH `SSHSIG` PEM signature over `challenge` under `namespace`.
pub fn sign_ssh_challenge(identity: &Path, namespace: &str, challenge: &str) -> Result<String> {
    if let Ok(priv_key) = PrivateKey::read_openssh_file(identity)
        && !priv_key.is_encrypted()
    {
        let sig = priv_key
            .sign(namespace, HashAlg::Sha512, challenge.as_bytes())
            .map_err(|e| VecoError::Internal(format!("SSHSIG signing failed: {e}")))?;
        return sig
            .to_pem(LineEnding::LF)
            .map_err(|e| VecoError::Internal(format!("SSHSIG PEM encoding failed: {e}")));
    }

    let mut child = Command::new("ssh-keygen")
        .args(["-Y", "sign", "-f"])
        .arg(identity)
        .args(["-n", namespace])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(challenge.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(VecoError::Internal(format!(
            "ssh-keygen -Y sign failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn url_validation_rejects_remote_http_allows_loopback() {
        assert!(validate_server_url("https://git.example.com/", false).is_ok());
        assert!(validate_server_url("http://127.0.0.1:3000", false).is_ok());
        assert!(validate_server_url("http://localhost:3000", false).is_ok());
        assert!(validate_server_url("http://[::1]:3000", false).is_ok());
        assert!(validate_server_url("http://git.example.com:3000", false).is_err());
        assert!(validate_server_url("http://git.example.com:3000", true).is_ok());
    }

    #[test]
    fn client_config_atomic_0600_and_symlink_preservation() {
        let tmp = tempdir().unwrap();
        let real_dir = tmp.path().join("real");
        let link_dir = tmp.path().join("link");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&link_dir).unwrap();

        let real_cfg = real_dir.join("config.toml");
        fs::write(&real_cfg, "").unwrap();
        let link_cfg = link_dir.join("config.toml");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real_cfg, &link_cfg).unwrap();

        let mut cfg = ClientConfig {
            default_server: Some("prod".to_string()),
            ..ClientConfig::default()
        };
        cfg.servers.insert(
            "prod".to_string(),
            ServerProfile::new(
                Url::parse("https://git.example.com").unwrap(),
                Some("tok123".to_string()),
                false,
            )
            .unwrap(),
        );
        save_client_config(&cfg, &link_cfg).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert!(
                fs::symlink_metadata(&link_cfg)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            let mode = fs::metadata(&real_cfg).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = load_client_config(&link_cfg).unwrap();
        assert_eq!(loaded.default_server.as_deref(), Some("prod"));
        assert_eq!(
            loaded.servers["prod"].resolved_token().unwrap().as_deref(),
            Some("tok123")
        );
    }

    #[test]
    fn ssh_challenge_response_rejects_oracle_payloads() {
        let valid_hex = "a".repeat(64);
        let ok = json!({
            "challenge_id": "cid-1",
            "challenge": valid_hex,
            "namespace": crate::auth::ssh_login::SSH_LOGIN_NAMESPACE,
        });
        assert!(validate_ssh_challenge_response(&ok).is_ok());

        let wrong_ns = json!({
            "challenge_id": "cid-1",
            "challenge": "a".repeat(64),
            "namespace": "git",
        });
        assert!(validate_ssh_challenge_response(&wrong_ns).is_err());

        let missing_ns = json!({
            "challenge_id": "cid-1",
            "challenge": "a".repeat(64),
        });
        assert!(validate_ssh_challenge_response(&missing_ns).is_err());

        let bad_hex = json!({
            "challenge_id": "cid-1",
            "challenge": format!("{}g", "a".repeat(63)),
            "namespace": crate::auth::ssh_login::SSH_LOGIN_NAMESPACE,
        });
        assert!(validate_ssh_challenge_response(&bad_hex).is_err());
        let short = json!({
            "challenge_id": "cid-1",
            "challenge": "deadbeef",
            "namespace": crate::auth::ssh_login::SSH_LOGIN_NAMESPACE,
        });
        assert!(validate_ssh_challenge_response(&short).is_err());
    }

    #[tokio::test]
    async fn loopback_callback_ignores_favicon_and_accepts_callback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let task = tokio::spawn(async move { accept_loopback_callback(listener).await });

        let mut s1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s1.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = [0u8; 256];
        let n1 = s1.read(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1[..n1]).starts_with("HTTP/1.1 404"));

        let mut s2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        s2.write_all(b"GET /callback?code=abc123&state=xyz789 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut r2 = [0u8; 512];
        let n2 = s2.read(&mut r2).await.unwrap();
        assert!(String::from_utf8_lossy(&r2[..n2]).starts_with("HTTP/1.1 200"));

        let (code, state) = task.await.unwrap().unwrap();
        assert_eq!(code, "abc123");
        assert_eq!(state, "xyz789");
    }
}
