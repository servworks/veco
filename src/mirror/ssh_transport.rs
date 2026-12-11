//! Native `russh` SSH client transport used by `veco` mirrors without requiring external `openssh`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use russh::client::{self, AuthResult, Config as ClientConfig, Handler};
use russh::keys::agent::AgentIdentity;
#[cfg(unix)]
use russh::keys::agent::client::AgentClient;
use russh::keys::ssh_key::{Algorithm, PublicKey};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use russh::{ChannelMsg, Disconnect};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::{Result, VecoError};

/// Options passed to `veco __ssh-transport` via `GIT_SSH_COMMAND`.
#[derive(Debug, Clone)]
pub struct SshTransportOptions {
    /// Path to merged `known_hosts` file containing pinned and admin-trusted host keys.
    pub known_hosts: PathBuf,
    /// Optional SSH agent Unix domain socket path (`SSH_AUTH_SOCK`).
    pub auth_sock: Option<PathBuf>,
    /// Optional OpenSSH private key file path for standalone mirror auth without an agent.
    pub key_file: Option<PathBuf>,
    /// Rewrite `github.com:22` connections to `ssh.github.com:443`.
    pub github_port_443: bool,
    /// Trailing arguments appended by `git` (`[-p port] [user@]host command`).
    pub git_args: Vec<String>,
}

/// Parsed SSH destination and remote command derived from `git`'s invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGitSshInvocation {
    /// SSH login username.
    pub user: String,
    /// Target hostname or IP address to dial.
    pub connect_host: String,
    /// Target TCP port to dial.
    pub connect_port: u16,
    /// Logical hostnames/port entries accepted when checking `known_hosts`.
    pub known_host_patterns: Vec<String>,
    /// Remote command to execute (e.g. `git-upload-pack '/owner/repo.git'`).
    pub remote_command: String,
    /// Environment variable names requested via `-o SendEnv=...`.
    pub send_env: Vec<String>,
}

/// Parses `git`'s trailing SSH arguments into a concrete connection target and remote command.
pub fn parse_git_ssh_args(
    args: &[String],
    github_port_443: bool,
) -> Result<ParsedGitSshInvocation> {
    let mut port: Option<u16> = None;
    let mut user_override: Option<String> = None;
    let mut send_env = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = &args[i];
        if after_double_dash || !positional.is_empty() {
            positional.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if arg == "-p" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| VecoError::InvalidInput("missing port argument after -p".into()))?;
            port =
                Some(val.parse::<u16>().map_err(|e| {
                    VecoError::InvalidInput(format!("invalid SSH port '{val}': {e}"))
                })?);
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("-p")
            && !val.is_empty()
        {
            port =
                Some(val.parse::<u16>().map_err(|e| {
                    VecoError::InvalidInput(format!("invalid SSH port '{val}': {e}"))
                })?);
            i += 1;
            continue;
        }
        if arg == "-l" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| VecoError::InvalidInput("missing user argument after -l".into()))?;
            user_override = Some(val.clone());
            i += 2;
            continue;
        }
        if arg == "-o" {
            if let Some(opt) = args.get(i + 1)
                && let Some(var) = opt.strip_prefix("SendEnv=")
            {
                send_env.push(var.to_string());
            }
            i += 2;
            continue;
        }
        if let Some(opt) = arg.strip_prefix("-o")
            && !opt.is_empty()
        {
            if let Some(var) = opt.strip_prefix("SendEnv=") {
                send_env.push(var.to_string());
            }
            i += 1;
            continue;
        }
        if matches!(arg.as_str(), "-4" | "-6" | "-T" | "-N" | "-n" | "-q") {
            i += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(VecoError::InvalidInput(format!(
                "unsupported SSH transport option: {arg}"
            )));
        }
        positional.push(arg.clone());
        i += 1;
    }

    if positional.len() < 2 {
        return Err(VecoError::InvalidInput(
            "SSH transport requires <host> and <command> arguments".into(),
        ));
    }

    let destination = &positional[0];
    let remote_command = positional[1..].join(" ");

    let (parsed_user, raw_host) = match destination.split_once('@') {
        Some((u, h)) => (Some(u.to_string()), h),
        None => (None, destination.as_str()),
    };
    let clean_host = raw_host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if clean_host.is_empty() {
        return Err(VecoError::InvalidInput("empty SSH destination host".into()));
    }

    let mut user = user_override
        .or(parsed_user)
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "git".to_string());
    let mut connect_host = clean_host.clone();
    let mut connect_port = port.unwrap_or(22);

    let mut known_host_patterns = Vec::new();
    if github_port_443 && clean_host.eq_ignore_ascii_case("github.com") && connect_port == 22 {
        connect_host = "ssh.github.com".to_string();
        connect_port = 443;
        user = "git".to_string();
        known_host_patterns.push("[ssh.github.com]:443".to_string());
        known_host_patterns.push("github.com".to_string());
    } else if connect_port == 22 {
        known_host_patterns.push(clean_host.to_ascii_lowercase());
        known_host_patterns.push(format!("[{}]:22", clean_host.to_ascii_lowercase()));
    } else {
        known_host_patterns.push(format!(
            "[{}]:{}",
            clean_host.to_ascii_lowercase(),
            connect_port
        ));
    }

    Ok(ParsedGitSshInvocation {
        user,
        connect_host,
        connect_port,
        known_host_patterns,
        remote_command,
        send_env,
    })
}

/// Loads all trusted host public keys matching any pattern in `known_host_patterns`.
pub fn load_trusted_host_keys(
    known_hosts_path: &Path,
    known_host_patterns: &[String],
) -> Result<Vec<PublicKey>> {
    if !known_hosts_path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(known_hosts_path)?;
    let mut trusted = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hosts_field) = parts.next() else {
            continue;
        };
        let Some(key_type) = parts.next() else {
            continue;
        };
        let Some(key_b64) = parts.next() else {
            continue;
        };
        let matches_host = hosts_field.split(',').any(|entry| {
            let lower = entry.trim().to_ascii_lowercase();
            known_host_patterns.iter().any(|p| p == &lower)
        });
        if !matches_host {
            continue;
        }
        if let Ok(pk) = PublicKey::from_openssh(&format!("{key_type} {key_b64}")) {
            trusted.push(pk);
        }
    }
    Ok(trusted)
}

struct StrictKnownHostsHandler {
    trusted_keys: Vec<PublicKey>,
}

impl Handler for StrictKnownHostsHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let offered = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(_) => return Ok(false),
        };
        Ok(self
            .trusted_keys
            .iter()
            .any(|trusted| trusted.key_data() == offered.key_data()))
    }
}

/// Executes a native `russh` SSH session bridging stdio to the remote Git pack command.
///
/// Returns the remote process exit code.
pub async fn run_ssh_transport(opts: SshTransportOptions) -> Result<i32> {
    let parsed = parse_git_ssh_args(&opts.git_args, opts.github_port_443)?;
    let trusted_keys = load_trusted_host_keys(&opts.known_hosts, &parsed.known_host_patterns)?;
    if trusted_keys.is_empty() {
        return Err(VecoError::Forbidden(format!(
            "strict host key verification failed: no trusted known_hosts entry for {} (port {})",
            parsed.connect_host, parsed.connect_port
        )));
    }

    let client_cfg = Arc::new(ClientConfig {
        inactivity_timeout: Some(Duration::from_secs(120)),
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 3,
        ..ClientConfig::default()
    });

    let handler = StrictKnownHostsHandler { trusted_keys };
    let mut session = client::connect(
        client_cfg,
        (parsed.connect_host.as_str(), parsed.connect_port),
        handler,
    )
    .await
    .map_err(|e| {
        VecoError::Internal(format!(
            "SSH connection to {}:{} failed: {e}",
            parsed.connect_host, parsed.connect_port
        ))
    })?;

    authenticate_session(&mut session, &parsed.user, &opts).await?;

    let channel = session
        .channel_open_session()
        .await
        .map_err(|e| VecoError::Internal(format!("failed to open SSH session channel: {e}")))?;

    for env_name in &parsed.send_env {
        if let Ok(val) = std::env::var(env_name)
            && !val.is_empty()
        {
            let _ = channel.set_env(false, env_name.as_str(), val).await;
        }
    }
    if !parsed.send_env.iter().any(|k| k == "GIT_PROTOCOL")
        && let Ok(val) = std::env::var("GIT_PROTOCOL")
        && !val.is_empty()
    {
        let _ = channel.set_env(false, "GIT_PROTOCOL", val).await;
    }

    channel
        .exec(true, parsed.remote_command.as_bytes())
        .await
        .map_err(|e| VecoError::Internal(format!("SSH exec failed: {e}")))?;

    let (mut read_half, write_half) = channel.split();
    let stdin_task = tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) => {
                    let _ = write_half.eof().await;
                    break;
                }
                Ok(n) => {
                    if write_half
                        .data_bytes(Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = write_half.eof().await;
                    break;
                }
            }
        }
    });

    let mut stdout = tokio::io::stdout();
    let mut stderr = tokio::io::stderr();
    let mut exit_code: Option<u32> = None;

    while let Some(msg) = read_half.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                stdout.write_all(&data).await?;
                stdout.flush().await?;
            }
            ChannelMsg::ExtendedData { data, ext: 1 } => {
                stderr.write_all(&data).await?;
                stderr.flush().await?;
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = Some(exit_status);
            }
            ChannelMsg::Close => break,
            _ => {}
        }
    }

    stdin_task.abort();
    let _ = session
        .disconnect(Disconnect::ByApplication, "", "en")
        .await;

    Ok(exit_code.unwrap_or(0) as i32)
}

async fn authenticate_session<H: Handler>(
    session: &mut client::Handle<H>,
    user: &str,
    opts: &SshTransportOptions,
) -> Result<()> {
    let rsa_hash = session
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten();

    #[cfg(unix)]
    {
        let effective_sock = opts.auth_sock.clone().or_else(|| {
            std::env::var_os("SSH_AUTH_SOCK")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        if let Some(sock_path) = effective_sock {
            match AgentClient::connect_uds(&sock_path).await {
                Ok(mut agent) => match agent.request_identities().await {
                    Ok(identities) => {
                        for identity in identities {
                            let res = match identity {
                                AgentIdentity::PublicKey { key, .. } => {
                                    let hash_alg = match key.algorithm() {
                                        Algorithm::Rsa { .. } => rsa_hash,
                                        _ => None,
                                    };
                                    session
                                        .authenticate_publickey_with(
                                            user, key, hash_alg, &mut agent,
                                        )
                                        .await
                                }
                                AgentIdentity::Certificate { certificate, .. } => {
                                    let hash_alg = match certificate.algorithm() {
                                        Algorithm::Rsa { .. } => rsa_hash,
                                        _ => None,
                                    };
                                    session
                                        .authenticate_certificate_with(
                                            user,
                                            certificate,
                                            hash_alg,
                                            &mut agent,
                                        )
                                        .await
                                }
                            };
                            if matches!(res, Ok(AuthResult::Success)) {
                                return Ok(());
                            }
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            sock = %sock_path.display(),
                            error = %err,
                            "failed to list identities from SSH agent"
                        );
                    }
                },
                Err(err) => {
                    tracing::debug!(
                        sock = %sock_path.display(),
                        error = %err,
                        "failed to connect to SSH agent socket"
                    );
                }
            }
        }
    }

    if let Some(ref key_path) = opts.key_file {
        check_private_key_permissions(key_path)?;
        let key = load_secret_key(key_path, None).map_err(|e| {
            VecoError::Unauthorized(format!(
                "failed to load mirror SSH private key '{}': {e}",
                key_path.display()
            ))
        })?;
        let hash_alg = match key.algorithm() {
            Algorithm::Rsa { .. } => rsa_hash,
            _ => None,
        };
        let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
        let auth = session
            .authenticate_publickey(user, key_with_hash)
            .await
            .map_err(|e| {
                VecoError::Unauthorized(format!("SSH public key authentication failed: {e}"))
            })?;
        if auth.success() {
            return Ok(());
        }
    }

    Err(VecoError::Unauthorized(format!(
        "SSH authentication failed for user '{user}' (no accepted agent or key_file identity)"
    )))
}

fn check_private_key_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            return Err(VecoError::Forbidden(format!(
                "refusing world-accessible mirror SSH key '{}' (mode {:04o}; expected 0600/0400)",
                path.display(),
                mode
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::PrivateKey;
    use tempfile::tempdir;

    #[test]
    fn parses_github_443_and_custom_port_git_args() {
        let args = vec![
            "-o".into(),
            "SendEnv=GIT_PROTOCOL".into(),
            "git@github.com".into(),
            "git-upload-pack 'servworks/veco.git'".into(),
        ];
        let parsed = parse_git_ssh_args(&args, true).unwrap();
        assert_eq!(parsed.user, "git");
        assert_eq!(parsed.connect_host, "ssh.github.com");
        assert_eq!(parsed.connect_port, 443);
        assert!(
            parsed
                .known_host_patterns
                .contains(&"[ssh.github.com]:443".to_string())
        );
        assert!(
            parsed
                .known_host_patterns
                .contains(&"github.com".to_string())
        );
        assert_eq!(parsed.send_env, vec!["GIT_PROTOCOL"]);

        let custom = vec![
            "-p".into(),
            "2222".into(),
            "alice@127.0.0.1".into(),
            "git-receive-pack '/alice/app.git'".into(),
        ];
        let parsed_custom = parse_git_ssh_args(&custom, true).unwrap();
        assert_eq!(parsed_custom.user, "alice");
        assert_eq!(parsed_custom.connect_host, "127.0.0.1");
        assert_eq!(parsed_custom.connect_port, 2222);
        assert_eq!(parsed_custom.known_host_patterns, vec!["[127.0.0.1]:2222"]);
    }

    #[test]
    fn strict_known_hosts_loader_matches_port_and_rejects_mismatch() {
        let tmp = tempdir().unwrap();
        let kh = tmp.path().join("known_hosts");
        let kp = PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(
            &[9u8; 32],
        ));
        let pub_openssh = kp.public_key().to_openssh().unwrap();
        fs::write(&kh, format!("[127.0.0.1]:2222 {pub_openssh}\n")).unwrap();

        let matched = load_trusted_host_keys(&kh, &["[127.0.0.1]:2222".to_string()]).unwrap();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].key_data(), kp.public_key().key_data());

        let wrong_port = load_trusted_host_keys(&kh, &["[127.0.0.1]:22".to_string()]).unwrap();
        assert!(wrong_port.is_empty());
    }
}
