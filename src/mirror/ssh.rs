//! Native `russh` SSH transport configuration for the built-in mirror engine (agent/TPM, standalone key, GitHub :443, known_hosts, probe).

use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::store::write_atomic;
use crate::webhooks::is_blocked_ssrf_ip;

/// Pinned SSH host keys for major Git forges merged with admin-trusted `mirror/known_hosts`.
const PINNED_KNOWN_HOSTS: &str = "\
github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
[ssh.github.com]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl
gitlab.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf
codeberg.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIVIC02vnjFyL+I4RHfvIGNtOgJMe769VTF1VR4EB3ZB
";

/// Result of probing a remote mirror URL via `git ls-remote`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    /// Target remote URL.
    pub remote_url: String,
    /// Whether the remote responded successfully.
    pub reachable: bool,
    /// Round-trip latency in milliseconds.
    pub latency_ms: u64,
    /// Number of heads/tags advertised by the remote.
    pub ref_count: usize,
    /// Optional error message on failure.
    #[serde(default)]
    pub error: Option<String>,
}

/// Validates a remote mirror URL, allowing only `https://`, `ssh://`, and validated SCP syntax while blocking SSRF targets.
pub fn validate_remote_url(raw_url: &str) -> Result<()> {
    let url = validate_remote_url_basic(raw_url)?;
    if url.chars().any(char::is_whitespace) {
        return Err(VecoError::InvalidInput(
            "mirror remote_url must not contain whitespace".into(),
        ));
    }

    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("ssh://") {
        let parsed = Url::parse(url)
            .map_err(|e| VecoError::InvalidInput(format!("invalid mirror remote_url: {e}")))?;
        if !matches!(parsed.scheme(), "https" | "ssh") {
            return Err(VecoError::Forbidden(format!(
                "unsupported mirror URL scheme: {}",
                parsed.scheme()
            )));
        }
        if parsed.scheme() == "ssh" && parsed.username().starts_with('-') {
            return Err(VecoError::InvalidInput(
                "mirror SSH username cannot start with '-'".into(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| VecoError::InvalidInput("mirror remote_url missing host".into()))?;
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if parsed.scheme() == "ssh" { 22 } else { 443 });
        validate_mirror_host(host, port)?;
        return Ok(());
    }

    if url.contains("://") {
        return Err(VecoError::Forbidden(format!(
            "unsupported mirror URL scheme (allowed: https://, ssh://, SCP): {url}"
        )));
    }

    validate_scp_remote(url)
}

pub(crate) fn validate_remote_url_basic(raw_url: &str) -> Result<&str> {
    let url = raw_url.trim();
    if url.is_empty() {
        return Err(VecoError::InvalidInput(
            "mirror remote_url must not be empty".into(),
        ));
    }
    if url.starts_with('-') {
        return Err(VecoError::InvalidInput(
            "mirror remote_url cannot start with '-'".into(),
        ));
    }
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(VecoError::InvalidInput(
            "mirror remote_url contains control characters".into(),
        ));
    }
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("ext::") || lower.contains("::ext:") || lower.starts_with("fd::") {
        return Err(VecoError::Forbidden(format!(
            "unsupported git remote helper protocol: {url}"
        )));
    }
    Ok(url)
}

fn validate_scp_remote(url: &str) -> Result<()> {
    if url.starts_with('/') || url.starts_with('.') {
        return Err(VecoError::Forbidden(format!(
            "local filesystem mirror paths are not allowed: {url}"
        )));
    }
    let Some((user, rest)) = url.split_once('@') else {
        return Err(VecoError::Forbidden(format!(
            "mirror remote_url must use https://, ssh://, or user@host:path: {url}"
        )));
    };
    if user.is_empty()
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(VecoError::InvalidInput(format!(
            "invalid SSH username in mirror remote_url: {url}"
        )));
    }
    let (host, path) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((h, p)) = after_open.split_once("]:") else {
            return Err(VecoError::InvalidInput(format!(
                "invalid bracketed IPv6 SCP mirror URL: {url}"
            )));
        };
        (h, p)
    } else {
        let Some((h, p)) = rest.split_once(':') else {
            return Err(VecoError::InvalidInput(format!(
                "mirror SCP URL missing ':path': {url}"
            )));
        };
        (h, p)
    };
    if host.is_empty()
        || host.starts_with('-')
        || host.contains('/')
        || host.contains('\\')
        || host.contains('@')
    {
        return Err(VecoError::InvalidInput(format!(
            "invalid host in mirror SCP URL: {url}"
        )));
    }
    validate_mirror_host(host, 22)?;
    if path.is_empty()
        || path.starts_with('-')
        || path.contains('\0')
        || path.split('/').any(|seg| seg == "..")
    {
        return Err(VecoError::InvalidInput(format!(
            "invalid path in mirror SCP URL: {url}"
        )));
    }
    Ok(())
}

fn validate_mirror_host(host: &str, port: u16) -> Result<()> {
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');
    if bare_host.is_empty() || bare_host.starts_with('-') {
        return Err(VecoError::InvalidInput(format!(
            "invalid mirror host: {host}"
        )));
    }
    if bare_host.eq_ignore_ascii_case("localhost") || bare_host.ends_with(".localhost") {
        return Err(VecoError::Forbidden(format!(
            "SSRF guard blocked localhost mirror host: {host}"
        )));
    }
    if let Ok(ip) = bare_host.parse::<IpAddr>() {
        if is_blocked_ssrf_ip(ip) {
            return Err(VecoError::Forbidden(format!(
                "SSRF guard blocked private/internal mirror IP: {ip}"
            )));
        }
        return Ok(());
    }
    let addrs: Vec<_> = (bare_host, port)
        .to_socket_addrs()
        .map_err(|e| {
            VecoError::Forbidden(format!(
                "SSRF guard failed to resolve mirror host {host}: {e}"
            ))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(VecoError::Forbidden(format!(
            "SSRF guard resolved no addresses for mirror host {host}"
        )));
    }
    for addr in addrs {
        if is_blocked_ssrf_ip(addr.ip()) {
            return Err(VecoError::Forbidden(format!(
                "SSRF guard blocked resolved private IP {} for mirror host {}",
                addr.ip(),
                host
            )));
        }
    }
    Ok(())
}

/// Strips server secrets from child `git`/`ssh` process environments.
pub(crate) fn strip_sensitive_env(cmd: &mut Command) {
    cmd.env_remove("VECO_PROXY_SECRET")
        .env_remove("VECO_CAST_TOKEN")
        .env_remove("VECO_MUROS_TOKEN");
}

fn strip_sensitive_env_tokio(cmd: &mut tokio::process::Command) {
    cmd.env_remove("VECO_PROXY_SECRET")
        .env_remove("VECO_CAST_TOKEN")
        .env_remove("VECO_MUROS_TOKEN");
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn resolve_transport_binary() -> Result<PathBuf> {
    if let Ok(override_bin) = std::env::var("VECO_SSH_TRANSPORT_BIN")
        && !override_bin.trim().is_empty()
    {
        return Ok(PathBuf::from(override_bin));
    }
    std::env::current_exe().map_err(|e| {
        VecoError::Internal(format!(
            "failed to resolve veco executable for native SSH transport: {e}"
        ))
    })
}

/// Ensures merged `known_hosts` exists in `state_dir/mirror/` and builds a native `russh` `GIT_SSH_COMMAND`.
pub fn prepare_mirror_ssh_env(cfg: &VecoConfig) -> Result<(String, Option<PathBuf>)> {
    let veco_bin = resolve_transport_binary()?;
    prepare_mirror_ssh_env_with_bin(cfg, &veco_bin)
}

/// Variant of [`prepare_mirror_ssh_env`] targeting an explicit `veco` binary path.
pub fn prepare_mirror_ssh_env_with_bin(
    cfg: &VecoConfig,
    veco_bin: &std::path::Path,
) -> Result<(String, Option<PathBuf>)> {
    let mirror_dir = cfg.state_dir.join("mirror");
    fs::create_dir_all(&mirror_dir)?;

    let extra_known_hosts = mirror_dir.join("known_hosts");
    let merged_known_hosts = mirror_dir.join("known_hosts.merged");
    let mut combined = String::from(PINNED_KNOWN_HOSTS);
    if extra_known_hosts.exists() {
        let user_keys = fs::read_to_string(&extra_known_hosts)?;
        if !user_keys.trim().is_empty() {
            combined.push_str(&user_keys);
            if !combined.ends_with('\n') {
                combined.push('\n');
            }
        }
    }
    write_atomic(&merged_known_hosts, combined.as_bytes(), false)?;

    let mut git_ssh_cmd = format!(
        "{} __ssh-transport --known-hosts {}",
        shell_single_quote(&veco_bin.display().to_string()),
        shell_single_quote(&merged_known_hosts.display().to_string()),
    );
    if let Some(ref sock) = cfg.mirror.ssh_auth_sock {
        git_ssh_cmd.push_str(" --auth-sock ");
        git_ssh_cmd.push_str(&shell_single_quote(&sock.display().to_string()));
    }
    if let Some(ref key_file) = cfg.mirror.ssh_key_file {
        git_ssh_cmd.push_str(" --key-file ");
        git_ssh_cmd.push_str(&shell_single_quote(&key_file.display().to_string()));
    }
    if cfg.mirror.github_port_443 {
        git_ssh_cmd.push_str(" --github-port-443");
    }
    git_ssh_cmd.push_str(" --");

    Ok((git_ssh_cmd, cfg.mirror.ssh_auth_sock.clone()))
}

/// Appends an admin-trusted SSH host key line to `state_dir/mirror/known_hosts`.
pub fn trust_host_key(cfg: &VecoConfig, host_key_line: &str) -> Result<PathBuf> {
    let line = host_key_line.trim();
    if line.is_empty() || line.contains('\n') || line.split_whitespace().count() < 3 {
        return Err(VecoError::InvalidInput(
            "host key line must have format '<host> <key-type> <base64-key>'".into(),
        ));
    }

    let mirror_dir = cfg.state_dir.join("mirror");
    fs::create_dir_all(&mirror_dir)?;
    let path = mirror_dir.join("known_hosts");
    let mut existing = if path.exists() {
        fs::read_to_string(&path)?
    } else {
        String::new()
    };
    if !existing.lines().any(|l| l.trim() == line) {
        if !existing.is_empty() && !existing.ends_with('\n') {
            existing.push('\n');
        }
        existing.push_str(line);
        existing.push('\n');
        write_atomic(&path, existing.as_bytes(), false)?;
    }
    Ok(path)
}

/// Applies mirror SSH environment variables (`GIT_SSH_COMMAND` and optional TPM `SSH_AUTH_SOCK`) to a `Command`.
pub fn apply_ssh_env(
    cmd: &mut Command,
    cfg: &VecoConfig,
    remote_url: &str,
    allow_local_remotes: bool,
) -> Result<()> {
    strip_sensitive_env(cmd);
    let lower = remote_url.to_ascii_lowercase();
    let is_local = allow_local_remotes
        && (std::path::Path::new(remote_url).exists() || lower.starts_with("file://"));
    if !is_local
        && (lower.starts_with("ssh://")
            || (!lower.starts_with("https://") && remote_url.contains('@')))
    {
        let (git_ssh_cmd, sock) = prepare_mirror_ssh_env(cfg)?;
        cmd.env("GIT_SSH_COMMAND", git_ssh_cmd);
        cmd.env("GIT_SSH_VARIANT", "ssh");
        if let Some(s) = sock {
            cmd.env("SSH_AUTH_SOCK", s);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    Ok(())
}

fn apply_ssh_env_tokio(
    cmd: &mut tokio::process::Command,
    cfg: &VecoConfig,
    remote_url: &str,
    allow_local_remotes: bool,
) -> Result<()> {
    strip_sensitive_env_tokio(cmd);
    let lower = remote_url.to_ascii_lowercase();
    let is_local = allow_local_remotes
        && (std::path::Path::new(remote_url).exists() || lower.starts_with("file://"));
    if !is_local
        && (lower.starts_with("ssh://")
            || (!lower.starts_with("https://") && remote_url.contains('@')))
    {
        let (git_ssh_cmd, sock) = prepare_mirror_ssh_env(cfg)?;
        cmd.env("GIT_SSH_COMMAND", git_ssh_cmd);
        cmd.env("GIT_SSH_VARIANT", "ssh");
        if let Some(s) = sock {
            cmd.env("SSH_AUTH_SOCK", s);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    Ok(())
}

/// Timeout enforced on `git ls-remote` mirror probes.
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Probes reachability and advertised ref count of a remote Git mirror URL.
pub async fn probe_remote(cfg: &VecoConfig, remote_url: &str) -> Result<ProbeReport> {
    probe_remote_inner(cfg, remote_url, false).await
}

pub(crate) async fn probe_remote_inner(
    cfg: &VecoConfig,
    remote_url: &str,
    allow_local_remotes: bool,
) -> Result<ProbeReport> {
    let url_owned = remote_url.to_string();
    tokio::task::spawn_blocking(move || {
        if allow_local_remotes {
            validate_remote_url_basic(&url_owned).map(|_| ())
        } else {
            validate_remote_url(&url_owned)
        }
    })
    .await
    .map_err(|e| VecoError::Internal(format!("mirror URL validation task failed: {e}")))??;

    let start = Instant::now();
    let mut cmd = tokio::process::Command::new("git");
    cmd.kill_on_drop(true);
    cmd.args([
        "-c",
        "http.followRedirects=false",
        "-c",
        "protocol.http.allow=never",
        "-c",
        "protocol.ext.allow=never",
    ]);
    if !allow_local_remotes {
        cmd.args(["-c", "protocol.file.allow=never"]);
    }
    cmd.args(["ls-remote", "--heads", "--tags", "--", remote_url]);
    apply_ssh_env_tokio(&mut cmd, cfg, remote_url, allow_local_remotes)?;

    let out = match tokio::time::timeout(PROBE_TIMEOUT, cmd.output()).await {
        Ok(res) => res?,
        Err(_) => {
            return Ok(ProbeReport {
                remote_url: remote_url.to_string(),
                reachable: false,
                latency_ms: start.elapsed().as_millis() as u64,
                ref_count: 0,
                error: Some("mirror probe timed out after 10s".into()),
            });
        }
    };
    let latency_ms = start.elapsed().as_millis() as u64;
    if out.status.success() {
        let ref_count = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count();
        Ok(ProbeReport {
            remote_url: remote_url.to_string(),
            reachable: true,
            latency_ms,
            ref_count,
            error: None,
        })
    } else {
        Ok(ProbeReport {
            remote_url: remote_url.to_string(),
            reachable: false,
            latency_ms,
            ref_count: 0,
            error: Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
        })
    }
}
