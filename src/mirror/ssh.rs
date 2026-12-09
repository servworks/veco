//! SSH transport configuration for the built-in mirror engine (TPM agent, GitHub :443, known_hosts, probe).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::store::write_atomic;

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

/// Validates a remote mirror URL, blocking Git argument injection (`-`) and `ext::` command helpers.
pub fn validate_remote_url(raw_url: &str) -> Result<()> {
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
    Ok(())
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

/// Ensures merged `known_hosts` and optional GitHub `:443` `ssh_config` files exist in `state_dir/mirror/`.
pub fn prepare_mirror_ssh_env(cfg: &VecoConfig) -> Result<(String, Option<PathBuf>)> {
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

    let ssh_config_path = mirror_dir.join("ssh_config");
    let mut ssh_cfg =
        String::from("Host *\n  BatchMode yes\n  IdentitiesOnly no\n  StrictHostKeyChecking yes\n");
    if cfg.mirror.github_port_443 {
        ssh_cfg.push_str("\nHost github.com\n  HostName ssh.github.com\n  Port 443\n  User git\n");
    }
    write_atomic(&ssh_config_path, ssh_cfg.as_bytes(), false)?;

    let git_ssh_cmd = format!(
        "ssh -F {} -o UserKnownHostsFile={} -o StrictHostKeyChecking=yes -o BatchMode=yes",
        shell_single_quote(&ssh_config_path.display().to_string()),
        shell_single_quote(&merged_known_hosts.display().to_string()),
    );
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
pub fn apply_ssh_env(cmd: &mut Command, cfg: &VecoConfig, remote_url: &str) -> Result<()> {
    // Only inject strict SSH wrapper for remote SSH URLs (not local filesystem paths in tests).
    let is_local = Path::new(remote_url).exists() || remote_url.starts_with("file://");
    if !is_local && (remote_url.starts_with("ssh://") || remote_url.contains('@')) {
        let (git_ssh_cmd, sock) = prepare_mirror_ssh_env(cfg)?;
        cmd.env("GIT_SSH_COMMAND", git_ssh_cmd);
        if let Some(s) = sock {
            cmd.env("SSH_AUTH_SOCK", s);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    Ok(())
}

/// Probes reachability and advertised ref count of a remote Git mirror URL.
pub fn probe_remote(cfg: &VecoConfig, remote_url: &str) -> Result<ProbeReport> {
    validate_remote_url(remote_url)?;
    let start = Instant::now();
    let mut cmd = Command::new("git");
    cmd.args(["ls-remote", "--heads", "--tags", "--", remote_url]);
    apply_ssh_env(&mut cmd, cfg, remote_url)?;

    let out = cmd.output()?;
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
