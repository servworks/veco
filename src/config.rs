//! Configuration loading and defaults for veco.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Top-level veco configuration loaded from `config.toml` and environment variables.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VecoConfig {
    /// Root directory containing bare Git repositories in nested folders.
    pub repos_dir: PathBuf,
    /// Isolated state directory containing metadata, policies, tokens, and trash.
    pub state_dir: PathBuf,
    /// Public domain name used in clone URLs and webhook payloads.
    pub domain: String,
    /// Default branch name for newly initialized bare repositories.
    pub default_branch: String,
    /// Whether newly created repositories default to private visibility.
    pub private_by_default: bool,
    /// Retention period in days before trashed repositories become eligible for pruning.
    pub trash_retention_days: u64,
    /// Server bind addresses and transport limits.
    pub server: ServerConfig,
    /// Authentication and optional external login settings.
    pub auth: AuthConfig,
    /// Radicle COB and P2P node integration settings.
    pub radicle: RadicleConfig,
    /// Built-in 3-way Git mirroring settings.
    pub mirror: MirrorConfig,
    /// CI integration settings (muros).
    pub ci: CiConfig,
    /// Built-in maintenance scheduler settings.
    pub maint: MaintConfig,
}

/// Network and socket configuration for `veco serve`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// TCP bind address for HTTP API and Smart HTTP Git.
    pub http_addr: String,
    /// Optional Unix domain socket path for local GUI and hook communication.
    pub unix_socket: PathBuf,
    /// TCP bind address for the built-in russh SSH server.
    pub ssh_addr: String,
    /// SSH login username accepted by the server and advertised in clone URLs (default `veco`).
    pub ssh_user: String,
    /// Path to the persistent SSH server host key (generated if absent).
    pub ssh_host_key: PathBuf,
    /// Maximum allowed Smart HTTP request body size in bytes (default 2 GiB).
    pub max_upload_bytes: u64,
    /// Timeout in seconds for Smart HTTP git subprocesses.
    pub git_http_timeout_secs: u64,
    /// Automatically create empty bare repositories on `git push` when ACL `repo:create` permits.
    pub push_to_create: bool,
    /// Per-IP HTTP request rate limit per minute (`0` disables rate limiting).
    pub rate_limit_rpm: u32,
    /// Maximum failed HTTP/SSH authentication attempts per minute per IP (`0` disables backoff).
    pub auth_max_failures_per_min: u32,
}

/// Authentication configuration supporting standalone and optional external OIDC/Kanidm login.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    /// Enable external reverse-proxy/OIDC login headers (users and login only).
    pub external_login: bool,
    /// Shared secret expected in `X-Veco-Proxy-Secret` when authenticating over TCP.
    pub proxy_secret: Option<String>,
    /// External group name granting veco admin status on login.
    pub admin_group: String,
    /// Trust proxy identity headers arriving over the local Unix domain socket.
    pub trusted_unix_socket: bool,
    /// Optional Kanidm base URL for external login metadata.
    pub kanidm_url: Option<String>,
}

/// Radicle storage and node settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RadicleConfig {
    /// Enable Radicle COB storage and P2P integration.
    pub enabled: bool,
    /// Path to `RAD_HOME` containing `storage/` and `node/control.sock`.
    pub rad_home: PathBuf,
    /// Default seed nodes for announcing published repositories.
    pub default_seeds: Vec<String>,
}

/// Mirror engine settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MirrorConfig {
    /// Enable periodic mirror pulls and push-triggered sync.
    pub enabled: bool,
    /// Interval in seconds between periodic pull cycles.
    pub interval_secs: u64,
    /// Optional `SSH_AUTH_SOCK` path (e.g. host `ssh-tpm-agent` socket).
    pub ssh_auth_sock: Option<PathBuf>,
    /// Use `ssh.github.com:443` when connecting to GitHub SSH remotes.
    pub github_port_443: bool,
    /// Allow pushing private repositories to external mirrors when explicitly configured.
    pub allow_private_push: bool,
}

/// External CI (`cast` / `muros`) and binary cache (`bank`) integration settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CiConfig {
    /// Base URL for the `cast` build server trigger and status API.
    pub cast_url: Option<String>,
    /// Optional bearer token sent to `cast`.
    pub cast_token: Option<String>,
    /// Legacy alias for `cast_url` (`muros`).
    pub muros_url: Option<String>,
    /// Legacy alias for `cast_token` (`muros`).
    pub muros_token: Option<String>,
    /// Optional `bank` binary cache / artifact store base URL for release artifact links.
    pub bank_url: Option<String>,
}

impl CiConfig {
    /// Returns the configured build server base URL (`cast_url` preferred, falling back to `muros_url`).
    pub fn effective_url(&self) -> Option<&str> {
        self.cast_url.as_deref().or(self.muros_url.as_deref())
    }

    /// Returns the configured build server bearer token (`cast_token` preferred, falling back to `muros_token`).
    pub fn effective_token(&self) -> Option<&str> {
        self.cast_token.as_deref().or(self.muros_token.as_deref())
    }
}

/// Maintenance scheduler configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MaintConfig {
    /// Hours between automatic `gc --auto` and commit-graph passes.
    pub gc_interval_hours: u64,
    /// Hours between expired trash cleanup passes.
    pub trash_prune_interval_hours: u64,
}

impl Default for VecoConfig {
    fn default() -> Self {
        Self {
            repos_dir: PathBuf::from("/srv/gitea/repositories"),
            state_dir: PathBuf::from("/var/lib/veco"),
            domain: "localhost".to_string(),
            default_branch: "main".to_string(),
            private_by_default: false,
            trash_retention_days: 30,
            server: ServerConfig::default(),
            auth: AuthConfig::default(),
            radicle: RadicleConfig::default(),
            mirror: MirrorConfig::default(),
            ci: CiConfig::default(),
            maint: MaintConfig::default(),
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            http_addr: "127.0.0.1:3000".to_string(),
            unix_socket: PathBuf::from("/var/lib/veco/veco.sock"),
            ssh_addr: "0.0.0.0:2222".to_string(),
            ssh_user: "veco".to_string(),
            ssh_host_key: PathBuf::from("/var/lib/veco/ssh_host_ed25519_key"),
            max_upload_bytes: 2 * 1024 * 1024 * 1024,
            git_http_timeout_secs: 600,
            push_to_create: true,
            rate_limit_rpm: 600,
            auth_max_failures_per_min: 20,
        }
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            external_login: false,
            proxy_secret: None,
            admin_group: "git_admins".to_string(),
            trusted_unix_socket: true,
            kanidm_url: None,
        }
    }
}

impl Default for RadicleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rad_home: PathBuf::from("/var/lib/radicle"),
            default_seeds: Vec::new(),
        }
    }
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 300,
            ssh_auth_sock: None,
            github_port_443: true,
            allow_private_push: false,
        }
    }
}

impl Default for MaintConfig {
    fn default() -> Self {
        Self {
            gc_interval_hours: 24,
            trash_prune_interval_hours: 12,
        }
    }
}

impl VecoConfig {
    /// Builds a configuration rooted at explicit repository and state directories.
    pub fn for_dirs(repos_dir: impl Into<PathBuf>, state_dir: impl Into<PathBuf>) -> Self {
        let repos_dir = repos_dir.into();
        let state_dir = state_dir.into();
        let mut cfg = Self {
            repos_dir,
            state_dir: state_dir.clone(),
            ..Self::default()
        };
        cfg.server.unix_socket = state_dir.join("veco.sock");
        cfg.server.ssh_host_key = state_dir.join("ssh_host_ed25519_key");
        cfg.radicle.rad_home = state_dir.join("radicle");
        cfg
    }

    /// Loads configuration from an optional TOML file and applies `VECO_*` env overrides.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut cfg = if let Some(p) = path {
            if p.exists() {
                let text = std::fs::read_to_string(p)?;
                toml::from_str(&text)?
            } else {
                Self::default()
            }
        } else if let Ok(env_path) = std::env::var("VECO_CONFIG") {
            let p = PathBuf::from(env_path);
            if p.exists() {
                let text = std::fs::read_to_string(&p)?;
                toml::from_str(&text)?
            } else {
                Self::default()
            }
        } else {
            let default_path = PathBuf::from("/var/lib/veco/config.toml");
            if default_path.exists() {
                let text = std::fs::read_to_string(&default_path)?;
                toml::from_str(&text)?
            } else {
                Self::default()
            }
        };

        cfg.apply_env_overrides();
        Ok(cfg)
    }

    /// Applies environment variable overrides onto this configuration.
    pub fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("VECO_REPOS_DIR")
            && !v.is_empty()
        {
            self.repos_dir = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("VECO_STATE_DIR")
            && !v.is_empty()
        {
            self.rebind_state_dir(PathBuf::from(v));
        }
        if let Ok(v) = std::env::var("VECO_DOMAIN")
            && !v.is_empty()
        {
            self.domain = v;
        }
        if let Ok(v) = std::env::var("VECO_HTTP_ADDR")
            && !v.is_empty()
        {
            self.server.http_addr = v;
        }
        if let Ok(v) = std::env::var("VECO_SSH_ADDR")
            && !v.is_empty()
        {
            self.server.ssh_addr = v;
        }
        if let Ok(v) = std::env::var("VECO_SSH_USER")
            && !v.is_empty()
        {
            self.server.ssh_user = v;
        }
        if let Ok(v) = std::env::var("VECO_UNIX_SOCKET")
            && !v.is_empty()
        {
            self.server.unix_socket = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("RAD_HOME")
            && !v.is_empty()
        {
            self.radicle.rad_home = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("VECO_PROXY_SECRET")
            && !v.is_empty()
        {
            self.auth.proxy_secret = Some(v);
        }
        if let Ok(v) = std::env::var("VECO_EXTERNAL_LOGIN") {
            self.auth.external_login = matches!(v.as_str(), "1" | "true" | "yes" | "on");
        }
        if let Ok(v) = std::env::var("VECO_MUROS_URL")
            && !v.is_empty()
        {
            self.ci.muros_url = Some(v);
        }
        if let Ok(v) = std::env::var("VECO_MUROS_TOKEN")
            && !v.is_empty()
        {
            self.ci.muros_token = Some(v);
        }
    }

    /// Rebinds `state_dir` and updates default subpaths (`unix_socket`, `ssh_host_key`, `rad_home`).
    pub fn rebind_state_dir(&mut self, state: PathBuf) {
        self.state_dir = state.clone();
        if self.server.unix_socket == Path::new("/var/lib/veco/veco.sock") {
            self.server.unix_socket = state.join("veco.sock");
        }
        if self.server.ssh_host_key == Path::new("/var/lib/veco/ssh_host_ed25519_key") {
            self.server.ssh_host_key = state.join("ssh_host_ed25519_key");
        }
        if self.radicle.rad_home == Path::new("/var/lib/radicle") {
            self.radicle.rad_home = state.join("radicle");
        }
    }

    /// Returns the path to `policy.toml` inside `state_dir`.
    pub fn policy_path(&self) -> PathBuf {
        self.state_dir.join("policy.toml")
    }
}
