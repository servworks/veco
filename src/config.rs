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
    /// CI integration settings (cast).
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

/// Unified `[auth.token]` post-quantum JWS configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TokenAuthConfig {
    /// Path to HS512 symmetric secret key file (>= 64 bytes raw or base64url).
    #[serde(alias = "hs512-secret-file")]
    pub hs512_secret_file: Option<PathBuf>,
    /// Path to ML-DSA-65 private key file (32-byte seed or 4032-byte key, raw or base64url).
    #[serde(alias = "mldsa65-secret-file")]
    pub mldsa65_secret_file: Option<PathBuf>,
    /// Path to ML-DSA-65 verify-only public key file (1952 bytes raw or base64url).
    #[serde(alias = "mldsa65-pubkey-file")]
    pub mldsa65_pubkey_file: Option<PathBuf>,
    /// Optional legacy HS256 secret key file (>= 32 bytes, verify-only).
    #[serde(alias = "hs256-secret-file")]
    pub hs256_secret_file: Option<PathBuf>,
    /// Optional expected `iss` claim (exact match when set).
    pub issuer: Option<String>,
    /// Optional expected `aud` claim (must appear in string or array `aud` when set).
    pub audience: Option<String>,
    /// Require every verified JWT `jti` to exist in `<state_dir>/jwt_tokens.json` (default false).
    #[serde(alias = "require-registered-jti")]
    pub require_registered_jti: bool,
}

/// Unified `[auth.proxy]` trusted reverse-proxy authentication configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyAuthConfig {
    /// Peer IP addresses or CIDRs trusted to send forwarded identity headers.
    #[serde(alias = "trusted-proxies")]
    pub trusted_proxies: Vec<String>,
    /// Trust proxy identity headers arriving over the local Unix domain socket.
    #[serde(alias = "trusted-unix-socket")]
    pub trusted_unix_socket: bool,
    /// Optional file containing the shared secret expected in `X-Proxy-Secret` (or `X-Veco-Proxy-Secret`).
    #[serde(alias = "proxy-secret-file")]
    pub proxy_secret_file: Option<PathBuf>,
    /// HTTP header carrying the authenticated username.
    pub header: String,
    /// HTTP header carrying comma-separated user groups.
    #[serde(alias = "groups-header")]
    pub groups_header: String,
    /// External group granting global administrator rights.
    #[serde(alias = "admin-group")]
    pub admin_group: String,
}

impl Default for ProxyAuthConfig {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            trusted_unix_socket: false,
            proxy_secret_file: None,
            header: "X-Forwarded-Preferred-Username".to_string(),
            groups_header: "X-Forwarded-Groups".to_string(),
            admin_group: oath::config::default_admin_group(),
        }
    }
}

impl ProxyAuthConfig {
    /// Converts this serializable `veco` proxy config into `oath::config::ProxyAuthConfig`.
    pub fn to_oath(&self) -> oath::config::ProxyAuthConfig {
        oath::config::ProxyAuthConfig {
            trusted_proxies: self.trusted_proxies.clone(),
            trusted_unix_socket: self.trusted_unix_socket,
            proxy_secret_file: self.proxy_secret_file.clone(),
            header: self.header.clone(),
            groups_header: self.groups_header.clone(),
            admin_group: self.admin_group.clone(),
        }
    }
}

/// Authentication configuration supporting standalone PQ JWS, PATs, and optional reverse-proxy login.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    /// Legacy toggle enabling external reverse-proxy/OIDC login headers.
    #[serde(alias = "external-login")]
    pub external_login: bool,
    /// Legacy shared secret expected in `X-Proxy-Secret` / `X-Veco-Proxy-Secret` over TCP.
    #[serde(alias = "proxy-secret")]
    pub proxy_secret: Option<String>,
    /// Legacy external group name granting veco admin status on login.
    #[serde(alias = "admin-group")]
    pub admin_group: String,
    /// Legacy flag trusting proxy identity headers arriving over the local Unix domain socket.
    #[serde(alias = "trusted-unix-socket")]
    pub trusted_unix_socket: bool,
    /// Optional Kanidm base URL for external login metadata.
    #[serde(alias = "kanidm-url")]
    pub kanidm_url: Option<String>,
    /// Unified post-quantum JWS configuration (`[auth.token]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<TokenAuthConfig>,
    /// Unified trusted reverse-proxy configuration (`[auth.proxy]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyAuthConfig>,
}

impl AuthConfig {
    /// Returns whether reverse-proxy authentication is enabled via `[auth.proxy]` or legacy `external_login`.
    pub fn proxy_enabled(&self) -> bool {
        self.proxy.is_some() || self.external_login
    }

    /// Returns the effective username header name for reverse-proxy authentication.
    pub fn proxy_user_header(&self) -> &str {
        self.proxy
            .as_ref()
            .map(|p| p.header.as_str())
            .filter(|h| !h.trim().is_empty())
            .unwrap_or("X-Forwarded-Preferred-Username")
    }

    /// Returns the effective groups header name for reverse-proxy authentication.
    pub fn proxy_groups_header(&self) -> &str {
        self.proxy
            .as_ref()
            .map(|p| p.groups_header.as_str())
            .filter(|h| !h.trim().is_empty())
            .unwrap_or("X-Forwarded-Groups")
    }

    /// Validates authentication settings, enforcing mandatory `[auth.proxy]` trust anchors.
    pub fn validate(&self) -> Result<()> {
        if let Some(ref proxy) = self.proxy {
            let has_secret_env = self
                .proxy_secret
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let has_anchor = !proxy.trusted_proxies.is_empty()
                || proxy.trusted_unix_socket
                || proxy.proxy_secret_file.is_some()
                || has_secret_env;
            if !has_anchor {
                return Err(crate::error::VecoError::InvalidInput(
                    "[auth.proxy] requires at least one trust anchor: trusted-proxies, trusted-unix-socket, or proxy-secret-file".into(),
                ));
            }
            for entry in &proxy.trusted_proxies {
                if oath::config::parse_ip_or_cidr(entry).is_err() {
                    return Err(crate::error::VecoError::InvalidInput(format!(
                        "invalid [auth.proxy] trusted-proxies entry: '{entry}'"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Radicle storage and embedded `radicle-node` P2P settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RadicleConfig {
    /// Enable Radicle COB storage and P2P integration.
    pub enabled: bool,
    /// Run the embedded in-process `radicle-node` runtime during `veco serve`.
    #[serde(alias = "node-enabled")]
    pub node_enabled: bool,
    /// Path to `RAD_HOME` containing `keys/`, `storage/`, and `node/control.sock`.
    #[serde(alias = "rad-home")]
    pub rad_home: PathBuf,
    /// P2P TCP listen addresses for the embedded `radicle-node` (empty disables inbound P2P).
    pub listen: Vec<String>,
    /// Optional Radicle node alias (defaults to a sanitized form of `domain` or `"veco"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Optional path to a file containing the passphrase for `RAD_HOME/keys/radicle`.
    #[serde(
        default,
        alias = "passphrase-file",
        skip_serializing_if = "Option::is_none"
    )]
    pub passphrase_file: Option<PathBuf>,
    /// Default seed nodes (`<nid>@<host>:<port>`) for connecting and announcing published repos.
    #[serde(alias = "default-seeds")]
    pub default_seeds: Vec<String>,
    /// Allow publishing private repositories to Radicle P2P (disabled by default for security).
    #[serde(alias = "allow-private-publish")]
    pub allow_private_publish: bool,
}

/// Mirror engine settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MirrorConfig {
    /// Enable periodic mirror pulls and push-triggered sync.
    pub enabled: bool,
    /// Interval in seconds between periodic pull cycles.
    #[serde(alias = "interval-secs")]
    pub interval_secs: u64,
    /// Optional `SSH_AUTH_SOCK` path (e.g. host `ssh-tpm-agent` socket).
    #[serde(alias = "ssh-auth-sock")]
    pub ssh_auth_sock: Option<PathBuf>,
    /// Optional OpenSSH private key file path for standalone mirror auth without an SSH agent.
    #[serde(
        default,
        alias = "ssh-key-file",
        skip_serializing_if = "Option::is_none"
    )]
    pub ssh_key_file: Option<PathBuf>,
    /// Use `ssh.github.com:443` when connecting to GitHub SSH remotes.
    #[serde(alias = "github-port-443")]
    pub github_port_443: bool,
    /// Allow pushing private repositories to external mirrors when explicitly configured.
    #[serde(alias = "allow-private-push")]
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
    /// Optional `bank` binary cache / artifact store base URL for release artifact links and Git LFS.
    pub bank_url: Option<String>,
    /// Bank cache namespace used for Git LFS batch redirects (defaults to `"lfs"`).
    pub bank_lfs_cache: Option<String>,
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

    /// Validates CI and LFS cache configuration fields.
    pub fn validate(&self) -> Result<()> {
        for (field, raw_opt) in [
            ("ci.cast_url", self.cast_url.as_deref()),
            ("ci.muros_url", self.muros_url.as_deref()),
            ("ci.bank_url", self.bank_url.as_deref()),
        ] {
            if let Some(raw) = raw_opt {
                validate_service_base_url(field, raw)?;
            }
        }
        if let Some(ref cache) = self.bank_lfs_cache {
            crate::path::Segment::parse(cache).map_err(|_| {
                crate::error::VecoError::InvalidInput(format!(
                    "invalid ci.bank_lfs_cache segment: '{cache}'"
                ))
            })?;
        }
        Ok(())
    }
}

fn validate_service_base_url(field: &str, raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(crate::error::VecoError::InvalidInput(format!(
            "invalid {field}: empty or contains control characters"
        )));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| crate::error::VecoError::InvalidInput(format!("invalid {field}: {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(crate::error::VecoError::InvalidInput(format!(
            "invalid {field}: scheme must be http or https"
        )));
    }
    if parsed.host_str().is_none() {
        return Err(crate::error::VecoError::InvalidInput(format!(
            "invalid {field}: missing host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(crate::error::VecoError::InvalidInput(format!(
            "invalid {field}: embedded credentials are not allowed"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(crate::error::VecoError::InvalidInput(format!(
            "invalid {field}: query and fragment are not allowed"
        )));
    }
    Ok(())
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
            token: None,
            proxy: None,
        }
    }
}

impl Default for RadicleConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            node_enabled: true,
            rad_home: PathBuf::from("/var/lib/radicle"),
            listen: vec!["0.0.0.0:8776".to_string()],
            alias: None,
            passphrase_file: None,
            default_seeds: Vec::new(),
            allow_private_publish: false,
        }
    }
}

impl Default for MirrorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 300,
            ssh_auth_sock: None,
            ssh_key_file: None,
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
            load_server_config_file(p)?
        } else if let Ok(env_path) = std::env::var("VECO_SERVER_CONFIG")
            && !env_path.is_empty()
        {
            load_server_config_file(&PathBuf::from(env_path))?
        } else if let Ok(env_path) = std::env::var("VECO_CONFIG")
            && !env_path.is_empty()
        {
            load_server_config_file(&PathBuf::from(env_path))?
        } else {
            let default_path = PathBuf::from("/var/lib/veco/config.toml");
            if default_path.exists() {
                load_server_config_file(&default_path)?
            } else {
                Self::default()
            }
        };

        cfg.apply_env_overrides();
        cfg.auth.validate()?;
        cfg.ci.validate()?;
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
        if let Ok(v) = std::env::var("VECO_RADICLE_NODE_ENABLED") {
            self.radicle.node_enabled = matches!(v.as_str(), "1" | "true" | "yes" | "on");
        }
        if let Ok(v) = std::env::var("VECO_MIRROR_SSH_AUTH_SOCK")
            && !v.is_empty()
        {
            self.mirror.ssh_auth_sock = Some(PathBuf::from(v));
        }
        if let Ok(v) = std::env::var("VECO_MIRROR_SSH_KEY_FILE")
            && !v.is_empty()
        {
            self.mirror.ssh_key_file = Some(PathBuf::from(v));
        }
        if let Ok(v) = std::env::var("VECO_PROXY_SECRET")
            && !v.is_empty()
        {
            self.auth.proxy_secret = Some(v);
        }
        if let Ok(v) = std::env::var("VECO_EXTERNAL_LOGIN") {
            self.auth.external_login = matches!(v.as_str(), "1" | "true" | "yes" | "on");
        }
        if let Ok(v) = std::env::var("VECO_CAST_URL")
            && !v.is_empty()
        {
            self.ci.cast_url = Some(v);
        }
        if let Ok(v) = std::env::var("VECO_CAST_TOKEN")
            && !v.is_empty()
        {
            self.ci.cast_token = Some(v);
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

fn load_server_config_file(path: &Path) -> Result<VecoConfig> {
    if !path.exists() {
        return Err(crate::error::VecoError::NotFound(format!(
            "server config file not found: {}",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path)?;
    let parsed: toml::Value = toml::from_str(&text)?;
    let is_client_cfg = parsed.get("servers").is_some() || parsed.get("default_server").is_some();
    if is_client_cfg {
        return Err(crate::error::VecoError::InvalidInput(format!(
            "config file '{}' is a client CLI config, not a server config (pass --server-config)",
            path.display()
        )));
    }
    Ok(toml::from_str(&text)?)
}
