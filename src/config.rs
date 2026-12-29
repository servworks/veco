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
    /// Generic Git LFS backend settings (`[lfs]`).
    pub lfs: LfsConfig,
    /// Webhook delivery and SSRF policy settings.
    pub webhooks: WebhooksConfig,
    /// Backup and optional S3 upload settings.
    pub backup: BackupConfig,
    /// Built-in maintenance scheduler settings.
    pub maint: MaintConfig,
    /// Optional outbound notification dispatcher settings (`[notifications]`).
    pub notifications: NotificationsConfig,
    /// Optional per-repo size quota and commit-message lint settings (`[limits]`).
    pub limits: LimitsConfig,
}

/// Outbound notifications dispatcher configuration (`[notifications]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NotificationsConfig {
    /// Enable outbound notifications dispatch from the event bus.
    pub enabled: bool,
    /// Optional generic webhook URL (SSRF-guarded).
    pub webhook_url: Option<String>,
    /// Optional HMAC-SHA256 signing secret for `webhook_url`.
    pub webhook_secret: Option<String>,
    /// Optional `ntfy` server base URL (e.g. `https://ntfy.sh`).
    pub ntfy_url: Option<String>,
    /// Optional `ntfy` topic name.
    pub ntfy_topic: Option<String>,
    /// Optional Bearer token for `ntfy`.
    pub ntfy_token: Option<String>,
    /// Optional Matrix homeserver base URL.
    pub matrix_homeserver: Option<String>,
    /// Optional Matrix room ID (`!room:example.com`).
    pub matrix_room_id: Option<String>,
    /// Optional Matrix access token.
    pub matrix_token: Option<String>,
    /// Event kinds to forward (`push`, `cob`, `ci`, `*`). Empty defaults to all.
    pub events: Vec<String>,
}

/// Per-repository push quota and commit-message lint limits (`[limits]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    /// Maximum allowed repository disk size in MiB (`None` = unlimited).
    pub max_repo_mb: Option<u64>,
    /// Maximum allowed single-push object size in MiB (`None` = unlimited).
    pub max_push_mb: Option<u64>,
    /// Optional regex enforced on every pushed commit subject line.
    pub commit_message_regex: Option<String>,
}

impl NotificationsConfig {
    /// Validates configured notification sink URLs (http/https scheme and host).
    pub fn validate(&self) -> Result<()> {
        for (label, raw) in [
            ("notifications.webhook_url", self.webhook_url.as_deref()),
            ("notifications.ntfy_url", self.ntfy_url.as_deref()),
            (
                "notifications.matrix_homeserver",
                self.matrix_homeserver.as_deref(),
            ),
        ] {
            if let Some(u) = raw.map(str::trim).filter(|s| !s.is_empty()) {
                let parsed = reqwest::Url::parse(u).map_err(|e| {
                    crate::error::VecoError::InvalidInput(format!("invalid {label} '{u}': {e}"))
                })?;
                if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                    return Err(crate::error::VecoError::InvalidInput(format!(
                        "{label} must be an http:// or https:// URL with a host"
                    )));
                }
            }
        }
        Ok(())
    }
}

impl LimitsConfig {
    /// Validates `[limits]` settings, including compiling `commit_message_regex` if configured.
    pub fn validate(&self) -> Result<()> {
        if let Some(ref pat) = self.commit_message_regex
            && !pat.trim().is_empty()
        {
            regex::Regex::new(pat.trim()).map_err(|e| {
                crate::error::VecoError::InvalidInput(format!(
                    "invalid limits.commit_message_regex '{pat}': {e}"
                ))
            })?;
        }
        Ok(())
    }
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
#[derive(Debug, Clone, Serialize, Deserialize)]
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
    /// Optional PQ JWKS discovery URL (`/.well-known/servworks-pq-jwks.json`).
    #[serde(default, alias = "jwks-url")]
    pub jwks_url: Option<String>,
    /// Refresh interval in seconds for dynamic PQ JWKS polling (default `300`).
    #[serde(default = "default_jwks_refresh_secs", alias = "jwks-refresh-secs")]
    pub jwks_refresh_secs: u64,
    /// Optional upstream revocation feed URL polled periodically (`GET {url}?since=<ts>`).
    #[serde(default, alias = "revocations-url")]
    pub revocations_url: Option<String>,
    /// Optional path to Bearer token file sent when polling `revocations_url`.
    #[serde(default, alias = "revocations-bearer-token-file")]
    pub revocations_bearer_token_file: Option<PathBuf>,
    /// Optional path to shared HMAC-SHA256 secret file verifying `X-Oath-Signature-256` on `POST /api/v1/internal/revocations`.
    #[serde(default, alias = "revocation-webhook-secret-file")]
    pub revocation_webhook_secret_file: Option<PathBuf>,
    /// Optional expected `iss` claim (exact match when set).
    pub issuer: Option<String>,
    /// Optional expected `aud` claim (must appear in string or array `aud` when set).
    pub audience: Option<String>,
    /// Require every verified JWT `jti` to exist in `<state_dir>/jwt_tokens.json` (default false).
    #[serde(alias = "require-registered-jti")]
    pub require_registered_jti: bool,
}

fn default_jwks_refresh_secs() -> u64 {
    300
}

impl Default for TokenAuthConfig {
    fn default() -> Self {
        Self {
            hs512_secret_file: None,
            mldsa65_secret_file: None,
            mldsa65_pubkey_file: None,
            hs256_secret_file: None,
            jwks_url: None,
            jwks_refresh_secs: default_jwks_refresh_secs(),
            revocations_url: None,
            revocations_bearer_token_file: None,
            revocation_webhook_secret_file: None,
            issuer: None,
            audience: None,
            require_registered_jti: false,
        }
    }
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
        if let Some(ref token) = self.token {
            for (field, raw_opt) in [
                ("auth.token.jwks_url", token.jwks_url.as_deref()),
                (
                    "auth.token.revocations_url",
                    token.revocations_url.as_deref(),
                ),
            ] {
                if let Some(raw) = raw_opt
                    && !raw.trim().is_empty()
                {
                    validate_service_base_url(field, raw)?;
                }
            }
        }
        Ok(())
    }
}

/// Default seeding policy for unknown repositories on the embedded Radicle node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadicleSeedingPolicy {
    /// Block unknown repositories unless explicitly seeded or locally published.
    #[default]
    Block,
    /// Automatically seed public repositories discovered on the Radicle network.
    Allow,
}

/// Seeding scope applied when seeding repositories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadicleSeedingScope {
    /// Seed only delegate and followed peer namespaces.
    #[default]
    Followed,
    /// Seed all peer namespaces for the repository.
    All,
}

/// Gossip message relay policy for the embedded Radicle node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadicleRelayMode {
    /// Relay gossip automatically when `external_addresses` is non-empty.
    #[default]
    Auto,
    /// Always relay gossip messages.
    Always,
    /// Never relay gossip messages.
    Never,
}

/// Peer discovery strategy for the embedded Radicle node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadiclePeerMode {
    /// Dynamically discover and connect to peers across the network.
    #[default]
    Dynamic,
    /// Connect only to explicitly configured `default_seeds`.
    Static,
}

/// Transport routing mode for overlay networks (Tor `.onion` and I2P `.b32.i2p`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadicleAddressMode {
    /// Drop connections targeting this overlay network.
    #[default]
    Drop,
    /// Forward to the global proxy or OS resolver.
    Forward,
    /// Route through a dedicated SOCKS5 proxy at `address`.
    Proxy,
}

/// Overlay proxy configuration for Tor onion or I2P addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RadicleProxyConfig {
    /// Routing mode (`drop`, `forward`, or `proxy`).
    pub mode: RadicleAddressMode,
    /// SOCKS5 proxy socket address (e.g. `127.0.0.1:9050`), required when `mode = "proxy"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// Resource and rate limits for the embedded `radicle-node`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RadicleLimitsConfig {
    /// Maximum Git pack size accepted per fetch in MiB (upstream default: 500).
    #[serde(
        default,
        alias = "fetch-pack-receive-mb",
        skip_serializing_if = "Option::is_none"
    )]
    pub fetch_pack_receive_mb: Option<u64>,
    /// Per-stream fetch inactivity timeout in seconds (raise to 90+ for Tor/I2P).
    #[serde(
        default,
        alias = "fetch-timeout-secs",
        skip_serializing_if = "Option::is_none"
    )]
    pub fetch_timeout_secs: Option<u64>,
    /// Maximum concurrent fetches per peer connection.
    #[serde(
        default,
        alias = "fetch-concurrency",
        skip_serializing_if = "Option::is_none"
    )]
    pub fetch_concurrency: Option<usize>,
    /// Maximum inbound peer connections.
    #[serde(
        default,
        alias = "max-inbound",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_inbound: Option<usize>,
    /// Maximum outbound peer connections.
    #[serde(
        default,
        alias = "max-outbound",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_outbound: Option<usize>,
    /// Maximum routing table entries before pruning.
    #[serde(
        default,
        alias = "routing-max-size",
        skip_serializing_if = "Option::is_none"
    )]
    pub routing_max_size: Option<usize>,
    /// Maximum gossip entry age in seconds before pruning.
    #[serde(
        default,
        alias = "gossip-max-age-secs",
        skip_serializing_if = "Option::is_none"
    )]
    pub gossip_max_age_secs: Option<u64>,
    /// Maximum open file descriptors for `radicle-node`.
    #[serde(
        default,
        alias = "max-open-files",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_open_files: Option<usize>,
    /// Maximum routing table entry age in seconds before pruning.
    #[serde(
        default,
        alias = "routing-max-age-secs",
        skip_serializing_if = "Option::is_none"
    )]
    pub routing_max_age_secs: Option<u64>,
    /// Inbound peer rate limiter fill rate (tokens/sec).
    #[serde(
        default,
        alias = "rate-inbound-fill",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate_inbound_fill: Option<f64>,
    /// Inbound peer rate limiter burst capacity.
    #[serde(
        default,
        alias = "rate-inbound-cap",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate_inbound_cap: Option<usize>,
    /// Outbound peer rate limiter fill rate (tokens/sec).
    #[serde(
        default,
        alias = "rate-outbound-fill",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate_outbound_fill: Option<f64>,
    /// Outbound peer rate limiter burst capacity.
    #[serde(
        default,
        alias = "rate-outbound-cap",
        skip_serializing_if = "Option::is_none"
    )]
    pub rate_outbound_cap: Option<usize>,
}

/// Public HTTP seed (`radicle-httpd`-compatible) and explorer display configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RadicleWebConfig {
    /// Enable the `radicle-httpd`-compatible seed API and read-only RID Smart HTTP endpoints.
    pub enabled: bool,
    /// Allow unauthenticated read-only access to public repositories in `RAD_HOME/storage`.
    #[serde(alias = "public-read")]
    pub public_read: bool,
    /// Curated RIDs highlighted under `?show=pinned`.
    #[serde(default, alias = "pinned-repos")]
    pub pinned_repos: Vec<String>,
    /// Optional human-readable seed node description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional banner image URL for Radicle web explorers.
    #[serde(default, alias = "banner-url", skip_serializing_if = "Option::is_none")]
    pub banner_url: Option<String>,
    /// Optional avatar image URL for Radicle web explorers.
    #[serde(default, alias = "avatar-url", skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    /// Allowed CORS origins on public read-only `radicle-httpd` endpoints (defaults to `["*"]`).
    #[serde(default = "default_radicle_cors", alias = "cors-allow-origins")]
    pub cors_allow_origins: Vec<String>,
}

fn default_radicle_cors() -> Vec<String> {
    vec!["*".to_string()]
}

impl Default for RadicleWebConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            public_read: true,
            pinned_repos: Vec::new(),
            description: None,
            banner_url: None,
            avatar_url: None,
            cors_allow_origins: default_radicle_cors(),
        }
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
    /// Default seeding policy (`block` or `allow`).
    #[serde(default, alias = "seeding-policy")]
    pub seeding_policy: RadicleSeedingPolicy,
    /// Default seeding scope (`followed` or `all`) applied when `seeding_policy = "allow"`.
    #[serde(default, alias = "seeding-scope")]
    pub seeding_scope: RadicleSeedingScope,
    /// Publicly advertised P2P addresses (`host:8776`, `ip:8776`, `*.onion:8776`, `*.b32.i2p:8776`).
    #[serde(default, alias = "external-addresses")]
    pub external_addresses: Vec<String>,
    /// Optional global SOCKS5 proxy address (`host:port`) for outbound P2P connections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Tor `.onion` address routing configuration.
    #[serde(default)]
    pub onion: RadicleProxyConfig,
    /// I2P `.b32.i2p` address routing configuration.
    #[serde(default)]
    pub i2p: RadicleProxyConfig,
    /// Gossip relay mode (`auto`, `always`, or `never`).
    #[serde(default)]
    pub relay: RadicleRelayMode,
    /// Peer discovery mode (`dynamic` or `static`).
    #[serde(default)]
    pub peers: RadiclePeerMode,
    /// Optional worker thread count for `radicle-node`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<usize>,
    /// Resource and fetch limits for the embedded `radicle-node`.
    #[serde(default)]
    pub limits: RadicleLimitsConfig,
    /// Optional soft disk cap in MiB for `RAD_HOME/storage` enforced before seeding new external repos.
    #[serde(
        default,
        alias = "max-storage-mb",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_storage_mb: Option<u64>,
    /// Declarative list of external Radicle RIDs to seed on startup (`rad:z...` or `rad:z...:all|followed`).
    #[serde(default, alias = "seed-repos")]
    pub seed_repos: Vec<String>,
    /// Declarative list of peer Node IDs to follow on startup (`z6Mk...` or `z6Mk...:alias`).
    #[serde(default, alias = "follow-nodes")]
    pub follow_nodes: Vec<String>,
    /// Optional Radicle user-agent advertised to peers (e.g. `/veco:0.6.0/`).
    #[serde(default, alias = "user-agent", skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    /// Public HTTP seed (`radicle-httpd`-compatible) and explorer display settings.
    #[serde(default)]
    pub web: RadicleWebConfig,
}

impl RadicleConfig {
    /// Validates Radicle transport addresses, proxy settings, limits, and declarative seed/follow entries.
    pub fn validate(&self) -> Result<()> {
        for raw in &self.listen {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            trimmed.parse::<std::net::SocketAddr>().map_err(|e| {
                crate::error::VecoError::InvalidInput(format!(
                    "invalid radicle.listen address '{trimmed}': {e}"
                ))
            })?;
        }
        for raw in &self.external_addresses {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            trimmed.parse::<radicle::node::Address>().map_err(|e| {
                crate::error::VecoError::InvalidInput(format!(
                    "invalid radicle.external_addresses entry '{trimmed}': {e}"
                ))
            })?;
        }
        if let Some(ref raw) = self.proxy
            && !raw.trim().is_empty()
        {
            raw.trim().parse::<std::net::SocketAddr>().map_err(|e| {
                crate::error::VecoError::InvalidInput(format!(
                    "invalid radicle.proxy address '{}': {e}",
                    raw.trim()
                ))
            })?;
        }
        for (label, cfg) in [("radicle.onion", &self.onion), ("radicle.i2p", &self.i2p)] {
            if cfg.mode == RadicleAddressMode::Proxy {
                let addr = cfg
                    .address
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        crate::error::VecoError::InvalidInput(format!(
                            "{label}.address is required when mode = \"proxy\""
                        ))
                    })?;
                addr.parse::<std::net::SocketAddr>().map_err(|e| {
                    crate::error::VecoError::InvalidInput(format!(
                        "invalid {label}.address '{addr}': {e}"
                    ))
                })?;
            }
        }
        if let Some(0) = self.workers {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.workers must be >= 1".into(),
            ));
        }
        if let Some(0) = self.limits.fetch_pack_receive_mb {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.fetch_pack_receive_mb must be >= 1".into(),
            ));
        }
        if let Some(0) = self.limits.fetch_timeout_secs {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.fetch_timeout_secs must be >= 1".into(),
            ));
        }
        if let Some(0) = self.limits.fetch_concurrency {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.fetch_concurrency must be >= 1".into(),
            ));
        }
        if let Some(0) = self.limits.max_inbound {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.max_inbound must be >= 1".into(),
            ));
        }
        if let Some(0) = self.limits.max_outbound {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.max_outbound must be >= 1".into(),
            ));
        }
        if let Some(0) = self.limits.routing_max_size {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.routing_max_size must be >= 1".into(),
            ));
        }
        if let Some(0) = self.limits.gossip_max_age_secs {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.gossip_max_age_secs must be >= 1".into(),
            ));
        }
        if let Some(0) = self.limits.max_open_files {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.max_open_files must be >= 1".into(),
            ));
        }
        if let Some(0) = self.limits.routing_max_age_secs {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.routing_max_age_secs must be >= 1".into(),
            ));
        }
        if let Some(fill) = self.limits.rate_inbound_fill
            && (!fill.is_finite() || fill <= 0.0)
        {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.rate_inbound_fill must be a finite positive number".into(),
            ));
        }
        if let Some(0) = self.limits.rate_inbound_cap {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.rate_inbound_cap must be >= 1".into(),
            ));
        }
        if let Some(fill) = self.limits.rate_outbound_fill
            && (!fill.is_finite() || fill <= 0.0)
        {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.rate_outbound_fill must be a finite positive number".into(),
            ));
        }
        if let Some(0) = self.limits.rate_outbound_cap {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.limits.rate_outbound_cap must be >= 1".into(),
            ));
        }
        if let Some(ref ua) = self.user_agent
            && !ua.trim().is_empty()
        {
            ua.trim().parse::<radicle::node::UserAgent>().map_err(|e| {
                crate::error::VecoError::InvalidInput(format!(
                    "invalid radicle.user_agent '{}': {e}",
                    ua.trim()
                ))
            })?;
        }
        if let Some(0) = self.max_storage_mb {
            return Err(crate::error::VecoError::InvalidInput(
                "radicle.max_storage_mb must be >= 1".into(),
            ));
        }
        for raw in &self.seed_repos {
            if !raw.trim().is_empty() {
                crate::radicle::node::parse_seed_repo_spec(raw, self.seeding_scope.into())?;
            }
        }
        for raw in &self.follow_nodes {
            if !raw.trim().is_empty() {
                crate::radicle::node::parse_follow_node_spec(raw)?;
            }
        }
        Ok(())
    }
}

impl From<RadicleSeedingScope> for radicle::node::policy::Scope {
    fn from(scope: RadicleSeedingScope) -> Self {
        match scope {
            RadicleSeedingScope::Followed => Self::Followed,
            RadicleSeedingScope::All => Self::All,
        }
    }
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
    #[serde(alias = "cast-url")]
    pub cast_url: Option<String>,
    /// Optional bearer token sent to `cast`.
    #[serde(alias = "cast-token")]
    pub cast_token: Option<String>,
    /// Optional path to a file containing the bearer token sent to `cast` (resolved via `$CREDENTIALS_DIRECTORY`).
    #[serde(alias = "cast-token-file", alias = "token_file", alias = "token-file")]
    pub cast_token_file: Option<PathBuf>,
    /// Direct CI trigger request format (`"cast_v1"` default, `"gitea_webhook"`, or `"legacy"`).
    #[serde(alias = "trigger-format")]
    pub trigger_format: Option<String>,
    /// Legacy alias for `cast_url` (`muros`).
    #[serde(alias = "muros-url")]
    pub muros_url: Option<String>,
    /// Legacy alias for `cast_token` (`muros`).
    #[serde(alias = "muros-token")]
    pub muros_token: Option<String>,
    /// Optional `bank` binary cache / artifact store base URL for release artifact links and Git LFS.
    #[serde(alias = "bank-url")]
    pub bank_url: Option<String>,
    /// Bank cache namespace used for Git LFS batch redirects (defaults to `"lfs"`).
    #[serde(alias = "bank-lfs-cache")]
    pub bank_lfs_cache: Option<String>,
    /// Optional path to a file containing the bearer/subject token for proxying Git LFS batch requests.
    #[serde(
        alias = "bank-token-file",
        alias = "lfs_token_file",
        alias = "lfs-token-file"
    )]
    pub bank_token_file: Option<PathBuf>,
    /// Optional RFC 8693 token-exchange URL used to mint short-lived bearer tokens for Git LFS proxying.
    #[serde(
        alias = "bank-token-exchange-url",
        alias = "lfs_token_exchange_url",
        alias = "lfs-token-exchange-url"
    )]
    pub bank_token_exchange_url: Option<String>,
    /// Optional target audience requested during Git LFS RFC 8693 token exchange (defaults to `"bank"`).
    #[serde(
        alias = "bank-token-audience",
        alias = "lfs_token_audience",
        alias = "lfs-token-audience"
    )]
    pub bank_token_audience: Option<String>,
}

impl CiConfig {
    /// Returns the configured build server base URL (`cast_url` preferred, falling back to `muros_url`).
    pub fn effective_url(&self) -> Option<&str> {
        self.cast_url.as_deref().or(self.muros_url.as_deref())
    }

    /// Returns the configured inline build server bearer token (`cast_token` preferred, falling back to `muros_token`).
    pub fn effective_token(&self) -> Option<&str> {
        self.cast_token.as_deref().or(self.muros_token.as_deref())
    }

    /// Resolves the build server bearer token from `cast_token_file` (honoring `$CREDENTIALS_DIRECTORY`) or inline `cast_token`/`muros_token`.
    pub fn load_effective_token(&self) -> Result<Option<String>> {
        if let Some(ref path) = self.cast_token_file {
            let secret = oath::config::load_secret_file(path, "ci.cast_token_file")
                .map_err(|e| crate::error::VecoError::InvalidInput(e.to_string()))?;
            return Ok(Some(secret.to_string()));
        }
        Ok(self
            .effective_token()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned))
    }

    /// Loads an optional static Git LFS bearer/subject token from `bank_token_file` (honoring `$CREDENTIALS_DIRECTORY`).
    pub fn load_bank_token(&self) -> Result<Option<String>> {
        if let Some(ref path) = self.bank_token_file {
            let secret = oath::config::load_secret_file(path, "ci.bank_token_file")
                .map_err(|e| crate::error::VecoError::InvalidInput(e.to_string()))?;
            return Ok(Some(secret.to_string()));
        }
        Ok(None)
    }

    /// Returns whether Git LFS batch requests should be proxied with an upstream bearer token rather than redirected.
    pub fn lfs_proxy_enabled(&self) -> bool {
        self.bank_token_file.is_some()
            || self
                .bank_token_exchange_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
    }

    /// Validates CI and LFS cache configuration fields.
    pub fn validate(&self) -> Result<()> {
        for (field, raw_opt) in [
            ("ci.cast_url", self.cast_url.as_deref()),
            ("ci.muros_url", self.muros_url.as_deref()),
            ("ci.bank_url", self.bank_url.as_deref()),
            (
                "ci.bank_token_exchange_url",
                self.bank_token_exchange_url.as_deref(),
            ),
        ] {
            if let Some(raw) = raw_opt {
                validate_service_base_url(field, raw)?;
            }
        }
        if let Some(ref fmt) = self.trigger_format {
            let norm = fmt.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "gitea_webhook" | "cast_v1" | "legacy") {
                return Err(crate::error::VecoError::InvalidInput(format!(
                    "invalid ci.trigger_format '{fmt}' (expected gitea_webhook, cast_v1, or legacy)"
                )));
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

/// Generic Git LFS backend configuration (`[lfs]`), taking precedence over legacy `ci.bank_*` fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LfsConfig {
    /// Upstream Git LFS server base URL (e.g. `https://lfs.example.com`).
    pub endpoint: Option<String>,
    /// Optional cache namespace segment (defaults to `"lfs"`).
    pub cache: Option<String>,
    /// Optional path to bearer/subject token file for proxying Git LFS batch requests (resolved via `$CREDENTIALS_DIRECTORY`).
    #[serde(alias = "token-file")]
    pub token_file: Option<PathBuf>,
    /// Optional RFC 8693 token-exchange URL for minting short-lived LFS bearer tokens.
    #[serde(alias = "token-exchange-url")]
    pub token_exchange_url: Option<String>,
    /// Optional target audience requested during Git LFS RFC 8693 token exchange (defaults to `"bank"`).
    #[serde(alias = "token-audience")]
    pub token_audience: Option<String>,
}

impl LfsConfig {
    /// Validates generic `[lfs]` endpoint, cache segment, and token-exchange URL.
    pub fn validate(&self) -> Result<()> {
        for (field, raw_opt) in [
            ("lfs.endpoint", self.endpoint.as_deref()),
            ("lfs.token_exchange_url", self.token_exchange_url.as_deref()),
        ] {
            if let Some(raw) = raw_opt
                && !raw.trim().is_empty()
            {
                validate_service_base_url(field, raw)?;
            }
        }
        if let Some(ref cache) = self.cache
            && !cache.is_empty()
        {
            crate::path::Segment::parse(cache).map_err(|_| {
                crate::error::VecoError::InvalidInput(format!(
                    "invalid lfs.cache segment: '{cache}'"
                ))
            })?;
        }
        Ok(())
    }
}

/// Webhook delivery and SSRF allowlist configuration (`[webhooks]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhooksConfig {
    /// Explicit IP addresses or CIDR ranges permitted as webhook targets despite the default SSRF private-IP blocklist.
    #[serde(alias = "allowed-cidrs")]
    pub allowed_cidrs: Vec<String>,
}

impl WebhooksConfig {
    /// Validates every entry in `allowed_cidrs` as a valid IP address or CIDR range.
    pub fn validate(&self) -> Result<()> {
        for entry in &self.allowed_cidrs {
            if oath::config::parse_ip_or_cidr(entry).is_err() {
                return Err(crate::error::VecoError::InvalidInput(format!(
                    "invalid [webhooks] allowed_cidrs entry: '{entry}'"
                )));
            }
        }
        Ok(())
    }
}

/// Backup configuration (`[backup]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupConfig {
    /// Optional generic S3-compatible object storage target (`[backup.s3]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3: Option<S3BackupConfig>,
}

impl BackupConfig {
    /// Validates optional S3 backup settings.
    pub fn validate(&self) -> Result<()> {
        if let Some(ref s3) = self.s3 {
            s3.validate()?;
        }
        Ok(())
    }
}

/// Generic S3-compatible upload destination (`[backup.s3]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct S3BackupConfig {
    /// S3 API endpoint base URL (e.g. `https://s3.example.com`).
    pub endpoint: String,
    /// Target bucket name.
    pub bucket: String,
    /// Optional key prefix within the bucket (e.g. `veco-backups`).
    pub prefix: String,
    /// SigV4 signing region (defaults to `"us-east-1"`).
    pub region: String,
    /// Use path-style URLs (`{endpoint}/{bucket}/{key}`, defaults to `true`).
    #[serde(alias = "force-path-style")]
    pub force_path_style: bool,
    /// Optional file containing the S3 access key ID (resolved via `$CREDENTIALS_DIRECTORY`).
    #[serde(alias = "access-key-file")]
    pub access_key_file: Option<PathBuf>,
    /// Optional file containing the S3 secret access key (resolved via `$CREDENTIALS_DIRECTORY`).
    #[serde(alias = "secret-key-file")]
    pub secret_key_file: Option<PathBuf>,
    /// Optional ephemeral S3 credential exchange URL (`POST {credentials_url}`).
    #[serde(alias = "credentials-url")]
    pub credentials_url: Option<String>,
    /// Optional file containing the Bearer token sent to `credentials_url` (resolved via `$CREDENTIALS_DIRECTORY`).
    #[serde(alias = "token-file")]
    pub token_file: Option<PathBuf>,
    /// Optional 32-byte AES-256-GCM key file for client-side backup encryption.
    #[serde(alias = "encryption-key-file")]
    pub encryption_key_file: Option<PathBuf>,
    /// Optional maximum number of backups to retain under the prefix.
    #[serde(alias = "retention-count")]
    pub retention_count: Option<usize>,
}

impl Default for S3BackupConfig {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            bucket: String::new(),
            prefix: String::new(),
            region: "us-east-1".to_string(),
            force_path_style: true,
            access_key_file: None,
            secret_key_file: None,
            credentials_url: None,
            token_file: None,
            encryption_key_file: None,
            retention_count: None,
        }
    }
}

impl S3BackupConfig {
    /// Converts into `oath::s3::S3Config`.
    pub fn to_oath_config(&self) -> oath::s3::S3Config {
        oath::s3::S3Config {
            endpoint: self.endpoint.clone(),
            bucket: self.bucket.clone(),
            prefix: self.prefix.clone(),
            region: self.region.clone(),
            force_path_style: self.force_path_style,
            access_key_file: self.access_key_file.clone(),
            secret_key_file: self.secret_key_file.clone(),
            credentials_url: self.credentials_url.clone(),
            token_file: self.token_file.clone(),
            encryption_key_file: self.encryption_key_file.clone(),
            retention_count: self.retention_count,
        }
    }

    /// Validates endpoint, bucket, and credentials configuration.
    pub fn validate(&self) -> Result<()> {
        if self.endpoint.trim().is_empty() && self.bucket.trim().is_empty() {
            return Ok(());
        }
        self.to_oath_config()
            .validate()
            .map_err(|e| crate::error::VecoError::InvalidInput(e.to_string()))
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
    /// Optional hours between scheduled verified S3 backup uploads.
    pub backup_interval_hours: Option<u64>,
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
            lfs: LfsConfig::default(),
            webhooks: WebhooksConfig::default(),
            backup: BackupConfig::default(),
            maint: MaintConfig::default(),
            notifications: NotificationsConfig::default(),
            limits: LimitsConfig::default(),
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
            seeding_policy: RadicleSeedingPolicy::Block,
            seeding_scope: RadicleSeedingScope::Followed,
            external_addresses: Vec::new(),
            proxy: None,
            onion: RadicleProxyConfig::default(),
            i2p: RadicleProxyConfig::default(),
            relay: RadicleRelayMode::Auto,
            peers: RadiclePeerMode::Dynamic,
            workers: None,
            limits: RadicleLimitsConfig::default(),
            max_storage_mb: None,
            seed_repos: Vec::new(),
            follow_nodes: Vec::new(),
            user_agent: None,
            web: RadicleWebConfig::default(),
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
            backup_interval_hours: None,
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
        cfg.radicle.validate()?;
        cfg.ci.validate()?;
        cfg.lfs.validate()?;
        cfg.webhooks.validate()?;
        cfg.backup.validate()?;
        cfg.notifications.validate()?;
        cfg.limits.validate()?;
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
            self.radicle.node_enabled = matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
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

    /// Returns the effective Git LFS backend base URL (`lfs.endpoint` preferred, falling back to `ci.bank_url`).
    pub fn effective_lfs_endpoint(&self) -> Option<&str> {
        self.lfs
            .endpoint
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.ci.bank_url.as_deref().filter(|s| !s.trim().is_empty()))
    }

    /// Returns the effective Git LFS cache namespace (`lfs.cache` preferred, falling back to `ci.bank_lfs_cache` or `"lfs"`).
    pub fn effective_lfs_cache(&self) -> &str {
        self.lfs
            .cache
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| self.ci.bank_lfs_cache.as_deref().filter(|s| !s.is_empty()))
            .unwrap_or("lfs")
    }

    /// Returns the effective Git LFS token file path (`lfs.token_file` preferred, falling back to `ci.bank_token_file`).
    pub fn effective_lfs_token_file(&self) -> Option<&Path> {
        self.lfs
            .token_file
            .as_deref()
            .or(self.ci.bank_token_file.as_deref())
    }

    /// Returns the effective Git LFS RFC 8693 token-exchange URL (`lfs.token_exchange_url` preferred, falling back to `ci.bank_token_exchange_url`).
    pub fn effective_lfs_token_exchange_url(&self) -> Option<&str> {
        self.lfs
            .token_exchange_url
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                self.ci
                    .bank_token_exchange_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
            })
    }

    /// Returns the effective Git LFS token-exchange audience (`lfs.token_audience` preferred, falling back to `ci.bank_token_audience` or `"bank"`).
    pub fn effective_lfs_token_audience(&self) -> &str {
        self.lfs
            .token_audience
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.ci
                    .bank_token_audience
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("bank")
    }

    /// Returns whether Git LFS batch requests should be proxied with an upstream bearer token rather than redirected.
    pub fn lfs_proxy_enabled(&self) -> bool {
        self.effective_lfs_token_file().is_some()
            || self.effective_lfs_token_exchange_url().is_some()
    }

    /// Loads an optional static Git LFS bearer/subject token honoring `$CREDENTIALS_DIRECTORY`.
    pub fn load_lfs_token(&self) -> Result<Option<String>> {
        if let Some(path) = self.effective_lfs_token_file() {
            let secret = oath::config::load_secret_file(path, "lfs.token_file")
                .map_err(|e| crate::error::VecoError::InvalidInput(e.to_string()))?;
            return Ok(Some(secret.to_string()));
        }
        Ok(None)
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
