//! Embedded Radicle profile management and in-process `radicle-node` runtime supervisor.

use std::any::Any;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::mpsc;
use std::thread;

use radicle::Profile;
use radicle::crypto::ssh::{Keystore, Passphrase};
use radicle::crypto::{Seed, SigningKey};
use radicle::git;
use radicle::identity::RepoId;
use radicle::node::config::{
    AddressConfig, ConnectAddress, DefaultSeedingPolicy, FetchPackSizeLimit, FetchTimeout,
    LimitConnectionsInbound, LimitConnectionsOutbound, LimitFetchConcurrency, LimitGossipMaxAge,
    LimitMaxOpenFiles, LimitRateInbound, LimitRateOutbound, LimitRoutingMaxAge,
    LimitRoutingMaxSize, Network, PeerConfig, RateLimit, Relay, Scope as ConfigScope, Workers,
};
use radicle::node::policy::Scope as PolicyScope;
use radicle::node::{Address, Alias, Handle as _, NodeId, PeerAddr, UserAgent};
use radicle::profile::{Config as ProfileConfig, Home};
use radicle::storage::git::Storage;
use radicle_node::runtime::Runtime;
use radicle_node::runtime::handle::Handle as NodeHandle;
use rand::RngCore;

use crate::config::{
    RadicleAddressMode, RadiclePeerMode, RadicleProxyConfig, RadicleRelayMode,
    RadicleSeedingPolicy, VecoConfig,
};
use crate::error::{Result, VecoError};

/// Running in-process `radicle-node` daemon owned by `veco serve`.
pub struct EmbeddedRadicleNode {
    id: NodeId,
    socket: PathBuf,
    local_addrs: Vec<SocketAddr>,
    handle: NodeHandle,
    thread: Option<thread::JoinHandle<()>>,
    _signal_tx: Option<Box<dyn Any + Send>>,
}

impl EmbeddedRadicleNode {
    /// Initializes `RAD_HOME` if needed and starts the embedded `radicle-node` runtime.
    pub fn start(cfg: &VecoConfig) -> Result<Self> {
        Self::start_with_network(cfg, Network::Main)
    }

    /// Starts the embedded `radicle-node` on the isolated test network (no public bootstrap nodes).
    pub fn start_isolated(cfg: &VecoConfig) -> Result<Self> {
        Self::start_with_network(cfg, Network::Test)
    }

    fn start_with_network(cfg: &VecoConfig, network: Network) -> Result<Self> {
        if !cfg.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".into(),
            ));
        }
        cfg.radicle.validate()?;
        let profile = ensure_profile(cfg)?;
        let signing_key = load_signing_key(cfg, &profile)?;

        let mut node_cfg = profile.config.node.clone();
        node_cfg.alias = resolve_alias(cfg);
        node_cfg.network = network;
        node_cfg.seeding_policy = match cfg.radicle.seeding_policy {
            RadicleSeedingPolicy::Block => DefaultSeedingPolicy::Block,
            RadicleSeedingPolicy::Allow => DefaultSeedingPolicy::Allow {
                scope: ConfigScope::explicit(cfg.radicle.seeding_scope.into()),
            },
        };
        node_cfg.relay = match cfg.radicle.relay {
            RadicleRelayMode::Auto => Relay::Auto,
            RadicleRelayMode::Always => Relay::Always,
            RadicleRelayMode::Never => Relay::Never,
        };
        node_cfg.peers = match cfg.radicle.peers {
            RadiclePeerMode::Dynamic => PeerConfig::Dynamic,
            RadiclePeerMode::Static => PeerConfig::Static,
        };
        if let Some(workers) = cfg.radicle.workers {
            node_cfg.workers = Workers::from(workers);
        }
        if let Some(ref ua) = cfg.radicle.user_agent
            && !ua.trim().is_empty()
            && let Ok(parsed) = UserAgent::from_str(ua.trim())
        {
            node_cfg.user_agent = Some(parsed);
        }
        node_cfg.external_addresses.clear();
        for raw in &cfg.radicle.external_addresses {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let addr = Address::from_str(trimmed).map_err(|e| {
                VecoError::InvalidInput(format!(
                    "invalid radicle external address '{trimmed}': {e}"
                ))
            })?;
            node_cfg.external_addresses.push(addr);
        }
        node_cfg.proxy = match cfg.radicle.proxy.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(raw.parse::<SocketAddr>().map_err(|e| {
                VecoError::InvalidInput(format!("invalid radicle proxy '{raw}': {e}"))
            })?),
            _ => None,
        };
        node_cfg.onion = to_address_config("radicle.onion", &cfg.radicle.onion)?;
        node_cfg.i2p = to_address_config("radicle.i2p", &cfg.radicle.i2p)?;

        apply_limits(&mut node_cfg.limits, &cfg.radicle.limits)?;

        node_cfg.connect.clear();
        for raw in &cfg.radicle.default_seeds {
            match PeerAddr::<NodeId, Address>::from_str(raw.trim()) {
                Ok(addr) => {
                    node_cfg.connect.insert(ConnectAddress::from(addr));
                }
                Err(err) => {
                    tracing::warn!(seed = %raw, error = %err, "ignoring invalid radicle seed address");
                }
            }
        }

        // Persist effective node config so external `rad` commands and `Profile::policies()` stay in sync.
        let mut persisted_cfg = profile.config.clone();
        persisted_cfg.node = node_cfg.clone();
        if let Err(err) = persisted_cfg.write(&profile.home.config()) {
            tracing::warn!(error = %err, "failed to persist effective radicle config.json");
        }

        let mut listen_addrs = Vec::new();
        for raw in &cfg.radicle.listen {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let addr: SocketAddr = trimmed.parse().map_err(|e| {
                VecoError::InvalidInput(format!("invalid radicle listen address '{trimmed}': {e}"))
            })?;
            listen_addrs.push(addr);
        }

        let socket = profile.home.node().join("control.sock");
        cleanup_stale_control_socket(&socket);

        let (signal_tx, signal_rx) = mpsc::channel();
        let runtime = Runtime::init(
            profile.home.clone(),
            node_cfg,
            socket.clone(),
            listen_addrs,
            signal_rx,
            signing_key,
        )
        .map_err(|e| {
            VecoError::Radicle(format!("failed to initialize embedded radicle-node: {e}"))
        })?;

        let id = runtime.id;
        let local_addrs = runtime.local_addrs.clone();
        let mut handle = runtime.handle.clone();

        let thread = thread::Builder::new()
            .name("veco-radicle-node".to_string())
            .spawn(move || {
                if let Err(err) = runtime.run() {
                    tracing::error!(error = %err, "embedded radicle-node exited with error");
                }
            })
            .map_err(|e| VecoError::Radicle(format!("failed to spawn radicle-node thread: {e}")))?;

        apply_declarative_policies(cfg, &mut handle);

        tracing::info!(
            nid = %id,
            socket = %socket.display(),
            addrs = ?local_addrs,
            seeding_policy = ?cfg.radicle.seeding_policy,
            "embedded radicle-node started"
        );

        Ok(Self {
            id,
            socket,
            local_addrs,
            handle,
            thread: Some(thread),
            _signal_tx: Some(Box::new(signal_tx)),
        })
    }

    /// Returns the local Ed25519 Radicle `NodeId`.
    pub fn nid(&self) -> NodeId {
        self.id
    }

    /// Returns the path to the node's Unix control socket (`RAD_HOME/node/control.sock`).
    pub fn socket_path(&self) -> &PathBuf {
        &self.socket
    }

    /// Returns the TCP P2P addresses the embedded node is listening on.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Returns a cloned in-process control handle for the running node.
    pub fn handle(&self) -> NodeHandle {
        self.handle.clone()
    }

    /// Gracefully shuts down the embedded `radicle-node` runtime and joins its thread.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if let Err(err) = self.handle.clone().shutdown() {
            tracing::debug!(error = %err, "embedded radicle-node shutdown handle notice");
        }
        self._signal_tx.take();
        if let Some(join) = self.thread.take()
            && let Err(err) = join.join()
        {
            tracing::warn!(
                ?err,
                "embedded radicle-node thread panicked during shutdown"
            );
        }
    }
}

impl Drop for EmbeddedRadicleNode {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Ensures a valid Radicle profile, Ed25519 keystore, and storage exist under `cfg.radicle.rad_home`.
pub fn ensure_profile(cfg: &VecoConfig) -> Result<Profile> {
    let home = Home::new(&cfg.radicle.rad_home)
        .map_err(|e| VecoError::Radicle(format!("failed to open RAD_HOME: {e}")))?;
    let keystore = Keystore::new(&home.keys());
    let passphrase = load_passphrase(cfg)?;

    let public_key = match keystore
        .public_key()
        .map_err(|e| VecoError::Radicle(format!("failed to inspect radicle keystore: {e}")))?
    {
        Some(pk) => pk,
        None => {
            let mut seed_bytes = [0u8; 32];
            rand::rng().fill_bytes(&mut seed_bytes);
            let alias = resolve_alias(cfg);
            let profile =
                Profile::init(home, alias, passphrase, Seed::new(seed_bytes)).map_err(|e| {
                    VecoError::Radicle(format!("failed to initialize radicle profile: {e}"))
                })?;
            return Ok(profile);
        }
    };

    let config_path = home.config();
    let config = if config_path.exists() {
        ProfileConfig::load(&config_path)
            .map_err(|e| VecoError::Radicle(format!("failed to load radicle config.json: {e}")))?
    } else {
        ProfileConfig::init(resolve_alias(cfg), &config_path).map_err(|e| {
            VecoError::Radicle(format!("failed to initialize radicle config.json: {e}"))
        })?
    };

    let storage = Storage::open(
        home.storage(),
        git::UserInfo {
            alias: config.alias().clone(),
            key: public_key,
        },
    )
    .map_err(|e| VecoError::Radicle(format!("failed to open radicle storage: {e}")))?;

    Ok(Profile {
        home,
        storage,
        keystore,
        public_key,
        config,
    })
}

/// Loads the local node's Ed25519 signing key from `RAD_HOME/keys/radicle`.
pub fn load_signing_key(cfg: &VecoConfig, profile: &Profile) -> Result<SigningKey> {
    let passphrase = load_passphrase(cfg)?;
    SigningKey::load(&profile.keystore, passphrase)
        .map_err(|e| VecoError::Radicle(format!("failed to load radicle signing key: {e}")))
}

fn load_passphrase(cfg: &VecoConfig) -> Result<Option<Passphrase>> {
    if let Some(ref path) = cfg.radicle.passphrase_file {
        let resolved = oath::config::resolve_credential_path(path);
        let raw = fs::read_to_string(&resolved).map_err(|e| {
            VecoError::Radicle(format!(
                "failed to read radicle passphrase file '{}': {e}",
                resolved.display()
            ))
        })?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Ok(None);
        }
        return Ok(Some(Passphrase::from(trimmed)));
    }
    Ok(radicle::profile::env::passphrase())
}

fn resolve_alias(cfg: &VecoConfig) -> Alias {
    let candidate = cfg
        .radicle
        .alias
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&cfg.domain);
    let sanitized: String = candidate
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .take(32)
        .collect();
    if !sanitized.is_empty()
        && let Ok(alias) = Alias::from_str(&sanitized)
    {
        return alias;
    }
    Alias::new("veco")
}

fn cleanup_stale_control_socket(socket: &std::path::Path) {
    if !socket.exists() {
        return;
    }
    #[cfg(unix)]
    {
        if std::os::unix::net::UnixStream::connect(socket).is_err() {
            let _ = fs::remove_file(socket);
        }
    }
}

fn to_address_config(label: &str, cfg: &RadicleProxyConfig) -> Result<AddressConfig> {
    match cfg.mode {
        RadicleAddressMode::Drop => Ok(AddressConfig::Drop),
        RadicleAddressMode::Forward => Ok(AddressConfig::Forward),
        RadicleAddressMode::Proxy => {
            let raw = cfg
                .address
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    VecoError::InvalidInput(format!("{label}.address is required for proxy mode"))
                })?;
            let address: SocketAddr = raw.parse().map_err(|e| {
                VecoError::InvalidInput(format!("invalid {label}.address '{raw}': {e}"))
            })?;
            Ok(AddressConfig::Proxy { address })
        }
    }
}

fn apply_limits(
    dst: &mut radicle::node::config::Limits,
    src: &crate::config::RadicleLimitsConfig,
) -> Result<()> {
    if let Some(mb) = src.fetch_pack_receive_mb {
        dst.fetch_pack_receive = FetchPackSizeLimit::mebibytes(mb);
    }
    if let Some(secs) = src.fetch_timeout_secs {
        dst.fetch_timeout = serde_json::from_value::<FetchTimeout>(serde_json::json!(secs))
            .map_err(|e| VecoError::InvalidInput(format!("invalid fetch_timeout_secs: {e}")))?;
    }
    if let Some(c) = src.fetch_concurrency {
        dst.fetch_concurrency = LimitFetchConcurrency::from(c);
    }
    if let Some(n) = src.max_inbound {
        dst.connection.inbound = LimitConnectionsInbound::from(n);
    }
    if let Some(n) = src.max_outbound {
        dst.connection.outbound = LimitConnectionsOutbound::from(n);
    }
    if let Some(n) = src.routing_max_size {
        dst.routing_max_size = LimitRoutingMaxSize::from(n);
    }
    if let Some(secs) = src.gossip_max_age_secs {
        dst.gossip_max_age = serde_json::from_value::<LimitGossipMaxAge>(serde_json::json!(secs))
            .map_err(|e| {
            VecoError::InvalidInput(format!("invalid gossip_max_age_secs: {e}"))
        })?;
    }
    if let Some(n) = src.max_open_files {
        dst.max_open_files = LimitMaxOpenFiles::from(n);
    }
    if let Some(secs) = src.routing_max_age_secs {
        dst.routing_max_age = serde_json::from_value::<LimitRoutingMaxAge>(serde_json::json!(secs))
            .map_err(|e| VecoError::InvalidInput(format!("invalid routing_max_age_secs: {e}")))?;
    }
    if src.rate_inbound_fill.is_some() || src.rate_inbound_cap.is_some() {
        let cur: RateLimit = dst.rate.inbound.into();
        dst.rate.inbound = LimitRateInbound::from(RateLimit {
            fill_rate: src.rate_inbound_fill.unwrap_or(cur.fill_rate),
            capacity: src.rate_inbound_cap.unwrap_or(cur.capacity),
        });
    }
    if src.rate_outbound_fill.is_some() || src.rate_outbound_cap.is_some() {
        let cur: RateLimit = dst.rate.outbound.into();
        dst.rate.outbound = LimitRateOutbound::from(RateLimit {
            fill_rate: src.rate_outbound_fill.unwrap_or(cur.fill_rate),
            capacity: src.rate_outbound_cap.unwrap_or(cur.capacity),
        });
    }
    Ok(())
}

/// Parses a declarative seed spec (`rad:z...`, `rad:z...:all`, or `rad:z...:followed`).
pub fn parse_seed_repo_spec(
    raw: &str,
    default_scope: PolicyScope,
) -> Result<(RepoId, PolicyScope)> {
    let trimmed = raw.trim();
    let (rid_part, scope) = if let Some(prefix) = trimmed.strip_suffix(":all") {
        (prefix, PolicyScope::All)
    } else if let Some(prefix) = trimmed.strip_suffix(":followed") {
        (prefix, PolicyScope::Followed)
    } else {
        (trimmed, default_scope)
    };
    let rid = RepoId::from_str(rid_part)
        .map_err(|e| VecoError::InvalidInput(format!("invalid Radicle RID '{rid_part}': {e}")))?;
    Ok((rid, scope))
}

/// Parses a declarative follow spec (`z6Mk...` or `z6Mk...:alias`).
pub fn parse_follow_node_spec(raw: &str) -> Result<(NodeId, Option<Alias>)> {
    let trimmed = raw.trim();
    let (nid_raw, alias_raw) = match trimmed.split_once(':') {
        Some((nid, alias)) if !nid.eq_ignore_ascii_case("did") => (nid, Some(alias.trim())),
        _ => (trimmed, None),
    };
    let nid_clean = nid_raw.strip_prefix("did:key:").unwrap_or(nid_raw);
    let nid = NodeId::from_str(nid_clean)
        .map_err(|e| VecoError::InvalidInput(format!("invalid Radicle NodeId '{nid_raw}': {e}")))?;
    let alias =
        match alias_raw.filter(|s| !s.is_empty()) {
            Some(a) => Some(Alias::from_str(a).map_err(|e| {
                VecoError::InvalidInput(format!("invalid Radicle alias '{a}': {e}"))
            })?),
            None => None,
        };
    Ok((nid, alias))
}

fn apply_declarative_policies(cfg: &VecoConfig, handle: &mut NodeHandle) {
    let default_scope: PolicyScope = cfg.radicle.seeding_scope.into();
    let storage_dir = cfg.radicle.rad_home.join("storage");
    let over_cap = cfg.radicle.max_storage_mb.is_some_and(|max_mb| {
        let cap = max_mb.saturating_mul(1024 * 1024);
        dir_size_bytes(&storage_dir) >= cap
    });
    if over_cap {
        tracing::warn!(
            max_storage_mb = ?cfg.radicle.max_storage_mb,
            "radicle storage cap reached; skipping new declarative seed_repos"
        );
    }
    for raw in &cfg.radicle.seed_repos {
        if raw.trim().is_empty() {
            continue;
        }
        match parse_seed_repo_spec(raw, default_scope) {
            Ok((rid, scope)) => {
                if over_cap && !storage_dir.join(rid.canonical()).exists() {
                    continue;
                }
                if let Err(err) = handle.seed(rid, scope) {
                    tracing::warn!(rid = %rid, error = %err, "failed to apply declarative radicle seed");
                }
            }
            Err(err) => {
                tracing::warn!(spec = %raw, error = %err, "ignoring invalid seed_repos entry")
            }
        }
    }
    for raw in &cfg.radicle.follow_nodes {
        if raw.trim().is_empty() {
            continue;
        }
        match parse_follow_node_spec(raw) {
            Ok((nid, alias)) => {
                if let Err(err) = handle.follow(nid, alias) {
                    tracing::warn!(nid = %nid, error = %err, "failed to apply declarative radicle follow");
                }
            }
            Err(err) => {
                tracing::warn!(spec = %raw, error = %err, "ignoring invalid follow_nodes entry")
            }
        }
    }
}

fn dir_size_bytes(path: &std::path::Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries.flatten().map(|e| dir_size_bytes(&e.path())).sum()
}
