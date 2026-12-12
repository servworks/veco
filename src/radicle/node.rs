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
use radicle::node::config::{ConnectAddress, DefaultSeedingPolicy, Network};
use radicle::node::{Address, Alias, Handle as _, NodeId, PeerAddr};
use radicle::profile::{Config as ProfileConfig, Home};
use radicle::storage::git::Storage;
use radicle_node::runtime::Runtime;
use radicle_node::runtime::handle::Handle as NodeHandle;
use rand::RngCore;

use crate::config::VecoConfig;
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
        let profile = ensure_profile(cfg)?;
        let signing_key = load_signing_key(cfg, &profile)?;

        let mut node_cfg = profile.config.node.clone();
        node_cfg.alias = resolve_alias(cfg);
        node_cfg.network = network;
        node_cfg.seeding_policy = DefaultSeedingPolicy::Block;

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
        let handle = runtime.handle.clone();

        let thread = thread::Builder::new()
            .name("veco-radicle-node".to_string())
            .spawn(move || {
                if let Err(err) = runtime.run() {
                    tracing::error!(error = %err, "embedded radicle-node exited with error");
                }
            })
            .map_err(|e| VecoError::Radicle(format!("failed to spawn radicle-node thread: {e}")))?;

        tracing::info!(
            nid = %id,
            socket = %socket.display(),
            addrs = ?local_addrs,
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
