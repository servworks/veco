//! Embedded Radicle storage sync, publishing, signed delegate updates, and in-process node IPC.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::time::Duration;

use chrono::Utc;
use radicle::cob::Title;
use radicle::cob::identity::Identity;
use radicle::crypto::Signer as _;
use radicle::git::{BranchName, ObjectFormat};
use radicle::identity::doc::GetPayload as _;
use radicle::identity::project::{Project, ProjectName};
use radicle::identity::{Did, Doc, RepoId, Visibility};
use radicle::node::events::Event as NodeEvent;
use radicle::node::policy::{Policy as RadPolicy, Scope, SeedingPolicy};
use radicle::node::{
    Address, Alias, ConnectOptions, ConnectResult, FetchResult, Handle as _, Link, Node, NodeId,
    PeerAddr, State as SessionState,
};
use radicle::storage::git::Repository as RadRepository;
use radicle::storage::{
    ReadRepository as _, ReadStorage as _, SignRepository as _, WriteRepository as _,
    WriteStorage as _,
};
use serde::{Deserialize, Serialize};

use crate::config::{
    RadicleAddressMode, RadicleRelayMode, RadicleSeedingPolicy, RadicleSeedingScope, VecoConfig,
};
use crate::error::{Result, VecoError};
use crate::events::{EventBus, VecoEvent};
use crate::path::RepoPath;
use crate::radicle::node::{ensure_profile, load_signing_key};
use crate::store::{RepoRecord, StateStore};

/// Global or per-repository Radicle status snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadicleStatus {
    /// Whether Radicle integration is enabled in config.
    pub enabled: bool,
    /// Configured `RAD_HOME` path.
    pub rad_home: PathBuf,
    /// Local Radicle node ID (`z6Mk...`).
    pub nid: String,
    /// Whether the embedded `radicle-node` control socket is reachable.
    pub node_online: bool,
    /// Configured default seed nodes.
    pub seeds: Vec<String>,
    /// Optional per-repo details when queried with a repository path.
    #[serde(default)]
    pub repo: Option<RadicleRepoStatus>,
    /// Active default seeding policy (`block` or `allow`).
    #[serde(default)]
    pub seeding_policy: String,
    /// Active default seeding scope (`followed` or `all`).
    #[serde(default)]
    pub seeding_scope: String,
    /// Configured external addresses advertised to peers.
    #[serde(default)]
    pub external_addresses: Vec<String>,
    /// Gossip relay mode (`auto`, `always`, or `never`).
    #[serde(default)]
    pub relay: String,
    /// Tor `.onion` routing mode (`drop`, `forward`, or `proxy`).
    #[serde(default)]
    pub onion_mode: String,
    /// I2P `.b32.i2p` routing mode (`drop`, `forward`, or `proxy`).
    #[serde(default)]
    pub i2p_mode: String,
    /// Optional global SOCKS5 proxy address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Count of currently connected peer sessions.
    #[serde(default)]
    pub connected_peers: usize,
    /// Count of currently connected inbound peer sessions.
    #[serde(default)]
    pub inbound_peers: usize,
    /// Count of currently connected outbound peer sessions.
    #[serde(default)]
    pub outbound_peers: usize,
    /// Total repositories seeded or present in Radicle storage.
    #[serde(default)]
    pub seeded_repos: usize,
    /// Count of externally seeded community repositories.
    #[serde(default)]
    pub external_seeded_repos: usize,
    /// Count of followed peer policies.
    #[serde(default)]
    pub followed_peers: usize,
    /// Disk usage of `RAD_HOME/storage` in bytes.
    #[serde(default)]
    pub storage_bytes: u64,
    /// Optional configured soft storage cap in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_storage_bytes: Option<u64>,
}

/// Live peer connection session reported by the embedded `radicle-node`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadiclePeerSession {
    /// Peer Node ID (`z6Mk...`).
    pub nid: String,
    /// Peer transport address.
    pub addr: String,
    /// Connection direction (`inbound` or `outbound`).
    pub link: String,
    /// Connection state (`connected`, `attempting`, `disconnected`, `initial`).
    pub state: String,
    /// Whether the session is currently connected.
    pub connected: bool,
    /// Unix timestamp (seconds) when the peer connected, if connected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_secs: Option<u64>,
}

/// Repository seeded or stored in `RAD_HOME/storage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadicleSeededRepo {
    /// Radicle repository ID (`rad:z...`).
    pub rid: String,
    /// Classification (`local_hosted` or `external_seeded`).
    pub kind: String,
    /// Local Veco repository path when hosted locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub veco_path: Option<String>,
    /// Project name from the Radicle identity document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Project description from the Radicle identity document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Default branch from the Radicle identity document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch: Option<String>,
    /// Canonical HEAD commit OID when present in storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<String>,
    /// Delegate DIDs declared in the identity document.
    #[serde(default)]
    pub delegates: Vec<String>,
    /// Seeding policy (`allow` or `block`).
    pub policy: String,
    /// Seeding scope (`all` or `followed`).
    pub scope: String,
    /// Number of peer namespaces present in storage.
    pub remotes_count: usize,
    /// Disk usage of this repository in `RAD_HOME/storage` (bytes).
    pub disk_bytes: u64,
    /// Whether the repository is physically present in `RAD_HOME/storage`.
    pub in_storage: bool,
}

/// Peer follow/block policy entry in the Radicle policy store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadicleFollowEntry {
    /// Peer Node ID (`z6Mk...`).
    pub nid: String,
    /// Optional human-readable alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Policy (`allow` or `block`).
    pub policy: String,
}

/// Result of fetching a Radicle repository from a remote peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadicleFetchReport {
    /// Target Radicle repository ID.
    pub rid: String,
    /// Peer Node ID that served the fetch, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// Whether the fetch succeeded.
    pub ok: bool,
    /// Count of updated references.
    pub updated_refs: usize,
    /// Count of namespaces synced.
    pub namespaces: usize,
    /// Whether this fetch performed an initial clone.
    pub cloned: bool,
    /// Failure detail when `ok` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Per-repository Radicle publication status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadicleRepoStatus {
    /// Canonical repository path.
    pub path: String,
    /// Radicle repository ID (`rad:...`).
    pub rid: Option<String>,
    /// Whether this repository is published to the P2P network.
    pub published: bool,
    /// Registered delegate DIDs.
    pub delegates: Vec<String>,
    /// Number of native `xyz.radicle.issue` COBs in the repository.
    pub issue_count: usize,
    /// Number of native `xyz.radicle.patch` COBs in the repository.
    pub patch_count: usize,
    /// Last synchronization timestamp.
    pub last_sync_at: Option<chrono::DateTime<Utc>>,
}

/// Result of syncing a repository with Radicle storage and the embedded `radicle-node`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadicleSyncReport {
    /// Canonical repository path.
    pub repo_path: String,
    /// Radicle repository ID.
    pub rid: String,
    /// Whether refs and COBs were pushed and signed in `RAD_HOME/storage/<rid>`.
    pub pushed_to_storage: bool,
    /// Whether `radicle-node` announced updated refs over P2P.
    pub announced_to_node: bool,
}

/// Native Radicle storage and embedded `radicle-node` engine integrated with veco's event bus.
#[derive(Debug, Clone)]
pub struct RadicleEngine {
    config: VecoConfig,
    store: StateStore,
}

impl RadicleEngine {
    /// Creates a new Radicle engine.
    pub fn new(config: VecoConfig, store: StateStore) -> Self {
        Self { config, store }
    }

    /// Returns the local Ed25519 Radicle node ID (`z6Mk...`) from `RAD_HOME/keys/radicle`.
    pub fn nid(&self) -> Result<String> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".to_string(),
            ));
        }
        let profile = ensure_profile(&self.config)?;
        Ok(profile.public_key.to_string())
    }

    /// Checks whether the `radicle-node` control socket is reachable and responding.
    pub fn node_online(&self) -> bool {
        if !self.config.radicle.enabled {
            return false;
        }
        let sock = self.control_socket_path();
        if !sock.exists() {
            return false;
        }
        Node::new(sock).is_running()
    }

    /// Returns Radicle node status and optional per-repository status.
    pub fn status(&self, repo_path: Option<&RepoPath>) -> Result<RadicleStatus> {
        let nid = if self.config.radicle.enabled {
            self.nid()?
        } else {
            String::new()
        };
        let repo = match repo_path {
            Some(rp) => {
                let rec = self
                    .store
                    .get_repo_by_path(rp)?
                    .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
                let bare = rp.parent_repo().bare_disk_path(&self.config.repos_dir);
                let issue_count = crate::radicle::cob::CobStore::list_issues(&bare, None)
                    .map(|v| v.len())
                    .unwrap_or(0);
                let patch_count = crate::radicle::cob::CobStore::list_patches(&bare, None)
                    .map(|v| v.len())
                    .unwrap_or(0);
                Some(RadicleRepoStatus {
                    path: rec.path,
                    rid: rec.rid.or(rec.radicle.rid),
                    published: rec.radicle.published,
                    delegates: rec.radicle.delegates,
                    issue_count,
                    patch_count,
                    last_sync_at: rec.radicle.last_sync_at,
                })
            }
            None => None,
        };

        let sessions = self.list_sessions().unwrap_or_default();
        let connected_peers = sessions.iter().filter(|s| s.connected).count();
        let inbound_peers = sessions
            .iter()
            .filter(|s| s.connected && s.link == "inbound")
            .count();
        let outbound_peers = sessions
            .iter()
            .filter(|s| s.connected && s.link == "outbound")
            .count();
        let seeded = if self.config.radicle.enabled {
            self.list_seeded_repos().unwrap_or_default()
        } else {
            Vec::new()
        };
        let seeded_repos = seeded.len();
        let external_seeded_repos = seeded
            .iter()
            .filter(|r| r.kind == "external_seeded")
            .count();
        let followed_peers = if self.config.radicle.enabled {
            self.list_followed_peers()
                .map(|v| v.iter().filter(|f| f.policy == "allow").count())
                .unwrap_or(0)
        } else {
            0
        };
        let storage_bytes = self.storage_usage_bytes();
        let max_storage_bytes = self
            .config
            .radicle
            .max_storage_mb
            .map(|mb| mb.saturating_mul(1024 * 1024));

        Ok(RadicleStatus {
            enabled: self.config.radicle.enabled,
            rad_home: self.config.radicle.rad_home.clone(),
            nid,
            node_online: self.node_online(),
            seeds: self.config.radicle.default_seeds.clone(),
            repo,
            seeding_policy: match self.config.radicle.seeding_policy {
                RadicleSeedingPolicy::Block => "block".to_string(),
                RadicleSeedingPolicy::Allow => "allow".to_string(),
            },
            seeding_scope: match self.config.radicle.seeding_scope {
                RadicleSeedingScope::Followed => "followed".to_string(),
                RadicleSeedingScope::All => "all".to_string(),
            },
            external_addresses: self.config.radicle.external_addresses.clone(),
            relay: match self.config.radicle.relay {
                RadicleRelayMode::Auto => "auto".to_string(),
                RadicleRelayMode::Always => "always".to_string(),
                RadicleRelayMode::Never => "never".to_string(),
            },
            onion_mode: address_mode_label(self.config.radicle.onion.mode).to_string(),
            i2p_mode: address_mode_label(self.config.radicle.i2p.mode).to_string(),
            proxy: self.config.radicle.proxy.clone(),
            connected_peers,
            inbound_peers,
            outbound_peers,
            seeded_repos,
            external_seeded_repos,
            followed_peers,
            storage_bytes,
            max_storage_bytes,
        })
    }

    /// Computes total disk usage of `RAD_HOME/storage` in bytes.
    pub fn storage_usage_bytes(&self) -> u64 {
        dir_size_bytes(&self.config.radicle.rad_home.join("storage"))
    }

    /// Lists live peer sessions from the embedded `radicle-node`.
    pub fn list_sessions(&self) -> Result<Vec<RadiclePeerSession>> {
        if !self.config.radicle.enabled {
            return Ok(Vec::new());
        }
        let sock = self.control_socket_path();
        if !sock.exists() {
            return Ok(Vec::new());
        }
        let node = Node::new(sock);
        if !node.is_running() {
            return Ok(Vec::new());
        }
        let raw = node
            .sessions()
            .map_err(|e| VecoError::Radicle(format!("failed to query radicle sessions: {e}")))?;
        let mut out: Vec<RadiclePeerSession> = raw.into_iter().map(session_to_view).collect();
        out.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then_with(|| a.nid.cmp(&b.nid))
        });
        Ok(out)
    }

    /// Connects the embedded `radicle-node` to a peer (`<nid>@<host>:<port>`).
    pub fn connect_peer(&self, peer_addr: &str) -> Result<RadiclePeerSession> {
        let mut node = self.require_online_node()?;
        let parsed = PeerAddr::<NodeId, Address>::from_str(peer_addr.trim()).map_err(|e| {
            VecoError::InvalidInput(format!("invalid peer address '{peer_addr}': {e}"))
        })?;
        let timeout = Duration::from_secs(
            self.config
                .radicle
                .limits
                .fetch_timeout_secs
                .unwrap_or(15)
                .min(60),
        );
        let opts = ConnectOptions {
            persistent: false,
            timeout,
        };
        match node
            .connect(parsed.id, parsed.addr.clone(), opts)
            .map_err(|e| VecoError::Radicle(format!("failed to connect to {peer_addr}: {e}")))?
        {
            ConnectResult::Connected => {
                if let Ok(Some(sess)) = node.session(parsed.id) {
                    return Ok(session_to_view(sess));
                }
                Ok(RadiclePeerSession {
                    nid: parsed.id.to_string(),
                    addr: parsed.addr.to_string(),
                    link: "outbound".to_string(),
                    state: "connected".to_string(),
                    connected: true,
                    since_secs: None,
                })
            }
            ConnectResult::Disconnected { reason } => Err(VecoError::Radicle(format!(
                "peer {peer_addr} disconnected: {reason}"
            ))),
        }
    }

    /// Disconnects the embedded `radicle-node` from a peer by Node ID.
    pub fn disconnect_peer(&self, nid_raw: &str) -> Result<()> {
        let mut node = self.require_online_node()?;
        let nid = parse_node_id(nid_raw)?;
        node.disconnect(nid)
            .map_err(|e| VecoError::Radicle(format!("failed to disconnect {nid}: {e}")))
    }

    /// Lists all repositories seeded by policy or physically stored in `RAD_HOME/storage`.
    pub fn list_seeded_repos(&self) -> Result<Vec<RadicleSeededRepo>> {
        if !self.config.radicle.enabled {
            return Ok(Vec::new());
        }
        let profile = ensure_profile(&self.config)?;
        let local_by_rid: BTreeMap<String, RepoRecord> = self
            .store
            .list_repos()?
            .into_iter()
            .filter_map(|r| {
                let rid = r.rid.clone().or_else(|| r.radicle.rid.clone())?;
                Some((rid, r))
            })
            .collect();

        let mut policies_by_rid: BTreeMap<RepoId, SeedingPolicy> = BTreeMap::new();
        if let Ok(store) = profile.policies()
            && let Ok(iter) = store.seed_policies()
        {
            for entry in iter.flatten() {
                policies_by_rid.insert(entry.rid, entry.policy);
            }
        }

        let mut stored_by_rid = BTreeMap::new();
        if let Ok(infos) = profile.storage.repositories() {
            for info in infos {
                stored_by_rid.insert(info.rid, info);
            }
        }

        let mut all_rids: BTreeSet<RepoId> = BTreeSet::new();
        all_rids.extend(policies_by_rid.keys().copied());
        all_rids.extend(stored_by_rid.keys().copied());

        let default_policy = match self.config.radicle.seeding_policy {
            RadicleSeedingPolicy::Block => SeedingPolicy::Block,
            RadicleSeedingPolicy::Allow => SeedingPolicy::Allow {
                scope: self.config.radicle.seeding_scope.into(),
            },
        };

        let mut out = Vec::with_capacity(all_rids.len());
        for rid in all_rids {
            let rid_str = rid.to_string();
            let local = local_by_rid.get(&rid_str);
            let policy = policies_by_rid.get(&rid).copied().unwrap_or(default_policy);
            let (policy_lbl, scope_lbl) = match policy {
                SeedingPolicy::Block => ("block".to_string(), "followed".to_string()),
                SeedingPolicy::Allow { scope } => ("allow".to_string(), scope.to_string()),
            };

            let info = stored_by_rid.get(&rid);
            let repo_path = profile.storage.path_of(&rid);
            let in_storage = repo_path.exists();
            let disk_bytes = if in_storage {
                dir_size_bytes(&repo_path)
            } else {
                0
            };
            let remotes_count = if in_storage {
                profile
                    .storage
                    .repository(rid)
                    .ok()
                    .map(|r| r.remote_ids().map(Iterator::count).unwrap_or(0))
                    .unwrap_or(0)
            } else {
                0
            };

            let (name, description, default_branch, delegates) = match info {
                Some(i) => {
                    let proj = i.doc.project().and_then(std::result::Result::ok);
                    let delegates = i
                        .doc
                        .delegates()
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>();
                    (
                        proj.as_ref().map(|p| p.name().to_string()),
                        proj.as_ref().map(|p| p.description().to_string()),
                        proj.as_ref().map(|p| p.default_branch().to_string()),
                        delegates,
                    )
                }
                None => (
                    local.map(|l| l.path.rsplit('/').next().unwrap_or(&l.path).to_string()),
                    local.map(|l| l.description.clone()),
                    local.map(|l| l.default_branch.clone()),
                    local
                        .map(|l| l.radicle.delegates.clone())
                        .unwrap_or_default(),
                ),
            };

            out.push(RadicleSeededRepo {
                rid: rid_str,
                kind: if local.is_some() {
                    "local_hosted".to_string()
                } else {
                    "external_seeded".to_string()
                },
                veco_path: local.map(|l| l.path.clone()),
                name,
                description,
                default_branch,
                head: info.and_then(|i| i.head.map(|h| h.to_string())),
                delegates,
                policy: policy_lbl,
                scope: scope_lbl,
                remotes_count,
                disk_bytes,
                in_storage,
            });
        }

        out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.rid.cmp(&b.rid)));
        Ok(out)
    }

    /// Seeds an external Radicle repository by RID, optionally fetching it immediately.
    pub fn seed_external(
        &self,
        rid_raw: &str,
        scope: Option<Scope>,
        fetch_now: bool,
    ) -> Result<(RadicleSeededRepo, Option<RadicleFetchReport>)> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".into(),
            ));
        }
        let rid = RepoId::from_str(rid_raw.trim()).map_err(|e| {
            VecoError::InvalidInput(format!("invalid Radicle RID '{rid_raw}': {e}"))
        })?;

        let profile = ensure_profile(&self.config)?;
        let already_in_storage = profile.storage.path_of(&rid).exists();
        if !already_in_storage && let Some(max_mb) = self.config.radicle.max_storage_mb {
            let cap = max_mb.saturating_mul(1024 * 1024);
            let used = self.storage_usage_bytes();
            if used >= cap {
                return Err(VecoError::InvalidInput(format!(
                    "radicle storage cap reached ({used} / {cap} bytes); increase radicle.max_storage_mb or unseed repositories"
                )));
            }
        }

        let eff_scope = scope.unwrap_or_else(|| self.config.radicle.seeding_scope.into());
        let mut node = Node::new(self.control_socket_path());
        profile
            .seed(rid, eff_scope, &mut node)
            .map_err(|e| VecoError::Radicle(format!("failed to seed {rid}: {e}")))?;

        let fetch_report = if fetch_now && node.is_running() {
            Some(self.fetch_rid(&rid.to_string(), None)?)
        } else {
            None
        };
        if node.is_running() && profile.storage.path_of(&rid).exists() {
            let _ = profile.add_inventory(rid, &mut node);
        }

        let rid_str = rid.to_string();
        let view = self
            .list_seeded_repos()?
            .into_iter()
            .find(|r| r.rid == rid_str)
            .unwrap_or(RadicleSeededRepo {
                rid: rid_str,
                kind: "external_seeded".to_string(),
                veco_path: None,
                name: None,
                description: None,
                default_branch: None,
                head: None,
                delegates: Vec::new(),
                policy: "allow".to_string(),
                scope: eff_scope.to_string(),
                remotes_count: 0,
                disk_bytes: 0,
                in_storage: profile.storage.path_of(&rid).exists(),
            });
        Ok((view, fetch_report))
    }

    /// Unseeds an external Radicle repository by RID and removes it from Radicle storage.
    pub fn unseed_external(&self, rid_raw: &str) -> Result<bool> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".into(),
            ));
        }
        let rid = RepoId::from_str(rid_raw.trim()).map_err(|e| {
            VecoError::InvalidInput(format!("invalid Radicle RID '{rid_raw}': {e}"))
        })?;
        let rid_str = rid.to_string();
        if self.store.list_repos()?.into_iter().any(|r| {
            r.radicle.published
                && (r.rid.as_deref() == Some(rid_str.as_str())
                    || r.radicle.rid.as_deref() == Some(rid_str.as_str()))
        }) {
            return Err(VecoError::InvalidInput(format!(
                "{rid_str} is a published local Veco repository; unpublish it via repo rad unpublish first"
            )));
        }

        let profile = ensure_profile(&self.config)?;
        let mut node = Node::new(self.control_socket_path());
        let changed = profile
            .unseed(rid, &mut node)
            .map_err(|e| VecoError::Radicle(format!("failed to unseed {rid}: {e}")))?;
        let storage_dir = profile.storage.path_of(&rid);
        if storage_dir.exists() {
            let _ = std::fs::remove_dir_all(&storage_dir);
        }
        Ok(changed)
    }

    /// Fetches a Radicle repository from a specific peer or any connected peer advertising it.
    pub fn fetch_rid(&self, rid_raw: &str, from_nid: Option<&str>) -> Result<RadicleFetchReport> {
        let mut node = self.require_online_node()?;
        let rid = RepoId::from_str(rid_raw.trim()).map_err(|e| {
            VecoError::InvalidInput(format!("invalid Radicle RID '{rid_raw}': {e}"))
        })?;
        let timeout =
            Duration::from_secs(self.config.radicle.limits.fetch_timeout_secs.unwrap_or(30));

        let candidates: Vec<NodeId> = if let Some(raw) = from_nid.filter(|s| !s.trim().is_empty()) {
            vec![parse_node_id(raw)?]
        } else {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            if let Ok(local_nid) = node.nid()
                && let Ok(seeds) = node.seeds_for(rid, [local_nid])
            {
                for seed in seeds.connected() {
                    if seen.insert(seed.nid) {
                        peers.push(seed.nid);
                    }
                }
            }
            if let Ok(sessions) = node.sessions() {
                for sess in sessions {
                    if sess.is_connected() && seen.insert(sess.nid) {
                        peers.push(sess.nid);
                    }
                }
            }
            peers
        };

        if candidates.is_empty() {
            return Ok(RadicleFetchReport {
                rid: rid.to_string(),
                peer: None,
                ok: false,
                updated_refs: 0,
                namespaces: 0,
                cloned: false,
                error: Some("no connected peers available to fetch from".to_string()),
            });
        }

        let mut last_err = None;
        for peer in candidates {
            match node.fetch(rid, peer, timeout, None) {
                Ok(FetchResult::Success {
                    updated,
                    namespaces,
                    clone,
                }) => {
                    let _ = node.add_inventory(rid);
                    return Ok(RadicleFetchReport {
                        rid: rid.to_string(),
                        peer: Some(peer.to_string()),
                        ok: true,
                        updated_refs: updated.len(),
                        namespaces: namespaces.len(),
                        cloned: clone,
                        error: None,
                    });
                }
                Ok(FetchResult::Failed { reason }) => {
                    last_err = Some(format!("{peer}: {reason}"));
                }
                Err(err) => {
                    last_err = Some(format!("{peer}: {err}"));
                }
            }
        }

        Ok(RadicleFetchReport {
            rid: rid.to_string(),
            peer: None,
            ok: false,
            updated_refs: 0,
            namespaces: 0,
            cloned: false,
            error: last_err,
        })
    }

    /// Follows a Radicle peer Node ID with an optional alias.
    pub fn follow_peer(
        &self,
        nid_raw: &str,
        alias_raw: Option<&str>,
    ) -> Result<RadicleFollowEntry> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".into(),
            ));
        }
        let nid = parse_node_id(nid_raw)?;
        let alias = match alias_raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(a) => Some(Alias::from_str(a).map_err(|e| {
                VecoError::InvalidInput(format!("invalid Radicle alias '{a}': {e}"))
            })?),
            None => None,
        };
        let profile = ensure_profile(&self.config)?;
        let mut node = Node::new(self.control_socket_path());
        if node.is_running() {
            node.follow(nid, alias.clone())
                .map_err(|e| VecoError::Radicle(format!("failed to follow {nid}: {e}")))?;
        } else {
            let mut policies = profile
                .policies_mut()
                .map_err(|e| VecoError::Radicle(format!("failed to open policy db: {e}")))?;
            policies
                .follow(&nid, alias.as_ref())
                .map_err(|e| VecoError::Radicle(format!("failed to follow {nid}: {e}")))?;
        }
        Ok(RadicleFollowEntry {
            nid: nid.to_string(),
            alias: alias.map(|a| a.to_string()),
            policy: "allow".to_string(),
        })
    }

    /// Removes a peer from the follow policy table.
    pub fn unfollow_peer(&self, nid_raw: &str) -> Result<bool> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".into(),
            ));
        }
        let nid = parse_node_id(nid_raw)?;
        let profile = ensure_profile(&self.config)?;
        let mut node = Node::new(self.control_socket_path());
        if node.is_running() {
            node.unfollow(nid)
                .map_err(|e| VecoError::Radicle(format!("failed to unfollow {nid}: {e}")))
        } else {
            let mut policies = profile
                .policies_mut()
                .map_err(|e| VecoError::Radicle(format!("failed to open policy db: {e}")))?;
            policies
                .unfollow(&nid)
                .map_err(|e| VecoError::Radicle(format!("failed to unfollow {nid}: {e}")))
        }
    }

    /// Sets a peer's policy to `block`.
    pub fn block_peer(&self, nid_raw: &str) -> Result<RadicleFollowEntry> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".into(),
            ));
        }
        let nid = parse_node_id(nid_raw)?;
        let profile = ensure_profile(&self.config)?;
        let mut node = Node::new(self.control_socket_path());
        if node.is_running() {
            node.block(nid)
                .map_err(|e| VecoError::Radicle(format!("failed to block {nid}: {e}")))?;
        } else {
            let mut policies = profile
                .policies_mut()
                .map_err(|e| VecoError::Radicle(format!("failed to open policy db: {e}")))?;
            policies
                .set_follow_policy(&nid, RadPolicy::Block)
                .map_err(|e| VecoError::Radicle(format!("failed to block {nid}: {e}")))?;
        }
        Ok(RadicleFollowEntry {
            nid: nid.to_string(),
            alias: None,
            policy: "block".to_string(),
        })
    }

    /// Lists all peer follow/block policies from the Radicle policy store.
    pub fn list_followed_peers(&self) -> Result<Vec<RadicleFollowEntry>> {
        if !self.config.radicle.enabled {
            return Ok(Vec::new());
        }
        let profile = ensure_profile(&self.config)?;
        let policies = profile
            .policies()
            .map_err(|e| VecoError::Radicle(format!("failed to open policy db: {e}")))?;
        let iter = policies
            .follow_policies()
            .map_err(|e| VecoError::Radicle(format!("failed to query follow policies: {e}")))?;
        let mut out = Vec::new();
        for entry in iter.flatten() {
            out.push(RadicleFollowEntry {
                nid: entry.nid.to_string(),
                alias: entry.alias.map(|a| a.to_string()),
                policy: match entry.policy {
                    RadPolicy::Allow => "allow".to_string(),
                    RadPolicy::Block => "block".to_string(),
                },
            });
        }
        out.sort_by(|a, b| a.policy.cmp(&b.policy).then_with(|| a.nid.cmp(&b.nid)));
        Ok(out)
    }

    /// Announces this node's full inventory to connected peers.
    pub fn announce_inventory(&self) -> Result<bool> {
        let mut node = self.require_online_node()?;
        node.announce_inventory()
            .map_err(|e| VecoError::Radicle(format!("failed to announce inventory: {e}")))?;
        Ok(true)
    }

    fn require_online_node(&self) -> Result<Node> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".into(),
            ));
        }
        let sock = self.control_socket_path();
        let node = Node::new(sock);
        if !node.is_running() {
            return Err(VecoError::Radicle(
                "embedded radicle-node is not running".into(),
            ));
        }
        Ok(node)
    }

    /// Publishes a public repository into signed Radicle storage and seeds/announces it on the embedded node.
    pub fn publish(&self, repo_path: &RepoPath) -> Result<RepoRecord> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".to_string(),
            ));
        }
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        if rec.private {
            return Err(VecoError::Forbidden(
                "private repositories cannot be published to Radicle (public repositories only)"
                    .into(),
            ));
        }

        let profile = ensure_profile(&self.config)?;
        let signer = load_signing_key(&self.config, &profile)?;
        let local_did = Did::from(profile.public_key);

        let rid = match rec
            .rid
            .as_deref()
            .or(rec.radicle.rid.as_deref())
            .and_then(|s| RepoId::from_str(s).ok())
        {
            Some(existing) if profile.storage.path_of(&existing).exists() => existing,
            _ => init_radicle_repository(&profile, &signer, &rec, &parent)?,
        };
        let rid_str = rid.to_string();

        let updated = self.store.update_repo(rec.uuid, |r| {
            r.rid = Some(rid_str.clone());
            r.radicle.rid = Some(rid_str.clone());
            r.radicle.published = true;
            let did_str = local_did.to_string();
            if !r.radicle.delegates.contains(&did_str) {
                r.radicle.delegates.push(did_str);
            }
            Ok(())
        })?;

        let _ = self.sync(&parent)?;
        self.store
            .get_repo_by_uuid(updated.uuid)?
            .ok_or_else(|| VecoError::Internal("repo vanished after publish".into()))
    }

    /// Withdraws a repository from Radicle P2P seeding and announcements while keeping all local COBs intact.
    pub fn unpublish(&self, repo_path: &RepoPath) -> Result<RepoRecord> {
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        if self.config.radicle.enabled
            && let Some(rid) = rec
                .rid
                .as_deref()
                .or(rec.radicle.rid.as_deref())
                .and_then(|s| RepoId::from_str(s).ok())
            && let Ok(profile) = ensure_profile(&self.config)
        {
            let mut node = Node::new(profile.home.node().join("control.sock"));
            let _ = profile.unseed(rid, &mut node);
        }

        self.store.update_repo(rec.uuid, |r| {
            r.radicle.published = false;
            Ok(())
        })
    }

    /// Synchronizes branches, tags, and native COBs between the bare repo and signed `RAD_HOME/storage/<rid>`.
    pub fn sync(&self, repo_path: &RepoPath) -> Result<RadicleSyncReport> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".to_string(),
            ));
        }
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        if rec.private {
            return Err(VecoError::Forbidden(
                "private repositories cannot be synced to Radicle".into(),
            ));
        }
        let rid_str = rec
            .rid
            .clone()
            .or_else(|| rec.radicle.rid.clone())
            .ok_or_else(|| {
                VecoError::InvalidInput(format!(
                    "repository '{parent}' is not published to Radicle yet"
                ))
            })?;
        let rid = RepoId::from_str(&rid_str)
            .map_err(|e| VecoError::Radicle(format!("invalid Radicle RepoId '{rid_str}': {e}")))?;

        let profile = ensure_profile(&self.config)?;
        let signer = load_signing_key(&self.config, &profile)?;
        let nid_str = profile.public_key.to_string();

        if !profile.storage.path_of(&rid).exists() {
            return Err(VecoError::NotFound(format!(
                "Radicle storage repository not found for {rid}"
            )));
        }

        let stored = profile
            .storage
            .repository_mut(rid)
            .map_err(|e| VecoError::Radicle(format!("failed to open Radicle repository: {e}")))?;
        let bare_dir = parent.bare_disk_path(&self.config.repos_dir);

        let push_ok = push_refs_to_namespace(&bare_dir, stored.path(), &nid_str)?;
        let _ = pull_refs_from_namespace(stored.path(), &bare_dir, &nid_str);

        if let Ok((branch, head)) = stored.canonical_head()
            && let Some(crefs) = stored
                .identity_doc()
                .ok()
                .and_then(|d| d.canonical_refs().ok())
        {
            let _ = stored.update_canonical_refs(
                crefs.symbolic(),
                [(&branch, head)],
                "set-canonical from veco",
            );
        }
        stored
            .sign_refs(&signer)
            .map_err(|e| VecoError::Radicle(format!("failed to sign Radicle refs: {e}")))?;

        let mut announced = false;
        if rec.radicle.published {
            let mut node = Node::new(profile.home.node().join("control.sock"));
            let _ = profile.seed(rid, Scope::All, &mut node);
            let _ = profile.add_inventory(rid, &mut node);
            if node.is_running() {
                announced = node.announce_refs_for(rid, [profile.public_key]).is_ok();
            }
        }

        self.store.update_repo_silent(rec.uuid, |r| {
            r.radicle.last_sync_at = Some(Utc::now());
            Ok(())
        })?;

        Ok(RadicleSyncReport {
            repo_path: parent.canonical(),
            rid: rid.to_string(),
            pushed_to_storage: push_ok,
            announced_to_node: announced,
        })
    }

    /// Lists or cryptographically updates Radicle delegate DIDs on a repository's `rad/id` identity document.
    pub fn update_delegates(
        &self,
        repo_path: &RepoPath,
        add: Option<&str>,
        remove: Option<&str>,
    ) -> Result<Vec<String>> {
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        let add_did = match add {
            Some(raw) if !raw.trim().is_empty() => {
                Some(Did::from_str(raw.trim()).map_err(|e| {
                    VecoError::InvalidInput(format!("invalid delegate DID '{raw}': {e}"))
                })?)
            }
            _ => None,
        };
        let remove_did = match remove {
            Some(raw) if !raw.trim().is_empty() => {
                Some(Did::from_str(raw.trim()).map_err(|e| {
                    VecoError::InvalidInput(format!("invalid delegate DID '{raw}': {e}"))
                })?)
            }
            _ => None,
        };

        let updated = self.store.update_repo(rec.uuid, |r| {
            if let Some(did) = add_did {
                let d = did.to_string();
                if !r.radicle.delegates.contains(&d) {
                    r.radicle.delegates.push(d);
                }
            }
            if let Some(did) = remove_did {
                let d = did.to_string();
                r.radicle.delegates.retain(|x| x != &d);
            }
            Ok(())
        })?;

        if self.config.radicle.enabled
            && (add_did.is_some() || remove_did.is_some())
            && let Some(rid) = updated
                .rid
                .as_deref()
                .or(updated.radicle.rid.as_deref())
                .and_then(|s| RepoId::from_str(s).ok())
        {
            let profile = ensure_profile(&self.config)?;
            let signer = load_signing_key(&self.config, &profile)?;
            if profile.storage.path_of(&rid).exists() {
                let stored = profile.storage.repository_mut(rid).map_err(|e| {
                    VecoError::Radicle(format!("failed to open Radicle repository: {e}"))
                })?;
                let mut identity = Identity::load_mut(&stored, &signer).map_err(|e| {
                    VecoError::Radicle(format!("failed to load Radicle identity COB: {e}"))
                })?;
                let new_doc = identity
                    .doc()
                    .clone()
                    .with_edits(|raw| {
                        if let Some(did) = add_did {
                            raw.delegate(did);
                        }
                        if let Some(did) = remove_did {
                            let _ = raw.rescind(&did);
                        }
                    })
                    .map_err(|e| {
                        VecoError::Radicle(format!("invalid Radicle identity document update: {e}"))
                    })?;
                if &new_doc != identity.doc() {
                    let title = Title::new("Update delegates")
                        .map_err(|e| VecoError::Radicle(format!("invalid title: {e}")))?;
                    let rev = identity
                        .update(title, "Updated delegates via veco", &new_doc)
                        .map_err(|e| {
                            VecoError::Radicle(format!(
                                "failed to commit Radicle identity revision: {e}"
                            ))
                        })?;
                    let _ = stored.set_identity_head_to(rev);
                    stored.sign_refs(&signer).map_err(|e| {
                        VecoError::Radicle(format!("failed to sign updated Radicle refs: {e}"))
                    })?;
                    if updated.radicle.published {
                        let mut node = Node::new(profile.home.node().join("control.sock"));
                        if node.is_running() {
                            let _ = node.announce_refs_for(rid, [profile.public_key]);
                        }
                    }
                }
            }
        }

        Ok(updated.radicle.delegates)
    }

    /// Spawns the in-process Tokio listener reacting to Git pushes and COB updates.
    pub fn spawn_event_listener(self, bus: EventBus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut rx = bus.subscribe();
            while let Ok(event) = rx.recv().await {
                if !self.config.radicle.enabled {
                    continue;
                }
                let repo_uuid = match event {
                    VecoEvent::Push { repo_uuid, .. } | VecoEvent::CobChanged { repo_uuid, .. } => {
                        repo_uuid
                    }
                    _ => continue,
                };
                if let Ok(Some(rec)) = self.store.get_repo_by_uuid(repo_uuid)
                    && rec.radicle.published
                    && !rec.private
                    && let Ok(rp) = RepoPath::parse(&rec.path)
                {
                    let eng = self.clone();
                    let _ = tokio::task::spawn_blocking(move || eng.sync(&rp)).await;
                }
            }
        })
    }

    /// Spawns a background listener reacting to inbound `radicle-node` P2P fetch events.
    pub fn spawn_p2p_event_listener(self, _bus: EventBus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            if !self.config.radicle.enabled || !self.config.radicle.node_enabled {
                return;
            }
            loop {
                let eng = self.clone();
                let res = tokio::task::spawn_blocking(move || {
                    let sock = eng.control_socket_path();
                    if !sock.exists() {
                        return;
                    }
                    let node = Node::new(sock);
                    let Ok(events) = node.subscribe(Duration::from_secs(60)) else {
                        return;
                    };
                    for ev in events {
                        match ev {
                            Ok(NodeEvent::RefsFetched {
                                remote,
                                rid,
                                updated,
                            }) => {
                                let rid_str = rid.to_string();
                                tracing::info!(
                                    rid = %rid_str,
                                    remote = %remote,
                                    updated = updated.len(),
                                    "radicle peer refs fetched"
                                );
                                if let Ok(repos) = eng.store.list_repos() {
                                    for rec in repos {
                                        let matches = rec.radicle.published
                                            && !rec.private
                                            && (rec.rid.as_deref() == Some(rid_str.as_str())
                                                || rec.radicle.rid.as_deref()
                                                    == Some(rid_str.as_str()));
                                        if matches {
                                            let _ = eng.store.update_repo_silent(rec.uuid, |r| {
                                                r.radicle.last_sync_at = Some(Utc::now());
                                                Ok(())
                                            });
                                        }
                                    }
                                }
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                })
                .await;
                if res.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        })
    }

    fn control_socket_path(&self) -> PathBuf {
        self.config
            .radicle
            .rad_home
            .join("node")
            .join("control.sock")
    }
}

fn init_radicle_repository(
    profile: &radicle::Profile,
    signer: &radicle::crypto::SigningKey,
    rec: &RepoRecord,
    parent: &RepoPath,
) -> Result<RepoId> {
    let raw_name = parent.name().as_str();
    let proj_name = ProjectName::try_from(raw_name.to_string()).map_err(|e| {
        VecoError::Radicle(format!("invalid Radicle project name '{raw_name}': {e}"))
    })?;
    let branch_name = BranchName::try_from(rec.default_branch.as_str()).map_err(|e| {
        VecoError::Radicle(format!(
            "invalid Radicle default branch '{}': {e}",
            rec.default_branch
        ))
    })?;
    let description = rec.description.clone();
    let project = Project::new(proj_name, description, branch_name)
        .map_err(|errs| VecoError::Radicle(format!("invalid Radicle project payload: {errs:?}")))?;

    if rec.private {
        return Err(VecoError::Forbidden(
            "private repositories cannot be initialized in Radicle".into(),
        ));
    }
    let local_did = Did::from(profile.public_key);
    let doc = Doc::initial(project, local_did, Visibility::Public);
    let (stored, identity_oid) =
        RadRepository::init(&doc, &profile.storage, signer, ObjectFormat::Sha1).map_err(|e| {
            VecoError::Radicle(format!("failed to initialize Radicle repository: {e}"))
        })?;

    stored
        .set_remote_identity_root_to(signer.public_key(), identity_oid)
        .map_err(|e| VecoError::Radicle(format!("failed to set identity root: {e}")))?;
    stored
        .set_identity_head_to(identity_oid)
        .map_err(|e| VecoError::Radicle(format!("failed to set identity head: {e}")))?;
    stored
        .sign_refs(signer)
        .map_err(|e| VecoError::Radicle(format!("failed to sign initial Radicle refs: {e}")))?;

    Ok(stored.id)
}

fn push_refs_to_namespace(bare_dir: &Path, storage_dir: &Path, nid: &str) -> Result<bool> {
    let specs = [
        format!("+refs/heads/*:refs/namespaces/{nid}/refs/heads/*"),
        format!("+refs/tags/*:refs/namespaces/{nid}/refs/tags/*"),
        format!(
            "+refs/cobs/xyz.radicle.issue/*:refs/namespaces/{nid}/refs/cobs/xyz.radicle.issue/*"
        ),
        format!(
            "+refs/cobs/xyz.radicle.patch/*:refs/namespaces/{nid}/refs/cobs/xyz.radicle.patch/*"
        ),
    ];

    let mut pushed_any = false;
    for spec in &specs {
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(bare_dir)
            .arg("push")
            .arg("--quiet")
            .arg(storage_dir)
            .arg(spec)
            .output()?;
        if out.status.success() {
            pushed_any = true;
            continue;
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("src refspec") && stderr.contains("does not match any") {
            continue;
        }
        return Err(VecoError::Radicle(format!(
            "failed to push refs into Radicle storage: {}",
            stderr.trim()
        )));
    }
    Ok(pushed_any)
}

fn pull_refs_from_namespace(storage_dir: &Path, bare_dir: &Path, nid: &str) -> Result<()> {
    let specs = [
        format!("refs/namespaces/{nid}/refs/heads/*:refs/heads/*"),
        format!("refs/namespaces/{nid}/refs/tags/*:refs/tags/*"),
        format!(
            "refs/namespaces/{nid}/refs/cobs/xyz.radicle.issue/*:refs/cobs/xyz.radicle.issue/*"
        ),
        format!(
            "refs/namespaces/{nid}/refs/cobs/xyz.radicle.patch/*:refs/cobs/xyz.radicle.patch/*"
        ),
    ];
    for spec in &specs {
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(bare_dir)
            .arg("fetch")
            .arg("--quiet")
            .arg(storage_dir)
            .arg(spec)
            .status();
    }
    Ok(())
}

fn address_mode_label(mode: RadicleAddressMode) -> &'static str {
    match mode {
        RadicleAddressMode::Drop => "drop",
        RadicleAddressMode::Forward => "forward",
        RadicleAddressMode::Proxy => "proxy",
    }
}

fn parse_node_id(raw: &str) -> Result<NodeId> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("did:key:").unwrap_or(trimmed);
    NodeId::from_str(stripped)
        .map_err(|e| VecoError::InvalidInput(format!("invalid Radicle NodeId '{raw}': {e}")))
}

fn session_to_view(sess: radicle::node::Session) -> RadiclePeerSession {
    let link = match sess.link {
        Link::Inbound => "inbound",
        Link::Outbound => "outbound",
    };
    let (state, connected, since_secs) = match sess.state {
        SessionState::Initial => ("initial", false, None),
        SessionState::Attempted => ("attempting", false, None),
        SessionState::Connected { since, .. } => ("connected", true, Some(since.as_secs())),
        SessionState::Disconnected { .. } => ("disconnected", false, None),
    };
    RadiclePeerSession {
        nid: sess.nid.to_string(),
        addr: sess.addr.to_string(),
        link: link.to_string(),
        state: state.to_string(),
        connected,
        since_secs,
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        total = total.saturating_add(dir_size_bytes(&entry.path()));
    }
    total
}
