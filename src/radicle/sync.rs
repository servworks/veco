//! Embedded Radicle storage sync, publishing, signed delegate updates, and in-process node IPC.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use radicle::cob::Title;
use radicle::cob::identity::Identity;
use radicle::crypto::Signer as _;
use radicle::git::{BranchName, ObjectFormat};
use radicle::identity::doc::GetPayload as _;
use radicle::identity::project::{Project, ProjectName};
use radicle::identity::{Did, Doc, RepoId, Visibility};
use radicle::node::address::Store as AddressStore;
use radicle::node::events::Event as NodeEvent;
use radicle::node::policy::{Policy as RadPolicy, Scope, SeedingPolicy};
use radicle::node::routing::Store as RoutingStore;
use radicle::node::{
    Address, Alias, ConnectOptions, ConnectResult, FetchResult, Handle as _, Link, Node, NodeId,
    PeerAddr, State as SessionState, SyncStatus,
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
use crate::store::{FileLock, RepoRecord, StateStore};

const METRICS_CACHE_TTL: Duration = Duration::from_secs(15);
const RID_VISIBILITY_CACHE_TTL: Duration = Duration::from_secs(5);

type MetricsCache = Mutex<BTreeMap<PathBuf, (Instant, RadicleMetricsSummary)>>;
type RidVisibilityCache = Mutex<BTreeMap<(PathBuf, RepoId), (Instant, bool)>>;

static METRICS_CACHE: OnceLock<MetricsCache> = OnceLock::new();
static RID_VISIBILITY_CACHE: OnceLock<RidVisibilityCache> = OnceLock::new();

fn sync_lock_for_rid(rad_home: &Path, rid: RepoId) -> Result<FileLock> {
    std::fs::create_dir_all(rad_home)?;
    FileLock::exclusive(&rad_home.join(format!(".veco-sync-{}.lock", rid.canonical())))
}

fn invalidate_rid_visibility_cache(rad_home: &Path, rid: RepoId) {
    if let Some(cache) = RID_VISIBILITY_CACHE.get()
        && let Ok(mut guard) = cache.lock()
    {
        guard.remove(&(rad_home.to_path_buf(), rid));
    }
}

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
    /// Total routing entries known in the node routing table.
    #[serde(default)]
    pub routing_entries: usize,
    /// Bound listen addresses reported by the running node.
    #[serde(default)]
    pub listen_addrs: Vec<String>,
    /// Pinned RIDs configured in `[radicle.web].pinned_repos`.
    #[serde(default)]
    pub pinned_repos: Vec<String>,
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
    /// Visibility (`public` or `private`).
    #[serde(default = "default_public_vis")]
    pub visibility: String,
    /// Quorum threshold declared in the identity document.
    #[serde(default = "default_threshold_one")]
    pub threshold: usize,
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
    /// Delegate quorum threshold from the repository's `rad/id` document.
    #[serde(default = "default_threshold_one")]
    pub threshold: usize,
    /// Active seeding scope (`all` or `followed`) for this repository.
    #[serde(default = "default_scope_all")]
    pub scope: String,
    /// Number of native `xyz.radicle.issue` COBs in the repository.
    pub issue_count: usize,
    /// Number of native `xyz.radicle.patch` COBs in the repository.
    pub patch_count: usize,
    /// Whether this repository is physically present in `RAD_HOME/storage`.
    #[serde(default)]
    pub in_storage: bool,
    /// Last synchronization timestamp.
    pub last_sync_at: Option<chrono::DateTime<Utc>>,
}

/// Lightweight Radicle node counters for Prometheus metrics exposition.
#[derive(Debug, Clone, Default)]
pub struct RadicleMetricsSummary {
    /// Whether the embedded `radicle-node` control socket is reachable.
    pub node_online: bool,
    /// Count of connected inbound peers.
    pub inbound_peers: usize,
    /// Count of connected outbound peers.
    pub outbound_peers: usize,
    /// Count of local Veco repos seeded in Radicle storage.
    pub local_seeded_repos: usize,
    /// Count of externally seeded repos in Radicle storage.
    pub external_seeded_repos: usize,
    /// Total bytes used under `RAD_HOME/storage`.
    pub storage_bytes: u64,
    /// Total routing entries known in the node routing table.
    pub routing_entries: usize,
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
    /// Optional recovery action performed when local storage was missing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<String>,
}

/// Per-repository outcome produced by `RadicleEngine::reconcile_published_repos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadicleReconcileItem {
    /// Canonical Veco repository path.
    pub repo_path: String,
    /// Radicle repository ID (`rad:z...`), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rid: Option<String>,
    /// Outcome status (`present`, `recovered`, `reinitialized`, `pending`, or `failed`).
    pub status: String,
    /// Optional human-readable detail or error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Summary report returned by `RadicleEngine::reconcile_published_repos`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadicleReconcileReport {
    /// Total published Veco repositories checked.
    pub total_published: usize,
    /// Repositories already present in `RAD_HOME/storage`.
    pub already_present: usize,
    /// Repositories recovered from connected Radicle peers with their original RID.
    pub recovered_from_peers: usize,
    /// Repositories re-initialized locally when absent from peers.
    pub reinitialized: usize,
    /// Repositories waiting for known seeds to connect before recovery.
    pub pending_peers: usize,
    /// Repositories that failed reconciliation.
    pub failed: usize,
    /// Per-repository outcomes for non-present or failing entries.
    #[serde(default)]
    pub details: Vec<RadicleReconcileItem>,
}

/// Per-seed sync and connection status for a repository from `node.seeds_for`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadicleRepoSeedStatus {
    /// Seed Node ID (`z6Mk...`).
    pub nid: String,
    /// Optional human-readable alias from the address book.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Known transport addresses for this seed.
    #[serde(default)]
    pub addrs: Vec<String>,
    /// Whether the local node currently holds an active connection to this seed.
    pub connected: bool,
    /// Sync state (`synced`, `out_of_sync`, or `unknown`).
    pub sync_status: String,
    /// Unix timestamp (seconds) when refs were last synced, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_at: Option<u64>,
    /// Synced `rad/sigrefs` OID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_oid: Option<String>,
}

/// Single routing-table entry mapping a repository RID to its known seeding nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadicleRoutingEntry {
    /// Radicle repository ID (`rad:z...`).
    pub rid: String,
    /// Number of nodes advertising this repository.
    pub seed_count: usize,
    /// Node IDs advertising this repository.
    #[serde(default)]
    pub seeds: Vec<String>,
    /// Whether this repository is currently stored locally in `RAD_HOME/storage`.
    pub local: bool,
}

/// Identity revision proposal on a repository's `rad/id` COB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadicleIdentityProposal {
    /// Revision OID.
    pub id: String,
    /// Proposal title.
    pub title: String,
    /// Proposal description.
    pub description: String,
    /// State (`active`, `accepted`, `rejected`, `redacted`, `stale`).
    pub state: String,
    /// Author DID.
    pub author: String,
    /// Unix timestamp (seconds).
    pub timestamp: u64,
    /// Proposed threshold.
    pub threshold: usize,
    /// Proposed delegate DIDs.
    #[serde(default)]
    pub delegates: Vec<String>,
    /// Visibility (`public` or `private`).
    pub visibility: String,
    /// Count of delegate accept signatures.
    pub accept_count: usize,
}

fn default_public_vis() -> String {
    "public".to_string()
}

fn default_threshold_one() -> usize {
    1
}

fn default_scope_all() -> String {
    "all".to_string()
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

    /// Returns Radicle node status and optional per-repository status (admin view).
    pub fn status(&self, repo_path: Option<&RepoPath>) -> Result<RadicleStatus> {
        self.status_for_caller(repo_path, true)
    }

    /// Returns Radicle node status filtered for caller visibility (`is_admin`).
    pub fn status_for_caller(
        &self,
        repo_path: Option<&RepoPath>,
        is_admin: bool,
    ) -> Result<RadicleStatus> {
        let profile = if self.config.radicle.enabled {
            Some(ensure_profile(&self.config)?)
        } else {
            None
        };
        let nid = profile
            .as_ref()
            .map(|p| p.public_key.to_string())
            .unwrap_or_default();
        let node_online = self.node_online();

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
                let rid_str = rec.rid.clone().or_else(|| rec.radicle.rid.clone());
                let (threshold, scope, in_storage) = match (
                    profile.as_ref(),
                    rid_str.as_deref().and_then(|s| RepoId::from_str(s).ok()),
                ) {
                    (Some(prof), Some(rid)) => {
                        let in_storage = prof.storage.path_of(&rid).exists();
                        let threshold = prof
                            .storage
                            .repository(rid)
                            .ok()
                            .and_then(|s| s.identity_doc().ok())
                            .map(|d| d.threshold())
                            .unwrap_or(1);
                        let scope = prof
                            .policies()
                            .ok()
                            .and_then(|p| p.seed_policy(&rid).ok())
                            .map(|e| match e.policy {
                                SeedingPolicy::Allow { scope } => scope.to_string(),
                                SeedingPolicy::Block => "followed".to_string(),
                            })
                            .unwrap_or_else(|| match self.config.radicle.seeding_scope {
                                RadicleSeedingScope::Followed => "followed".to_string(),
                                RadicleSeedingScope::All => "all".to_string(),
                            });
                        (threshold, scope, in_storage)
                    }
                    _ => (
                        1,
                        match self.config.radicle.seeding_scope {
                            RadicleSeedingScope::Followed => "followed".to_string(),
                            RadicleSeedingScope::All => "all".to_string(),
                        },
                        false,
                    ),
                };
                Some(RadicleRepoStatus {
                    path: rec.path,
                    rid: rid_str,
                    published: rec.radicle.published,
                    delegates: rec.radicle.delegates,
                    threshold,
                    scope,
                    issue_count,
                    patch_count,
                    in_storage,
                    last_sync_at: rec.radicle.last_sync_at,
                })
            }
            None => None,
        };

        let sessions = if node_online {
            self.list_sessions().unwrap_or_default()
        } else {
            Vec::new()
        };
        let connected_peers = sessions.iter().filter(|s| s.connected).count();
        let inbound_peers = sessions
            .iter()
            .filter(|s| s.connected && s.link == "inbound")
            .count();
        let outbound_peers = sessions
            .iter()
            .filter(|s| s.connected && s.link == "outbound")
            .count();

        let all_seeded = if self.config.radicle.enabled {
            self.list_seeded_repos_inner(is_admin).unwrap_or_default()
        } else {
            Vec::new()
        };
        let storage_bytes: u64 = if is_admin {
            all_seeded.iter().map(|r| r.disk_bytes).sum()
        } else {
            0
        };
        let visible_seeded: Vec<&RadicleSeededRepo> = all_seeded
            .iter()
            .filter(|r| r.policy != "block" && (is_admin || r.visibility != "private"))
            .collect();
        let seeded_repos = visible_seeded.len();
        let external_seeded_repos = visible_seeded
            .iter()
            .filter(|r| r.kind == "external_seeded")
            .count();

        let followed_peers = if is_admin && self.config.radicle.enabled {
            self.list_followed_peers()
                .map(|v| v.iter().filter(|f| f.policy == "allow").count())
                .unwrap_or(0)
        } else {
            0
        };
        let max_storage_bytes = if is_admin {
            self.config
                .radicle
                .max_storage_mb
                .map(|mb| mb.saturating_mul(1024 * 1024))
        } else {
            None
        };
        let routing_entries = profile
            .as_ref()
            .and_then(|p| {
                let r = p.routing().ok()?;
                let total = r.len().unwrap_or(0);
                if is_admin {
                    Some(total)
                } else {
                    let private_rids = self.private_rids_set(p);
                    if private_rids.is_empty() {
                        Some(total)
                    } else {
                        let hidden: usize = private_rids
                            .iter()
                            .map(|rid| r.get(rid).map(|nids| nids.len()).unwrap_or(0))
                            .sum();
                        Some(total.saturating_sub(hidden))
                    }
                }
            })
            .unwrap_or(0);
        let listen_addrs = if is_admin && self.config.radicle.enabled && node_online {
            Node::new(self.control_socket_path())
                .listen_addrs()
                .map(|addrs| addrs.into_iter().map(|a| a.to_string()).collect())
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        Ok(RadicleStatus {
            enabled: self.config.radicle.enabled,
            rad_home: if is_admin {
                self.config.radicle.rad_home.clone()
            } else {
                PathBuf::new()
            },
            nid,
            node_online,
            seeds: if is_admin {
                self.config.radicle.default_seeds.clone()
            } else {
                Vec::new()
            },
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
            proxy: if is_admin {
                self.config.radicle.proxy.clone()
            } else {
                None
            },
            connected_peers,
            inbound_peers,
            outbound_peers,
            seeded_repos,
            external_seeded_repos,
            followed_peers,
            storage_bytes,
            max_storage_bytes,
            routing_entries,
            listen_addrs,
            pinned_repos: self.config.radicle.web.pinned_repos.clone(),
        })
    }

    /// Collects lightweight Prometheus counters for Radicle with a short cache to avoid repeated storage walks.
    pub fn metrics_summary(&self) -> RadicleMetricsSummary {
        if !self.config.radicle.enabled {
            return RadicleMetricsSummary::default();
        }
        let cache = METRICS_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
        let cache_key = self.config.radicle.rad_home.clone();
        if let Ok(guard) = cache.lock()
            && let Some((ts, cached)) = guard.get(&cache_key)
            && ts.elapsed() < METRICS_CACHE_TTL
        {
            return cached.clone();
        }
        let node_online = self.node_online();
        let sessions = if node_online {
            self.list_sessions().unwrap_or_default()
        } else {
            Vec::new()
        };
        let inbound_peers = sessions
            .iter()
            .filter(|s| s.connected && s.link == "inbound")
            .count();
        let outbound_peers = sessions
            .iter()
            .filter(|s| s.connected && s.link == "outbound")
            .count();
        let seeded = self.list_seeded_repos().unwrap_or_default();
        let active: Vec<&RadicleSeededRepo> =
            seeded.iter().filter(|r| r.policy != "block").collect();
        let external_seeded_repos = active
            .iter()
            .filter(|r| r.kind == "external_seeded")
            .count();
        let local_seeded_repos = active.len().saturating_sub(external_seeded_repos);
        let storage_bytes: u64 = seeded.iter().map(|r| r.disk_bytes).sum();
        let routing_entries = ensure_profile(&self.config)
            .ok()
            .and_then(|p| p.routing().ok())
            .and_then(|r| r.len().ok())
            .unwrap_or(0);
        let summary = RadicleMetricsSummary {
            node_online,
            inbound_peers,
            outbound_peers,
            local_seeded_repos,
            external_seeded_repos,
            storage_bytes,
            routing_entries,
        };
        if let Ok(mut guard) = cache.lock() {
            guard.insert(cache_key, (Instant::now(), summary.clone()));
        }
        summary
    }

    /// Collects the set of local private RIDs in a single pass over storage, repos, and trash.
    pub(crate) fn private_rids_set(
        &self,
        profile: &radicle::Profile,
    ) -> std::collections::HashSet<RepoId> {
        let mut private = std::collections::HashSet::new();
        let mut public_in_storage = std::collections::HashSet::new();
        if let Ok(infos) = profile.storage.repositories() {
            for info in infos {
                if info.doc.is_public() {
                    public_in_storage.insert(info.rid);
                } else {
                    private.insert(info.rid);
                }
            }
        }
        if let Ok(repos) = self.store.list_repos() {
            for rec in repos {
                if rec.private
                    && let Some(rid) = rec
                        .rid
                        .as_deref()
                        .or(rec.radicle.rid.as_deref())
                        .and_then(|s| RepoId::from_str(s).ok())
                    && !public_in_storage.contains(&rid)
                {
                    private.insert(rid);
                }
            }
        }
        if let Ok(trashed) = self.store.list_trash() {
            for entry in trashed {
                if entry.repo.private
                    && let Some(rid) = entry
                        .repo
                        .rid
                        .as_deref()
                        .or(entry.repo.radicle.rid.as_deref())
                        .and_then(|s| RepoId::from_str(s).ok())
                    && !public_in_storage.contains(&rid)
                {
                    private.insert(rid);
                }
            }
        }
        private
    }

    /// Returns `true` unless `rid` corresponds to a locally stored, hosted, or trashed private repository.
    pub(crate) fn is_rid_public(&self, rid: RepoId) -> bool {
        if let Ok(profile) = ensure_profile(&self.config)
            && profile.storage.path_of(&rid).exists()
        {
            return profile
                .storage
                .repository(rid)
                .ok()
                .and_then(|s| s.identity_doc().ok())
                .is_some_and(|d| d.is_public());
        }
        let rid_str = rid.to_string();
        if let Ok(repos) = self.store.list_repos()
            && let Some(rec) = repos.into_iter().find(|r| {
                r.rid.as_deref() == Some(rid_str.as_str())
                    || r.radicle.rid.as_deref() == Some(rid_str.as_str())
            })
        {
            return !rec.private;
        }
        if let Ok(trashed) = self.store.list_trash()
            && let Some(entry) = trashed.into_iter().find(|e| {
                e.repo.rid.as_deref() == Some(rid_str.as_str())
                    || e.repo.radicle.rid.as_deref() == Some(rid_str.as_str())
            })
        {
            return !entry.repo.private;
        }
        true
    }

    /// Cached variant of `is_rid_public` for high-frequency SSE event filtering.
    pub(crate) fn is_rid_public_cached(&self, rid: RepoId) -> bool {
        let cache = RID_VISIBILITY_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
        let key = (self.config.radicle.rad_home.clone(), rid);
        if let Ok(guard) = cache.lock()
            && let Some((ts, vis)) = guard.get(&key)
            && ts.elapsed() < RID_VISIBILITY_CACHE_TTL
        {
            return *vis;
        }
        let vis = self.is_rid_public(rid);
        if let Ok(mut guard) = cache.lock() {
            if guard.len() > 2048 {
                guard.retain(|_, (ts, _)| ts.elapsed() < RID_VISIBILITY_CACHE_TTL);
            }
            guard.insert(key, (Instant::now(), vis));
        }
        vis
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
        self.connect_peer_opts(peer_addr, false)
    }

    /// Connects the embedded `radicle-node` to a peer with an optional `persistent` flag.
    pub fn connect_peer_opts(
        &self,
        peer_addr: &str,
        persistent: bool,
    ) -> Result<RadiclePeerSession> {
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
            persistent,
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
        self.list_seeded_repos_inner(true)
    }

    fn list_seeded_repos_inner(&self, include_disk_bytes: bool) -> Result<Vec<RadicleSeededRepo>> {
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
        for (rid_str, rec) in &local_by_rid {
            if rec.radicle.published
                && let Ok(rid) = RepoId::from_str(rid_str)
            {
                all_rids.insert(rid);
            }
        }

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
            let policy = policies_by_rid.get(&rid).copied().unwrap_or_else(|| {
                if local.is_some_and(|l| l.radicle.published) {
                    SeedingPolicy::Allow { scope: Scope::All }
                } else {
                    default_policy
                }
            });
            let (policy_lbl, scope_lbl) = match policy {
                SeedingPolicy::Block => ("block".to_string(), "followed".to_string()),
                SeedingPolicy::Allow { scope } => ("allow".to_string(), scope.to_string()),
            };

            let info = stored_by_rid.get(&rid);
            let repo_path = profile.storage.path_of(&rid);
            let in_storage = repo_path.exists();
            let disk_bytes = if in_storage && include_disk_bytes {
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

            let (name, description, default_branch, delegates, visibility, threshold) = match info {
                Some(i) => {
                    let proj = i.doc.project().and_then(std::result::Result::ok);
                    let delegates = i
                        .doc
                        .delegates()
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>();
                    let visibility = if i.doc.is_public() {
                        "public".to_string()
                    } else {
                        "private".to_string()
                    };
                    (
                        proj.as_ref().map(|p| p.name().to_string()),
                        proj.as_ref().map(|p| p.description().to_string()),
                        proj.as_ref().map(|p| p.default_branch().to_string()),
                        delegates,
                        visibility,
                        i.doc.threshold(),
                    )
                }
                None => (
                    local.map(|l| l.path.rsplit('/').next().unwrap_or(&l.path).to_string()),
                    local.map(|l| l.description.clone()),
                    local.map(|l| l.default_branch.clone()),
                    local
                        .map(|l| l.radicle.delegates.clone())
                        .unwrap_or_default(),
                    local
                        .map(|l| {
                            if l.private {
                                "private".to_string()
                            } else {
                                "public".to_string()
                            }
                        })
                        .unwrap_or_else(|| "public".to_string()),
                    1,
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
                visibility,
                threshold,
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
        if profile.policies().ok().is_some_and(|p| {
            p.seed_policies().ok().is_some_and(|iter| {
                iter.flatten()
                    .any(|e| e.rid == rid && matches!(e.policy, SeedingPolicy::Block))
            })
        }) && let Ok(mut policies) = profile.policies_mut()
        {
            let _ = policies.set_seed_policy(&rid, RadPolicy::Allow);
        }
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
                visibility: "public".to_string(),
                threshold: 1,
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
        let _ = profile.storage.clean(rid);
        let storage_dir = profile.storage.path_of(&rid);
        if storage_dir.exists() {
            let _ = std::fs::remove_dir_all(&storage_dir);
        }
        crate::radicle::cob_bridge::remove_bridge_map(
            &self.config.radicle.rad_home,
            &rid.canonical(),
        );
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

    /// Returns per-seed sync status for a Radicle repository using `node.seeds_for` (admin view).
    pub fn repo_seeds(&self, rid_raw: &str) -> Result<Vec<RadicleRepoSeedStatus>> {
        self.repo_seeds_for(rid_raw, true)
    }

    /// Returns per-seed sync status for a Radicle repository, denying private RIDs to non-admins.
    pub fn repo_seeds_for(
        &self,
        rid_raw: &str,
        is_admin: bool,
    ) -> Result<Vec<RadicleRepoSeedStatus>> {
        if !self.config.radicle.enabled {
            return Ok(Vec::new());
        }
        let rid = RepoId::from_str(rid_raw.trim()).map_err(|e| {
            VecoError::InvalidInput(format!("invalid Radicle RID '{rid_raw}': {e}"))
        })?;
        if !is_admin && !self.is_rid_public(rid) {
            return Ok(Vec::new());
        }
        let profile = ensure_profile(&self.config)?;
        let db = profile.home.database(profile.config.node.database).ok();
        let mut node = Node::new(self.control_socket_path());

        let mut out = Vec::new();
        if node.is_running()
            && let Ok(seeds) = node.seeds_for(rid, [profile.public_key])
        {
            for seed in seeds.iter() {
                let alias = db
                    .as_ref()
                    .and_then(|d| AddressStore::get(d, &seed.nid).ok().flatten())
                    .map(|n| n.alias.to_string());
                let (sync_status, synced_at, synced_oid) = match &seed.sync {
                    Some(SyncStatus::Synced { at }) => (
                        "synced".to_string(),
                        Some(at.timestamp.as_secs()),
                        Some(at.oid.to_string()),
                    ),
                    Some(SyncStatus::OutOfSync { remote, .. }) => (
                        "out_of_sync".to_string(),
                        Some(remote.timestamp.as_secs()),
                        Some(remote.oid.to_string()),
                    ),
                    None => ("unknown".to_string(), None, None),
                };
                out.push(RadicleRepoSeedStatus {
                    nid: seed.nid.to_string(),
                    alias,
                    addrs: seed.addrs.iter().map(|a| a.addr.to_string()).collect(),
                    connected: seed.is_connected(),
                    sync_status,
                    synced_at,
                    synced_oid,
                });
            }
        } else if let Some(ref d) = db
            && let Ok(nids) = RoutingStore::get(d, &rid)
        {
            for nid in nids {
                let node_info = AddressStore::get(d, &nid).ok().flatten();
                out.push(RadicleRepoSeedStatus {
                    nid: nid.to_string(),
                    alias: node_info.as_ref().map(|n| n.alias.to_string()),
                    addrs: node_info
                        .map(|n| n.addrs.into_iter().map(|a| a.addr.to_string()).collect())
                        .unwrap_or_default(),
                    connected: false,
                    sync_status: "unknown".to_string(),
                    synced_at: None,
                    synced_oid: None,
                });
            }
        }
        out.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then_with(|| a.nid.cmp(&b.nid))
        });
        Ok(out)
    }

    /// Returns the count of nodes advertising `rid` in the local routing store.
    pub fn routing_seed_count(&self, rid: RepoId) -> usize {
        ensure_profile(&self.config)
            .ok()
            .and_then(|p| p.routing().ok())
            .and_then(|r| r.count(&rid).ok())
            .unwrap_or(0)
    }

    /// Queries the node routing table with optional RID/NID filters and result limit (admin view).
    pub fn routing_table(
        &self,
        rid_filter: Option<&str>,
        nid_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RadicleRoutingEntry>> {
        self.routing_table_for(rid_filter, nid_filter, limit, true)
    }

    /// Queries the node routing table, hiding private local RIDs from non-admin callers.
    pub fn routing_table_for(
        &self,
        rid_filter: Option<&str>,
        nid_filter: Option<&str>,
        limit: usize,
        is_admin: bool,
    ) -> Result<Vec<RadicleRoutingEntry>> {
        if !self.config.radicle.enabled {
            return Ok(Vec::new());
        }
        let profile = ensure_profile(&self.config)?;
        let routing = profile
            .routing()
            .map_err(|e| VecoError::Radicle(format!("failed to open routing store: {e}")))?;
        let rid_target = match rid_filter.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(RepoId::from_str(raw).map_err(|e| {
                VecoError::InvalidInput(format!("invalid Radicle RID '{raw}': {e}"))
            })?),
            None => None,
        };
        let nid_target = match nid_filter.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_node_id(raw)?),
            None => None,
        };

        let private_rids = if is_admin {
            std::collections::HashSet::new()
        } else {
            self.private_rids_set(&profile)
        };
        let mut grouped: BTreeMap<RepoId, Vec<String>> = BTreeMap::new();
        if let Some(rid) = rid_target {
            if (is_admin || !private_rids.contains(&rid))
                && let Ok(seeds) = routing.get(&rid)
            {
                let mut list: Vec<String> = seeds
                    .into_iter()
                    .filter(|n| nid_target.is_none_or(|t| t == *n))
                    .map(|n| n.to_string())
                    .collect();
                list.sort();
                if !list.is_empty() {
                    grouped.insert(rid, list);
                }
            }
        } else if let Some(nid) = nid_target {
            if let Ok(rids) = routing.get_inventory(&nid) {
                for rid in rids {
                    if !is_admin && private_rids.contains(&rid) {
                        continue;
                    }
                    grouped.entry(rid).or_default().push(nid.to_string());
                }
            }
        } else if let Ok(entries) = routing.entries() {
            for (rid, nid) in entries {
                if !is_admin && private_rids.contains(&rid) {
                    continue;
                }
                grouped.entry(rid).or_default().push(nid.to_string());
            }
        }

        let max_items = limit.clamp(1, 500);
        let mut out: Vec<RadicleRoutingEntry> = grouped
            .into_iter()
            .map(|(rid, mut seeds)| {
                seeds.sort();
                seeds.dedup();
                RadicleRoutingEntry {
                    rid: rid.to_string(),
                    seed_count: seeds.len(),
                    seeds,
                    local: profile.storage.path_of(&rid).exists(),
                }
            })
            .collect();
        out.sort_by(|a, b| {
            b.seed_count
                .cmp(&a.seed_count)
                .then_with(|| a.rid.cmp(&b.rid))
        });
        out.truncate(max_items);
        Ok(out)
    }

    /// Returns inventory RIDs advertised by `nid_raw` from the routing store (admin view).
    pub fn peer_inventory(&self, nid_raw: &str) -> Result<Vec<String>> {
        self.peer_inventory_for(nid_raw, true)
    }

    /// Returns inventory RIDs advertised by `nid_raw`, hiding private local RIDs from non-admins.
    pub fn peer_inventory_for(&self, nid_raw: &str, is_admin: bool) -> Result<Vec<String>> {
        if !self.config.radicle.enabled {
            return Ok(Vec::new());
        }
        let nid = parse_node_id(nid_raw)?;
        let profile = ensure_profile(&self.config)?;
        let routing = profile
            .routing()
            .map_err(|e| VecoError::Radicle(format!("failed to open routing store: {e}")))?;
        let private_rids = if is_admin {
            std::collections::HashSet::new()
        } else {
            self.private_rids_set(&profile)
        };
        let mut rids: Vec<String> = routing
            .get_inventory(&nid)
            .map_err(|e| VecoError::Radicle(format!("failed to query peer inventory: {e}")))?
            .into_iter()
            .filter(|r| is_admin || !private_rids.contains(r))
            .map(|r| r.to_string())
            .collect();
        rids.sort();
        Ok(rids)
    }

    /// Returns address-book and session metadata for a peer Node ID (admin view).
    pub fn peer_node_info(&self, nid_raw: &str) -> Result<serde_json::Value> {
        self.peer_node_info_for(nid_raw, true)
    }

    /// Returns address-book metadata for a peer Node ID, redacting private fields for non-admins.
    pub fn peer_node_info_for(&self, nid_raw: &str, is_admin: bool) -> Result<serde_json::Value> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".into(),
            ));
        }
        let nid = parse_node_id(nid_raw)?;
        let profile = ensure_profile(&self.config)?;
        let db = profile
            .home
            .database(profile.config.node.database)
            .map_err(|e| VecoError::Radicle(format!("failed to open node db: {e}")))?;
        let node_info = AddressStore::get(&db, &nid)
            .map_err(|e| VecoError::Radicle(format!("failed to read peer info: {e}")))?;
        let private_rids = if is_admin {
            std::collections::HashSet::new()
        } else {
            self.private_rids_set(&profile)
        };
        let inventory_count = RoutingStore::get_inventory(&db, &nid)
            .map(|s| {
                s.into_iter()
                    .filter(|rid| is_admin || !private_rids.contains(rid))
                    .count()
            })
            .unwrap_or(0);
        let session = if is_admin {
            Node::new(self.control_socket_path())
                .session(nid)
                .ok()
                .flatten()
                .map(session_to_view)
        } else {
            None
        };

        match node_info {
            Some(info) => Ok(serde_json::json!({
                "nid": nid.to_string(),
                "alias": info.alias.to_string(),
                "version": info.version,
                "agent": info.agent.to_string(),
                "features": info.features.to_string(),
                "addrs": info.addrs.iter().map(|a| a.addr.to_string()).collect::<Vec<_>>(),
                "timestamp": info.timestamp.to_local_time().as_secs(),
                "banned": if is_admin { info.banned } else { false },
                "inventory_count": inventory_count,
                "session": session,
            })),
            None => Ok(serde_json::json!({
                "nid": nid.to_string(),
                "alias": serde_json::Value::Null,
                "addrs": [],
                "banned": false,
                "inventory_count": inventory_count,
                "session": session,
            })),
        }
    }

    /// Returns runtime diagnostics (`debug()`, `listen_addrs()`, `config()`) from the embedded node.
    pub fn debug_info(&self) -> Result<serde_json::Value> {
        let node = self.require_online_node()?;
        let debug = node
            .debug()
            .map_err(|e| VecoError::Radicle(format!("failed to fetch node debug info: {e}")))?;
        let listen_addrs: Vec<String> = node
            .listen_addrs()
            .unwrap_or_default()
            .into_iter()
            .map(|a| a.to_string())
            .collect();
        let config = node
            .config()
            .ok()
            .and_then(|c| serde_json::to_value(c).ok());
        Ok(serde_json::json!({
            "nid": self.nid()?,
            "listen_addrs": listen_addrs,
            "debug": debug,
            "config": config,
        }))
    }

    /// Updates the delegate quorum threshold on a repository's `rad/id` identity COB.
    pub fn update_threshold(
        &self,
        repo_path: &RepoPath,
        threshold: usize,
    ) -> Result<serde_json::Value> {
        if threshold == 0 {
            return Err(VecoError::InvalidInput(
                "delegate threshold must be at least 1".into(),
            ));
        }
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        let rid_str = rec
            .rid
            .as_deref()
            .or(rec.radicle.rid.as_deref())
            .ok_or_else(|| {
                VecoError::InvalidInput(format!(
                    "repository '{parent}' is not published to Radicle"
                ))
            })?;
        let rid = RepoId::from_str(rid_str)
            .map_err(|e| VecoError::Radicle(format!("invalid Radicle RID: {e}")))?;
        let profile = ensure_profile(&self.config)?;
        let signer = load_signing_key(&self.config, &profile)?;
        let stored = profile
            .storage
            .repository_mut(rid)
            .map_err(|e| VecoError::Radicle(format!("failed to open Radicle repository: {e}")))?;
        let mut identity = Identity::load_mut(&stored, &signer)
            .map_err(|e| VecoError::Radicle(format!("failed to load identity COB: {e}")))?;
        let new_doc = identity
            .doc()
            .clone()
            .with_edits(|raw| {
                raw.threshold = threshold;
            })
            .map_err(|e| VecoError::InvalidInput(format!("invalid threshold {threshold}: {e}")))?;
        let mut revision_id = None;
        if &new_doc != identity.doc() {
            let title = Title::new("Update delegate threshold")
                .map_err(|e| VecoError::Radicle(format!("invalid title: {e}")))?;
            let rev = identity
                .update(title, format!("Set threshold to {threshold}"), &new_doc)
                .map_err(|e| VecoError::Radicle(format!("failed to update threshold: {e}")))?;
            revision_id = Some(rev.to_string());
            stored
                .set_identity_head_to(identity.head())
                .map_err(|e| VecoError::Radicle(format!("failed to update identity head: {e}")))?;
            stored
                .sign_refs(&signer)
                .map_err(|e| VecoError::Radicle(format!("failed to sign refs: {e}")))?;
            let mut node = Node::new(profile.home.node().join("control.sock"));
            if node.is_running() {
                let _ = node.announce_refs_for(rid, [profile.public_key]);
            }
        }
        Ok(serde_json::json!({
            "rid": rid.to_string(),
            "threshold": identity.doc().threshold(),
            "delegates": identity.doc().delegates().iter().map(ToString::to_string).collect::<Vec<_>>(),
            "revision_id": revision_id,
            "accepted": identity.doc().threshold() == threshold,
        }))
    }

    /// Lists identity revision proposals on a repository's `rad/id` COB.
    pub fn list_identity_proposals(
        &self,
        repo_path: &RepoPath,
    ) -> Result<Vec<RadicleIdentityProposal>> {
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        let Some(rid) = rec
            .rid
            .as_deref()
            .or(rec.radicle.rid.as_deref())
            .and_then(|s| RepoId::from_str(s).ok())
        else {
            return Ok(Vec::new());
        };
        let profile = ensure_profile(&self.config)?;
        if !profile.storage.path_of(&rid).exists() {
            return Ok(Vec::new());
        }
        let stored = profile
            .storage
            .repository(rid)
            .map_err(|e| VecoError::Radicle(format!("failed to open Radicle repository: {e}")))?;
        let identity = Identity::load(&stored)
            .map_err(|e| VecoError::Radicle(format!("failed to load identity COB: {e}")))?;
        let mut out: Vec<RadicleIdentityProposal> =
            identity.revisions().map(revision_to_proposal).collect();
        out.reverse();
        Ok(out)
    }

    /// Accepts, rejects, or redacts a pending identity revision proposal.
    pub fn act_identity_proposal(
        &self,
        repo_path: &RepoPath,
        revision_id: &str,
        action: &str,
    ) -> Result<RadicleIdentityProposal> {
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        let rid_str = rec
            .rid
            .as_deref()
            .or(rec.radicle.rid.as_deref())
            .ok_or_else(|| {
                VecoError::InvalidInput(format!(
                    "repository '{parent}' is not published to Radicle"
                ))
            })?;
        let rid = RepoId::from_str(rid_str)
            .map_err(|e| VecoError::Radicle(format!("invalid Radicle RID: {e}")))?;
        let rev_oid = radicle::git::Oid::from_str(revision_id.trim()).map_err(|e| {
            VecoError::InvalidInput(format!("invalid revision OID '{revision_id}': {e}"))
        })?;
        let rev_id: radicle::cob::identity::RevisionId = rev_oid;

        let profile = ensure_profile(&self.config)?;
        let signer = load_signing_key(&self.config, &profile)?;
        let stored = profile
            .storage
            .repository_mut(rid)
            .map_err(|e| VecoError::Radicle(format!("failed to open Radicle repository: {e}")))?;
        let mut identity = Identity::load_mut(&stored, &signer)
            .map_err(|e| VecoError::Radicle(format!("failed to load identity COB: {e}")))?;

        match action.trim().to_ascii_lowercase().as_str() {
            "accept" => {
                identity.accept(&rev_id).map_err(|e| {
                    VecoError::Radicle(format!("failed to accept revision {revision_id}: {e}"))
                })?;
            }
            "reject" => {
                identity.reject(rev_id).map_err(|e| {
                    VecoError::Radicle(format!("failed to reject revision {revision_id}: {e}"))
                })?;
            }
            "redact" => {
                identity.redact(rev_id).map_err(|e| {
                    VecoError::Radicle(format!("failed to redact revision {revision_id}: {e}"))
                })?;
            }
            other => {
                return Err(VecoError::InvalidInput(format!(
                    "invalid proposal action '{other}' (expected accept, reject, or redact)"
                )));
            }
        }
        stored
            .set_identity_head_to(identity.head())
            .map_err(|e| VecoError::Radicle(format!("failed to update identity head: {e}")))?;
        stored
            .sign_refs(&signer)
            .map_err(|e| VecoError::Radicle(format!("failed to sign refs: {e}")))?;
        let mut node = Node::new(profile.home.node().join("control.sock"));
        if node.is_running() {
            let _ = node.announce_refs_for(rid, [profile.public_key]);
        }

        let delegates: Vec<String> = identity
            .doc()
            .delegates()
            .iter()
            .map(ToString::to_string)
            .collect();
        let _ = self.store.update_repo_silent(rec.uuid, |r| {
            r.radicle.delegates = delegates;
            Ok(())
        });

        let rev = identity
            .revision(&rev_id)
            .ok_or_else(|| VecoError::NotFound(format!("revision not found: {revision_id}")))?;
        Ok(revision_to_proposal(rev))
    }

    /// Updates the private `Visibility::Private { allow }` peer DID allow-list for an opt-in private Radicle repo.
    pub fn update_private_allow(
        &self,
        repo_path: &RepoPath,
        add: Option<&str>,
        remove: Option<&str>,
    ) -> Result<Vec<String>> {
        if !self.config.radicle.allow_private_publish {
            return Err(VecoError::Forbidden(
                "private Radicle publishing is disabled in server config".into(),
            ));
        }
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        let rid_str = rec
            .rid
            .as_deref()
            .or(rec.radicle.rid.as_deref())
            .ok_or_else(|| {
                VecoError::InvalidInput(format!(
                    "repository '{parent}' is not published to Radicle"
                ))
            })?;
        let rid = RepoId::from_str(rid_str)
            .map_err(|e| VecoError::Radicle(format!("invalid Radicle RID: {e}")))?;
        let add_did =
            match add.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => Some(Did::from_str(raw).map_err(|e| {
                    VecoError::InvalidInput(format!("invalid allow DID '{raw}': {e}"))
                })?),
                None => None,
            };
        let remove_did =
            match remove.map(str::trim).filter(|s| !s.is_empty()) {
                Some(raw) => Some(Did::from_str(raw).map_err(|e| {
                    VecoError::InvalidInput(format!("invalid allow DID '{raw}': {e}"))
                })?),
                None => None,
            };

        let profile = ensure_profile(&self.config)?;
        let signer = load_signing_key(&self.config, &profile)?;
        let stored = profile
            .storage
            .repository_mut(rid)
            .map_err(|e| VecoError::Radicle(format!("failed to open Radicle repository: {e}")))?;
        let mut identity = Identity::load_mut(&stored, &signer)
            .map_err(|e| VecoError::Radicle(format!("failed to load identity COB: {e}")))?;

        if identity.doc().is_public() {
            return Err(VecoError::InvalidInput(
                "private allow list can only be updated on a private Radicle repository".into(),
            ));
        }

        let new_doc = identity
            .doc()
            .clone()
            .with_edits(|raw| {
                if let Visibility::Private { ref mut allow } = raw.visibility {
                    if let Some(d) = add_did {
                        allow.insert(d);
                    }
                    if let Some(d) = remove_did {
                        allow.remove(&d);
                    }
                }
            })
            .map_err(|e| VecoError::Radicle(format!("invalid visibility update: {e}")))?;
        if &new_doc != identity.doc() {
            let title = Title::new("Update private allow list")
                .map_err(|e| VecoError::Radicle(format!("invalid title: {e}")))?;
            let _ = identity
                .update(title, "Updated private allow list via veco", &new_doc)
                .map_err(|e| VecoError::Radicle(format!("failed to update allow list: {e}")))?;
            stored
                .set_identity_head_to(identity.head())
                .map_err(|e| VecoError::Radicle(format!("failed to update identity head: {e}")))?;
            stored
                .sign_refs(&signer)
                .map_err(|e| VecoError::Radicle(format!("failed to sign refs: {e}")))?;
            let mut node = Node::new(profile.home.node().join("control.sock"));
            if node.is_running() {
                let _ = node.announce_refs_for(rid, [profile.public_key]);
            }
        }
        let allowed = match identity.doc().visibility() {
            Visibility::Private { allow } => allow.iter().map(ToString::to_string).collect(),
            Visibility::Public => Vec::new(),
        };
        Ok(allowed)
    }

    /// Imports an externally seeded Radicle repository from `RAD_HOME/storage/<rid>` into a local Veco bare repo.
    pub fn import_external_rid(
        &self,
        rid_raw: &str,
        target_path: &RepoPath,
        private: bool,
        allow_private: bool,
        bus: EventBus,
    ) -> Result<RepoRecord> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".into(),
            ));
        }
        let rid = RepoId::from_str(rid_raw.trim()).map_err(|e| {
            VecoError::InvalidInput(format!("invalid Radicle RID '{rid_raw}': {e}"))
        })?;
        let profile = ensure_profile(&self.config)?;
        let storage_dir = profile.storage.path_of(&rid);
        if !storage_dir.exists() {
            return Err(VecoError::NotFound(format!(
                "Radicle repository {rid} is not in local storage; seed and fetch it first"
            )));
        }
        let stored = profile
            .storage
            .repository(rid)
            .map_err(|e| VecoError::Radicle(format!("failed to open {rid}: {e}")))?;
        let doc = stored
            .identity_doc()
            .map_err(|e| VecoError::Radicle(format!("failed to read identity doc: {e}")))?;
        if !doc.is_public() && !allow_private {
            return Err(VecoError::NotFound(format!(
                "Radicle repository {rid} is not in local storage; seed and fetch it first"
            )));
        }
        let effective_private = private || !doc.is_public();
        let proj = doc.project().and_then(std::result::Result::ok);
        let default_branch = proj
            .as_ref()
            .map(|p| p.default_branch().to_string())
            .unwrap_or_else(|| self.config.default_branch.clone());
        let description = proj.as_ref().map(|p| p.description().to_string());

        let mgr = crate::git::RepoManager::new(self.config.clone(), self.store.clone(), bus);
        let rec = mgr.create_repo(
            target_path,
            Some(effective_private),
            description.as_deref(),
            Some(&default_branch),
        )?;
        let bare_dir = target_path.bare_disk_path(&self.config.repos_dir);

        let fetch_result = (|| -> Result<String> {
            for spec in ["+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"] {
                run_import_git_fetch(&bare_dir, &storage_dir, spec)?;
            }
            let head_check = Command::new("git")
                .env("LC_ALL", "C")
                .arg("--git-dir")
                .arg(&bare_dir)
                .args(["for-each-ref", "--format=%(refname)", "refs/heads"])
                .output()?;
            if head_check.stdout.is_empty() {
                for delegate in doc.delegates().iter() {
                    let ns = delegate.as_key().to_string();
                    let head_spec = format!("+refs/namespaces/{ns}/refs/heads/*:refs/heads/*");
                    let tag_spec = format!("+refs/namespaces/{ns}/refs/tags/*:refs/tags/*");
                    run_import_git_fetch(&bare_dir, &storage_dir, &head_spec)?;
                    run_import_git_fetch(&bare_dir, &storage_dir, &tag_spec)?;
                    let check = Command::new("git")
                        .env("LC_ALL", "C")
                        .arg("--git-dir")
                        .arg(&bare_dir)
                        .args(["for-each-ref", "--format=%(refname)", "refs/heads"])
                        .output()?;
                    if !check.stdout.is_empty() {
                        break;
                    }
                }
            }

            let desired_head = format!("refs/heads/{default_branch}");
            let heads_out = Command::new("git")
                .env("LC_ALL", "C")
                .arg("--git-dir")
                .arg(&bare_dir)
                .args(["for-each-ref", "--format=%(refname)", "refs/heads"])
                .output()?;
            let fetched_heads: Vec<String> = String::from_utf8_lossy(&heads_out.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            let chosen_head = if fetched_heads.iter().any(|h| h == &desired_head) {
                desired_head
            } else if let Some(first) = fetched_heads.first() {
                first.clone()
            } else {
                desired_head
            };
            let head_out = Command::new("git")
                .env("LC_ALL", "C")
                .arg("--git-dir")
                .arg(&bare_dir)
                .args(["symbolic-ref", "HEAD", &chosen_head])
                .output()?;
            if !head_out.status.success() {
                return Err(VecoError::Radicle(format!(
                    "failed to set imported HEAD to {chosen_head}: {}",
                    String::from_utf8_lossy(&head_out.stderr).trim()
                )));
            }
            Ok(chosen_head)
        })();

        let chosen_head = match fetch_result {
            Ok(h) => h,
            Err(err) => {
                let _ = self.store.delete_repo_meta(rec.uuid);
                let _ = std::fs::remove_dir_all(&bare_dir);
                return Err(err);
            }
        };

        let chosen_branch = chosen_head
            .strip_prefix("refs/heads/")
            .unwrap_or(&default_branch)
            .to_string();
        if chosen_branch != rec.default_branch
            && let Ok(updated) = self.store.update_repo_silent(rec.uuid, |r| {
                r.default_branch = chosen_branch.clone();
                Ok(())
            })
        {
            return Ok(updated);
        }

        Ok(rec)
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
        self.publish_with_scope(repo_path, None)
    }

    /// Publishes a repository into signed Radicle storage with an optional seeding scope (`all` or `followed`).
    pub fn publish_with_scope(
        &self,
        repo_path: &RepoPath,
        scope: Option<Scope>,
    ) -> Result<RepoRecord> {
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

        if rec.private && !self.config.radicle.allow_private_publish {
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
            Some(existing) if profile.storage.path_of(&existing).exists() => {
                let stored = profile.storage.repository(existing).map_err(|e| {
                    VecoError::Radicle(format!("failed to open existing Radicle repo: {e}"))
                })?;
                let doc = stored.identity_doc().map_err(|e| {
                    VecoError::Radicle(format!("failed to read existing identity doc: {e}"))
                })?;
                if doc.is_public() != !rec.private {
                    return Err(VecoError::InvalidInput(format!(
                        "existing Radicle storage visibility for {existing} does not match repository visibility; unpublish first"
                    )));
                }
                existing
            }
            _ => init_radicle_repository(
                &profile,
                &signer,
                &rec,
                &parent,
                self.config.radicle.allow_private_publish,
            )?,
        };
        let rid_str = rid.to_string();

        let updated = self.store.update_repo(rec.uuid, |r| {
            r.rid = Some(rid_str.clone());
            r.radicle.rid = Some(rid_str.clone());
            r.radicle.published = true;
            if r.private {
                r.radicle.private_federation = true;
            }
            let did_str = local_did.to_string();
            if !r.radicle.delegates.contains(&did_str) {
                r.radicle.delegates.push(did_str);
            }
            Ok(())
        })?;
        invalidate_rid_visibility_cache(&self.config.radicle.rad_home, rid);

        if let Err(err) = self.sync_with_options(&parent, scope, false) {
            let _ = self.store.update_repo(updated.uuid, |r| {
                r.radicle.published = false;
                r.radicle.private_federation = false;
                Ok(())
            });
            invalidate_rid_visibility_cache(&self.config.radicle.rad_home, rid);
            return Err(err);
        }
        self.store
            .get_repo_by_uuid(updated.uuid)?
            .ok_or_else(|| VecoError::Internal("repo vanished after publish".into()))
    }

    /// Withdraws a repository from Radicle P2P seeding and removes its Radicle storage copy while keeping all local bare repo COBs intact.
    pub fn unpublish(&self, repo_path: &RepoPath) -> Result<RepoRecord> {
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        let updated = self.store.update_repo(rec.uuid, |r| {
            r.radicle.published = false;
            r.radicle.private_federation = false;
            Ok(())
        })?;

        if let Some(rid) = rec
            .rid
            .as_deref()
            .or(rec.radicle.rid.as_deref())
            .and_then(|s| RepoId::from_str(s).ok())
        {
            let _lock = sync_lock_for_rid(&self.config.radicle.rad_home, rid)?;
            if self.config.radicle.rad_home.exists()
                && let Ok(profile) = ensure_profile(&self.config)
            {
                let mut node = Node::new(profile.home.node().join("control.sock"));
                if let Err(err) = profile.unseed(rid, &mut node) {
                    tracing::warn!(rid = %rid, error = %err, "failed to unseed repository policy during unpublish");
                }
                let _ = profile.storage.clean(rid);
                let storage_dir = profile.storage.path_of(&rid);
                if storage_dir.exists() {
                    let _ = std::fs::remove_dir_all(&storage_dir);
                }
            } else {
                let storage_dir = self
                    .config
                    .radicle
                    .rad_home
                    .join("storage")
                    .join(rid.canonical());
                if storage_dir.exists() {
                    let _ = std::fs::remove_dir_all(&storage_dir);
                }
            }
            crate::radicle::cob_bridge::remove_bridge_map(
                &self.config.radicle.rad_home,
                &rid.canonical(),
            );
            invalidate_rid_visibility_cache(&self.config.radicle.rad_home, rid);
        }

        Ok(updated)
    }

    /// Synchronizes branches, tags, and native COBs between the bare repo and signed `RAD_HOME/storage/<rid>`.
    pub fn sync(&self, repo_path: &RepoPath) -> Result<RadicleSyncReport> {
        self.sync_with_options(repo_path, None, false)
    }

    /// Synchronizes a repository into Radicle storage with optional seeding scope and confirmed seed announcement.
    pub fn sync_with_options(
        &self,
        repo_path: &RepoPath,
        scope: Option<Scope>,
        confirm_announce: bool,
    ) -> Result<RadicleSyncReport> {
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
        if rec.private
            && !(self.config.radicle.allow_private_publish && rec.radicle.private_federation)
        {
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

        let _lock = sync_lock_for_rid(&self.config.radicle.rad_home, rid)?;
        let profile = ensure_profile(&self.config)?;
        let signer = load_signing_key(&self.config, &profile)?;
        let nid_str = profile.public_key.to_string();

        let (rid, recovery) = if !profile.storage.path_of(&rid).exists() {
            if !rec.radicle.published {
                return Err(VecoError::NotFound(format!(
                    "Radicle storage repository not found for {rid}"
                )));
            }
            self.recover_missing_storage_repo(
                &profile,
                &rec,
                &parent,
                rid,
                scope.unwrap_or(Scope::All),
                confirm_announce,
            )?
        } else {
            (rid, None)
        };

        let stored = profile
            .storage
            .repository_mut(rid)
            .map_err(|e| VecoError::Radicle(format!("failed to open Radicle repository: {e}")))?;
        let doc = stored
            .identity_doc()
            .map_err(|e| VecoError::Radicle(format!("failed to read identity doc: {e}")))?;
        if doc.is_public() != !rec.private {
            return Err(VecoError::InvalidInput(format!(
                "Radicle storage visibility for {rid} does not match repository visibility; unpublish and republish"
            )));
        }
        let doc_delegates: Vec<String> = doc.delegates().iter().map(ToString::to_string).collect();
        if !doc_delegates.is_empty() && doc_delegates != rec.radicle.delegates {
            let _ = self.store.update_repo_silent(rec.uuid, |r| {
                r.radicle.delegates = doc_delegates.clone();
                Ok(())
            });
        }
        let bare_dir = parent.bare_disk_path(&self.config.repos_dir);

        let push_ok = push_refs_to_namespace(&bare_dir, stored.path(), &nid_str)?;
        if let Err(err) = crate::radicle::cob_bridge::sync_to_heartwood(
            &bare_dir,
            &stored,
            &signer,
            &self.config.radicle.rad_home,
        ) {
            tracing::warn!(rid = %rid, error = %err, "radicle COB bridge push failed");
        }
        update_all_canonical_refs(&stored)?;
        stored
            .sign_refs(&signer)
            .map_err(|e| VecoError::Radicle(format!("failed to sign Radicle refs: {e}")))?;

        let mut announced = false;
        if rec.radicle.published {
            let mut node = Node::new(profile.home.node().join("control.sock"));
            let (has_allow_policy, has_block_policy) = profile
                .policies()
                .ok()
                .map(|p| {
                    let mut allow = false;
                    let mut blocked = false;
                    if let Ok(iter) = p.seed_policies() {
                        for e in iter.flatten() {
                            if e.rid == rid {
                                match e.policy {
                                    SeedingPolicy::Allow { .. } => allow = true,
                                    SeedingPolicy::Block => blocked = true,
                                }
                            }
                        }
                    }
                    (allow, blocked)
                })
                .unwrap_or((false, false));
            if has_block_policy && let Ok(mut policies) = profile.policies_mut() {
                let _ = policies.set_seed_policy(&rid, RadPolicy::Allow);
            }
            if let Some(explicit_scope) = scope {
                let _ = profile.seed(rid, explicit_scope, &mut node);
            } else if !has_allow_policy {
                let _ = profile.seed(rid, Scope::All, &mut node);
            }
            let _ = profile.add_inventory(rid, &mut node);
            if node.is_running() {
                if confirm_announce {
                    if !rec.private {
                        let timeout = Duration::from_secs(
                            self.config
                                .radicle
                                .limits
                                .fetch_timeout_secs
                                .unwrap_or(15)
                                .min(60),
                        );
                        if let Ok(seeds) = node.seeds_for(rid, [profile.public_key]) {
                            let synced: BTreeSet<NodeId> = seeds
                                .iter()
                                .filter(|s| s.is_synced())
                                .map(|s| s.nid)
                                .collect();
                            let unsynced: BTreeSet<NodeId> = seeds
                                .iter()
                                .filter(|s| !s.is_synced())
                                .map(|s| s.nid)
                                .collect();
                            let target = radicle::node::sync::AnnouncerConfig::public(
                                profile.public_key,
                                radicle::node::sync::ReplicationFactor::default(),
                                BTreeSet::new(),
                                synced,
                                unsynced,
                            );
                            if let Ok(announcer) = radicle::node::sync::Announcer::new(target) {
                                announced = node
                                    .announce(
                                        rid,
                                        [profile.public_key],
                                        timeout,
                                        announcer,
                                        |_, _| {},
                                    )
                                    .is_ok();
                            }
                        }
                    }
                } else {
                    announced = node.announce_refs_for(rid, [profile.public_key]).is_ok();
                }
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
            recovery,
        })
    }

    fn recover_missing_storage_repo(
        &self,
        profile: &radicle::Profile,
        rec: &RepoRecord,
        parent: &RepoPath,
        rid: RepoId,
        eff_scope: Scope,
        reinit_if_known_by_peers: bool,
    ) -> Result<(RepoId, Option<String>)> {
        let mut node = Node::new(profile.home.node().join("control.sock"));
        if profile.policies().ok().is_some_and(|p| {
            p.seed_policies().ok().is_some_and(|iter| {
                iter.flatten()
                    .any(|e| e.rid == rid && matches!(e.policy, SeedingPolicy::Block))
            })
        }) && let Ok(mut policies) = profile.policies_mut()
        {
            let _ = policies.set_seed_policy(&rid, RadPolicy::Allow);
        }
        let _ = profile.seed(rid, eff_scope, &mut node);

        if node.is_running() {
            if let Ok(report) = self.fetch_rid(&rid.to_string(), None)
                && report.ok
                && profile.storage.path_of(&rid).exists()
            {
                invalidate_rid_visibility_cache(&self.config.radicle.rad_home, rid);
                tracing::info!(repo = %parent, rid = %rid, peer = ?report.peer, "recovered Radicle storage from peer");
                return Ok((rid, Some("recovered_from_peers".to_string())));
            }
            let routing_seeds = self.routing_seed_count(rid);
            if routing_seeds > 0 && !reinit_if_known_by_peers {
                return Err(VecoError::Radicle(format!(
                    "Radicle storage missing for {rid}; seed policy restored, waiting for peer fetch ({routing_seeds} seed(s) in routing table)"
                )));
            }
        }

        let signer = load_signing_key(&self.config, profile)?;
        let new_rid = init_radicle_repository(
            profile,
            &signer,
            rec,
            parent,
            self.config.radicle.allow_private_publish,
        )?;
        let new_rid_str = new_rid.to_string();
        let local_did = Did::from(profile.public_key).to_string();
        self.store.update_repo(rec.uuid, |r| {
            r.rid = Some(new_rid_str.clone());
            r.radicle.rid = Some(new_rid_str.clone());
            if !r.radicle.delegates.contains(&local_did) {
                r.radicle.delegates.push(local_did.clone());
            }
            Ok(())
        })?;
        invalidate_rid_visibility_cache(&self.config.radicle.rad_home, rid);
        invalidate_rid_visibility_cache(&self.config.radicle.rad_home, new_rid);
        tracing::info!(repo = %parent, old_rid = %rid, new_rid = %new_rid, "reinitialized missing Radicle storage repository");
        Ok((new_rid, Some("reinitialized".to_string())))
    }

    /// Reconciles all published local Veco repositories against `RAD_HOME/storage` and node policies.
    pub fn reconcile_published_repos(
        &self,
        reinit_missing: bool,
    ) -> Result<RadicleReconcileReport> {
        if !self.config.radicle.enabled {
            return Ok(RadicleReconcileReport::default());
        }
        let profile = ensure_profile(&self.config)?;
        let mut node = Node::new(self.control_socket_path());
        let repos = self.store.list_repos()?;
        let mut report = RadicleReconcileReport::default();

        for rec in repos {
            if !rec.radicle.published {
                continue;
            }
            if rec.private
                && !(self.config.radicle.allow_private_publish && rec.radicle.private_federation)
            {
                continue;
            }
            report.total_published += 1;

            let Ok(rp) = RepoPath::parse(&rec.path) else {
                report.failed += 1;
                report.details.push(RadicleReconcileItem {
                    repo_path: rec.path.clone(),
                    rid: rec.rid.clone().or_else(|| rec.radicle.rid.clone()),
                    status: "failed".to_string(),
                    detail: Some("invalid repository path".to_string()),
                });
                continue;
            };

            let rid_opt = rec
                .rid
                .as_deref()
                .or(rec.radicle.rid.as_deref())
                .and_then(|s| RepoId::from_str(s).ok());

            if let Some(rid) = rid_opt
                && profile.storage.path_of(&rid).exists()
            {
                let has_allow = profile
                    .policies()
                    .ok()
                    .and_then(|p| p.seed_policy(&rid).ok())
                    .is_some_and(|e| matches!(e.policy, SeedingPolicy::Allow { .. }));
                if !has_allow {
                    let _ = profile.seed(rid, Scope::All, &mut node);
                }
                if node.is_running() {
                    let _ = profile.add_inventory(rid, &mut node);
                }
                report.already_present += 1;
                continue;
            }

            let res = if rid_opt.is_some() {
                self.sync_with_options(&rp, Some(Scope::All), reinit_missing)
            } else {
                self.publish_with_scope(&rp, Some(Scope::All))
                    .map(|updated| RadicleSyncReport {
                        repo_path: rp.canonical(),
                        rid: updated.rid.or(updated.radicle.rid).unwrap_or_default(),
                        pushed_to_storage: true,
                        announced_to_node: node.is_running(),
                        recovery: Some("reinitialized".to_string()),
                    })
            };

            match res {
                Ok(sync_rep) => match sync_rep.recovery.as_deref() {
                    Some("recovered_from_peers") => {
                        report.recovered_from_peers += 1;
                        report.details.push(RadicleReconcileItem {
                            repo_path: sync_rep.repo_path,
                            rid: Some(sync_rep.rid),
                            status: "recovered".to_string(),
                            detail: None,
                        });
                    }
                    Some("reinitialized") => {
                        report.reinitialized += 1;
                        report.details.push(RadicleReconcileItem {
                            repo_path: sync_rep.repo_path,
                            rid: Some(sync_rep.rid),
                            status: "reinitialized".to_string(),
                            detail: None,
                        });
                    }
                    _ => {
                        report.already_present += 1;
                    }
                },
                Err(err) => {
                    let msg = err.to_string();
                    if msg.contains("waiting for peer fetch") {
                        report.pending_peers += 1;
                        report.details.push(RadicleReconcileItem {
                            repo_path: rp.canonical(),
                            rid: rid_opt.map(|r| r.to_string()),
                            status: "pending".to_string(),
                            detail: Some(msg),
                        });
                    } else {
                        report.failed += 1;
                        report.details.push(RadicleReconcileItem {
                            repo_path: rp.canonical(),
                            rid: rid_opt.map(|r| r.to_string()),
                            status: "failed".to_string(),
                            detail: Some(msg),
                        });
                    }
                }
            }
        }

        Ok(report)
    }

    /// Spawns a startup background task that reconciles missing Radicle storage for published repos.
    pub fn spawn_startup_reconcile(self, bus: EventBus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            if !self.config.radicle.enabled {
                return;
            }
            if self.config.radicle.node_enabled {
                let wait_for_peers = !self.config.radicle.default_seeds.is_empty();
                let deadline = Instant::now() + Duration::from_secs(15);
                while Instant::now() < deadline {
                    let eng = self.clone();
                    let ready = tokio::task::spawn_blocking(move || {
                        if !eng.node_online() {
                            return false;
                        }
                        if !wait_for_peers {
                            return true;
                        }
                        eng.list_sessions()
                            .map(|s| s.iter().any(|p| p.connected))
                            .unwrap_or(false)
                    })
                    .await
                    .unwrap_or(false);
                    if ready {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }

            for attempt in 0..2 {
                let eng = self.clone();
                let res =
                    tokio::task::spawn_blocking(move || eng.reconcile_published_repos(false)).await;
                match res {
                    Ok(Ok(rep)) => {
                        let changed = rep.recovered_from_peers + rep.reinitialized;
                        if changed > 0 || rep.pending_peers > 0 || rep.failed > 0 {
                            tracing::info!(
                                total = rep.total_published,
                                present = rep.already_present,
                                recovered = rep.recovered_from_peers,
                                reinitialized = rep.reinitialized,
                                pending = rep.pending_peers,
                                failed = rep.failed,
                                "radicle published repository reconciliation finished"
                            );
                            bus.publish(VecoEvent::Radicle {
                                kind: "reconciled".to_string(),
                                rid: None,
                                remote: None,
                                detail: format!(
                                    "recovered {}, reinitialized {}, pending {}, failed {}",
                                    rep.recovered_from_peers,
                                    rep.reinitialized,
                                    rep.pending_peers,
                                    rep.failed
                                ),
                            });
                        }
                        if rep.pending_peers == 0 || attempt > 0 {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(error = %err, "radicle startup reconciliation failed");
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "radicle startup reconciliation task failed");
                        break;
                    }
                }
            }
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

        if add_did.is_none() && remove_did.is_none() {
            return Ok(rec.radicle.delegates);
        }

        let mut accepted_delegates: Option<Vec<String>> = None;
        if self.config.radicle.enabled
            && let Some(rid) = rec
                .rid
                .as_deref()
                .or(rec.radicle.rid.as_deref())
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
                    let _rev = identity
                        .update(title, "Updated delegates via veco", &new_doc)
                        .map_err(|e| {
                            VecoError::Radicle(format!(
                                "failed to commit Radicle identity revision: {e}"
                            ))
                        })?;
                    stored.set_identity_head_to(identity.head()).map_err(|e| {
                        VecoError::Radicle(format!("failed to update identity head: {e}"))
                    })?;
                    stored.sign_refs(&signer).map_err(|e| {
                        VecoError::Radicle(format!("failed to sign updated Radicle refs: {e}"))
                    })?;
                    if rec.radicle.published {
                        let mut node = Node::new(profile.home.node().join("control.sock"));
                        if node.is_running() {
                            let _ = node.announce_refs_for(rid, [profile.public_key]);
                        }
                    }
                }
                accepted_delegates = Some(
                    identity
                        .doc()
                        .delegates()
                        .iter()
                        .map(ToString::to_string)
                        .collect(),
                );
            }
        }

        let updated = self.store.update_repo(rec.uuid, |r| {
            if let Some(ref delegates) = accepted_delegates {
                r.radicle.delegates = delegates.clone();
            } else {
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
            }
            Ok(())
        })?;

        Ok(updated.radicle.delegates)
    }

    /// Updates the `xyz.radicle.project` payload (`description`, `default_branch`) on a published repository's `rad/id`.
    pub fn sync_project_metadata(&self, repo_path: &RepoPath) -> Result<()> {
        if !self.config.radicle.enabled {
            return Ok(());
        }
        let parent = repo_path.parent_repo();
        let Some(rec) = self.store.get_repo_by_path(&parent)? else {
            return Ok(());
        };
        if !rec.radicle.published
            || (rec.private
                && !(self.config.radicle.allow_private_publish && rec.radicle.private_federation))
        {
            return Ok(());
        }
        let Some(rid) = rec
            .rid
            .as_deref()
            .or(rec.radicle.rid.as_deref())
            .and_then(|s| RepoId::from_str(s).ok())
        else {
            return Ok(());
        };
        let _lock = sync_lock_for_rid(&self.config.radicle.rad_home, rid)?;
        let profile = ensure_profile(&self.config)?;
        if !profile.storage.path_of(&rid).exists() {
            return Ok(());
        }
        let signer = load_signing_key(&self.config, &profile)?;
        let stored = profile
            .storage
            .repository_mut(rid)
            .map_err(|e| VecoError::Radicle(format!("failed to open Radicle repository: {e}")))?;
        let mut identity = Identity::load_mut(&stored, &signer)
            .map_err(|e| VecoError::Radicle(format!("failed to load Radicle identity COB: {e}")))?;
        if identity.doc().is_public() != !rec.private {
            return Ok(());
        }
        let proj_name = ProjectName::try_from(parent.name().as_str().to_string())
            .map_err(|e| VecoError::Radicle(format!("invalid Radicle project name: {e}")))?;
        let branch_name = BranchName::try_from(rec.default_branch.as_str())
            .map_err(|e| VecoError::Radicle(format!("invalid Radicle default branch: {e}")))?;
        let project = Project::new(proj_name, rec.description.clone(), branch_name)
            .map_err(|errs| VecoError::Radicle(format!("invalid project payload: {errs:?}")))?;
        let project_val = serde_json::to_value(&project)
            .map_err(|e| VecoError::Radicle(format!("failed to serialize project payload: {e}")))?;
        let new_doc = identity
            .doc()
            .clone()
            .with_edits(|raw| {
                let _ = raw.payload.insert(
                    radicle::identity::doc::PayloadId::project().clone(),
                    radicle::identity::doc::Payload::from(project_val),
                );
            })
            .map_err(|e| VecoError::Radicle(format!("invalid identity edit: {e}")))?;
        if &new_doc != identity.doc() {
            let title = Title::new("Update project metadata")
                .map_err(|e| VecoError::Radicle(format!("invalid title: {e}")))?;
            let _ = identity
                .update(title, "Updated project metadata via veco", &new_doc)
                .map_err(|e| VecoError::Radicle(format!("identity update failed: {e}")))?;
            stored
                .set_identity_head_to(identity.head())
                .map_err(|e| VecoError::Radicle(format!("failed to update identity head: {e}")))?;
            if let Err(err) = update_all_canonical_refs(&stored) {
                tracing::warn!(rid = %rid, error = %err, "failed to refresh canonical refs after metadata sync");
            }
            stored
                .sign_refs(&signer)
                .map_err(|e| VecoError::Radicle(format!("failed to sign refs: {e}")))?;
            let mut node = Node::new(profile.home.node().join("control.sock"));
            if node.is_running() {
                let _ = node.announce_refs_for(rid, [profile.public_key]);
            }
        }
        Ok(())
    }

    /// Spawns the in-process Tokio listener reacting to Git pushes and COB updates.
    pub fn spawn_event_listener(self, bus: EventBus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut rx = bus.subscribe();
            loop {
                let event = match rx.recv().await {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                        tracing::warn!(missed, "radicle event listener lagged behind event bus");
                        continue;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                };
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
                    && (!rec.private
                        || (self.config.radicle.allow_private_publish
                            && rec.radicle.private_federation))
                    && let Ok(rp) = RepoPath::parse(&rec.path)
                {
                    let eng = self.clone();
                    tokio::spawn(async move {
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Err(err) = eng.sync(&rp) {
                                tracing::warn!(repo = %rp, error = %err, "automatic radicle sync failed");
                            }
                        })
                        .await;
                    });
                }
            }
        })
    }

    /// Spawns a background listener reacting to inbound `radicle-node` P2P events and publishing them to `bus`.
    pub fn spawn_p2p_event_listener(self, bus: EventBus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            if !self.config.radicle.enabled || !self.config.radicle.node_enabled {
                return;
            }
            let rt_handle = tokio::runtime::Handle::current();
            loop {
                let started = Instant::now();
                let eng = self.clone();
                let bus_cl = bus.clone();
                let handle = rt_handle.clone();
                let res = tokio::task::spawn_blocking(move || -> bool {
                    let sock = eng.control_socket_path();
                    if !sock.exists() {
                        return false;
                    }
                    let node = Node::new(sock);
                    let Ok(events) = node.subscribe(Duration::from_secs(60)) else {
                        return false;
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
                                bus_cl.publish(VecoEvent::Radicle {
                                    kind: "refs_fetched".to_string(),
                                    rid: Some(rid_str.clone()),
                                    remote: Some(remote.to_string()),
                                    detail: format!("fetched {} refs", updated.len()),
                                });
                                let pull_eng = eng.clone();
                                handle.spawn_blocking(move || {
                                    if let Ok(repos) = pull_eng.store.list_repos() {
                                        for rec in repos {
                                            let matches = rec.radicle.published
                                                && (!rec.private
                                                    || (pull_eng.config.radicle.allow_private_publish
                                                        && rec.radicle.private_federation))
                                                && (rec.rid.as_deref() == Some(rid_str.as_str())
                                                    || rec.radicle.rid.as_deref()
                                                        == Some(rid_str.as_str()));
                                            if matches {
                                                let _ = pull_eng.store.update_repo_silent(
                                                    rec.uuid,
                                                    |r| {
                                                        r.radicle.last_sync_at = Some(Utc::now());
                                                        Ok(())
                                                    },
                                                );
                                                if let Ok(rp) = RepoPath::parse(&rec.path)
                                                    && let Ok(profile) =
                                                        ensure_profile(&pull_eng.config)
                                                    && let Ok(stored) =
                                                        profile.storage.repository(rid)
                                                {
                                                    let bare = rp
                                                        .parent_repo()
                                                        .bare_disk_path(&pull_eng.config.repos_dir);
                                                    let local_did =
                                                        Did::from(profile.public_key).to_string();
                                                    if let Err(err) =
                                                        crate::radicle::cob_bridge::pull_from_heartwood(
                                                            &bare,
                                                            &stored,
                                                            &local_did,
                                                            &pull_eng.config.radicle.rad_home,
                                                        )
                                                    {
                                                        tracing::warn!(
                                                            rid = %rid_str,
                                                            error = %err,
                                                            "radicle COB bridge pull failed"
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                    }
                                });
                            }
                            Ok(NodeEvent::RefsSynced { remote, rid, at }) => {
                                bus_cl.publish(VecoEvent::Radicle {
                                    kind: "refs_synced".to_string(),
                                    rid: Some(rid.to_string()),
                                    remote: Some(remote.to_string()),
                                    detail: format!("synced at {at}"),
                                });
                            }
                            Ok(NodeEvent::SeedDiscovered { rid, nid }) => {
                                bus_cl.publish(VecoEvent::Radicle {
                                    kind: "seed_discovered".to_string(),
                                    rid: Some(rid.to_string()),
                                    remote: Some(nid.to_string()),
                                    detail: "seed discovered".to_string(),
                                });
                            }
                            Ok(NodeEvent::SeedDropped { rid, nid }) => {
                                bus_cl.publish(VecoEvent::Radicle {
                                    kind: "seed_dropped".to_string(),
                                    rid: Some(rid.to_string()),
                                    remote: Some(nid.to_string()),
                                    detail: "seed dropped".to_string(),
                                });
                            }
                            Ok(NodeEvent::PeerConnected { nid }) => {
                                bus_cl.publish(VecoEvent::Radicle {
                                    kind: "peer_connected".to_string(),
                                    rid: None,
                                    remote: Some(nid.to_string()),
                                    detail: "peer connected".to_string(),
                                });
                            }
                            Ok(NodeEvent::PeerDisconnected { nid, reason }) => {
                                bus_cl.publish(VecoEvent::Radicle {
                                    kind: "peer_disconnected".to_string(),
                                    rid: None,
                                    remote: Some(nid.to_string()),
                                    detail: reason,
                                });
                            }
                            Ok(NodeEvent::LocalRefsAnnounced { rid, .. }) => {
                                bus_cl.publish(VecoEvent::Radicle {
                                    kind: "local_refs_announced".to_string(),
                                    rid: Some(rid.to_string()),
                                    remote: None,
                                    detail: "local refs announced".to_string(),
                                });
                            }
                            Ok(_) => {}
                            Err(err) => {
                                let msg = err.to_string().to_ascii_lowercase();
                                if msg.contains("timed out")
                                    || msg.contains("would block")
                                    || msg.contains("temporarily unavailable")
                                    || msg.contains("os error 11")
                                {
                                    return true;
                                }
                                tracing::debug!(error = %err, "radicle P2P event stream ended");
                                return false;
                            }
                        }
                    }
                    false
                })
                .await;
                match res {
                    Ok(true) => {
                        if started.elapsed() < Duration::from_secs(5) {
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                        continue;
                    }
                    Ok(false) => tokio::time::sleep(Duration::from_secs(5)).await,
                    Err(_) => break,
                }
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
    allow_private_publish: bool,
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

    if rec.private && !allow_private_publish {
        return Err(VecoError::Forbidden(
            "private repositories cannot be initialized in Radicle".into(),
        ));
    }
    let local_did = Did::from(profile.public_key);
    let visibility = if rec.private {
        Visibility::private([local_did])
    } else {
        Visibility::Public
    };
    let mut doc = Doc::initial(project, local_did, visibility);
    let extra_delegates: Vec<Did> = rec
        .radicle
        .delegates
        .iter()
        .filter_map(|s| Did::from_str(s.trim()).ok())
        .filter(|d| *d != local_did)
        .collect();
    if !extra_delegates.is_empty()
        && let Ok(edited) = doc.clone().with_edits(|raw| {
            for d in extra_delegates {
                raw.delegate(d);
            }
        })
    {
        doc = edited;
    }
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

fn update_all_canonical_refs(stored: &RadRepository) -> Result<()> {
    let Ok(doc) = stored.identity_doc() else {
        return Ok(());
    };
    let Ok(crefs) = doc.canonical_refs() else {
        return Ok(());
    };
    let mut direct: Vec<(radicle::git::fmt::Qualified<'static>, radicle::git::Oid)> = Vec::new();
    if let Ok((branch, head)) = stored.canonical_head() {
        direct.push((branch.to_owned(), head));
    }
    let mut candidate_refs: BTreeSet<String> = BTreeSet::new();
    if let Ok(raw_rules) = serde_json::to_value(crefs.rules())
        && let Some(map) = raw_rules.as_object()
    {
        let mut remote_refs: Option<BTreeSet<String>> = None;
        for raw_pat in map.keys() {
            let pat = if raw_pat.starts_with("refs/") {
                raw_pat.clone()
            } else {
                format!("refs/{raw_pat}")
            };
            if !pat.contains('*') {
                candidate_refs.insert(pat);
                continue;
            }
            let all_refs = remote_refs.get_or_insert_with(|| {
                let mut set = BTreeSet::new();
                if let Ok(remotes) = stored.remotes() {
                    for (_, remote) in remotes.flatten() {
                        for (r, _) in remote.refs.iter() {
                            set.insert(r.as_str().to_string());
                        }
                    }
                }
                set
            });
            for r in all_refs.iter() {
                if glob_matches(&pat, r) {
                    candidate_refs.insert(r.clone());
                }
            }
        }
    }
    for cand in candidate_refs {
        if let Ok(refstr) = radicle::git::fmt::RefString::try_from(cand.as_str())
            && let Ok((qualified, oid)) = stored.canonical_ref(&refstr)
            && !direct.iter().any(|(q, _)| q == &qualified)
        {
            direct.push((qualified, oid));
        }
    }
    let refs_view: Vec<(&radicle::git::fmt::Qualified<'_>, radicle::git::Oid)> =
        direct.iter().map(|(q, o)| (q, *o)).collect();
    if let Err(err) =
        stored.update_canonical_refs(crefs.symbolic(), refs_view, "set-canonical from veco")
    {
        tracing::warn!(rid = %stored.id, error = %err, "failed to update Radicle canonical refs");
    }
    Ok(())
}

pub(crate) fn glob_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn run_import_git_fetch(bare_dir: &Path, storage_dir: &Path, spec: &str) -> Result<()> {
    let out = Command::new("git")
        .env("LC_ALL", "C")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("fetch")
        .arg("--quiet")
        .arg(storage_dir)
        .arg(spec)
        .output()?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("couldn't find remote ref") || stderr.contains("does not match any") {
        return Ok(());
    }
    Err(VecoError::Radicle(format!(
        "git fetch failed during Radicle import ({spec}): {}",
        stderr.trim()
    )))
}

fn push_refs_to_namespace(bare_dir: &Path, storage_dir: &Path, nid: &str) -> Result<bool> {
    let specs = [
        format!("+refs/heads/*:refs/namespaces/{nid}/refs/heads/*"),
        format!("+refs/tags/*:refs/namespaces/{nid}/refs/tags/*"),
    ];

    let mut pushed_any = false;
    for spec in &specs {
        let out = Command::new("git")
            .env("LC_ALL", "C")
            .arg("--git-dir")
            .arg(bare_dir)
            .arg("push")
            .arg("--quiet")
            .arg("--prune")
            .arg(storage_dir)
            .arg(spec)
            .output()?;
        if out.status.success() {
            pushed_any = true;
            continue;
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("src refspec") && stderr.contains("does not match any") {
            if let Some((_, dst_glob)) = spec.split_once(':')
                && let Some(prefix) = dst_glob.strip_suffix('*')
            {
                prune_storage_prefix(storage_dir, prefix);
            }
            continue;
        }
        return Err(VecoError::Radicle(format!(
            "failed to push refs into Radicle storage: {}",
            stderr.trim()
        )));
    }
    Ok(pushed_any)
}

fn prune_storage_prefix(storage_dir: &Path, prefix: &str) {
    let Ok(out) = Command::new("git")
        .env("LC_ALL", "C")
        .arg("--git-dir")
        .arg(storage_dir)
        .args(["for-each-ref", "--format=%(refname)", prefix])
        .output()
    else {
        return;
    };
    if !out.status.success() {
        return;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let r = line.trim();
        if !r.is_empty() {
            let _ = Command::new("git")
                .env("LC_ALL", "C")
                .arg("--git-dir")
                .arg(storage_dir)
                .args(["update-ref", "-d", "--", r])
                .status();
        }
    }
}

fn address_mode_label(mode: RadicleAddressMode) -> &'static str {
    match mode {
        RadicleAddressMode::Drop => "drop",
        RadicleAddressMode::Forward => "forward",
        RadicleAddressMode::Proxy => "proxy",
    }
}

pub(crate) fn parse_rad_scope(raw: Option<&str>) -> Result<Option<Scope>> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some("all") => Ok(Some(Scope::All)),
        Some("followed") => Ok(Some(Scope::Followed)),
        Some(other) => Err(VecoError::InvalidInput(format!(
            "invalid radicle scope '{other}' (expected 'followed' or 'all')"
        ))),
    }
}

pub(crate) fn parse_node_id(raw: &str) -> Result<NodeId> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("did:key:").unwrap_or(trimmed);
    NodeId::from_str(stripped)
        .map_err(|e| VecoError::InvalidInput(format!("invalid Radicle NodeId '{raw}': {e}")))
}

fn revision_to_proposal(rev: &radicle::cob::identity::Revision) -> RadicleIdentityProposal {
    let state = match rev.state {
        radicle::cob::identity::State::Active => "active",
        radicle::cob::identity::State::Accepted => "accepted",
        radicle::cob::identity::State::Rejected(_) => "rejected",
        radicle::cob::identity::State::Redacted(_) => "redacted",
    };
    RadicleIdentityProposal {
        id: rev.id.to_string(),
        title: rev.title.to_string(),
        description: rev.description.clone(),
        state: state.to_string(),
        author: rev.author.id().to_string(),
        timestamp: rev.timestamp.as_secs(),
        threshold: rev.doc.threshold(),
        delegates: rev
            .doc
            .delegates()
            .iter()
            .map(ToString::to_string)
            .collect(),
        visibility: if rev.doc.is_public() {
            "public".to_string()
        } else {
            "private".to_string()
        },
        accept_count: rev.signatures().count(),
    }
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

pub(crate) fn dir_size_bytes(path: &Path) -> u64 {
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

#[cfg(test)]
mod tests {
    use super::glob_matches;

    #[test]
    fn glob_matches_supports_multi_wildcard_patterns() {
        assert!(glob_matches("refs/heads/*", "refs/heads/main"));
        assert!(glob_matches(
            "refs/heads/*/release/*",
            "refs/heads/team/release/v1"
        ));
        assert!(glob_matches("a*b*c", "axxxbyyyc"));
        assert!(!glob_matches("refs/heads/*/release/*", "refs/tags/v1"));
        assert!(!glob_matches("a*b*c", "axxxbyyy"));
    }
}
