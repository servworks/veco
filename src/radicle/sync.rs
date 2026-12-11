//! Radicle P2P storage sync, publishing, delegate management, and `radicle-node` integration.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, VecoEvent};
use crate::path::RepoPath;
use crate::store::{RepoRecord, StateStore, write_atomic};

/// Global or per-repository Radicle status snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadicleStatus {
    /// Whether Radicle integration is enabled in config.
    pub enabled: bool,
    /// Configured `RAD_HOME` path.
    pub rad_home: PathBuf,
    /// Local Radicle node ID (`z6Mk...`).
    pub nid: String,
    /// Whether `radicle-node`'s control socket is reachable.
    pub node_online: bool,
    /// Configured default seed nodes.
    pub seeds: Vec<String>,
    /// Optional per-repo details when queried with a repository path.
    #[serde(default)]
    pub repo: Option<RadicleRepoStatus>,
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

/// Result of syncing a repository with Radicle storage and `radicle-node`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadicleSyncReport {
    /// Canonical repository path.
    pub repo_path: String,
    /// Radicle repository ID.
    pub rid: String,
    /// Whether refs and COBs were pushed to `RAD_HOME/storage/<rid>`.
    pub pushed_to_storage: bool,
    /// Whether `radicle-node` was announced over P2P.
    pub announced_to_node: bool,
}

/// Native Radicle P2P & storage engine integrated with veco's event bus.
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

    /// Returns the local Radicle node ID (`rad self --nid` or deterministic local veco NID).
    pub fn nid(&self) -> Result<String> {
        if !self.config.radicle.enabled {
            return Err(VecoError::InvalidInput(
                "radicle integration is disabled".to_string(),
            ));
        }
        if let Ok(out) = Command::new("rad")
            .env("RAD_HOME", &self.config.radicle.rad_home)
            .args(["self", "--nid"])
            .output()
            && out.status.success()
        {
            let nid = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !nid.is_empty() {
                return Ok(nid);
            }
        }

        // Fall back to a stable local NID persisted under RAD_HOME/keys/veco_nid.
        let nid_file = self.config.radicle.rad_home.join("keys").join("veco_nid");
        if nid_file.exists() {
            let text = fs::read_to_string(&nid_file)?.trim().to_string();
            if !text.is_empty() {
                return Ok(text);
            }
        }

        let mut hasher = Sha256::new();
        hasher.update(uuid::Uuid::new_v4().as_bytes());
        let digest = hex::encode(hasher.finalize());
        let nid = format!("z6Mk{}", &digest[..44]);
        write_atomic(&nid_file, format!("{nid}\n").as_bytes(), true)?;
        Ok(nid)
    }

    /// Checks whether `radicle-node`'s control socket is present.
    pub fn node_online(&self) -> bool {
        if !self.config.radicle.enabled {
            return false;
        }
        let sock = self
            .config
            .radicle
            .rad_home
            .join("node")
            .join("control.sock");
        sock.exists()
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

        Ok(RadicleStatus {
            enabled: self.config.radicle.enabled,
            rad_home: self.config.radicle.rad_home.clone(),
            nid,
            node_online: self.node_online(),
            seeds: self.config.radicle.default_seeds.clone(),
            repo,
        })
    }

    /// Publishes a repository to Radicle storage and announces it when `radicle-node` is running.
    pub fn publish(&self, repo_path: &RepoPath) -> Result<RepoRecord> {
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        let nid = self.nid()?;
        let default_delegate = format!("did:key:{nid}");

        let rid = rec
            .rid
            .clone()
            .or_else(|| rec.radicle.rid.clone())
            .unwrap_or_else(|| derive_rid(rec.uuid));

        let storage_dir = self.storage_repo_dir(&rid);
        if !storage_dir.exists() {
            init_radicle_storage_dir(&storage_dir, &rec.default_branch)?;
        }

        let updated = self.store.update_repo(rec.uuid, |r| {
            r.rid = Some(rid.clone());
            r.radicle.rid = Some(rid.clone());
            r.radicle.published = true;
            if r.radicle.delegates.is_empty() {
                r.radicle.delegates.push(default_delegate.clone());
            }
            Ok(())
        })?;

        let _ = self.sync(&parent)?;
        self.store
            .get_repo_by_uuid(updated.uuid)?
            .ok_or_else(|| VecoError::Internal("repo vanished after publish".into()))
    }

    /// Withdraws a repository from public Radicle P2P announcements while keeping all local COBs intact.
    pub fn unpublish(&self, repo_path: &RepoPath) -> Result<RepoRecord> {
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        self.store.update_repo(rec.uuid, |r| {
            r.radicle.published = false;
            Ok(())
        })
    }

    /// Synchronizes branches, tags, and native COBs between the bare repo and `RAD_HOME/storage/<rid>`.
    pub fn sync(&self, repo_path: &RepoPath) -> Result<RadicleSyncReport> {
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        let rid = rec
            .rid
            .clone()
            .or_else(|| rec.radicle.rid.clone())
            .ok_or_else(|| {
                VecoError::InvalidInput(format!(
                    "repository '{parent}' is not published to Radicle yet"
                ))
            })?;

        let bare_dir = parent.bare_disk_path(&self.config.repos_dir);
        let storage_dir = self.storage_repo_dir(&rid);
        if !storage_dir.exists() {
            init_radicle_storage_dir(&storage_dir, &rec.default_branch)?;
        }

        // Push code refs and native COB refs directly into Radicle storage.
        let push_ok = push_refs_to_storage(&bare_dir, &storage_dir)?;
        // Pull any incoming P2P COB or branch updates back into the bare repo.
        let _ = pull_refs_from_storage(&storage_dir, &bare_dir);

        // Announce via `rad sync --announce` when `radicle-node` is online and repo is published.
        let announced = if rec.radicle.published && self.node_online() {
            Command::new("rad")
                .env("RAD_HOME", &self.config.radicle.rad_home)
                .args(["sync", "--announce", &rid])
                .status()
                .is_ok_and(|s| s.success())
        } else {
            false
        };

        self.store.update_repo(rec.uuid, |r| {
            r.radicle.last_sync_at = Some(Utc::now());
            Ok(())
        })?;

        Ok(RadicleSyncReport {
            repo_path: parent.canonical(),
            rid,
            pushed_to_storage: push_ok,
            announced_to_node: announced,
        })
    }

    /// Lists or modifies Radicle delegate DIDs for a repository.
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
        let updated = self.store.update_repo(rec.uuid, |r| {
            if let Some(did) = add {
                let d = did.trim().to_string();
                if !d.is_empty() && !r.radicle.delegates.contains(&d) {
                    r.radicle.delegates.push(d);
                }
            }
            if let Some(did) = remove {
                let d = did.trim();
                r.radicle.delegates.retain(|x| x != d);
            }
            Ok(())
        })?;

        // Invoke `rad id update` when `radicle-node` is running and repo has a real rid.
        if updated.radicle.published
            && self.node_online()
            && let Some(ref rid) = updated.rid
            && let Some(did) = add
        {
            let _ = Command::new("rad")
                .env("RAD_HOME", &self.config.radicle.rad_home)
                .args(["id", "update", "--repo", rid, "--delegate", did])
                .status();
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
                    && let Ok(rp) = RepoPath::parse(&rec.path)
                {
                    let eng = self.clone();
                    let _ = tokio::task::spawn_blocking(move || eng.sync(&rp)).await;
                }
            }
        })
    }

    fn storage_repo_dir(&self, rid: &str) -> PathBuf {
        let bare_id = rid.strip_prefix("rad:").unwrap_or(rid);
        self.config.radicle.rad_home.join("storage").join(bare_id)
    }
}

fn init_radicle_storage_dir(storage_dir: &Path, default_branch: &str) -> Result<()> {
    if let Some(parent) = storage_dir.parent() {
        fs::create_dir_all(parent)?;
    }
    let out = Command::new("git")
        .arg("init")
        .arg("--bare")
        .arg("--initial-branch")
        .arg(default_branch)
        .arg(storage_dir)
        .output()?;
    if !out.status.success() {
        return Err(VecoError::Radicle(format!(
            "failed to init Radicle storage repo: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Derives a deterministic `rad:` repository identifier from a repository UUID.
fn derive_rid(uuid: uuid::Uuid) -> String {
    let mut hasher = Sha256::new();
    hasher.update(uuid.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("rad:z{}", &digest[..28])
}

fn push_refs_to_storage(bare_dir: &Path, storage_dir: &Path) -> Result<bool> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("push")
        .arg("--quiet")
        .arg(storage_dir)
        .arg("refs/heads/*:refs/heads/*")
        .arg("refs/tags/*:refs/tags/*")
        .arg("refs/cobs/*:refs/cobs/*")
        .output()?;
    // Empty repos have no matching refs yet; exit code 0 or empty refspec is valid.
    if out.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("src refspec") && stderr.contains("does not match any") {
        // Push existing namespaces individually so partial repos still sync cleanly.
        let mut pushed_any = false;
        for spec in [
            "refs/heads/*:refs/heads/*",
            "refs/tags/*:refs/tags/*",
            "refs/cobs/*:refs/cobs/*",
        ] {
            let st = Command::new("git")
                .arg("--git-dir")
                .arg(bare_dir)
                .arg("push")
                .arg("--quiet")
                .arg(storage_dir)
                .arg(spec)
                .output()?;
            if st.status.success() {
                pushed_any = true;
            }
        }
        return Ok(pushed_any);
    }
    Err(VecoError::Radicle(format!(
        "failed to sync refs to Radicle storage: {}",
        stderr.trim()
    )))
}

fn pull_refs_from_storage(storage_dir: &Path, bare_dir: &Path) -> Result<()> {
    for spec in ["refs/cobs/*:refs/cobs/*", "refs/heads/*:refs/heads/*"] {
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(bare_dir)
            .arg("fetch")
            .arg("--quiet")
            .arg(storage_dir)
            .arg(spec)
            .output()?;
    }
    Ok(())
}
