//! Embedded Radicle storage sync, publishing, signed delegate updates, and in-process node IPC.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use chrono::Utc;
use radicle::cob::Title;
use radicle::cob::identity::Identity;
use radicle::crypto::Signer as _;
use radicle::git::BranchName;
use radicle::identity::project::{Project, ProjectName};
use radicle::identity::{Did, Doc, RepoId, Visibility};
use radicle::node::policy::Scope;
use radicle::node::{Handle as _, Node};
use radicle::storage::git::Repository as RadRepository;
use radicle::storage::{
    ReadRepository as _, ReadStorage as _, SignRepository as _, WriteRepository as _,
    WriteStorage as _,
};
use serde::{Deserialize, Serialize};

use crate::config::VecoConfig;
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

        Ok(RadicleStatus {
            enabled: self.config.radicle.enabled,
            rad_home: self.config.radicle.rad_home.clone(),
            nid,
            node_online: self.node_online(),
            seeds: self.config.radicle.default_seeds.clone(),
            repo,
        })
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

        if rec.private && !self.config.radicle.allow_private_publish {
            return Err(VecoError::Forbidden(
                "refusing to publish private repository to Radicle P2P (public repositories only; local native COBs remain available without P2P)".into(),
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
        if rec.private && !self.config.radicle.allow_private_publish {
            return Err(VecoError::Forbidden(
                "refusing to sync private repository to Radicle P2P".into(),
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

        let _ = stored.set_canonical_symbolic_refs("set-canonical from veco");
        let _ = stored.set_default_branch_to_canonical_head();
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

        self.store.update_repo(rec.uuid, |r| {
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
                    && (!rec.private || self.config.radicle.allow_private_publish)
                    && let Ok(rp) = RepoPath::parse(&rec.path)
                {
                    let eng = self.clone();
                    let _ = tokio::task::spawn_blocking(move || eng.sync(&rp)).await;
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

    let local_did = Did::from(profile.public_key);
    let visibility = if rec.private {
        Visibility::private([local_did])
    } else {
        Visibility::Public
    };
    let doc = Doc::initial(project, local_did, visibility);
    let (stored, identity_oid) = RadRepository::init(&doc, &profile.storage, signer)
        .map_err(|e| VecoError::Radicle(format!("failed to initialize Radicle repository: {e}")))?;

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
