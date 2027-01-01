//! Bare Git repository lifecycle, nested folder management, and trash-can operations.

pub mod archive;
pub mod highlight;
pub mod lang;
pub mod merge;
pub mod read;
pub mod search;
pub mod summary;
pub mod symbols;
pub mod verify;
pub mod write;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::acl::Policy;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, VecoEvent};
use crate::path::{NamespacePath, RepoPath};
use crate::store::{RadicleRepoConfig, RepoRecord, StateStore, TrashEntry};

/// Entry returned by `folder ls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderEntry {
    /// Entry name (without `.git` suffix for repos).
    pub name: String,
    /// Full canonical path.
    pub path: String,
    /// Kind: `"folder"` or `"repo"`.
    pub kind: String,
    /// Whether a folder entry has an attached sibling `<name>.git` container repository.
    #[serde(default)]
    pub has_repo: bool,
}

/// Outcome of synchronizing a forked repository with its upstream parent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkSyncReport {
    /// Forked repository canonical path.
    pub repo_path: String,
    /// Upstream parent repository canonical path.
    pub upstream_path: String,
    /// Synchronized branch name.
    pub branch: String,
    /// Sync status (`up_to_date`, `fast_forwarded`, or `diverged`).
    pub status: String,
    /// Previous local tip SHA (if any).
    #[serde(default)]
    pub old_oid: Option<String>,
    /// Upstream tip SHA.
    pub upstream_oid: String,
}

/// Manages bare repositories and nested folder trees on disk in sync with `StateStore`.
#[derive(Debug, Clone)]
pub struct RepoManager {
    config: VecoConfig,
    store: StateStore,
    bus: EventBus,
}

impl RepoManager {
    /// Creates a new repository manager.
    pub fn new(config: VecoConfig, store: StateStore, bus: EventBus) -> Self {
        Self { config, store, bus }
    }

    /// Returns the underlying repository root directory.
    pub fn repos_dir(&self) -> &Path {
        &self.config.repos_dir
    }

    /// Returns the underlying state store.
    pub fn store(&self) -> &StateStore {
        &self.store
    }

    /// Returns the event bus.
    pub fn bus(&self) -> &EventBus {
        &self.bus
    }

    /// Initializes a new empty bare Git repository with hidden internal refs (no auto README).
    pub fn create_repo(
        &self,
        repo_path: &RepoPath,
        private: Option<bool>,
        description: Option<&str>,
        default_branch: Option<&str>,
    ) -> Result<RepoRecord> {
        if repo_path.is_wiki() {
            return Err(VecoError::InvalidPath(
                "cannot create a standalone wiki repository".to_string(),
            ));
        }
        if repo_path.is_root_repo() && crate::path::is_reserved_root_name(repo_path.name().as_str())
        {
            return Err(VecoError::InvalidPath(format!(
                "repository name '{}' is reserved",
                repo_path.name()
            )));
        }

        let owner = repo_path.owner().to_lower();
        if !self.store.root_namespace_exists(&owner)? {
            return Err(VecoError::NotFound(format!(
                "owner namespace does not exist: {owner}"
            )));
        }

        let disk_path = repo_path.bare_disk_path(&self.config.repos_dir);
        if disk_path.exists() {
            return Err(VecoError::Conflict(format!(
                "repository directory already exists on disk: {}",
                repo_path.canonical()
            )));
        }
        if self.store.get_repo_by_path(repo_path)?.is_some() {
            return Err(VecoError::Conflict(format!(
                "repository already exists: {}",
                repo_path.canonical()
            )));
        }

        let policy = Policy::load_or_default(&self.config.policy_path())?;
        let (policy_private, policy_branch) = policy.resolve_folder_defaults(repo_path);

        let branch = default_branch
            .filter(|b| !b.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                if !policy_branch.is_empty() {
                    policy_branch
                } else {
                    self.config.default_branch.clone()
                }
            });

        write::validate_ref_short_name(&branch)?;
        init_bare_git_dir(&disk_path, &branch)?;

        let now = Utc::now();
        let record = RepoRecord {
            uuid: Uuid::new_v4(),
            path: repo_path.canonical(),
            rid: None,
            private: private.unwrap_or(policy_private || self.config.private_by_default),
            archived: false,
            is_template: false,
            description: description.unwrap_or("").to_string(),
            website: String::new(),
            default_branch: branch,
            topics: Vec::new(),
            stars: Vec::new(),
            watchers: Vec::new(),
            forked_from: None,
            has_wiki: false,
            webhooks: Vec::new(),
            mirrors: Vec::new(),
            radicle: RadicleRepoConfig::default(),
            ci_statuses: Vec::new(),
            release_links: Vec::new(),
            release_meta: std::collections::BTreeMap::new(),
            deployments: Vec::new(),
            labels: Vec::new(),
            milestones: Vec::new(),
            primary_language: None,
            primary_language_color: None,
            primary_language_oid: None,
            pushed_at: None,
            created_at: now,
            updated_at: now,
        };

        if let Err(err) = self.store.insert_repo(record.clone()) {
            let _ = fs::remove_dir_all(&disk_path);
            return Err(err);
        }

        self.bus.publish(VecoEvent::RepoCreated {
            repo_uuid: record.uuid,
            repo_path: record.path.clone(),
        });
        Ok(record)
    }

    /// Ensures the sibling `.wiki.git` bare repository exists for an active repository.
    pub fn ensure_wiki_repo(&self, repo_path: &RepoPath) -> Result<PathBuf> {
        let parent = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        let wiki_disk = parent.wiki_repo().bare_disk_path(&self.config.repos_dir);
        if !wiki_disk.exists() {
            init_bare_git_dir(&wiki_disk, &rec.default_branch)?;
        }
        if !rec.has_wiki {
            self.store.update_repo(rec.uuid, |r| {
                r.has_wiki = true;
                Ok(())
            })?;
        }
        Ok(wiki_disk)
    }

    /// Moves or renames a repository across folders or owners (revoking deploy keys on transfer).
    pub fn move_repo(&self, src: &RepoPath, dst: &RepoPath) -> Result<RepoRecord> {
        if src.is_wiki() || dst.is_wiki() {
            return Err(VecoError::InvalidPath(
                "move the parent repository rather than the wiki".to_string(),
            ));
        }

        let rec = self
            .store
            .get_repo_by_path(src)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {src}")))?;
        let dst_owner = dst.owner().to_lower();
        if !self.store.root_namespace_exists(&dst_owner)? {
            return Err(VecoError::NotFound(format!(
                "destination owner namespace does not exist: {dst_owner}"
            )));
        }
        if self.store.get_repo_by_path(dst)?.is_some() {
            return Err(VecoError::Conflict(format!(
                "destination repository already exists: {dst}"
            )));
        }

        let src_disk = src.bare_disk_path(&self.config.repos_dir);
        let dst_disk = dst.bare_disk_path(&self.config.repos_dir);
        if dst_disk.exists() {
            return Err(VecoError::Conflict(format!(
                "destination directory already exists on disk: {dst}"
            )));
        }
        if let Some(parent) = dst_disk.parent() {
            fs::create_dir_all(parent)?;
        }

        move_dir(&src_disk, &dst_disk)?;

        // Move sibling wiki repository if present.
        let src_wiki = src.wiki_repo().bare_disk_path(&self.config.repos_dir);
        if src_wiki.exists() {
            let dst_wiki = dst.wiki_repo().bare_disk_path(&self.config.repos_dir);
            move_dir(&src_wiki, &dst_wiki)?;
        }

        let owner_changed = src.owner().to_lower() != dst_owner;
        if owner_changed {
            self.store.revoke_repo_deploy_keys(rec.uuid)?;
        }

        let old_path = rec.path.clone();
        let updated = self.store.update_repo(rec.uuid, |r| {
            r.path = dst.canonical();
            Ok(())
        })?;
        let _ = crate::jj::store::update_git_target(&self.config.state_dir, rec.uuid, &dst_disk);
        let policy_path = self.config.policy_path();
        if policy_path.exists() {
            crate::acl::Policy::mutate_locked(&self.config.state_dir, &policy_path, |p| {
                p.migrate_repo_rules(&old_path, &updated.path, owner_changed);
                Ok(())
            })?;
        }

        self.bus.publish(VecoEvent::RepoMoved {
            repo_uuid: updated.uuid,
            old_path,
            new_path: updated.path.clone(),
        });
        Ok(updated)
    }

    /// Forks an existing bare repository to a new target path.
    pub fn fork_repo(
        &self,
        src: &RepoPath,
        dst: &RepoPath,
        private: Option<bool>,
    ) -> Result<RepoRecord> {
        let src_rec = self
            .store
            .get_repo_by_path(src)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {src}")))?;
        let dst_owner = dst.owner().to_lower();
        if !self.store.root_namespace_exists(&dst_owner)? {
            return Err(VecoError::NotFound(format!(
                "destination owner namespace does not exist: {dst_owner}"
            )));
        }
        if self.store.get_repo_by_path(dst)?.is_some() {
            return Err(VecoError::Conflict(format!(
                "destination repository already exists: {dst}"
            )));
        }

        let src_disk = src.bare_disk_path(&self.config.repos_dir);
        let dst_disk = dst.bare_disk_path(&self.config.repos_dir);
        if let Some(parent) = dst_disk.parent() {
            fs::create_dir_all(parent)?;
        }

        let out = Command::new("git")
            .arg("clone")
            .arg("--bare")
            .arg("--no-hardlinks")
            .arg(&src_disk)
            .arg(&dst_disk)
            .output()?;
        if !out.status.success() {
            return Err(VecoError::Git(format!(
                "git clone --bare failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
        configure_bare_repo(&dst_disk)?;

        let now = Utc::now();
        let record = RepoRecord {
            uuid: Uuid::new_v4(),
            path: dst.canonical(),
            rid: None,
            private: private.unwrap_or(src_rec.private),
            archived: false,
            is_template: false,
            description: src_rec.description,
            website: src_rec.website,
            default_branch: src_rec.default_branch,
            topics: src_rec.topics,
            stars: Vec::new(),
            watchers: Vec::new(),
            forked_from: Some(src_rec.uuid),
            has_wiki: false,
            webhooks: Vec::new(),
            mirrors: Vec::new(),
            radicle: RadicleRepoConfig::default(),
            ci_statuses: Vec::new(),
            release_links: Vec::new(),
            release_meta: std::collections::BTreeMap::new(),
            deployments: Vec::new(),
            labels: src_rec.labels,
            milestones: Vec::new(),
            primary_language: src_rec.primary_language,
            primary_language_color: src_rec.primary_language_color,
            primary_language_oid: src_rec.primary_language_oid,
            pushed_at: src_rec.pushed_at,
            created_at: now,
            updated_at: now,
        };
        let saved = self.store.insert_repo(record)?;
        self.bus.publish(VecoEvent::RepoCreated {
            repo_uuid: saved.uuid,
            repo_path: saved.path.clone(),
        });
        Ok(saved)
    }

    /// Creates a new repository seeded with a fresh single root commit copied from `template`'s `HEAD` tree.
    pub fn create_from_template(
        &self,
        template: &RepoPath,
        dst: &RepoPath,
        private: Option<bool>,
        description: Option<&str>,
        default_branch: Option<&str>,
        author: &write::CommitAuthor,
    ) -> Result<RepoRecord> {
        let src_disk = template
            .parent_repo()
            .bare_disk_path(&self.config.repos_dir);
        if !src_disk.exists() {
            return Err(VecoError::NotFound(format!(
                "template repository not found: {template}"
            )));
        }
        let rec = self.create_repo(dst, private, description, default_branch)?;
        let dst_disk = dst.bare_disk_path(&self.config.repos_dir);

        let fetch_out = Command::new("git")
            .arg("--git-dir")
            .arg(&dst_disk)
            .args([
                "fetch",
                "--depth=1",
                src_disk.to_str().unwrap_or_default(),
                "HEAD:refs/veco/template-tmp",
            ])
            .output()?;
        if !fetch_out.status.success() {
            // Empty template repository: leave destination as a clean empty bare repo.
            return Ok(rec);
        }

        let tree_out = Command::new("git")
            .arg("--git-dir")
            .arg(&dst_disk)
            .args(["rev-parse", "refs/veco/template-tmp^{tree}"])
            .output()?;
        if tree_out.status.success() {
            let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
            let msg = format!("Initial commit from template {}", template.canonical());
            let new_oid = write::commit_tree(&dst_disk, &tree_oid, &[], &msg, author)?;
            let target_ref = format!("refs/heads/{}", rec.default_branch);
            write::update_ref_cas(
                &dst_disk,
                &target_ref,
                &new_oid,
                "0000000000000000000000000000000000000000",
            )?;
        }
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&dst_disk)
            .args(["update-ref", "-d", "refs/veco/template-tmp"])
            .output();
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&dst_disk)
            .args(["gc", "--prune=now", "--quiet"])
            .output();

        Ok(rec)
    }

    /// Synchronizes a forked repository's default branch with its upstream `forked_from` repository.
    pub fn sync_fork(&self, repo_path: &RepoPath) -> Result<ForkSyncReport> {
        let parent_rp = repo_path.parent_repo();
        let rec = self
            .store
            .get_repo_by_path(&parent_rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent_rp}")))?;
        let upstream_uuid = rec.forked_from.ok_or_else(|| {
            VecoError::InvalidInput(format!("repository '{}' is not a fork", rec.path))
        })?;
        let upstream_rec = self
            .store
            .get_repo_by_uuid(upstream_uuid)?
            .ok_or_else(|| VecoError::NotFound("upstream parent repository not found".into()))?;
        let upstream_rp = RepoPath::parse(&upstream_rec.path)?;
        let upstream_disk = upstream_rp.bare_disk_path(&self.config.repos_dir);
        let local_disk = parent_rp.bare_disk_path(&self.config.repos_dir);
        if !upstream_disk.exists() {
            return Err(VecoError::NotFound(format!(
                "upstream bare repository missing: {}",
                upstream_rec.path
            )));
        }

        let branch = rec.default_branch.clone();
        let local_ref = format!("refs/heads/{branch}");
        let upstream_ref = format!("refs/heads/{}", upstream_rec.default_branch);
        let tmp_ref = "refs/veco/upstream-sync";

        let fetch_out = Command::new("git")
            .arg("--git-dir")
            .arg(&local_disk)
            .args([
                "fetch",
                "--no-tags",
                upstream_disk.to_str().unwrap_or_default(),
                &format!("+{upstream_ref}:{tmp_ref}"),
            ])
            .output()?;
        if !fetch_out.status.success() {
            return Err(VecoError::Git(format!(
                "failed to fetch upstream branch '{}': {}",
                upstream_rec.default_branch,
                String::from_utf8_lossy(&fetch_out.stderr).trim()
            )));
        }

        let upstream_oid = String::from_utf8_lossy(
            &Command::new("git")
                .arg("--git-dir")
                .arg(&local_disk)
                .args(["rev-parse", tmp_ref])
                .output()?
                .stdout,
        )
        .trim()
        .to_string();

        let local_repo = read::open_gix(&local_disk)?;
        let old_oid = write::resolve_exact_ref(&local_repo, &local_ref)?;

        let status = match old_oid.as_deref() {
            None => {
                write::update_ref_cas(
                    &local_disk,
                    &local_ref,
                    &upstream_oid,
                    "0000000000000000000000000000000000000000",
                )?;
                "fast_forwarded"
            }
            Some(local_sha) if local_sha == upstream_oid => "up_to_date",
            Some(local_sha) => {
                let is_ff = Command::new("git")
                    .arg("--git-dir")
                    .arg(&local_disk)
                    .args(["merge-base", "--is-ancestor", local_sha, &upstream_oid])
                    .status()?
                    .success();
                if is_ff {
                    write::update_ref_cas(&local_disk, &local_ref, &upstream_oid, local_sha)?;
                    "fast_forwarded"
                } else {
                    "diverged"
                }
            }
        };

        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&local_disk)
            .args(["update-ref", "-d", tmp_ref])
            .output();

        Ok(ForkSyncReport {
            repo_path: rec.path,
            upstream_path: upstream_rec.path,
            branch,
            status: status.to_string(),
            old_oid,
            upstream_oid,
        })
    }

    /// Soft-deletes a repository into `state_dir/trash/`, revoking its deploy keys.
    pub fn trash_repo(&self, repo_path: &RepoPath, deleted_by: &str) -> Result<TrashEntry> {
        let parent = repo_path.parent_repo();
        let mut rec = self
            .store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;

        if rec.radicle.published || rec.rid.is_some() || rec.radicle.rid.is_some() {
            let rad = crate::radicle::RadicleEngine::new(self.config.clone(), self.store.clone());
            rec = rad.unpublish(&parent)?;
        }

        let now = Utc::now();
        let ts = now.format("%Y%m%dT%H%M%SZ");
        let slug = parent.canonical().replace('/', "_");
        let trash_id = format!("{ts}_{}_{slug}", rec.uuid);
        let git_dir_name = format!("{trash_id}.git");

        let src_disk = parent.bare_disk_path(&self.config.repos_dir);
        let dst_disk = self.store.trash_dir().join(&git_dir_name);
        if src_disk.exists() {
            move_dir(&src_disk, &dst_disk)?;
        }

        let src_wiki = parent.wiki_repo().bare_disk_path(&self.config.repos_dir);
        let wiki_dir_name = if src_wiki.exists() {
            let name = format!("{trash_id}.wiki.git");
            move_dir(&src_wiki, &self.store.trash_dir().join(&name))?;
            Some(name)
        } else {
            None
        };

        self.store.revoke_repo_deploy_keys(rec.uuid)?;

        let entry = TrashEntry {
            id: trash_id,
            original_path: rec.path.clone(),
            repo: rec.clone(),
            deleted_at: now,
            deleted_by: deleted_by.to_string(),
            git_dir_name,
            wiki_dir_name,
        };
        self.store.insert_trash(&entry)?;
        self.store.delete_repo_meta(rec.uuid)?;
        let policy_path = self.config.policy_path();
        if policy_path.exists() {
            crate::acl::Policy::mutate_locked(&self.config.state_dir, &policy_path, |p| {
                p.remove_repo_rules(&rec.path);
                Ok(())
            })?;
        }

        self.bus.publish(VecoEvent::RepoTrashed {
            repo_uuid: rec.uuid,
            repo_path: rec.path,
        });
        Ok(entry)
    }

    /// Restores a soft-deleted repository back to its original (or alternate) path.
    pub fn restore_repo(
        &self,
        trash_id: &str,
        target_path: Option<&RepoPath>,
    ) -> Result<RepoRecord> {
        let entry = self
            .store
            .find_trash(trash_id)?
            .ok_or_else(|| VecoError::NotFound(format!("trash entry not found: {trash_id}")))?;

        let dest = match target_path {
            Some(p) => p.parent_repo(),
            None => RepoPath::parse(&entry.original_path)?,
        };

        if self.store.get_repo_by_path(&dest)?.is_some() {
            return Err(VecoError::Conflict(format!(
                "cannot restore: repository already exists at {dest}"
            )));
        }

        let dst_disk = dest.bare_disk_path(&self.config.repos_dir);
        if dst_disk.exists() {
            return Err(VecoError::Conflict(format!(
                "cannot restore: directory already exists on disk for {dest}"
            )));
        }
        if let Some(parent) = dst_disk.parent() {
            fs::create_dir_all(parent)?;
        }

        let src_disk = self.store.trash_dir().join(&entry.git_dir_name);
        if src_disk.exists() {
            move_dir(&src_disk, &dst_disk)?;
        }

        if let Some(wiki_name) = &entry.wiki_dir_name {
            let src_wiki = self.store.trash_dir().join(wiki_name);
            if src_wiki.exists() {
                let dst_wiki = dest.wiki_repo().bare_disk_path(&self.config.repos_dir);
                move_dir(&src_wiki, &dst_wiki)?;
            }
        }

        let mut restored = entry.repo;
        restored.path = dest.canonical();
        restored.updated_at = Utc::now();
        let saved = self.store.insert_repo(restored)?;
        let _ = crate::jj::store::update_git_target(&self.config.state_dir, saved.uuid, &dst_disk);
        self.store.delete_trash_meta(&entry.id)?;

        self.bus.publish(VecoEvent::RepoRestored {
            repo_uuid: saved.uuid,
            repo_path: saved.path.clone(),
        });
        Ok(saved)
    }

    /// Permanently deletes a trashed repository and its metadata.
    pub fn purge_trash(&self, trash_id: &str) -> Result<TrashEntry> {
        let entry = self
            .store
            .find_trash(trash_id)?
            .ok_or_else(|| VecoError::NotFound(format!("trash entry not found: {trash_id}")))?;

        let git_path = self.store.trash_dir().join(&entry.git_dir_name);
        if git_path.exists() {
            fs::remove_dir_all(&git_path)?;
        }
        if let Some(wiki_name) = &entry.wiki_dir_name {
            let wiki_path = self.store.trash_dir().join(wiki_name);
            if wiki_path.exists() {
                fs::remove_dir_all(&wiki_path)?;
            }
        }
        let _ = crate::jj::store::remove_sidecar(&self.config.state_dir, entry.repo.uuid);
        let _ = self.store.clear_repo_lfs_locks(entry.repo.uuid);
        let att_dir = self
            .config
            .state_dir
            .join("attachments")
            .join(entry.repo.uuid.to_string());
        if att_dir.exists() {
            let _ = fs::remove_dir_all(&att_dir);
        }
        self.store.delete_trash_meta(&entry.id)?;
        Ok(entry)
    }

    /// Archives or unarchives a repository.
    pub fn set_archived(&self, repo_path: &RepoPath, archived: bool) -> Result<RepoRecord> {
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        self.store.update_repo(rec.uuid, |r| {
            r.archived = archived;
            Ok(())
        })
    }

    /// Toggles or sets a user star on a repository.
    pub fn set_star(
        &self,
        repo_path: &RepoPath,
        username: &str,
        starred: bool,
    ) -> Result<RepoRecord> {
        let user_lower = username.to_ascii_lowercase();
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        self.store.update_repo(rec.uuid, |r| {
            r.stars.retain(|u| u != &user_lower);
            if starred {
                r.stars.push(user_lower);
                r.stars.sort();
            }
            Ok(())
        })
    }

    /// Toggles or sets a user watch subscription on a repository.
    pub fn set_watch(
        &self,
        repo_path: &RepoPath,
        username: &str,
        watching: bool,
    ) -> Result<RepoRecord> {
        let user_lower = username.to_ascii_lowercase();
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        use crate::workspace::{WatchPreset, WorkspaceEngine};
        let preset = if watching {
            WatchPreset::All
        } else {
            WatchPreset::Ignore
        };
        WorkspaceEngine::set_watch_preset(&self.store, &user_lower, rec.uuid, preset)?;
        self.store
            .get_repo_by_uuid(rec.uuid)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))
    }

    // -------------------------------------------------------------------------
    // Nested Folders
    // -------------------------------------------------------------------------

    /// Creates a nested folder under an existing owner namespace.
    pub fn folder_mkdir(&self, ns: &NamespacePath) -> Result<PathBuf> {
        let owner = ns.owner().to_lower();
        if !self.store.root_namespace_exists(&owner)? {
            return Err(VecoError::NotFound(format!(
                "owner namespace does not exist: {owner}"
            )));
        }
        let dir = ns.disk_path(&self.config.repos_dir);
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// Lists immediate child folders and repositories within a namespace (or root owners if `None`).
    pub fn folder_ls(&self, ns: Option<&NamespacePath>) -> Result<Vec<FolderEntry>> {
        let (dir, prefix) = match ns {
            Some(p) => (p.disk_path(&self.config.repos_dir), Some(p.canonical())),
            None => (self.config.repos_dir.clone(), None),
        };
        if !dir.exists() {
            return Ok(Vec::new());
        }

        let mut entries = Vec::new();
        for item in fs::read_dir(&dir)? {
            let item = item?;
            if !item.file_type()?.is_dir() {
                continue;
            }
            let raw_name = item.file_name().to_string_lossy().to_string();
            if raw_name.starts_with('.') || raw_name.ends_with(".wiki.git") {
                continue;
            }
            if let Some(repo_name) = raw_name.strip_suffix(".git") {
                let full = match &prefix {
                    Some(p) => format!("{p}/{repo_name}"),
                    None => repo_name.to_string(),
                };
                entries.push(FolderEntry {
                    name: repo_name.to_string(),
                    path: full,
                    kind: "repo".to_string(),
                    has_repo: true,
                });
            } else {
                let full = match &prefix {
                    Some(p) => format!("{p}/{raw_name}"),
                    None => raw_name.clone(),
                };
                let sibling_git = dir.join(format!("{raw_name}.git"));
                entries.push(FolderEntry {
                    name: raw_name,
                    path: full,
                    kind: "folder".to_string(),
                    has_repo: sibling_git.is_dir(),
                });
            }
        }
        entries.sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
        Ok(entries)
    }

    /// Moves a nested folder subtree (plus any attached `<folder>.git` container repo) and updates metadata.
    pub fn folder_mv(&self, src: &NamespacePath, dst: &NamespacePath) -> Result<usize> {
        if src.segments().len() < 2 || dst.segments().len() < 2 {
            return Err(VecoError::InvalidPath(
                "cannot move a root owner namespace directly; specify a subfolder".to_string(),
            ));
        }
        if !self.store.root_namespace_exists(&dst.owner().to_lower())? {
            return Err(VecoError::NotFound(format!(
                "destination owner namespace does not exist: {}",
                dst.owner()
            )));
        }

        let src_disk = src.disk_path(&self.config.repos_dir);
        let dst_disk = dst.disk_path(&self.config.repos_dir);
        if !src_disk.exists() {
            return Err(VecoError::NotFound(format!(
                "source folder does not exist: {src}"
            )));
        }
        if dst_disk.exists() {
            return Err(VecoError::Conflict(format!(
                "destination folder already exists: {dst}"
            )));
        }

        let src_container_rp = RepoPath::parse(&src.canonical())?;
        let dst_container_rp = RepoPath::parse(&dst.canonical())?;
        let src_container_disk = src_container_rp.bare_disk_path(&self.config.repos_dir);
        let dst_container_disk = dst_container_rp.bare_disk_path(&self.config.repos_dir);
        let has_container_repo = src_container_disk.exists()
            || self.store.get_repo_by_path(&src_container_rp)?.is_some();
        if has_container_repo
            && (dst_container_disk.exists()
                || self.store.get_repo_by_path(&dst_container_rp)?.is_some())
        {
            return Err(VecoError::Conflict(format!(
                "destination folder repository already exists: {}",
                dst_container_rp.canonical()
            )));
        }

        if let Some(parent) = dst_disk.parent() {
            fs::create_dir_all(parent)?;
        }

        let affected = self.store.list_repos_in_subtree(src)?;
        let owner_changed = src.owner().to_lower() != dst.owner().to_lower();

        move_dir(&src_disk, &dst_disk)?;

        if src_container_disk.exists() {
            if let Err(err) = move_dir(&src_container_disk, &dst_container_disk) {
                let _ = move_dir(&dst_disk, &src_disk);
                return Err(err);
            }
            let src_wiki = src_container_rp
                .wiki_repo()
                .bare_disk_path(&self.config.repos_dir);
            if src_wiki.exists() {
                let dst_wiki = dst_container_rp
                    .wiki_repo()
                    .bare_disk_path(&self.config.repos_dir);
                if let Err(err) = move_dir(&src_wiki, &dst_wiki) {
                    let _ = move_dir(&dst_container_disk, &src_container_disk);
                    let _ = move_dir(&dst_disk, &src_disk);
                    return Err(err);
                }
            }
        }

        let mut moved_pairs = Vec::with_capacity(affected.len());
        for repo in &affected {
            let old_rp = RepoPath::parse(&repo.path)?;
            let new_rp = old_rp.rebase_namespace(src, dst)?;
            if owner_changed {
                self.store.revoke_repo_deploy_keys(repo.uuid)?;
            }
            let new_canon = new_rp.canonical();
            self.store.update_repo(repo.uuid, |r| {
                r.path = new_canon.clone();
                Ok(())
            })?;
            let new_bare = new_rp.bare_disk_path(&self.config.repos_dir);
            let _ =
                crate::jj::store::update_git_target(&self.config.state_dir, repo.uuid, &new_bare);
            moved_pairs.push((repo.path.clone(), new_canon.clone()));
            self.bus.publish(VecoEvent::RepoMoved {
                repo_uuid: repo.uuid,
                old_path: repo.path.clone(),
                new_path: new_canon,
            });
        }
        let policy_path = self.config.policy_path();
        if !moved_pairs.is_empty() && policy_path.exists() {
            crate::acl::Policy::mutate_locked(&self.config.state_dir, &policy_path, |p| {
                for (old_p, new_p) in &moved_pairs {
                    p.migrate_repo_rules(old_p, new_p, owner_changed);
                }
                Ok(())
            })?;
        }
        Ok(affected.len())
    }

    /// Removes an empty nested folder.
    pub fn folder_rm(&self, ns: &NamespacePath) -> Result<()> {
        if ns.segments().len() < 2 {
            return Err(VecoError::InvalidPath(
                "cannot remove a root owner namespace via folder rm".to_string(),
            ));
        }
        let dir = ns.disk_path(&self.config.repos_dir);
        if !dir.exists() {
            return Err(VecoError::NotFound(format!("folder not found: {ns}")));
        }
        if fs::read_dir(&dir)?.next().is_some() {
            return Err(VecoError::Conflict(format!("folder is not empty: {ns}")));
        }
        fs::remove_dir(&dir)?;
        Ok(())
    }
}

/// Initializes a plain bare Git directory with `transfer.hideRefs` protecting internal namespaces.
pub fn init_bare_git_dir(disk_path: &Path, default_branch: &str) -> Result<()> {
    write::validate_ref_short_name(default_branch)?;
    if let Some(parent) = disk_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let out = Command::new("git")
        .arg("init")
        .arg("--bare")
        .arg("--initial-branch")
        .arg(default_branch)
        .arg(disk_path)
        .output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git init --bare failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    configure_bare_repo(disk_path)
}

/// Applies required security and transport Git config keys to a bare repository.
pub fn configure_bare_repo(disk_path: &Path) -> Result<()> {
    let config_pairs = [
        ("transfer.hideRefs", "refs/veco"),
        ("transfer.hideRefs", "refs/forge"),
        ("transfer.hideRefs", "refs/cobs"),
    ];
    for (key, val) in config_pairs {
        let status = Command::new("git")
            .arg("--git-dir")
            .arg(disk_path)
            .arg("config")
            .arg("--add")
            .arg(key)
            .arg(val)
            .status()?;
        if !status.success() {
            return Err(VecoError::Git(format!(
                "failed to set git config {key}={val}"
            )));
        }
    }
    for (key, val) in [
        ("uploadpack.allowFilter", "true"),
        ("uploadpack.allowAnySHA1InWant", "true"),
        ("http.receivepack", "true"),
        ("receive.advertisePushOptions", "true"),
    ] {
        let status = Command::new("git")
            .arg("--git-dir")
            .arg(disk_path)
            .arg("config")
            .arg(key)
            .arg(val)
            .status()?;
        if !status.success() {
            return Err(VecoError::Git(format!(
                "failed to set git config {key}={val}"
            )));
        }
    }
    Ok(())
}

/// Moves a directory, falling back to recursive copy + remove across filesystems.
fn move_dir(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::CrossesDevices => {
            copy_dir_recursive(src, dst)?;
            fs::remove_dir_all(src)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&from)?;
                std::os::unix::fs::symlink(target, &to)?;
            }
        } else {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthService;
    use ssh_key::PublicKey;
    use tempfile::tempdir;

    #[test]
    fn empty_bare_init_trash_restore_purge_and_deploy_key_revocation() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("bresilla", None, None, true, false)
            .unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());

        let rp = RepoPath::parse("bresilla/tools/veco").unwrap();
        let rec = mgr
            .create_repo(&rp, Some(true), Some("engine"), None)
            .unwrap();
        let disk = rp.bare_disk_path(&cfg.repos_dir);
        assert!(disk.join("HEAD").exists());

        // Verify empty repo has no commits and hides internal refs.
        let head_out = Command::new("git")
            .arg("--git-dir")
            .arg(&disk)
            .arg("rev-list")
            .arg("--all")
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&head_out.stdout).trim().is_empty());

        let cfg_text = fs::read_to_string(disk.join("config")).unwrap();
        assert!(cfg_text.contains("hideRefs = refs/veco"));
        assert!(cfg_text.contains("hideRefs = refs/forge"));
        assert!(cfg_text.contains("hideRefs = refs/cobs"));

        // Attach a deploy key and verify trashing revokes it.
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[9u8; 32]);
        let pub_key = PublicKey::from(kp.public).to_openssh().unwrap();
        let auth = AuthService::new(store.clone());
        let dk = auth
            .add_deploy_key(rec.uuid, "ci", &pub_key, false)
            .unwrap();
        assert!(
            store
                .find_ssh_key_by_fingerprint(&dk.fingerprint)
                .unwrap()
                .is_some()
        );

        let trashed = mgr.trash_repo(&rp, "bresilla").unwrap();
        assert!(!disk.exists());
        assert!(store.get_repo_by_path(&rp).unwrap().is_none());
        assert!(
            store
                .find_ssh_key_by_fingerprint(&dk.fingerprint)
                .unwrap()
                .is_none()
        );

        // Restore brings it back intact.
        let restored = mgr.restore_repo(&trashed.id, None).unwrap();
        assert_eq!(restored.uuid, rec.uuid);
        assert!(disk.exists());

        // Trash again and permanently purge.
        let trashed2 = mgr.trash_repo(&rp, "bresilla").unwrap();
        mgr.purge_trash(&trashed2.id).unwrap();
        assert!(store.list_trash().unwrap().is_empty());
    }

    #[test]
    fn nested_folder_move_updates_repo_records() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("bresilla", None, None, true, false)
            .unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());

        let rp = RepoPath::parse("bresilla/old/sub/demo").unwrap();
        mgr.create_repo(&rp, None, None, None).unwrap();

        let from = NamespacePath::parse("bresilla/old").unwrap();
        let to = NamespacePath::parse("bresilla/new").unwrap();
        let moved_count = mgr.folder_mv(&from, &to).unwrap();
        assert_eq!(moved_count, 1);

        let moved_rp = RepoPath::parse("bresilla/new/sub/demo").unwrap();
        assert!(store.get_repo_by_path(&moved_rp).unwrap().is_some());
        assert!(moved_rp.bare_disk_path(&cfg.repos_dir).exists());
    }

    #[test]
    fn phase2_empty_large_binary_unicode_slash_branch_modes_and_symlinks() {
        use crate::git::archive::{ArchiveFormat, build_archive_bytes, validate_archive_ref};
        use crate::git::merge::{MergeRequest, MergeStrategy, merge_branches};
        use crate::git::read::{
            blame_file, compare_revs, get_commit_detail, list_branches, list_commits, list_tags,
            list_tree, read_blob,
        };
        use crate::git::search::{SearchOptions, SearchTarget, search_repos};
        use crate::git::write::{
            CommitAuthor, FileWriteRequest, create_branch, create_tag, delete_file_in_bare_repo,
            write_file_in_bare_repo,
        };

        let tmp = tempdir().unwrap();
        let bare = tmp.path().join("demo.git");
        init_bare_git_dir(&bare, "main").unwrap();

        // Empty repo reads cleanly.
        assert!(list_branches(&bare).unwrap().is_empty());
        assert!(list_commits(&bare, None, 10, 0, None).unwrap().is_empty());
        assert!(list_tree(&bare, None, None).unwrap().is_empty());
        assert!(validate_archive_ref(&bare, None).is_err());

        let author = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };

        // Write executable script, Unicode path, and binary blob directly to bare repo.
        let r1 = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "bin/run.sh".into(),
                content: b"#!/bin/sh\necho hello\n".to_vec(),
                message: "add executable script".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: Some("100755".into()),
            },
        )
        .unwrap();
        assert_eq!(r1.mode, "100755");

        // Editing without specifying mode preserves 100755.
        let r2 = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "bin/run.sh".into(),
                content: b"#!/bin/sh\necho updated\n".to_vec(),
                message: "update script".into(),
                author: author.clone(),
                expected_old_oid: Some(r1.commit_oid.clone()),
                mode: None,
            },
        )
        .unwrap();
        assert_eq!(r2.mode, "100755");

        // Stale CAS expected_old_oid returns 409 Conflict.
        let cas_err = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "bin/run.sh".into(),
                content: b"stale".to_vec(),
                message: "stale".into(),
                author: author.clone(),
                expected_old_oid: Some(r1.commit_oid.clone()),
                mode: None,
            },
        )
        .unwrap_err();
        assert_eq!(cas_err.http_status(), 409);

        // Unicode path and binary blob.
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "docs/café-日本語.txt".into(),
                content: "needle in unicode file\nsecond line\n".as_bytes().to_vec(),
                message: "add unicode doc".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let bin_bytes: Vec<u8> = vec![0x89, 0x50, 0x4E, 0x47, 0x00, 0x01, 0x02, 0x03];
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "assets/logo.png".into(),
                content: bin_bytes.clone(),
                message: "add binary".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let blob = read_blob(&bare, Some("main"), "assets/logo.png").unwrap();
        assert!(blob.is_binary);
        assert!(blob.text.is_none());
        assert_eq!(blob.bytes, bin_bytes);

        let unicode_blob = read_blob(&bare, Some("main"), "docs/café-日本語.txt").unwrap();
        assert!(!unicode_blob.is_binary);
        assert!(unicode_blob.text.unwrap().contains("needle"));

        // Annotated tag peels to real target commit SHA.
        let main_tip = list_branches(&bare).unwrap()[0].commit_oid.clone();
        let tag_obj_oid = create_tag(
            &bare,
            "v1.0.0",
            "main",
            Some("Release 1.0\n\nNotes"),
            &author,
        )
        .unwrap();
        assert_ne!(tag_obj_oid, main_tip);
        let tags = list_tags(&bare).unwrap();
        assert_eq!(tags.len(), 1);
        assert!(tags[0].is_annotated);
        assert_eq!(tags[0].tag_oid, tag_obj_oid);
        assert_eq!(tags[0].target_commit_oid, main_tip);

        // Slash branch + true commit-replay rebase (2 commits on feat/foo).
        create_branch(&bare, "feat/foo", "main").unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "feat/foo".into(),
                file_path: "feature1.txt".into(),
                content: b"f1\n".to_vec(),
                message: "feat commit 1".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "feat/foo".into(),
                file_path: "feature2.txt".into(),
                content: b"f2\n".to_vec(),
                message: "feat commit 2".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        // Advance main independently without conflict.
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "main-only.txt".into(),
                content: b"main\n".to_vec(),
                message: "advance main".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let cmp = compare_revs(&bare, "main", "feat/foo").unwrap();
        assert_eq!(cmp.ahead_commits.len(), 2);
        assert_eq!(cmp.behind_count, 1);

        let before_count = list_commits(&bare, Some("main"), 100, 0, None)
            .unwrap()
            .len();
        let rebase_res = merge_branches(
            &bare,
            &MergeRequest {
                base_branch: "main".into(),
                head_rev: "feat/foo".into(),
                strategy: MergeStrategy::Rebase,
                message: "ignored for rebase".into(),
                author: author.clone(),
                expected_base_oid: None,
                requirements: Default::default(),
                approvals: 0,
                ci_statuses: Vec::new(),
                signature_store: None,
            },
        )
        .unwrap();
        assert_eq!(rebase_res.commits_created, 2);
        let after_count = list_commits(&bare, Some("main"), 100, 0, None)
            .unwrap()
            .len();
        assert_eq!(after_count, before_count + 2);

        // Merge conflict returns HTTP 409 without moving base branch.
        create_branch(&bare, "conflict/a", "main").unwrap();
        create_branch(&bare, "conflict/b", "main").unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "conflict/a".into(),
                file_path: "shared.txt".into(),
                content: b"version A\n".to_vec(),
                message: "change A".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "conflict/b".into(),
                file_path: "shared.txt".into(),
                content: b"version B\n".to_vec(),
                message: "change B".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        let conflict_err = merge_branches(
            &bare,
            &MergeRequest {
                base_branch: "conflict/a".into(),
                head_rev: "conflict/b".into(),
                strategy: MergeStrategy::Merge,
                message: "merge conflict".into(),
                author: author.clone(),
                expected_base_oid: None,
                requirements: Default::default(),
                approvals: 0,
                ci_statuses: Vec::new(),
                signature_store: None,
            },
        )
        .unwrap_err();
        assert_eq!(conflict_err.http_status(), 409);

        // Blame and commit detail.
        let blamed = blame_file(&bare, Some("main"), "docs/café-日本語.txt").unwrap();
        assert_eq!(blamed.len(), 2);
        assert_eq!(blamed[0].author, "Alice");
        let detail = get_commit_detail(&bare, "main").unwrap();
        assert!(!detail.files.is_empty());

        // Delete file works on bare repo.
        delete_file_in_bare_repo(&bare, "main", "main-only.txt", "remove file", &author, None)
            .unwrap();
        assert!(read_blob(&bare, Some("main"), "main-only.txt").is_err());

        // Archives (.tar.gz and .zip) + invalid ref check.
        assert!(validate_archive_ref(&bare, Some("does-not-exist")).is_err());
        let tgz = build_archive_bytes(&bare, Some("main"), "demo", ArchiveFormat::TarGz).unwrap();
        assert!(tgz.len() > 20);
        let zp = build_archive_bytes(&bare, Some("main"), "demo", ArchiveFormat::Zip).unwrap();
        assert_eq!(&zp[..2], b"PK");

        // Parallel code and commit search skips binary blobs.
        let targets = vec![SearchTarget {
            repo_path: "bresilla/demo".into(),
            bare_dir: bare.clone(),
        }];
        let code_hits = search_repos(
            &targets,
            &SearchOptions {
                query: "needle".into(),
                is_regex: false,
                search_commits: false,
                rev: Some("main".into()),
                limit: 10,
            },
        )
        .unwrap();
        assert_eq!(code_hits.len(), 1);
        assert_eq!(code_hits[0].location, "docs/café-日本語.txt");

        let commit_hits = search_repos(
            &targets,
            &SearchOptions {
                query: "feat commit [12]".into(),
                is_regex: true,
                search_commits: true,
                rev: Some("main".into()),
                limit: 10,
            },
        )
        .unwrap();
        assert_eq!(commit_hits.len(), 2);

        // Verify >500-file tree listing has no cap (create via fast-import / mktree in a worktree).
        let big_bare = tmp.path().join("big.git");
        init_bare_git_dir(&big_bare, "main").unwrap();
        let wt = tmp.path().join("wt");
        Command::new("git")
            .args(["clone", big_bare.to_str().unwrap(), wt.to_str().unwrap()])
            .status()
            .unwrap();
        for i in 0..520 {
            fs::write(wt.join(format!("file_{i:04}.txt")), format!("line {i}\n")).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink("file_0000.txt", wt.join("bad_link")).unwrap();
        Command::new("git")
            .current_dir(&wt)
            .args(["add", "."])
            .status()
            .unwrap();
        Command::new("git")
            .current_dir(&wt)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-m",
                "520 files",
            ])
            .status()
            .unwrap();
        Command::new("git")
            .current_dir(&wt)
            .args(["push", "origin", "HEAD:refs/heads/main"])
            .status()
            .unwrap();

        let big_tree = list_tree(&big_bare, Some("main"), None).unwrap();
        assert!(big_tree.len() >= 520);

        // Writing through a symlink entry must be rejected.
        #[cfg(unix)]
        {
            let sym_err = write_file_in_bare_repo(
                &big_bare,
                &FileWriteRequest {
                    branch: "main".into(),
                    file_path: "bad_link".into(),
                    content: b"nope".to_vec(),
                    message: "overwrite symlink".into(),
                    author,
                    expected_old_oid: None,
                    mode: None,
                },
            )
            .unwrap_err();
            assert_eq!(sym_err.http_status(), 400);
        }
    }

    #[test]
    fn container_repos_coexist_and_move_with_folders() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();
        store
            .create_org(
                "acme",
                None,
                None,
                crate::store::OrgVisibility::Public,
                Some("alice"),
            )
            .unwrap();
        assert!(store.create_user("orgs", None, None, false, false).is_err());
        assert!(
            store
                .create_org(
                    "api",
                    None,
                    None,
                    crate::store::OrgVisibility::Public,
                    Some("alice"),
                )
                .is_err()
        );

        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::new(16));

        // User and org root repos coexist with nested folders and repos.
        let alice_root = mgr
            .create_repo(&RepoPath::parse("alice").unwrap(), Some(false), None, None)
            .unwrap();
        assert_eq!(alice_root.path, "alice");
        assert!(cfg.repos_dir.join("alice.git").is_dir());

        let acme_root = mgr
            .create_repo(&RepoPath::parse("acme").unwrap(), Some(false), None, None)
            .unwrap();
        assert_eq!(acme_root.path, "acme");
        assert!(cfg.repos_dir.join("acme.git").is_dir());

        // Folder repo + child repo coexist under acme/libs.
        mgr.folder_mkdir(&NamespacePath::parse("acme/libs").unwrap())
            .unwrap();
        let libs_repo = mgr
            .create_repo(
                &RepoPath::parse("acme/libs").unwrap(),
                Some(false),
                None,
                None,
            )
            .unwrap();
        assert_eq!(libs_repo.path, "acme/libs");
        let core_repo = mgr
            .create_repo(
                &RepoPath::parse("acme/libs/core").unwrap(),
                Some(false),
                None,
                None,
            )
            .unwrap();
        assert_eq!(core_repo.path, "acme/libs/core");

        let acme_entries = mgr
            .folder_ls(Some(&NamespacePath::parse("acme").unwrap()))
            .unwrap();
        let libs_folder = acme_entries
            .iter()
            .find(|e| e.kind == "folder" && e.name == "libs")
            .unwrap();
        assert!(libs_folder.has_repo);

        // Moving folder moves both the folder repo and all descendants.
        let moved = mgr
            .folder_mv(
                &NamespacePath::parse("acme/libs").unwrap(),
                &NamespacePath::parse("acme/packages").unwrap(),
            )
            .unwrap();
        assert_eq!(moved, 2);
        assert!(cfg.repos_dir.join("acme/packages.git").is_dir());
        assert!(cfg.repos_dir.join("acme/packages/core.git").is_dir());
        assert!(!cfg.repos_dir.join("acme/libs.git").exists());
        assert!(
            store
                .get_repo_by_path(&RepoPath::parse("acme/packages").unwrap())
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_repo_by_path(&RepoPath::parse("acme/packages/core").unwrap())
                .unwrap()
                .is_some()
        );
    }
}
