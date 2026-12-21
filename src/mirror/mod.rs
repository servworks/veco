//! Integral 3-way Git mirroring engine reacting to push events and running periodic pulls.

pub mod ssh;
pub mod ssh_transport;
pub mod sync;

use std::collections::BTreeMap;
use std::time::Duration;

use uuid::Uuid;

use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, VecoEvent};
use crate::path::RepoPath;
use crate::store::{MirrorDirection, MirrorLink, MirrorSyncState, StateStore};

pub use ssh::{ProbeReport, probe_remote, trust_host_key, validate_remote_url};
pub use sync::{MirrorSyncReport, sync_mirror_link};

/// High-level Git mirror coordinator integrated with veco's `EventBus`.
#[derive(Debug, Clone)]
pub struct MirrorEngine {
    config: VecoConfig,
    store: StateStore,
    allow_local_remotes: bool,
}

impl MirrorEngine {
    /// Creates a new mirror engine.
    pub fn new(config: VecoConfig, store: StateStore) -> Self {
        Self {
            config,
            store,
            allow_local_remotes: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_local_remotes_for_tests(mut self) -> Self {
        self.allow_local_remotes = true;
        self
    }

    /// Adds a mirror link to a repository.
    pub fn add_mirror(
        &self,
        repo_path: &RepoPath,
        name: &str,
        remote_url: &str,
        direction: MirrorDirection,
    ) -> Result<MirrorLink> {
        if self.allow_local_remotes {
            ssh::validate_remote_url_basic(remote_url)?;
        } else {
            validate_remote_url(remote_url)?;
        }
        if name.trim().is_empty() || name.trim().starts_with('-') {
            return Err(VecoError::InvalidInput("invalid mirror name".into()));
        }
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        let link = MirrorLink {
            id: Uuid::new_v4(),
            name: name.trim().to_string(),
            remote_url: remote_url.trim().to_string(),
            direction,
            enabled: true,
            state: MirrorSyncState::Idle,
            last_synced_refs: BTreeMap::new(),
            last_sync_at: None,
            last_error: None,
        };
        self.store.update_repo(rec.uuid, |r| {
            if r.mirrors.iter().any(|m| m.name == link.name) {
                return Err(VecoError::Conflict(format!(
                    "mirror '{}' already exists on {}",
                    link.name, r.path
                )));
            }
            r.mirrors.push(link.clone());
            Ok(())
        })?;
        Ok(link)
    }

    /// Removes a mirror link by name or UUID from a repository.
    pub fn remove_mirror(&self, repo_path: &RepoPath, name_or_id: &str) -> Result<MirrorLink> {
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        let mut removed = None;
        self.store.update_repo(rec.uuid, |r| {
            let pos = r
                .mirrors
                .iter()
                .position(|m| m.name == name_or_id || m.id.to_string() == name_or_id)
                .ok_or_else(|| VecoError::NotFound(format!("mirror not found: {name_or_id}")))?;
            removed = Some(r.mirrors.remove(pos));
            Ok(())
        })?;
        Ok(removed.expect("removed mirror"))
    }

    /// Lists mirrors configured on a specific repository (or across all repos when `None`).
    pub fn list_mirrors(&self, repo_path: Option<&RepoPath>) -> Result<Vec<(String, MirrorLink)>> {
        let repos = match repo_path {
            Some(rp) => {
                let rec = self
                    .store
                    .get_repo_by_path(rp)?
                    .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
                vec![rec]
            }
            None => self.store.list_repos()?,
        };
        let mut out = Vec::new();
        for r in repos {
            for m in r.mirrors {
                out.push((r.path.clone(), m));
            }
        }
        Ok(out)
    }

    /// Runs 3-way mirror sync on all enabled mirrors of a repository.
    pub fn sync_repo(&self, repo_path: &RepoPath) -> Result<Vec<MirrorSyncReport>> {
        let rec = self
            .store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_path}")))?;
        let mut reports = Vec::new();
        for link in &rec.mirrors {
            if !link.enabled {
                continue;
            }
            reports.push(sync::sync_mirror_link_inner(
                &self.config,
                &self.store,
                &rec,
                link,
                self.allow_local_remotes,
            )?);
        }
        Ok(reports)
    }

    /// Probes a remote Git mirror URL.
    pub async fn probe(&self, remote_url: &str) -> Result<ProbeReport> {
        ssh::probe_remote_inner(&self.config, remote_url, self.allow_local_remotes).await
    }

    /// Sets or reads a user's default mirror namespace.
    pub fn set_user_namespace(
        &self,
        username: &str,
        namespace: Option<&str>,
    ) -> Result<Option<String>> {
        if let Some(ns) = namespace {
            let updated = self.store.update_user(username, |u| {
                u.mirror_namespace = Some(ns.trim().to_string());
                Ok(())
            })?;
            Ok(updated.mirror_namespace)
        } else {
            let user = self
                .store
                .get_user(username)?
                .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
            Ok(user.mirror_namespace)
        }
    }

    /// Spawns push-event reactive mirror sync + periodic pull loop inside `veco serve`.
    pub fn spawn_workers(self, bus: EventBus) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut rx = bus.subscribe();
            let interval = Duration::from_secs(self.config.mirror.interval_secs.max(30));
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            loop {
                tokio::select! {
                    Ok(ev) = rx.recv() => {
                        if !self.config.mirror.enabled {
                            continue;
                        }
                        if let VecoEvent::Push { repo_path, .. } = ev
                            && let Ok(rp) = RepoPath::parse(&repo_path)
                        {
                            let eng = self.clone();
                            let _ = tokio::task::spawn_blocking(move || eng.sync_repo(&rp)).await;
                        }
                    }
                    _ = ticker.tick() => {
                        if !self.config.mirror.enabled {
                            continue;
                        }
                        if let Ok(repos) = self.store.list_repos() {
                            for r in repos {
                                if r.mirrors.iter().any(|m| m.enabled)
                                    && let Ok(rp) = RepoPath::parse(&r.path)
                                {
                                    let eng = self.clone();
                                    let _ = tokio::task::spawn_blocking(move || eng.sync_repo(&rp)).await;
                                }
                            }
                        }
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::RepoManager;
    use crate::git::init_bare_git_dir;
    use crate::git::read::list_branches;
    use crate::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};
    use tempfile::tempdir;

    #[tokio::test]
    async fn three_way_mirror_push_pull_diverge_probe_and_private_guard() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());

        // Create local public repo + external bare remote repo.
        let rp = RepoPath::parse("alice/app").unwrap();
        mgr.create_repo(&rp, Some(false), None, None).unwrap();
        let local_bare = rp.bare_disk_path(&cfg.repos_dir);
        let remote_bare = tmp.path().join("remote-app.git");
        init_bare_git_dir(&remote_bare, "main").unwrap();

        let author = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };
        write_file_in_bare_repo(
            &local_bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "a.txt".into(),
                content: b"v1\n".to_vec(),
                message: "init local".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let mirror = MirrorEngine::new(cfg.clone(), store.clone()).with_local_remotes_for_tests();
        let probe = mirror.probe(remote_bare.to_str().unwrap()).await.unwrap();
        assert!(probe.reachable);

        mirror
            .add_mirror(
                &rp,
                "upstream",
                remote_bare.to_str().unwrap(),
                MirrorDirection::TwoWay,
            )
            .unwrap();

        // 1. Push initial commit to remote.
        let rep1 = mirror.sync_repo(&rp).unwrap();
        assert_eq!(rep1[0].state, MirrorSyncState::Synced);
        assert_eq!(rep1[0].pushed_branches, vec!["main"]);
        assert_eq!(list_branches(&remote_bare).unwrap().len(), 1);

        // 2. Advance remote independently -> pull fast-forwards local!
        write_file_in_bare_repo(
            &remote_bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "remote.txt".into(),
                content: b"from remote\n".to_vec(),
                message: "remote commit".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        let rep2 = mirror.sync_repo(&rp).unwrap();
        assert_eq!(rep2[0].state, MirrorSyncState::Synced);
        assert_eq!(rep2[0].pulled_branches, vec!["main"]);

        // 3. Advance BOTH local and remote independently -> Diverged without clobbering!
        write_file_in_bare_repo(
            &local_bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "local-div.txt".into(),
                content: b"local\n".to_vec(),
                message: "local div".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        write_file_in_bare_repo(
            &remote_bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "remote-div.txt".into(),
                content: b"remote\n".to_vec(),
                message: "remote div".into(),
                author,
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        let rep3 = mirror.sync_repo(&rp).unwrap();
        assert_eq!(rep3[0].state, MirrorSyncState::Diverged);
        assert_eq!(rep3[0].diverged_branches, vec!["main"]);

        // 4. Private repository push guard blocks mirror push by default.
        let priv_rp = RepoPath::parse("alice/secret").unwrap();
        mgr.create_repo(&priv_rp, Some(true), None, None).unwrap();
        mirror
            .add_mirror(
                &priv_rp,
                "gh",
                remote_bare.to_str().unwrap(),
                MirrorDirection::Push,
            )
            .unwrap();
        assert!(mirror.sync_repo(&priv_rp).is_err());
    }
}
