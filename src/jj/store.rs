//! Bare-Git sidecar repository manager backed by `jj-lib` (`<state_dir>/jj/<repo_uuid>/`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use jj_lib::backend::CommitId;
use jj_lib::default_backend_factories::{
    default_backend_factories, default_store_initializers, git_backend_initializer,
};
use jj_lib::git::{GitImportOptions, export_refs, import_refs};
use jj_lib::git_backend::GitBackend;
use jj_lib::id_prefix::IdPrefixContext;
use jj_lib::object_id::{HexPrefix, ObjectId as _, PrefixResolution};
use jj_lib::repo::{ReadonlyRepo, Repo as _};
use jj_lib::revset::RevsetExtensions;
use jj_lib::signing_factory::signer_from_settings;
use jj_lib::transaction::Transaction;
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::jj::{JjCommitMeta, block_on_local, server_user_settings};
use crate::store::{FileLock, lock_file, write_atomic};

/// Manages lightweight `jj-lib` sidecar metadata under `<state_dir>/jj/<repo_uuid>/`.
pub struct JjSidecarStore;

impl JjSidecarStore {
    /// Returns `<state_dir>/jj/<repo_uuid>/`.
    pub fn sidecar_dir(state_dir: &Path, repo_uuid: Uuid) -> PathBuf {
        state_dir.join("jj").join(repo_uuid.to_string())
    }

    /// Returns the advisory lock file path under `<state_dir>/.locks/` for a repository's JJ sidecar.
    pub fn lock_path(state_dir: &Path, repo_uuid: Uuid) -> PathBuf {
        lock_file(state_dir, &format!("jj-{repo_uuid}"))
    }

    /// Lazily initializes or loads the JJ sidecar for `bare_dir` and imports any new Git refs.
    pub(crate) fn open_synced(
        state_dir: &Path,
        bare_dir: &Path,
        repo_uuid: Uuid,
        actor_name: &str,
        actor_email: &str,
    ) -> Result<Arc<ReadonlyRepo>> {
        let _lock = FileLock::exclusive(&Self::lock_path(state_dir, repo_uuid))?;
        Self::open_synced_unlocked(state_dir, bare_dir, repo_uuid, actor_name, actor_email)
    }

    /// Syncs from Git only when bare refs changed, then runs a read-only closure under a shared lock.
    pub(crate) fn with_synced_repo<T, F>(
        state_dir: &Path,
        bare_dir: &Path,
        repo_uuid: Uuid,
        actor_name: &str,
        actor_email: &str,
        f: F,
    ) -> Result<T>
    where
        F: FnOnce(&Arc<ReadonlyRepo>) -> Result<T>,
    {
        let lp = Self::lock_path(state_dir, repo_uuid);
        {
            let _read_lock = FileLock::shared(&lp)?;
            if let Some(repo) = Self::try_load_if_synced_unlocked(
                state_dir,
                bare_dir,
                repo_uuid,
                actor_name,
                actor_email,
            )? {
                return f(&repo);
            }
        }
        let repo = {
            let _write_lock = FileLock::exclusive(&lp)?;
            Self::open_synced_unlocked(state_dir, bare_dir, repo_uuid, actor_name, actor_email)?
        };
        let _read_lock = FileLock::shared(&lp)?;
        f(&repo)
    }

    /// Runs a mutation inside a `jj-lib` transaction, rebases descendants, exports refs back to bare Git, and commits.
    pub(crate) fn mutate_and_export<T, F>(
        state_dir: &Path,
        bare_dir: &Path,
        repo_uuid: Uuid,
        actor_name: &str,
        actor_email: &str,
        description: &str,
        f: F,
    ) -> Result<T>
    where
        F: FnOnce(&mut Transaction) -> Result<T>,
    {
        let (out, _) = Self::mutate_and_export_with_op(
            state_dir,
            bare_dir,
            repo_uuid,
            actor_name,
            actor_email,
            description,
            f,
        )?;
        Ok(out)
    }

    /// Runs a mutation inside a `jj-lib` transaction, exports refs back to bare Git, and returns `(output, op_id)`.
    pub(crate) fn mutate_and_export_with_op<T, F>(
        state_dir: &Path,
        bare_dir: &Path,
        repo_uuid: Uuid,
        actor_name: &str,
        actor_email: &str,
        description: &str,
        f: F,
    ) -> Result<(T, String)>
    where
        F: FnOnce(&mut Transaction) -> Result<T>,
    {
        let _lock = FileLock::exclusive(&Self::lock_path(state_dir, repo_uuid))?;
        let repo =
            Self::open_synced_unlocked(state_dir, bare_dir, repo_uuid, actor_name, actor_email)?;
        let mut tx = repo.start_transaction();
        let output = f(&mut tx)?;
        if tx.repo().has_changes() {
            block_on_local(tx.repo_mut().rebase_descendants())
                .map_err(|e| VecoError::Git(format!("jj rebase_descendants failed: {e}")))?;
        }
        let export_stats = export_refs(tx.repo_mut())
            .map_err(|e| VecoError::Git(format!("jj git export failed: {e}")))?;
        if !export_stats.failed_bookmarks.is_empty() || !export_stats.failed_tags.is_empty() {
            let names: Vec<String> = export_stats
                .failed_bookmarks
                .iter()
                .chain(export_stats.failed_tags.iter())
                .map(|(sym, reason)| format!("{}: {reason:?}", sym.name.as_str()))
                .collect();
            return Err(VecoError::Conflict(format!(
                "jj git export failed for refs: {}",
                names.join(", ")
            )));
        }
        if tx.repo().has_changes() {
            let committed = block_on_local(tx.commit(description))
                .map_err(|e| VecoError::Git(format!("jj transaction commit failed: {e}")))?;
            Ok((output, committed.operation().id().hex()))
        } else {
            Ok((output, repo.operation().id().hex()))
        }
    }

    /// Computes `JjCommitMeta` (change ID, unique prefix len, empty, conflict) via `jj-lib`.
    pub(crate) fn inspect_commit_meta(
        repo: &Arc<ReadonlyRepo>,
        oid_hex: &str,
    ) -> Result<JjCommitMeta> {
        let oid_bytes = hex::decode(oid_hex.trim())
            .map_err(|e| VecoError::InvalidInput(format!("invalid commit OID '{oid_hex}': {e}")))?;
        let commit_id = CommitId::from_bytes(&oid_bytes);
        block_on_local(async {
            let commit = repo
                .store()
                .get_commit_async(&commit_id)
                .await
                .map_err(|e| VecoError::NotFound(format!("commit not found: {e}")))?;
            let id_ctx = IdPrefixContext::new(Arc::new(RevsetExtensions::default()));
            let id_index = id_ctx
                .populate(repo.as_ref())
                .await
                .map_err(|e| VecoError::Git(format!("jj id prefix index error: {e}")))?;
            let cid = commit.change_id();
            let prefix_len = id_index
                .shortest_change_prefix_len(repo.as_ref(), cid)
                .await
                .map_err(|e| VecoError::Git(format!("jj prefix len error: {e}")))?
                .max(4)
                .min(cid.reverse_hex().len());
            let is_empty = commit
                .is_empty(repo.index())
                .await
                .map_err(|e| VecoError::Git(format!("jj is_empty error: {e}")))?;
            let has_conflict = commit.has_conflict();
            let divergent = repo
                .resolve_change_id(cid)
                .await
                .ok()
                .flatten()
                .is_some_and(|t| t.is_divergent());
            Ok(JjCommitMeta {
                commit_oid: commit.id().hex(),
                change_id: cid.reverse_hex(),
                change_id_prefix_len: prefix_len,
                is_empty,
                has_conflict,
                divergent,
            })
        })
    }

    /// Resolves a full or partial `change_id` (reverse-hex or hex) to its unique commit hex OID.
    pub(crate) fn resolve_change_id_in_repo(
        repo: &Arc<ReadonlyRepo>,
        spec: &str,
    ) -> Result<Option<String>> {
        let trimmed = spec.trim();
        let Some(prefix) =
            HexPrefix::try_from_reverse_hex(trimmed).or_else(|| HexPrefix::try_from_hex(trimmed))
        else {
            return Ok(None);
        };
        block_on_local(async {
            let id_ctx = IdPrefixContext::new(Arc::new(RevsetExtensions::default()));
            let id_index = id_ctx
                .populate(repo.as_ref())
                .await
                .map_err(|e| VecoError::Git(format!("jj id prefix index error: {e}")))?;
            match id_index
                .resolve_change_prefix(repo.as_ref(), &prefix)
                .await
                .map_err(|e| VecoError::Git(format!("jj change_id lookup error: {e}")))?
            {
                PrefixResolution::NoMatch => Ok(None),
                PrefixResolution::AmbiguousMatch => Err(VecoError::Conflict(format!(
                    "ambiguous change_id prefix: {trimmed}"
                ))),
                PrefixResolution::SingleMatch(targets) => {
                    let visible: Vec<CommitId> = targets
                        .visible_with_offsets()
                        .map(|(_, c)| c.clone())
                        .collect();
                    match visible.len() {
                        0 => Ok(None),
                        1 => Ok(Some(visible[0].hex())),
                        n => Err(VecoError::Conflict(format!(
                            "divergent change_id '{trimmed}' matches {n} visible commits"
                        ))),
                    }
                }
            }
        })
    }

    fn try_load_if_synced_unlocked(
        state_dir: &Path,
        bare_dir: &Path,
        repo_uuid: Uuid,
        actor_name: &str,
        actor_email: &str,
    ) -> Result<Option<Arc<ReadonlyRepo>>> {
        if !bare_dir.exists() {
            return Ok(None);
        }
        let sidecar = Self::sidecar_dir(state_dir, repo_uuid);
        let store_type = sidecar.join("store").join("type");
        if !store_type.exists() {
            return Ok(None);
        }
        let canon_bare = fs::canonicalize(bare_dir).unwrap_or_else(|_| bare_dir.to_path_buf());
        let target_file = sidecar.join("store").join("git_target");
        if fs::read(&target_file).ok().as_deref() != Some(path_bytes(&canon_bare).as_slice()) {
            return Ok(None);
        }
        let settings = server_user_settings(actor_name, actor_email)?;
        let factories = default_backend_factories();
        let Ok(loader) = factories.load_repo(&settings, &sidecar) else {
            return Ok(None);
        };
        let Ok(repo) = block_on_local(loader.load_at_head(None)) else {
            return Ok(None);
        };
        let Ok(gix_repo) = crate::git::read::open_gix(bare_dir) else {
            return Ok(None);
        };
        if !bare_refs_match_jj_view(&gix_repo, repo.view()) {
            return Ok(None);
        }
        Ok(Some(repo))
    }

    fn open_synced_unlocked(
        state_dir: &Path,
        bare_dir: &Path,
        repo_uuid: Uuid,
        actor_name: &str,
        actor_email: &str,
    ) -> Result<Arc<ReadonlyRepo>> {
        if !bare_dir.exists() {
            return Err(VecoError::NotFound(format!(
                "bare repository missing: {}",
                bare_dir.display()
            )));
        }
        let canon_bare = fs::canonicalize(bare_dir).unwrap_or_else(|_| bare_dir.to_path_buf());
        let sidecar = Self::sidecar_dir(state_dir, repo_uuid);
        let settings = server_user_settings(actor_name, actor_email)?;

        let store_type = sidecar.join("store").join("type");
        if !store_type.exists() {
            if sidecar.exists() {
                fs::remove_dir_all(&sidecar)?;
            }
            fs::create_dir_all(&sidecar)?;
            let signer = signer_from_settings(&settings)
                .map_err(|e| VecoError::Internal(format!("jj signer init failed: {e}")))?;
            let bare_for_init = canon_bare.clone();
            let backend_init = git_backend_initializer(move |git_settings, store_path| {
                GitBackend::init_external(git_settings, store_path, &bare_for_init)
            });
            let mut initializers = default_store_initializers();
            initializers.backend = &backend_init;
            block_on_local(initializers.init_repo(&settings, &sidecar, signer))
                .map_err(|e| VecoError::Git(format!("jj sidecar init failed: {e}")))?;
        } else {
            // Keep git_target aligned atomically if the bare repo moved on disk.
            let target_file = sidecar.join("store").join("git_target");
            let expected = path_bytes(&canon_bare);
            if fs::read(&target_file).ok().as_deref() != Some(expected.as_slice()) {
                write_atomic(&target_file, &expected, false)?;
            }
        }

        let factories = default_backend_factories();
        let loader = factories
            .load_repo(&settings, &sidecar)
            .map_err(|e| VecoError::Git(format!("jj sidecar load failed: {e}")))?;
        let repo = block_on_local(loader.load_at_head(None))
            .map_err(|e| VecoError::Git(format!("jj load_at_head failed: {e}")))?;

        let mut tx = repo.start_transaction();
        let import_opts = GitImportOptions {
            abandon_unreachable_commits: true,
            record_synthetic_predecessors: true,
            remote_auto_track_bookmarks: HashMap::new(),
        };
        let _stats = block_on_local(import_refs(tx.repo_mut(), &import_opts))
            .map_err(|e| VecoError::Git(format!("jj git import failed: {e}")))?;
        if tx.repo().has_changes() {
            block_on_local(tx.repo_mut().rebase_descendants())
                .map_err(|e| VecoError::Git(format!("jj import rebase_descendants failed: {e}")))?;
            let committed = block_on_local(tx.commit("import git refs"))
                .map_err(|e| VecoError::Git(format!("jj import commit failed: {e}")))?;
            Ok(committed)
        } else {
            Ok(repo)
        }
    }
}

fn bare_refs_match_jj_view(gix_repo: &gix::Repository, view: &jj_lib::view::View) -> bool {
    let Ok(refs) = gix_repo.references() else {
        return false;
    };
    let Ok(mut heads_iter) = refs.prefixed("refs/heads/") else {
        return false;
    };
    let mut git_heads: HashMap<String, String> = HashMap::new();
    while let Some(Ok(mut r)) = heads_iter.next() {
        let name = r.name().as_bstr().to_string();
        let Some(short) = name.strip_prefix("refs/heads/") else {
            continue;
        };
        let Ok(id) = r.peel_to_id() else {
            return false;
        };
        git_heads.insert(short.to_string(), id.detach().to_string());
    }
    let mut jj_heads: HashMap<String, String> = HashMap::new();
    for (name, target) in view.local_bookmarks() {
        let Some(cid) = target.as_normal() else {
            return false;
        };
        jj_heads.insert(name.as_str().to_string(), cid.hex());
    }
    if git_heads != jj_heads {
        return false;
    }

    let Ok(mut tags_iter) = refs.prefixed("refs/tags/") else {
        return false;
    };
    let mut git_tags: HashMap<String, String> = HashMap::new();
    while let Some(Ok(mut r)) = tags_iter.next() {
        let name = r.name().as_bstr().to_string();
        let Some(short) = name.strip_prefix("refs/tags/") else {
            continue;
        };
        let Ok(id) = r.peel_to_id() else {
            return false;
        };
        git_tags.insert(short.to_string(), id.detach().to_string());
    }
    let mut jj_tags: HashMap<String, String> = HashMap::new();
    for (name, target) in view.local_tags() {
        let Some(cid) = target.as_normal() else {
            return false;
        };
        jj_tags.insert(name.as_str().to_string(), cid.hex());
    }
    git_tags == jj_tags
}

fn path_bytes(path: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        path.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().as_bytes().to_vec()
    }
}

/// Synchronizes a repository's JJ sidecar from its bare Git repository.
pub fn sync_from_git(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    actor_name: &str,
    actor_email: &str,
) -> Result<()> {
    let _ = JjSidecarStore::open_synced(state_dir, bare_dir, repo_uuid, actor_name, actor_email)?;
    Ok(())
}

/// Inspects a commit's JJ metadata (`change_id`, unique prefix length, `is_empty`, `has_conflict`).
pub fn inspect_commit(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    oid_hex: &str,
) -> Result<JjCommitMeta> {
    JjSidecarStore::with_synced_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        "veco",
        "veco@localhost",
        |repo| JjSidecarStore::inspect_commit_meta(repo, oid_hex),
    )
}

/// Resolves a full or partial `change_id` to its unique commit hex OID via `jj-lib`.
pub fn resolve_change_id(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    spec: &str,
) -> Result<Option<String>> {
    JjSidecarStore::with_synced_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        "veco",
        "veco@localhost",
        |repo| JjSidecarStore::resolve_change_id_in_repo(repo, spec),
    )
}

/// Resolves a `change_id` prefix and inspects the matched commit in a single sidecar sync.
pub fn resolve_and_inspect_commit(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    spec: &str,
) -> Result<Option<JjCommitMeta>> {
    JjSidecarStore::with_synced_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        "veco",
        "veco@localhost",
        |repo| {
            let Some(oid) = JjSidecarStore::resolve_change_id_in_repo(repo, spec)? else {
                return Ok(None);
            };
            Ok(Some(JjSidecarStore::inspect_commit_meta(repo, &oid)?))
        },
    )
}

/// Updates the stored `git_target` pointer inside `<state_dir>/jj/<repo_uuid>/` after a repo move.
pub fn update_git_target(state_dir: &Path, repo_uuid: Uuid, new_bare_dir: &Path) -> Result<()> {
    let _lock = FileLock::exclusive(&JjSidecarStore::lock_path(state_dir, repo_uuid))?;
    let target_file = JjSidecarStore::sidecar_dir(state_dir, repo_uuid)
        .join("store")
        .join("git_target");
    if !target_file.exists() {
        return Ok(());
    }
    let canon = fs::canonicalize(new_bare_dir).unwrap_or_else(|_| new_bare_dir.to_path_buf());
    write_atomic(&target_file, &path_bytes(&canon), false)
}

/// Permanently deletes `<state_dir>/jj/<repo_uuid>/` under its sidecar lock when purged from trash.
pub fn remove_sidecar(state_dir: &Path, repo_uuid: Uuid) -> Result<()> {
    let _lock = FileLock::exclusive(&JjSidecarStore::lock_path(state_dir, repo_uuid))?;
    let sidecar = JjSidecarStore::sidecar_dir(state_dir, repo_uuid);
    if sidecar.exists() {
        fs::remove_dir_all(&sidecar)?;
    }
    Ok(())
}
