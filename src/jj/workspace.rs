//! Local `.jj/` workspace inspection via `jj-lib` for colocated and non-colocated CLI checkouts.

use std::path::{Path, PathBuf};

use jj_lib::default_backend_factories::{
    default_backend_factories, default_working_copy_factories, default_workspace_loader_factory,
};
use jj_lib::git::get_git_repo;
use jj_lib::object_id::ObjectId as _;
use jj_lib::repo::Repo as _;
use serde::{Deserialize, Serialize};

use crate::jj::{block_on_local, server_user_settings};

/// Metadata discovered from an enclosing local `.jj/` workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JjWorkspaceInfo {
    /// Root directory containing `.jj/`.
    pub workspace_root: PathBuf,
    /// Active working-copy (`@`) commit OID.
    pub commit_oid: String,
    /// Normalized reverse-hex change ID of `@` (or `@-` when `@` is empty and has a bookmark).
    pub change_id: String,
    /// Active local bookmark at `@` (or its first parent `@-` when `@` is empty), if any.
    pub bookmark: Option<String>,
    /// Underlying Git repository directory (colocated `.git` or `.jj/repo/store/git`), if Git-backed.
    pub git_dir: Option<PathBuf>,
}

/// Walks upward from `start_dir` for a `.jj/` directory and inspects it using `jj-lib`.
pub fn detect_workspace(start_dir: &Path) -> Option<JjWorkspaceInfo> {
    let ws_root = find_jj_root(start_dir)?;
    let settings = server_user_settings("veco", "veco@localhost").ok()?;
    let loader = default_workspace_loader_factory().create(&ws_root).ok()?;
    let ws = loader
        .load(
            &settings,
            &default_backend_factories(),
            &default_working_copy_factories(),
        )
        .ok()?;
    let repo = block_on_local(ws.repo_loader().load_at_head(Some(ws.workspace_name()))).ok()?;
    let wc_commit_id = repo.view().get_wc_commit_id(ws.workspace_name())?.clone();
    let wc_commit = block_on_local(repo.store().get_commit_async(&wc_commit_id)).ok()?;

    let find_bookmark_at = |cid: &jj_lib::backend::CommitId| -> Option<String> {
        repo.view()
            .local_bookmarks()
            .find(|(_, target)| target.as_normal() == Some(cid))
            .map(|(name, _)| name.as_str().to_string())
    };

    let mut bookmark = find_bookmark_at(&wc_commit_id);
    let mut active_commit = wc_commit.clone();

    // Fall back to `@-` when `@` is empty and has no bookmark of its own.
    if bookmark.is_none()
        && block_on_local(wc_commit.is_empty(repo.index())).unwrap_or(false)
        && let Some(parent_id) = wc_commit.parent_ids().first()
        && let Some(parent_bm) = find_bookmark_at(parent_id)
    {
        bookmark = Some(parent_bm);
        if let Ok(pc) = block_on_local(repo.store().get_commit_async(parent_id)) {
            active_commit = pc;
        }
    }

    let git_dir = get_git_repo(repo.store())
        .ok()
        .map(|g| g.git_dir().to_path_buf());

    Some(JjWorkspaceInfo {
        workspace_root: ws_root,
        commit_oid: active_commit.id().hex(),
        change_id: active_commit.change_id().reverse_hex(),
        bookmark,
        git_dir,
    })
}

fn find_jj_root(start: &Path) -> Option<PathBuf> {
    let mut cur = if start.is_file() {
        start.parent()?.to_path_buf()
    } else {
        start.to_path_buf()
    };
    loop {
        if cur.join(".jj").is_dir() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}
