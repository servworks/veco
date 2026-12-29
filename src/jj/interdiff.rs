//! Rebase-aware interdiff via `jj-lib` `MergedTree` 3-way merge (`to_base - from_base + from_head` vs `to_head`).

use std::path::Path;

use futures_util::StreamExt as _;
use jj_lib::backend::CommitId;
use jj_lib::conflicts::{
    ConflictMarkerStyle, ConflictMaterializeOptions, MaterializedTreeValue,
    materialize_merge_result_to_bytes, materialize_tree_value,
};
use jj_lib::files::MergeOptions;
use jj_lib::matchers::EverythingMatcher;
use jj_lib::merge::Merge;
use jj_lib::merged_tree::MergedTree;
use jj_lib::object_id::ObjectId as _;
use jj_lib::repo::Repo as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::git::read::{
    DiffFile, compute_unified_diff, is_binary_bytes, open_gix, resolve_commit_oid,
};
use crate::jj::block_on_local;
use crate::jj::store::JjSidecarStore;
use crate::radicle::CobStore;

/// Rebase-aware interdiff comparing two patch revisions or `(from_base..from_head)` vs `(to_base..to_head)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterdiffResult {
    /// Resolved commit OID of the previous base.
    pub from_base_oid: String,
    /// Resolved commit OID of the previous head.
    pub from_head_oid: String,
    /// Resolved commit OID of the new base.
    pub to_base_oid: String,
    /// Resolved commit OID of the new head.
    pub to_head_oid: String,
    /// True if rebasing `from_head` onto `to_base` produced a conflict tree.
    pub rebased_from_conflict: bool,
    /// Reviewer-relevant file diffs between the rebased old revision and the new revision.
    pub files: Vec<DiffFile>,
    /// Total added lines across `files`.
    pub total_additions: usize,
    /// Total deleted lines across `files`.
    pub total_deletions: usize,
}

/// Computes a rebase-aware interdiff between two revisions of a patch COB.
pub fn patch_interdiff(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    patch_id: &str,
    from_rev: Option<&str>,
    to_rev: Option<&str>,
) -> Result<InterdiffResult> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    if patch.revisions.is_empty() {
        return Err(VecoError::NotFound("patch has no revisions".into()));
    }

    let to_idx = match to_rev.map(str::trim).filter(|s| !s.is_empty()) {
        Some(spec) => resolve_patch_revision_index(&patch.revisions, spec)?,
        None => patch.revisions.len() - 1,
    };
    let from_idx = match from_rev.map(str::trim).filter(|s| !s.is_empty()) {
        Some(spec) => resolve_patch_revision_index(&patch.revisions, spec)?,
        None => to_idx.saturating_sub(1),
    };

    let from_r = &patch.revisions[from_idx];
    let to_r = &patch.revisions[to_idx];
    let gix_repo = open_gix(bare_dir)?;
    let eff_from_base = resolve_effective_base(&gix_repo, &from_r.base_oid, &from_r.head_oid);
    let eff_to_base = resolve_effective_base(&gix_repo, &to_r.base_oid, &to_r.head_oid);
    compute_interdiff(
        state_dir,
        bare_dir,
        repo_uuid,
        &eff_from_base,
        &from_r.head_oid,
        &eff_to_base,
        &to_r.head_oid,
    )
}

fn resolve_effective_base(repo: &gix::Repository, base_spec: &str, head_spec: &str) -> String {
    let base_oid = match resolve_commit_oid(repo, Some(base_spec)) {
        Ok(Some(oid)) => oid,
        _ => return base_spec.to_string(),
    };
    let head_oid = match resolve_commit_oid(repo, Some(head_spec)) {
        Ok(Some(oid)) => oid,
        _ => return base_spec.to_string(),
    };
    repo.merge_base(base_oid, head_oid)
        .ok()
        .flatten()
        .map(|id| id.detach().to_string())
        .unwrap_or_else(|| base_oid.to_string())
}

fn resolve_patch_revision_index(
    revisions: &[crate::radicle::PatchRevision],
    spec: &str,
) -> Result<usize> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(VecoError::InvalidInput("empty revision selector".into()));
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(num) = trimmed.parse::<usize>()
            && num >= 1
            && num <= revisions.len()
        {
            return Ok(num - 1);
        }
        return Err(VecoError::NotFound(format!(
            "patch revision not found: {trimmed}"
        )));
    }
    if let Some(pos) = revisions
        .iter()
        .position(|r| r.id == trimmed || r.head_oid == trimmed)
    {
        return Ok(pos);
    }
    let matches: Vec<usize> = revisions
        .iter()
        .enumerate()
        .filter(|(_, r)| r.id.starts_with(trimmed) || r.head_oid.starts_with(trimmed))
        .map(|(i, _)| i)
        .collect();
    match matches.len() {
        0 => Err(VecoError::NotFound(format!(
            "patch revision not found: {trimmed}"
        ))),
        1 => Ok(matches[0]),
        _ => Err(VecoError::Conflict(format!(
            "ambiguous patch revision prefix: {trimmed}"
        ))),
    }
}

const MAX_INTERDIFF_FILES: usize = 500;
const MAX_INTERDIFF_BLOB_BYTES: usize = 2 * 1024 * 1024;

/// Computes a rebase-aware interdiff between `(from_base..from_head)` and `(to_base..to_head)`.
pub fn compute_interdiff(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    from_base: &str,
    from_head: &str,
    to_base: &str,
    to_head: &str,
) -> Result<InterdiffResult> {
    for (label, val) in [
        ("from_base", from_base),
        ("from_head", from_head),
        ("to_base", to_base),
        ("to_head", to_head),
    ] {
        if val.trim().is_empty() {
            return Err(VecoError::InvalidInput(format!(
                "missing or empty {label} revision"
            )));
        }
    }
    let gix_repo = open_gix(bare_dir)?;
    JjSidecarStore::with_synced_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        "veco",
        "veco@localhost",
        |repo| {
            let resolve = |spec: &str| -> Result<CommitId> {
                let hex_oid = match resolve_commit_oid(&gix_repo, Some(spec)) {
                    Ok(Some(oid)) => oid.to_string(),
                    Ok(None) => {
                        return Err(VecoError::NotFound(format!("revision not found: {spec}")));
                    }
                    Err(VecoError::Conflict(m)) => return Err(VecoError::Conflict(m)),
                    Err(VecoError::NotFound(_)) => {
                        JjSidecarStore::resolve_change_id_in_repo(repo, spec)?.ok_or_else(|| {
                            VecoError::NotFound(format!("revision not found: {spec}"))
                        })?
                    }
                    Err(e) => return Err(e),
                };
                let bytes = hex::decode(&hex_oid)
                    .map_err(|e| VecoError::Git(format!("invalid commit OID '{hex_oid}': {e}")))?;
                Ok(CommitId::from_bytes(&bytes))
            };

            let fb_id = resolve(from_base)?;
            let fh_id = resolve(from_head)?;
            let tb_id = resolve(to_base)?;
            let th_id = resolve(to_head)?;

            block_on_local(async {
                let store = repo.store();
                let fb_commit = store
                    .get_commit_async(&fb_id)
                    .await
                    .map_err(|e| VecoError::NotFound(format!("from_base commit missing: {e}")))?;
                let fh_commit = store
                    .get_commit_async(&fh_id)
                    .await
                    .map_err(|e| VecoError::NotFound(format!("from_head commit missing: {e}")))?;
                let tb_commit = store
                    .get_commit_async(&tb_id)
                    .await
                    .map_err(|e| VecoError::NotFound(format!("to_base commit missing: {e}")))?;
                let th_commit = store
                    .get_commit_async(&th_id)
                    .await
                    .map_err(|e| VecoError::NotFound(format!("to_head commit missing: {e}")))?;

                let rebased_from = if fb_id == tb_id {
                    fh_commit.tree()
                } else {
                    MergedTree::merge(Merge::from_vec(vec![
                        (tb_commit.tree(), "to_base".to_string()),
                        (fb_commit.tree(), "from_base".to_string()),
                        (fh_commit.tree(), "from_head".to_string()),
                    ]))
                    .await
                    .map_err(|e| VecoError::Git(format!("interdiff tree merge failed: {e}")))?
                };
                let rebased_from_conflict = rebased_from.has_conflict();
                let to_head_tree = th_commit.tree();

                let mut diff_stream = rebased_from.diff(&to_head_tree, &EverythingMatcher);
                let mut files = Vec::new();
                let mut total_additions = 0usize;
                let mut total_deletions = 0usize;
                let mat_opts = ConflictMaterializeOptions {
                    marker_style: ConflictMarkerStyle::Diff,
                    marker_len: None,
                    merge: MergeOptions {
                        hunk_level: jj_lib::files::FileMergeHunkLevel::Line,
                        same_change: jj_lib::merge::SameChange::Accept,
                    },
                };

                while let Some(entry) = diff_stream.next().await {
                    if files.len() >= MAX_INTERDIFF_FILES {
                        break;
                    }
                    let diff = entry
                        .values
                        .map_err(|e| VecoError::Git(format!("interdiff entry error: {e}")))?;
                    let path_str = entry.path.as_internal_file_string().to_string();
                    let left_val = materialize_tree_value(
                        store,
                        &entry.path,
                        diff.before,
                        rebased_from.labels(),
                    )
                    .await
                    .map_err(|e| VecoError::Git(format!("interdiff read left failed: {e}")))?;
                    let right_val = materialize_tree_value(
                        store,
                        &entry.path,
                        diff.after,
                        to_head_tree.labels(),
                    )
                    .await
                    .map_err(|e| VecoError::Git(format!("interdiff read right failed: {e}")))?;

                    let left_bytes = materialized_bytes(&entry.path, left_val, &mat_opts).await?;
                    let right_bytes = materialized_bytes(&entry.path, right_val, &mat_opts).await?;

                    let status = match (&left_bytes, &right_bytes) {
                        (None, Some(_)) => "added",
                        (Some(_), None) => "deleted",
                        (Some(l), Some(r)) if l == r => "mode_changed",
                        (Some(_), Some(_)) => "modified",
                        (None, None) => continue,
                    };
                    let l_slice = left_bytes.as_deref().unwrap_or(&[]);
                    let r_slice = right_bytes.as_deref().unwrap_or(&[]);
                    let is_binary = is_binary_bytes(l_slice) || is_binary_bytes(r_slice);
                    let (additions, deletions, patch) = if is_binary || status == "mode_changed" {
                        (0, 0, String::new())
                    } else {
                        compute_unified_diff(&path_str, l_slice, r_slice)
                    };
                    total_additions += additions;
                    total_deletions += deletions;
                    files.push(DiffFile {
                        path: path_str,
                        old_path: None,
                        status: status.to_string(),
                        additions,
                        deletions,
                        is_binary,
                        patch,
                    });
                }

                Ok(InterdiffResult {
                    from_base_oid: fb_id.hex(),
                    from_head_oid: fh_id.hex(),
                    to_base_oid: tb_id.hex(),
                    to_head_oid: th_id.hex(),
                    rebased_from_conflict,
                    files,
                    total_additions,
                    total_deletions,
                })
            })
        },
    )
}

async fn materialized_bytes(
    path: &jj_lib::repo_path::RepoPath,
    val: MaterializedTreeValue,
    opts: &ConflictMaterializeOptions,
) -> Result<Option<Vec<u8>>> {
    match val {
        MaterializedTreeValue::Absent => Ok(None),
        MaterializedTreeValue::File(f) => {
            let mut buf = Vec::new();
            let mut reader = f.reader;
            let mut chunk = [0u8; 16384];
            let mut total = 0usize;
            loop {
                let n = futures_util::AsyncReadExt::read(&mut reader, &mut chunk)
                    .await
                    .map_err(|e| {
                        VecoError::Git(format!(
                            "failed to read file blob {}: {e}",
                            path.as_internal_file_string()
                        ))
                    })?;
                if n == 0 {
                    break;
                }
                total += n;
                if total > MAX_INTERDIFF_BLOB_BYTES {
                    return Ok(Some(b"\0<file exceeds interdiff size limit>".to_vec()));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok(Some(buf))
        }
        MaterializedTreeValue::Symlink { target, .. } => Ok(Some(target.into_bytes())),
        MaterializedTreeValue::FileConflict(fc) => {
            let rendered = materialize_merge_result_to_bytes(&fc.contents, &fc.labels, opts);
            Ok(Some(rendered.into()))
        }
        MaterializedTreeValue::GitSubmodule(id) => Ok(Some(id.hex().into_bytes())),
        MaterializedTreeValue::Tree(id) => Ok(Some(id.hex().into_bytes())),
        MaterializedTreeValue::OtherConflict { .. } => {
            Ok(Some(b"<unresolved tree conflict>".to_vec()))
        }
        MaterializedTreeValue::AccessDenied(_) => Ok(None),
    }
}
