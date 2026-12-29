//! `change-id`-preserving server-side commit rewriting and `jj-lib` rebase execution.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use jj_lib::backend::CommitId;
use jj_lib::object_id::ObjectId as _;
use jj_lib::op_store::RefTarget;
use jj_lib::ref_name::{RefName, RefNameBuf};
use jj_lib::repo::Repo as _;
use jj_lib::rewrite::rebase_commit;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::git::read::{normalize_change_id, normalize_change_id_bytes, open_gix};
use crate::git::write::CommitAuthor;
use crate::jj::block_on_local;
use crate::jj::store::JjSidecarStore;

/// Result of rebasing a branch onto a new base via `jj-lib` while preserving change IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebasedBranchResult {
    /// Target branch short name whose bookmark was rebased.
    pub head_branch: String,
    /// Previous commit OID before rebase.
    pub old_head_oid: String,
    /// New tip commit OID after rebase.
    pub new_head_oid: String,
    /// Number of commits replayed onto the base.
    pub commits_rebased: usize,
    /// Preserved Jujutsu change ID of the rebased tip commit.
    pub tip_change_id: String,
    /// Whether any rebased commit resulted in a JJ conflict tree.
    pub has_conflict: bool,
}

/// Generates a fresh 32-character reverse-hex Jujutsu `change-id` for newly created commits.
pub fn generate_fresh_change_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    normalize_change_id_bytes(&bytes).expect("16 bytes always encode to 32 reverse-hex chars")
}

/// Rebases commits in `base_branch..head_branch` onto `base_branch` via `jj-lib::rewrite::rebase_commit`,
/// preserving every commit's `change-id`, preserving parent DAG topology, and exporting only `head_branch`.
pub fn rebase_branch_preserving_change_id(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    base_branch: &str,
    head_branch: &str,
    author: &CommitAuthor,
) -> Result<RebasedBranchResult> {
    let base_ref_name = RefName::new(base_branch);
    let head_ref_name = RefName::new(head_branch);

    JjSidecarStore::mutate_and_export(
        state_dir,
        bare_dir,
        repo_uuid,
        &author.name,
        &author.email,
        &format!("rebase {head_branch} onto {base_branch}"),
        |tx| {
            block_on_local(async {
                let base_id = tx
                    .repo()
                    .view()
                    .get_local_bookmark(base_ref_name)
                    .as_normal()
                    .cloned()
                    .ok_or_else(|| {
                        VecoError::NotFound(format!("base bookmark not found: {base_branch}"))
                    })?;
                let old_head_id = tx
                    .repo()
                    .view()
                    .get_local_bookmark(head_ref_name)
                    .as_normal()
                    .cloned()
                    .ok_or_else(|| {
                        VecoError::NotFound(format!("head bookmark not found: {head_branch}"))
                    })?;

                // Snapshot all unrelated local bookmarks so only `head_branch` is exported.
                let preserved_bookmarks: Vec<(RefNameBuf, RefTarget)> = tx
                    .repo()
                    .view()
                    .local_bookmarks()
                    .filter(|(name, _)| *name != head_ref_name)
                    .map(|(name, target)| (name.to_owned(), target.clone()))
                    .collect();

                let to_replay = collect_replay_chain(tx.repo(), &base_id, &old_head_id).await?;
                if to_replay.is_empty() {
                    let head_commit = tx
                        .repo()
                        .store()
                        .get_commit_async(&old_head_id)
                        .await
                        .map_err(|e| VecoError::Git(format!("failed to read head commit: {e}")))?;
                    return Ok(RebasedBranchResult {
                        head_branch: head_branch.to_string(),
                        old_head_oid: old_head_id.hex(),
                        new_head_oid: old_head_id.hex(),
                        commits_rebased: 0,
                        tip_change_id: head_commit.change_id().reverse_hex(),
                        has_conflict: head_commit.has_conflict(),
                    });
                }

                let replay_set: HashSet<CommitId> = to_replay.iter().cloned().collect();
                let mut oid_map: HashMap<CommitId, CommitId> = HashMap::new();
                let mut any_conflict = false;
                let mut tip_commit = None;

                for cid in &to_replay {
                    let old_commit = tx
                        .repo()
                        .store()
                        .get_commit_async(cid)
                        .await
                        .map_err(|e| VecoError::Git(format!("failed to load commit: {e}")))?;
                    let mut new_parents: Vec<CommitId> = Vec::new();
                    for pid in old_commit.parent_ids() {
                        let mapped = if let Some(rewritten) = oid_map.get(pid) {
                            rewritten.clone()
                        } else if !replay_set.contains(pid) {
                            base_id.clone()
                        } else {
                            pid.clone()
                        };
                        if !new_parents.contains(&mapped) {
                            new_parents.push(mapped);
                        }
                    }
                    if new_parents.is_empty() {
                        new_parents.push(base_id.clone());
                    }

                    let rebased = rebase_commit(tx.repo_mut(), old_commit, new_parents)
                        .await
                        .map_err(|e| VecoError::Git(format!("jj rebase_commit failed: {e}")))?;
                    if rebased.has_conflict() {
                        any_conflict = true;
                    }
                    oid_map.insert(cid.clone(), rebased.id().clone());
                    if cid == &old_head_id {
                        tip_commit = Some(rebased);
                    }
                }

                let tip = match tip_commit {
                    Some(c) => c,
                    None => {
                        let mapped_tip = oid_map
                            .get(&old_head_id)
                            .cloned()
                            .unwrap_or_else(|| old_head_id.clone());
                        tx.repo()
                            .store()
                            .get_commit_async(&mapped_tip)
                            .await
                            .map_err(|e| {
                                VecoError::Git(format!("failed to read rebased tip: {e}"))
                            })?
                    }
                };

                tx.repo_mut()
                    .set_local_bookmark_target(head_ref_name, RefTarget::normal(tip.id().clone()));
                tx.repo_mut()
                    .rebase_descendants()
                    .await
                    .map_err(|e| VecoError::Git(format!("jj rebase_descendants failed: {e}")))?;

                // Restore any unrelated bookmarks so export_refs only moves `head_branch`.
                for (name, target) in preserved_bookmarks {
                    if tx.repo().view().get_local_bookmark(&name) != &target {
                        tx.repo_mut().set_local_bookmark_target(&name, target);
                    }
                }

                Ok(RebasedBranchResult {
                    head_branch: head_branch.to_string(),
                    old_head_oid: old_head_id.hex(),
                    new_head_oid: tip.id().hex(),
                    commits_rebased: to_replay.len(),
                    tip_change_id: tip.change_id().reverse_hex(),
                    has_conflict: any_conflict,
                })
            })
        },
    )
}

async fn collect_replay_chain(
    repo: &dyn jj_lib::repo::Repo,
    base_id: &CommitId,
    head_id: &CommitId,
) -> Result<Vec<CommitId>> {
    use futures_util::StreamExt as _;
    use jj_lib::revset::RevsetExpression;

    let expr =
        RevsetExpression::commit(base_id.clone()).range(&RevsetExpression::commit(head_id.clone()));
    let revset = expr
        .evaluate(repo)
        .map_err(|e| VecoError::Git(format!("jj range evaluation failed: {e}")))?;
    let mut ids = Vec::new();
    let mut stream = revset.stream();
    while let Some(item) = stream.next().await {
        ids.push(item.map_err(|e| VecoError::Git(format!("jj range stream failed: {e}")))?);
    }
    ids.reverse();
    Ok(ids)
}

fn sanitize_git_ident(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '<' | '>' | '\n' | '\r' | '\0'))
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Writes a Git commit object in `bare_dir` via `gix` while preserving a valid 32-char `change-id` extra header.
#[allow(clippy::too_many_arguments)]
pub fn rewrite_commit_tree_preserving_change_id(
    bare_dir: &Path,
    tree_oid: &str,
    parents: &[&str],
    author_name: &str,
    author_email: &str,
    author_time_override: Option<gix::date::Time>,
    committer: &CommitAuthor,
    message: &str,
    change_id: Option<&str>,
) -> Result<String> {
    let repo = open_gix(bare_dir)?;
    let tree = gix::ObjectId::from_hex(tree_oid.as_bytes())
        .map_err(|e| VecoError::Git(format!("invalid tree OID '{tree_oid}': {e}")))?;
    let mut parent_ids = Vec::with_capacity(parents.len());
    for p in parents {
        let pid = gix::ObjectId::from_hex(p.as_bytes())
            .map_err(|e| VecoError::Git(format!("invalid parent OID '{p}': {e}")))?;
        parent_ids.push(pid);
    }

    let now_time = gix::date::Time::now_utc();
    let author_time = author_time_override.unwrap_or(now_time);

    let mut extra_headers = Vec::new();
    if let Some(cid) = change_id.and_then(normalize_change_id)
        && cid.len() == 32
    {
        extra_headers.push((gix::bstr::BString::from("change-id"), cid.into()));
    }

    let commit = gix::objs::Commit {
        tree,
        parents: parent_ids.into(),
        author: gix::actor::Signature {
            name: sanitize_git_ident(author_name, "veco").into(),
            email: sanitize_git_ident(author_email, "veco@localhost").into(),
            time: author_time,
        },
        committer: gix::actor::Signature {
            name: sanitize_git_ident(&committer.name, "veco").into(),
            email: sanitize_git_ident(&committer.email, "veco@localhost").into(),
            time: now_time,
        },
        encoding: None,
        message: message.into(),
        extra_headers,
    };

    let written = repo
        .write_object(&commit)
        .map_err(|e| VecoError::Git(format!("failed to write commit object: {e}")))?;
    Ok(written.detach().to_string())
}
