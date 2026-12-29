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

/// Specification for rebasing one branch inside an atomic `jj-lib` stack rebase transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebaseBranchSpec {
    /// Target branch short name whose bookmark will be rebased.
    pub head_branch: String,
    /// Destination base branch short name to rebase onto.
    pub new_base_branch: String,
    /// Optional explicit old base OID so only `old_base_oid..head` is replayed onto `new_base_branch`.
    pub old_base_oid: Option<String>,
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
    rebase_branch_onto_preserving_change_id(
        state_dir,
        bare_dir,
        repo_uuid,
        base_branch,
        head_branch,
        None,
        author,
    )
}

/// Rebases commits in `old_base_oid..head_branch` (or `base_branch..head_branch`) onto `base_branch`.
pub fn rebase_branch_onto_preserving_change_id(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    base_branch: &str,
    head_branch: &str,
    old_base_oid: Option<&str>,
    author: &CommitAuthor,
) -> Result<RebasedBranchResult> {
    let spec = RebaseBranchSpec {
        head_branch: head_branch.to_string(),
        new_base_branch: base_branch.to_string(),
        old_base_oid: old_base_oid.map(ToString::to_string),
    };
    let mut results = rebase_branches_atomic(
        state_dir,
        bare_dir,
        repo_uuid,
        &[spec],
        &format!("rebase {head_branch} onto {base_branch}"),
        author,
    )?;
    results
        .pop()
        .ok_or_else(|| VecoError::Internal("atomic rebase returned no result".into()))
}

/// Rebases a topological sequence of stacked branches in a single atomic `jj-lib` transaction,
/// preserving change IDs, avoiding duplicate parent replay, and stopping child cascade on conflict.
pub fn rebase_branches_atomic(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    specs: &[RebaseBranchSpec],
    op_description: &str,
    author: &CommitAuthor,
) -> Result<Vec<RebasedBranchResult>> {
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    let target_set: HashSet<&str> = specs.iter().map(|s| s.head_branch.as_str()).collect();

    JjSidecarStore::mutate_and_export(
        state_dir,
        bare_dir,
        repo_uuid,
        &author.name,
        &author.email,
        op_description,
        |tx| {
            block_on_local(async {
                let initial_oids: HashMap<String, CommitId> = tx
                    .repo()
                    .view()
                    .local_bookmarks()
                    .filter_map(|(name, target)| {
                        target
                            .as_normal()
                            .cloned()
                            .map(|cid| (name.as_str().to_string(), cid))
                    })
                    .collect();

                let preserved_bookmarks: Vec<(RefNameBuf, RefTarget)> = tx
                    .repo()
                    .view()
                    .local_bookmarks()
                    .filter(|(name, _)| !target_set.contains(name.as_str()))
                    .map(|(name, target)| (name.to_owned(), target.clone()))
                    .collect();

                let mut results = Vec::with_capacity(specs.len());
                let mut conflicted_branches: HashSet<String> = HashSet::new();
                let mut oid_map: HashMap<CommitId, CommitId> = HashMap::new();

                for spec in specs {
                    if conflicted_branches.contains(&spec.new_base_branch) {
                        conflicted_branches.insert(spec.head_branch.clone());
                        continue;
                    }
                    let base_ref_name = RefName::new(&spec.new_base_branch);
                    let head_ref_name = RefName::new(&spec.head_branch);

                    let new_base_id = tx
                        .repo()
                        .view()
                        .get_local_bookmark(base_ref_name)
                        .as_normal()
                        .cloned()
                        .ok_or_else(|| {
                            VecoError::NotFound(format!(
                                "base bookmark not found: {}",
                                spec.new_base_branch
                            ))
                        })?;
                    let old_head_id =
                        initial_oids
                            .get(&spec.head_branch)
                            .cloned()
                            .ok_or_else(|| {
                                VecoError::NotFound(format!(
                                    "head bookmark not found: {}",
                                    spec.head_branch
                                ))
                            })?;

                    let old_base_id = if let Some(ref raw) = spec.old_base_oid {
                        let bytes = hex::decode(raw.trim()).map_err(|e| {
                            VecoError::InvalidInput(format!("invalid old_base_oid '{raw}': {e}"))
                        })?;
                        CommitId::from_bytes(&bytes)
                    } else if let Some(init_base) = initial_oids.get(&spec.new_base_branch)
                        && *init_base != new_base_id
                    {
                        init_base.clone()
                    } else {
                        new_base_id.clone()
                    };

                    if old_base_id == new_base_id && old_head_id == new_base_id {
                        let head_commit = tx
                            .repo()
                            .store()
                            .get_commit_async(&old_head_id)
                            .await
                            .map_err(|e| {
                                VecoError::Git(format!("failed to read head commit: {e}"))
                            })?;
                        results.push(RebasedBranchResult {
                            head_branch: spec.head_branch.clone(),
                            old_head_oid: old_head_id.hex(),
                            new_head_oid: old_head_id.hex(),
                            commits_rebased: 0,
                            tip_change_id: head_commit.change_id().reverse_hex(),
                            has_conflict: head_commit.has_conflict(),
                        });
                        continue;
                    }

                    let to_replay =
                        collect_replay_chain(tx.repo(), &old_base_id, &old_head_id).await?;
                    if to_replay.is_empty() {
                        let head_commit = tx
                            .repo()
                            .store()
                            .get_commit_async(&old_head_id)
                            .await
                            .map_err(|e| {
                                VecoError::Git(format!("failed to read head commit: {e}"))
                            })?;
                        results.push(RebasedBranchResult {
                            head_branch: spec.head_branch.clone(),
                            old_head_oid: old_head_id.hex(),
                            new_head_oid: old_head_id.hex(),
                            commits_rebased: 0,
                            tip_change_id: head_commit.change_id().reverse_hex(),
                            has_conflict: head_commit.has_conflict(),
                        });
                        continue;
                    }

                    let replay_set: HashSet<CommitId> = to_replay.iter().cloned().collect();
                    let mut any_conflict = false;
                    let mut tip_commit = None;

                    for cid in &to_replay {
                        let old_commit =
                            tx.repo().store().get_commit_async(cid).await.map_err(|e| {
                                VecoError::Git(format!("failed to load commit: {e}"))
                            })?;
                        let mut new_parents: Vec<CommitId> = Vec::new();
                        for pid in old_commit.parent_ids() {
                            let mapped = if let Some(rewritten) = oid_map.get(pid) {
                                rewritten.clone()
                            } else if !replay_set.contains(pid) {
                                new_base_id.clone()
                            } else {
                                pid.clone()
                            };
                            if !new_parents.contains(&mapped) {
                                new_parents.push(mapped);
                            }
                        }
                        if new_parents.is_empty() {
                            new_parents.push(new_base_id.clone());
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

                    if any_conflict {
                        conflicted_branches.insert(spec.head_branch.clone());
                    }
                    tx.repo_mut().set_local_bookmark_target(
                        head_ref_name,
                        RefTarget::normal(tip.id().clone()),
                    );

                    results.push(RebasedBranchResult {
                        head_branch: spec.head_branch.clone(),
                        old_head_oid: old_head_id.hex(),
                        new_head_oid: tip.id().hex(),
                        commits_rebased: to_replay.len(),
                        tip_change_id: tip.change_id().reverse_hex(),
                        has_conflict: any_conflict,
                    });
                }

                tx.repo_mut()
                    .rebase_descendants()
                    .await
                    .map_err(|e| VecoError::Git(format!("jj rebase_descendants failed: {e}")))?;

                for (name, target) in preserved_bookmarks {
                    if tx.repo().view().get_local_bookmark(&name) != &target {
                        tx.repo_mut().set_local_bookmark_target(&name, target);
                    }
                }

                Ok(results)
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
