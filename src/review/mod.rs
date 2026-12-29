//! Advanced patch review workflows, patch stacks, inline suggestions, conflict resolution, and merge queue.

pub(crate) mod queue;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use chrono::{DateTime, Utc};
use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use serde::{Deserialize, Serialize};
use tempfile::tempdir;
use uuid::Uuid;

use crate::acl::{AclEngine, AuthzRequest, BranchRequirements, Policy};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, RefUpdate, VecoEvent};
use crate::git::merge::{MergeResult, MergeStrategy, verify_range_signatures};
use crate::git::read::{
    CompareResult, compare_revs, is_binary_bytes, list_commits, open_gix, read_blob,
    resolve_commit_oid,
};
use crate::git::write::{CommitAuthor, FileWriteRequest, resolve_exact_ref};
use crate::path::RepoPath;
use crate::radicle::cob::{
    AutoMergeConfig, CobStore, CommentLocation, MergeQueueEntry, Patch, PatchState, ReviewVerdict,
};
use crate::store::{CiStatusRecord, RepoRecord, StateStore};
use crate::workspace::personal::{
    PatchReviewProgress, PendingReviewComment, PersonalStateStore, ReviewedFileMarker,
    patch_progress_key,
};

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

// -----------------------------------------------------------------------------
// Patch stacks
// -----------------------------------------------------------------------------

/// Single patch node within a dependency-ordered patch stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchStackNode {
    /// Full patch COB root OID.
    pub patch_id: String,
    /// Short 7-character patch ID prefix.
    pub short_id: String,
    /// Repository-local ordinal patch number.
    pub number: u64,
    /// Patch title.
    pub title: String,
    /// Current lifecycle state.
    pub state: PatchState,
    /// Target base branch short name.
    pub base_branch: String,
    /// Source head branch short name.
    pub head_branch: String,
    /// Latest patch head commit OID.
    pub head_oid: String,
    /// Jujutsu change ID of this patch, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    /// Shared stack identifier, if set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_id: Option<String>,
    /// Declared parent Jujutsu change ID, if stacked on another patch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_parent_change_id: Option<String>,
    /// Resolved parent patch ID within the repository, if found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_patch_id: Option<String>,
    /// Direct child patch IDs stacked on top of this patch.
    #[serde(default)]
    pub children_patch_ids: Vec<String>,
    /// Distance from the base of the stack (`0` for root patches).
    pub depth: usize,
    /// Active reasons blocking this patch from merging immediately.
    #[serde(default)]
    pub blocked_reasons: Vec<String>,
}

/// Deterministic topological view of a patch stack with cycle and blocker analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchStackReport {
    /// Shared stack identifier when the stack carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_id: Option<String>,
    /// Stack nodes ordered base-most first (followed by any cycle members).
    pub nodes: Vec<PatchStackNode>,
    /// Deterministic topological merge order (patch IDs, base-most first).
    pub merge_order: Vec<String>,
    /// Whether a cyclic parent dependency was detected.
    pub has_cycle: bool,
    /// Patch IDs involved in or blocked by a dependency cycle.
    #[serde(default)]
    pub cycle_patch_ids: Vec<String>,
    /// Missing parent declarations as `(patch_id, missing_parent_change_id)` pairs.
    #[serde(default)]
    pub missing_parents: Vec<(String, String)>,
}

/// Builds a deterministic patch stack graph for one patch or all open/draft patches.
pub fn build_patch_stack(
    bare_dir: &Path,
    patch_id: Option<&str>,
    requirements: Option<&BranchRequirements>,
    ci_statuses: &[CiStatusRecord],
) -> Result<PatchStackReport> {
    let all_patches = CobStore::list_patches(bare_dir, None)?;
    let by_id: BTreeMap<String, Patch> = all_patches
        .iter()
        .cloned()
        .map(|p| (p.id.clone(), p))
        .collect();

    // Map change_id -> canonical patch ID (preferring open/draft over merged/archived).
    let mut change_to_patch: BTreeMap<String, String> = BTreeMap::new();
    for p in &all_patches {
        if let Some(ref cid) = p.change_id {
            let replace = match change_to_patch.get(cid).and_then(|id| by_id.get(id)) {
                None => true,
                Some(prev) => {
                    let prev_active = matches!(prev.state, PatchState::Open | PatchState::Draft);
                    let cur_active = matches!(p.state, PatchState::Open | PatchState::Draft);
                    cur_active && !prev_active
                }
            };
            if replace {
                change_to_patch.insert(cid.clone(), p.id.clone());
            }
        }
    }

    let selected_ids: BTreeSet<String> = match patch_id {
        Some(id_or_num) => {
            let anchor = CobStore::get_patch(bare_dir, id_or_num)?;
            collect_connected_stack_ids(&all_patches, &change_to_patch, &anchor.id)
        }
        None => all_patches
            .iter()
            .filter(|p| matches!(p.state, PatchState::Open | PatchState::Draft))
            .map(|p| p.id.clone())
            .collect(),
    };

    let stack_id = selected_ids
        .iter()
        .filter_map(|id| by_id.get(id).and_then(|p| p.stack_id.clone()))
        .next();

    let mut parent_of: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut children_of: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut missing_parents: Vec<(String, String)> = Vec::new();
    let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();

    for id in &selected_ids {
        in_degree.insert(id.clone(), 0);
        children_of.insert(id.clone(), Vec::new());
    }

    for id in &selected_ids {
        let Some(p) = by_id.get(id) else { continue };
        if let Some(ref parent_cid) = p.stack_parent_change_id {
            if let Some(parent_id) = change_to_patch.get(parent_cid) {
                parent_of.insert(id.clone(), Some(parent_id.clone()));
                if selected_ids.contains(parent_id) {
                    if let Some(deg) = in_degree.get_mut(id) {
                        *deg += 1;
                    }
                    if let Some(kids) = children_of.get_mut(parent_id) {
                        kids.push(id.clone());
                    }
                }
            } else {
                parent_of.insert(id.clone(), None);
                missing_parents.push((id.clone(), parent_cid.clone()));
            }
        } else {
            parent_of.insert(id.clone(), None);
        }
    }

    for kids in children_of.values_mut() {
        kids.sort_by_key(|kid| {
            by_id
                .get(kid)
                .map(|p| (p.number, p.id.clone()))
                .unwrap_or((u64::MAX, kid.clone()))
        });
    }
    missing_parents.sort();

    // Deterministic Kahn topological sort ordered by (patch.number, patch.id).
    let mut ready: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut depth_of: BTreeMap<String, usize> = BTreeMap::new();
    for (id, &deg) in &in_degree {
        if deg == 0 {
            let num = by_id.get(id).map(|p| p.number).unwrap_or(u64::MAX);
            ready.insert((num, id.clone()));
            depth_of.insert(id.clone(), 0);
        }
    }

    let mut merge_order: Vec<String> = Vec::with_capacity(selected_ids.len());
    while let Some((_, current_id)) = ready.pop_first() {
        let cur_depth = depth_of.get(&current_id).copied().unwrap_or(0);
        merge_order.push(current_id.clone());
        if let Some(kids) = children_of.get(&current_id) {
            for kid in kids {
                let next_depth = depth_of.get(kid).copied().unwrap_or(0).max(cur_depth + 1);
                depth_of.insert(kid.clone(), next_depth);
                if let Some(deg) = in_degree.get_mut(kid) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        let num = by_id.get(kid).map(|p| p.number).unwrap_or(u64::MAX);
                        ready.insert((num, kid.clone()));
                    }
                }
            }
        }
    }

    let placed: BTreeSet<String> = merge_order.iter().cloned().collect();
    let mut cycle_patch_ids: Vec<String> = selected_ids
        .iter()
        .filter(|id| !placed.contains(*id))
        .cloned()
        .collect();
    cycle_patch_ids.sort_by_key(|id| {
        by_id
            .get(id)
            .map(|p| (p.number, p.id.clone()))
            .unwrap_or((u64::MAX, id.clone()))
    });
    let has_cycle = !cycle_patch_ids.is_empty();
    let cycle_set: BTreeSet<String> = cycle_patch_ids.iter().cloned().collect();

    let ordered_ids: Vec<String> = merge_order
        .iter()
        .chain(cycle_patch_ids.iter())
        .cloned()
        .collect();

    let mut nodes = Vec::with_capacity(ordered_ids.len());
    for id in ordered_ids {
        let Some(p) = by_id.get(&id) else { continue };
        let parent_patch_id = parent_of.get(&id).cloned().flatten();
        let mut blocked = Vec::new();

        if p.state == PatchState::Draft {
            blocked.push("draft".to_string());
        }
        if cycle_set.contains(&id) {
            blocked.push("stack_cycle".to_string());
        }
        if p.stack_parent_change_id.is_some() {
            match parent_patch_id.as_deref().and_then(|pid| by_id.get(pid)) {
                None => blocked.push("missing_parent".to_string()),
                Some(parent) if parent.state != PatchState::Merged => {
                    blocked.push("parent_unmerged".to_string());
                }
                Some(_) => {}
            }
        }

        if matches!(p.state, PatchState::Open | PatchState::Draft) {
            if let Ok(rep) = CobStore::check_mergeable(bare_dir, &p.id)
                && !rep.mergeable
            {
                blocked.push("merge_conflicts".to_string());
            }
            let head_checks: Vec<&CiStatusRecord> = ci_statuses
                .iter()
                .filter(|s| s.commit == p.head_oid)
                .collect();
            let has_ci_fail = head_checks
                .iter()
                .any(|s| s.state == "failure" || s.state == "error");
            let req_ci_unmet = requirements.is_some_and(|r| r.require_ci)
                && (head_checks.is_empty() || head_checks.iter().any(|s| s.state != "success"));
            if has_ci_fail || req_ci_unmet {
                blocked.push("ci_failed".to_string());
            }
            if let Some(req) = requirements
                && req.require_approvals > 0
                && p.approval_count() < req.require_approvals
            {
                blocked.push("approvals_missing".to_string());
            }
        }

        nodes.push(PatchStackNode {
            patch_id: p.id.clone(),
            short_id: p.short_id.clone(),
            number: p.number,
            title: p.title.clone(),
            state: p.state,
            base_branch: p.base_branch.clone(),
            head_branch: p.head_branch.clone(),
            head_oid: p.head_oid.clone(),
            change_id: p.change_id.clone(),
            stack_id: p.stack_id.clone(),
            stack_parent_change_id: p.stack_parent_change_id.clone(),
            parent_patch_id,
            children_patch_ids: children_of.get(&id).cloned().unwrap_or_default(),
            depth: depth_of.get(&id).copied().unwrap_or(0),
            blocked_reasons: blocked,
        });
    }

    Ok(PatchStackReport {
        stack_id,
        nodes,
        merge_order,
        has_cycle,
        cycle_patch_ids,
        missing_parents,
    })
}

/// Summary of one-command/one-push stack synchronization (`stack/sync` or `-o stack.sync`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackSyncReport {
    /// Newly created patches for unmapped bookmarks in the stack.
    pub created: Vec<Patch>,
    /// Existing patches whose head revision or branch was updated.
    pub updated: Vec<Patch>,
    /// Number of open patches linked into stacks.
    pub linked: usize,
    /// Distinct stack IDs present after linking.
    pub stack_ids: Vec<String>,
}

/// Single patch rebased during a stack restack operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestackedPatch {
    /// Patch COB ID.
    pub patch_id: String,
    /// Patch ordinal number.
    pub number: u64,
    /// Branch short name rebased.
    pub head_branch: String,
    /// Previous head commit OID.
    pub old_head_oid: String,
    /// New head commit OID after `jj-lib` rebase.
    pub new_head_oid: String,
    /// Preserved Jujutsu change ID.
    pub change_id: String,
    /// Whether the rebased commit contains JJ conflict markers.
    pub has_conflict: bool,
}

/// Outcome of server-side `jj-lib` stack restacking (`POST /-/patches/stack/restack`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackRestackReport {
    /// Stack identifier restacked.
    pub stack_id: String,
    /// Patches rebased in topological order.
    pub restacked: Vec<RestackedPatch>,
    /// Patches that encountered merge conflicts during restack.
    pub conflicts: Vec<String>,
}

/// Single patch merged during a stack merge train (`POST /-/patches/stack/merge`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedStackItem {
    /// Patch COB ID.
    pub patch_id: String,
    /// Patch ordinal number.
    pub number: u64,
    /// Merged commit OID on base branch.
    pub commit_oid: String,
}

/// Outcome of merging an entire patch stack in topological order (`POST /-/patches/stack/merge`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackMergeReport {
    /// Stack identifier merged.
    pub stack_id: String,
    /// Patches merged in topological order.
    pub merged: Vec<MergedStackItem>,
    /// Patch ID where merging stopped (if any patch was blocked or conflicted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_at: Option<String>,
    /// Reason merging stopped early, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Auto-creates, updates, and links patches for all non-base bookmarks ahead of `base_branch`.
pub fn sync_patch_stack(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    base_branch: &str,
    draft: bool,
    branches_filter: Option<&[String]>,
    author: &CommitAuthor,
) -> Result<StackSyncReport> {
    let _ = crate::jj::store::sync_from_git(
        state_dir,
        bare_dir,
        repo_uuid,
        &author.name,
        &author.email,
    );
    let gix_repo = open_gix(bare_dir)?;
    let base_oid = resolve_commit_oid(&gix_repo, Some(base_branch))?
        .ok_or_else(|| VecoError::NotFound(format!("base branch not found: {base_branch}")))?;

    let filter_set: Option<BTreeSet<&str>> =
        branches_filter.map(|list| list.iter().map(String::as_str).collect());
    let branches = crate::git::read::list_branches(bare_dir)?;
    let mut existing = CobStore::list_patches(bare_dir, None)?;
    let mut created_ids = Vec::new();
    let mut updated_ids = Vec::new();

    // Order candidate branches by commit distance from `base_oid` ascending so parent bookmarks land before children.
    let mut candidates: Vec<(usize, crate::git::read::BranchInfo, gix::ObjectId)> = Vec::new();
    for br in branches {
        if br.name == base_branch {
            continue;
        }
        if let Some(ref allow) = filter_set
            && !allow.contains(br.name.as_str())
        {
            continue;
        }
        let Ok(tip) = gix::ObjectId::from_hex(br.commit_oid.as_bytes()) else {
            continue;
        };
        if tip == base_oid {
            continue;
        }
        let walk_count = gix_repo
            .rev_walk([tip])
            .with_hidden([base_oid])
            .all()
            .ok()
            .map(|iter| iter.take(512).count())
            .unwrap_or(0);
        if walk_count == 0 {
            continue;
        }
        candidates.push((walk_count, br, tip));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.name.cmp(&b.1.name)));

    for (_, br, tip) in candidates {
        let tip_cid = crate::git::read::read_commit_change_id(&gix_repo, tip);
        let matched = existing.iter().find(|p| {
            matches!(p.state, PatchState::Open | PatchState::Draft)
                && (p.head_branch == br.name
                    || (tip_cid.is_some() && p.change_id.as_deref() == tip_cid.as_deref()))
        });
        if let Some(p) = matched.cloned() {
            let mut cur = p;
            let mut changed = false;
            if cur.head_branch != br.name {
                cur = CobStore::edit_patch_head_branch(bare_dir, &cur.id, &br.name, author)?;
                changed = true;
            }
            if cur.head_oid != br.commit_oid {
                cur = CobStore::add_patch_revision(
                    bare_dir,
                    &cur.id,
                    &br.commit_oid,
                    "synced by stack sync",
                    author,
                )?;
                changed = true;
            }
            if changed {
                updated_ids.push(cur.id.clone());
                if let Some(slot) = existing.iter_mut().find(|x| x.id == cur.id) {
                    *slot = cur;
                }
            }
        } else {
            // Skip branches whose current tip already belongs to a closed/archived/merged patch.
            let closed_at_tip = existing.iter().any(|p| {
                !matches!(p.state, PatchState::Open | PatchState::Draft)
                    && p.head_oid == br.commit_oid
                    && (p.head_branch == br.name
                        || (tip_cid.is_some() && p.change_id.as_deref() == tip_cid.as_deref()))
            });
            if closed_at_tip {
                continue;
            }
            let derived_base = find_nearest_open_parent_branch(&gix_repo, tip, base_oid, &existing)
                .unwrap_or_else(|| base_branch.to_string());
            let title = if br.subject.trim().is_empty() {
                format!("Patch from {}", br.name)
            } else {
                br.subject.clone()
            };
            let patch = CobStore::create_patch(
                bare_dir,
                &crate::radicle::NewPatchRequest {
                    title,
                    description: String::new(),
                    base_branch: derived_base,
                    head_branch: br.name.clone(),
                    labels: Vec::new(),
                    draft,
                    author: author.clone(),
                },
            )?;
            created_ids.push(patch.id.clone());
            existing.push(patch);
        }
    }

    crate::hooks::post_receive::link_stacked_patches(bare_dir, &gix_repo, author);

    // Retarget any pre-existing child patches whose base_branch doesn't yet point at their parent.
    let after = CobStore::list_patches(bare_dir, None)?;
    let by_cid: BTreeMap<String, Patch> = after
        .iter()
        .filter(|p| matches!(p.state, PatchState::Open | PatchState::Draft))
        .filter_map(|p| p.change_id.clone().map(|cid| (cid, p.clone())))
        .collect();
    let mut linked = 0usize;
    let mut stack_ids = BTreeSet::new();
    for p in &after {
        if !matches!(p.state, PatchState::Open | PatchState::Draft) {
            continue;
        }
        if let Some(ref sid) = p.stack_id {
            linked += 1;
            stack_ids.insert(sid.clone());
        }
        if let Some(ref parent_cid) = p.stack_parent_change_id
            && let Some(parent_patch) = by_cid.get(parent_cid)
            && p.base_branch != parent_patch.head_branch
        {
            let _ = CobStore::edit_patch(
                bare_dir,
                &p.id,
                None,
                None,
                Some(parent_patch.head_branch.clone()),
                author,
            );
        }
    }

    let created = created_ids
        .iter()
        .filter_map(|id| CobStore::get_patch(bare_dir, id).ok())
        .collect();
    let updated = updated_ids
        .iter()
        .filter_map(|id| CobStore::get_patch(bare_dir, id).ok())
        .collect();

    Ok(StackSyncReport {
        created,
        updated,
        linked,
        stack_ids: stack_ids.into_iter().collect(),
    })
}

fn find_nearest_open_parent_branch(
    repo: &gix::Repository,
    tip: gix::ObjectId,
    base_oid: gix::ObjectId,
    open_patches: &[Patch],
) -> Option<String> {
    let by_oid: BTreeMap<gix::ObjectId, String> = open_patches
        .iter()
        .filter(|p| matches!(p.state, PatchState::Open | PatchState::Draft))
        .filter_map(|p| {
            let oid = resolve_commit_oid(repo, Some(&p.head_oid)).ok().flatten()?;
            Some((oid, p.head_branch.clone()))
        })
        .collect();
    if by_oid.is_empty() {
        return None;
    }
    let stop_oid = repo
        .merge_base(base_oid, tip)
        .ok()
        .flatten()
        .map(|id| id.detach())
        .unwrap_or(base_oid);
    let mut queue = std::collections::VecDeque::new();
    let mut seen = BTreeSet::new();
    seen.insert(tip);
    if let Ok(commit) = repo.find_commit(tip) {
        for pid in commit.parent_ids() {
            let d = pid.detach();
            if seen.insert(d) {
                queue.push_back(d);
            }
        }
    }
    let mut visited = 0usize;
    while let Some(cur) = queue.pop_front() {
        if visited >= 256 || cur == stop_oid {
            continue;
        }
        visited += 1;
        if let Some(br) = by_oid.get(&cur) {
            return Some(br.clone());
        }
        if let Ok(commit) = repo.find_commit(cur) {
            for pid in commit.parent_ids() {
                let d = pid.detach();
                if seen.insert(d) {
                    queue.push_back(d);
                }
            }
        }
    }
    None
}

/// When `merged_patch` lands into `merged_patch.base_branch`, retargets direct open child patches
/// to `merged_patch.base_branch` and clears their `stack_parent_change_id`.
pub fn retarget_stack_children(
    bare_dir: &Path,
    merged_patch: &Patch,
    author: &CommitAuthor,
) -> Result<Vec<Patch>> {
    let all = CobStore::list_patches(bare_dir, None)?;
    let mut retargeted = Vec::new();
    for child in all {
        if !matches!(child.state, PatchState::Open | PatchState::Draft)
            || child.id == merged_patch.id
        {
            continue;
        }
        let is_direct_child = (merged_patch.change_id.is_some()
            && child.stack_parent_change_id == merged_patch.change_id)
            || child.base_branch == merged_patch.head_branch;
        if !is_direct_child {
            continue;
        }
        let mut updated = child.clone();
        if updated.base_branch != merged_patch.base_branch {
            updated = CobStore::edit_patch(
                bare_dir,
                &updated.id,
                None,
                None,
                Some(merged_patch.base_branch.clone()),
                author,
            )?;
        }
        if updated.stack_parent_change_id == merged_patch.change_id
            && merged_patch.change_id.is_some()
        {
            updated = CobStore::set_patch_stack(
                bare_dir,
                &updated.id,
                updated.change_id.clone(),
                updated.stack_id.clone(),
                None,
                author,
            )?;
        }
        retargeted.push(updated);
    }
    Ok(retargeted)
}

/// Generates a deterministic-prefix unique branch name for reverting a merged patch.
pub fn generate_revert_branch_name(patch: &Patch) -> Result<String> {
    if patch.state != PatchState::Merged {
        return Err(VecoError::Conflict(format!(
            "patch !{} is not merged (state: {:?})",
            patch.number, patch.state
        )));
    }
    let merge_rec = patch
        .merges
        .last()
        .ok_or_else(|| VecoError::Conflict("merged patch has no merge commit record".into()))?;
    let short_sha: String = merge_rec.commit_oid.chars().take(7).collect();
    Ok(format!(
        "revert-patch-{}-{short_sha}-{}",
        patch.number,
        &Uuid::new_v4().simple().to_string()[..6]
    ))
}

/// Reverts a merged patch by creating a revert branch off `base_branch`, reverting the merged commit(s)
/// worktree-free with fresh JJ `change-id`s, and opening a new revert patch COB.
pub fn revert_merged_patch(
    bare_dir: &Path,
    patch_id: &str,
    title_override: Option<&str>,
    draft: bool,
    author: &CommitAuthor,
) -> Result<Patch> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let revert_branch = generate_revert_branch_name(&patch)?;
    revert_merged_patch_on_branch(
        bare_dir,
        &patch,
        &revert_branch,
        title_override,
        draft,
        author,
    )
}

/// Reverts a merged patch onto a caller-specified (ACL-checked) `revert_branch` and opens a revert patch COB.
pub fn revert_merged_patch_on_branch(
    bare_dir: &Path,
    patch: &Patch,
    revert_branch: &str,
    title_override: Option<&str>,
    draft: bool,
    author: &CommitAuthor,
) -> Result<Patch> {
    if patch.state != PatchState::Merged {
        return Err(VecoError::Conflict(format!(
            "patch !{} is not merged (state: {:?})",
            patch.number, patch.state
        )));
    }
    let merge_rec = patch
        .merges
        .last()
        .ok_or_else(|| VecoError::Conflict("merged patch has no merge commit record".into()))?;

    let commits_to_revert: Vec<String> = if merge_rec.strategy == MergeStrategy::Rebase {
        let count = merge_rec.commits_created.unwrap_or(1).max(1);
        if count > 1 {
            let out = std::process::Command::new("git")
                .arg("--git-dir")
                .arg(bare_dir)
                .args([
                    "rev-list",
                    "--first-parent",
                    &format!("--max-count={count}"),
                    &merge_rec.commit_oid,
                ])
                .output()?;
            if !out.status.success() {
                return Err(VecoError::Git(format!(
                    "failed to enumerate rebased commits for revert: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            let list: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .collect();
            if list.is_empty() {
                vec![merge_rec.commit_oid.clone()]
            } else {
                list
            }
        } else {
            vec![merge_rec.commit_oid.clone()]
        }
    } else {
        vec![merge_rec.commit_oid.clone()]
    };

    crate::git::write::create_branch(bare_dir, revert_branch, &patch.base_branch)?;
    let total = commits_to_revert.len();
    for (idx, oid) in commits_to_revert.iter().enumerate() {
        let revert_msg = if total == 1 {
            format!(
                "Revert \"{}\"\n\nReverts patch !{} (commit {oid}).",
                patch.title, patch.number
            )
        } else {
            format!(
                "Revert \"{}\" ({}/{})\n\nReverts commit {oid} from patch !{}.",
                patch.title,
                idx + 1,
                total,
                patch.number
            )
        };
        if let Err(err) = crate::git::write::revert_commit_in_bare_repo(
            bare_dir,
            oid,
            revert_branch,
            Some(&revert_msg),
            author,
        ) {
            let _ = crate::git::write::delete_branch(bare_dir, revert_branch);
            return Err(err);
        }
    }

    let title = title_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("Revert \"{}\"", patch.title));
    let description = format!(
        "Reverts patch !{} (`{}`).",
        patch.number, merge_rec.commit_oid
    );
    match CobStore::create_patch(
        bare_dir,
        &crate::radicle::NewPatchRequest {
            title,
            description,
            base_branch: patch.base_branch.clone(),
            head_branch: revert_branch.to_string(),
            labels: Vec::new(),
            draft,
            author: author.clone(),
        },
    ) {
        Ok(created) => Ok(created),
        Err(err) => {
            let _ = crate::git::write::delete_branch(bare_dir, revert_branch);
            Err(err)
        }
    }
}

/// Rebases all open/draft patches in a stack onto their respective base branches atomically in
/// topological order via `jj-lib`, preserving every commit's `change-id` and appending a new `PatchRevision`.
pub fn restack_patch_stack(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    stack_id_or_patch: &str,
    author: &CommitAuthor,
) -> Result<StackRestackReport> {
    let all = CobStore::list_patches(bare_dir, None)?;
    let anchor = all
        .iter()
        .find(|p| p.stack_id.as_deref() == Some(stack_id_or_patch))
        .cloned()
        .or_else(|| CobStore::get_patch(bare_dir, stack_id_or_patch).ok())
        .ok_or_else(|| {
            VecoError::NotFound(format!("stack or patch not found: {stack_id_or_patch}"))
        })?;

    let stack_report = build_patch_stack(bare_dir, Some(&anchor.id), None, &[])?;
    if stack_report.has_cycle {
        return Err(VecoError::Conflict(
            "cannot restack patch stack containing a dependency cycle".into(),
        ));
    }
    let stack_id = stack_report
        .stack_id
        .clone()
        .unwrap_or_else(|| anchor.id.clone());

    let mut ordered_patches: Vec<Patch> = Vec::new();
    let mut by_change_id: BTreeMap<String, Patch> = BTreeMap::new();
    for pid in &stack_report.merge_order {
        let patch = CobStore::get_patch(bare_dir, pid)?;
        if !matches!(patch.state, PatchState::Open | PatchState::Draft) {
            continue;
        }
        if let Some(ref cid) = patch.change_id {
            by_change_id.insert(cid.clone(), patch.clone());
        }
        ordered_patches.push(patch);
    }

    let mut specs = Vec::with_capacity(ordered_patches.len());
    for patch in &ordered_patches {
        let parent_in_stack = patch
            .stack_parent_change_id
            .as_ref()
            .and_then(|pcid| by_change_id.get(pcid));
        let (new_base_branch, old_base_oid) = match parent_in_stack {
            Some(parent) => (parent.head_branch.clone(), Some(parent.head_oid.clone())),
            None => (patch.base_branch.clone(), None),
        };
        specs.push(crate::jj::RebaseBranchSpec {
            head_branch: patch.head_branch.clone(),
            new_base_branch,
            old_base_oid,
        });
    }

    let rebase_results = crate::jj::rebase_branches_atomic(
        state_dir,
        bare_dir,
        repo_uuid,
        &specs,
        &format!("restack patch stack {stack_id}"),
        author,
    )?;

    let mut restacked = Vec::new();
    let mut conflicts = Vec::new();
    let patch_by_branch: BTreeMap<String, Patch> = ordered_patches
        .into_iter()
        .map(|p| (p.head_branch.clone(), p))
        .collect();

    for res in rebase_results {
        let Some(patch) = patch_by_branch.get(&res.head_branch) else {
            continue;
        };
        if res.has_conflict {
            conflicts.push(patch.id.clone());
        }
        if res.new_head_oid != patch.head_oid {
            let _ = CobStore::add_patch_revision(
                bare_dir,
                &patch.id,
                &res.new_head_oid,
                &format!("restacked onto {}", patch.base_branch),
                author,
            )?;
        }
        restacked.push(RestackedPatch {
            patch_id: patch.id.clone(),
            number: patch.number,
            head_branch: patch.head_branch.clone(),
            old_head_oid: res.old_head_oid,
            new_head_oid: res.new_head_oid,
            change_id: res.tip_change_id,
            has_conflict: res.has_conflict,
        });
    }

    Ok(StackRestackReport {
        stack_id,
        restacked,
        conflicts,
    })
}

/// Merges an entire approved stack in topological `merge_order`, enforcing per-branch requirements
/// and automatically retargeting and restacking child patches via `jj-lib` without duplicating parent commits.
#[allow(clippy::too_many_arguments)]
pub fn merge_patch_stack(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    stack_id_or_patch: &str,
    strategy: MergeStrategy,
    delete_branches: bool,
    ci_statuses: &[CiStatusRecord],
    requirements_by_branch: &BTreeMap<String, BranchRequirements>,
    default_branch: &str,
    restack_allowed_branches: &BTreeSet<String>,
    author: &CommitAuthor,
) -> Result<StackMergeReport> {
    let all = CobStore::list_patches(bare_dir, None)?;
    let anchor = all
        .iter()
        .find(|p| p.stack_id.as_deref() == Some(stack_id_or_patch))
        .cloned()
        .or_else(|| CobStore::get_patch(bare_dir, stack_id_or_patch).ok())
        .ok_or_else(|| {
            VecoError::NotFound(format!("stack or patch not found: {stack_id_or_patch}"))
        })?;

    let stack_report = build_patch_stack(bare_dir, Some(&anchor.id), None, ci_statuses)?;
    if stack_report.has_cycle {
        return Err(VecoError::Conflict(
            "cannot merge patch stack containing a dependency cycle".into(),
        ));
    }
    let stack_id = stack_report
        .stack_id
        .clone()
        .unwrap_or_else(|| anchor.id.clone());

    let mut merged = Vec::new();
    for pid in &stack_report.merge_order {
        let patch = CobStore::get_patch(bare_dir, pid)?;
        if patch.state == PatchState::Merged {
            continue;
        }
        if patch.state != PatchState::Open {
            return Ok(StackMergeReport {
                stack_id,
                merged,
                stopped_at: Some(patch.id),
                reason: Some(format!("patch !{} is {:?}", patch.number, patch.state)),
            });
        }
        let reqs = requirements_by_branch
            .get(&patch.base_branch)
            .cloned()
            .unwrap_or_default();

        let sig_store = StateStore::open(state_dir).ok();
        match CobStore::merge_patch_with_store(
            bare_dir,
            &patch.id,
            strategy,
            author,
            reqs,
            ci_statuses.to_vec(),
            delete_branches,
            sig_store.as_ref(),
        ) {
            Ok((merged_patch, merge_res)) => {
                merged.push(MergedStackItem {
                    patch_id: merged_patch.id.clone(),
                    number: merged_patch.number,
                    commit_oid: merge_res.commit_oid.clone(),
                });
                let children = retarget_stack_children(bare_dir, &merged_patch, author)?;
                for child in children {
                    if child.head_branch == default_branch
                        || !restack_allowed_branches.contains(&child.head_branch)
                    {
                        continue;
                    }
                    // Skip rewriting child if merged_patch fast-forwarded cleanly onto base (child already sits on top).
                    if merge_res.commit_oid == merged_patch.head_oid {
                        continue;
                    }
                    if let Ok(rb) = crate::jj::rebase_branch_onto_preserving_change_id(
                        state_dir,
                        bare_dir,
                        repo_uuid,
                        &child.base_branch,
                        &child.head_branch,
                        Some(&merged_patch.head_oid),
                        author,
                    ) && !rb.has_conflict
                        && rb.new_head_oid != child.head_oid
                    {
                        let _ = CobStore::add_patch_revision(
                            bare_dir,
                            &child.id,
                            &rb.new_head_oid,
                            &format!("auto-restacked onto {}", child.base_branch),
                            author,
                        );
                    }
                }
            }
            Err(err) => {
                return Ok(StackMergeReport {
                    stack_id,
                    merged,
                    stopped_at: Some(patch.id),
                    reason: Some(err.to_string()),
                });
            }
        }
    }

    Ok(StackMergeReport {
        stack_id,
        merged,
        stopped_at: None,
        reason: None,
    })
}

fn collect_connected_stack_ids(
    all_patches: &[Patch],
    change_to_patch: &BTreeMap<String, String>,
    anchor_id: &str,
) -> BTreeSet<String> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut by_stack_id: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for p in all_patches {
        adj.entry(p.id.clone()).or_default();
        if let Some(ref sid) = p.stack_id
            && !sid.trim().is_empty()
        {
            by_stack_id
                .entry(sid.clone())
                .or_default()
                .push(p.id.clone());
        }
        if let Some(ref parent_cid) = p.stack_parent_change_id
            && let Some(parent_id) = change_to_patch.get(parent_cid)
        {
            adj.entry(p.id.clone())
                .or_default()
                .insert(parent_id.clone());
            adj.entry(parent_id.clone())
                .or_default()
                .insert(p.id.clone());
        }
    }

    for members in by_stack_id.values() {
        for i in 0..members.len() {
            for j in (i + 1)..members.len() {
                adj.entry(members[i].clone())
                    .or_default()
                    .insert(members[j].clone());
                adj.entry(members[j].clone())
                    .or_default()
                    .insert(members[i].clone());
            }
        }
    }

    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(anchor_id.to_string());
    queue.push_back(anchor_id.to_string());
    while let Some(cur) = queue.pop_front() {
        if let Some(neighbors) = adj.get(&cur) {
            for nb in neighbors {
                if visited.insert(nb.clone()) {
                    queue.push_back(nb.clone());
                }
            }
        }
    }
    visited
}

// -----------------------------------------------------------------------------
// Changes since last review & cross-device file progress
// -----------------------------------------------------------------------------

/// Per-file review progress classification against the current patch head blob OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileReviewStatus {
    /// File blob OID matches the persisted reviewed marker.
    Reviewed,
    /// File was previously reviewed, but its blob OID changed in a newer revision.
    ChangedSinceReview,
    /// File has not been marked reviewed by this user.
    Unreviewed,
}

/// Review progress entry for a single file touched by a patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileReviewState {
    /// Repository-relative file path.
    pub path: String,
    /// Git diff status (`added`, `modified`, `deleted`, `mode_changed`).
    pub diff_status: String,
    /// Current review classification for this file.
    pub review_status: FileReviewStatus,
    /// Current blob OID at `patch.head_oid` (all zeros if deleted).
    pub current_blob_oid: String,
    /// Blob OID recorded when the reviewer last marked this file reviewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_blob_oid: Option<String>,
    /// Timestamp when the file was last marked reviewed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewed_at: Option<DateTime<Utc>>,
}

/// Changes-since-last-review diff and per-file cross-device progress report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDeltaReport {
    /// Canonical patch COB root OID.
    pub patch_id: String,
    /// Current patch base commit OID.
    pub base_oid: String,
    /// Current patch head commit OID.
    pub head_oid: String,
    /// Last revision ID reviewed by this user, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_revision_id: Option<String>,
    /// Head commit OID at the user's last review checkpoint, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_head_oid: Option<String>,
    /// Timestamp of the user's last review checkpoint, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<DateTime<Utc>>,
    /// Starting commit OID used to compute `delta` (`last_reviewed_head_oid` or `base_oid`).
    pub delta_from_oid: String,
    /// Commits and file diffs between `delta_from_oid` and `head_oid`.
    pub delta: CompareResult,
    /// Per-file review status across all files changed by the patch.
    pub files: Vec<FileReviewState>,
    /// Count of files currently marked `reviewed`.
    pub reviewed_count: usize,
    /// Count of files marked `changed_since_review` (stale).
    pub stale_count: usize,
    /// Count of files currently `unreviewed`.
    pub unreviewed_count: usize,
}

/// Marks or unmarks a file as reviewed at the current `patch.head_oid` in durable personal state.
#[allow(clippy::too_many_arguments)]
pub fn mark_file_reviewed(
    _cfg: &VecoConfig,
    store: &StateStore,
    username: &str,
    repo_uuid: Uuid,
    bare_dir: &Path,
    patch_id: &str,
    file_path: &str,
    reviewed: bool,
) -> Result<PatchReviewProgress> {
    let clean_path = file_path.trim().trim_matches('/');
    if clean_path.is_empty() {
        return Err(VecoError::InvalidPath("file_path must not be empty".into()));
    }
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let blob_oid = resolve_blob_oid_at_commit(bare_dir, &patch.head_oid, clean_path)?;
    let rev_id = patch
        .revisions
        .last()
        .map(|r| r.id.clone())
        .unwrap_or_else(|| patch.id.clone());
    let key = patch_progress_key(repo_uuid, &patch.id);

    PersonalStateStore::update(store, username, |ws| {
        let entry = ws.review_progress.entry(key).or_default();
        if reviewed {
            entry.files.insert(
                clean_path.to_string(),
                ReviewedFileMarker {
                    blob_oid,
                    revision_id: rev_id,
                    head_oid: patch.head_oid.clone(),
                    reviewed_at: Utc::now(),
                },
            );
        } else {
            entry.files.remove(clean_path);
        }
        Ok(entry.clone())
    })
}

/// Computes incremental changes since the user's last review and per-file staleness markers.
pub fn changes_since_last_review(
    _cfg: &VecoConfig,
    store: &StateStore,
    username: &str,
    repo_uuid: Uuid,
    bare_dir: &Path,
    patch_id: &str,
) -> Result<ReviewDeltaReport> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let ws = PersonalStateStore::load(store, username)?;
    let key = patch_progress_key(repo_uuid, &patch.id);
    let progress = ws.review_progress.get(&key);

    let gix_repo = open_gix(bare_dir)?;
    let last = patch
        .reviews
        .iter()
        .rev()
        .find(|r| r.reviewer.eq_ignore_ascii_case(username));
    let reviewed = last.and_then(|r| patch.revisions.iter().find(|v| v.id == r.revision_id));
    let delta_from_oid = reviewed
        .map(|r| r.head_oid.as_str())
        .filter(|oid| {
            resolve_commit_oid(&gix_repo, Some(oid))
                .ok()
                .flatten()
                .is_some()
        })
        .map(ToString::to_string)
        .unwrap_or_else(|| patch.base_oid.clone());

    let delta = compare_revs(bare_dir, &delta_from_oid, &patch.head_oid)?;
    let full_diff = compare_revs(bare_dir, &patch.base_oid, &patch.head_oid)?;

    let mut files = Vec::with_capacity(full_diff.files.len());
    let mut reviewed_count = 0usize;
    let mut stale_count = 0usize;
    let mut unreviewed_count = 0usize;

    for f in &full_diff.files {
        let current_blob_oid = resolve_blob_oid_at_commit(bare_dir, &patch.head_oid, &f.path)?;
        let marker = progress.and_then(|p| p.files.get(&f.path));
        let (review_status, reviewed_blob_oid, reviewed_at) = match marker {
            Some(m) if m.blob_oid == current_blob_oid => {
                reviewed_count += 1;
                (
                    FileReviewStatus::Reviewed,
                    Some(m.blob_oid.clone()),
                    Some(m.reviewed_at),
                )
            }
            Some(m) => {
                stale_count += 1;
                (
                    FileReviewStatus::ChangedSinceReview,
                    Some(m.blob_oid.clone()),
                    Some(m.reviewed_at),
                )
            }
            None => {
                unreviewed_count += 1;
                (FileReviewStatus::Unreviewed, None, None)
            }
        };
        files.push(FileReviewState {
            path: f.path.clone(),
            diff_status: f.status.clone(),
            review_status,
            current_blob_oid,
            reviewed_blob_oid,
            reviewed_at,
        });
    }

    Ok(ReviewDeltaReport {
        patch_id: patch.id,
        base_oid: patch.base_oid,
        head_oid: patch.head_oid,
        last_reviewed_revision_id: reviewed.map(|r| r.id.clone()),
        last_reviewed_head_oid: reviewed.map(|r| r.head_oid.clone()),
        last_reviewed_at: last.map(|r| r.created_at),
        delta_from_oid,
        delta,
        files,
        reviewed_count,
        stale_count,
        unreviewed_count,
    })
}

fn resolve_blob_oid_at_commit(
    bare_dir: &Path,
    commit_oid: &str,
    file_path: &str,
) -> Result<String> {
    let repo = open_gix(bare_dir)?;
    let oid = resolve_commit_oid(&repo, Some(commit_oid))?
        .ok_or_else(|| VecoError::NotFound(format!("commit not found: {commit_oid}")))?;
    let commit = repo
        .find_commit(oid)
        .map_err(|e| VecoError::Git(format!("failed to load commit '{commit_oid}': {e}")))?;
    let tree = commit
        .tree()
        .map_err(|e| VecoError::Git(format!("failed to load tree for '{commit_oid}': {e}")))?;
    let clean = file_path.trim_matches('/');
    match tree
        .lookup_entry_by_path(clean)
        .map_err(|e| VecoError::Git(format!("tree lookup failed for '{clean}': {e}")))?
    {
        Some(entry) => Ok(entry.oid().to_string()),
        None => Ok(ZERO_OID.to_string()),
    }
}

// -----------------------------------------------------------------------------
// Pending batch review comments
// -----------------------------------------------------------------------------

/// Result of atomically submitting a batch of pending review comments and verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmittedBatchReview {
    /// Updated patch COB after posting all comments and review verdict.
    pub patch: Patch,
    /// Number of pending comments posted as COB operations.
    pub comments_posted: usize,
    /// Review verdict recorded on the latest revision.
    pub verdict: ReviewVerdict,
    /// Updated cross-device review progress checkpoint.
    pub progress: PatchReviewProgress,
}

/// Adds a draft comment to the user's pending batch review queue for a patch.
#[allow(clippy::too_many_arguments)]
pub fn add_pending_comment(
    store: &StateStore,
    username: &str,
    repo_uuid: Uuid,
    bare_dir: &Path,
    patch_id: &str,
    body: &str,
    reply_to: Option<String>,
    location: Option<CommentLocation>,
) -> Result<PendingReviewComment> {
    if body.trim().is_empty() {
        return Err(VecoError::InvalidInput(
            "pending comment body must not be empty".into(),
        ));
    }
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let key = patch_progress_key(repo_uuid, &patch.id);
    let mut location = location;
    if let Some(loc) = &mut location {
        loc.pin_suggestion(&patch.head_oid)?;
    }
    let item = PendingReviewComment {
        revision_id: patch
            .revisions
            .last()
            .map(|r| r.id.clone())
            .unwrap_or_else(|| patch.id.clone()),
        id: Uuid::new_v4().to_string(),
        body: body.to_string(),
        reply_to,
        location,
        created_at: Utc::now(),
    };

    PersonalStateStore::update(store, username, |ws| {
        ws.pending_reviews
            .entry(key)
            .or_default()
            .push(item.clone());
        Ok(item)
    })
}

/// Lists all draft comments currently queued in the user's pending review batch for a patch.
pub fn list_pending_comments(
    store: &StateStore,
    username: &str,
    repo_uuid: Uuid,
    bare_dir: &Path,
    patch_id: &str,
) -> Result<Vec<PendingReviewComment>> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let key = patch_progress_key(repo_uuid, &patch.id);
    let ws = PersonalStateStore::load(store, username)?;
    Ok(ws.pending_reviews.get(&key).cloned().unwrap_or_default())
}

/// Discards all pending draft review comments for a patch, returning how many were removed.
pub fn discard_pending_comments(
    store: &StateStore,
    username: &str,
    repo_uuid: Uuid,
    bare_dir: &Path,
    patch_id: &str,
) -> Result<usize> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let key = patch_progress_key(repo_uuid, &patch.id);
    PersonalStateStore::update(store, username, |ws| {
        Ok(ws
            .pending_reviews
            .remove(&key)
            .map(|v| v.len())
            .unwrap_or(0))
    })
}

/// Posts all pending review comments, records the review verdict, updates progress, and clears the batch queue.
#[allow(clippy::too_many_arguments)]
pub fn submit_pending_review(
    _cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    repo: &RepoRecord,
    bare_dir: &Path,
    patch_id: &str,
    verdict: ReviewVerdict,
    summary: &str,
    author: &CommitAuthor,
) -> Result<SubmittedBatchReview> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let key = patch_progress_key(repo.uuid, &patch.id);
    let (updated_patch, comments_posted, progress) =
        PersonalStateStore::update(store, &author.name, |ws| {
            let pending = ws.pending_reviews.remove(&key).unwrap_or_default();
            let updated =
                CobStore::submit_batch(bare_dir, &patch.id, &pending, verdict, summary, author)?;
            let entry = ws.review_progress.entry(key).or_default();
            entry.last_reviewed_revision_id = patch.revisions.last().map(|r| r.id.clone());
            entry.last_reviewed_head_oid = Some(patch.head_oid.clone());
            entry.last_reviewed_at = Some(Utc::now());
            Ok((updated, pending.len(), entry.clone()))
        })?;

    bus.publish(VecoEvent::CobChanged {
        repo_uuid: repo.uuid,
        kind: "patch".to_string(),
        object_id: updated_patch.id.clone(),
        action: "review".to_string(),
        actor: author.name.clone(),
    });

    Ok(SubmittedBatchReview {
        patch: updated_patch,
        comments_posted,
        verdict,
        progress,
    })
}

// -----------------------------------------------------------------------------
// One-click inline suggestion apply
// -----------------------------------------------------------------------------

/// Result of applying an inline review code suggestion directly to a patch head branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplySuggestionResult {
    /// Updated patch COB containing the new revision.
    pub patch: Patch,
    /// Commit SHA written to `patch.head_branch`.
    pub commit_oid: String,
    /// Updated full Git ref (`refs/heads/<head_branch>`).
    pub full_ref: String,
    /// Modified repository-relative file path.
    pub file_path: String,
    /// 1-based start line replaced.
    pub start_line: u32,
    /// 1-based inclusive end line replaced.
    pub end_line: u32,
}

/// Applies an inline review suggestion directly onto `patch.head_branch` and appends a new revision.
pub fn apply_suggestion(
    bus: &EventBus,
    repo: &RepoRecord,
    bare_dir: &Path,
    patch_id: &str,
    comment_id: &str,
    commit_message: Option<&str>,
    author: &CommitAuthor,
) -> Result<ApplySuggestionResult> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    if patch.head_repo_uuid.is_some() {
        return Err(VecoError::Conflict(
            "cross-fork patch conflicts must be resolved in the source fork repository".into(),
        ));
    }
    if matches!(patch.state, PatchState::Merged | PatchState::Archived) {
        return Err(VecoError::Conflict(
            "cannot apply suggestion to a merged or archived patch".into(),
        ));
    }

    let needle = comment_id.trim();
    let comment = patch
        .comments
        .iter()
        .find(|c| c.id == needle)
        .or_else(|| {
            let pref: Vec<_> = patch
                .comments
                .iter()
                .filter(|c| c.id.starts_with(needle))
                .collect();
            if pref.len() == 1 { Some(pref[0]) } else { None }
        })
        .ok_or_else(|| VecoError::NotFound(format!("comment not found: {comment_id}")))?;

    let loc = comment
        .location
        .as_ref()
        .ok_or_else(|| VecoError::InvalidInput("comment has no inline diff location".into()))?;
    let suggestion = loc
        .suggestion
        .as_deref()
        .ok_or_else(|| VecoError::InvalidInput("comment has no inline code suggestion".into()))?;

    let start_line = loc.line;
    let end_line = loc.end_line.unwrap_or(start_line);
    if start_line == 0 || end_line < start_line {
        return Err(VecoError::InvalidInput(format!(
            "invalid suggestion line range: {start_line}..={end_line}"
        )));
    }

    let gix_repo = open_gix(bare_dir)?;
    let head_ref = format!("refs/heads/{}", patch.head_branch);
    let old_head_oid = resolve_exact_ref(&gix_repo, &head_ref)?.ok_or_else(|| {
        VecoError::NotFound(format!(
            "patch head branch not found: {}",
            patch.head_branch
        ))
    })?;

    if loc.commit_oid.as_deref() != Some(&old_head_oid)
        || patch.head_oid != old_head_oid
        || loc.side.as_deref().is_some_and(|s| s != "new")
    {
        return Err(VecoError::Conflict(
            "suggestion does not target the current patch head".into(),
        ));
    }
    let blob = read_blob(bare_dir, Some(&old_head_oid), &loc.file_path)?;
    if blob.is_binary {
        return Err(VecoError::InvalidInput(format!(
            "cannot apply inline suggestion to binary file: {}",
            loc.file_path
        )));
    }
    let text = blob.text.ok_or_else(|| {
        VecoError::InvalidInput(format!("file is not valid UTF-8: {}", loc.file_path))
    })?;

    let had_trailing_nl = text.ends_with('\n');
    let mut lines: Vec<&str> = text.lines().collect();
    if (start_line as usize) > lines.len() || (end_line as usize) > lines.len() {
        return Err(VecoError::InvalidInput(format!(
            "suggestion line range {start_line}..={end_line} out of bounds for {} ({} lines)",
            loc.file_path,
            lines.len()
        )));
    }

    let replacement: Vec<&str> = if suggestion.is_empty() {
        Vec::new()
    } else {
        suggestion.lines().collect()
    };
    lines.splice((start_line as usize - 1)..(end_line as usize), replacement);

    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut updated_content = lines.join(newline);
    if !lines.is_empty() && (had_trailing_nl || suggestion.ends_with('\n')) {
        updated_content.push_str(newline);
    }

    let msg = commit_message
        .filter(|m| !m.trim().is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("Apply review suggestion on {}", loc.file_path));

    let fresh_cid = crate::jj::rewrite::generate_fresh_change_id();
    let base = resolve_exact_ref(&gix_repo, &format!("refs/heads/{}", patch.base_branch))?
        .ok_or_else(|| VecoError::NotFound("missing base branch".into()))?;
    let (write_res, _) = crate::git::write::prepare_file_write_preserving_change_id(
        bare_dir,
        &FileWriteRequest {
            branch: patch.head_branch.clone(),
            file_path: loc.file_path.clone(),
            content: updated_content.into_bytes(),
            message: msg.clone(),
            author: author.clone(),
            expected_old_oid: Some(old_head_oid.clone()),
            mode: None,
        },
        Some(&fresh_cid),
    )?;

    let updated_patch =
        CobStore::publish_revision(bare_dir, &patch, &write_res.commit_oid, &base, &msg, author)?;

    bus.publish(VecoEvent::Push {
        repo_uuid: repo.uuid,
        repo_path: repo.path.clone(),
        actor: author.name.clone(),
        updates: vec![RefUpdate {
            old_oid: old_head_oid,
            new_oid: write_res.commit_oid.clone(),
            ref_name: write_res.full_ref.clone(),
        }],
        ci_skip: false,
        push_options: Vec::new(),
    });
    bus.publish(VecoEvent::CobChanged {
        repo_uuid: repo.uuid,
        kind: "patch".to_string(),
        object_id: updated_patch.id.clone(),
        action: "synchronize".to_string(),
        actor: author.name.clone(),
    });

    Ok(ApplySuggestionResult {
        patch: updated_patch,
        commit_oid: write_res.commit_oid,
        full_ref: write_res.full_ref,
        file_path: loc.file_path.clone(),
        start_line,
        end_line,
    })
}

// -----------------------------------------------------------------------------
// Reviewer suggestions
// -----------------------------------------------------------------------------

/// Suggested reviewer ranked by CODEOWNERS match and commit history on files modified by a patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewerSuggestion {
    /// Canonical lowercase username.
    pub username: String,
    /// User display name.
    pub display_name: String,
    /// Files modified by this patch that the candidate previously authored commits on or owns.
    pub touched_files: Vec<String>,
    /// Number of historical commits authored on the patch's touched files.
    pub commit_count: usize,
    /// Composite relevance score.
    pub score: usize,
    /// Whether this candidate is an explicit CODEOWNER for one or more modified files.
    #[serde(default)]
    pub is_codeowner: bool,
}

/// Evaluated CODEOWNERS ownership groups and approval status for a patch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeownersEvaluation {
    /// All resolved owner usernames across matched path groups (excluding patch author).
    pub matched_owners: Vec<String>,
    /// Distinct owner groups missing at least one `Accept` review on the latest patch revision.
    pub missing_owners: Vec<String>,
    /// True if every matched CODEOWNERS path group has at least one `Accept` review (or no rules matched).
    pub satisfied: bool,
    /// Map of resolved owner username -> files they own in this patch.
    pub owner_files: BTreeMap<String, BTreeSet<String>>,
}

/// Fetches `fork_branch` from `fork_bare` into `upstream_bare` without creating any `refs/heads/*` ref.
pub fn fetch_fork_branch_into_repo(
    upstream_bare: &Path,
    fork_bare: &Path,
    fork_branch: &str,
    temp_ref_suffix: &str,
) -> Result<String> {
    crate::git::write::validate_ref_short_name(fork_branch)?;
    let safe_suffix: String = temp_ref_suffix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let dst_ref = format!(
        "refs/pull/staging/{}",
        if safe_suffix.is_empty() {
            "fork".to_string()
        } else {
            safe_suffix
        }
    );
    let refspec = format!("+refs/heads/{fork_branch}:{dst_ref}");
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(upstream_bare)
        .args(["fetch", "--no-tags", "--"])
        .arg(fork_bare)
        .arg(&refspec)
        .output()?;
    if !out.status.success() {
        return Err(VecoError::NotFound(format!(
            "failed to fetch fork branch '{fork_branch}': {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let res = open_gix(upstream_bare).and_then(|repo| {
        resolve_exact_ref(&repo, &dst_ref)?.ok_or_else(|| {
            VecoError::NotFound(format!("fork branch '{fork_branch}' missing after fetch"))
        })
    });
    let _ = Command::new("git")
        .arg("--git-dir")
        .arg(upstream_bare)
        .args(["update-ref", "-d", &dst_ref])
        .output();
    res
}

/// Resolves `@user` and `@org/team` CODEOWNERS tokens against `StateStore` into lowercase usernames.
pub fn resolve_codeowner_token(store: &StateStore, token: &str) -> Vec<String> {
    let raw = token.trim().trim_start_matches('@');
    if raw.is_empty() {
        return Vec::new();
    }
    if let Some((org_name, team_name)) = raw.split_once('/') {
        if let Ok(Some(org)) = store.get_org(org_name)
            && let Some(team) = org
                .teams
                .iter()
                .find(|t| t.name.eq_ignore_ascii_case(team_name))
        {
            return team
                .members
                .iter()
                .map(|m| m.to_ascii_lowercase())
                .collect();
        }
        return Vec::new();
    }
    if let Ok(Some(u)) = store.get_user(raw) {
        return vec![u.username.to_ascii_lowercase()];
    }
    if let Ok(users) = store.list_users()
        && let Some(u) = users
            .into_iter()
            .find(|u| !u.email.is_empty() && u.email.eq_ignore_ascii_case(raw))
    {
        return vec![u.username.to_ascii_lowercase()];
    }
    Vec::new()
}

/// Evaluates `CODEOWNERS` rules at `patch.base_branch` (or `patch.base_oid`) against files changed by `patch`.
pub fn evaluate_codeowners_for_patch(
    store: &StateStore,
    bare_dir: &Path,
    patch: &Patch,
) -> Result<CodeownersEvaluation> {
    let base_rev = if resolve_commit_oid(&open_gix(bare_dir)?, Some(&patch.base_branch))
        .ok()
        .flatten()
        .is_some()
    {
        patch.base_branch.as_str()
    } else {
        patch.base_oid.as_str()
    };
    let (_, rules) = crate::intel::load_codeowners(bare_dir, base_rev);
    if rules.is_empty() {
        return Ok(CodeownersEvaluation {
            satisfied: true,
            ..Default::default()
        });
    }
    let diff = compare_revs(bare_dir, &patch.base_oid, &patch.head_oid)?;
    let author_lc = patch.author.trim().to_ascii_lowercase();

    let latest_rev_id = patch.revisions.last().map(|r| r.id.as_str());
    let mut latest_verdicts: BTreeMap<String, ReviewVerdict> = BTreeMap::new();
    if let Some(rev_id) = latest_rev_id {
        for r in &patch.reviews {
            if r.revision_id == rev_id && r.verdict != ReviewVerdict::Comment {
                latest_verdicts.insert(r.reviewer.to_ascii_lowercase(), r.verdict);
            }
        }
    }
    let accepted_reviewers: BTreeSet<String> = latest_verdicts
        .into_iter()
        .filter(|(_, v)| *v == ReviewVerdict::Accept)
        .map(|(u, _)| u)
        .collect();

    let mut owner_files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_matched_owners: BTreeSet<String> = BTreeSet::new();
    let mut missing_group_owners: BTreeSet<String> = BTreeSet::new();
    let mut satisfied = true;

    for f in &diff.files {
        let raw_owners = crate::intel::match_codeowners_for_file(&rules, &f.path);
        if raw_owners.is_empty() {
            continue;
        }
        let mut group_users: BTreeSet<String> = BTreeSet::new();
        for tok in &raw_owners {
            for uname in resolve_codeowner_token(store, tok) {
                if uname != author_lc {
                    group_users.insert(uname);
                }
            }
        }
        if group_users.is_empty() {
            continue;
        }
        for u in &group_users {
            all_matched_owners.insert(u.clone());
            owner_files
                .entry(u.clone())
                .or_default()
                .insert(f.path.clone());
        }
        let group_approved = group_users.iter().any(|u| accepted_reviewers.contains(u));
        if !group_approved {
            satisfied = false;
            for u in &group_users {
                missing_group_owners.insert(u.clone());
            }
        }
    }

    Ok(CodeownersEvaluation {
        matched_owners: all_matched_owners.into_iter().collect(),
        missing_owners: missing_group_owners.into_iter().collect(),
        satisfied,
        owner_files,
    })
}

/// Automatically populates `requested_reviewers` on a newly created patch from matched `CODEOWNERS`.
pub fn auto_request_codeowners(
    store: &StateStore,
    bare_dir: &Path,
    patch: &Patch,
    author: &CommitAuthor,
) -> Result<Patch> {
    let eval = evaluate_codeowners_for_patch(store, bare_dir, patch)?;
    let add: Vec<String> = eval
        .matched_owners
        .into_iter()
        .filter(|u| {
            !patch
                .requested_reviewers
                .iter()
                .any(|r| r.eq_ignore_ascii_case(u))
        })
        .collect();
    if add.is_empty() {
        return Ok(patch.clone());
    }
    CobStore::request_patch_reviewers(bare_dir, &patch.id, add, Vec::new(), author)
}

/// Suggests reviewers based on `CODEOWNERS` and commit history of files modified by a patch, filtered by `repo:read` ACL.
pub fn suggest_reviewers(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_path: &RepoPath,
    bare_dir: &Path,
    patch_id: &str,
    limit: usize,
) -> Result<Vec<ReviewerSuggestion>> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let diff = compare_revs(bare_dir, &patch.base_oid, &patch.head_oid)?;
    let codeowners_eval =
        evaluate_codeowners_for_patch(store, bare_dir, &patch).unwrap_or_default();

    let users = store.list_users()?;
    let mut by_username = BTreeMap::new();
    let mut by_email = BTreeMap::new();
    let mut by_display = BTreeMap::new();
    for u in &users {
        by_username.insert(u.username.to_ascii_lowercase(), u.clone());
        if !u.email.trim().is_empty() {
            by_email.insert(u.email.trim().to_ascii_lowercase(), u.clone());
        }
        if !u.display_name.trim().is_empty() {
            by_display.insert(u.display_name.trim().to_ascii_lowercase(), u.clone());
        }
    }

    let author_lc = patch.author.trim().to_ascii_lowercase();
    let mut stats: BTreeMap<String, (BTreeSet<String>, usize)> = BTreeMap::new();

    for (owner, files) in &codeowners_eval.owner_files {
        let entry = stats
            .entry(owner.clone())
            .or_insert_with(|| (BTreeSet::new(), 0));
        entry.0.extend(files.iter().cloned());
    }

    for f in diff.files.iter().take(50) {
        let commits =
            list_commits(bare_dir, Some(&patch.base_oid), 50, 0, Some(&f.path)).unwrap_or_default();
        for c in commits {
            let matched = by_username
                .get(&c.author_name.trim().to_ascii_lowercase())
                .or_else(|| by_email.get(&c.author_email.trim().to_ascii_lowercase()))
                .or_else(|| by_display.get(&c.author_name.trim().to_ascii_lowercase()));
            let Some(user) = matched else {
                continue;
            };
            if user.username == author_lc {
                continue;
            }
            let entry = stats
                .entry(user.username.clone())
                .or_insert_with(|| (BTreeSet::new(), 0));
            entry.0.insert(f.path.clone());
            entry.1 += 1;
        }
    }

    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let acl = AclEngine::new(policy, store.clone());
    let parent = repo_path.parent_repo();
    let repo_rec = store.get_repo_by_path(&parent)?;

    let mut suggestions = Vec::new();
    for (uname, (touched_set, commit_count)) in stats {
        let Some(user) = by_username.get(&uname) else {
            continue;
        };
        let candidate = Principal::User {
            username: user.username.clone(),
            is_admin: user.is_admin,
            token_scopes: None,
            repo_grants: None,
        };
        let can_read = acl
            .evaluate(&AuthzRequest {
                principal: candidate,
                action: "repo:read".to_string(),
                path: parent.clone(),
                ref_name: None,
                repo: repo_rec.clone(),
            })?
            .allowed;
        if !can_read {
            continue;
        }
        let is_codeowner = codeowners_eval.owner_files.contains_key(&uname);
        let touched_files: Vec<String> = touched_set.into_iter().collect();
        let score = if is_codeowner { 10_000 } else { 0 } + touched_files.len() * 3 + commit_count;
        suggestions.push(ReviewerSuggestion {
            username: user.username.clone(),
            display_name: user.display_name.clone(),
            touched_files,
            commit_count,
            score,
            is_codeowner,
        });
    }

    suggestions.sort_by(|a, b| {
        b.is_codeowner
            .cmp(&a.is_codeowner)
            .then(b.score.cmp(&a.score))
            .then(b.touched_files.len().cmp(&a.touched_files.len()))
            .then(b.commit_count.cmp(&a.commit_count))
            .then(a.username.cmp(&b.username))
    });
    suggestions.truncate(limit.clamp(1, 20));
    Ok(suggestions)
}

// -----------------------------------------------------------------------------
// Unified patch timeline
// -----------------------------------------------------------------------------

/// Single chronological event in a patch's unified activity timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchTimelineEntry {
    /// Entry kind (`revision`, `review`, `comment`, `thread_resolved`, `merge`, `ci_status`).
    pub kind: String,
    /// Stable identifier for this timeline entry.
    pub id: String,
    /// Actor username or CI check context.
    pub actor: String,
    /// Human-readable summary or body text.
    pub summary: String,
    /// Optional verdict, lifecycle, or CI state string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Optional related commit or revision OID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_oid: Option<String>,
    /// Optional inline review file path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    /// Optional 1-based inline review line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    /// Event timestamp.
    pub timestamp: DateTime<Utc>,
}

/// Merges patch revisions, reviews, comments, thread resolutions, merges, and matching CI checks chronologically.
pub fn patch_timeline(
    repo: &RepoRecord,
    bare_dir: &Path,
    patch_id: &str,
) -> Result<Vec<PatchTimelineEntry>> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let mut rev_heads: BTreeSet<String> =
        patch.revisions.iter().map(|r| r.head_oid.clone()).collect();
    rev_heads.insert(patch.head_oid.clone());

    let mut entries = Vec::new();

    for rev in &patch.revisions {
        entries.push(PatchTimelineEntry {
            kind: "revision".to_string(),
            id: rev.id.clone(),
            actor: rev.author.clone(),
            summary: rev.description.clone(),
            status: None,
            commit_oid: Some(rev.head_oid.clone()),
            file_path: None,
            line: None,
            timestamp: rev.created_at,
        });
    }

    for review in &patch.reviews {
        let verdict = match review.verdict {
            ReviewVerdict::Accept => "accept",
            ReviewVerdict::Reject => "reject",
            ReviewVerdict::Comment => "comment",
        };
        entries.push(PatchTimelineEntry {
            kind: "review".to_string(),
            id: review.id.clone(),
            actor: review.reviewer.clone(),
            summary: review.summary.clone(),
            status: Some(verdict.to_string()),
            commit_oid: Some(review.revision_id.clone()),
            file_path: None,
            line: None,
            timestamp: review.created_at,
        });
    }

    for comment in &patch.comments {
        entries.push(PatchTimelineEntry {
            kind: "comment".to_string(),
            id: comment.id.clone(),
            actor: comment.author.clone(),
            summary: comment.body.clone(),
            status: if comment.resolved {
                Some("resolved".to_string())
            } else {
                None
            },
            commit_oid: comment.location.as_ref().and_then(|l| l.commit_oid.clone()),
            file_path: comment.location.as_ref().map(|l| l.file_path.clone()),
            line: comment.location.as_ref().map(|l| l.line),
            timestamp: comment.created_at,
        });

        if comment.resolved {
            entries.push(PatchTimelineEntry {
                kind: "thread_resolved".to_string(),
                id: format!("resolved:{}", comment.id),
                actor: comment
                    .resolved_by
                    .clone()
                    .unwrap_or_else(|| comment.author.clone()),
                summary: format!("Resolved review thread {}", comment.id),
                status: Some("resolved".to_string()),
                commit_oid: comment.location.as_ref().and_then(|l| l.commit_oid.clone()),
                file_path: comment.location.as_ref().map(|l| l.file_path.clone()),
                line: comment.location.as_ref().map(|l| l.line),
                timestamp: patch.updated_at.max(comment.created_at),
            });
        }
    }

    for merge in &patch.merges {
        let strategy = match merge.strategy {
            MergeStrategy::Merge => "merge",
            MergeStrategy::Squash => "squash",
            MergeStrategy::Rebase => "rebase",
        };
        entries.push(PatchTimelineEntry {
            kind: "merge".to_string(),
            id: merge.commit_oid.clone(),
            actor: merge.merged_by.clone(),
            summary: format!("Merged patch via {strategy}"),
            status: Some("merged".to_string()),
            commit_oid: Some(merge.commit_oid.clone()),
            file_path: None,
            line: None,
            timestamp: merge.merged_at,
        });
    }

    for ci in &repo.ci_statuses {
        if rev_heads.contains(&ci.commit) {
            let summary = if ci.description.trim().is_empty() {
                format!("CI check '{}' is {}", ci.context, ci.state)
            } else {
                ci.description.clone()
            };
            entries.push(PatchTimelineEntry {
                kind: "ci_status".to_string(),
                id: format!("ci:{}:{}", ci.commit, ci.context),
                actor: ci.context.clone(),
                summary,
                status: Some(ci.state.clone()),
                commit_oid: Some(ci.commit.clone()),
                file_path: None,
                line: None,
                timestamp: ci.updated_at,
            });
        }
    }

    entries.sort_by(|a, b| {
        let rank = |k: &str| match k {
            "revision" => 0,
            "ci_status" => 1,
            "comment" => 2,
            "review" => 3,
            "thread_resolved" => 4,
            "merge" => 5,
            _ => 6,
        };
        a.timestamp
            .cmp(&b.timestamp)
            .then(rank(&a.kind).cmp(&rank(&b.kind)))
            .then(a.id.cmp(&b.id))
    });

    Ok(entries)
}

// -----------------------------------------------------------------------------
// Merge readiness checklist
// -----------------------------------------------------------------------------

/// Single check entry inside a patch merge readiness checklist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecklistItem {
    /// Machine-readable check key (`not_draft`, `mergeable`, `approvals`, `ci_checks`, `signed_commits`, `unresolved_threads`, `stack_parent_merged`).
    pub key: String,
    /// Whether this check currently passes.
    pub passed: bool,
    /// Whether this check is required for merging.
    pub required: bool,
    /// Human-readable status explanation.
    pub detail: String,
}

/// Structured live merge readiness report evaluated against ACL branch requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReadinessReport {
    /// Canonical patch COB root OID.
    pub patch_id: String,
    /// Target base branch short name.
    pub base_branch: String,
    /// Current live base branch tip OID.
    pub base_oid: String,
    /// Latest patch head commit OID.
    pub head_oid: String,
    /// Whether all required checklist items currently pass.
    pub ready: bool,
    /// Aggregated branch requirements from live ACL policy.
    pub requirements: BranchRequirements,
    /// Individual checklist items.
    pub items: Vec<ChecklistItem>,
    /// Whether `CODEOWNERS` approval is required by branch policy.
    #[serde(default)]
    pub require_codeowners: bool,
    /// Whether all matched `CODEOWNERS` path groups have at least one approval.
    #[serde(default)]
    pub codeowners_satisfied: bool,
    /// All resolved `CODEOWNERS` usernames matched by this patch's changed files.
    #[serde(default)]
    pub matched_codeowners: Vec<String>,
    /// `CODEOWNERS` usernames still needed for approval on unapproved path groups.
    #[serde(default)]
    pub missing_codeowners: Vec<String>,
}

/// Evaluates live branch policy, mergeability, approvals, CI, signatures, threads, and stack parent status.
pub fn merge_readiness(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_path: &RepoPath,
    bare_dir: &Path,
    patch_id: &str,
    principal: &Principal,
) -> Result<MergeReadinessReport> {
    let parent = repo_path.parent_repo();
    let repo_rec = store
        .get_repo_by_path(&parent)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
    let patch = CobStore::get_patch(bare_dir, patch_id)?;

    let (_, requirements) = eval_live_merge_policy(
        cfg,
        store,
        &parent,
        &repo_rec,
        &patch.base_branch,
        principal,
    )?;
    let merge_rep = CobStore::check_mergeable(bare_dir, &patch.id)?;

    let mut items = Vec::with_capacity(7);

    let (not_draft_ok, not_draft_detail) = match patch.state {
        PatchState::Open => (true, "patch is open and ready for review".to_string()),
        PatchState::Draft => (false, "patch is still marked as draft".to_string()),
        PatchState::Merged => (false, "patch is already merged".to_string()),
        PatchState::Archived => (false, "patch is archived/closed".to_string()),
    };
    items.push(ChecklistItem {
        key: "not_draft".to_string(),
        passed: not_draft_ok,
        required: true,
        detail: not_draft_detail,
    });

    items.push(ChecklistItem {
        key: "mergeable".to_string(),
        passed: merge_rep.mergeable,
        required: true,
        detail: if merge_rep.mergeable {
            format!("merges cleanly into {}", patch.base_branch)
        } else {
            format!("merge conflicts in: {}", merge_rep.conflicts.join(", "))
        },
    });

    let approvals = patch.approval_count();
    let req_approvals = requirements.require_approvals;
    items.push(ChecklistItem {
        key: "approvals".to_string(),
        passed: approvals >= req_approvals,
        required: req_approvals > 0,
        detail: format!("{approvals}/{req_approvals} approval(s) on latest revision"),
    });

    let head_checks: Vec<&CiStatusRecord> = repo_rec
        .ci_statuses
        .iter()
        .filter(|s| s.commit == patch.head_oid)
        .collect();
    let ci_failed = head_checks
        .iter()
        .any(|s| s.state == "failure" || s.state == "error");
    let ci_all_green = !head_checks.is_empty() && head_checks.iter().all(|s| s.state == "success");
    let (ci_passed, ci_detail) = if requirements.require_ci {
        if ci_all_green {
            (
                true,
                format!("all {} CI check(s) passed", head_checks.len()),
            )
        } else if head_checks.is_empty() {
            (
                false,
                format!("no CI checks recorded for commit {}", patch.head_oid),
            )
        } else {
            let non_green: Vec<String> = head_checks
                .iter()
                .filter(|s| s.state != "success")
                .map(|s| format!("{}={}", s.context, s.state))
                .collect();
            (
                false,
                format!("required CI checks not passing: {}", non_green.join(", ")),
            )
        }
    } else if ci_failed {
        (false, "one or more CI checks failed".to_string())
    } else if head_checks.is_empty() {
        (true, "no CI checks required by branch policy".to_string())
    } else {
        (
            true,
            format!("{} CI check(s) reported without failure", head_checks.len()),
        )
    };
    items.push(ChecklistItem {
        key: "ci_checks".to_string(),
        passed: ci_passed,
        required: requirements.require_ci,
        detail: ci_detail,
    });

    let (signed_passed, signed_detail) = if requirements.require_signed_commits {
        match verify_range_signatures(bare_dir, &merge_rep.base_oid, &patch.head_oid, store) {
            Ok(()) => (
                true,
                "all patch commits carry verified signatures".to_string(),
            ),
            Err(e) => (false, e.to_string()),
        }
    } else {
        (
            true,
            "signed commits not required by branch policy".to_string(),
        )
    };
    items.push(ChecklistItem {
        key: "signed_commits".to_string(),
        passed: signed_passed,
        required: requirements.require_signed_commits,
        detail: signed_detail,
    });

    let unresolved = patch
        .comments
        .iter()
        .filter(|c| c.location.is_some() && c.reply_to.is_none() && !c.resolved)
        .count();
    items.push(ChecklistItem {
        key: "unresolved_threads".to_string(),
        passed: unresolved == 0,
        required: false,
        detail: if unresolved == 0 {
            "all inline review threads resolved".to_string()
        } else {
            format!("{unresolved} unresolved inline review thread(s)")
        },
    });

    let (parent_required, parent_passed, parent_detail) =
        if let Some(ref parent_cid) = patch.stack_parent_change_id {
            let all = CobStore::list_patches(bare_dir, None)?;
            match all
                .iter()
                .find(|p| p.change_id.as_deref() == Some(parent_cid.as_str()))
            {
                Some(parent_patch) if parent_patch.state == PatchState::Merged => (
                    true,
                    true,
                    format!("stacked parent patch #{} is merged", parent_patch.number),
                ),
                Some(parent_patch) => (
                    true,
                    false,
                    format!(
                        "stacked parent patch #{} ({}) is not yet merged",
                        parent_patch.number, parent_patch.short_id
                    ),
                ),
                None => (
                    true,
                    false,
                    format!("stacked parent change '{parent_cid}' was not found"),
                ),
            }
        } else {
            (
                false,
                true,
                "patch is not stacked on another patch".to_string(),
            )
        };
    items.push(ChecklistItem {
        key: "stack_parent_merged".to_string(),
        passed: parent_passed,
        required: parent_required,
        detail: parent_detail,
    });

    let codeowners_eval =
        evaluate_codeowners_for_patch(store, bare_dir, &patch).unwrap_or_default();
    let (co_passed, co_detail) = if codeowners_eval.matched_owners.is_empty() {
        (
            true,
            "no CODEOWNERS rules matched modified files".to_string(),
        )
    } else if codeowners_eval.satisfied {
        (
            true,
            format!(
                "CODEOWNERS approved ({})",
                codeowners_eval.matched_owners.join(", ")
            ),
        )
    } else {
        (
            false,
            format!(
                "awaiting CODEOWNERS approval from: {}",
                codeowners_eval.missing_owners.join(", ")
            ),
        )
    };
    items.push(ChecklistItem {
        key: "codeowners".to_string(),
        passed: co_passed,
        required: requirements.require_codeowners,
        detail: co_detail,
    });

    let ready = items.iter().filter(|i| i.required).all(|i| i.passed);

    Ok(MergeReadinessReport {
        patch_id: patch.id,
        base_branch: patch.base_branch,
        base_oid: merge_rep.base_oid,
        head_oid: patch.head_oid,
        ready,
        require_codeowners: requirements.require_codeowners,
        codeowners_satisfied: codeowners_eval.satisfied,
        matched_codeowners: codeowners_eval.matched_owners,
        missing_codeowners: codeowners_eval.missing_owners,
        requirements,
        items,
    })
}

fn eval_live_merge_policy(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_path: &RepoPath,
    repo_rec: &RepoRecord,
    base_branch: &str,
    principal: &Principal,
) -> Result<(bool, BranchRequirements)> {
    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let acl = AclEngine::new(policy, store.clone());
    let base_ref = format!("refs/heads/{base_branch}");

    let merge_dec = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: "patch:merge".to_string(),
        path: repo_path.clone(),
        ref_name: Some(base_ref.clone()),
        repo: Some(repo_rec.clone()),
    })?;
    let push_dec = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: "ref:push".to_string(),
        path: repo_path.clone(),
        ref_name: Some(base_ref),
        repo: Some(repo_rec.clone()),
    })?;

    let requirements = BranchRequirements {
        require_approvals: merge_dec
            .requirements
            .require_approvals
            .max(push_dec.requirements.require_approvals),
        require_ci: merge_dec.requirements.require_ci || push_dec.requirements.require_ci,
        require_signed_commits: merge_dec.requirements.require_signed_commits
            || push_dec.requirements.require_signed_commits,
        require_codeowners: merge_dec.requirements.require_codeowners
            || push_dec.requirements.require_codeowners,
        commit_message_regex: merge_dec
            .requirements
            .commit_message_regex
            .or(push_dec.requirements.commit_message_regex),
        commit_message_regexes: merge_dec
            .requirements
            .commit_message_regexes
            .into_iter()
            .chain(push_dec.requirements.commit_message_regexes)
            .collect(),
    };

    Ok((merge_dec.allowed, requirements))
}

// -----------------------------------------------------------------------------
// Conflict visualization & bare-tree resolution
// -----------------------------------------------------------------------------

/// Single conflict hunk parsed from standard 3-way conflict markers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictHunk {
    /// 1-based start line of the conflict block in `merged_content`.
    pub start_line: usize,
    /// 1-based inclusive end line of the conflict block in `merged_content`.
    pub end_line: usize,
    /// Base branch ("ours") side text.
    pub ours: String,
    /// Patch head ("theirs") side text.
    pub theirs: String,
    /// Full marker block (`<<<<<<<` .. `=======` .. `>>>>>>>`).
    pub marker_block: String,
}

/// Conflicted file with full marker-annotated content and structured hunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictedFile {
    /// Repository-relative file path.
    pub path: String,
    /// 3-way merged text containing standard `<<<<<<<`, `=======`, `>>>>>>>` markers.
    pub merged_content: String,
    /// Individual conflict hunks found in `merged_content`.
    pub hunks: Vec<ConflictHunk>,
    /// Whether either side is binary.
    pub is_binary: bool,
}

/// Worktree-free conflict inspection report for a patch against its current base branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictReport {
    /// Canonical patch COB root OID.
    pub patch_id: String,
    /// Base branch short name.
    pub base_branch: String,
    /// Head branch short name.
    pub head_branch: String,
    /// Live base branch tip commit OID.
    pub base_oid: String,
    /// Latest patch head commit OID.
    pub head_oid: String,
    /// Merge base commit OID when histories share an ancestor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_base_oid: Option<String>,
    /// Whether any merge conflicts exist.
    pub has_conflicts: bool,
    /// Per-file conflict details with standard conflict markers.
    pub files: Vec<ConflictedFile>,
}

/// Inspects exact per-file merge conflicts for a patch using `git merge-tree` and `git merge-file`.
pub fn inspect_conflicts(bare_dir: &Path, patch_id: &str) -> Result<ConflictReport> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    let repo = open_gix(bare_dir)?;
    let base_id = resolve_commit_oid(&repo, Some(&patch.base_branch))?.ok_or_else(|| {
        VecoError::NotFound(format!("base branch not found: {}", patch.base_branch))
    })?;
    let head_id = resolve_commit_oid(&repo, Some(&patch.head_oid))?.ok_or_else(|| {
        VecoError::NotFound(format!("patch head commit not found: {}", patch.head_oid))
    })?;
    let base_oid = base_id.to_string();
    let head_oid = head_id.to_string();
    let merge_base_id = repo
        .merge_base(base_id, head_id)
        .ok()
        .flatten()
        .map(|id| id.detach());

    let (_, conflicted_paths) = run_merge_tree_name_only(bare_dir, &base_oid, &head_oid)?;
    if conflicted_paths.is_empty() {
        return Ok(ConflictReport {
            patch_id: patch.id,
            base_branch: patch.base_branch,
            head_branch: patch.head_branch,
            base_oid,
            head_oid,
            merge_base_oid: merge_base_id.map(|id| id.to_string()),
            has_conflicts: false,
            files: Vec::new(),
        });
    }

    let tmp = tempdir()?;
    let mut files = Vec::with_capacity(conflicted_paths.len());

    for rel_path in conflicted_paths {
        let base_bytes = match merge_base_id {
            Some(mb) => read_blob_bytes_at_commit(&repo, mb, &rel_path).unwrap_or_default(),
            None => Vec::new(),
        };
        let ours_bytes = read_blob_bytes_at_commit(&repo, base_id, &rel_path).unwrap_or_default();
        let theirs_bytes = read_blob_bytes_at_commit(&repo, head_id, &rel_path).unwrap_or_default();

        if is_binary_bytes(&base_bytes)
            || is_binary_bytes(&ours_bytes)
            || is_binary_bytes(&theirs_bytes)
        {
            files.push(ConflictedFile {
                path: rel_path,
                merged_content: String::new(),
                hunks: Vec::new(),
                is_binary: true,
            });
            continue;
        }

        let ours_file = tmp.path().join("ours");
        let base_file = tmp.path().join("base");
        let theirs_file = tmp.path().join("theirs");
        fs::write(&ours_file, &ours_bytes)?;
        fs::write(&base_file, &base_bytes)?;
        fs::write(&theirs_file, &theirs_bytes)?;

        let out = Command::new("git")
            .args([
                "merge-file",
                "-p",
                "-L",
                &patch.base_branch,
                "-L",
                "base",
                "-L",
                &patch.head_branch,
            ])
            .arg(&ours_file)
            .arg(&base_file)
            .arg(&theirs_file)
            .output()?;

        let mut merged_content = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut hunks = parse_conflict_hunks(&merged_content);
        if hunks.is_empty() {
            let ours_str = String::from_utf8_lossy(&ours_bytes);
            let theirs_str = String::from_utf8_lossy(&theirs_bytes);
            merged_content = format!(
                "<<<<<<< {}\n{}\n=======\n{}\n>>>>>>> {}\n",
                patch.base_branch,
                ours_str.trim_end_matches('\n'),
                theirs_str.trim_end_matches('\n'),
                patch.head_branch
            );
            hunks = parse_conflict_hunks(&merged_content);
        }

        files.push(ConflictedFile {
            path: rel_path,
            merged_content,
            hunks,
            is_binary: false,
        });
    }

    Ok(ConflictReport {
        patch_id: patch.id,
        base_branch: patch.base_branch,
        head_branch: patch.head_branch,
        base_oid,
        head_oid,
        merge_base_oid: merge_base_id.map(|id| id.to_string()),
        has_conflicts: true,
        files,
    })
}

/// Resolves patch conflicts by committing resolved files onto `patch.head_branch` with parents `[patch.head_oid, current_base_oid]`.
pub fn resolve_conflicts(
    bare_dir: &Path,
    patch_id: &str,
    resolutions: BTreeMap<String, String>,
    author: &CommitAuthor,
) -> Result<Patch> {
    resolve_conflicts_at(bare_dir, patch_id, resolutions, author, None, None)
}

pub(crate) fn resolve_conflicts_at(
    bare_dir: &Path,
    patch_id: &str,
    resolutions: BTreeMap<String, String>,
    author: &CommitAuthor,
    base: Option<&str>,
    head: Option<&str>,
) -> Result<Patch> {
    let patch = CobStore::get_patch(bare_dir, patch_id)?;
    if patch.head_repo_uuid.is_some() {
        return Err(VecoError::Conflict(
            "cross-fork patch conflicts must be resolved in the source fork repository".into(),
        ));
    }
    if matches!(patch.state, PatchState::Merged | PatchState::Archived) {
        return Err(VecoError::Conflict(
            "cannot resolve conflicts on a merged or archived patch".into(),
        ));
    }
    if resolutions.is_empty() {
        return Err(VecoError::InvalidInput(
            "resolutions map must contain at least one file".into(),
        ));
    }

    let gix_repo = open_gix(bare_dir)?;
    let base_ref = format!("refs/heads/{}", patch.base_branch);
    let head_ref = format!("refs/heads/{}", patch.head_branch);
    let current_base_oid = resolve_exact_ref(&gix_repo, &base_ref)?.ok_or_else(|| {
        VecoError::NotFound(format!("base branch not found: {}", patch.base_branch))
    })?;
    let current_head_oid = resolve_exact_ref(&gix_repo, &head_ref)?.ok_or_else(|| {
        VecoError::NotFound(format!("head branch not found: {}", patch.head_branch))
    })?;
    if base.is_some_and(|b| b != current_base_oid) || head.is_some_and(|h| h != current_head_oid) {
        return Err(VecoError::Conflict(
            "conflicts changed; refresh the patch".into(),
        ));
    }
    if current_head_oid != patch.head_oid {
        return Err(VecoError::Conflict(format!(
            "patch head branch moved: expected {}, found {current_head_oid}",
            patch.head_oid
        )));
    }

    let (merged_tree_oid, conflicted_paths) =
        run_merge_tree_name_only(bare_dir, &current_base_oid, &current_head_oid)?;

    let normalized_resolutions: BTreeMap<String, String> = resolutions
        .into_iter()
        .map(|(k, v)| (k.trim().trim_matches('/').to_string(), v))
        .collect();

    if conflicted_paths.is_empty()
        || normalized_resolutions
            .keys()
            .any(|f| !conflicted_paths.contains(f))
    {
        return Err(VecoError::Conflict(
            "resolutions must match the current conflicted files".into(),
        ));
    }
    for conflict_path in &conflicted_paths {
        if !normalized_resolutions.contains_key(conflict_path) {
            return Err(VecoError::InvalidInput(format!(
                "missing conflict resolution for file: {conflict_path}"
            )));
        }
    }

    let head_commit_id = gix::ObjectId::from_hex(current_head_oid.as_bytes())
        .map_err(|e| VecoError::Git(e.to_string()))?;
    let head_tree = gix_repo
        .find_commit(head_commit_id)
        .map_err(|e| VecoError::Git(e.to_string()))?
        .tree()
        .map_err(|e| VecoError::Git(e.to_string()))?;
    let base_commit_id = gix::ObjectId::from_hex(current_base_oid.as_bytes())
        .map_err(|e| VecoError::Git(e.to_string()))?;
    let base_tree = gix_repo
        .find_commit(base_commit_id)
        .map_err(|e| VecoError::Git(e.to_string()))?
        .tree()
        .map_err(|e| VecoError::Git(e.to_string()))?;

    let mut current_tree_oid = merged_tree_oid;
    for (file_path, content) in &normalized_resolutions {
        let parts = validate_file_path_parts(file_path)?;
        let mode = lookup_blob_mode(&head_tree, file_path)
            .or_else(|| lookup_blob_mode(&base_tree, file_path))
            .unwrap_or("100644");
        let blob_oid = hash_object_blob(bare_dir, content.as_bytes())?;
        let tree_id = gix::ObjectId::from_hex(current_tree_oid.as_bytes())
            .map_err(|e| VecoError::Git(e.to_string()))?;
        let tree = gix_repo
            .find_tree(tree_id)
            .map_err(|e| VecoError::Git(e.to_string()))?;
        current_tree_oid =
            rebuild_tree_with_blob(bare_dir, &gix_repo, Some(&tree), &parts, mode, &blob_oid)?;
    }

    let msg = format!(
        "Resolve merge conflicts with {} for patch #{}",
        patch.base_branch, patch.number
    );
    let fresh_cid = crate::jj::rewrite::generate_fresh_change_id();
    let merge_commit_oid = crate::jj::rewrite::rewrite_commit_tree_preserving_change_id(
        bare_dir,
        &current_tree_oid,
        &[&current_head_oid, &current_base_oid],
        &author.name,
        &author.email,
        None,
        author,
        &msg,
        Some(&fresh_cid),
    )?;
    CobStore::publish_revision(
        bare_dir,
        &patch,
        &merge_commit_oid,
        &current_base_oid,
        &msg,
        author,
    )
}

fn run_merge_tree_name_only(
    bare_dir: &Path,
    base_oid: &str,
    head_oid: &str,
) -> Result<(String, Vec<String>)> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .args([
            "merge-tree",
            "--write-tree",
            "--name-only",
            base_oid,
            head_oid,
        ])
        .output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let tree_oid = stdout
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .ok_or_else(|| {
            VecoError::Git(format!(
                "git merge-tree failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        })?;

    if out.status.success() {
        return Ok((tree_oid, Vec::new()));
    }
    if out.status.code() != Some(1) {
        return Err(VecoError::Git(format!(
            "git merge-tree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    let mut seen = BTreeSet::new();
    let mut paths = Vec::new();
    for line in stdout.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if trimmed.starts_with("CONFLICT") || trimmed.starts_with("Auto-merging") {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            paths.push(trimmed.to_string());
        }
    }
    Ok((tree_oid, paths))
}

fn read_blob_bytes_at_commit(
    repo: &gix::Repository,
    commit_id: gix::ObjectId,
    rel_path: &str,
) -> Option<Vec<u8>> {
    let commit = repo.find_commit(commit_id).ok()?;
    let tree = commit.tree().ok()?;
    let entry = tree.lookup_entry_by_path(rel_path).ok()??;
    if !matches!(
        entry.mode().kind(),
        EntryKind::Blob | EntryKind::BlobExecutable | EntryKind::Link
    ) {
        return None;
    }
    Some(entry.object().ok()?.into_blob().data.clone())
}

fn parse_conflict_hunks(text: &str) -> Vec<ConflictHunk> {
    let mut hunks = Vec::new();
    let mut in_conflict = false;
    let mut in_theirs = false;
    let mut start_line = 0usize;
    let mut ours_lines: Vec<&str> = Vec::new();
    let mut theirs_lines: Vec<&str> = Vec::new();
    let mut raw_block: Vec<&str> = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if !in_conflict && line.starts_with("<<<<<<<") {
            in_conflict = true;
            in_theirs = false;
            start_line = line_no;
            ours_lines.clear();
            theirs_lines.clear();
            raw_block.clear();
            raw_block.push(line);
        } else if in_conflict && !in_theirs && line.starts_with("=======") {
            in_theirs = true;
            raw_block.push(line);
        } else if in_conflict && in_theirs && line.starts_with(">>>>>>>") {
            raw_block.push(line);
            hunks.push(ConflictHunk {
                start_line,
                end_line: line_no,
                ours: ours_lines.join("\n"),
                theirs: theirs_lines.join("\n"),
                marker_block: raw_block.join("\n"),
            });
            in_conflict = false;
            in_theirs = false;
        } else if in_conflict {
            raw_block.push(line);
            if in_theirs {
                theirs_lines.push(line);
            } else {
                ours_lines.push(line);
            }
        }
    }
    hunks
}

fn validate_file_path_parts(raw: &str) -> Result<Vec<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.ends_with('/') {
        return Err(VecoError::InvalidPath(format!("invalid file path: {raw}")));
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == ".git" || seg.contains('\0') {
            return Err(VecoError::InvalidPath(format!(
                "invalid file path segment '{seg}' in '{raw}'"
            )));
        }
        parts.push(seg.to_string());
    }
    Ok(parts)
}

fn lookup_blob_mode(tree: &gix::Tree<'_>, path: &str) -> Option<&'static str> {
    let entry = tree.lookup_entry_by_path(path).ok()??;
    match entry.mode().kind() {
        EntryKind::Blob => Some("100644"),
        EntryKind::BlobExecutable => Some("100755"),
        _ => None,
    }
}

fn rebuild_tree_with_blob(
    bare_dir: &Path,
    repo: &gix::Repository,
    existing_tree: Option<&gix::Tree<'_>>,
    parts: &[String],
    mode: &str,
    blob_oid: &str,
) -> Result<String> {
    let target_name = &parts[0];
    let mut entries: Vec<(String, String, String, String)> = Vec::new();
    let mut existing_child_tree: Option<gix::Tree<'_>> = None;

    if let Some(tree) = existing_tree {
        for item in tree.iter() {
            let entry = item.map_err(|e| VecoError::Git(e.to_string()))?;
            let name = entry.filename().to_str_lossy().into_owned();
            if name == *target_name {
                if parts.len() > 1 && entry.mode().kind() == EntryKind::Tree {
                    existing_child_tree = Some(
                        repo.find_tree(entry.oid())
                            .map_err(|e| VecoError::Git(e.to_string()))?,
                    );
                }
                continue;
            }
            let (m, kind) = match entry.mode().kind() {
                EntryKind::Tree => ("040000", "tree"),
                EntryKind::Blob => ("100644", "blob"),
                EntryKind::BlobExecutable => ("100755", "blob"),
                EntryKind::Link => ("120000", "blob"),
                EntryKind::Commit => ("160000", "commit"),
            };
            entries.push((
                m.to_string(),
                kind.to_string(),
                entry.oid().to_string(),
                name,
            ));
        }
    }

    if parts.len() == 1 {
        entries.push((
            mode.to_string(),
            "blob".to_string(),
            blob_oid.to_string(),
            target_name.clone(),
        ));
    } else {
        let sub_oid = rebuild_tree_with_blob(
            bare_dir,
            repo,
            existing_child_tree.as_ref(),
            &parts[1..],
            mode,
            blob_oid,
        )?;
        entries.push((
            "040000".to_string(),
            "tree".to_string(),
            sub_oid,
            target_name.clone(),
        ));
    }

    mktree(bare_dir, &entries)
}

fn hash_object_blob(bare_dir: &Path, content: &[u8]) -> Result<String> {
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(content)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git hash-object failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn mktree(bare_dir: &Path, entries: &[(String, String, String, String)]) -> Result<String> {
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .args(["mktree", "-z"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        for (mode, kind, oid, name) in entries {
            write!(stdin, "{mode} {kind} {oid}\t{name}\0")?;
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git mktree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

// -----------------------------------------------------------------------------
// Merge queue & opt-in auto-merge
// -----------------------------------------------------------------------------

/// Result of processing a queued or auto-mergeable patch with full live re-validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeQueueOutcome {
    /// Whether the patch was merged into its base branch.
    pub merged: bool,
    /// Queue outcome status (`merged`, `rejected`, or `skipped`).
    pub status: String,
    /// Machine-readable rejection or skip code (`stale_base`, `stale_head`, `acl_denied`, `approvals_missing`, `ci_failed`, `unsigned_commits`, `merge_conflicts`, `parent_unmerged`, `not_queued`, `auto_merge_disabled`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    /// Human-readable outcome explanation.
    pub detail: String,
    /// Updated patch COB.
    pub patch: Patch,
    /// Git merge result when `merged` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_result: Option<MergeResult>,
}

/// Engine governing merge queue admission, live pre-merge re-validation, and opt-in auto-merge.
#[derive(Debug, Clone, Default)]
pub struct MergeQueueEngine;

impl MergeQueueEngine {
    /// Enables or disables opt-in auto-merge configuration on a patch COB.
    pub fn set_auto_merge(
        bare_dir: &Path,
        patch_id: &str,
        enabled: bool,
        strategy: MergeStrategy,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let cfg = if enabled {
            Some(AutoMergeConfig {
                enabled: true,
                strategy,
                enabled_by: author.name.clone(),
                enabled_at: Utc::now(),
            })
        } else {
            None
        };
        CobStore::set_patch_auto_merge(bare_dir, patch_id, cfg, author)
    }

    /// Removes any active merge queue entry from a patch COB.
    pub fn dequeue_patch(bare_dir: &Path, patch_id: &str, author: &CommitAuthor) -> Result<Patch> {
        CobStore::set_patch_merge_queue(bare_dir, patch_id, None, author)
    }

    /// Validates ACL and readiness and enqueues a patch onto the merge queue with expected OIDs.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_patch(
        cfg: &VecoConfig,
        store: &StateStore,
        bare_dir: &Path,
        repo_path: &RepoPath,
        patch_id: &str,
        strategy: MergeStrategy,
        principal: &Principal,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        if bare_dir != repo_path.bare_disk_path(&cfg.repos_dir) {
            return Err(VecoError::InvalidPath("unexpected queue repository".into()));
        }
        Self::schedule(
            cfg, store, repo_path, patch_id, strategy, principal, author, false,
        )
    }

    /// Rechecks queue permissions, reviews and CI before atomically updating Git refs.
    pub fn process_queue_item(
        cfg: &VecoConfig,
        store: &StateStore,
        bus: &EventBus,
        repo_path: &RepoPath,
        patch_id: &str,
        principal: &Principal,
        author: &CommitAuthor,
    ) -> Result<MergeQueueOutcome> {
        let rec = store
            .get_repo_by_path(repo_path)?
            .ok_or_else(|| VecoError::NotFound("missing repository".into()))?;
        let _guard = queue::guard(store, rec.uuid)?;
        let bare = repo_path.bare_disk_path(&cfg.repos_dir);
        let patch = CobStore::get_patch(&bare, patch_id)?;
        if !eval_live_merge_policy(cfg, store, repo_path, &rec, &patch.base_branch, principal)?.0
            && patch
                .merge_queue
                .as_ref()
                .is_none_or(|e| Some(e.queued_by.as_str()) != principal.username())
        {
            return Err(VecoError::Forbidden(
                "patch merge permission required".into(),
            ));
        }
        let result = Self::process_locked(cfg, store, bus, repo_path, &patch.id, author)?;
        if (result.merged || result.status == "rejected")
            && let Some(entry) = patch.merge_queue
        {
            queue::cleanup(store, rec.uuid, &bare, &patch.id, patch.number, &entry);
        }
        Ok(result)
    }

    fn process_locked(
        cfg: &VecoConfig,
        store: &StateStore,
        bus: &EventBus,
        repo_path: &RepoPath,
        patch_id: &str,
        author: &CommitAuthor,
    ) -> Result<MergeQueueOutcome> {
        let parent = repo_path.parent_repo();
        let bare_dir = parent.bare_disk_path(&cfg.repos_dir);
        let repo_rec = store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound("missing repository".into()))?;
        let tip = resolve_exact_ref(
            &open_gix(&bare_dir)?,
            &format!(
                "refs/cobs/{}/{patch_id}",
                crate::radicle::cob::PATCH_TYPE_NAME
            ),
        )?
        .ok_or_else(|| VecoError::NotFound("patch not found".into()))?;
        let patch = CobStore::get_patch(&bare_dir, patch_id)?;
        let Some(entry) = patch.merge_queue.clone() else {
            return Ok(MergeQueueOutcome {
                merged: false,
                status: "skipped".to_string(),
                reason_code: Some("not_queued".to_string()),
                detail: "patch is not in the merge queue".to_string(),
                patch,
                merge_result: None,
            });
        };
        if entry.status != "queued" {
            return Ok(MergeQueueOutcome {
                merged: false,
                status: "skipped".to_string(),
                reason_code: Some("not_queued".to_string()),
                detail: format!(
                    "merge queue entry status is '{}', not 'queued'",
                    entry.status
                ),
                patch,
                merge_result: None,
            });
        }
        if patch.state != PatchState::Open {
            return reject_queue_item(
                &bare_dir,
                &patch.id,
                entry,
                "not_open",
                "patch is no longer open",
                author,
            );
        }

        let ticket = queue::load(store, repo_rec.uuid, &patch)?;
        let Ok(live) = ticket.live_principal(store) else {
            return reject_queue_item(
                &bare_dir,
                &patch.id,
                entry,
                "acl_denied",
                "queue user no longer exists",
                author,
            );
        };
        let principal = &live;
        let wait = |code: &str, detail: &str| {
            Ok(MergeQueueOutcome {
                merged: false,
                status: "waiting".into(),
                reason_code: Some(code.into()),
                detail: detail.into(),
                patch: patch.clone(),
                merge_result: None,
            })
        };
        let (allowed, requirements) = eval_live_merge_policy(
            cfg,
            store,
            &parent,
            &repo_rec,
            &patch.base_branch,
            principal,
        )?;
        if !allowed {
            return reject_queue_item(
                &bare_dir,
                &patch.id,
                entry,
                "acl_denied",
                &format!(
                    "principal no longer holds patch:merge ACL on refs/heads/{}",
                    patch.base_branch
                ),
                author,
            );
        }

        // Invariant 2: Live base branch OID has not moved from expected_base_oid.
        let gix_repo = open_gix(&bare_dir)?;
        let base_ref = format!("refs/heads/{}", patch.base_branch);
        let current_base_oid = match resolve_exact_ref(&gix_repo, &base_ref)? {
            Some(oid) => oid,
            None => {
                return reject_queue_item(
                    &bare_dir,
                    &patch.id,
                    entry,
                    "stale_base",
                    &format!("base branch '{}' no longer exists", patch.base_branch),
                    author,
                );
            }
        };
        if current_base_oid != entry.expected_base_oid {
            let detail = format!(
                "base branch moved from {} to {}",
                entry.expected_base_oid, current_base_oid
            );
            return reject_queue_item(&bare_dir, &patch.id, entry, "stale_base", &detail, author);
        }

        // Invariant 3: Patch head OID (and head branch if present) has not moved from expected_head_oid.
        if patch.head_oid != entry.expected_head_oid {
            let detail = format!(
                "patch head moved from {} to {}",
                entry.expected_head_oid, patch.head_oid
            );
            return reject_queue_item(&bare_dir, &patch.id, entry, "stale_head", &detail, author);
        }
        let head_ref = if patch.head_repo_uuid.is_some() {
            format!("refs/pull/{}/head", patch.number)
        } else {
            format!("refs/heads/{}", patch.head_branch)
        };
        let live_head_oid = resolve_exact_ref(&gix_repo, &head_ref)?.unwrap_or_default();
        if live_head_oid != entry.expected_head_oid {
            let detail = format!(
                "head branch '{}' moved from {} to {}",
                patch.head_branch, entry.expected_head_oid, live_head_oid
            );
            return reject_queue_item(&bare_dir, &patch.id, entry, "stale_head", &detail, author);
        }

        // Invariant 4: Live branch requirements (approvals, CI checks, signed commits, stack parent).
        let approvals = patch.approval_count();
        if requirements.require_approvals > 0 && approvals < requirements.require_approvals {
            if ticket.automatic {
                return wait("approvals_missing", "waiting for approvals");
            }
            return reject_queue_item(
                &bare_dir,
                &patch.id,
                entry,
                "approvals_missing",
                &format!(
                    "requires {} approval(s), but only {} active on latest revision",
                    requirements.require_approvals, approvals
                ),
                author,
            );
        }

        let head_checks: Vec<&CiStatusRecord> = repo_rec
            .ci_statuses
            .iter()
            .filter(|s| s.commit == patch.head_oid)
            .collect();
        let has_ci_failure = head_checks
            .iter()
            .any(|s| s.state == "failure" || s.state == "error");
        let req_ci_failed = requirements.require_ci
            && (head_checks.is_empty() || head_checks.iter().any(|s| s.state != "success"));
        if !has_ci_failure && req_ci_failed && ticket.automatic {
            return wait("head_ci_pending", "waiting for patch CI");
        }
        if has_ci_failure || req_ci_failed {
            return reject_queue_item(
                &bare_dir,
                &patch.id,
                entry,
                "ci_failed",
                &format!(
                    "CI checks failed or missing for candidate commit {}",
                    patch.head_oid
                ),
                author,
            );
        }

        if requirements.require_signed_commits
            && let Err(e) =
                verify_range_signatures(&bare_dir, &current_base_oid, &patch.head_oid, store)
        {
            return reject_queue_item(
                &bare_dir,
                &patch.id,
                entry,
                "unsigned_commits",
                &e.to_string(),
                author,
            );
        }

        if requirements.require_codeowners {
            let co_eval = evaluate_codeowners_for_patch(store, &bare_dir, &patch)?;
            if !co_eval.satisfied {
                if ticket.automatic {
                    return wait("codeowners_missing", "waiting for CODEOWNERS approval");
                }
                return reject_queue_item(
                    &bare_dir,
                    &patch.id,
                    entry,
                    "codeowners_missing",
                    &format!(
                        "CODEOWNERS approval required from: {}",
                        co_eval.missing_owners.join(", ")
                    ),
                    author,
                );
            }
        }

        if let Some(ref parent_cid) = patch.stack_parent_change_id {
            let all = CobStore::list_patches(&bare_dir, None)?;
            let parent_merged = all
                .iter()
                .find(|p| p.change_id.as_deref() == Some(parent_cid.as_str()))
                .is_some_and(|p| p.state == PatchState::Merged);
            if !parent_merged {
                if ticket.automatic {
                    return wait("parent_unmerged", "waiting for parent");
                }
                return reject_queue_item(
                    &bare_dir,
                    &patch.id,
                    entry,
                    "parent_unmerged",
                    &format!("stacked parent change '{parent_cid}' is not merged"),
                    author,
                );
            }
        }

        let candidate = &entry.candidate_oid;
        if resolve_exact_ref(&gix_repo, &format!("refs/pull/{}/merge", patch.number))?.as_ref()
            != Some(candidate)
        {
            return reject_queue_item(
                &bare_dir,
                &patch.id,
                entry,
                "candidate_moved",
                "candidate ref changed",
                author,
            );
        }
        let checks: Vec<_> = repo_rec
            .ci_statuses
            .iter()
            .filter(|c| &c.commit == candidate)
            .collect();
        if checks
            .iter()
            .any(|c| matches!(c.state.as_str(), "failure" | "error"))
        {
            return reject_queue_item(
                &bare_dir,
                &patch.id,
                entry,
                "ci_failed",
                "merge candidate failed CI",
                author,
            );
        }
        if requirements.require_ci && checks.is_empty() {
            return wait(
                "candidate_ci_missing",
                "waiting for CI on the exact merge commit",
            );
        }
        if checks.iter().any(|c| c.state != "success") {
            return wait(
                "candidate_ci_pending",
                "merge candidate CI is still running",
            );
        }
        let merge_res = ticket.result;
        let final_patch = CobStore::finish_queued(&bare_dir, &patch, &tip, entry, author)?;
        let _ = retarget_stack_children(&bare_dir, &final_patch, author);
        bus.publish(VecoEvent::Push {
            repo_uuid: repo_rec.uuid,
            repo_path: repo_rec.path.clone(),
            actor: author.name.clone(),
            updates: vec![RefUpdate {
                old_oid: current_base_oid,
                new_oid: merge_res.commit_oid.clone(),
                ref_name: merge_res.full_ref.clone(),
            }],
            ci_skip: false,
            push_options: Vec::new(),
        });
        bus.publish(VecoEvent::CobChanged {
            repo_uuid: repo_rec.uuid,
            kind: "patch".to_string(),
            object_id: final_patch.id.clone(),
            action: "merge".to_string(),
            actor: author.name.clone(),
        });

        Ok(MergeQueueOutcome {
            merged: true,
            status: "merged".to_string(),
            reason_code: None,
            detail: format!(
                "merged into {} at {}",
                merge_res.full_ref, merge_res.commit_oid
            ),
            patch: final_patch,
            merge_result: Some(merge_res),
        })
    }

    /// Evaluates opt-in auto-merge on a patch by queuing if enabled and running full live validation.
    pub fn try_auto_merge(
        cfg: &VecoConfig,
        store: &StateStore,
        bus: &EventBus,
        repo_path: &RepoPath,
        patch_id: &str,
        principal: &Principal,
        author: &CommitAuthor,
    ) -> Result<MergeQueueOutcome> {
        let parent = repo_path.parent_repo();
        let bare_dir = parent.bare_disk_path(&cfg.repos_dir);
        let patch = CobStore::get_patch(&bare_dir, patch_id)?;

        let Some(auto_cfg) = patch.auto_merge.clone().filter(|a| a.enabled) else {
            return Ok(MergeQueueOutcome {
                merged: false,
                status: "skipped".to_string(),
                reason_code: Some("auto_merge_disabled".to_string()),
                detail: "auto-merge is not enabled on this patch".to_string(),
                patch,
                merge_result: None,
            });
        };
        if patch.state != PatchState::Open {
            return Ok(MergeQueueOutcome {
                merged: false,
                status: "skipped".to_string(),
                reason_code: Some("not_open".to_string()),
                detail: "patch is not open".to_string(),
                patch,
                merge_result: None,
            });
        }

        if !patch
            .merge_queue
            .as_ref()
            .is_some_and(|e| e.status == "queued")
        {
            Self::schedule(
                cfg,
                store,
                &parent,
                &patch.id,
                auto_cfg.strategy,
                principal,
                author,
                true,
            )?;
        }
        Self::process_queue_item(cfg, store, bus, &parent, &patch.id, principal, author)
    }
}

fn reject_queue_item(
    bare_dir: &Path,
    patch_id: &str,
    entry: MergeQueueEntry,
    reason_code: &str,
    detail: &str,
    author: &CommitAuthor,
) -> Result<MergeQueueOutcome> {
    let rejected = MergeQueueEntry {
        status: "rejected".to_string(),
        reason: Some(format!("{reason_code}: {detail}")),
        updated_at: Utc::now(),
        ..entry
    };
    let updated = CobStore::set_patch_merge_queue(bare_dir, patch_id, Some(rejected), author)?;
    Ok(MergeQueueOutcome {
        merged: false,
        status: "rejected".to_string(),
        reason_code: Some(reason_code.to_string()),
        detail: detail.to_string(),
        patch: updated,
        merge_result: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{Effect, PolicyRule};
    use crate::git::RepoManager;
    use crate::git::write::{create_branch, write_file_in_bare_repo};
    use crate::radicle::NewPatchRequest;

    fn setup_review_fixture() -> (
        tempfile::TempDir,
        VecoConfig,
        StateStore,
        EventBus,
        RepoPath,
        RepoRecord,
        std::path::PathBuf,
    ) {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user(
                "alice",
                Some("Alice"),
                Some("alice@example.com"),
                true,
                false,
            )
            .unwrap();
        store
            .create_user("bob", Some("Bob"), Some("bob@example.com"), false, false)
            .unwrap();
        let bus = EventBus::default();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
        let rp = RepoPath::parse("alice/engine").unwrap();
        let rec = mgr
            .create_repo(&rp, Some(false), Some("engine"), None)
            .unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);

        let alice = CommitAuthor {
            name: "alice".into(),
            email: "alice@example.com".into(),
        };
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/lib.rs".into(),
                content: b"pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n".to_vec(),
                message: "initial lib".into(),
                author: alice,
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        (tmp, cfg, store, bus, rp, rec, bare)
    }

    fn alice_principal() -> Principal {
        Principal::User {
            username: "alice".into(),
            is_admin: true,
            token_scopes: None,
            repo_grants: None,
        }
    }

    #[test]
    fn stack_order_progress_staleness_batch_review_and_suggestion_apply() {
        let (_tmp, cfg, store, bus, rp, rec, bare) = setup_review_fixture();
        let alice = CommitAuthor {
            name: "alice".into(),
            email: "alice@example.com".into(),
        };
        let bob = CommitAuthor {
            name: "bob".into(),
            email: "bob@example.com".into(),
        };

        create_branch(&bare, "feat/one", "main").unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "feat/one".into(),
                file_path: "src/lib.rs".into(),
                content: b"pub fn add(a: i32, b: i32) -> i32 {\n    a.saturating_add(b)\n}\n"
                    .to_vec(),
                message: "use saturating_add".into(),
                author: bob.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let p1 = CobStore::create_patch(
            &bare,
            &NewPatchRequest {
                title: "Part 1".into(),
                description: "base change".into(),
                base_branch: "main".into(),
                head_branch: "feat/one".into(),
                labels: vec![],
                draft: false,
                author: bob.clone(),
            },
        )
        .unwrap();
        CobStore::set_patch_stack(
            &bare,
            &p1.id,
            Some("kkkkkkkk".into()),
            Some("stack-1".into()),
            None,
            &bob,
        )
        .unwrap();

        create_branch(&bare, "feat/two", "feat/one").unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "feat/two".into(),
                file_path: "src/extra.rs".into(),
                content: b"pub fn extra() -> bool { true }\n".to_vec(),
                message: "add extra".into(),
                author: bob.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let p2 = CobStore::create_patch(
            &bare,
            &NewPatchRequest {
                title: "Part 2".into(),
                description: "stacked change".into(),
                base_branch: "main".into(),
                head_branch: "feat/two".into(),
                labels: vec![],
                draft: false,
                author: bob.clone(),
            },
        )
        .unwrap();
        CobStore::set_patch_stack(
            &bare,
            &p2.id,
            Some("mmmmmmmm".into()),
            Some("stack-1".into()),
            Some("kkkkkkkk".into()),
            &bob,
        )
        .unwrap();

        let stack = build_patch_stack(&bare, Some(&p2.id), None, &[]).unwrap();
        assert!(!stack.has_cycle);
        assert_eq!(stack.merge_order, vec![p1.id.clone(), p2.id.clone()]);
        assert!(
            stack.nodes[1]
                .blocked_reasons
                .contains(&"parent_unmerged".to_string())
        );

        // Mark src/lib.rs reviewed on p1.
        mark_file_reviewed(
            &cfg,
            &store,
            "alice",
            rec.uuid,
            &bare,
            &p1.id,
            "src/lib.rs",
            true,
        )
        .unwrap();
        let delta1 =
            changes_since_last_review(&cfg, &store, "alice", rec.uuid, &bare, &p1.id).unwrap();
        assert_eq!(delta1.reviewed_count, 1);
        assert_eq!(delta1.stale_count, 0);

        // Queue pending inline suggestion and submit batch review.
        add_pending_comment(
            &store,
            "alice",
            rec.uuid,
            &bare,
            &p1.id,
            "Use wrapping_add instead",
            None,
            Some(CommentLocation {
                file_path: "src/lib.rs".into(),
                line: 2,
                end_line: Some(2),
                side: Some("new".into()),
                commit_oid: Some(p1.head_oid.clone()),
                suggestion: Some("    a.wrapping_add(b)".into()),
            }),
        )
        .unwrap();
        let batch = submit_pending_review(
            &cfg,
            &store,
            &bus,
            &rec,
            &bare,
            &p1.id,
            ReviewVerdict::Comment,
            "Small suggestion",
            &alice,
        )
        .unwrap();
        assert_eq!(batch.comments_posted, 1);
        assert!(
            list_pending_comments(&store, "alice", rec.uuid, &bare, &p1.id)
                .unwrap()
                .is_empty()
        );

        let comment_id = batch.patch.comments[0].id.clone();
        let applied = apply_suggestion(&bus, &rec, &bare, &p1.id, &comment_id, None, &bob).unwrap();
        let new_blob = read_blob(&bare, Some(&applied.commit_oid), "src/lib.rs").unwrap();
        assert!(new_blob.text.unwrap().contains("wrapping_add"));

        // File blob changed -> previous reviewed marker is now stale!
        let delta2 =
            changes_since_last_review(&cfg, &store, "alice", rec.uuid, &bare, &p1.id).unwrap();
        assert_eq!(delta2.stale_count, 1);
        assert!(matches!(
            apply_suggestion(&bus, &rec, &bare, &p1.id, &comment_id, None, &bob),
            Err(VecoError::Conflict(_))
        ));
        CobStore::review_patch(&bare, &p1.id, ReviewVerdict::Accept, "reviewed", &alice).unwrap();
        let after =
            changes_since_last_review(&cfg, &store, "alice", rec.uuid, &bare, &p1.id).unwrap();
        assert_eq!(after.delta_from_oid, applied.commit_oid);
        assert!(after.delta.files.is_empty());
        assert_eq!(
            delta2.files[0].review_status,
            FileReviewStatus::ChangedSinceReview
        );

        // Reviewer suggestion finds alice (original author of src/lib.rs, excluding bob).
        let reviewers = suggest_reviewers(&cfg, &store, &rp, &bare, &p1.id, 5).unwrap();
        assert_eq!(reviewers.len(), 1);
        assert_eq!(reviewers[0].username, "alice");

        // Timeline contains revisions, comment, and review.
        let tl = patch_timeline(&rec, &bare, &p1.id).unwrap();
        assert!(tl.iter().any(|e| e.kind == "revision"));
        assert!(tl.iter().any(|e| e.kind == "comment"));
        assert!(tl.iter().any(|e| e.kind == "review"));
    }

    #[tokio::test]
    async fn conflict_inspect_resolve_and_merge_queue_live_rechecks() {
        let (_tmp, cfg, store, bus, rp, rec, bare) = setup_review_fixture();
        let alice = CommitAuthor {
            name: "alice".into(),
            email: "alice@example.com".into(),
        };
        let bob = CommitAuthor {
            name: "bob".into(),
            email: "bob@example.com".into(),
        };

        // Branch policy requiring 1 approval and green CI on main.
        let mut policy = Policy::starter();
        policy
            .upsert_rule(PolicyRule {
                id: "main-checks".into(),
                principals: vec!["*".into()],
                paths: vec!["alice/engine".into()],
                refs: vec!["refs/heads/main".into()],
                actions: vec!["patch:merge".into()],
                effect: Effect::Allow,
                bypass: vec![],
                require_approvals: Some(1),
                require_ci: Some(true),
                require_signed_commits: None,
                require_codeowners: None,
                commit_message_regex: None,
            })
            .unwrap();
        policy.save(&cfg.policy_path()).unwrap();

        create_branch(&bare, "feat/conflict", "main").unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/lib.rs".into(),
                content: b"pub fn add(a: i32, b: i32) -> i32 {\n    a + b + 1\n}\n".to_vec(),
                message: "main edit".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "feat/conflict".into(),
                file_path: "src/lib.rs".into(),
                content: b"pub fn add(a: i32, b: i32) -> i32 {\n    a + b + 2\n}\n".to_vec(),
                message: "branch edit".into(),
                author: bob.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let patch = CobStore::create_patch(
            &bare,
            &NewPatchRequest {
                title: "Conflicting patch".into(),
                description: "needs conflict fix".into(),
                base_branch: "main".into(),
                head_branch: "feat/conflict".into(),
                labels: vec![],
                draft: false,
                author: bob.clone(),
            },
        )
        .unwrap();

        let report = inspect_conflicts(&bare, &patch.id).unwrap();
        assert!(report.has_conflicts);
        assert_eq!(report.files.len(), 1);
        assert!(report.files[0].merged_content.contains("<<<<<<<"));
        assert!(!report.files[0].hunks.is_empty());

        let mut resolutions = BTreeMap::new();
        resolutions.insert(
            "src/lib.rs".to_string(),
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b + 3\n}\n".to_string(),
        );
        assert!(matches!(
            resolve_conflicts_at(
                &bare,
                &patch.id,
                resolutions.clone(),
                &bob,
                Some("outdated"),
                None
            ),
            Err(VecoError::Conflict(_))
        ));
        let resolved = resolve_conflicts(&bare, &patch.id, resolutions, &bob).unwrap();
        assert!(
            CobStore::check_mergeable(&bare, &resolved.id)
                .unwrap()
                .mergeable
        );

        // Approve and record passing CI on latest revision.
        CobStore::review_patch(&bare, &resolved.id, ReviewVerdict::Accept, "LGTM", &alice).unwrap();
        store
            .update_repo(rec.uuid, |r| {
                r.ci_statuses.push(CiStatusRecord {
                    commit: resolved.head_oid.clone(),
                    context: "cast/test".into(),
                    state: "success".into(),
                    target_url: None,
                    description: "ok".into(),
                    updated_at: Utc::now(),
                });
                Ok(())
            })
            .unwrap();

        let readiness =
            merge_readiness(&cfg, &store, &rp, &bare, &resolved.id, &alice_principal()).unwrap();
        assert!(readiness.ready);

        // Enqueue, then revoke approval -> process_queue_item MUST reject!
        MergeQueueEngine::enqueue_patch(
            &cfg,
            &store,
            &bare,
            &rp,
            &resolved.id,
            MergeStrategy::Merge,
            &alice_principal(),
            &alice,
        )
        .unwrap();
        CobStore::review_patch(
            &bare,
            &resolved.id,
            ReviewVerdict::Reject,
            "Wait, hold on",
            &alice,
        )
        .unwrap();
        let revoked_outcome = MergeQueueEngine::process_queue_item(
            &cfg,
            &store,
            &bus,
            &rp,
            &resolved.id,
            &alice_principal(),
            &alice,
        )
        .unwrap();
        assert!(!revoked_outcome.merged);
        assert_eq!(
            revoked_outcome.reason_code.as_deref(),
            Some("approvals_missing")
        );

        // Re-approve, enqueue, then move base branch -> MUST reject as stale_base!
        CobStore::review_patch(
            &bare,
            &resolved.id,
            ReviewVerdict::Accept,
            "Good now",
            &alice,
        )
        .unwrap();
        MergeQueueEngine::enqueue_patch(
            &cfg,
            &store,
            &bare,
            &rp,
            &resolved.id,
            MergeStrategy::Merge,
            &alice_principal(),
            &alice,
        )
        .unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"base moved\n".to_vec(),
                message: "advance main".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        let stale_outcome = MergeQueueEngine::process_queue_item(
            &cfg,
            &store,
            &bus,
            &rp,
            &resolved.id,
            &alice_principal(),
            &alice,
        )
        .unwrap();
        assert!(!stale_outcome.merged);
        assert_eq!(stale_outcome.reason_code.as_deref(), Some("stale_base"));

        // Enable auto-merge and run try_auto_merge -> merges cleanly!
        MergeQueueEngine::set_auto_merge(&bare, &resolved.id, true, MergeStrategy::Squash, &alice)
            .unwrap();
        let merged_outcome = MergeQueueEngine::try_auto_merge(
            &cfg,
            &store,
            &bus,
            &rp,
            &resolved.id,
            &alice_principal(),
            &alice,
        )
        .unwrap();
        assert!(!merged_outcome.merged);
        assert_eq!(
            merged_outcome.reason_code.as_deref(),
            Some("candidate_ci_missing")
        );
        let candidate = merged_outcome.patch.merge_queue.unwrap().candidate_oid;
        assert_ne!(candidate, resolved.head_oid);
        let ci = crate::ci::CiEngine::new(cfg.clone(), store.clone(), bus.clone());
        ci.record_status(&rp, &candidate, "cast", "failure", None, "failed")
            .unwrap();
        let failed = MergeQueueEngine::process_queue_item(
            &cfg,
            &store,
            &bus,
            &rp,
            &resolved.id,
            &alice_principal(),
            &alice,
        )
        .unwrap();
        assert_eq!(failed.reason_code.as_deref(), Some("ci_failed"));
        let queued = MergeQueueEngine::schedule(
            &cfg,
            &store,
            &rp,
            &resolved.id,
            MergeStrategy::Merge,
            &alice_principal(),
            &alice,
            true,
        )
        .unwrap();
        let candidate = queued.merge_queue.unwrap().candidate_oid;
        assert_ne!(
            resolve_exact_ref(&open_gix(&bare).unwrap(), "refs/heads/main")
                .unwrap()
                .unwrap(),
            candidate
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut worker_cfg = cfg.clone();
        worker_cfg.ci.cast_url = Some(format!("http://{}", listener.local_addr().unwrap()));
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let app = axum::Router::new().route(
            &format!("/api/v1/repos/{}/triggers", rp.canonical()),
            axum::routing::post(
                move |axum::Json(body): axum::Json<serde_json::Value>| async move {
                    tx.send(body).await.unwrap();
                    axum::Json(serde_json::json!({"action":"queued","run_id":"candidate"}))
                },
            ),
        );
        let cast = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let task = queue::spawn(
            worker_cfg,
            StateStore::open(&cfg.state_dir).unwrap(),
            bus.clone(),
        );
        let request = tokio::time::timeout(std::time::Duration::from_secs(8), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(request["kind"], "change");
        assert_eq!(
            request["ref"],
            format!("refs/pull/{}/merge", resolved.number)
        );
        assert_eq!(request["change"]["base_ref"], "refs/heads/main");
        assert!(request["change"].get("head_ref").is_none());
        assert_eq!(request["commit"], candidate);
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            while !ci
                .list_statuses(&rp, Some(&candidate))
                .unwrap()
                .iter()
                .any(|s| s.state == "pending")
            {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
        })
        .await
        .unwrap();
        cast.abort();
        ci.record_status(&rp, &candidate, "cast", "success", None, "ok")
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            while CobStore::get_patch(&bare, &resolved.id).unwrap().state != PatchState::Merged {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        task.abort();
        assert_eq!(
            resolve_exact_ref(&open_gix(&bare).unwrap(), "refs/heads/main")
                .unwrap()
                .unwrap(),
            candidate
        );
        assert_eq!(
            CobStore::get_patch(&bare, &resolved.id)
                .unwrap()
                .merge_queue
                .unwrap()
                .status,
            "merged"
        );
    }
}
