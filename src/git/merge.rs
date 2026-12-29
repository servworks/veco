//! Bare-repository merge, squash, and true commit-replay rebase via `git merge-tree` with CAS and policy checks.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::acl::BranchRequirements;
use crate::error::{Result, VecoError};
use crate::git::read::{open_gix, resolve_commit_oid};
use crate::git::write::{
    CommitAuthor, commit_tree, resolve_exact_ref, update_ref_cas, validate_ref_short_name,
};
use crate::store::CiStatusRecord;

/// Merge strategy applied when integrating a head branch or patch into a base branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MergeStrategy {
    /// Two-parent merge commit.
    #[default]
    Merge,
    /// Single squashed commit on top of base.
    Squash,
    /// True commit-by-commit replay onto base tip.
    Rebase,
}

impl MergeStrategy {
    /// Parses a strategy name (`merge`, `squash`, `rebase`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "merge" => Ok(Self::Merge),
            "squash" => Ok(Self::Squash),
            "rebase" => Ok(Self::Rebase),
            other => Err(VecoError::InvalidInput(format!(
                "unknown merge strategy: {other}"
            ))),
        }
    }
}

/// Request to merge `head_rev` into `base_branch` in a bare repository.
#[derive(Debug, Clone)]
pub struct MergeRequest {
    /// Target branch short name (e.g. `main`).
    pub base_branch: String,
    /// Source revision (branch name or commit SHA).
    pub head_rev: String,
    /// Integration strategy (`merge`, `squash`, or `rebase`).
    pub strategy: MergeStrategy,
    /// Commit message (used for `merge` and `squash`).
    pub message: String,
    /// Committer identity.
    pub author: CommitAuthor,
    /// Optional expected base branch SHA for CAS enforcement.
    pub expected_base_oid: Option<String>,
    /// Branch requirements (`require_approvals`, `require_ci`) enforced before mutating ref.
    pub requirements: BranchRequirements,
    /// Current approval count on the patch/PR.
    pub approvals: u32,
    /// Known CI statuses for the repository.
    pub ci_statuses: Vec<CiStatusRecord>,
}

/// Outcome of a successful merge, squash, or rebase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeResult {
    /// Resulting commit SHA now at `refs/heads/<base_branch>`.
    pub commit_oid: String,
    /// Strategy executed.
    pub strategy: MergeStrategy,
    /// Number of commits created on the target branch (1 for merge/squash, N for rebase).
    pub commits_created: usize,
    /// Updated full reference name.
    pub full_ref: String,
}

/// Performs a worktree-free merge, squash, or true commit-replay rebase with conflict detection and CAS.
pub fn merge_branches(bare_dir: &Path, req: &MergeRequest) -> Result<MergeResult> {
    let (base, result) = prepare_merge(bare_dir, req)?;
    update_ref_cas(bare_dir, &result.full_ref, &result.commit_oid, &base)?;
    Ok(result)
}

pub(crate) fn prepare_merge(bare_dir: &Path, req: &MergeRequest) -> Result<(String, MergeResult)> {
    validate_ref_short_name(&req.base_branch)?;
    let full_ref = format!("refs/heads/{}", req.base_branch);
    let repo = open_gix(bare_dir)?;

    let base_oid = resolve_exact_ref(&repo, &full_ref)?.ok_or_else(|| {
        VecoError::NotFound(format!("base branch not found: {}", req.base_branch))
    })?;
    if let Some(ref expected) = req.expected_base_oid
        && &base_oid != expected
    {
        return Err(VecoError::Conflict(format!(
            "base branch moved: expected {expected}, found {base_oid}"
        )));
    }

    let head_oid = resolve_commit_oid(&repo, Some(&req.head_rev))?
        .ok_or_else(|| VecoError::NotFound(format!("head revision not found: {}", req.head_rev)))?
        .to_string();

    // Enforce policy merge requirements before touching refs.
    if req.requirements.require_approvals > 0 && req.approvals < req.requirements.require_approvals
    {
        return Err(VecoError::Forbidden(format!(
            "branch requires {} approval(s), but only {} present",
            req.requirements.require_approvals, req.approvals
        )));
    }
    if req.requirements.require_ci {
        let head_checks: Vec<_> = req
            .ci_statuses
            .iter()
            .filter(|s| s.commit == head_oid)
            .collect();
        if head_checks.is_empty() || head_checks.iter().any(|s| s.state != "success") {
            return Err(VecoError::Forbidden(format!(
                "branch requires passing CI checks for commit {head_oid}"
            )));
        }
    }
    if req.requirements.require_signed_commits {
        let to_check = list_commits_to_replay(bare_dir, &base_oid, &head_oid)?;
        for cid in &to_check {
            if !commit_has_signature(&repo, cid)? {
                return Err(VecoError::Forbidden(format!(
                    "branch requires signed commits; unsigned commit {cid}"
                )));
            }
        }
    }

    let result = match req.strategy {
        MergeStrategy::Merge => {
            let tree_oid = merge_tree_write(bare_dir, None, &base_oid, &head_oid)?;
            let new_oid = commit_tree(
                bare_dir,
                &tree_oid,
                &[&base_oid, &head_oid],
                &req.message,
                &req.author,
            )?;
            MergeResult {
                commit_oid: new_oid,
                strategy: MergeStrategy::Merge,
                commits_created: 1,
                full_ref,
            }
        }
        MergeStrategy::Squash => {
            let tree_oid = merge_tree_write(bare_dir, None, &base_oid, &head_oid)?;
            let new_oid =
                commit_tree(bare_dir, &tree_oid, &[&base_oid], &req.message, &req.author)?;
            MergeResult {
                commit_oid: new_oid,
                strategy: MergeStrategy::Squash,
                commits_created: 1,
                full_ref,
            }
        }
        MergeStrategy::Rebase => {
            let to_replay = list_commits_to_replay(bare_dir, &base_oid, &head_oid)?;
            if to_replay.is_empty() {
                return Ok((
                    base_oid.clone(),
                    MergeResult {
                        commit_oid: base_oid,
                        strategy: MergeStrategy::Rebase,
                        commits_created: 0,
                        full_ref,
                    },
                ));
            }

            let mut current_tip = base_oid.clone();
            let mut created = 0usize;

            for commit_oid in &to_replay {
                let meta = read_commit_replay_meta(bare_dir, commit_oid)?;
                let tree_oid = match meta.first_parent.as_deref() {
                    Some(parent) => {
                        merge_tree_write(bare_dir, Some(parent), &current_tip, commit_oid)?
                    }
                    None => merge_tree_write(bare_dir, None, &current_tip, commit_oid)?,
                };
                current_tip = commit_tree_with_orig_author(
                    bare_dir,
                    &tree_oid,
                    &current_tip,
                    &meta,
                    &req.author,
                )?;
                created += 1;
            }

            MergeResult {
                commit_oid: current_tip,
                strategy: MergeStrategy::Rebase,
                commits_created: created,
                full_ref,
            }
        }
    };
    Ok((base_oid, result))
}

/// Verifies that a commit carries a verified cryptographic signature.
pub fn commit_has_signature(repo: &gix::Repository, oid_hex: &str) -> Result<bool> {
    let sig = crate::git::verify::verify_commit_signature_self(repo, oid_hex)?;
    Ok(sig.verified)
}

/// Verifies all commits in `base_oid..head_oid` against registered user keys in `StateStore`.
pub fn verify_range_signatures(
    bare_dir: &Path,
    base_oid: &str,
    head_oid: &str,
    store: &crate::store::StateStore,
) -> Result<()> {
    let repo = open_gix(bare_dir)?;
    let to_check = list_commits_in_range(bare_dir, base_oid, head_oid)?;
    for cid in &to_check {
        let sig = crate::git::verify::verify_commit_signature(&repo, cid, store)?;
        if !sig.verified {
            return Err(VecoError::Forbidden(format!(
                "branch requires verified signed commits; commit {cid} rejected ({})",
                sig.reason
            )));
        }
    }
    Ok(())
}

struct ReplayCommitMeta {
    first_parent: Option<String>,
    author_name: String,
    author_email: String,
    author_date: String,
    message: String,
}

fn list_commits_in_range(bare_dir: &Path, base_oid: &str, head_oid: &str) -> Result<Vec<String>> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("rev-list")
        .arg("--reverse")
        .arg("--topo-order")
        .arg(format!("{base_oid}..{head_oid}"))
        .output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git rev-list failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect())
}

fn list_commits_to_replay(bare_dir: &Path, base_oid: &str, head_oid: &str) -> Result<Vec<String>> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("rev-list")
        .arg("--reverse")
        .arg("--topo-order")
        .arg("--no-merges")
        .arg(format!("{base_oid}..{head_oid}"))
        .output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git rev-list failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect())
}

fn read_commit_replay_meta(bare_dir: &Path, oid: &str) -> Result<ReplayCommitMeta> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("show")
        .arg("-s")
        .arg("--format=%P%x00%an%x00%ae%x00%aI%x00%B")
        .arg(oid)
        .output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git show failed for {oid}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let parts: Vec<&str> = text.splitn(5, '\0').collect();
    if parts.len() < 5 {
        return Err(VecoError::Git(format!(
            "unexpected git show output for {oid}"
        )));
    }
    let first_parent = parts[0]
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    Ok(ReplayCommitMeta {
        first_parent,
        author_name: parts[1].to_string(),
        author_email: parts[2].to_string(),
        author_date: parts[3].to_string(),
        message: parts[4].to_string(),
    })
}

fn commit_tree_with_orig_author(
    bare_dir: &Path,
    tree_oid: &str,
    parent_oid: &str,
    meta: &ReplayCommitMeta,
    committer: &CommitAuthor,
) -> Result<String> {
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("commit-tree")
        .arg(tree_oid)
        .arg("-p")
        .arg(parent_oid)
        .env("GIT_AUTHOR_NAME", &meta.author_name)
        .env("GIT_AUTHOR_EMAIL", &meta.author_email)
        .env("GIT_AUTHOR_DATE", &meta.author_date)
        .env("GIT_COMMITTER_NAME", &committer.name)
        .env("GIT_COMMITTER_EMAIL", &committer.email)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(meta.message.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git commit-tree failed during rebase: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Runs `git merge-tree --write-tree` and maps merge conflicts to `VecoError::Conflict` (HTTP 409).
fn merge_tree_write(
    bare_dir: &Path,
    merge_base: Option<&str>,
    ours: &str,
    theirs: &str,
) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.arg("--git-dir")
        .arg(bare_dir)
        .arg("merge-tree")
        .arg("--write-tree")
        .arg("--name-only");
    if let Some(base) = merge_base {
        cmd.arg(format!("--merge-base={base}"));
    }
    cmd.arg(ours).arg(theirs);

    let out = cmd.output()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() {
        let tree_oid = stdout
            .lines()
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| VecoError::Git("merge-tree returned empty tree OID".into()))?;
        return Ok(tree_oid.to_string());
    }

    // Exit code 1 indicates content/tree conflict; lines after OID list conflicting files.
    let conflicts: Vec<&str> = stdout
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("CONFLICT"))
        .collect();
    if out.status.code() == Some(1) {
        let detail = if conflicts.is_empty() {
            stdout.trim().to_string()
        } else {
            conflicts.join(", ")
        };
        return Err(VecoError::Conflict(format!("merge conflict in: {detail}")));
    }

    Err(VecoError::Git(format!(
        "git merge-tree failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}
