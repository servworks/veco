//! Native Git-backed Radicle Collaborative Objects (`xyz.radicle.issue` and `xyz.radicle.patch`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use chrono::{DateTime, Utc};
use gix::bstr::ByteSlice;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::acl::BranchRequirements;
use crate::error::{Result, VecoError};
use crate::git::merge::{MergeRequest, MergeResult, MergeStrategy, merge_branches};
use crate::git::read::{
    CompareResult, compare_revs, open_gix, read_commit_change_id, resolve_commit_oid,
};
use crate::git::write::{CommitAuthor, commit_tree, resolve_exact_ref, update_ref_cas};
use crate::store::CiStatusRecord;

/// Radicle COB type name for issues.
pub const ISSUE_TYPE_NAME: &str = "xyz.radicle.issue";
/// Radicle COB type name for patches.
pub const PATCH_TYPE_NAME: &str = "xyz.radicle.patch";
/// Allowed reaction emoji shortcodes on issues, patches, and comments.
pub const ALLOWED_REACTION_EMOJIS: &[&str] = &[
    "+1", "-1", "laugh", "hooray", "confused", "heart", "rocket", "eyes",
];
const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Radicle COB manifest stored in each COB commit tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CobManifest {
    #[serde(rename = "typeName")]
    type_name: String,
    version: u32,
}

/// Optional inline code-review location on a patch diff (supports multi-line ranges and suggestions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommentLocation {
    /// File path relative to repository root.
    pub file_path: String,
    /// 1-based start line number in the target diff side.
    pub line: u32,
    /// Optional 1-based inclusive end line for multi-line comments and suggestions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    /// Diff side (`old` or `new`, defaults to `new`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side: Option<String>,
    /// Optional commit OID the inline comment targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_oid: Option<String>,
    /// Optional suggested replacement text for `[line..=end_line]` (one-click apply).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggestion: Option<String>,
}

impl CommentLocation {
    pub(crate) fn pin_suggestion(&mut self, head: &str) -> Result<()> {
        if self.suggestion.is_none() {
            return Ok(());
        }
        if self.side.as_deref().is_some_and(|s| s != "new") {
            return Err(VecoError::InvalidInput(
                "suggestions require the new side of the diff".into(),
            ));
        }
        let target = self.commit_oid.get_or_insert_with(|| head.to_owned());
        if target != head {
            return Err(VecoError::Conflict(
                "suggestion targets an outdated revision".into(),
            ));
        }
        Ok(())
    }
}

/// Worktree-free mergeability check result for a patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeabilityReport {
    /// Whether the patch merges cleanly without conflicts.
    pub mergeable: bool,
    /// Current base branch tip commit SHA.
    pub base_oid: String,
    /// Patch head commit SHA.
    pub head_oid: String,
    /// Conflicting file paths when `mergeable` is `false`.
    #[serde(default)]
    pub conflicts: Vec<String>,
}

/// Comment attached to an issue or patch thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CobComment {
    /// Commit OID of the COB operation that created this comment.
    pub id: String,
    /// Comment author username or DID.
    pub author: String,
    /// Comment markdown body.
    pub body: String,
    /// Optional reply-to comment ID.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Optional inline diff location for code-review comments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<CommentLocation>,
    /// Whether this comment thread has been resolved.
    #[serde(default)]
    pub resolved: bool,
    /// User who resolved or reopened this thread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last edit timestamp, absent when the comment was never edited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_at: Option<DateTime<Utc>>,
    /// Emoji reactions keyed by shortcode (`+1`, `heart`, ...) to sorted usernames.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reactions: BTreeMap<String, Vec<String>>,
}

/// Issue lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IssueState {
    /// Issue is open.
    #[default]
    Open,
    /// Issue is closed.
    Closed,
}

/// Action envelope stored inside an `xyz.radicle.issue` COB commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum IssueOp {
    Create {
        title: String,
        description: String,
        #[serde(default)]
        labels: Vec<String>,
        #[serde(default)]
        assignees: Vec<String>,
        #[serde(default)]
        created_at: Option<DateTime<Utc>>,
    },
    Edit {
        title: Option<String>,
        description: Option<String>,
    },
    Comment {
        body: String,
        #[serde(default)]
        reply_to: Option<String>,
    },
    Label {
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
    Assign {
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
    Lifecycle {
        state: IssueState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    Milestone {
        #[serde(default)]
        milestone: Option<String>,
    },
    Pin {
        pinned: bool,
    },
    Lock {
        locked: bool,
    },
    EditComment {
        comment_id: String,
        #[serde(default)]
        body: Option<String>,
    },
    React {
        #[serde(default)]
        comment_id: Option<String>,
        emoji: String,
        add: bool,
    },
    Delete,
}

/// Materialized Radicle issue (`xyz.radicle.issue`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    /// Root COB commit OID (stable Radicle object ID).
    pub id: String,
    /// Short 7-character object ID prefix.
    pub short_id: String,
    /// Deterministic 1-based ordinal number within the repository.
    pub number: u64,
    /// Issue title.
    pub title: String,
    /// Issue description markdown.
    pub description: String,
    /// Lifecycle state (`open` or `closed`).
    pub state: IssueState,
    /// Author username or DID.
    pub author: String,
    /// Sorted unique labels.
    pub labels: Vec<String>,
    /// Sorted unique assignees.
    pub assignees: Vec<String>,
    /// Milestone title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub milestone: Option<String>,
    /// Reason recorded when the issue was closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<String>,
    /// Whether the issue is pinned.
    #[serde(default)]
    pub pinned: bool,
    /// Whether commenting is restricted to repository writers.
    #[serde(default)]
    pub locked: bool,
    /// Tombstone marker; deleted issues keep their number but are never listed.
    #[serde(skip)]
    pub deleted: bool,
    /// Ordered thread comments.
    pub comments: Vec<CobComment>,
    /// Emoji reactions on the issue body (`emoji -> sorted usernames`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reactions: BTreeMap<String, Vec<String>>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last activity timestamp.
    pub updated_at: DateTime<Utc>,
    /// Current tip commit OID of this COB ref.
    pub cob_head_oid: String,
}

/// Patch lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PatchState {
    /// Open and ready for review.
    #[default]
    Open,
    /// Work-in-progress draft.
    Draft,
    /// Merged into target branch.
    Merged,
    /// Closed/archived without merging.
    Archived,
}

/// Patch review verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewVerdict {
    /// Approve the revision.
    Accept,
    /// Request changes / reject the revision.
    Reject,
    /// Informational review without verdict.
    Comment,
}

impl ReviewVerdict {
    /// Parses a verdict string (`accept`, `approve`, `reject`, `comment`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "accept" | "approve" | "approved" | "lgtm" => Ok(Self::Accept),
            "reject" | "changes" | "request-changes" => Ok(Self::Reject),
            "comment" => Ok(Self::Comment),
            other => Err(VecoError::InvalidInput(format!(
                "invalid review verdict: {other}"
            ))),
        }
    }
}

/// Single patch revision pointing to a base and head commit SHA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchRevision {
    /// Revision ID (COB operation commit OID).
    pub id: String,
    /// Revision author.
    pub author: String,
    /// Base commit OID at revision creation time.
    pub base_oid: String,
    /// Head commit OID proposed by this revision.
    pub head_oid: String,
    /// Revision description.
    pub description: String,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Code review recorded against a patch revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchReview {
    /// Review COB commit OID.
    pub id: String,
    /// Target revision ID.
    pub revision_id: String,
    /// Reviewer username or DID.
    pub reviewer: String,
    /// Review verdict.
    pub verdict: ReviewVerdict,
    /// Review summary comment.
    pub summary: String,
    /// Review timestamp.
    pub created_at: DateTime<Utc>,
}

/// Merge event recorded on a patch COB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchMergeRecord {
    /// Resulting commit OID on target branch.
    pub commit_oid: String,
    /// Merge strategy applied.
    pub strategy: MergeStrategy,
    /// User who executed the merge.
    pub merged_by: String,
    /// Merge timestamp.
    pub merged_at: DateTime<Utc>,
    /// Number of commits created on the target branch when known (`> 1` for multi-commit rebases).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commits_created: Option<usize>,
}

/// Opt-in automatic merge configuration stored on a patch COB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoMergeConfig {
    /// Whether auto-merge is active for this patch.
    pub enabled: bool,
    /// Preferred merge strategy (`merge`, `squash`, `rebase`).
    pub strategy: MergeStrategy,
    /// User who enabled auto-merge.
    pub enabled_by: String,
    /// Timestamp when auto-merge was configured.
    pub enabled_at: DateTime<Utc>,
}

/// Merge queue state recorded on a patch COB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeQueueEntry {
    /// Queue status (`queued`, `checking`, `merged`, `rejected`).
    pub status: String,
    /// Merge strategy requested.
    pub strategy: MergeStrategy,
    /// User who queued the patch.
    pub queued_by: String,
    /// Expected base branch OID at enqueue time.
    pub expected_base_oid: String,
    /// Expected patch head OID at enqueue time.
    pub expected_head_oid: String,
    /// Exact commit published for candidate CI.
    #[serde(default)]
    pub candidate_oid: String,
    /// Optional failure or rejection reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Timestamp when queued or updated.
    pub updated_at: DateTime<Utc>,
}

/// Action envelope stored inside an `xyz.radicle.patch` COB commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum PatchOp {
    Create {
        title: String,
        description: String,
        base_branch: String,
        head_branch: String,
        base_oid: String,
        head_oid: String,
        #[serde(default)]
        labels: Vec<String>,
        #[serde(default)]
        draft: bool,
        #[serde(default)]
        change_id: Option<String>,
        #[serde(default)]
        head_repo_uuid: Option<Uuid>,
        #[serde(default)]
        head_repo_path: Option<String>,
        #[serde(default)]
        created_at: Option<DateTime<Utc>>,
    },
    Revision {
        base_oid: String,
        head_oid: String,
        description: String,
    },
    Stack {
        #[serde(default)]
        change_id: Option<String>,
        #[serde(default)]
        stack_id: Option<String>,
        #[serde(default)]
        stack_parent_change_id: Option<String>,
    },
    Comment {
        body: String,
        #[serde(default)]
        reply_to: Option<String>,
        #[serde(default)]
        location: Option<CommentLocation>,
    },
    Review {
        revision_id: String,
        verdict: ReviewVerdict,
        summary: String,
    },
    Merge {
        commit_oid: String,
        strategy: MergeStrategy,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commits_created: Option<usize>,
    },
    Lifecycle {
        state: PatchState,
    },
    RequestReviewers {
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
    ResolveThread {
        comment_id: String,
        resolved: bool,
    },
    SetAutoMerge {
        config: Option<AutoMergeConfig>,
    },
    SetMergeQueue {
        entry: Option<MergeQueueEntry>,
    },
    Edit {
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        base_branch: Option<String>,
        #[serde(default)]
        head_branch: Option<String>,
    },
    Label {
        #[serde(default)]
        add: Vec<String>,
        #[serde(default)]
        remove: Vec<String>,
    },
    Milestone {
        #[serde(default)]
        milestone: Option<String>,
    },
    Lock {
        locked: bool,
    },
    EditComment {
        comment_id: String,
        #[serde(default)]
        body: Option<String>,
    },
    React {
        #[serde(default)]
        comment_id: Option<String>,
        emoji: String,
        add: bool,
    },
}

/// Materialized Radicle patch (`xyz.radicle.patch`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Patch {
    /// Root COB commit OID.
    pub id: String,
    /// Short 7-character object ID prefix.
    pub short_id: String,
    /// Deterministic 1-based ordinal number within the repository.
    pub number: u64,
    /// Patch title.
    pub title: String,
    /// Patch description markdown.
    pub description: String,
    /// Lifecycle state.
    pub state: PatchState,
    /// Patch author username or DID.
    pub author: String,
    /// Target base branch short name.
    pub base_branch: String,
    /// Source head branch short name.
    pub head_branch: String,
    /// Latest revision base commit OID.
    pub base_oid: String,
    /// Latest revision head commit OID.
    pub head_oid: String,
    /// Sorted unique labels.
    pub labels: Vec<String>,
    /// Ordered patch revisions.
    pub revisions: Vec<PatchRevision>,
    /// Recorded reviews.
    pub reviews: Vec<PatchReview>,
    /// Discussion comments.
    pub comments: Vec<CobComment>,
    /// Merge records.
    pub merges: Vec<PatchMergeRecord>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last activity timestamp.
    pub updated_at: DateTime<Utc>,
    /// Current tip commit OID of this COB ref.
    pub cob_head_oid: String,
    /// Jujutsu change ID of this patch's head commit, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_id: Option<String>,
    /// Shared identifier grouping stacked patches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_id: Option<String>,
    /// Parent patch's Jujutsu change ID when stacked on another patch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_parent_change_id: Option<String>,
    /// Milestone title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub milestone: Option<String>,
    /// Whether commenting is restricted to repository writers.
    #[serde(default)]
    pub locked: bool,
    /// Requested reviewer usernames.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_reviewers: Vec<String>,
    /// Opt-in automatic merge configuration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_merge: Option<AutoMergeConfig>,
    /// Merge queue entry when queued or recently checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_queue: Option<MergeQueueEntry>,
    /// Source fork repository UUID for cross-fork patches (`None` for same-repo patches).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_repo_uuid: Option<Uuid>,
    /// Source fork canonical repository path for cross-fork patches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_repo_path: Option<String>,
    /// Emoji reactions on the patch body (`emoji -> sorted usernames`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reactions: BTreeMap<String, Vec<String>>,
}

impl Patch {
    /// Counts distinct reviewers whose latest review on the latest revision is `Accept`.
    pub fn approval_count(&self) -> u32 {
        let Some(latest_rev) = self.revisions.last() else {
            return 0;
        };
        let mut latest_by_reviewer = std::collections::BTreeMap::new();
        for rev in &self.reviews {
            if rev.revision_id == latest_rev.id {
                latest_by_reviewer.insert(rev.reviewer.to_ascii_lowercase(), rev.verdict);
            }
        }
        latest_by_reviewer
            .values()
            .filter(|v| **v == ReviewVerdict::Accept)
            .count() as u32
    }
}

/// Request to create a new Radicle patch COB.
#[derive(Debug, Clone)]
pub struct NewPatchRequest {
    /// Patch title.
    pub title: String,
    /// Patch description markdown.
    pub description: String,
    /// Target base branch short name.
    pub base_branch: String,
    /// Source head branch short name or revision.
    pub head_branch: String,
    /// Initial labels.
    pub labels: Vec<String>,
    /// Create in draft state.
    pub draft: bool,
    /// Author identity.
    pub author: CommitAuthor,
}

/// Git-backed Radicle COB storage engine operating directly on `refs/cobs/<typeName>/<oid>`.
#[derive(Debug, Clone, Default)]
pub struct CobStore;

impl CobStore {
    // -------------------------------------------------------------------------
    // Issues (`xyz.radicle.issue`)
    // -------------------------------------------------------------------------

    /// Creates a new `xyz.radicle.issue` COB in `bare_dir`.
    pub fn create_issue(
        bare_dir: &Path,
        title: &str,
        description: &str,
        labels: Vec<String>,
        assignees: Vec<String>,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        if title.trim().is_empty() {
            return Err(VecoError::InvalidInput(
                "issue title must not be empty".into(),
            ));
        }
        let op = IssueOp::Create {
            title: title.trim().to_string(),
            description: description.to_string(),
            labels: normalize_tags(labels),
            assignees: normalize_tags(assignees),
            created_at: Some(Utc::now()),
        };
        let root_oid = write_cob_commit(bare_dir, ISSUE_TYPE_NAME, None, &op, author)?;
        let full_ref = format!("refs/cobs/{ISSUE_TYPE_NAME}/{root_oid}");
        update_ref_cas(bare_dir, &full_ref, &root_oid, ZERO_OID)?;
        Self::get_issue(bare_dir, &root_oid)
    }

    /// Lists all `xyz.radicle.issue` COBs sorted by deterministic ordinal number.
    pub fn list_issues(bare_dir: &Path, state_filter: Option<IssueState>) -> Result<Vec<Issue>> {
        let mut issues = load_all_issues(bare_dir)?;
        if let Some(st) = state_filter {
            issues.retain(|i| i.state == st);
        }
        Ok(issues)
    }

    /// Resolves an issue by full OID, short OID prefix, or ordinal `#number` / `number`.
    pub fn get_issue(bare_dir: &Path, id_or_num: &str) -> Result<Issue> {
        let all = load_all_issues(bare_dir)?;
        let needle = id_or_num.trim().trim_start_matches('#');
        if let Ok(num) = needle.parse::<u64>()
            && let Some(found) = all.iter().find(|i| i.number == num)
        {
            return Ok(found.clone());
        }
        let matches: Vec<_> = all
            .into_iter()
            .filter(|i| i.id == needle || i.id.starts_with(needle))
            .collect();
        match matches.len() {
            1 => Ok(matches.into_iter().next().expect("single issue")),
            0 => Err(VecoError::NotFound(format!("issue not found: {id_or_num}"))),
            _ => Err(VecoError::Conflict(format!(
                "ambiguous issue id prefix: {id_or_num}"
            ))),
        }
    }

    /// Edits an issue's title and/or description by appending an `edit` COB op.
    pub fn edit_issue(
        bare_dir: &Path,
        id_or_num: &str,
        title: Option<String>,
        description: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        let issue = Self::get_issue(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            ISSUE_TYPE_NAME,
            &issue.id,
            &IssueOp::Edit { title, description },
            author,
        )?;
        Self::get_issue(bare_dir, &issue.id)
    }

    /// Appends a comment to an issue COB thread.
    pub fn comment_issue(
        bare_dir: &Path,
        id_or_num: &str,
        body: &str,
        reply_to: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        if body.trim().is_empty() {
            return Err(VecoError::InvalidInput(
                "comment body must not be empty".into(),
            ));
        }
        let issue = Self::get_issue(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            ISSUE_TYPE_NAME,
            &issue.id,
            &IssueOp::Comment {
                body: body.to_string(),
                reply_to,
            },
            author,
        )?;
        Self::get_issue(bare_dir, &issue.id)
    }

    /// Adds or removes labels on an issue COB.
    pub fn label_issue(
        bare_dir: &Path,
        id_or_num: &str,
        add: Vec<String>,
        remove: Vec<String>,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        let issue = Self::get_issue(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            ISSUE_TYPE_NAME,
            &issue.id,
            &IssueOp::Label {
                add: normalize_tags(add),
                remove: normalize_tags(remove),
            },
            author,
        )?;
        Self::get_issue(bare_dir, &issue.id)
    }

    /// Adds or removes assignees on an issue COB.
    pub fn assign_issue(
        bare_dir: &Path,
        id_or_num: &str,
        add: Vec<String>,
        remove: Vec<String>,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        let issue = Self::get_issue(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            ISSUE_TYPE_NAME,
            &issue.id,
            &IssueOp::Assign {
                add: normalize_tags(add),
                remove: normalize_tags(remove),
            },
            author,
        )?;
        Self::get_issue(bare_dir, &issue.id)
    }

    /// Closes or reopens an issue COB.
    pub fn set_issue_state(
        bare_dir: &Path,
        id_or_num: &str,
        state: IssueState,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        let issue = Self::get_issue(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            ISSUE_TYPE_NAME,
            &issue.id,
            &IssueOp::Lifecycle {
                state,
                reason: None,
            },
            author,
        )?;
        Self::get_issue(bare_dir, &issue.id)
    }

    /// Closes an issue COB with an optional reason such as `completed` or `not_planned`.
    pub fn close_issue(
        bare_dir: &Path,
        id_or_num: &str,
        reason: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        let op = IssueOp::Lifecycle {
            state: IssueState::Closed,
            reason,
        };
        Self::append_issue(bare_dir, id_or_num, &op, author)
    }

    /// Sets or clears the milestone of an issue COB.
    pub fn set_issue_milestone(
        bare_dir: &Path,
        id_or_num: &str,
        milestone: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        Self::append_issue(
            bare_dir,
            id_or_num,
            &IssueOp::Milestone { milestone },
            author,
        )
    }

    /// Pins or unpins an issue COB.
    pub fn set_issue_pinned(
        bare_dir: &Path,
        id_or_num: &str,
        pinned: bool,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        Self::append_issue(bare_dir, id_or_num, &IssueOp::Pin { pinned }, author)
    }

    /// Locks or unlocks the conversation of an issue COB.
    pub fn set_issue_locked(
        bare_dir: &Path,
        id_or_num: &str,
        locked: bool,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        Self::append_issue(bare_dir, id_or_num, &IssueOp::Lock { locked }, author)
    }

    /// Replaces the body of an issue comment, or removes the comment when `body` is `None`.
    pub fn edit_issue_comment(
        bare_dir: &Path,
        id_or_num: &str,
        comment: &str,
        body: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        let issue = Self::get_issue(bare_dir, id_or_num)?;
        let op = IssueOp::EditComment {
            comment_id: find_comment(&issue.comments, comment)?.id.clone(),
            body: validate_comment_body(body)?,
        };
        Self::append_issue(bare_dir, &issue.id, &op, author)
    }

    /// Tombstones an issue so it is no longer listed while other issue numbers stay stable.
    pub fn delete_issue(bare_dir: &Path, id_or_num: &str, author: &CommitAuthor) -> Result<Issue> {
        let issue = Self::get_issue(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            ISSUE_TYPE_NAME,
            &issue.id,
            &IssueOp::Delete,
            author,
        )?;
        Ok(issue)
    }

    /// Toggles an allowlisted emoji reaction on an issue or one of its comments.
    pub fn react_issue(
        bare_dir: &Path,
        id_or_num: &str,
        comment_id: Option<&str>,
        emoji: &str,
        add: bool,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        let emoji = validate_reaction_emoji(emoji)?;
        let issue = Self::get_issue(bare_dir, id_or_num)?;
        let resolved_comment = match comment_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(cid) => Some(find_comment(&issue.comments, cid)?.id.clone()),
            None => None,
        };
        append_cob_op(
            bare_dir,
            ISSUE_TYPE_NAME,
            &issue.id,
            &IssueOp::React {
                comment_id: resolved_comment,
                emoji,
                add,
            },
            author,
        )?;
        Self::get_issue(bare_dir, &issue.id)
    }

    fn append_issue(
        bare_dir: &Path,
        id_or_num: &str,
        op: &IssueOp,
        author: &CommitAuthor,
    ) -> Result<Issue> {
        let issue = Self::get_issue(bare_dir, id_or_num)?;
        append_cob_op(bare_dir, ISSUE_TYPE_NAME, &issue.id, op, author)?;
        Self::get_issue(bare_dir, &issue.id)
    }

    // -------------------------------------------------------------------------
    // Patches (`xyz.radicle.patch`)
    // -------------------------------------------------------------------------

    /// Creates a new `xyz.radicle.patch` COB referencing `base_branch` and `head_branch`.
    pub fn create_patch(bare_dir: &Path, req: &NewPatchRequest) -> Result<Patch> {
        Self::create_patch_internal(bare_dir, req, None, None, None)
    }

    /// Creates a cross-fork `xyz.radicle.patch` COB after fetching the fork commit into `bare_dir`.
    pub fn create_cross_fork_patch(
        bare_dir: &Path,
        req: &NewPatchRequest,
        head_repo_uuid: Uuid,
        head_repo_path: String,
        head_oid: String,
    ) -> Result<Patch> {
        Self::create_patch_internal(
            bare_dir,
            req,
            Some(head_repo_uuid),
            Some(head_repo_path),
            Some(head_oid),
        )
    }

    fn create_patch_internal(
        bare_dir: &Path,
        req: &NewPatchRequest,
        head_repo_uuid: Option<Uuid>,
        head_repo_path: Option<String>,
        head_oid_override: Option<String>,
    ) -> Result<Patch> {
        if req.title.trim().is_empty() {
            return Err(VecoError::InvalidInput(
                "patch title must not be empty".into(),
            ));
        }
        let repo = open_gix(bare_dir)?;
        let base_oid = resolve_commit_oid(&repo, Some(&req.base_branch))?
            .ok_or_else(|| {
                VecoError::NotFound(format!("base branch not found: {}", req.base_branch))
            })?
            .to_string();
        let head_spec = head_oid_override.as_deref().unwrap_or(&req.head_branch);
        let head_commit_id = resolve_commit_oid(&repo, Some(head_spec))?.ok_or_else(|| {
            VecoError::NotFound(format!("head revision not found: {}", req.head_branch))
        })?;
        let head_oid = head_commit_id.to_string();
        let change_id = read_commit_change_id(&repo, head_commit_id);

        let op = PatchOp::Create {
            title: req.title.trim().to_string(),
            description: req.description.clone(),
            base_branch: req.base_branch.clone(),
            head_branch: req.head_branch.clone(),
            base_oid,
            head_oid,
            labels: normalize_tags(req.labels.clone()),
            draft: req.draft,
            change_id,
            head_repo_uuid,
            head_repo_path,
            created_at: Some(Utc::now()),
        };
        let root_oid = write_cob_commit(bare_dir, PATCH_TYPE_NAME, None, &op, &req.author)?;
        let full_ref = format!("refs/cobs/{PATCH_TYPE_NAME}/{root_oid}");
        update_ref_cas(bare_dir, &full_ref, &root_oid, ZERO_OID)?;
        let patch = Self::get_patch(bare_dir, &root_oid)?;
        let _ = sync_patch_pull_ref(bare_dir, patch.number, &patch.head_oid);
        Ok(patch)
    }

    /// Toggles an allowlisted emoji reaction on a patch or one of its comments.
    pub fn react_patch(
        bare_dir: &Path,
        id_or_num: &str,
        comment_id: Option<&str>,
        emoji: &str,
        add: bool,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let emoji = validate_reaction_emoji(emoji)?;
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        let resolved_comment = match comment_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(cid) => Some(find_comment(&patch.comments, cid)?.id.clone()),
            None => None,
        };
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::React {
                comment_id: resolved_comment,
                emoji,
                add,
            },
            author,
        )?;
        Self::get_patch(bare_dir, &patch.id)
    }

    /// Lists all `xyz.radicle.patch` COBs sorted by deterministic ordinal number.
    pub fn list_patches(bare_dir: &Path, state_filter: Option<PatchState>) -> Result<Vec<Patch>> {
        let mut patches = load_all_patches(bare_dir)?;
        if let Some(st) = state_filter {
            patches.retain(|p| p.state == st);
        }
        Ok(patches)
    }

    /// Resolves a patch by full OID, short OID prefix, ordinal `#number`, `@branch`, or unique `change_id` prefix.
    pub fn get_patch(bare_dir: &Path, id_or_num: &str) -> Result<Patch> {
        let all = load_all_patches(bare_dir)?;
        let needle = id_or_num.trim().trim_start_matches(['#', '!']);
        if needle.is_empty() {
            return Err(VecoError::NotFound(format!("patch not found: {id_or_num}")));
        }
        if let Some(branch) = needle.strip_prefix('@') {
            return find_patch_by_branch(all, branch);
        }
        if let Ok(num) = needle.parse::<u64>()
            && let Some(found) = all.iter().find(|p| p.number == num)
        {
            return Ok(found.clone());
        }
        let matches: Vec<_> = all
            .iter()
            .filter(|p| p.id == needle || p.id.starts_with(needle))
            .cloned()
            .collect();
        match matches.len() {
            1 => return Ok(matches.into_iter().next().expect("single patch")),
            n if n > 1 => {
                return Err(VecoError::Conflict(format!(
                    "ambiguous patch id prefix: {id_or_num}"
                )));
            }
            _ => {}
        }

        // Fall back to unique Jujutsu `change_id` prefix match (preferring a single active patch).
        if needle.len() >= 4
            && let Some(norm_cid) = crate::git::read::normalize_change_id(needle)
        {
            let cid_matches: Vec<_> = all
                .into_iter()
                .filter(|p| {
                    p.change_id
                        .as_deref()
                        .and_then(crate::git::read::normalize_change_id)
                        .is_some_and(|cid| cid.starts_with(&norm_cid))
                })
                .collect();
            match cid_matches.len() {
                1 => return Ok(cid_matches.into_iter().next().expect("single patch")),
                n if n > 1 => {
                    let active: Vec<_> = cid_matches
                        .into_iter()
                        .filter(|p| matches!(p.state, PatchState::Open | PatchState::Draft))
                        .collect();
                    if active.len() == 1 {
                        return Ok(active.into_iter().next().expect("single active patch"));
                    }
                    return Err(VecoError::Conflict(format!(
                        "ambiguous patch change_id prefix: {id_or_num}"
                    )));
                }
                _ => {}
            }
        }
        Err(VecoError::NotFound(format!("patch not found: {id_or_num}")))
    }

    /// Computes commit list and unified file diff for a patch's latest revision.
    pub fn diff_patch(bare_dir: &Path, id_or_num: &str) -> Result<CompareResult> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        compare_revs(bare_dir, &patch.base_oid, &patch.head_oid)
    }

    /// Checks whether a patch merges cleanly into its current base branch without mutating refs.
    pub fn check_mergeable(bare_dir: &Path, id_or_num: &str) -> Result<MergeabilityReport> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        let repo = open_gix(bare_dir)?;
        let base_oid = resolve_commit_oid(&repo, Some(&patch.base_branch))?
            .ok_or_else(|| {
                VecoError::NotFound(format!("base branch not found: {}", patch.base_branch))
            })?
            .to_string();
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(bare_dir)
            .args([
                "merge-tree",
                "--write-tree",
                "--name-only",
                &base_oid,
                &patch.head_oid,
            ])
            .output()?;
        if out.status.success() {
            return Ok(MergeabilityReport {
                mergeable: true,
                base_oid,
                head_oid: patch.head_oid,
                conflicts: Vec::new(),
            });
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut conflicts = Vec::new();
        for line in stdout.lines().skip(1) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            conflicts.push(trimmed.to_string());
        }
        Ok(MergeabilityReport {
            mergeable: false,
            base_oid,
            head_oid: patch.head_oid,
            conflicts,
        })
    }

    /// Appends a discussion comment to a patch COB.
    pub fn comment_patch(
        bare_dir: &Path,
        id_or_num: &str,
        body: &str,
        reply_to: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        Self::comment_patch_inline(bare_dir, id_or_num, body, reply_to, None, author)
    }

    /// Appends a general or inline diff code-review comment to a patch COB.
    pub fn comment_patch_inline(
        bare_dir: &Path,
        id_or_num: &str,
        body: &str,
        reply_to: Option<String>,
        location: Option<CommentLocation>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        if body.trim().is_empty() {
            return Err(VecoError::InvalidInput(
                "comment body must not be empty".into(),
            ));
        }
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        let mut location = location;
        if let Some(loc) = &mut location {
            loc.pin_suggestion(&patch.head_oid)?;
        }
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::Comment {
                body: body.to_string(),
                reply_to,
                location,
            },
            author,
        )?;
        Self::get_patch(bare_dir, &patch.id)
    }

    pub(crate) fn submit_batch(
        bare: &Path,
        patch_id: &str,
        pending: &[crate::workspace::PendingReviewComment],
        verdict: ReviewVerdict,
        summary: &str,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let full_ref = format!("refs/cobs/{PATCH_TYPE_NAME}/{patch_id}");
        let tip = resolve_exact_ref(&open_gix(bare)?, &full_ref)?
            .ok_or_else(|| VecoError::NotFound("patch not found".into()))?;
        let patch = Self::get_patch(bare, patch_id)?;
        let revision_id = patch
            .revisions
            .last()
            .map(|r| r.id.clone())
            .unwrap_or_else(|| patch.id.clone());
        let mut parent = tip.clone();
        for draft in pending {
            if draft.revision_id != revision_id {
                return Err(VecoError::Conflict(
                    "patch changed since drafting; review the new revision first".into(),
                ));
            }
            let op = PatchOp::Comment {
                body: draft.body.clone(),
                reply_to: draft.reply_to.clone(),
                location: draft.location.clone(),
            };
            parent = write_cob_commit(bare, PATCH_TYPE_NAME, Some(&parent), &op, author)?;
        }
        let review = PatchOp::Review {
            revision_id,
            verdict,
            summary: summary.to_owned(),
        };
        let next = write_cob_commit(bare, PATCH_TYPE_NAME, Some(&parent), &review, author)?;
        update_ref_cas(bare, &full_ref, &next, &tip)?;
        Self::get_patch(bare, patch_id)
    }

    /// Records a review verdict (`accept`, `reject`, or `comment`) on the patch's latest revision.
    pub fn review_patch(
        bare_dir: &Path,
        id_or_num: &str,
        verdict: ReviewVerdict,
        summary: &str,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        let rev_id = patch
            .revisions
            .last()
            .map(|r| r.id.clone())
            .unwrap_or_else(|| patch.id.clone());
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::Review {
                revision_id: rev_id,
                verdict,
                summary: summary.to_string(),
            },
            author,
        )?;
        Self::get_patch(bare_dir, &patch.id)
    }

    /// Adds a new revision to an existing patch COB.
    pub fn add_patch_revision(
        bare_dir: &Path,
        id_or_num: &str,
        head_rev: &str,
        description: &str,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        let repo = open_gix(bare_dir)?;
        let base_oid = resolve_commit_oid(&repo, Some(&patch.base_branch))?
            .ok_or_else(|| {
                VecoError::NotFound(format!("base branch not found: {}", patch.base_branch))
            })?
            .to_string();
        let head_oid = resolve_commit_oid(&repo, Some(head_rev))?
            .ok_or_else(|| VecoError::NotFound(format!("head revision not found: {head_rev}")))?
            .to_string();
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::Revision {
                base_oid,
                head_oid: head_oid.clone(),
                description: description.to_string(),
            },
            author,
        )?;
        let updated = Self::get_patch(bare_dir, &patch.id)?;
        let _ = sync_patch_pull_ref(bare_dir, updated.number, &head_oid);
        Ok(updated)
    }

    /// Merges a patch into its target base branch (merge, squash, or rebase) and records COB merge op.
    pub fn merge_patch(
        bare_dir: &Path,
        id_or_num: &str,
        strategy: MergeStrategy,
        author: &CommitAuthor,
        requirements: BranchRequirements,
        ci_statuses: Vec<CiStatusRecord>,
    ) -> Result<(Patch, MergeResult)> {
        Self::merge_patch_with_options(
            bare_dir,
            id_or_num,
            strategy,
            author,
            requirements,
            ci_statuses,
            false,
        )
    }

    /// Merges a patch into its target base branch with optional head-branch deletion.
    pub fn merge_patch_with_options(
        bare_dir: &Path,
        id_or_num: &str,
        strategy: MergeStrategy,
        author: &CommitAuthor,
        requirements: BranchRequirements,
        ci_statuses: Vec<CiStatusRecord>,
        delete_branch: bool,
    ) -> Result<(Patch, MergeResult)> {
        Self::merge_patch_with_store(
            bare_dir,
            id_or_num,
            strategy,
            author,
            requirements,
            ci_statuses,
            delete_branch,
            None,
        )
    }

    /// Merges a patch into its target base branch using an optional `StateStore` for SSH/OpenPGP signature verification.
    #[allow(clippy::too_many_arguments)]
    pub fn merge_patch_with_store(
        bare_dir: &Path,
        id_or_num: &str,
        strategy: MergeStrategy,
        author: &CommitAuthor,
        requirements: BranchRequirements,
        ci_statuses: Vec<CiStatusRecord>,
        delete_branch: bool,
        signature_store: Option<&crate::store::StateStore>,
    ) -> Result<(Patch, MergeResult)> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        if patch.state == PatchState::Merged {
            return Err(VecoError::Conflict("patch is already merged".into()));
        }
        if patch.state == PatchState::Archived {
            return Err(VecoError::Conflict(
                "cannot merge a closed/archived patch".into(),
            ));
        }

        let approvals = patch.approval_count();
        let message = format!("Merge patch #{}: {}", patch.number, patch.title);
        let merge_res = merge_branches(
            bare_dir,
            &MergeRequest {
                base_branch: patch.base_branch.clone(),
                head_rev: patch.head_oid.clone(),
                strategy,
                message,
                author: author.clone(),
                expected_base_oid: None,
                requirements,
                approvals,
                ci_statuses,
                signature_store: signature_store.cloned(),
            },
        )?;

        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::Merge {
                commit_oid: merge_res.commit_oid.clone(),
                strategy,
                commits_created: Some(merge_res.commits_created),
            },
            author,
        )?;
        if delete_branch
            && patch.head_repo_uuid.is_none()
            && !patch.head_branch.is_empty()
            && patch.head_branch != patch.base_branch
        {
            let _ = crate::git::write::delete_branch(bare_dir, &patch.head_branch);
        }
        let updated = Self::get_patch(bare_dir, &patch.id)?;
        Ok((updated, merge_res))
    }

    /// Edits a patch title, description, or target branch; retargeting records a new revision.
    pub fn edit_patch(
        bare_dir: &Path,
        id_or_num: &str,
        title: Option<String>,
        description: Option<String>,
        base_branch: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        if title.as_deref().is_some_and(|t| t.trim().is_empty()) {
            return Err(VecoError::InvalidInput(
                "patch title must not be empty".into(),
            ));
        }
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        let retarget = base_branch.filter(|b| *b != patch.base_branch);
        if let Some(base) = &retarget {
            if matches!(patch.state, PatchState::Merged | PatchState::Archived) {
                return Err(VecoError::Conflict(
                    "cannot retarget a merged or archived patch".into(),
                ));
            }
            let repo = open_gix(bare_dir)?;
            resolve_exact_ref(&repo, &format!("refs/heads/{base}"))?
                .ok_or_else(|| VecoError::NotFound(format!("base branch not found: {base}")))?;
        }
        let op = PatchOp::Edit {
            title: title.map(|t| t.trim().to_string()),
            description,
            base_branch: retarget.clone(),
            head_branch: None,
        };
        append_cob_op(bare_dir, PATCH_TYPE_NAME, &patch.id, &op, author)?;
        match retarget {
            Some(base) => Self::add_patch_revision(
                bare_dir,
                &patch.id,
                &patch.head_oid,
                &format!("retargeted to {base}"),
                author,
            ),
            None => Self::get_patch(bare_dir, &patch.id),
        }
    }

    /// Updates a patch's tracked `head_branch` (e.g. when a Jujutsu bookmark is renamed).
    pub fn edit_patch_head_branch(
        bare_dir: &Path,
        id_or_num: &str,
        head_branch: &str,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let cleaned = head_branch.trim();
        if cleaned.is_empty() {
            return Err(VecoError::InvalidInput(
                "head_branch must not be empty".into(),
            ));
        }
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        if patch.head_branch == cleaned {
            return Ok(patch);
        }
        let op = PatchOp::Edit {
            title: None,
            description: None,
            base_branch: None,
            head_branch: Some(cleaned.to_string()),
        };
        append_cob_op(bare_dir, PATCH_TYPE_NAME, &patch.id, &op, author)?;
        Self::get_patch(bare_dir, &patch.id)
    }

    /// Adds or removes labels on a patch COB.
    pub fn label_patch(
        bare_dir: &Path,
        id_or_num: &str,
        add: Vec<String>,
        remove: Vec<String>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let op = PatchOp::Label {
            add: normalize_tags(add),
            remove: normalize_tags(remove),
        };
        Self::append_patch(bare_dir, id_or_num, &op, author)
    }

    /// Sets or clears the milestone of a patch COB.
    pub fn set_patch_milestone(
        bare_dir: &Path,
        id_or_num: &str,
        milestone: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        Self::append_patch(
            bare_dir,
            id_or_num,
            &PatchOp::Milestone { milestone },
            author,
        )
    }

    /// Locks or unlocks the conversation of a patch COB.
    pub fn set_patch_locked(
        bare_dir: &Path,
        id_or_num: &str,
        locked: bool,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        Self::append_patch(bare_dir, id_or_num, &PatchOp::Lock { locked }, author)
    }

    /// Replaces the body of a patch comment, or removes the comment when `body` is `None`.
    pub fn edit_patch_comment(
        bare_dir: &Path,
        id_or_num: &str,
        comment: &str,
        body: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        let op = PatchOp::EditComment {
            comment_id: find_comment(&patch.comments, comment)?.id.clone(),
            body: validate_comment_body(body)?,
        };
        Self::append_patch(bare_dir, &patch.id, &op, author)
    }

    fn append_patch(
        bare_dir: &Path,
        id_or_num: &str,
        op: &PatchOp,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        append_cob_op(bare_dir, PATCH_TYPE_NAME, &patch.id, op, author)?;
        Self::get_patch(bare_dir, &patch.id)
    }

    /// Transitions a patch lifecycle state (`open`, `draft`, `archived`).
    pub fn set_patch_state(
        bare_dir: &Path,
        id_or_num: &str,
        state: PatchState,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::Lifecycle { state },
            author,
        )?;
        Self::get_patch(bare_dir, &patch.id)
    }

    /// Updates Jujutsu `change_id` and stacked-change linkage metadata on a patch COB.
    pub fn set_patch_stack(
        bare_dir: &Path,
        id_or_num: &str,
        change_id: Option<String>,
        stack_id: Option<String>,
        stack_parent_change_id: Option<String>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        let norm_cid =
            change_id.and_then(|c| crate::git::read::normalize_change_id(&c).or(Some(c)));
        let norm_parent = stack_parent_change_id
            .and_then(|c| crate::git::read::normalize_change_id(&c).or(Some(c)));
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::Stack {
                change_id: norm_cid,
                stack_id,
                stack_parent_change_id: norm_parent,
            },
            author,
        )?;
        Self::get_patch(bare_dir, &patch.id)
    }

    /// Adds or removes requested reviewers on a patch COB.
    pub fn request_patch_reviewers(
        bare_dir: &Path,
        id_or_num: &str,
        add: Vec<String>,
        remove: Vec<String>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::RequestReviewers {
                add: normalize_tags(add),
                remove: normalize_tags(remove),
            },
            author,
        )?;
        Self::get_patch(bare_dir, &patch.id)
    }

    /// Marks a patch comment thread as resolved or unresolved.
    pub fn resolve_patch_thread(
        bare_dir: &Path,
        id_or_num: &str,
        comment_id: &str,
        resolved: bool,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        if !patch.comments.iter().any(|c| c.id == comment_id) {
            return Err(VecoError::NotFound(format!(
                "comment not found: {comment_id}"
            )));
        }
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::ResolveThread {
                comment_id: comment_id.to_string(),
                resolved,
            },
            author,
        )?;
        Self::get_patch(bare_dir, &patch.id)
    }

    /// Enables or disables opt-in auto-merge on a patch COB.
    pub fn set_patch_auto_merge(
        bare_dir: &Path,
        id_or_num: &str,
        config: Option<AutoMergeConfig>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::SetAutoMerge { config },
            author,
        )?;
        Self::get_patch(bare_dir, &patch.id)
    }

    pub(crate) fn finish_queued(
        bare: &Path,
        patch: &Patch,
        tip: &str,
        entry: MergeQueueEntry,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        crate::git::write::validate_ref_short_name(&patch.base_branch)?;
        crate::git::write::validate_ref_short_name(&patch.head_branch)?;
        let cob = format!("refs/cobs/{PATCH_TYPE_NAME}/{}", patch.id);
        let merge = PatchOp::Merge {
            commit_oid: entry.candidate_oid.clone(),
            strategy: entry.strategy,
            commits_created: None,
        };
        let merged = write_cob_commit(bare, PATCH_TYPE_NAME, Some(tip), &merge, author)?;
        let completed = PatchOp::SetMergeQueue {
            entry: Some(MergeQueueEntry {
                status: "merged".into(),
                updated_at: Utc::now(),
                ..entry.clone()
            }),
        };
        let next = write_cob_commit(bare, PATCH_TYPE_NAME, Some(&merged), &completed, author)?;
        let head_verify_ref = if patch.head_repo_uuid.is_some() {
            format!("refs/pull/{}/head", patch.number)
        } else {
            format!("refs/heads/{}", patch.head_branch)
        };
        Self::publish_refs(
            bare,
            format!(
                "verify {head_verify_ref}\0{}\0update refs/heads/{}\0{}\0{}\0update {cob}\0{next}\0{tip}\0delete refs/pull/{}/merge\0{}\0",
                entry.expected_head_oid,
                patch.base_branch,
                entry.candidate_oid,
                entry.expected_base_oid,
                patch.number,
                entry.candidate_oid
            ),
        )?;
        Self::get_patch(bare, &patch.id)
    }

    pub(crate) fn publish_revision(
        bare: &Path,
        patch: &Patch,
        head: &str,
        base: &str,
        description: &str,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        crate::git::write::validate_ref_short_name(&patch.base_branch)?;
        crate::git::write::validate_ref_short_name(&patch.head_branch)?;
        let tip = &patch.cob_head_oid;
        let next = write_cob_commit(
            bare,
            PATCH_TYPE_NAME,
            Some(tip),
            &PatchOp::Revision {
                base_oid: base.to_owned(),
                head_oid: head.to_owned(),
                description: description.to_owned(),
            },
            author,
        )?;
        Self::publish_refs(
            bare,
            format!(
                "verify refs/heads/{}\0{base}\0update refs/heads/{}\0{head}\0{}\0update refs/cobs/{PATCH_TYPE_NAME}/{}\0{next}\0{tip}\0update refs/pull/{}/head\0{head}\0\0",
                patch.base_branch, patch.head_branch, patch.head_oid, patch.id, patch.number
            ),
        )?;
        Self::get_patch(bare, &patch.id)
    }

    fn publish_refs(bare: &Path, transaction: String) -> Result<()> {
        let mut child = Command::new("git")
            .arg("--git-dir")
            .arg(bare)
            .args(["update-ref", "--stdin", "-z"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let written = child
            .stdin
            .take()
            .ok_or_else(|| VecoError::Git("missing update-ref input".into()))?
            .write_all(transaction.as_bytes());
        let out = child.wait_with_output()?;
        written?;
        if !out.status.success() {
            return Err(VecoError::Conflict(
                "patch, candidate or branch changed during publication".into(),
            ));
        }
        Ok(())
    }

    /// Records or clears a merge queue entry on a patch COB.
    pub fn set_patch_merge_queue(
        bare_dir: &Path,
        id_or_num: &str,
        entry: Option<MergeQueueEntry>,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let patch = Self::get_patch(bare_dir, id_or_num)?;
        append_cob_op(
            bare_dir,
            PATCH_TYPE_NAME,
            &patch.id,
            &PatchOp::SetMergeQueue { entry },
            author,
        )?;
        Self::get_patch(bare_dir, &patch.id)
    }
}

// -----------------------------------------------------------------------------
// Git COB DAG materialization & atomic ref appends
// -----------------------------------------------------------------------------

/// Resolves a comment by full ID or unique prefix.
pub fn find_comment<'a>(comments: &'a [CobComment], needle: &str) -> Result<&'a CobComment> {
    let needle = needle.trim();
    let mut hits = comments
        .iter()
        .filter(|c| !needle.is_empty() && c.id.starts_with(needle));
    match (hits.next(), hits.next()) {
        (Some(only), None) => Ok(only),
        (None, _) => Err(VecoError::NotFound(format!("comment not found: {needle}"))),
        _ => Err(VecoError::Conflict(format!(
            "ambiguous comment id prefix: {needle}"
        ))),
    }
}

fn validate_comment_body(body: Option<String>) -> Result<Option<String>> {
    if body.as_deref().is_some_and(|b| b.trim().is_empty()) {
        return Err(VecoError::InvalidInput(
            "comment body must not be empty".into(),
        ));
    }
    Ok(body)
}

fn apply_comment_edit(
    comments: &mut Vec<CobComment>,
    comment_id: &str,
    body: Option<String>,
    at: DateTime<Utc>,
) {
    match body {
        Some(body) => {
            if let Some(c) = comments.iter_mut().find(|c| c.id == comment_id) {
                c.body = body;
                c.edited_at = Some(at);
            }
        }
        None => comments.retain(|c| c.id != comment_id),
    }
}

/// Picks the live patch for a head branch, falling back to its most recent closed one.
fn find_patch_by_branch(all: Vec<Patch>, branch: &str) -> Result<Patch> {
    let mut hits: Vec<Patch> = all
        .into_iter()
        .filter(|p| p.head_branch == branch)
        .collect();
    let live = hits
        .iter()
        .rposition(|p| matches!(p.state, PatchState::Open | PatchState::Draft));
    match live {
        Some(idx) => Ok(hits.swap_remove(idx)),
        None => hits
            .pop()
            .ok_or_else(|| VecoError::NotFound(format!("no patch for branch '{branch}'"))),
    }
}

fn normalize_tags(items: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    set.into_iter().collect()
}

/// Maintains the synthetic read-only `refs/pull/<number>/head` ref for CI/fetch consumption.
pub fn sync_patch_pull_ref(bare_dir: &Path, number: u64, head_oid: &str) -> Result<()> {
    let full_ref = format!("refs/pull/{number}/head");
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .args(["update-ref", &full_ref, head_oid])
        .output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "failed to update {full_ref}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

fn load_all_issues(bare_dir: &Path) -> Result<Vec<Issue>> {
    let prefix = format!("refs/cobs/{ISSUE_TYPE_NAME}/");
    let refs = list_cob_refs(bare_dir, &prefix)?;
    let mut issues = Vec::new();
    for (root_id, tip_oid) in refs {
        if let Ok(issue) = materialize_issue(bare_dir, &root_id, tip_oid) {
            issues.push(issue);
        }
    }
    issues.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    for (idx, issue) in issues.iter_mut().enumerate() {
        issue.number = (idx + 1) as u64;
    }
    issues.retain(|i| !i.deleted);
    Ok(issues)
}

fn load_all_patches(bare_dir: &Path) -> Result<Vec<Patch>> {
    let prefix = format!("refs/cobs/{PATCH_TYPE_NAME}/");
    let refs = list_cob_refs(bare_dir, &prefix)?;
    let mut patches = Vec::new();
    for (root_id, tip_oid) in refs {
        if let Ok(patch) = materialize_patch(bare_dir, &root_id, tip_oid) {
            patches.push(patch);
        }
    }
    patches.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
    for (idx, patch) in patches.iter_mut().enumerate() {
        patch.number = (idx + 1) as u64;
    }
    Ok(patches)
}

fn list_cob_refs(bare_dir: &Path, prefix: &str) -> Result<Vec<(String, gix::ObjectId)>> {
    let repo = open_gix(bare_dir)?;
    let refs = repo
        .references()
        .map_err(|e| VecoError::Radicle(format!("failed to list COB refs: {e}")))?;
    let iter = refs
        .prefixed(prefix)
        .map_err(|e| VecoError::Radicle(format!("failed to scan prefix {prefix}: {e}")))?;

    let mut out = Vec::new();
    for item in iter {
        let Ok(mut r) = item else { continue };
        let full = r.name().as_bstr().to_str_lossy().into_owned();
        let Some(root_id) = full.strip_prefix(prefix) else {
            continue;
        };
        let Ok(commit) = r.peel_to_commit() else {
            continue;
        };
        out.push((root_id.to_string(), commit.id));
    }
    Ok(out)
}

struct CobCommitEvent<T> {
    oid: String,
    author: String,
    timestamp: DateTime<Utc>,
    op: T,
}

fn read_cob_dag<T: for<'de> Deserialize<'de>>(
    bare_dir: &Path,
    tip_oid: gix::ObjectId,
) -> Result<Vec<CobCommitEvent<T>>> {
    let repo = open_gix(bare_dir)?;
    let walk = repo
        .rev_walk([tip_oid])
        .all()
        .map_err(|e| VecoError::Radicle(format!("COB rev_walk failed: {e}")))?;

    let mut events = Vec::new();
    for item in walk {
        let info = item.map_err(|e| VecoError::Radicle(e.to_string()))?;
        let commit = info
            .object()
            .map_err(|e| VecoError::Radicle(e.to_string()))?;
        let ci = crate::git::read::commit_to_info(&commit)?;
        let tree = commit
            .tree()
            .map_err(|e| VecoError::Radicle(e.to_string()))?;
        let Some(entry) = tree
            .lookup_entry_by_path("0")
            .map_err(|e| VecoError::Radicle(e.to_string()))?
        else {
            continue;
        };
        let blob = entry
            .object()
            .map_err(|e| VecoError::Radicle(e.to_string()))?
            .into_blob();
        let op: T = serde_json::from_slice(&blob.data)?;
        events.push(CobCommitEvent {
            oid: ci.oid,
            author: ci.author_name,
            timestamp: ci.authored_at,
            op,
        });
    }
    // Replay oldest-first (CRDT topological order).
    events.reverse();
    Ok(events)
}

fn materialize_issue(bare_dir: &Path, root_id: &str, tip_oid: gix::ObjectId) -> Result<Issue> {
    let events: Vec<CobCommitEvent<IssueOp>> = read_cob_dag(bare_dir, tip_oid)?;
    let first = events
        .first()
        .ok_or_else(|| VecoError::Radicle(format!("empty issue COB DAG: {root_id}")))?;

    let mut title = String::new();
    let mut description = String::new();
    let mut state = IssueState::Open;
    let mut labels = BTreeSet::new();
    let mut assignees = BTreeSet::new();
    let mut milestone = None;
    let mut close_reason = None;
    let (mut pinned, mut locked, mut deleted) = (false, false, false);
    let mut comments = Vec::new();
    let mut reactions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut comment_reactions: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> =
        BTreeMap::new();
    let created_at = match first.op {
        IssueOp::Create { created_at, .. } => created_at.unwrap_or(first.timestamp),
        _ => first.timestamp,
    };
    let author = first.author.clone();
    let mut updated_at = created_at;

    for ev in events {
        updated_at = ev.timestamp.max(updated_at);
        match ev.op {
            IssueOp::Create {
                title: t,
                description: d,
                labels: ls,
                assignees: asg,
                ..
            } => {
                title = t;
                description = d;
                labels.extend(ls);
                assignees.extend(asg);
            }
            IssueOp::Edit {
                title: t,
                description: d,
            } => {
                if let Some(t) = t {
                    title = t;
                }
                if let Some(d) = d {
                    description = d;
                }
            }
            IssueOp::Comment { body, reply_to } => {
                comments.push(CobComment {
                    id: ev.oid,
                    author: ev.author,
                    body,
                    reply_to,
                    location: None,
                    resolved: false,
                    resolved_by: None,
                    created_at: ev.timestamp,
                    edited_at: None,
                    reactions: BTreeMap::new(),
                });
            }
            IssueOp::Label { add, remove } => {
                for l in add {
                    labels.insert(l);
                }
                for l in remove {
                    labels.remove(&l);
                }
            }
            IssueOp::Assign { add, remove } => {
                for a in add {
                    assignees.insert(a);
                }
                for a in remove {
                    assignees.remove(&a);
                }
            }
            IssueOp::Lifecycle { state: st, reason } => {
                state = st;
                close_reason = reason;
            }
            IssueOp::Milestone { milestone: m } => milestone = m,
            IssueOp::Pin { pinned: p } => pinned = p,
            IssueOp::Lock { locked: l } => locked = l,
            IssueOp::EditComment { comment_id, body } => {
                apply_comment_edit(&mut comments, &comment_id, body, ev.timestamp);
            }
            IssueOp::React {
                comment_id,
                emoji,
                add,
            } => {
                let target = match comment_id {
                    Some(cid) => comment_reactions.entry(cid).or_default(),
                    None => &mut reactions,
                };
                apply_reaction_op(target, &emoji, &ev.author, add);
            }
            IssueOp::Delete => deleted = true,
        }
    }

    for c in &mut comments {
        if let Some(rmap) = comment_reactions.remove(&c.id) {
            c.reactions = finalize_reactions(rmap);
        }
    }

    Ok(Issue {
        id: root_id.to_string(),
        short_id: root_id.chars().take(7).collect(),
        number: 0,
        title,
        description,
        state,
        author,
        labels: labels.into_iter().collect(),
        assignees: assignees.into_iter().collect(),
        milestone,
        close_reason,
        pinned,
        locked,
        deleted,
        comments,
        reactions: finalize_reactions(reactions),
        created_at,
        updated_at,
        cob_head_oid: tip_oid.to_string(),
    })
}

fn materialize_patch(bare_dir: &Path, root_id: &str, tip_oid: gix::ObjectId) -> Result<Patch> {
    let events: Vec<CobCommitEvent<PatchOp>> = read_cob_dag(bare_dir, tip_oid)?;
    let first = events
        .first()
        .ok_or_else(|| VecoError::Radicle(format!("empty patch COB DAG: {root_id}")))?;

    let mut title = String::new();
    let mut description = String::new();
    let mut state = PatchState::Open;
    let mut base_branch = String::new();
    let mut head_branch = String::new();
    let mut base_oid = String::new();
    let mut head_oid = String::new();
    let mut labels = BTreeSet::new();
    let mut revisions = Vec::new();
    let mut reviews = Vec::new();
    let mut comments = Vec::new();
    let mut merges = Vec::new();
    let mut change_id: Option<String> = None;
    let mut stack_id: Option<String> = None;
    let mut stack_parent_change_id: Option<String> = None;
    let mut milestone = None;
    let mut locked = false;
    let mut requested_reviewers = BTreeSet::new();
    let mut auto_merge: Option<AutoMergeConfig> = None;
    let mut merge_queue: Option<MergeQueueEntry> = None;
    let mut head_repo_uuid: Option<Uuid> = None;
    let mut head_repo_path: Option<String> = None;
    let mut reactions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut comment_reactions: BTreeMap<String, BTreeMap<String, BTreeSet<String>>> =
        BTreeMap::new();
    let created_at = match first.op {
        PatchOp::Create { created_at, .. } => created_at.unwrap_or(first.timestamp),
        _ => first.timestamp,
    };
    let author = first.author.clone();
    let mut updated_at = created_at;

    for ev in events {
        updated_at = ev.timestamp.max(updated_at);
        match ev.op {
            PatchOp::Create {
                title: t,
                description: d,
                base_branch: bb,
                head_branch: hb,
                base_oid: bo,
                head_oid: ho,
                labels: ls,
                draft,
                change_id: cid,
                head_repo_uuid: hru,
                head_repo_path: hrp,
                ..
            } => {
                title = t;
                description = d.clone();
                base_branch = bb;
                head_branch = hb;
                base_oid = bo.clone();
                head_oid = ho.clone();
                if cid.is_some() {
                    change_id = cid;
                }
                head_repo_uuid = hru;
                head_repo_path = hrp;
                labels.extend(ls);
                if draft {
                    state = PatchState::Draft;
                }
                revisions.push(PatchRevision {
                    id: ev.oid,
                    author: ev.author,
                    base_oid: bo,
                    head_oid: ho,
                    description: d,
                    created_at: ev.timestamp,
                });
            }
            PatchOp::Revision {
                base_oid: bo,
                head_oid: ho,
                description: d,
            } => {
                base_oid = bo.clone();
                head_oid = ho.clone();
                revisions.push(PatchRevision {
                    id: ev.oid,
                    author: ev.author,
                    base_oid: bo,
                    head_oid: ho,
                    description: d,
                    created_at: ev.timestamp,
                });
            }
            PatchOp::Stack {
                change_id: cid,
                stack_id: sid,
                stack_parent_change_id: spid,
            } => {
                if cid.is_some() {
                    change_id = cid;
                }
                stack_id = sid;
                stack_parent_change_id = spid;
            }
            PatchOp::Comment {
                body,
                reply_to,
                location,
            } => {
                comments.push(CobComment {
                    id: ev.oid,
                    author: ev.author,
                    body,
                    reply_to,
                    location,
                    resolved: false,
                    resolved_by: None,
                    created_at: ev.timestamp,
                    edited_at: None,
                    reactions: BTreeMap::new(),
                });
            }
            PatchOp::Review {
                revision_id,
                verdict,
                summary,
            } => {
                reviews.push(PatchReview {
                    id: ev.oid,
                    revision_id,
                    reviewer: ev.author,
                    verdict,
                    summary,
                    created_at: ev.timestamp,
                });
            }
            PatchOp::Merge {
                commit_oid,
                strategy,
                commits_created,
            } => {
                auto_merge = None;
                state = PatchState::Merged;
                merges.push(PatchMergeRecord {
                    commit_oid,
                    strategy,
                    merged_by: ev.author,
                    merged_at: ev.timestamp,
                    commits_created,
                });
            }
            PatchOp::Lifecycle { state: st } => {
                state = st;
            }
            PatchOp::RequestReviewers { add, remove } => {
                for r in add {
                    requested_reviewers.insert(r);
                }
                for r in remove {
                    requested_reviewers.remove(&r);
                }
            }
            PatchOp::ResolveThread {
                comment_id,
                resolved,
            } => {
                if let Some(c) = comments.iter_mut().find(|c| c.id == comment_id) {
                    c.resolved = resolved;
                    c.resolved_by = Some(ev.author);
                }
            }
            PatchOp::SetAutoMerge { config } => {
                auto_merge = config;
            }
            PatchOp::SetMergeQueue { entry } => {
                if entry.as_ref().is_some_and(|e| e.status == "rejected") {
                    auto_merge = None;
                }
                merge_queue = entry;
            }
            PatchOp::Edit {
                title: t,
                description: d,
                base_branch: b,
                head_branch: hb,
            } => {
                title = t.unwrap_or(title);
                description = d.unwrap_or(description);
                base_branch = b.unwrap_or(base_branch);
                head_branch = hb.unwrap_or(head_branch);
            }
            PatchOp::Label { add, remove } => {
                labels.extend(add);
                for l in remove {
                    labels.remove(&l);
                }
            }
            PatchOp::Milestone { milestone: m } => milestone = m,
            PatchOp::Lock { locked: l } => locked = l,
            PatchOp::EditComment { comment_id, body } => {
                apply_comment_edit(&mut comments, &comment_id, body, ev.timestamp);
            }
            PatchOp::React {
                comment_id,
                emoji,
                add,
            } => {
                let target = match comment_id {
                    Some(cid) => comment_reactions.entry(cid).or_default(),
                    None => &mut reactions,
                };
                apply_reaction_op(target, &emoji, &ev.author, add);
            }
        }
    }

    for c in &mut comments {
        if let Some(rmap) = comment_reactions.remove(&c.id) {
            c.reactions = finalize_reactions(rmap);
        }
    }

    if change_id.is_none()
        && let Ok(repo) = open_gix(bare_dir)
        && let Ok(Some(oid)) = resolve_commit_oid(&repo, Some(&head_oid))
    {
        change_id = read_commit_change_id(&repo, oid);
    }

    Ok(Patch {
        id: root_id.to_string(),
        short_id: root_id.chars().take(7).collect(),
        number: 0,
        title,
        description,
        state,
        author,
        base_branch,
        head_branch,
        base_oid,
        head_oid,
        labels: labels.into_iter().collect(),
        revisions,
        reviews,
        comments,
        merges,
        created_at,
        updated_at,
        cob_head_oid: tip_oid.to_string(),
        change_id,
        stack_id,
        stack_parent_change_id,
        milestone,
        locked,
        requested_reviewers: requested_reviewers.into_iter().collect(),
        auto_merge,
        merge_queue,
        head_repo_uuid,
        head_repo_path,
        reactions: finalize_reactions(reactions),
    })
}

fn validate_reaction_emoji(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if ALLOWED_REACTION_EMOJIS.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(VecoError::InvalidInput(format!(
            "unsupported reaction emoji '{trimmed}' (allowed: {})",
            ALLOWED_REACTION_EMOJIS.join(", ")
        )))
    }
}

fn apply_reaction_op(
    target: &mut BTreeMap<String, BTreeSet<String>>,
    emoji: &str,
    actor: &str,
    add: bool,
) {
    if !ALLOWED_REACTION_EMOJIS.contains(&emoji) {
        return;
    }
    let user = actor.trim().to_ascii_lowercase();
    if user.is_empty() {
        return;
    }
    if add {
        target.entry(emoji.to_string()).or_default().insert(user);
    } else if let Some(set) = target.get_mut(emoji) {
        set.remove(&user);
        if set.is_empty() {
            target.remove(emoji);
        }
    }
}

fn finalize_reactions(raw: BTreeMap<String, BTreeSet<String>>) -> BTreeMap<String, Vec<String>> {
    raw.into_iter()
        .filter(|(_, users)| !users.is_empty())
        .map(|(k, users)| (k, users.into_iter().collect()))
        .collect()
}

fn append_cob_op<T: Serialize>(
    bare_dir: &Path,
    type_name: &str,
    root_id: &str,
    op: &T,
    author: &CommitAuthor,
) -> Result<String> {
    let full_ref = format!("refs/cobs/{type_name}/{root_id}");
    // Retry CAS append up to 3 times under concurrent updates.
    for _ in 0..3 {
        let repo = open_gix(bare_dir)?;
        let current = resolve_exact_ref(&repo, &full_ref)?
            .ok_or_else(|| VecoError::NotFound(format!("COB ref not found: {full_ref}")))?;
        let new_oid = write_cob_commit(bare_dir, type_name, Some(&current), op, author)?;
        match update_ref_cas(bare_dir, &full_ref, &new_oid, &current) {
            Ok(()) => return Ok(new_oid),
            Err(VecoError::Conflict(_)) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(VecoError::Conflict(format!(
        "concurrent COB update conflict on {full_ref}"
    )))
}

fn write_cob_commit<T: Serialize>(
    bare_dir: &Path,
    type_name: &str,
    parent_oid: Option<&str>,
    op: &T,
    author: &CommitAuthor,
) -> Result<String> {
    let manifest_bytes = serde_json::to_vec(&CobManifest {
        type_name: type_name.to_string(),
        version: 1,
    })?;
    let op_bytes = serde_json::to_vec(op)?;

    let manifest_oid = hash_blob(bare_dir, &manifest_bytes)?;
    let op_oid = hash_blob(bare_dir, &op_bytes)?;

    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("mktree")
        .arg("-z")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        write!(stdin, "100644 blob {op_oid}\t0\0")?;
        write!(stdin, "100644 blob {manifest_oid}\tmanifest\0")?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(VecoError::Radicle(format!(
            "COB mktree failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let tree_oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let parents: Vec<&str> = parent_oid.into_iter().collect();
    commit_tree(
        bare_dir,
        &tree_oid,
        &parents,
        &format!("radicle-cob: {type_name}"),
        author,
    )
}

fn hash_blob(bare_dir: &Path, bytes: &[u8]) -> Result<String> {
    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .arg("hash-object")
        .arg("-w")
        .arg("--stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(bytes)?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(VecoError::Radicle(format!(
            "COB hash-object failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_operations_without_a_timestamp_still_load() {
        let issue = r#"{"type":"create","title":"t","description":"d"}"#;
        let IssueOp::Create { created_at, .. } = serde_json::from_str(issue).unwrap() else {
            panic!("not a create operation");
        };
        assert!(created_at.is_none());
        let patch = r#"{"type":"create","title":"t","description":"d","base_branch":"main",
            "head_branch":"x","base_oid":"a","head_oid":"b"}"#;
        let PatchOp::Create { created_at, .. } = serde_json::from_str(patch).unwrap() else {
            panic!("not a create operation");
        };
        assert!(created_at.is_none());
    }
}
