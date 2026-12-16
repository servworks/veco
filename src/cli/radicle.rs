//! CLI subcommands for native Radicle issues (`veco issue`), patches (`veco patch`), and P2P sync (`veco rad`).

use clap::{Args, Subcommand};

use crate::acl::{AclEngine, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::{EventBus, VecoEvent};
use crate::git::merge::MergeStrategy;
use crate::git::write::CommitAuthor;
use crate::path::RepoPath;
use crate::radicle::{
    CobStore, IssueState, NewPatchRequest, PatchState, RadicleEngine, ReviewVerdict,
};
use crate::store::StateStore;

/// Issue COB management command (`xyz.radicle.issue`).
#[derive(Debug, Args)]
pub struct IssueCmd {
    /// Issue subcommand.
    #[command(subcommand)]
    pub action: IssueAction,
}

/// Issue subcommands.
#[derive(Debug, Subcommand)]
pub enum IssueAction {
    /// List issues in a repository.
    Ls {
        /// Repository path.
        repo: String,
        /// Optional state filter (`open`, `closed`, `all`).
        #[arg(long, default_value = "open")]
        state: String,
    },
    /// Create a new issue.
    New {
        /// Repository path.
        repo: String,
        /// Issue title.
        #[arg(long)]
        title: String,
        /// Issue description markdown.
        #[arg(long, default_value = "")]
        body: String,
        /// Comma-separated labels.
        #[arg(long)]
        labels: Option<String>,
        /// Comma-separated assignees.
        #[arg(long)]
        assignees: Option<String>,
    },
    /// View an issue and its comments.
    View {
        /// Repository path.
        repo: String,
        /// Issue number (`#1`/`1`) or COB OID/prefix.
        id: String,
    },
    /// Edit an issue's title or description.
    Edit {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// New title.
        #[arg(long)]
        title: Option<String>,
        /// New description.
        #[arg(long)]
        body: Option<String>,
    },
    /// Add a comment to an issue.
    Comment {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Comment markdown body.
        body: String,
    },
    /// Add or remove labels on an issue.
    Label {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Comma-separated labels to add.
        #[arg(long)]
        add: Option<String>,
        /// Comma-separated labels to remove.
        #[arg(long)]
        remove: Option<String>,
    },
    /// Add or remove assignees on an issue.
    Assign {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
        /// Comma-separated assignees to add.
        #[arg(long)]
        add: Option<String>,
        /// Comma-separated assignees to remove.
        #[arg(long)]
        remove: Option<String>,
    },
    /// Close an issue.
    Close {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
    },
    /// Reopen a closed issue.
    Reopen {
        /// Repository path.
        repo: String,
        /// Issue number or COB OID.
        id: String,
    },
}

/// Patch COB management command (`xyz.radicle.patch`).
#[derive(Debug, Args)]
pub struct PatchCmd {
    /// Patch subcommand.
    #[command(subcommand)]
    pub action: PatchAction,
}

/// Patch subcommands.
#[derive(Debug, Subcommand)]
pub enum PatchAction {
    /// List patches in a repository.
    Ls {
        /// Repository path.
        repo: String,
        /// State filter (`open`, `draft`, `merged`, `archived`, `all`).
        #[arg(long, default_value = "open")]
        state: String,
    },
    /// Create a new patch proposal.
    New {
        /// Repository path.
        repo: String,
        /// Patch title.
        #[arg(long)]
        title: String,
        /// Patch description markdown.
        #[arg(long, default_value = "")]
        body: String,
        /// Target base branch (defaults to repository default branch).
        #[arg(long)]
        base: Option<String>,
        /// Source head branch or commit SHA.
        #[arg(long)]
        head: String,
        /// Comma-separated labels.
        #[arg(long)]
        labels: Option<String>,
        /// Open as a draft patch.
        #[arg(long)]
        draft: bool,
    },
    /// View a patch, revisions, reviews, and comments.
    View {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Show commits and unified file diff for a patch.
    Diff {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Check whether a patch merges cleanly into its base branch without conflicts.
    Mergeable {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Append a new revision to a patch from its head branch or a specified revision.
    Update {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Optional head revision (defaults to the patch's head branch).
        #[arg(long)]
        head: Option<String>,
        /// Revision description.
        #[arg(long, default_value = "updated revision")]
        description: String,
    },
    /// Add a general or inline code-review comment to a patch.
    Comment {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Comment markdown body.
        body: String,
        /// Optional file path for an inline diff comment.
        #[arg(long)]
        file: Option<String>,
        /// Optional 1-based line number for an inline diff comment.
        #[arg(long)]
        line: Option<u32>,
        /// Optional diff side (`old` or `new`).
        #[arg(long)]
        side: Option<String>,
        /// Optional commit SHA for the inline comment.
        #[arg(long)]
        commit: Option<String>,
    },
    /// Submit a code review verdict (`accept`, `reject`, `comment`).
    Review {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Verdict (`accept`, `reject`, `comment`).
        #[arg(long)]
        verdict: String,
        /// Review summary comment.
        #[arg(long, default_value = "")]
        summary: String,
    },
    /// Merge a patch into its base branch (`merge`, `squash`, or `rebase`).
    Merge {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
        /// Merge strategy (`merge`, `squash`, `rebase`).
        #[arg(long, default_value = "merge")]
        strategy: String,
        /// Delete the head branch after a successful merge.
        #[arg(long)]
        delete_branch: bool,
    },
    /// Close (archive) a patch without merging.
    Close {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
    /// Reopen a closed or draft patch.
    Reopen {
        /// Repository path.
        repo: String,
        /// Patch number or COB OID.
        id: String,
    },
}

/// Radicle P2P node and publication command (`veco rad`).
#[derive(Debug, Args)]
pub struct RadCmd {
    /// Radicle subcommand.
    #[command(subcommand)]
    pub action: RadAction,
}

/// Radicle subcommands.
#[derive(Debug, Subcommand)]
pub enum RadAction {
    /// Show Radicle node and optional repository publication status.
    Status {
        /// Optional repository path.
        repo: Option<String>,
    },
    /// Publish a repository to Radicle storage and announce to `radicle-node`.
    Publish {
        /// Repository path.
        repo: String,
    },
    /// Unpublish a repository from public Radicle announcements.
    Unpublish {
        /// Repository path.
        repo: String,
    },
    /// Sync refs and COBs between the bare repo and Radicle storage.
    Sync {
        /// Repository path.
        repo: String,
    },
    /// List configured Radicle seeds.
    Seeds,
    /// List or update repository delegates.
    Delegates {
        /// Repository path.
        repo: String,
        /// Add a delegate DID.
        #[arg(long)]
        add: Option<String>,
        /// Remove a delegate DID.
        #[arg(long)]
        remove: Option<String>,
    },
    /// Print the local Radicle node ID (`nid`).
    Nid,
}

fn split_csv(raw: Option<String>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToString::to_string)
            .collect()
    })
    .unwrap_or_default()
}

fn author_for(actor: &str) -> CommitAuthor {
    CommitAuthor {
        name: actor.to_string(),
        email: format!("{actor}@localhost"),
    }
}

fn check_not_archived(store: &StateStore, rp: &RepoPath) -> Result<crate::store::RepoRecord> {
    let rec = store
        .get_repo_by_path(rp)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
    if rec.archived {
        return Err(VecoError::Locked(format!(
            "repository '{}' is archived and read-only",
            rec.path
        )));
    }
    Ok(rec)
}

/// Executes `veco issue ...`.
pub fn handle_issue(
    cmd: IssueCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    actor: &str,
    json: bool,
) -> Result<()> {
    let author = author_for(actor);
    match cmd.action {
        IssueAction::Ls { repo, state } => {
            let rp = RepoPath::parse(&repo)?;
            let filter = match state.to_ascii_lowercase().as_str() {
                "open" => Some(IssueState::Open),
                "closed" => Some(IssueState::Closed),
                "all" => None,
                other => {
                    return Err(VecoError::InvalidInput(format!(
                        "invalid issue state filter: {other}"
                    )));
                }
            };
            let issues = CobStore::list_issues(&rp.bare_disk_path(&cfg.repos_dir), filter)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&issues)?);
                return Ok(());
            }
            for i in issues {
                println!(
                    "#{:<4} {}  {:<6}  {:<14}  {}",
                    i.number,
                    i.short_id,
                    format!("{:?}", i.state).to_ascii_lowercase(),
                    i.author,
                    i.title
                );
            }
            Ok(())
        }
        IssueAction::New {
            repo,
            title,
            body,
            labels,
            assignees,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::create_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &title,
                &body,
                split_csv(labels),
                split_csv(assignees),
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "create".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!(
                    "created issue #{} ({}) {}",
                    issue.number, issue.short_id, issue.title
                );
            }
            Ok(())
        }
        IssueAction::View { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let issue = CobStore::get_issue(&rp.bare_disk_path(&cfg.repos_dir), &id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
                return Ok(());
            }
            println!("#{} {} ({})", issue.number, issue.title, issue.id);
            println!("state:     {:?}", issue.state);
            println!("author:    {}", issue.author);
            println!("labels:    {}", issue.labels.join(", "));
            println!("assignees: {}", issue.assignees.join(", "));
            if !issue.description.is_empty() {
                println!("\n{}\n", issue.description);
            }
            for c in &issue.comments {
                println!(
                    "--- {} ({}) ---\n{}\n",
                    c.author,
                    c.created_at.to_rfc3339(),
                    c.body
                );
            }
            Ok(())
        }
        IssueAction::Edit {
            repo,
            id,
            title,
            body,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::edit_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                title,
                body,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "edit".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("updated issue #{}", issue.number);
            }
            Ok(())
        }
        IssueAction::Comment { repo, id, body } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::comment_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                &body,
                None,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "comment".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("commented on issue #{}", issue.number);
            }
            Ok(())
        }
        IssueAction::Label {
            repo,
            id,
            add,
            remove,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::label_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                split_csv(add),
                split_csv(remove),
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "label".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("labels on #{}: {}", issue.number, issue.labels.join(", "));
            }
            Ok(())
        }
        IssueAction::Assign {
            repo,
            id,
            add,
            remove,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::assign_issue(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                split_csv(add),
                split_csv(remove),
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "assign".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!(
                    "assignees on #{}: {}",
                    issue.number,
                    issue.assignees.join(", ")
                );
            }
            Ok(())
        }
        IssueAction::Close { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::set_issue_state(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                IssueState::Closed,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "close".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("closed issue #{}", issue.number);
            }
            Ok(())
        }
        IssueAction::Reopen { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let issue = CobStore::set_issue_state(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                IssueState::Open,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "issue".into(),
                object_id: issue.id.clone(),
                action: "reopen".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&issue)?);
            } else {
                println!("reopened issue #{}", issue.number);
            }
            Ok(())
        }
    }
}

/// Executes `veco patch ...`.
pub fn handle_patch(
    cmd: PatchCmd,
    cfg: &VecoConfig,
    store: &StateStore,
    bus: &EventBus,
    actor: &str,
    json: bool,
) -> Result<()> {
    let author = author_for(actor);
    match cmd.action {
        PatchAction::Ls { repo, state } => {
            let rp = RepoPath::parse(&repo)?;
            let filter = match state.to_ascii_lowercase().as_str() {
                "open" => Some(PatchState::Open),
                "draft" => Some(PatchState::Draft),
                "merged" => Some(PatchState::Merged),
                "archived" | "closed" => Some(PatchState::Archived),
                "all" => None,
                other => {
                    return Err(VecoError::InvalidInput(format!(
                        "invalid patch state filter: {other}"
                    )));
                }
            };
            let patches = CobStore::list_patches(&rp.bare_disk_path(&cfg.repos_dir), filter)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&patches)?);
                return Ok(());
            }
            for p in patches {
                println!(
                    "!{:<4} {}  {:<8}  {} -> {}  {}",
                    p.number,
                    p.short_id,
                    format!("{:?}", p.state).to_ascii_lowercase(),
                    p.head_branch,
                    p.base_branch,
                    p.title
                );
            }
            Ok(())
        }
        PatchAction::New {
            repo,
            title,
            body,
            base,
            head,
            labels,
            draft,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let base_branch = base.unwrap_or_else(|| rec.default_branch.clone());
            let patch = CobStore::create_patch(
                &rp.bare_disk_path(&cfg.repos_dir),
                &NewPatchRequest {
                    title,
                    description: body,
                    base_branch,
                    head_branch: head,
                    labels: split_csv(labels),
                    draft,
                    author,
                },
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "create".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!(
                    "created patch !{} ({}) {}",
                    patch.number, patch.short_id, patch.title
                );
            }
            Ok(())
        }
        PatchAction::View { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let patch = CobStore::get_patch(&rp.bare_disk_path(&cfg.repos_dir), &id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
                return Ok(());
            }
            println!("!{} {} ({})", patch.number, patch.title, patch.id);
            println!("state:     {:?}", patch.state);
            println!("branches:  {} -> {}", patch.head_branch, patch.base_branch);
            println!("approvals: {}", patch.approval_count());
            if !patch.description.is_empty() {
                println!("\n{}\n", patch.description);
            }
            for r in &patch.reviews {
                println!("review {:?} by {}: {}", r.verdict, r.reviewer, r.summary);
            }
            for c in &patch.comments {
                println!("comment by {}: {}", c.author, c.body);
            }
            Ok(())
        }
        PatchAction::Diff { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let diff = CobStore::diff_patch(&rp.bare_disk_path(&cfg.repos_dir), &id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
                return Ok(());
            }
            for f in diff.files {
                print!("{}", f.patch);
            }
            Ok(())
        }
        PatchAction::Mergeable { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let rep = CobStore::check_mergeable(&rp.bare_disk_path(&cfg.repos_dir), &id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
                return Ok(());
            }
            println!("mergeable: {}", rep.mergeable);
            for c in rep.conflicts {
                println!("conflict:  {c}");
            }
            Ok(())
        }
        PatchAction::Update {
            repo,
            id,
            head,
            description,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let preview = CobStore::get_patch(&bare, &id)?;
            let head_ref = head.unwrap_or(preview.head_branch);
            let patch = CobStore::add_patch_revision(&bare, &id, &head_ref, &description, &author)?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "synchronize".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!(
                    "updated patch !{} (revisions={})",
                    patch.number,
                    patch.revisions.len()
                );
            }
            Ok(())
        }
        PatchAction::Comment {
            repo,
            id,
            body,
            file,
            line,
            side,
            commit,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let location = match (file, line) {
                (Some(file_path), Some(line)) => Some(crate::radicle::CommentLocation {
                    file_path,
                    line,
                    end_line: None,
                    side,
                    commit_oid: commit,
                    suggestion: None,
                }),
                _ => None,
            };
            let patch = CobStore::comment_patch_inline(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                &body,
                None,
                location,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "comment".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!("commented on patch !{}", patch.number);
            }
            Ok(())
        }
        PatchAction::Review {
            repo,
            id,
            verdict,
            summary,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let v = ReviewVerdict::parse(&verdict)?;
            let patch = CobStore::review_patch(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                v,
                &summary,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "review".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!(
                    "reviewed patch !{} ({:?}, approvals={})",
                    patch.number,
                    v,
                    patch.approval_count()
                );
            }
            Ok(())
        }
        PatchAction::Merge {
            repo,
            id,
            strategy,
            delete_branch,
        } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let strat = MergeStrategy::parse(&strategy)?;
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            let patch_preview = CobStore::get_patch(&bare, &id)?;

            // Evaluate policy requirements for `patch:merge` on the target branch.
            let policy = Policy::load_or_default(&cfg.policy_path())?;
            let engine = AclEngine::new(policy, store.clone());
            let is_admin = store.get_user(actor)?.is_some_and(|u| u.is_admin);
            let dec = engine.evaluate(&AuthzRequest {
                principal: Principal::User {
                    username: actor.to_ascii_lowercase(),
                    is_admin,
                    token_scopes: None,
                    repo_grants: None,
                },
                action: "patch:merge".into(),
                path: rp.clone(),
                ref_name: Some(format!("refs/heads/{}", patch_preview.base_branch)),
                repo: Some(rec.clone()),
            })?;

            let (merged, res) = CobStore::merge_patch_with_options(
                &bare,
                &id,
                strat,
                &author,
                dec.requirements,
                rec.ci_statuses.clone(),
                delete_branch,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: merged.id.clone(),
                action: "merge".into(),
                actor: actor.to_string(),
            });
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "patch": merged,
                        "merge": res,
                    }))?
                );
            } else {
                println!(
                    "merged patch !{} into {} ({:?}, commit {})",
                    merged.number,
                    merged.base_branch,
                    res.strategy,
                    &res.commit_oid[..7]
                );
            }
            Ok(())
        }
        PatchAction::Close { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let patch = CobStore::set_patch_state(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                PatchState::Archived,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "close".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!("closed patch !{}", patch.number);
            }
            Ok(())
        }
        PatchAction::Reopen { repo, id } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = check_not_archived(store, &rp)?;
            let patch = CobStore::set_patch_state(
                &rp.bare_disk_path(&cfg.repos_dir),
                &id,
                PatchState::Open,
                &author,
            )?;
            bus.publish(VecoEvent::CobChanged {
                repo_uuid: rec.uuid,
                kind: "patch".into(),
                object_id: patch.id.clone(),
                action: "reopen".into(),
                actor: actor.to_string(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&patch)?);
            } else {
                println!("reopened patch !{}", patch.number);
            }
            Ok(())
        }
    }
}

/// Executes `veco rad ...`.
pub fn handle_rad(cmd: RadCmd, cfg: &VecoConfig, store: &StateStore, json: bool) -> Result<()> {
    let rad = RadicleEngine::new(cfg.clone(), store.clone());
    match cmd.action {
        RadAction::Status { repo } => {
            let rp = repo.as_deref().map(RepoPath::parse).transpose()?;
            let status = rad.status(rp.as_ref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&status)?);
                return Ok(());
            }
            println!("nid:         {}", status.nid);
            println!("node_online: {}", status.node_online);
            println!("rad_home:    {}", status.rad_home.display());
            if let Some(r) = status.repo {
                println!("repo:        {}", r.path);
                println!("rid:         {}", r.rid.unwrap_or_else(|| "-".into()));
                println!("published:   {}", r.published);
                println!("issues/pats: {}/{}", r.issue_count, r.patch_count);
            }
            Ok(())
        }
        RadAction::Publish { repo } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = rad.publish(&rp)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!(
                    "published {} ({})",
                    rec.path,
                    rec.rid.as_deref().unwrap_or("-")
                );
            }
            Ok(())
        }
        RadAction::Unpublish { repo } => {
            let rp = RepoPath::parse(&repo)?;
            let rec = rad.unpublish(&rp)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rec)?);
            } else {
                println!("unpublished {}", rec.path);
            }
            Ok(())
        }
        RadAction::Sync { repo } => {
            let rp = RepoPath::parse(&repo)?;
            let report = rad.sync(&rp)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "synced {} ({}) pushed={} announced={}",
                    report.repo_path,
                    report.rid,
                    report.pushed_to_storage,
                    report.announced_to_node
                );
            }
            Ok(())
        }
        RadAction::Seeds => {
            let seeds = &cfg.radicle.default_seeds;
            if json {
                println!("{}", serde_json::to_string_pretty(seeds)?);
                return Ok(());
            }
            for s in seeds {
                println!("{s}");
            }
            Ok(())
        }
        RadAction::Delegates { repo, add, remove } => {
            let rp = RepoPath::parse(&repo)?;
            let delegates = rad.update_delegates(&rp, add.as_deref(), remove.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&delegates)?);
                return Ok(());
            }
            for d in delegates {
                println!("{d}");
            }
            Ok(())
        }
        RadAction::Nid => {
            let nid = rad.nid()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({ "nid": nid }))?
                );
            } else {
                println!("{nid}");
            }
            Ok(())
        }
    }
}
