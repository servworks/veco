//! Developer experience utilities: command palette search, commit-pinned permalinks, copy-ready commands, multi-repo compare, and bulk actions.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::acl::{AclEngine, AuthzRequest, Policy};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::events::EventBus;
use crate::git::read::{BlobContent, list_tags, open_gix, read_blob, resolve_commit_oid};
use crate::path::RepoPath;
use crate::radicle::{CobStore, IssueState, PatchState};
use crate::store::StateStore;
use crate::workspace::activity::WorkspaceEngine;
use crate::workspace::personal::{PersonalStateStore, PinnedItem, UserWorkspaceState, WatchPreset};
use crate::workspace::snippets::SnippetStore;

/// Single ranked search result for the global command palette.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaletteEntry {
    /// Entry category (`pinned_repo`, `recent_repo`, `repo`, `folder`, `template`, `patch`, `issue`, `snippet`).
    pub kind: String,
    /// Stable entry identifier.
    pub id: String,
    /// Primary display label.
    pub label: String,
    /// Secondary descriptive text.
    #[serde(default)]
    pub description: String,
    /// Canonical navigation or repository path.
    pub path: String,
    /// Associated stable repository UUID, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_uuid: Option<Uuid>,
    /// Relevance score (higher ranks earlier).
    pub score: u32,
}

/// Builds a ranked, live ACL-filtered command palette index matching `query`.
pub fn build_palette_index(
    cfg: &VecoConfig,
    store: &StateStore,
    principal: &Principal,
    query: &str,
    limit: usize,
) -> Result<Vec<PaletteEntry>> {
    let visible = WorkspaceEngine::visible_repos_map(cfg, store, principal)?;
    let personal = match principal.username() {
        Some(u) => PersonalStateStore::load(store, u)?,
        None => UserWorkspaceState::default(),
    };

    let pinned_repos: HashSet<Uuid> = personal
        .pins
        .iter()
        .filter_map(|p| match p {
            PinnedItem::Repo { repo_uuid, .. } => Some(*repo_uuid),
            PinnedItem::Folder { .. } => None,
        })
        .collect();
    let recent_repos: HashSet<Uuid> = personal.recent_work.iter().map(|r| r.repo_uuid).collect();

    let mut candidates = Vec::new();
    let mut folders = BTreeSet::new();

    for repo in visible.values() {
        let is_pinned = pinned_repos.contains(&repo.uuid);
        let is_recent = recent_repos.contains(&repo.uuid);
        let (kind, base_score) = if is_pinned {
            ("pinned_repo", 120u32)
        } else if is_recent {
            ("recent_repo", 100u32)
        } else {
            ("repo", 80u32)
        };
        candidates.push((
            PaletteEntry {
                kind: kind.to_string(),
                id: repo.uuid.to_string(),
                label: repo.path.clone(),
                description: repo.description.clone(),
                path: repo.path.clone(),
                repo_uuid: Some(repo.uuid),
                score: 0,
            },
            base_score,
        ));

        if repo.is_template {
            candidates.push((
                PaletteEntry {
                    kind: "template".to_string(),
                    id: format!("template:{}", repo.uuid),
                    label: repo.path.clone(),
                    description: if repo.description.is_empty() {
                        "Template repository".to_string()
                    } else {
                        repo.description.clone()
                    },
                    path: repo.path.clone(),
                    repo_uuid: Some(repo.uuid),
                    score: 0,
                },
                75,
            ));
        }

        if let Ok(rp) = RepoPath::parse(&repo.path) {
            if let Some(ns) = rp.parent_namespace() {
                let segs = ns.segments();
                for depth in 2..=segs.len() {
                    let folder_path = segs[..depth]
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join("/");
                    folders.insert(folder_path);
                }
            }

            let bare = rp.bare_disk_path(&cfg.repos_dir);
            if bare.exists() {
                if let Ok(patches) = CobStore::list_patches(&bare, None) {
                    for patch in patches {
                        if !matches!(patch.state, PatchState::Open | PatchState::Draft) {
                            continue;
                        }
                        candidates.push((
                            PaletteEntry {
                                kind: "patch".to_string(),
                                id: patch.id.clone(),
                                label: format!("!{} {}", patch.number, patch.title),
                                description: format!("{} ({})", repo.path, patch.head_branch),
                                path: format!("{}/patches/{}", repo.path, patch.number),
                                repo_uuid: Some(repo.uuid),
                                score: 0,
                            },
                            70,
                        ));
                    }
                }
                if let Ok(issues) = CobStore::list_issues(&bare, Some(IssueState::Open)) {
                    for issue in issues {
                        candidates.push((
                            PaletteEntry {
                                kind: "issue".to_string(),
                                id: issue.id.clone(),
                                label: format!("#{} {}", issue.number, issue.title),
                                description: repo.path.clone(),
                                path: format!("{}/issues/{}", repo.path, issue.number),
                                repo_uuid: Some(repo.uuid),
                                score: 0,
                            },
                            65,
                        ));
                    }
                }
            }
        }
    }

    for folder in folders {
        candidates.push((
            PaletteEntry {
                kind: "folder".to_string(),
                id: format!("folder:{folder}"),
                label: folder.clone(),
                description: "Nested folder".to_string(),
                path: folder,
                repo_uuid: None,
                score: 0,
            },
            72,
        ));
    }

    for snippet in SnippetStore::list_visible(store, principal, None)? {
        candidates.push((
            PaletteEntry {
                kind: "snippet".to_string(),
                id: snippet.id.to_string(),
                label: snippet.title,
                description: snippet.description,
                path: format!("snippets/{}", snippet.id),
                repo_uuid: None,
                score: 0,
            },
            60,
        ));
    }

    let q_trimmed = query.trim().to_ascii_lowercase();
    let mut ranked = Vec::new();
    for (mut entry, base_score) in candidates {
        if q_trimmed.is_empty() {
            entry.score = base_score;
            ranked.push(entry);
        } else if let Some(match_score) = score_palette_entry(&entry, &q_trimmed) {
            entry.score = base_score + match_score;
            ranked.push(entry);
        }
    }

    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.label.cmp(&b.label))
            .then_with(|| a.id.cmp(&b.id))
    });
    let cap = if limit == 0 { 50 } else { limit };
    ranked.truncate(cap);
    Ok(ranked)
}

fn score_palette_entry(entry: &PaletteEntry, query_lower: &str) -> Option<u32> {
    let label = entry.label.to_ascii_lowercase();
    let path = entry.path.to_ascii_lowercase();
    let desc = entry.description.to_ascii_lowercase();
    let kind = entry.kind.to_ascii_lowercase();

    if label == query_lower || path == query_lower {
        return Some(1000);
    }
    if label.starts_with(query_lower) || path.starts_with(query_lower) {
        return Some(500);
    }
    if label.contains(query_lower) || path.contains(query_lower) {
        return Some(250);
    }
    if desc.contains(query_lower) || kind.contains(query_lower) {
        return Some(100);
    }

    let tokens: Vec<&str> = query_lower.split_whitespace().collect();
    if tokens.len() > 1
        && tokens
            .iter()
            .all(|t| label.contains(t) || path.contains(t) || desc.contains(t) || kind.contains(t))
    {
        return Some(150);
    }
    None
}

/// Immutable commit-pinned permalink referencing a stable `repo_uuid`, 40-hex commit OID, and file/line range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPermalink {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Current canonical repository path.
    pub repo_path: String,
    /// Immutable 40-hex commit OID.
    pub commit_oid: String,
    /// Original branch, tag, or revision supplied when generating the permalink.
    pub original_ref: String,
    /// Normalized repository-relative file path.
    pub file_path: String,
    /// Optional 1-based start line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_line: Option<u32>,
    /// Optional 1-based inclusive end line number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line: Option<u32>,
    /// Canonical immutable permalink URL (`https://{domain}/r/{repo_uuid}/blob/{commit_oid}/{file_path}#L...`).
    pub url: String,
}

/// Resolved blob target returned when opening an immutable permalink by `repo_uuid` and `commit_oid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedPermalink {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Live canonical repository path (tracks renames and moves).
    pub repo_path: String,
    /// Pinned 40-hex commit OID.
    pub commit_oid: String,
    /// File blob content at `commit_oid`.
    pub blob: BlobContent,
}

/// Pins `rev` to an immutable 40-hex commit OID and generates a canonical permalink URL.
#[allow(clippy::too_many_arguments)]
pub fn resolve_permalink(
    cfg: &VecoConfig,
    store: &StateStore,
    principal: &Principal,
    repo_path: &RepoPath,
    rev: Option<&str>,
    file_path: &str,
    start_line: Option<u32>,
    end_line: Option<u32>,
) -> Result<ResolvedPermalink> {
    let parent = repo_path.parent_repo();
    let repo = store
        .get_repo_by_path(&parent)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
    enforce_repo_action(cfg, store, principal, &parent, &repo, "repo:read")?;

    if start_line == Some(0) || end_line == Some(0) {
        return Err(VecoError::InvalidInput(
            "permalink line numbers are 1-based".into(),
        ));
    }
    if let (Some(s), Some(e)) = (start_line, end_line)
        && e < s
    {
        return Err(VecoError::InvalidInput(
            "end_line must be greater than or equal to start_line".into(),
        ));
    }

    let clean_file = file_path.trim().trim_matches('/').to_string();
    if clean_file.is_empty() {
        return Err(VecoError::InvalidInput(
            "file_path must not be empty".into(),
        ));
    }

    let original_ref = rev
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&repo.default_branch)
        .to_string();
    let bare = parent.bare_disk_path(&cfg.repos_dir);
    let gix_repo = open_gix(&bare)?;
    let commit_oid = resolve_commit_oid(&gix_repo, Some(&original_ref))?
        .ok_or_else(|| VecoError::NotFound(format!("revision not found: {original_ref}")))?
        .to_string();

    // Verify target file exists at the pinned commit OID.
    let _ = read_blob(&bare, Some(&commit_oid), &clean_file)?;

    let domain = cfg.domain.trim_end_matches('/');
    let mut url = format!(
        "https://{domain}/r/{}/blob/{commit_oid}/{clean_file}",
        repo.uuid
    );
    match (start_line, end_line) {
        (Some(s), Some(e)) if e > s => url.push_str(&format!("#L{s}-L{e}")),
        (Some(s), _) => url.push_str(&format!("#L{s}")),
        (None, _) => {}
    }

    Ok(ResolvedPermalink {
        repo_uuid: repo.uuid,
        repo_path: repo.path,
        commit_oid,
        original_ref,
        file_path: clean_file,
        start_line,
        end_line,
        url,
    })
}

/// Resolves an immutable permalink by `repo_uuid` and `commit_oid`, surviving branch moves and repository renames.
pub fn open_permalink(
    cfg: &VecoConfig,
    store: &StateStore,
    principal: &Principal,
    repo_uuid: Uuid,
    commit_oid: &str,
    file_path: &str,
) -> Result<OpenedPermalink> {
    let repo = store
        .get_repo_by_uuid(repo_uuid)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {repo_uuid}")))?;
    let current_rp = RepoPath::parse(&repo.path)?;
    enforce_repo_action(cfg, store, principal, &current_rp, &repo, "repo:read")?;

    let bare = current_rp.bare_disk_path(&cfg.repos_dir);
    let gix_repo = open_gix(&bare)?;
    let pinned_oid = resolve_commit_oid(&gix_repo, Some(commit_oid))?
        .ok_or_else(|| VecoError::NotFound(format!("commit not found: {commit_oid}")))?
        .to_string();
    let blob = read_blob(&bare, Some(&pinned_oid), file_path)?;

    Ok(OpenedPermalink {
        repo_uuid,
        repo_path: repo.path,
        commit_oid: pinned_oid,
        blob,
    })
}

/// Copy-ready Git and Jujutsu command snippets for a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitCommandSet {
    /// SSH `git clone` command.
    pub ssh_clone: String,
    /// HTTPS `git clone` command.
    pub http_clone: String,
    /// Branch fetch and checkout command.
    pub checkout_branch: String,
    /// Patch ref fetch and checkout command.
    pub fetch_patch: String,
    /// Jujutsu `jj git clone` command.
    pub jj_git_clone: String,
    /// Jujutsu bookmark tracking command.
    pub jj_track_branch: String,
}

/// Generates copy-ready Git and Jujutsu CLI commands for `repo_path`.
pub fn copy_ready_git_commands(
    cfg: &VecoConfig,
    repo_path: &str,
    branch: Option<&str>,
    patch_number: Option<u64>,
) -> GitCommandSet {
    let clean = repo_path
        .trim()
        .trim_start_matches('/')
        .trim_end_matches(".git");
    let domain = cfg.domain.trim_end_matches('/');
    let ssh_user = if cfg.server.ssh_user.trim().is_empty() {
        "veco"
    } else {
        cfg.server.ssh_user.trim()
    };
    let ssh_port = cfg
        .server
        .ssh_addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(22);

    let ssh_url = if ssh_port == 22 {
        format!("ssh://{ssh_user}@{domain}/{clean}.git")
    } else {
        format!("ssh://{ssh_user}@{domain}:{ssh_port}/{clean}.git")
    };
    let http_url = format!("https://{domain}/{clean}.git");
    let branch_name = branch
        .map(str::trim)
        .filter(|b| !b.is_empty())
        .unwrap_or(&cfg.default_branch);
    let pnum = patch_number.unwrap_or(1);

    GitCommandSet {
        ssh_clone: format!("git clone {ssh_url}"),
        http_clone: format!("git clone {http_url}"),
        checkout_branch: format!("git fetch origin {branch_name} && git checkout {branch_name}"),
        fetch_patch: format!(
            "git fetch origin refs/pull/{pnum}/head:patch-{pnum} && git checkout patch-{pnum}"
        ),
        jj_git_clone: format!("jj git clone {ssh_url}"),
        jj_track_branch: format!("jj bookmark track {branch_name}@origin"),
    }
}

/// Comparison summary row for a single repository in `compare_multi_repos`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoCompareRow {
    /// Stable repository UUID.
    pub repo_uuid: Uuid,
    /// Canonical repository path.
    pub repo_path: String,
    /// Configured default branch name.
    pub default_branch: String,
    /// Default branch HEAD commit OID, if repository is non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_oid: Option<String>,
    /// Total number of Git tags.
    pub tag_count: usize,
    /// Number of open issues.
    pub open_issues: usize,
    /// Number of open or draft patches.
    pub open_patches: usize,
    /// Latest recorded CI status state, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_ci_state: Option<String>,
    /// Whether the repository is private.
    pub private: bool,
    /// Whether the repository is archived.
    pub archived: bool,
    /// Whether the repository is marked as a template.
    pub is_template: bool,
}

/// Compares key metadata, Git refs, COBs, and CI state across multiple ACL-checked repositories.
pub fn compare_multi_repos(
    cfg: &VecoConfig,
    store: &StateStore,
    principal: &Principal,
    repo_paths: &[String],
) -> Result<Vec<RepoCompareRow>> {
    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let acl = AclEngine::new(policy, store.clone());
    let mut rows = Vec::with_capacity(repo_paths.len());

    for raw in repo_paths {
        let rp = RepoPath::parse(raw)?.parent_repo();
        let repo = store
            .get_repo_by_path(&rp)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
        let decision = acl.evaluate(&AuthzRequest {
            principal: principal.clone(),
            action: "repo:read".to_string(),
            path: rp.clone(),
            ref_name: None,
            repo: Some(repo.clone()),
        })?;
        if !decision.allowed {
            return Err(VecoError::Forbidden(format!(
                "access denied for repository: {}",
                repo.path
            )));
        }

        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let head_oid = if bare.exists() {
            open_gix(&bare)
                .ok()
                .and_then(|gix_repo| {
                    resolve_commit_oid(&gix_repo, Some(&repo.default_branch))
                        .ok()
                        .flatten()
                })
                .map(|oid| oid.to_string())
        } else {
            None
        };
        let tag_count = if bare.exists() {
            list_tags(&bare).map(|t| t.len()).unwrap_or(0)
        } else {
            0
        };
        let open_issues = if bare.exists() {
            CobStore::list_issues(&bare, Some(IssueState::Open))
                .map(|v| v.len())
                .unwrap_or(0)
        } else {
            0
        };
        let open_patches = if bare.exists() {
            CobStore::list_patches(&bare, None)
                .map(|v| {
                    v.into_iter()
                        .filter(|p| matches!(p.state, PatchState::Open | PatchState::Draft))
                        .count()
                })
                .unwrap_or(0)
        } else {
            0
        };

        let latest_ci_state = head_oid
            .as_deref()
            .and_then(|head| {
                repo.ci_statuses
                    .iter()
                    .filter(|c| c.commit == head)
                    .max_by_key(|c| c.updated_at)
                    .map(|c| c.state.clone())
            })
            .or_else(|| {
                repo.ci_statuses
                    .iter()
                    .max_by_key(|c| c.updated_at)
                    .map(|c| c.state.clone())
            });

        rows.push(RepoCompareRow {
            repo_uuid: repo.uuid,
            repo_path: repo.path,
            default_branch: repo.default_branch,
            head_oid,
            tag_count,
            open_issues,
            open_patches,
            latest_ci_state,
            private: repo.private,
            archived: repo.archived,
            is_template: repo.is_template,
        });
    }

    Ok(rows)
}

/// Bulk operation applicable across a list of target repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BulkActionKind {
    /// Archive target repositories (read-only lock).
    Archive,
    /// Unarchive target repositories.
    Unarchive,
    /// Add a topic tag to target repositories.
    AddTopic {
        /// Topic string to add.
        topic: String,
    },
    /// Remove a topic tag from target repositories.
    RemoveTopic {
        /// Topic string to remove.
        topic: String,
    },
    /// Set the caller's watch notification preset on target repositories.
    SetWatch {
        /// Desired watch notification preset.
        preset: WatchPreset,
    },
    /// Mark or unmark target repositories as templates.
    SetTemplate {
        /// Whether template mode should be enabled.
        enabled: bool,
    },
}

/// Per-repository authorization and application outcome for a bulk action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkRepoResult {
    /// Target repository path.
    pub repo_path: String,
    /// Whether `principal` is authorized to execute the action on this repository.
    pub allowed: bool,
    /// Whether the mutation was applied (`false` on dry run or when denied/missing).
    pub applied: bool,
    /// Human-readable status or denial explanation.
    pub reason: String,
}

/// Aggregate result report of a bulk repository action or dry-run preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkActionReport {
    /// Whether this invocation ran as a non-mutating dry-run preview.
    pub dry_run: bool,
    /// Ordered per-repository results.
    pub results: Vec<BulkRepoResult>,
}

/// Evaluates exact per-repository ACLs and previews (`dry_run = true`) or applies a bulk action.
pub fn execute_bulk_action(
    cfg: &VecoConfig,
    store: &StateStore,
    _bus: &EventBus,
    principal: &Principal,
    repos: &[String],
    action: &BulkActionKind,
    dry_run: bool,
) -> Result<BulkActionReport> {
    let required_acl_action = match action {
        BulkActionKind::Archive
        | BulkActionKind::Unarchive
        | BulkActionKind::AddTopic { .. }
        | BulkActionKind::RemoveTopic { .. }
        | BulkActionKind::SetTemplate { .. } => "repo:admin",
        BulkActionKind::SetWatch { .. } => "repo:read",
    };

    let normalized_topic = match action {
        BulkActionKind::AddTopic { topic } | BulkActionKind::RemoveTopic { topic } => {
            let trimmed = topic.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                return Err(VecoError::InvalidInput("topic must not be empty".into()));
            }
            Some(trimmed)
        }
        _ => None,
    };

    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let acl = AclEngine::new(policy, store.clone());
    let mut results = Vec::with_capacity(repos.len());

    for raw in repos {
        let rp = match RepoPath::parse(raw) {
            Ok(p) => p.parent_repo(),
            Err(err) => {
                results.push(BulkRepoResult {
                    repo_path: raw.clone(),
                    allowed: false,
                    applied: false,
                    reason: format!("invalid repository path: {err}"),
                });
                continue;
            }
        };

        let Some(rec) = store.get_repo_by_path(&rp)? else {
            results.push(BulkRepoResult {
                repo_path: rp.canonical(),
                allowed: false,
                applied: false,
                reason: "repository not found".to_string(),
            });
            continue;
        };

        if matches!(action, BulkActionKind::SetWatch { .. }) && principal.username().is_none() {
            results.push(BulkRepoResult {
                repo_path: rec.path,
                allowed: false,
                applied: false,
                reason: "authentication required to watch repositories".to_string(),
            });
            continue;
        }

        let decision = acl.evaluate(&AuthzRequest {
            principal: principal.clone(),
            action: required_acl_action.to_string(),
            path: rp,
            ref_name: None,
            repo: Some(rec.clone()),
        })?;

        if !decision.allowed {
            results.push(BulkRepoResult {
                repo_path: rec.path,
                allowed: false,
                applied: false,
                reason: format!("denied by ACL ({:?})", decision.reason),
            });
            continue;
        }

        if dry_run {
            results.push(BulkRepoResult {
                repo_path: rec.path,
                allowed: true,
                applied: false,
                reason: "dry-run: authorized".to_string(),
            });
            continue;
        }

        match action {
            BulkActionKind::Archive => {
                store.update_repo(rec.uuid, |r| {
                    r.archived = true;
                    Ok(())
                })?;
            }
            BulkActionKind::Unarchive => {
                store.update_repo(rec.uuid, |r| {
                    r.archived = false;
                    Ok(())
                })?;
            }
            BulkActionKind::AddTopic { .. } => {
                if let Some(ref topic) = normalized_topic {
                    store.update_repo(rec.uuid, |r| {
                        if !r.topics.iter().any(|t| t.eq_ignore_ascii_case(topic)) {
                            r.topics.push(topic.clone());
                            r.topics.sort();
                        }
                        Ok(())
                    })?;
                }
            }
            BulkActionKind::RemoveTopic { .. } => {
                if let Some(ref topic) = normalized_topic {
                    store.update_repo(rec.uuid, |r| {
                        r.topics.retain(|t| !t.eq_ignore_ascii_case(topic));
                        Ok(())
                    })?;
                }
            }
            BulkActionKind::SetWatch { preset } => {
                if let Some(username) = principal.username() {
                    WorkspaceEngine::set_watch_preset(store, username, rec.uuid, preset.clone())?;
                }
            }
            BulkActionKind::SetTemplate { enabled } => {
                store.update_repo(rec.uuid, |r| {
                    r.is_template = *enabled;
                    Ok(())
                })?;
            }
        }

        results.push(BulkRepoResult {
            repo_path: rec.path,
            allowed: true,
            applied: true,
            reason: "applied".to_string(),
        });
    }

    Ok(BulkActionReport { dry_run, results })
}

fn enforce_repo_action(
    cfg: &VecoConfig,
    store: &StateStore,
    principal: &Principal,
    repo_path: &RepoPath,
    repo: &crate::store::RepoRecord,
    action: &str,
) -> Result<()> {
    let policy = Policy::load_or_default(&cfg.policy_path())?;
    let acl = AclEngine::new(policy, store.clone());
    let decision = acl.evaluate(&AuthzRequest {
        principal: principal.clone(),
        action: action.to_string(),
        path: repo_path.clone(),
        ref_name: None,
        repo: Some(repo.clone()),
    })?;
    if !decision.allowed {
        return Err(VecoError::Forbidden(format!(
            "permission '{action}' denied on '{}'",
            repo.path
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::RepoManager;
    use crate::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};
    use tempfile::tempdir;

    fn user(name: &str, is_admin: bool) -> Principal {
        Principal::User {
            username: name.to_string(),
            is_admin,
            token_scopes: None,
            repo_grants: None,
        }
    }

    #[test]
    fn permalink_survives_branch_advance_and_repo_move() {
        let tmp = tempdir().unwrap();
        let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        cfg.domain = "git.example.com".into();
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();

        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let src = RepoPath::parse("alice/tools/demo").unwrap();
        let repo = mgr.create_repo(&src, Some(false), None, None).unwrap();
        let bare = src.bare_disk_path(&cfg.repos_dir);
        let author = CommitAuthor {
            name: "alice".into(),
            email: "alice@example.com".into(),
        };

        let first = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/lib.rs".into(),
                content: b"pub fn v1() {}\n".to_vec(),
                message: "v1".into(),
                author: author.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let alice = user("alice", true);
        let perm = resolve_permalink(
            &cfg,
            &store,
            &alice,
            &src,
            Some("main"),
            "src/lib.rs",
            Some(1),
            Some(1),
        )
        .unwrap();
        assert_eq!(perm.commit_oid, first.commit_oid);
        assert_eq!(
            perm.url,
            format!(
                "https://git.example.com/r/{}/blob/{}/src/lib.rs#L1",
                repo.uuid, first.commit_oid
            )
        );

        // Advance main and move the repo to a different nested path.
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/lib.rs".into(),
                content: b"pub fn v2() {}\n".to_vec(),
                message: "v2".into(),
                author,
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        let dst = RepoPath::parse("alice/archived/renamed").unwrap();
        mgr.move_repo(&src, &dst).unwrap();

        let opened = open_permalink(
            &cfg,
            &store,
            &alice,
            repo.uuid,
            &perm.commit_oid,
            "src/lib.rs",
        )
        .unwrap();
        assert_eq!(opened.repo_path, "alice/archived/renamed");
        assert_eq!(opened.blob.text.as_deref(), Some("pub fn v1() {}\n"));
    }

    #[test]
    fn bulk_action_respects_per_repo_acl_and_dry_run() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("alice", None, None, false, false)
            .unwrap();
        store.create_user("bob", None, None, false, false).unwrap();

        let bus = EventBus::default();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
        let r_alice = RepoPath::parse("alice/app").unwrap();
        let r_bob = RepoPath::parse("bob/app").unwrap();
        mgr.create_repo(&r_alice, Some(false), None, None).unwrap();
        mgr.create_repo(&r_bob, Some(false), None, None).unwrap();

        let alice = user("alice", false);
        let targets = vec!["alice/app".to_string(), "bob/app".to_string()];

        let preview = execute_bulk_action(
            &cfg,
            &store,
            &bus,
            &alice,
            &targets,
            &BulkActionKind::Archive,
            true,
        )
        .unwrap();
        assert!(preview.dry_run);
        assert!(preview.results[0].allowed && !preview.results[0].applied);
        assert!(!preview.results[1].allowed && !preview.results[1].applied);
        assert!(!store.get_repo_by_path(&r_alice).unwrap().unwrap().archived);

        let applied = execute_bulk_action(
            &cfg,
            &store,
            &bus,
            &alice,
            &targets,
            &BulkActionKind::Archive,
            false,
        )
        .unwrap();
        assert!(applied.results[0].applied);
        assert!(!applied.results[1].applied);
        assert!(store.get_repo_by_path(&r_alice).unwrap().unwrap().archived);
        assert!(!store.get_repo_by_path(&r_bob).unwrap().unwrap().archived);
    }
}
