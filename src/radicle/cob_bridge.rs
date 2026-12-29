//! Bidirectional signed Heartwood COB bridge between local Veco COBs and `RAD_HOME/storage/<rid>`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use radicle::cob::issue::{Cache as IssueCache, CloseReason, Issues, State as HeartwoodIssueState};
use radicle::cob::patch::{Cache as PatchCache, Lifecycle, MergeTarget, Verdict};
use radicle::cob::store::access::ReadOnly;
use radicle::cob::{Label, ObjectId, Title};
use radicle::crypto::SigningKey;
use radicle::git::Oid;
use radicle::identity::Did;
use radicle::storage::ReadRepository as _;
use radicle::storage::git::Repository as RadRepository;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VecoError};
use crate::git::write::CommitAuthor;
use crate::radicle::cob::{CobStore, IssueState, PatchState, ReviewVerdict};
use crate::store::FileLock;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct CobBridgeMap {
    #[serde(default)]
    issues: BTreeMap<String, MappedIssue>,
    #[serde(default)]
    patches: BTreeMap<String, MappedPatch>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct MappedIssue {
    cob_id: String,
    title: String,
    state: String,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default)]
    synced_comments: BTreeSet<String>,
    #[serde(default)]
    pulled_comments: BTreeSet<String>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct MappedPatch {
    cob_id: String,
    title: String,
    state: String,
    #[serde(default)]
    labels: Vec<String>,
    #[serde(default)]
    synced_revisions: BTreeMap<String, String>,
    #[serde(default)]
    synced_reviews: BTreeSet<String>,
    #[serde(default)]
    synced_comments: BTreeSet<String>,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    jj_trailer_sig: Option<String>,
}

/// Summary of signed Heartwood COB synchronization for a single repository.
#[derive(Debug, Default, Clone)]
pub struct CobBridgeReport {
    /// Local issues created or updated in Heartwood storage.
    pub issues_pushed: usize,
    /// Local patches created or updated in Heartwood storage.
    pub patches_pushed: usize,
    /// Remote peer issues or comments imported into the local Veco bare repository.
    pub issues_pulled: usize,
}

fn map_file_path(rad_home: &Path, rid_canonical: &str) -> PathBuf {
    rad_home
        .join("cobs")
        .join(format!("veco-bridge-{rid_canonical}.json"))
}

fn lock_file_path(rad_home: &Path, rid_canonical: &str) -> PathBuf {
    rad_home
        .join("cobs")
        .join(format!(".veco-bridge-{rid_canonical}.lock"))
}

/// Removes the persisted bridge map for a repository under its exclusive bridge lock.
pub fn remove_bridge_map(rad_home: &Path, rid_canonical: &str) {
    let lock_path = lock_file_path(rad_home, rid_canonical);
    let _guard = if lock_path.parent().is_some_and(Path::exists) {
        FileLock::exclusive(&lock_path).ok()
    } else {
        None
    };
    let _ = fs::remove_file(map_file_path(rad_home, rid_canonical));
}

fn load_map(path: &Path) -> Result<CobBridgeMap> {
    match fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(&raw).map_err(|e| {
            VecoError::Radicle(format!("corrupt cob bridge map '{}': {e}", path.display()))
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(CobBridgeMap::default()),
        Err(e) => Err(e.into()),
    }
}

fn save_map(path: &Path, map: &CobBridgeMap) -> Result<()> {
    use std::io::Write as _;
    let parent = path
        .parent()
        .ok_or_else(|| VecoError::Internal("invalid cob bridge map path".into()))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".veco-bridge-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let data = serde_json::to_vec_pretty(map)?;
    let mut f = fs::File::create(&tmp)?;
    f.write_all(&data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

fn to_title(raw: &str, fallback: &str) -> Result<Title> {
    let trimmed = raw.trim();
    let candidate = if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    };
    Title::new(candidate)
        .or_else(|_| Title::new(candidate.lines().next().unwrap_or(fallback)))
        .or_else(|_| Title::new(fallback))
        .map_err(|e| VecoError::Radicle(format!("invalid COB title: {e}")))
}

fn to_labels(raw: &[String]) -> Vec<Label> {
    raw.iter()
        .filter_map(|l| Label::new(l.trim()).ok())
        .collect()
}

fn ensure_commit_in_storage(bare_dir: &Path, stored: &RadRepository, oid_hex: &str) -> Option<Oid> {
    let oid = Oid::from_str(oid_hex.trim()).ok()?;
    if stored.commit(oid).is_ok() {
        return Some(oid);
    }
    // Transfer missing commit objects (e.g. merged/deleted patch branches) from bare_dir into storage.
    let status = Command::new("git")
        .env("LC_ALL", "C")
        .arg("--git-dir")
        .arg(stored.path())
        .args([
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--upload-pack=git -c uploadpack.allowAnySHA1InWant=true upload-pack",
        ])
        .arg(bare_dir)
        .arg(oid_hex.trim())
        .status()
        .ok()?;
    if status.success() && stored.commit(oid).is_ok() {
        Some(oid)
    } else {
        None
    }
}

/// Pushes local Veco issues and patches as signed Heartwood COBs into `RAD_HOME/storage/<rid>`.
pub fn sync_to_heartwood(
    bare_dir: &Path,
    stored: &RadRepository,
    signer: &SigningKey,
    rad_home: &Path,
) -> Result<CobBridgeReport> {
    let rid_canon = stored.id.canonical();
    let lock_path = lock_file_path(rad_home, &rid_canon);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _lock = FileLock::exclusive(&lock_path)?;

    let map_path = map_file_path(rad_home, &rid_canon);
    let mut map = load_map(&map_path)?;
    let report = CobBridgeReport {
        issues_pushed: sync_issues_to_heartwood(bare_dir, stored, signer, &mut map)?,
        patches_pushed: sync_patches_to_heartwood(bare_dir, stored, signer, &mut map)?,
        ..Default::default()
    };

    save_map(&map_path, &map)?;
    Ok(report)
}

fn sync_issues_to_heartwood(
    bare_dir: &Path,
    stored: &RadRepository,
    signer: &SigningKey,
    map: &mut CobBridgeMap,
) -> Result<usize> {
    let local_issues = CobStore::list_issues(bare_dir, None).unwrap_or_default();
    let mut issues_store = match IssueCache::no_cache(stored, signer) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %err, "failed to open Heartwood issue COB store");
            return Ok(0);
        }
    };

    let mut pushed = 0usize;
    for issue in &local_issues {
        let state_str = match issue.state {
            IssueState::Open => "open",
            IssueState::Closed => "closed",
        };
        let labels = to_labels(&issue.labels);

        // Drop stale bridge entry if mapped COB no longer exists in storage.
        let mut existing_cob = None;
        if let Some(entry) = map.issues.get(&issue.id) {
            if let Ok(cid) = ObjectId::from_str(&entry.cob_id)
                && issues_store.get_mut(&cid).is_ok()
            {
                existing_cob = Some(cid);
            } else {
                map.issues.remove(&issue.id);
            }
        }

        if let Some(cob_id) = existing_cob {
            let Some(entry) = map.issues.get_mut(&issue.id) else {
                continue;
            };
            let Ok(mut hw) = issues_store.get_mut(&cob_id) else {
                continue;
            };
            let mut touched = false;
            if entry.title != issue.title
                && let Ok(t) = to_title(&issue.title, "Untitled issue")
            {
                match hw.edit(t) {
                    Ok(_) => {
                        entry.title = issue.title.clone();
                        touched = true;
                    }
                    Err(err) => tracing::warn!(error = %err, "failed to sync issue title"),
                }
            }
            if entry.labels != issue.labels {
                match hw.label(labels) {
                    Ok(_) => {
                        entry.labels = issue.labels.clone();
                        touched = true;
                    }
                    Err(err) => tracing::warn!(error = %err, "failed to sync issue labels"),
                }
            }
            if entry.state != state_str {
                let target_state = match issue.state {
                    IssueState::Open => HeartwoodIssueState::Open,
                    IssueState::Closed => HeartwoodIssueState::Closed {
                        reason: CloseReason::Solved,
                    },
                };
                match hw.lifecycle(target_state) {
                    Ok(_) => {
                        entry.state = state_str.to_string();
                        touched = true;
                    }
                    Err(err) => tracing::warn!(error = %err, "failed to sync issue state"),
                }
            }
            let root_comment_id = *hw.root().0;
            for c in &issue.comments {
                if !entry.synced_comments.contains(&c.id) && !entry.pulled_comments.contains(&c.id)
                {
                    let body = format!("@{}:\n\n{}", c.author, c.body);
                    match hw.comment(body, root_comment_id, []) {
                        Ok(hw_cid) => {
                            entry.synced_comments.insert(c.id.clone());
                            entry.pulled_comments.insert(hw_cid.to_string());
                            touched = true;
                        }
                        Err(err) => tracing::warn!(error = %err, "failed to sync issue comment"),
                    }
                }
            }
            if touched {
                pushed += 1;
            }
        } else {
            let desc = if issue.description.trim().is_empty() {
                format!("Opened by @{}", issue.author)
            } else {
                issue.description.clone()
            };
            let Ok(title) = to_title(&issue.title, "Untitled issue") else {
                continue;
            };
            match issues_store.create(title, desc, &labels, &[], []) {
                Ok(mut hw) => {
                    let cob_id = hw.id().to_string();
                    let root_comment_id = *hw.root().0;
                    let mut synced_comments = BTreeSet::new();
                    let mut pulled_comments = BTreeSet::new();
                    for c in &issue.comments {
                        let body = format!("@{}:\n\n{}", c.author, c.body);
                        if let Ok(hw_cid) = hw.comment(body, root_comment_id, []) {
                            synced_comments.insert(c.id.clone());
                            pulled_comments.insert(hw_cid.to_string());
                        }
                    }
                    let mut recorded_state = "open".to_string();
                    if issue.state == IssueState::Closed
                        && hw
                            .lifecycle(HeartwoodIssueState::Closed {
                                reason: CloseReason::Solved,
                            })
                            .is_ok()
                    {
                        recorded_state = "closed".to_string();
                    }
                    map.issues.insert(
                        issue.id.clone(),
                        MappedIssue {
                            cob_id,
                            title: issue.title.clone(),
                            state: recorded_state,
                            labels: issue.labels.clone(),
                            synced_comments,
                            pulled_comments,
                        },
                    );
                    pushed += 1;
                }
                Err(err) => tracing::warn!(error = %err, "failed to create Heartwood issue COB"),
            }
        }
    }
    Ok(pushed)
}

fn sync_patches_to_heartwood(
    bare_dir: &Path,
    stored: &RadRepository,
    signer: &SigningKey,
    map: &mut CobBridgeMap,
) -> Result<usize> {
    let local_patches = CobStore::list_patches(bare_dir, None).unwrap_or_default();
    let mut patches_store = match PatchCache::no_cache(stored, signer) {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %err, "failed to open Heartwood patch COB store");
            return Ok(0);
        }
    };

    let mut pushed = 0usize;
    for patch in &local_patches {
        let Some(first_rev) = patch.revisions.first() else {
            continue;
        };
        let state_str = match patch.state {
            PatchState::Open => "open",
            PatchState::Draft => "draft",
            PatchState::Merged => "merged",
            PatchState::Archived => "archived",
        };
        let labels = to_labels(&patch.labels);

        let mut existing_cob = None;
        if let Some(entry) = map.patches.get(&patch.id) {
            if let Ok(cid) = ObjectId::from_str(&entry.cob_id)
                && patches_store.get_mut(&cid).is_ok()
            {
                existing_cob = Some(cid);
            } else {
                map.patches.remove(&patch.id);
            }
        }

        if let Some(cob_id) = existing_cob {
            let Some(entry) = map.patches.get_mut(&patch.id) else {
                continue;
            };
            let Ok(mut hw) = patches_store.get_mut(&cob_id) else {
                continue;
            };
            let mut touched = false;

            if entry.title != patch.title
                && let Ok(t) = to_title(&patch.title, "Untitled patch")
            {
                match hw.edit(t, MergeTarget::Delegates) {
                    Ok(_) => {
                        entry.title = patch.title.clone();
                        touched = true;
                    }
                    Err(err) => tracing::warn!(error = %err, "failed to sync patch title"),
                }
            }
            if entry.labels != patch.labels {
                match hw.label(labels) {
                    Ok(_) => {
                        entry.labels = patch.labels.clone();
                        touched = true;
                    }
                    Err(err) => tracing::warn!(error = %err, "failed to sync patch labels"),
                }
            }
            let current_jj_sig = jj_metadata_trailer_line(
                patch.change_id.as_deref(),
                patch.stack_id.as_deref(),
                patch.stack_parent_change_id.as_deref(),
            );
            if current_jj_sig != entry.jj_trailer_sig {
                let root_rev_id = hw.root().0;
                let base_desc = if patch.description.trim().is_empty() {
                    format!("Proposed by @{}", patch.author)
                } else {
                    patch.description.clone()
                };
                let updated_desc = append_jj_metadata_trailer(
                    &base_desc,
                    patch.change_id.as_deref(),
                    patch.stack_id.as_deref(),
                    patch.stack_parent_change_id.as_deref(),
                );
                if hw.edit_revision(root_rev_id, updated_desc, []).is_ok() {
                    entry.jj_trailer_sig = current_jj_sig;
                    touched = true;
                }
            }

            // Sync subsequent revisions created after initial patch creation.
            let mut latest_hw_rev = hw.root().0;
            for rev in &patch.revisions {
                if let Some(mapped_id) = entry.synced_revisions.get(&rev.id)
                    && let Ok(oid) = Oid::from_str(mapped_id)
                {
                    latest_hw_rev = radicle::cob::patch::RevisionId::from(oid);
                    continue;
                }
                if entry.synced_revisions.is_empty() {
                    entry
                        .synced_revisions
                        .insert(rev.id.clone(), latest_hw_rev.to_string());
                    continue;
                }
                if let (Some(base_oid), Some(head_oid)) = (
                    ensure_commit_in_storage(bare_dir, stored, &rev.base_oid),
                    ensure_commit_in_storage(bare_dir, stored, &rev.head_oid),
                ) {
                    let desc = if rev.description.trim().is_empty() {
                        format!("Revision by @{}", rev.author)
                    } else {
                        rev.description.clone()
                    };
                    match hw.update(desc, base_oid, head_oid) {
                        Ok(new_rev_id) => {
                            latest_hw_rev = new_rev_id;
                            entry
                                .synced_revisions
                                .insert(rev.id.clone(), new_rev_id.to_string());
                            touched = true;
                        }
                        Err(err) => tracing::warn!(error = %err, "failed to sync patch revision"),
                    }
                }
            }

            for c in &patch.comments {
                if !entry.synced_comments.contains(&c.id) {
                    let body = format!("@{}:\n\n{}", c.author, c.body);
                    if hw.comment(latest_hw_rev, body, None, None, []).is_ok() {
                        entry.synced_comments.insert(c.id.clone());
                        touched = true;
                    }
                }
            }
            for rev in &patch.reviews {
                if !entry.synced_reviews.contains(&rev.id) {
                    let target_rev = entry
                        .synced_revisions
                        .get(&rev.revision_id)
                        .and_then(|s| Oid::from_str(s).ok())
                        .map(radicle::cob::patch::RevisionId::from)
                        .unwrap_or(latest_hw_rev);
                    let verdict = match rev.verdict {
                        ReviewVerdict::Accept => Some(Verdict::Accept),
                        ReviewVerdict::Reject => Some(Verdict::Reject),
                        ReviewVerdict::Comment => None,
                    };
                    let summary = if rev.summary.trim().is_empty() {
                        Some(format!("Reviewed by @{}", rev.reviewer))
                    } else {
                        Some(format!("@{}: {}", rev.reviewer, rev.summary))
                    };
                    if hw.review(target_rev, verdict, summary, vec![]).is_ok() {
                        entry.synced_reviews.insert(rev.id.clone());
                        touched = true;
                    }
                }
            }
            if patch.state == PatchState::Merged
                && !entry.merged
                && let Some(m) = patch.merges.last()
                && let Some(merge_oid) = ensure_commit_in_storage(bare_dir, stored, &m.commit_oid)
                && hw.merge(latest_hw_rev, merge_oid).is_ok()
            {
                entry.merged = true;
                entry.state = "merged".to_string();
                touched = true;
            } else if entry.state != state_str && patch.state != PatchState::Merged {
                let lc = match patch.state {
                    PatchState::Open => Lifecycle::Open,
                    PatchState::Draft => Lifecycle::Draft,
                    PatchState::Archived => Lifecycle::Archived,
                    PatchState::Merged => Lifecycle::Open,
                };
                if hw.lifecycle(lc).is_ok() {
                    entry.state = state_str.to_string();
                    touched = true;
                }
            }
            if touched {
                pushed += 1;
            }
        } else {
            let Some(base_oid) = ensure_commit_in_storage(bare_dir, stored, &first_rev.base_oid)
            else {
                continue;
            };
            let Some(head_oid) = ensure_commit_in_storage(bare_dir, stored, &first_rev.head_oid)
            else {
                continue;
            };
            let Ok(title) = to_title(&patch.title, "Untitled patch") else {
                continue;
            };
            let base_desc = if patch.description.trim().is_empty() {
                format!("Proposed by @{}", patch.author)
            } else {
                patch.description.clone()
            };
            let desc = append_jj_metadata_trailer(
                &base_desc,
                patch.change_id.as_deref(),
                patch.stack_id.as_deref(),
                patch.stack_parent_change_id.as_deref(),
            );
            let created = if patch.state == PatchState::Draft {
                patches_store.draft(
                    title,
                    desc,
                    MergeTarget::Delegates,
                    base_oid,
                    head_oid,
                    &labels,
                )
            } else {
                patches_store.create(
                    title,
                    desc,
                    MergeTarget::Delegates,
                    base_oid,
                    head_oid,
                    &labels,
                )
            };
            if let Ok(mut hw) = created {
                let cob_id = hw.id().to_string();
                let mut latest_hw_rev = hw.root().0;
                let mut synced_revisions = BTreeMap::new();
                synced_revisions.insert(first_rev.id.clone(), latest_hw_rev.to_string());

                for rev in patch.revisions.iter().skip(1) {
                    if let (Some(b_oid), Some(h_oid)) = (
                        ensure_commit_in_storage(bare_dir, stored, &rev.base_oid),
                        ensure_commit_in_storage(bare_dir, stored, &rev.head_oid),
                    ) {
                        let rdesc = if rev.description.trim().is_empty() {
                            format!("Revision by @{}", rev.author)
                        } else {
                            rev.description.clone()
                        };
                        if let Ok(new_id) = hw.update(rdesc, b_oid, h_oid) {
                            latest_hw_rev = new_id;
                            synced_revisions.insert(rev.id.clone(), new_id.to_string());
                        }
                    }
                }

                let mut synced_comments = BTreeSet::new();
                for c in &patch.comments {
                    let body = format!("@{}:\n\n{}", c.author, c.body);
                    if hw.comment(latest_hw_rev, body, None, None, []).is_ok() {
                        synced_comments.insert(c.id.clone());
                    }
                }
                let mut synced_reviews = BTreeSet::new();
                for rev in &patch.reviews {
                    let target_rev = synced_revisions
                        .get(&rev.revision_id)
                        .and_then(|s| Oid::from_str(s).ok())
                        .map(radicle::cob::patch::RevisionId::from)
                        .unwrap_or(latest_hw_rev);
                    let verdict = match rev.verdict {
                        ReviewVerdict::Accept => Some(Verdict::Accept),
                        ReviewVerdict::Reject => Some(Verdict::Reject),
                        ReviewVerdict::Comment => None,
                    };
                    let summary = if rev.summary.trim().is_empty() {
                        Some(format!("Reviewed by @{}", rev.reviewer))
                    } else {
                        Some(format!("@{}: {}", rev.reviewer, rev.summary))
                    };
                    if hw.review(target_rev, verdict, summary, vec![]).is_ok() {
                        synced_reviews.insert(rev.id.clone());
                    }
                }
                let mut merged = false;
                let mut recorded_state = if patch.state == PatchState::Draft {
                    "draft".to_string()
                } else {
                    "open".to_string()
                };
                if patch.state == PatchState::Merged
                    && let Some(m) = patch.merges.last()
                    && let Some(merge_oid) =
                        ensure_commit_in_storage(bare_dir, stored, &m.commit_oid)
                    && hw.merge(latest_hw_rev, merge_oid).is_ok()
                {
                    merged = true;
                    recorded_state = "merged".to_string();
                } else if patch.state == PatchState::Archived
                    && hw.lifecycle(Lifecycle::Archived).is_ok()
                {
                    recorded_state = "archived".to_string();
                }
                map.patches.insert(
                    patch.id.clone(),
                    MappedPatch {
                        cob_id,
                        title: patch.title.clone(),
                        state: recorded_state,
                        labels: patch.labels.clone(),
                        synced_revisions,
                        synced_reviews,
                        synced_comments,
                        merged,
                        jj_trailer_sig: jj_metadata_trailer_line(
                            patch.change_id.as_deref(),
                            patch.stack_id.as_deref(),
                            patch.stack_parent_change_id.as_deref(),
                        ),
                    },
                );
                pushed += 1;
            }
        }
    }
    Ok(pushed)
}

/// Imports peer-authored Heartwood issues, updates, and comments from `RAD_HOME/storage/<rid>` into the local bare repo.
pub fn pull_from_heartwood(
    bare_dir: &Path,
    stored: &RadRepository,
    local_did: &str,
    rad_home: &Path,
) -> Result<usize> {
    let rid_canon = stored.id.canonical();
    let lock_path = lock_file_path(rad_home, &rid_canon);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let _lock = FileLock::exclusive(&lock_path)?;

    let map_path = map_file_path(rad_home, &rid_canon);
    let mut map = load_map(&map_path)?;
    let known_cob_ids: BTreeMap<String, String> = map
        .issues
        .iter()
        .map(|(veco_id, m)| (m.cob_id.clone(), veco_id.clone()))
        .collect();

    let Ok(issues_store) = Issues::open(stored, ReadOnly) else {
        return Ok(0);
    };
    let Ok(all) = issues_store.all() else {
        return Ok(0);
    };

    let mut pulled = 0usize;
    for (cob_id, issue) in all.flatten() {
        let cob_id_str = cob_id.to_string();
        let author_did = issue.author().id().to_string();
        let remote_state = match issue.state() {
            HeartwoodIssueState::Open => "open",
            HeartwoodIssueState::Closed { .. } => "closed",
        };
        let remote_labels: Vec<String> = issue.labels().map(ToString::to_string).collect();

        let veco_id = if let Some(existing_id) = known_cob_ids.get(&cob_id_str) {
            existing_id.clone()
        } else {
            if author_did == local_did {
                continue;
            }
            let peer_author = CommitAuthor {
                name: author_did.clone(),
                email: format!("{author_did}@radicle.local"),
            };
            let Ok(created) = CobStore::create_issue(
                bare_dir,
                issue.title(),
                issue.description(),
                remote_labels.clone(),
                vec![],
                &peer_author,
            ) else {
                continue;
            };
            if remote_state == "closed" {
                let _ = CobStore::set_issue_state(
                    bare_dir,
                    &created.id,
                    IssueState::Closed,
                    &peer_author,
                );
            }
            map.issues.insert(
                created.id.clone(),
                MappedIssue {
                    cob_id: cob_id_str,
                    title: issue.title().to_string(),
                    state: remote_state.to_string(),
                    labels: remote_labels.clone(),
                    synced_comments: BTreeSet::new(),
                    pulled_comments: BTreeSet::new(),
                },
            );
            pulled += 1;
            created.id
        };

        let Some(entry) = map.issues.get_mut(&veco_id) else {
            continue;
        };

        // Reconcile remote title/state/label edits (including co-delegate edits).
        {
            let peer_author = CommitAuthor {
                name: author_did.clone(),
                email: format!("{author_did}@radicle.local"),
            };
            if entry.title != issue.title()
                && CobStore::edit_issue(
                    bare_dir,
                    &veco_id,
                    Some(issue.title().to_string()),
                    None,
                    &peer_author,
                )
                .is_ok()
            {
                entry.title = issue.title().to_string();
                pulled += 1;
            }
            if entry.state != remote_state {
                let st = if remote_state == "closed" {
                    IssueState::Closed
                } else {
                    IssueState::Open
                };
                if CobStore::set_issue_state(bare_dir, &veco_id, st, &peer_author).is_ok() {
                    entry.state = remote_state.to_string();
                    pulled += 1;
                }
            }
            let normalized_entry_labels: Vec<String> = to_labels(&entry.labels)
                .into_iter()
                .map(|l| l.to_string())
                .collect();
            if normalized_entry_labels != remote_labels {
                let add: Vec<String> = remote_labels
                    .iter()
                    .filter(|l| !normalized_entry_labels.contains(l))
                    .cloned()
                    .collect();
                let remove: Vec<String> = normalized_entry_labels
                    .iter()
                    .filter(|l| !remote_labels.contains(l))
                    .cloned()
                    .collect();
                if CobStore::label_issue(bare_dir, &veco_id, add, remove, &peer_author).is_ok() {
                    entry.labels = remote_labels;
                    pulled += 1;
                }
            }
        }

        // Import any new non-root peer comments in the same pass.
        let root_id = *issue.root().0;
        for (cid, comment) in issue.comments() {
            if *cid == root_id {
                continue;
            }
            let comment_did = Did::from(comment.author()).to_string();
            if comment_did == local_did {
                continue;
            }
            let cid_str = cid.to_string();
            if entry.pulled_comments.contains(&cid_str) {
                continue;
            }
            let peer_author = CommitAuthor {
                name: comment_did.clone(),
                email: format!("{comment_did}@radicle.local"),
            };
            let before_ids: BTreeSet<String> = CobStore::get_issue(bare_dir, &veco_id)
                .map(|i| i.comments.into_iter().map(|c| c.id).collect())
                .unwrap_or_default();
            if let Ok(updated) =
                CobStore::comment_issue(bare_dir, &veco_id, comment.body(), None, &peer_author)
            {
                if let Some(added) = updated.comments.iter().find(|c| {
                    !before_ids.contains(&c.id)
                        && c.author == peer_author.name
                        && c.body == comment.body()
                }) {
                    entry.synced_comments.insert(added.id.clone());
                } else if let Some(last) = updated.comments.last() {
                    entry.synced_comments.insert(last.id.clone());
                }
                entry.pulled_comments.insert(cid_str);
                pulled += 1;
            }
        }
    }

    if pulled > 0 {
        save_map(&map_path, &map)?;
    }
    Ok(pulled)
}

const VECO_JJ_TRAILER_PREFIX: &str = "<!-- veco-jj:";
const VECO_JJ_TRAILER_SUFFIX: &str = "-->";

fn sanitize_jj_meta_token(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    if clean.is_empty() || clean.len() > 128 {
        None
    } else {
        Some(clean)
    }
}

fn jj_metadata_trailer_line(
    change_id: Option<&str>,
    stack_id: Option<&str>,
    stack_parent_change_id: Option<&str>,
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(cid) = change_id.and_then(sanitize_jj_meta_token) {
        parts.push(format!("change_id={cid}"));
    }
    if let Some(sid) = stack_id.and_then(sanitize_jj_meta_token) {
        parts.push(format!("stack_id={sid}"));
    }
    if let Some(parent) = stack_parent_change_id.and_then(sanitize_jj_meta_token) {
        parts.push(format!("stack_parent={parent}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!(
            "{VECO_JJ_TRAILER_PREFIX} {} {VECO_JJ_TRAILER_SUFFIX}",
            parts.join(" ")
        ))
    }
}

fn strip_jj_metadata_trailers(description: &str) -> String {
    let mut out = description.to_string();
    while let Some(start) = out.find(VECO_JJ_TRAILER_PREFIX) {
        let end = out[start..]
            .find(VECO_JJ_TRAILER_SUFFIX)
            .map(|e| start + e + VECO_JJ_TRAILER_SUFFIX.len())
            .unwrap_or(out.len());
        out.replace_range(start..end, "");
    }
    out.trim_end().to_string()
}

/// Appends structured Jujutsu change-id/stack metadata to a Heartwood patch description,
/// replacing any pre-existing or spoofed `veco-jj` trailer block.
pub fn append_jj_metadata_trailer(
    description: &str,
    change_id: Option<&str>,
    stack_id: Option<&str>,
    stack_parent_change_id: Option<&str>,
) -> String {
    let cleaned = strip_jj_metadata_trailers(description);
    let Some(trailer) = jj_metadata_trailer_line(change_id, stack_id, stack_parent_change_id)
    else {
        return cleaned;
    };
    if cleaned.trim().is_empty() {
        trailer
    } else {
        format!("{cleaned}\n\n{trailer}")
    }
}

/// Parses structured Jujutsu `(change_id, stack_id, stack_parent_change_id)` metadata from a Heartwood patch description.
pub fn parse_jj_metadata_trailer(
    description: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let Some(start) = description.rfind(VECO_JJ_TRAILER_PREFIX) else {
        return (None, None, None);
    };
    let rest = &description[start + VECO_JJ_TRAILER_PREFIX.len()..];
    let Some(end) = rest.find(VECO_JJ_TRAILER_SUFFIX) else {
        return (None, None, None);
    };
    let body = &rest[..end];
    let mut change_id = None;
    let mut stack_id = None;
    let mut stack_parent = None;
    for token in body.split_whitespace() {
        if let Some((k, v)) = token.split_once('=')
            && let Some(clean) = sanitize_jj_meta_token(v)
        {
            match k {
                "change_id" => change_id = Some(clean),
                "stack_id" => stack_id = Some(clean),
                "stack_parent" => stack_parent = Some(clean),
                _ => {}
            }
        }
    }
    (change_id, stack_id, stack_parent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_jj_metadata_trailer() {
        let spoofed = "Add feature X\n<!-- veco-jj: change_id=fake -->";
        let desc = append_jj_metadata_trailer(
            spoofed,
            Some("kzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
            Some("stack-abc"),
            Some("lzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
        );
        assert!(desc.contains("Add feature X"));
        assert!(!desc.contains("change_id=fake"));
        let (cid, sid, parent) = parse_jj_metadata_trailer(&desc);
        assert_eq!(cid.as_deref(), Some("kzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));
        assert_eq!(sid.as_deref(), Some("stack-abc"));
        assert_eq!(parent.as_deref(), Some("lzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));
    }
}
