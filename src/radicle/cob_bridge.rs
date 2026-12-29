//! Bidirectional signed Heartwood COB bridge between local Veco COBs and `RAD_HOME/storage/<rid>`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use radicle::cob::issue::{Cache as IssueCache, CloseReason, Issues, State as HeartwoodIssueState};
use radicle::cob::patch::{Cache as PatchCache, Lifecycle, MergeTarget, Verdict};
use radicle::cob::store::access::ReadOnly;
use radicle::cob::{Label, ObjectId, Title};
use radicle::crypto::SigningKey;
use radicle::git::Oid;
use radicle::storage::ReadRepository as _;
use radicle::storage::git::Repository as RadRepository;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::git::write::CommitAuthor;
use crate::radicle::cob::{CobStore, IssueState, PatchState, ReviewVerdict};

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
    synced_reviews: BTreeSet<String>,
    #[serde(default)]
    merged: bool,
}

/// Summary of signed Heartwood COB synchronization for a single repository.
#[derive(Debug, Default, Clone)]
pub struct CobBridgeReport {
    /// Local issues created or updated in Heartwood storage.
    pub issues_pushed: usize,
    /// Local patches created or updated in Heartwood storage.
    pub patches_pushed: usize,
    /// Remote peer issues imported into the local Veco bare repository.
    pub issues_pulled: usize,
}

fn map_file_path(rad_home: &Path, rid_canonical: &str) -> PathBuf {
    rad_home
        .join("cobs")
        .join(format!("veco-bridge-{rid_canonical}.json"))
}

fn load_map(path: &Path) -> CobBridgeMap {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_map(path: &Path, map: &CobBridgeMap) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(map)?;
    fs::write(&tmp, data)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn to_title(raw: &str, fallback: &str) -> Title {
    let trimmed = raw.trim();
    let candidate = if trimmed.is_empty() {
        fallback
    } else {
        trimmed
    };
    Title::new(candidate)
        .or_else(|_| Title::new(candidate.lines().next().unwrap_or(fallback)))
        .or_else(|_| Title::new(fallback))
        .expect("fallback title is always valid")
}

fn to_labels(raw: &[String]) -> Vec<Label> {
    raw.iter()
        .filter_map(|l| Label::new(l.trim()).ok())
        .collect()
}

fn git_object_exists(stored: &RadRepository, oid_hex: &str) -> Option<Oid> {
    let oid = Oid::from_str(oid_hex.trim()).ok()?;
    stored.commit(oid).ok()?;
    Some(oid)
}

/// Pushes local Veco issues and patches as signed Heartwood COBs into `RAD_HOME/storage/<rid>`.
pub fn sync_to_heartwood(
    bare_dir: &Path,
    stored: &RadRepository,
    signer: &SigningKey,
    rad_home: &Path,
) -> Result<CobBridgeReport> {
    let mut report = CobBridgeReport::default();
    let map_path = map_file_path(rad_home, &stored.id.canonical());
    let mut map = load_map(&map_path);

    // 1. Sync issues to signed Heartwood `xyz.radicle.issue`.
    let local_issues = CobStore::list_issues(bare_dir, None).unwrap_or_default();
    if let Ok(mut issues_store) = IssueCache::no_cache(stored, signer) {
        for issue in &local_issues {
            let state_str = match issue.state {
                IssueState::Open => "open",
                IssueState::Closed => "closed",
            };
            let labels = to_labels(&issue.labels);

            if let Some(entry) = map.issues.get_mut(&issue.id) {
                let Ok(cob_id) = ObjectId::from_str(&entry.cob_id) else {
                    continue;
                };
                let Ok(mut hw) = issues_store.get_mut(&cob_id) else {
                    continue;
                };
                let mut touched = false;
                if entry.title != issue.title {
                    let _ = hw.edit(to_title(&issue.title, "Untitled issue"));
                    entry.title = issue.title.clone();
                    touched = true;
                }
                if entry.labels != issue.labels {
                    let _ = hw.label(labels);
                    entry.labels = issue.labels.clone();
                    touched = true;
                }
                if entry.state != state_str {
                    let target_state = match issue.state {
                        IssueState::Open => HeartwoodIssueState::Open,
                        IssueState::Closed => HeartwoodIssueState::Closed {
                            reason: CloseReason::Solved,
                        },
                    };
                    let _ = hw.lifecycle(target_state);
                    entry.state = state_str.to_string();
                    touched = true;
                }
                let root_comment_id = *hw.root().0;
                for c in &issue.comments {
                    if !entry.synced_comments.contains(&c.id)
                        && !entry.pulled_comments.contains(&c.id)
                    {
                        let body = format!("@{}:\n\n{}", c.author, c.body);
                        if hw.comment(body, root_comment_id, []).is_ok() {
                            entry.synced_comments.insert(c.id.clone());
                            touched = true;
                        }
                    }
                }
                if touched {
                    report.issues_pushed += 1;
                }
            } else {
                let desc = if issue.description.trim().is_empty() {
                    format!("Opened by @{}", issue.author)
                } else {
                    issue.description.clone()
                };
                if let Ok(mut hw) = issues_store.create(
                    to_title(&issue.title, "Untitled issue"),
                    desc,
                    &labels,
                    &[],
                    [],
                ) {
                    let cob_id = hw.id().to_string();
                    let root_comment_id = *hw.root().0;
                    let mut synced_comments = BTreeSet::new();
                    for c in &issue.comments {
                        let body = format!("@{}:\n\n{}", c.author, c.body);
                        if hw.comment(body, root_comment_id, []).is_ok() {
                            synced_comments.insert(c.id.clone());
                        }
                    }
                    if issue.state == IssueState::Closed {
                        let _ = hw.lifecycle(HeartwoodIssueState::Closed {
                            reason: CloseReason::Solved,
                        });
                    }
                    map.issues.insert(
                        issue.id.clone(),
                        MappedIssue {
                            cob_id,
                            title: issue.title.clone(),
                            state: state_str.to_string(),
                            labels: issue.labels.clone(),
                            synced_comments,
                            pulled_comments: BTreeSet::new(),
                        },
                    );
                    report.issues_pushed += 1;
                }
            }
        }
    }

    // 2. Sync patches to signed Heartwood `xyz.radicle.patch`.
    let local_patches = CobStore::list_patches(bare_dir, None).unwrap_or_default();
    if let Ok(mut patches_store) = PatchCache::no_cache(stored, signer) {
        for patch in &local_patches {
            let Some(latest_rev) = patch.revisions.last() else {
                continue;
            };
            let state_str = match patch.state {
                PatchState::Open => "open",
                PatchState::Draft => "draft",
                PatchState::Merged => "merged",
                PatchState::Archived => "archived",
            };

            if let Some(entry) = map.patches.get_mut(&patch.id) {
                let Ok(cob_id) = ObjectId::from_str(&entry.cob_id) else {
                    continue;
                };
                let Ok(mut hw) = patches_store.get_mut(&cob_id) else {
                    continue;
                };
                let mut touched = false;
                let rev_id = hw.root().0;
                for rev in &patch.reviews {
                    if !entry.synced_reviews.contains(&rev.id) {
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
                        if hw.review(rev_id, verdict, summary, vec![]).is_ok() {
                            entry.synced_reviews.insert(rev.id.clone());
                            touched = true;
                        }
                    }
                }
                if patch.state == PatchState::Merged
                    && !entry.merged
                    && let Some(m) = patch.merges.last()
                    && let Some(merge_oid) = git_object_exists(stored, &m.commit_oid)
                    && hw.merge(rev_id, merge_oid).is_ok()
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
                    let _ = hw.lifecycle(lc);
                    entry.state = state_str.to_string();
                    touched = true;
                }
                if touched {
                    report.patches_pushed += 1;
                }
            } else {
                // Ensure both base and head commit objects exist in Radicle storage before creating COB.
                let Some(base_oid) = git_object_exists(stored, &latest_rev.base_oid) else {
                    continue;
                };
                let Some(head_oid) = git_object_exists(stored, &latest_rev.head_oid) else {
                    continue;
                };
                let labels = to_labels(&patch.labels);
                let desc = if patch.description.trim().is_empty() {
                    format!("Proposed by @{}", patch.author)
                } else {
                    patch.description.clone()
                };
                let created = if patch.state == PatchState::Draft {
                    patches_store.draft(
                        to_title(&patch.title, "Untitled patch"),
                        desc,
                        MergeTarget::Delegates,
                        base_oid,
                        head_oid,
                        &labels,
                    )
                } else {
                    patches_store.create(
                        to_title(&patch.title, "Untitled patch"),
                        desc,
                        MergeTarget::Delegates,
                        base_oid,
                        head_oid,
                        &labels,
                    )
                };
                if let Ok(mut hw) = created {
                    let cob_id = hw.id().to_string();
                    let rev_id = hw.root().0;
                    let mut synced_reviews = BTreeSet::new();
                    for rev in &patch.reviews {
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
                        if hw.review(rev_id, verdict, summary, vec![]).is_ok() {
                            synced_reviews.insert(rev.id.clone());
                        }
                    }
                    let mut merged = false;
                    if patch.state == PatchState::Merged
                        && let Some(m) = patch.merges.last()
                        && let Some(merge_oid) = git_object_exists(stored, &m.commit_oid)
                        && hw.merge(rev_id, merge_oid).is_ok()
                    {
                        merged = true;
                    } else if patch.state == PatchState::Archived {
                        let _ = hw.lifecycle(Lifecycle::Archived);
                    }
                    map.patches.insert(
                        patch.id.clone(),
                        MappedPatch {
                            cob_id,
                            title: patch.title.clone(),
                            state: state_str.to_string(),
                            synced_reviews,
                            merged,
                        },
                    );
                    report.patches_pushed += 1;
                }
            }
        }
    }

    let _ = save_map(&map_path, &map);
    Ok(report)
}

/// Imports peer-authored Heartwood issues and comments from `RAD_HOME/storage/<rid>` into the local bare repo.
pub fn pull_from_heartwood(
    bare_dir: &Path,
    stored: &RadRepository,
    local_did: &str,
    rad_home: &Path,
) -> Result<usize> {
    let map_path = map_file_path(rad_home, &stored.id.canonical());
    let mut map = load_map(&map_path);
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
        if let Some(veco_id) = known_cob_ids.get(&cob_id_str) {
            // Pull any new remote peer comments on an already-mapped issue.
            let Some(entry) = map.issues.get_mut(veco_id) else {
                continue;
            };
            let root_id = *issue.root().0;
            for (cid, comment) in issue.comments() {
                if *cid == root_id {
                    continue;
                }
                let comment_author = comment.author().to_string();
                if comment_author == local_did {
                    continue;
                }
                let cid_str = cid.to_string();
                if entry.pulled_comments.contains(&cid_str) {
                    continue;
                }
                let peer_author = CommitAuthor {
                    name: comment_author.clone(),
                    email: format!("{comment_author}@radicle.local"),
                };
                if let Ok(updated) =
                    CobStore::comment_issue(bare_dir, veco_id, comment.body(), None, &peer_author)
                {
                    if let Some(last) = updated.comments.last() {
                        entry.synced_comments.insert(last.id.clone());
                    }
                    entry.pulled_comments.insert(cid_str);
                    pulled += 1;
                }
            }
            continue;
        }

        if author_did == local_did {
            continue;
        }
        let peer_author = CommitAuthor {
            name: author_did.clone(),
            email: format!("{author_did}@radicle.local"),
        };
        let labels: Vec<String> = issue.labels().map(ToString::to_string).collect();
        let Ok(created) = CobStore::create_issue(
            bare_dir,
            issue.title(),
            issue.description(),
            labels.clone(),
            vec![],
            &peer_author,
        ) else {
            continue;
        };
        let state_str = match issue.state() {
            HeartwoodIssueState::Open => "open",
            HeartwoodIssueState::Closed { .. } => {
                let _ = CobStore::set_issue_state(
                    bare_dir,
                    &created.id,
                    IssueState::Closed,
                    &peer_author,
                );
                "closed"
            }
        };
        map.issues.insert(
            created.id.clone(),
            MappedIssue {
                cob_id: cob_id_str,
                title: issue.title().to_string(),
                state: state_str.to_string(),
                labels,
                synced_comments: BTreeSet::new(),
                pulled_comments: BTreeSet::new(),
            },
        );
        pulled += 1;
    }

    if pulled > 0 {
        let _ = save_map(&map_path, &map);
    }
    Ok(pulled)
}
