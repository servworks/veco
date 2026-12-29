//! Evolution log (`evolog`) and divergent change detection backed by `jj-lib::evolution`.

use std::collections::HashSet;
use std::path::Path;

use chrono::{DateTime, TimeZone, Utc};
use futures_util::TryStreamExt as _;
use jj_lib::backend::CommitId;
use jj_lib::evolution::walk_predecessors;
use jj_lib::object_id::{HexPrefix, ObjectId as _, PrefixResolution};
use jj_lib::repo::Repo as _;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::git::read::{open_gix, resolve_commit_oid};
use crate::jj::block_on_local;
use crate::jj::store::JjSidecarStore;
use crate::radicle::CobStore;

/// Single chronological evolution entry for a `change_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvologEntry {
    /// Commit SHA for this version of the change.
    pub commit_oid: String,
    /// Short 7-char commit SHA.
    pub short_oid: String,
    /// Normalized reverse-hex change ID.
    pub change_id: String,
    /// First line of commit description.
    pub subject: String,
    /// Author name.
    pub author: String,
    /// Commit author timestamp.
    pub timestamp: DateTime<Utc>,
    /// Operation ID that created or rewrote this commit, if recorded in `op_store`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    /// Operation description, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_description: Option<String>,
    /// Whether this commit's tree has no changes relative to its parents.
    pub is_empty: bool,
    /// Whether this commit contains unresolved JJ conflicts.
    pub has_conflict: bool,
    /// Whether this commit is currently visible in the repository view.
    pub visible: bool,
    /// Direct predecessor commit OIDs.
    #[serde(default)]
    pub predecessors: Vec<String>,
    /// Parent commit OIDs of this commit version.
    #[serde(default)]
    pub parent_oids: Vec<String>,
}

/// Complete evolution log report for a Jujutsu change ID, including divergence status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvologReport {
    /// Full normalized reverse-hex change ID.
    pub change_id: String,
    /// True when multiple visible commits share this change ID.
    pub divergent: bool,
    /// All currently visible commit OIDs for this change ID.
    pub visible_commits: Vec<String>,
    /// Chronological evolution entries (newest first).
    pub entries: Vec<EvologEntry>,
}

/// Computes the evolution log and divergence state for a `change_id` or revision spec.
pub fn get_evolog(
    state_dir: &Path,
    bare_dir: &Path,
    repo_uuid: Uuid,
    spec: &str,
    limit: usize,
) -> Result<EvologReport> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(VecoError::InvalidInput(
            "change_id or rev is required".into(),
        ));
    }
    let limit = limit.clamp(1, 200);

    JjSidecarStore::with_synced_repo(
        state_dir,
        bare_dir,
        repo_uuid,
        "veco",
        "veco@localhost",
        |repo| {
            block_on_local(async {
                let mut start_commits: Vec<CommitId> = Vec::new();
                let mut visible_set: HashSet<CommitId> = HashSet::new();
                let mut target_change_id: Option<String> = None;

                // 1. Try reverse-hex `change_id` prefix resolution (`k-z`, never collides with hex SHAs).
                if let Some(prefix) = HexPrefix::try_from_reverse_hex(trimmed) {
                    match repo
                        .resolve_change_id_prefix(&prefix)
                        .await
                        .map_err(|e| VecoError::Git(format!("jj change_id lookup failed: {e}")))?
                    {
                        PrefixResolution::SingleMatch(targets) => {
                            for (_, cid) in targets.visible_with_offsets() {
                                visible_set.insert(cid.clone());
                                start_commits.push(cid.clone());
                            }
                            if let Some(first) = start_commits.first()
                                && let Ok(c) = repo.store().get_commit_async(first).await
                            {
                                target_change_id = Some(c.change_id().reverse_hex());
                            }
                        }
                        PrefixResolution::AmbiguousMatch => {
                            return Err(VecoError::Conflict(format!(
                                "ambiguous change_id prefix: {trimmed}"
                            )));
                        }
                        PrefixResolution::NoMatch => {}
                    }
                }

                // 2. Resolve as a Git ref or commit OID and inspect its change_id.
                if start_commits.is_empty()
                    && let Ok(gix_repo) = open_gix(bare_dir)
                    && let Ok(Some(oid)) = resolve_commit_oid(&gix_repo, Some(trimmed))
                {
                    let commit_id = CommitId::from_bytes(oid.as_bytes());
                    if let Ok(commit) = repo.store().get_commit_async(&commit_id).await {
                        let cid = commit.change_id();
                        target_change_id = Some(cid.reverse_hex());
                        if let Ok(Some(targets)) = repo.resolve_change_id(cid).await {
                            for (_, vis_id) in targets.visible_with_offsets() {
                                visible_set.insert(vis_id.clone());
                                if !start_commits.contains(vis_id) {
                                    start_commits.push(vis_id.clone());
                                }
                            }
                        }
                        if !start_commits.contains(&commit_id) {
                            start_commits.push(commit_id);
                        }
                    }
                }

                // 3. Fallback: try hex `change_id` prefix resolution (`0-9a-f`).
                if start_commits.is_empty()
                    && let Some(prefix) = HexPrefix::try_from_hex(trimmed)
                {
                    match repo
                        .resolve_change_id_prefix(&prefix)
                        .await
                        .map_err(|e| VecoError::Git(format!("jj change_id lookup failed: {e}")))?
                    {
                        PrefixResolution::SingleMatch(targets) => {
                            for (_, cid) in targets.visible_with_offsets() {
                                visible_set.insert(cid.clone());
                                start_commits.push(cid.clone());
                            }
                            if let Some(first) = start_commits.first()
                                && let Ok(c) = repo.store().get_commit_async(first).await
                            {
                                target_change_id = Some(c.change_id().reverse_hex());
                            }
                        }
                        PrefixResolution::AmbiguousMatch => {
                            return Err(VecoError::Conflict(format!(
                                "ambiguous change_id prefix: {trimmed}"
                            )));
                        }
                        PrefixResolution::NoMatch => {}
                    }
                }

                if start_commits.is_empty() {
                    return Err(VecoError::NotFound(format!(
                        "change_id or commit not found: {trimmed}"
                    )));
                }

                let change_id = target_change_id.unwrap_or_else(|| trimmed.to_string());
                let mut entries: Vec<EvologEntry> = Vec::new();
                let mut seen_oids: HashSet<String> = HashSet::new();

                let mut stream = std::pin::pin!(walk_predecessors(repo.as_ref(), &start_commits));
                while let Some(item) = stream
                    .try_next()
                    .await
                    .map_err(|e| VecoError::Git(format!("evolog walk failed: {e}")))?
                {
                    if entries.len() >= limit {
                        break;
                    }
                    let oid_hex = item.commit.id().hex();
                    if !seen_oids.insert(oid_hex.clone()) {
                        continue;
                    }
                    let is_empty = item.commit.is_empty(repo.index()).await.unwrap_or(false);
                    let has_conflict = item.commit.has_conflict();
                    let author_ts = Utc
                        .timestamp_millis_opt(item.commit.author().timestamp.timestamp.0)
                        .single()
                        .unwrap_or_else(Utc::now);
                    let subject = item
                        .commit
                        .description()
                        .lines()
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    let op_id = item.operation.as_ref().map(|op| op.id().hex());
                    let op_desc = item
                        .operation
                        .as_ref()
                        .map(|op| op.metadata().description.clone());
                    let preds = item
                        .predecessor_ids()
                        .iter()
                        .map(|p| p.hex())
                        .collect::<Vec<_>>();
                    let parent_oids = item
                        .commit
                        .parent_ids()
                        .iter()
                        .map(|p| p.hex())
                        .collect::<Vec<_>>();
                    let visible = visible_set.contains(item.commit.id());
                    entries.push(EvologEntry {
                        short_oid: oid_hex.chars().take(7).collect(),
                        commit_oid: oid_hex,
                        change_id: item.commit.change_id().reverse_hex(),
                        subject,
                        author: item.commit.author().name.clone(),
                        timestamp: author_ts,
                        operation_id: op_id,
                        operation_description: op_desc,
                        is_empty,
                        has_conflict,
                        visible,
                        predecessors: preds,
                        parent_oids,
                    });
                }

                // Append recorded patch COB revisions sharing `change_id`.
                if let Ok(patches) = CobStore::list_patches(bare_dir, None) {
                    for patch in patches {
                        if patch.change_id.as_deref() != Some(change_id.as_str()) {
                            continue;
                        }
                        for rev in patch.revisions.iter().rev() {
                            if entries.len() >= limit {
                                break;
                            }
                            if !seen_oids.insert(rev.head_oid.clone()) {
                                continue;
                            }
                            let Ok(bytes) = hex::decode(&rev.head_oid) else {
                                continue;
                            };
                            let cid = CommitId::from_bytes(&bytes);
                            let (subject, is_empty, has_conflict, parent_oids) =
                                match repo.store().get_commit_async(&cid).await {
                                    Ok(c) => (
                                        c.description()
                                            .lines()
                                            .next()
                                            .unwrap_or(&rev.description)
                                            .trim()
                                            .to_string(),
                                        c.is_empty(repo.index()).await.unwrap_or(false),
                                        c.has_conflict(),
                                        c.parent_ids().iter().map(|p| p.hex()).collect(),
                                    ),
                                    Err(_) => (
                                        rev.description.clone(),
                                        false,
                                        false,
                                        vec![rev.base_oid.clone()],
                                    ),
                                };
                            entries.push(EvologEntry {
                                short_oid: rev.head_oid.chars().take(7).collect(),
                                commit_oid: rev.head_oid.clone(),
                                change_id: change_id.clone(),
                                subject,
                                author: rev.author.clone(),
                                timestamp: rev.created_at,
                                operation_id: None,
                                operation_description: Some(format!(
                                    "patch !{} revision",
                                    patch.number
                                )),
                                is_empty,
                                has_conflict,
                                visible: visible_set.contains(&cid),
                                predecessors: Vec::new(),
                                parent_oids,
                            });
                        }
                    }
                }

                let mut visible_commits: Vec<String> =
                    visible_set.iter().map(|c| c.hex()).collect();
                visible_commits.sort();
                let divergent = visible_commits.len() > 1;

                Ok(EvologReport {
                    change_id,
                    divergent,
                    visible_commits,
                    entries,
                })
            })
        },
    )
}
