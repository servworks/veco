//! Single-call repository summary with extensible language breakdown, `.gitattributes`, README extraction, and counts.

use std::collections::BTreeMap;
use std::path::Path;

use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::git::lang::{GitAttributesRules, LanguageRegistry};
use crate::git::read::{
    CommitInfo, commit_to_info, is_binary_bytes, list_branches, list_tags, open_gix,
    resolve_commit_oid,
};
use crate::git::write::{ReleaseInfo, hydrate_release_links, list_releases};
use crate::radicle::{CobStore, IssueState, PatchState};
use crate::store::{CiStatusRecord, RepoRecord};

/// Language share computed from blob byte sizes at HEAD.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LanguageStat {
    /// Human-readable language name.
    pub language: String,
    /// Hex display color (e.g. `#b380ff` for FOL).
    pub color: String,
    /// Total blob bytes attributed to this language.
    pub bytes: u64,
    /// Percentage of classified code bytes (`0.0..=100.0`).
    pub percentage: f64,
}

/// Complete single-call repository page summary for external GUIs and CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoSummary {
    /// Repository metadata record (sanitized for the caller).
    pub repo: RepoRecord,
    /// Whether the repository has zero commits on its default branch.
    pub empty: bool,
    /// Number of local branches.
    pub branch_count: usize,
    /// Number of Git tags.
    pub tag_count: usize,
    /// Number of commits reachable from HEAD (capped at 50,000 for speed).
    pub commit_count: usize,
    /// Latest commit on the default branch, if any.
    #[serde(default)]
    pub latest_commit: Option<CommitInfo>,
    /// Detected README filename in the root tree, if present.
    #[serde(default)]
    pub readme_path: Option<String>,
    /// UTF-8 content of the root README (capped at 512 KiB).
    #[serde(default)]
    pub readme_content: Option<String>,
    /// Language breakdown sorted descending by bytes.
    pub languages: Vec<LanguageStat>,
    /// Number of open native Radicle issues.
    pub open_issues: usize,
    /// Number of open/draft native Radicle patches.
    pub open_patches: usize,
    /// Most recent annotated tag release, if any.
    #[serde(default)]
    pub latest_release: Option<ReleaseInfo>,
    /// CI check statuses recorded against the latest commit SHA.
    pub latest_ci_statuses: Vec<CiStatusRecord>,
}

/// Computes a full repository summary directly in-process via `gix` using built-in language rules.
pub fn build_repo_summary(bare_dir: &Path, repo_record: RepoRecord) -> Result<RepoSummary> {
    build_repo_summary_with_registry(bare_dir, repo_record, &LanguageRegistry::builtin())
}

/// Computes a full repository summary using a loaded `LanguageRegistry` (`languages.toml` + grammars).
pub fn build_repo_summary_with_registry(
    bare_dir: &Path,
    repo_record: RepoRecord,
    registry: &LanguageRegistry,
) -> Result<RepoSummary> {
    let branches = list_branches(bare_dir).unwrap_or_default();
    let tags = list_tags(bare_dir).unwrap_or_default();
    let mut releases = list_releases(bare_dir).unwrap_or_default();
    hydrate_release_links(&mut releases, &repo_record.release_links);
    let open_issues = CobStore::list_issues(bare_dir, Some(IssueState::Open))
        .map(|v| v.len())
        .unwrap_or(0);
    let open_patches = CobStore::list_patches(bare_dir, None)
        .map(|v| {
            v.into_iter()
                .filter(|p| matches!(p.state, PatchState::Open | PatchState::Draft))
                .count()
        })
        .unwrap_or(0);

    let gix_repo = open_gix(bare_dir)?;
    let tip_oid = resolve_commit_oid(&gix_repo, Some(&repo_record.default_branch))
        .ok()
        .flatten()
        .or_else(|| resolve_commit_oid(&gix_repo, None).ok().flatten());

    let Some(oid) = tip_oid else {
        return Ok(RepoSummary {
            repo: repo_record,
            empty: true,
            branch_count: branches.len(),
            tag_count: tags.len(),
            commit_count: 0,
            latest_commit: None,
            readme_path: None,
            readme_content: None,
            languages: Vec::new(),
            open_issues,
            open_patches,
            latest_release: releases.into_iter().next(),
            latest_ci_statuses: Vec::new(),
        });
    };

    let commit = gix_repo
        .find_commit(oid)
        .map_err(|e| crate::error::VecoError::Git(e.to_string()))?;
    let latest_commit = commit_to_info(&commit)?;

    let mut commit_count = 0usize;
    if let Ok(walk) = gix_repo.rev_walk([oid]).all() {
        for item in walk {
            if item.is_ok() {
                commit_count += 1;
                if commit_count >= 50_000 {
                    break;
                }
            }
        }
    }

    let root_tree = commit
        .tree()
        .map_err(|e| crate::error::VecoError::Git(e.to_string()))?;

    let (readme_path, readme_content) = find_root_readme(&gix_repo, &root_tree);
    let gitattrs = load_root_gitattributes(&gix_repo, &root_tree);

    let mut lang_bytes: BTreeMap<String, (String, u64)> = BTreeMap::new();
    collect_language_bytes(
        &gix_repo,
        &root_tree,
        "",
        registry,
        gitattrs.as_ref(),
        &mut lang_bytes,
    );
    let total_bytes: u64 = lang_bytes.values().map(|(_, b)| *b).sum();
    let mut languages: Vec<LanguageStat> = lang_bytes
        .into_iter()
        .map(|(lang, (color, bytes))| LanguageStat {
            language: lang,
            color,
            bytes,
            percentage: if total_bytes > 0 {
                ((bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            },
        })
        .collect();
    languages.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.language.cmp(&b.language)));

    let latest_ci_statuses: Vec<CiStatusRecord> = repo_record
        .ci_statuses
        .iter()
        .filter(|s| s.commit == latest_commit.oid)
        .cloned()
        .collect();

    Ok(RepoSummary {
        repo: repo_record,
        empty: false,
        branch_count: branches.len(),
        tag_count: tags.len(),
        commit_count,
        latest_commit: Some(latest_commit),
        readme_path,
        readme_content,
        languages,
        open_issues,
        open_patches,
        latest_release: releases.into_iter().next(),
        latest_ci_statuses,
    })
}

fn load_root_gitattributes(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
) -> Option<GitAttributesRules> {
    let entry = tree.lookup_entry_by_path(".gitattributes").ok()??;
    if !matches!(
        entry.mode().kind(),
        EntryKind::Blob | EntryKind::BlobExecutable
    ) {
        return None;
    }
    let blob = repo.find_blob(entry.oid()).ok()?;
    let text = std::str::from_utf8(&blob.data).ok()?;
    Some(GitAttributesRules::parse(text))
}

fn find_root_readme(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
) -> (Option<String>, Option<String>) {
    const CANDIDATES: &[&str] = &[
        "README.md",
        "readme.md",
        "README.MD",
        "README.rst",
        "README.txt",
        "README",
    ];
    for name in CANDIDATES {
        if let Ok(Some(entry)) = tree.lookup_entry_by_path(name)
            && matches!(
                entry.mode().kind(),
                EntryKind::Blob | EntryKind::BlobExecutable
            )
            && let Ok(blob) = repo.find_blob(entry.oid())
            && !is_binary_bytes(&blob.data)
        {
            let slice = &blob.data[..blob.data.len().min(512 * 1024)];
            if let Ok(text) = std::str::from_utf8(slice) {
                return (Some((*name).to_string()), Some(text.to_string()));
            }
        }
    }
    (None, None)
}

fn collect_language_bytes(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
    prefix: &str,
    registry: &LanguageRegistry,
    attrs: Option<&GitAttributesRules>,
    acc: &mut BTreeMap<String, (String, u64)>,
) {
    for item in tree.iter() {
        let Ok(entry) = item else { continue };
        let name = entry.filename().to_str_lossy();
        let rel_path = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        if attrs.is_some_and(|a| a.is_ignored(&rel_path)) {
            continue;
        }
        match entry.mode().kind() {
            EntryKind::Tree => {
                if matches!(
                    name.as_ref(),
                    "vendor" | "node_modules" | "target" | ".git" | "dist"
                ) {
                    continue;
                }
                if let Ok(sub) = repo.find_tree(entry.oid()) {
                    collect_language_bytes(repo, &sub, &rel_path, registry, attrs, acc);
                }
            }
            EntryKind::Blob | EntryKind::BlobExecutable => {
                if let Some(lang) = registry.detect_for_path(&rel_path, attrs)
                    && let Ok(hdr) = repo.find_header(entry.oid())
                {
                    let slot = acc
                        .entry(lang.name.clone())
                        .or_insert_with(|| (lang.color.clone(), 0));
                    slot.1 += hdr.size();
                }
            }
            _ => {}
        }
    }
}
