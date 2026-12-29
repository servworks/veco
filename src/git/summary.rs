//! Single-call repository summary with extensible language breakdown, `.gitattributes`, README extraction, and counts.

use std::collections::BTreeMap;
use std::path::Path;

use chrono::{DateTime, TimeZone, Utc};
use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::git::lang::{GitAttributesRules, LanguageRegistry};
use crate::git::read::{
    CommitInfo, commit_to_info, is_binary_bytes, list_branches, list_tags, open_gix,
    resolve_commit_oid,
};
use crate::git::write::{ReleaseInfo, hydrate_release_links, hydrate_release_meta, list_releases};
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
    hydrate_release_meta(&mut releases, &repo_record.release_meta);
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

/// Cache format prefix for `RepoRecord::primary_language_oid`.
const PRIMARY_LANG_CACHE_PREFIX: &str = "v2:";

/// Formats a tip OID (or `"empty"`) as a versioned language cache key.
pub fn language_cache_key(oid_or_empty: &str) -> String {
    format!("{PRIMARY_LANG_CACHE_PREFIX}{oid_or_empty}")
}

/// Selects the primary language from byte counts, preferring programming languages unless markup/data is >= 90%.
pub fn select_primary_language(
    lang_bytes: &BTreeMap<String, (String, u64)>,
) -> Option<(String, String)> {
    let total_bytes: u64 = lang_bytes.values().map(|(_, b)| *b).sum();
    if total_bytes == 0 {
        return None;
    }
    let best_overall = lang_bytes
        .iter()
        .filter(|(_, (_, bytes))| *bytes > 0)
        .min_by(|(a_name, (_, a_bytes)), (b_name, (_, b_bytes))| {
            b_bytes.cmp(a_bytes).then_with(|| a_name.cmp(b_name))
        })?;
    let (top_name, (top_color, top_bytes)) = best_overall;
    if !crate::git::lang::is_markup_or_data_language(top_name) {
        return Some((top_name.clone(), top_color.clone()));
    }
    if (*top_bytes as u128) * 100 >= (total_bytes as u128) * 90 {
        return Some((top_name.clone(), top_color.clone()));
    }
    let best_code = lang_bytes
        .iter()
        .filter(|(name, (_, bytes))| {
            *bytes > 0 && !crate::git::lang::is_markup_or_data_language(name)
        })
        .min_by(|(a_name, (_, a_bytes)), (b_name, (_, b_bytes))| {
            b_bytes.cmp(a_bytes).then_with(|| a_name.cmp(b_name))
        });
    match best_code {
        Some((name, (color, _))) => Some((name.clone(), color.clone())),
        None => Some((top_name.clone(), top_color.clone())),
    }
}

/// Detected primary language and head commit marker for repository list caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryLanguageInfo {
    pub language: Option<String>,
    pub color: Option<String>,
    pub oid: String,
}

/// Detects the primary programming language at the repository's default branch tip.
pub fn detect_primary_language(
    bare_dir: &Path,
    default_branch: &str,
    registry: &LanguageRegistry,
) -> Result<PrimaryLanguageInfo> {
    let gix_repo = open_gix(bare_dir)?;
    let tip_oid = resolve_commit_oid(&gix_repo, Some(default_branch))
        .ok()
        .flatten()
        .or_else(|| resolve_commit_oid(&gix_repo, None).ok().flatten());
    let Some(oid) = tip_oid else {
        return Ok(PrimaryLanguageInfo {
            language: None,
            color: None,
            oid: language_cache_key("empty"),
        });
    };
    let commit = gix_repo
        .find_commit(oid)
        .map_err(|e| crate::error::VecoError::Git(e.to_string()))?;
    let root_tree = commit
        .tree()
        .map_err(|e| crate::error::VecoError::Git(e.to_string()))?;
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
    let (language, color) = match select_primary_language(&lang_bytes) {
        Some((name, color)) => (Some(name), Some(color)),
        None => (None, None),
    };
    Ok(PrimaryLanguageInfo {
        language,
        color,
        oid: language_cache_key(&oid.to_string()),
    })
}

/// Returns the latest commit timestamp across all local branches in an open bare repository.
pub fn detect_latest_commit_time_in_repo(
    gix_repo: &gix::Repository,
    default_branch: &str,
) -> Option<DateTime<Utc>> {
    let mut latest: Option<DateTime<Utc>> = None;
    if let Ok(refs) = gix_repo.references()
        && let Ok(iter) = refs.local_branches()
    {
        for item in iter.flatten() {
            let mut r = item;
            if let Ok(commit) = r.peel_to_commit()
                && let Ok(decoded) = commit.decode()
                && let Ok(committer) = decoded.committer()
                && let Some(dt) = Utc.timestamp_opt(committer.seconds(), 0).single()
            {
                latest = Some(match latest {
                    Some(prev) => prev.max(dt),
                    None => dt,
                });
            }
        }
    }
    if latest.is_some() {
        return latest;
    }
    let tip_oid = resolve_commit_oid(gix_repo, Some(default_branch))
        .ok()
        .flatten()
        .or_else(|| resolve_commit_oid(gix_repo, None).ok().flatten())?;
    let commit = gix_repo.find_commit(tip_oid).ok()?;
    let decoded = commit.decode().ok()?;
    let committer = decoded.committer().ok()?;
    Utc.timestamp_opt(committer.seconds(), 0).single()
}

/// Returns the latest commit timestamp across all local branches in a bare repository on disk.
pub fn detect_latest_commit_time(bare_dir: &Path, default_branch: &str) -> Option<DateTime<Utc>> {
    let gix_repo = open_gix(bare_dir).ok()?;
    detect_latest_commit_time_in_repo(&gix_repo, default_branch)
}

/// Refreshes a repository's cached primary language and latest commit timestamp when changed.
pub fn refresh_repo_language_cache_with_registry(
    cfg: &crate::config::VecoConfig,
    store: &crate::store::StateStore,
    repo: &RepoRecord,
    registry: &LanguageRegistry,
) -> Result<RepoRecord> {
    let Ok(rp) = crate::path::RepoPath::parse(&repo.path) else {
        return Ok(repo.clone());
    };
    let bare_dir = rp.bare_disk_path(&cfg.repos_dir);
    if !bare_dir.exists() {
        return Ok(repo.clone());
    }
    let gix_repo = open_gix(&bare_dir)?;
    let tip_oid = resolve_commit_oid(&gix_repo, Some(&repo.default_branch))
        .ok()
        .flatten()
        .or_else(|| resolve_commit_oid(&gix_repo, None).ok().flatten());
    let current_key = language_cache_key(
        &tip_oid
            .map(|o| o.to_string())
            .unwrap_or_else(|| "empty".to_string()),
    );
    let latest_pushed_at = detect_latest_commit_time_in_repo(&gix_repo, &repo.default_branch);
    if repo.primary_language_oid.as_deref() == Some(current_key.as_str()) {
        if repo.pushed_at == latest_pushed_at {
            return Ok(repo.clone());
        }
        return store.set_repo_pushed_at(repo.uuid, latest_pushed_at);
    }
    let info = detect_primary_language(&bare_dir, &repo.default_branch, registry)?;
    store.set_repo_language_cache(
        repo.uuid,
        info.language,
        info.color,
        Some(info.oid),
        latest_pushed_at,
    )
}

/// Refreshes a single repository's cached primary language using the configured registry.
pub fn refresh_repo_language_cache(
    cfg: &crate::config::VecoConfig,
    store: &crate::store::StateStore,
    repo: &RepoRecord,
) -> Result<RepoRecord> {
    let registry = LanguageRegistry::load(&cfg.state_dir)?;
    refresh_repo_language_cache_with_registry(cfg, store, repo, &registry)
}

/// Backfills and refreshes cached primary languages and commit timestamps across all repositories.
pub fn refresh_all_repo_language_caches(
    cfg: &crate::config::VecoConfig,
    store: &crate::store::StateStore,
) -> usize {
    let Ok(registry) = LanguageRegistry::load(&cfg.state_dir) else {
        return 0;
    };
    let Ok(repos) = store.list_repos() else {
        return 0;
    };
    let mut updated = 0usize;
    for repo in &repos {
        if let Ok(next) = refresh_repo_language_cache_with_registry(cfg, store, repo, &registry)
            && (next.primary_language_oid != repo.primary_language_oid
                || next.pushed_at != repo.pushed_at)
        {
            updated += 1;
        }
    }
    updated
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::VecoConfig;
    use crate::events::EventBus;
    use crate::git::RepoManager;
    use crate::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};
    use crate::path::RepoPath;
    use crate::store::StateStore;

    #[test]
    fn language_cache_populates_and_short_circuits_on_same_oid() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = VecoConfig {
            state_dir: tmp.path().join("state"),
            repos_dir: tmp.path().join("repos"),
            ..Default::default()
        };
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("alice", Some("Alice"), None, false, false)
            .unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::new(16));
        let rp = RepoPath::parse("alice/demo").unwrap();
        let rec = mgr
            .create_repo(&rp, Some(false), None, Some("main"))
            .unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);

        let empty_cached = refresh_repo_language_cache(&cfg, &store, &rec).unwrap();
        assert_eq!(empty_cached.primary_language, None);
        assert_eq!(empty_cached.pushed_at, None);
        assert_eq!(
            empty_cached.primary_language_oid.as_deref(),
            Some("v2:empty")
        );

        let author = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };
        let write_res = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/main.rs".into(),
                content: b"fn main() { println!(\"hello\"); }\n".to_vec(),
                message: "init rust".into(),
                author,
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let rust_cached = refresh_repo_language_cache(&cfg, &store, &empty_cached).unwrap();
        assert_eq!(rust_cached.primary_language.as_deref(), Some("Rust"));
        assert!(
            rust_cached
                .primary_language_color
                .as_deref()
                .is_some_and(|c| c.starts_with('#'))
        );
        assert_eq!(
            rust_cached.primary_language_oid.as_deref(),
            Some(language_cache_key(&write_res.commit_oid).as_str())
        );
        assert!(rust_cached.pushed_at.is_some());
        assert_eq!(rust_cached.updated_at, rec.updated_at);

        let silent = store
            .update_repo_silent(rust_cached.uuid, |r| {
                r.description = "silent check".into();
                Ok(())
            })
            .unwrap();
        assert_eq!(silent.updated_at, rec.updated_at);

        let unchanged = refresh_all_repo_language_caches(&cfg, &store);
        assert_eq!(unchanged, 0);
    }

    #[test]
    fn markup_language_requires_ninety_percent_when_code_exists() {
        let mut mostly_yaml = BTreeMap::new();
        mostly_yaml.insert("YAML".to_string(), ("#cb171e".to_string(), 800));
        mostly_yaml.insert("Rust".to_string(), ("#dea584".to_string(), 200));
        let picked = select_primary_language(&mostly_yaml).unwrap();
        assert_eq!(picked.0, "Rust");

        let mut overwhelming_yaml = BTreeMap::new();
        overwhelming_yaml.insert("YAML".to_string(), ("#cb171e".to_string(), 900));
        overwhelming_yaml.insert("Rust".to_string(), ("#dea584".to_string(), 100));
        let picked_markup = select_primary_language(&overwhelming_yaml).unwrap();
        assert_eq!(picked_markup.0, "YAML");

        let mut docs_only = BTreeMap::new();
        docs_only.insert("Markdown".to_string(), ("#083fa1".to_string(), 500));
        docs_only.insert("YAML".to_string(), ("#cb171e".to_string(), 100));
        let picked_docs = select_primary_language(&docs_only).unwrap();
        assert_eq!(picked_docs.0, "Markdown");
    }
}
