//! Repository intelligence: file evolution, ownership/churn, dependency graph, linked references, symbol search, release comparison, and repo health.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use chrono::{DateTime, Duration, TimeZone, Utc};
use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::acl::{AclEngine, AuthzRequest};
use crate::auth::Principal;
use crate::config::VecoConfig;
use crate::error::{Result, VecoError};
use crate::git::lang::LanguageRegistry;
use crate::git::read::{
    build_repo_pulse, commit_to_info, compare_revs, list_commits, list_tree, open_gix, read_blob,
    resolve_commit_oid,
};
use crate::git::symbols::{MAX_SYMBOL_BYTES, extract_symbols_with_registry};
use crate::path::RepoPath;
use crate::radicle::{CobStore, IssueState, PatchState};
use crate::store::{RepoRecord, StateStore};

const DEFAULT_EVOLUTION_LIMIT: usize = 200;
const MAX_EVOLUTION_LIMIT: usize = 2_000;
const DEFAULT_CHURN_COMMITS: usize = 500;
const MAX_CHURN_COMMITS: usize = 5_000;
const DEFAULT_HOTSPOTS_LIMIT: usize = 25;
const MAX_HOTSPOTS_LIMIT: usize = 200;
const DEFAULT_LINKED_REF_COMMITS: usize = 200;
const MAX_LINKED_REF_COMMITS: usize = 1_000;
const DEFAULT_SYMBOL_MAX_REPOS: usize = 50;
const MAX_SYMBOL_REPOS: usize = 500;
const DEFAULT_SYMBOL_MAX_FILES: usize = 250;
const MAX_SYMBOL_FILES: usize = 2_000;
const DEFAULT_SYMBOL_LIMIT: usize = 100;
const MAX_SYMBOL_LIMIT: usize = 1_000;
const MAX_SYMBOL_QUERY_BYTES: usize = 256;
const MAX_TREE_WALK_DEPTH: usize = 10;

// -----------------------------------------------------------------------------
// 1. File Evolution Timeline
// -----------------------------------------------------------------------------

/// Single commit entry in a file's rename-following history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEvolutionEntry {
    /// Full 40-character commit SHA.
    pub oid: String,
    /// Short 7-character commit SHA prefix.
    pub short_oid: String,
    /// Commit author name.
    pub author: String,
    /// Commit author timestamp.
    pub timestamp: DateTime<Utc>,
    /// First line of the commit message.
    pub subject: String,
    /// Repository-relative file path at this commit.
    pub path_at_commit: String,
    /// Previous repository-relative path before a rename, if renamed in this commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_path: Option<String>,
    /// Whether this commit renamed the file.
    pub renamed: bool,
    /// Number of lines added to the file in this commit.
    pub additions: usize,
    /// Number of lines deleted from the file in this commit.
    pub deletions: usize,
}

/// Rename-following file history timeline returned by `file_evolution`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEvolutionReport {
    /// Validated repository-relative target file path.
    pub path: String,
    /// Resolved revision label or commit SHA.
    pub rev: String,
    /// Ordered evolution entries from newest to oldest.
    pub entries: Vec<FileEvolutionEntry>,
}

/// Validates a repository-relative file path, rejecting traversal and unsafe components.
pub fn validate_repo_relative_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        return Err(VecoError::InvalidPath(format!(
            "invalid repository file path: {raw}"
        )));
    }
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg == ".git" {
            return Err(VecoError::InvalidPath(format!(
                "unsafe path component '{seg}' in '{raw}'"
            )));
        }
    }
    Ok(trimmed.to_string())
}

/// Follows a file's history across renames using `git log --follow --find-renames --numstat`.
pub fn file_evolution(
    bare_dir: &Path,
    rev: Option<&str>,
    file_path: &str,
    limit: usize,
) -> Result<FileEvolutionReport> {
    let clean_path = validate_repo_relative_path(file_path)?;
    let max_entries = if limit == 0 {
        DEFAULT_EVOLUTION_LIMIT
    } else {
        limit.min(MAX_EVOLUTION_LIMIT)
    };

    let repo = open_gix(bare_dir)?;
    let rev_label = rev
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let Some(tip_oid) = resolve_commit_oid(&repo, rev)? else {
        return Ok(FileEvolutionReport {
            path: clean_path,
            rev: rev_label.unwrap_or_else(|| "HEAD".to_string()),
            entries: Vec::new(),
        });
    };
    let resolved_oid = tip_oid.to_string();

    let out = Command::new("git")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("--git-dir")
        .arg(bare_dir)
        .args([
            "log",
            "--follow",
            "--find-renames",
            "--numstat",
            "--format=%x1e%H%x1f%an%x1f%at%x1f%s",
            "-n",
            &max_entries.to_string(),
            &resolved_oid,
            "--",
            &clean_path,
        ])
        .output()?;

    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git log --follow failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut entries = Vec::new();
    let mut tracked_path = clean_path.clone();

    for record in stdout.split('\x1e') {
        let trimmed = record.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut lines = trimmed.lines();
        let Some(header) = lines.next() else {
            continue;
        };
        let parts: Vec<&str> = header.split('\x1f').collect();
        if parts.len() < 4 {
            continue;
        }
        let oid = parts[0].trim().to_string();
        let short_oid = oid.chars().take(7).collect();
        let author = parts[1].to_string();
        let ts_secs = parts[2].trim().parse::<i64>().unwrap_or(0);
        let timestamp = Utc
            .timestamp_opt(ts_secs, 0)
            .single()
            .unwrap_or_else(Utc::now);
        let subject = parts[3].to_string();

        let mut additions = 0usize;
        let mut deletions = 0usize;
        let mut path_at_commit = tracked_path.clone();
        let mut previous_path: Option<String> = None;
        let mut renamed = false;

        for line in lines {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() == 3 && is_numstat_col(cols[0]) && is_numstat_col(cols[1]) {
                additions += cols[0].parse::<usize>().unwrap_or(0);
                deletions += cols[1].parse::<usize>().unwrap_or(0);
                if previous_path.is_none()
                    && let Some((old_p, new_p)) = parse_numstat_rename(cols[2])
                {
                    renamed = true;
                    previous_path = Some(old_p);
                    path_at_commit = new_p;
                } else if !cols[2].trim().is_empty() {
                    path_at_commit = collapse_slashes(cols[2].trim());
                }
            } else if cols.len() == 3 && (cols[0].starts_with('R') || cols[0].starts_with('C')) {
                renamed = cols[0].starts_with('R');
                previous_path = Some(cols[1].to_string());
                path_at_commit = cols[2].to_string();
            } else if cols.len() == 2
                && matches!(
                    cols[0].as_bytes().first().copied(),
                    Some(b'A' | b'M' | b'D' | b'T')
                )
            {
                path_at_commit = cols[1].to_string();
            }
        }

        if let Some(ref prev) = previous_path {
            tracked_path = prev.clone();
        } else {
            tracked_path = path_at_commit.clone();
        }

        entries.push(FileEvolutionEntry {
            oid,
            short_oid,
            author,
            timestamp,
            subject,
            path_at_commit,
            previous_path,
            renamed,
            additions,
            deletions,
        });
    }

    Ok(FileEvolutionReport {
        path: clean_path,
        rev: rev_label.unwrap_or(resolved_oid),
        entries,
    })
}

fn is_numstat_col(col: &str) -> bool {
    col == "-" || (!col.is_empty() && col.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_numstat_rename(raw: &str) -> Option<(String, String)> {
    if let (Some(open), Some(close)) = (raw.find('{'), raw.find('}'))
        && open < close
    {
        let inside = &raw[open + 1..close];
        if let Some((old_mid, new_mid)) = inside.split_once(" => ") {
            let prefix = &raw[..open];
            let suffix = &raw[close + 1..];
            let old_p = collapse_slashes(&format!("{prefix}{old_mid}{suffix}"));
            let new_p = collapse_slashes(&format!("{prefix}{new_mid}{suffix}"));
            return Some((old_p, new_p));
        }
    }
    if let Some((old_p, new_p)) = raw.split_once(" => ") {
        return Some((
            collapse_slashes(old_p.trim()),
            collapse_slashes(new_p.trim()),
        ));
    }
    None
}

fn normalize_numstat_path(raw: &str) -> String {
    match parse_numstat_rename(raw) {
        Some((_, new_p)) => new_p,
        None => collapse_slashes(raw.trim()),
    }
}

fn collapse_slashes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push(ch);
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out.trim_matches('/').to_string()
}

// -----------------------------------------------------------------------------
// 2. Ownership, Directory Activity Heatmap, Code Churn & Hotspots
// -----------------------------------------------------------------------------

/// Single parsed pattern rule from a `CODEOWNERS` file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeOwnerRule {
    /// File or directory glob pattern from `CODEOWNERS`.
    pub pattern: String,
    /// Declared owners (usernames, teams, or emails) matching this pattern.
    pub owners: Vec<String>,
}

/// Contributor share within a directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContributorShare {
    /// Contributor author name.
    pub author: String,
    /// Commits by this contributor touching the directory.
    pub commits: usize,
    /// Lines added plus deleted by this contributor in the directory.
    pub lines_touched: usize,
    /// Fraction of directory commits authored by this contributor (`0.0..=1.0`).
    pub commit_share: f64,
    /// Fraction of directory line churn authored by this contributor (`0.0..=1.0`).
    pub line_share: f64,
}

/// Per-directory contributor ownership and matching `CODEOWNERS` entries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DirectoryOwnership {
    /// Directory path relative to repository root (`"."` for repository root).
    pub directory: String,
    /// Total commits touching files under this directory.
    pub total_commits: usize,
    /// Total lines added plus deleted under this directory.
    pub total_lines_touched: usize,
    /// Contributors ordered descending by commit count and lines touched.
    pub contributors: Vec<ContributorShare>,
    /// Matching `CODEOWNERS` owners for this directory.
    #[serde(default)]
    pub codeowners: Vec<String>,
}

/// Directory-level commit activity entry for heatmaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryHeatmapEntry {
    /// Directory path relative to repository root (`"."` for repository root).
    pub directory: String,
    /// Total commits touching files under this directory.
    pub commits: usize,
    /// Distinct files touched under this directory.
    pub files_touched: usize,
    /// Timestamp of the most recent commit touching this directory.
    pub last_touched: DateTime<Utc>,
}

/// Chronological daily code churn bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChurnBucket {
    /// UTC calendar date (`YYYY-MM-DD`).
    pub date: String,
    /// Total lines added on this date.
    pub additions: usize,
    /// Total lines deleted on this date.
    pub deletions: usize,
    /// Number of commits on this date.
    pub commits: usize,
}

/// Frequently modified file hotspot summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileHotspot {
    /// Repository-relative file path.
    pub path: String,
    /// Number of commits modifying this file.
    pub commits: usize,
    /// Total lines added across scanned history.
    pub additions: usize,
    /// Total lines deleted across scanned history.
    pub deletions: usize,
    /// Number of distinct authors who touched this file.
    pub distinct_authors: usize,
}

/// Combined ownership, directory heatmap, churn series, and hotspots report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OwnershipAndChurnReport {
    /// Resolved revision label or commit SHA.
    pub rev: String,
    /// Number of commits scanned (bounded by `max_commits`).
    pub scanned_commits: usize,
    /// Detected `CODEOWNERS` path, if present at `rev`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codeowners_path: Option<String>,
    /// Parsed `CODEOWNERS` rules.
    #[serde(default)]
    pub codeowners_rules: Vec<CodeOwnerRule>,
    /// Directory ownership breakdown.
    pub dir_ownership: Vec<DirectoryOwnership>,
    /// Directory activity heatmap entries.
    pub dir_heatmap: Vec<DirectoryHeatmapEntry>,
    /// Chronological daily code churn buckets (`YYYY-MM-DD`).
    pub churn_series: Vec<ChurnBucket>,
    /// Top most frequently modified files.
    pub hotspots: Vec<FileHotspot>,
}

#[derive(Default)]
struct DirAcc {
    commits: usize,
    lines: usize,
    files: HashSet<String>,
    last_touched: Option<DateTime<Utc>>,
    authors: HashMap<String, (usize, usize)>,
}

#[derive(Default)]
struct FileAcc {
    commits: usize,
    additions: usize,
    deletions: usize,
    authors: HashSet<String>,
}

/// Parses `CODEOWNERS` and scans bounded commit history for ownership, directory heatmap, churn, and hotspots.
pub fn repo_ownership_and_churn(
    bare_dir: &Path,
    rev: Option<&str>,
    max_commits: usize,
    top_hotspots: usize,
) -> Result<OwnershipAndChurnReport> {
    let commit_cap = if max_commits == 0 {
        DEFAULT_CHURN_COMMITS
    } else {
        max_commits.min(MAX_CHURN_COMMITS)
    };
    let hotspot_cap = if top_hotspots == 0 {
        DEFAULT_HOTSPOTS_LIMIT
    } else {
        top_hotspots.min(MAX_HOTSPOTS_LIMIT)
    };

    let repo = open_gix(bare_dir)?;
    let rev_label = rev
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let Some(tip_oid) = resolve_commit_oid(&repo, rev)? else {
        return Ok(OwnershipAndChurnReport {
            rev: rev_label.unwrap_or_else(|| "HEAD".to_string()),
            scanned_commits: 0,
            codeowners_path: None,
            codeowners_rules: Vec::new(),
            dir_ownership: Vec::new(),
            dir_heatmap: Vec::new(),
            churn_series: Vec::new(),
            hotspots: Vec::new(),
        });
    };
    let resolved_oid = tip_oid.to_string();

    let (codeowners_path, codeowners_rules) = load_codeowners(bare_dir, &resolved_oid);

    let out = Command::new("git")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("--git-dir")
        .arg(bare_dir)
        .args([
            "log",
            "-n",
            &commit_cap.to_string(),
            "--numstat",
            "--format=%x1e%H%x1f%an%x1f%at",
            &resolved_oid,
        ])
        .output()?;

    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git log --numstat failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut scanned_commits = 0usize;
    let mut dirs: HashMap<String, DirAcc> = HashMap::new();
    let mut files: HashMap<String, FileAcc> = HashMap::new();
    let mut churn_by_day: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();

    for record in stdout.split('\x1e') {
        let trimmed = record.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut lines = trimmed.lines();
        let Some(header) = lines.next() else {
            continue;
        };
        let parts: Vec<&str> = header.split('\x1f').collect();
        if parts.len() < 3 {
            continue;
        }
        scanned_commits += 1;
        let author = parts[1].trim().to_string();
        let ts_secs = parts[2].trim().parse::<i64>().unwrap_or(0);
        let timestamp = Utc
            .timestamp_opt(ts_secs, 0)
            .single()
            .unwrap_or_else(Utc::now);
        let date_key = timestamp.format("%Y-%m-%d").to_string();

        let mut commit_adds = 0usize;
        let mut commit_dels = 0usize;
        let mut touched_dirs: HashSet<String> = HashSet::new();

        for line in lines {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() != 3 || !is_numstat_col(cols[0]) || !is_numstat_col(cols[1]) {
                continue;
            }
            let add = cols[0].parse::<usize>().unwrap_or(0);
            let del = cols[1].parse::<usize>().unwrap_or(0);
            let path = normalize_numstat_path(cols[2]);
            if path.is_empty() {
                continue;
            }

            commit_adds += add;
            commit_dels += del;

            let f_acc = files.entry(path.clone()).or_default();
            f_acc.commits += 1;
            f_acc.additions += add;
            f_acc.deletions += del;
            f_acc.authors.insert(author.clone());

            for dir_key in directory_buckets_for_file(&path) {
                let d_acc = dirs.entry(dir_key.clone()).or_default();
                d_acc.lines += add + del;
                d_acc.files.insert(path.clone());
                let author_entry = d_acc.authors.entry(author.clone()).or_insert((0, 0));
                author_entry.1 += add + del;
                if touched_dirs.insert(dir_key) {
                    d_acc.commits += 1;
                    author_entry.0 += 1;
                    if d_acc.last_touched.is_none_or(|prev| timestamp > prev) {
                        d_acc.last_touched = Some(timestamp);
                    }
                }
            }
        }

        let day = churn_by_day.entry(date_key).or_insert((0, 0, 0));
        day.0 += commit_adds;
        day.1 += commit_dels;
        day.2 += 1;
    }

    let mut dir_ownership = Vec::with_capacity(dirs.len());
    let mut dir_heatmap = Vec::with_capacity(dirs.len());

    for (dir_name, acc) in dirs {
        let mut contributors: Vec<ContributorShare> = acc
            .authors
            .into_iter()
            .map(|(author, (commits, lines_touched))| {
                let commit_share = if acc.commits > 0 {
                    commits as f64 / acc.commits as f64
                } else {
                    0.0
                };
                let line_share = if acc.lines > 0 {
                    lines_touched as f64 / acc.lines as f64
                } else {
                    0.0
                };
                ContributorShare {
                    author,
                    commits,
                    lines_touched,
                    commit_share,
                    line_share,
                }
            })
            .collect();
        contributors.sort_by(|a, b| {
            b.commits
                .cmp(&a.commits)
                .then(b.lines_touched.cmp(&a.lines_touched))
                .then(a.author.cmp(&b.author))
        });

        let matched_owners = match_codeowners_for_dir(&codeowners_rules, &dir_name);
        dir_ownership.push(DirectoryOwnership {
            directory: dir_name.clone(),
            total_commits: acc.commits,
            total_lines_touched: acc.lines,
            contributors,
            codeowners: matched_owners,
        });

        if let Some(last_touched) = acc.last_touched {
            dir_heatmap.push(DirectoryHeatmapEntry {
                directory: dir_name,
                commits: acc.commits,
                files_touched: acc.files.len(),
                last_touched,
            });
        }
    }

    dir_ownership.sort_by(|a, b| {
        b.total_commits
            .cmp(&a.total_commits)
            .then(b.total_lines_touched.cmp(&a.total_lines_touched))
            .then(a.directory.cmp(&b.directory))
    });
    dir_heatmap.sort_by(|a, b| {
        b.commits
            .cmp(&a.commits)
            .then(b.last_touched.cmp(&a.last_touched))
            .then(a.directory.cmp(&b.directory))
    });

    let churn_series = churn_by_day
        .into_iter()
        .map(|(date, (additions, deletions, commits))| ChurnBucket {
            date,
            additions,
            deletions,
            commits,
        })
        .collect();

    let mut hotspots: Vec<FileHotspot> = files
        .into_iter()
        .map(|(path, acc)| FileHotspot {
            path,
            commits: acc.commits,
            additions: acc.additions,
            deletions: acc.deletions,
            distinct_authors: acc.authors.len(),
        })
        .collect();
    hotspots.sort_by(|a, b| {
        b.commits
            .cmp(&a.commits)
            .then((b.additions + b.deletions).cmp(&(a.additions + a.deletions)))
            .then(a.path.cmp(&b.path))
    });
    hotspots.truncate(hotspot_cap);

    Ok(OwnershipAndChurnReport {
        rev: rev_label.unwrap_or(resolved_oid),
        scanned_commits,
        codeowners_path,
        codeowners_rules,
        dir_ownership,
        dir_heatmap,
        churn_series,
        hotspots,
    })
}

fn directory_buckets_for_file(file_path: &str) -> Vec<String> {
    let Some((parent, _)) = file_path.rsplit_once('/') else {
        return vec![".".to_string()];
    };
    let mut out = vec![parent.to_string()];
    if let Some((top, _)) = parent.split_once('/')
        && top != parent
    {
        out.push(top.to_string());
    }
    out
}

/// Loads and parses `CODEOWNERS` (checking `CODEOWNERS`, `.github/CODEOWNERS`, `docs/CODEOWNERS`) at `rev`.
pub fn load_codeowners(bare_dir: &Path, rev: &str) -> (Option<String>, Vec<CodeOwnerRule>) {
    for candidate in ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"] {
        if let Ok(blob) = read_blob(bare_dir, Some(rev), candidate)
            && !blob.is_binary
            && let Some(text) = blob.text.as_deref()
        {
            return (Some(candidate.to_string()), parse_codeowners(text));
        }
    }
    (None, Vec::new())
}

/// Evaluates `CODEOWNERS` rules against a specific repository-relative file path (last matching rule wins).
pub fn match_codeowners_for_file(rules: &[CodeOwnerRule], file_path: &str) -> Vec<String> {
    let clean = file_path.trim().trim_start_matches('/');
    let dir = clean.rsplit_once('/').map(|(d, _)| d).unwrap_or(".");
    let mut matched = Vec::new();
    for rule in rules {
        if codeowners_pattern_matches(&rule.pattern, dir, clean) {
            matched = rule.owners.clone();
        }
    }
    matched
}

/// Parses `CODEOWNERS` text into ordered pattern-to-owner rules.
pub fn parse_codeowners(content: &str) -> Vec<CodeOwnerRule> {
    let mut rules = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = Vec::new();
        for tok in line.split_whitespace() {
            if tok.starts_with('#') {
                break;
            }
            tokens.push(tok);
        }
        if tokens.len() < 2 {
            continue;
        }
        let pattern = tokens[0].to_string();
        let owners = tokens[1..].iter().map(|s| (*s).to_string()).collect();
        rules.push(CodeOwnerRule { pattern, owners });
    }
    rules
}

fn match_codeowners_for_dir(rules: &[CodeOwnerRule], dir: &str) -> Vec<String> {
    let mut matched = Vec::new();
    let probe_file = if dir == "." {
        "file".to_string()
    } else {
        format!("{dir}/file")
    };
    for rule in rules {
        if codeowners_pattern_matches(&rule.pattern, dir, &probe_file) {
            matched = rule.owners.clone();
        }
    }
    matched
}

fn codeowners_pattern_matches(pattern: &str, dir: &str, probe_file: &str) -> bool {
    let pat = pattern.trim();
    if pat == "*" || pat == "/**" || pat == "**" {
        return true;
    }
    let anchored = pat.starts_with('/');
    let trimmed = pat.trim_start_matches('/');
    let candidates = if trimmed.ends_with('/') {
        let base = trimmed.trim_end_matches('/');
        if anchored {
            vec![format!("{base}/**"), base.to_string()]
        } else {
            vec![
                format!("{base}/**"),
                format!("**/{base}/**"),
                base.to_string(),
                format!("**/{base}"),
            ]
        }
    } else if anchored || trimmed.contains('/') {
        vec![trimmed.to_string(), format!("{trimmed}/**")]
    } else if !trimmed.contains(['*', '?', '[']) {
        vec![
            trimmed.to_string(),
            format!("**/{trimmed}"),
            format!("{trimmed}/**"),
            format!("**/{trimmed}/**"),
        ]
    } else {
        vec![trimmed.to_string(), format!("**/{trimmed}")]
    };

    for glob_pat in candidates {
        if let Ok(glob) = globset::GlobBuilder::new(&glob_pat)
            .literal_separator(true)
            .build()
        {
            let matcher = glob.compile_matcher();
            if matcher.is_match(probe_file) || (dir != "." && matcher.is_match(dir)) {
                return true;
            }
        }
    }
    false
}

// -----------------------------------------------------------------------------
// 3. Cross-Repo Dependency Graph (ACL-Filtered)
// -----------------------------------------------------------------------------

/// ACL-visible repository node in the cross-repo dependency graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyNode {
    /// Repository UUID.
    pub repo_uuid: Uuid,
    /// Canonical repository path.
    pub repo_path: String,
    /// Manifest files detected and parsed at HEAD.
    pub manifests: Vec<String>,
    /// Package or module names declared by this repository.
    pub declared_packages: Vec<String>,
}

/// Dependency edge declared by a visible repository's manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    /// Source repository canonical path.
    pub from_repo: String,
    /// Source manifest filename (e.g. `Cargo.toml`, `flake.nix`).
    pub manifest: String,
    /// Package ecosystem (`cargo`, `nix`, `npm`, `go`, `python`).
    pub ecosystem: String,
    /// Manifest section or scope (`dependencies`, `dev-dependencies`, `inputs`, `require`).
    pub section: String,
    /// Declared dependency package or input name.
    pub package: String,
    /// Optional version requirement or URL from the source manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<String>,
    /// Resolved internal target repository path (populated ONLY when ACL-visible to `viewer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_repo: Option<String>,
    /// Resolved internal target repository UUID (populated ONLY when ACL-visible to `viewer`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_repo_uuid: Option<Uuid>,
    /// Whether this dependency resolved to a visible internal repository.
    pub internal: bool,
}

/// Cross-repository dependency graph computed strictly over ACL-visible repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraph {
    /// Visible repository nodes.
    pub nodes: Vec<DependencyNode>,
    /// Dependency edges across visible repositories (inaccessible targets are never resolved).
    pub edges: Vec<DependencyEdge>,
}

struct ParsedManifest {
    manifest: String,
    declared: Vec<String>,
    deps: Vec<RawDep>,
}

struct RawDep {
    manifest: String,
    ecosystem: String,
    section: String,
    package: String,
    spec: Option<String>,
}

/// Builds a cross-repo dependency graph strictly over repositories where `viewer` holds `repo:read`.
pub fn dependency_graph(
    cfg: &VecoConfig,
    store: &StateStore,
    acl: &AclEngine,
    viewer: &Principal,
    repo_filter: Option<&RepoPath>,
) -> Result<DependencyGraph> {
    if let Some(target_rp) = repo_filter {
        let parent = target_rp.parent_repo();
        let rec = store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        if !can_read_repo(acl, viewer, &parent, Some(rec))? {
            return Err(VecoError::Forbidden(format!(
                "read access denied for {parent}"
            )));
        }
    }

    let all_repos = store.list_repos()?;
    let mut visible_repos = Vec::new();
    for repo in all_repos {
        let Ok(rp) = RepoPath::parse(&repo.path) else {
            continue;
        };
        if can_read_repo(acl, viewer, &rp, Some(repo.clone()))? {
            visible_repos.push((rp, repo));
        }
    }

    type ParsedRepoDeps = (RepoRecord, Vec<String>, Vec<String>, Vec<RawDep>);
    let mut parsed_per_repo: Vec<ParsedRepoDeps> = Vec::new();
    let mut path_lookup: HashMap<String, (Uuid, String)> = HashMap::new();
    let mut pkg_lookup: HashMap<String, Vec<(Uuid, String)>> = HashMap::new();

    for (rp, repo) in visible_repos {
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let parsed = parse_repo_manifests(&bare);

        let mut manifests = Vec::new();
        let mut declared = BTreeSet::new();
        let mut deps = Vec::new();
        for pm in parsed {
            manifests.push(pm.manifest);
            for d in pm.declared {
                declared.insert(d);
            }
            deps.extend(pm.deps);
        }

        let declared_vec: Vec<String> = declared.into_iter().collect();
        path_lookup.insert(
            repo.path.to_ascii_lowercase(),
            (repo.uuid, repo.path.clone()),
        );
        for pkg in &declared_vec {
            pkg_lookup
                .entry(pkg.to_ascii_lowercase())
                .or_default()
                .push((repo.uuid, repo.path.clone()));
        }
        let leaf = rp.name().to_lower();
        pkg_lookup
            .entry(leaf)
            .or_default()
            .push((repo.uuid, repo.path.clone()));

        parsed_per_repo.push((repo, manifests, declared_vec, deps));
    }

    let filter_canon = repo_filter.map(|rp| rp.parent_repo().canonical().to_ascii_lowercase());
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    for (repo, manifests, declared_packages, deps) in parsed_per_repo {
        let include_edges = filter_canon
            .as_deref()
            .is_none_or(|f| repo.path.eq_ignore_ascii_case(f));

        if !include_edges {
            continue;
        }

        for dep in deps {
            let resolved = resolve_visible_target(
                repo.uuid,
                &dep.package,
                dep.spec.as_deref(),
                &path_lookup,
                &pkg_lookup,
            );
            let (target_repo, target_repo_uuid, internal) = match resolved {
                Some((uuid, path)) => (Some(path), Some(uuid), true),
                None => (None, None, false),
            };
            edges.push(DependencyEdge {
                from_repo: repo.path.clone(),
                manifest: dep.manifest,
                ecosystem: dep.ecosystem,
                section: dep.section,
                package: dep.package,
                spec: dep.spec,
                target_repo,
                target_repo_uuid,
                internal,
            });
        }

        nodes.push(DependencyNode {
            repo_uuid: repo.uuid,
            repo_path: repo.path,
            manifests,
            declared_packages,
        });
    }

    nodes.sort_by(|a, b| a.repo_path.cmp(&b.repo_path));
    edges.sort_by(|a, b| {
        a.from_repo
            .cmp(&b.from_repo)
            .then(a.manifest.cmp(&b.manifest))
            .then(a.package.cmp(&b.package))
    });

    Ok(DependencyGraph { nodes, edges })
}

fn can_read_repo(
    acl: &AclEngine,
    viewer: &Principal,
    path: &RepoPath,
    repo: Option<RepoRecord>,
) -> Result<bool> {
    let decision = acl.evaluate(&AuthzRequest {
        principal: viewer.clone(),
        action: "repo:read".to_string(),
        path: path.parent_repo(),
        ref_name: None,
        repo,
    })?;
    Ok(decision.allowed)
}

fn resolve_visible_target(
    source_uuid: Uuid,
    package: &str,
    spec: Option<&str>,
    path_lookup: &HashMap<String, (Uuid, String)>,
    pkg_lookup: &HashMap<String, Vec<(Uuid, String)>>,
) -> Option<(Uuid, String)> {
    if let Some(raw_spec) = spec
        && let Some(candidate) = extract_repo_path_from_url(raw_spec)
        && let Some((uuid, path)) = path_lookup.get(&candidate.to_ascii_lowercase())
        && *uuid != source_uuid
    {
        return Some((*uuid, path.clone()));
    }

    let pkg_lower = package.trim().to_ascii_lowercase();
    if let Some((uuid, path)) = path_lookup.get(&pkg_lower)
        && *uuid != source_uuid
    {
        return Some((*uuid, path.clone()));
    }

    if let Some(candidate) = extract_repo_path_from_go_module(&pkg_lower)
        && let Some((uuid, path)) = path_lookup.get(&candidate)
        && *uuid != source_uuid
    {
        return Some((*uuid, path.clone()));
    }

    if let Some(matches) = pkg_lookup.get(&pkg_lower) {
        let non_self: Vec<&(Uuid, String)> = matches
            .iter()
            .filter(|(uuid, _)| *uuid != source_uuid)
            .collect();
        let mut unique = BTreeMap::new();
        for (uuid, path) in non_self {
            unique.insert(*uuid, path.clone());
        }
        if unique.len() == 1
            && let Some((uuid, path)) = unique.into_iter().next()
        {
            return Some((uuid, path));
        }
    }

    None
}

fn extract_repo_path_from_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("git+")
        .or_else(|| trimmed.strip_prefix("github:"))
        .or_else(|| trimmed.strip_prefix("gitlab:"))
        .or_else(|| trimmed.strip_prefix("sourcehut:"))
        .unwrap_or(trimmed);

    if trimmed.starts_with("github:") || trimmed.starts_with("gitlab:") {
        let without_ref = stripped.split(['?', '#']).next().unwrap_or(stripped);
        let segs: Vec<&str> = without_ref.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 2 {
            let clean = format!("{}/{}", segs[0], segs[1].trim_end_matches(".git"));
            return Some(clean);
        }
    }

    if let Ok(parsed) = url::Url::parse(stripped) {
        let path = parsed
            .path()
            .trim_matches('/')
            .trim_end_matches(".git")
            .to_string();
        if path.contains('/') {
            return Some(path);
        }
    }

    if let Some((_, after_colon)) = stripped.split_once(':')
        && stripped.contains('@')
    {
        let clean = after_colon
            .trim_matches('/')
            .trim_end_matches(".git")
            .to_string();
        if clean.contains('/') {
            return Some(clean);
        }
    }

    None
}

fn extract_repo_path_from_go_module(module: &str) -> Option<String> {
    let mut parts = module.split('/');
    let host = parts.next()?;
    if !host.contains('.') {
        return None;
    }
    let rest: Vec<&str> = parts.filter(|s| !s.is_empty()).collect();
    if rest.len() >= 2 {
        Some(rest.join("/"))
    } else {
        None
    }
}

fn parse_repo_manifests(bare_dir: &Path) -> Vec<ParsedManifest> {
    let mut out = Vec::new();
    if let Ok(blob) = read_blob(bare_dir, None, "Cargo.toml")
        && let Some(text) = blob.text.as_deref()
    {
        out.push(parse_cargo_toml(text));
    }
    if let Ok(blob) = read_blob(bare_dir, None, "flake.nix")
        && let Some(text) = blob.text.as_deref()
    {
        out.push(parse_flake_nix(text));
    }
    if let Ok(blob) = read_blob(bare_dir, None, "package.json")
        && let Some(text) = blob.text.as_deref()
    {
        out.push(parse_package_json(text));
    }
    if let Ok(blob) = read_blob(bare_dir, None, "go.mod")
        && let Some(text) = blob.text.as_deref()
    {
        out.push(parse_go_mod(text));
    }
    if let Ok(blob) = read_blob(bare_dir, None, "pyproject.toml")
        && let Some(text) = blob.text.as_deref()
    {
        out.push(parse_pyproject_toml(text));
    }
    out
}

fn parse_cargo_toml(text: &str) -> ParsedManifest {
    let mut declared = Vec::new();
    let mut deps = Vec::new();
    if let Ok(doc) = toml::from_str::<toml::Value>(text) {
        if let Some(name) = doc
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
        {
            declared.push(name.to_string());
        }
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(table) = doc.get(section).and_then(|v| v.as_table()) {
                collect_cargo_dep_table(table, section, &mut deps);
            }
        }
        if let Some(table) = doc
            .get("workspace")
            .and_then(|w| w.get("dependencies"))
            .and_then(|v| v.as_table())
        {
            collect_cargo_dep_table(table, "workspace.dependencies", &mut deps);
        }
    }
    ParsedManifest {
        manifest: "Cargo.toml".to_string(),
        declared,
        deps,
    }
}

fn collect_cargo_dep_table(
    table: &toml::map::Map<String, toml::Value>,
    section: &str,
    deps: &mut Vec<RawDep>,
) {
    for (key, val) in table {
        let (pkg_name, spec) = match val {
            toml::Value::String(ver) => (key.clone(), Some(ver.clone())),
            toml::Value::Table(t) => {
                let pkg = t
                    .get("package")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| key.clone());
                let spec = t
                    .get("git")
                    .and_then(|v| v.as_str())
                    .or_else(|| t.get("path").and_then(|v| v.as_str()))
                    .or_else(|| t.get("version").and_then(|v| v.as_str()))
                    .map(ToString::to_string);
                (pkg, spec)
            }
            _ => (key.clone(), None),
        };
        deps.push(RawDep {
            manifest: "Cargo.toml".to_string(),
            ecosystem: "cargo".to_string(),
            section: section.to_string(),
            package: pkg_name,
            spec,
        });
    }
}

fn flake_flat_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"inputs\.([A-Za-z0-9_-]+)\.url\s*=\s*"([^"]+)""#).ok())
        .as_ref()
}

fn flake_nested_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?m)^\s*([A-Za-z0-9_-]+)\s*=\s*\{[^{}]*?\burl\s*=\s*"([^"]+)""#).ok()
    })
    .as_ref()
}

fn flake_short_nested_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?m)^\s*([A-Za-z0-9_-]+)\.url\s*=\s*"([^"]+)""#).ok())
        .as_ref()
}

fn parse_flake_nix(text: &str) -> ParsedManifest {
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for re in [
        flake_flat_regex(),
        flake_nested_regex(),
        flake_short_nested_regex(),
    ]
    .into_iter()
    .flatten()
    {
        for cap in re.captures_iter(text) {
            if let (Some(name), Some(url)) = (cap.get(1), cap.get(2)) {
                let n = name.as_str().trim();
                let u = url.as_str().trim();
                if !n.is_empty() && n != "inputs" && !u.is_empty() {
                    seen.insert((n.to_string(), u.to_string()));
                }
            }
        }
    }

    let deps = seen
        .into_iter()
        .map(|(package, url)| RawDep {
            manifest: "flake.nix".to_string(),
            ecosystem: "nix".to_string(),
            section: "inputs".to_string(),
            package,
            spec: Some(url),
        })
        .collect();

    ParsedManifest {
        manifest: "flake.nix".to_string(),
        declared: Vec::new(),
        deps,
    }
}

fn parse_package_json(text: &str) -> ParsedManifest {
    let mut declared = Vec::new();
    let mut deps = Vec::new();
    if let Ok(doc) = serde_json::from_str::<serde_json::Value>(text) {
        if let Some(name) = doc.get("name").and_then(|v| v.as_str()) {
            declared.push(name.to_string());
        }
        for section in ["dependencies", "devDependencies", "peerDependencies"] {
            if let Some(obj) = doc.get(section).and_then(|v| v.as_object()) {
                for (pkg, val) in obj {
                    deps.push(RawDep {
                        manifest: "package.json".to_string(),
                        ecosystem: "npm".to_string(),
                        section: section.to_string(),
                        package: pkg.clone(),
                        spec: val.as_str().map(ToString::to_string),
                    });
                }
            }
        }
    }
    ParsedManifest {
        manifest: "package.json".to_string(),
        declared,
        deps,
    }
}

fn parse_go_mod(text: &str) -> ParsedManifest {
    let mut declared = Vec::new();
    let mut deps = Vec::new();
    let mut in_require_block = false;

    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("module ") {
            let mod_name = rest.trim().trim_matches('"');
            if !mod_name.is_empty() {
                declared.push(mod_name.to_string());
            }
            continue;
        }
        if line == "require (" || line.starts_with("require (") {
            in_require_block = true;
            continue;
        }
        if in_require_block {
            if line == ")" {
                in_require_block = false;
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                deps.push(RawDep {
                    manifest: "go.mod".to_string(),
                    ecosystem: "go".to_string(),
                    section: "require".to_string(),
                    package: parts[0].trim_matches('"').to_string(),
                    spec: Some(parts[1].to_string()),
                });
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("require ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 2 {
                deps.push(RawDep {
                    manifest: "go.mod".to_string(),
                    ecosystem: "go".to_string(),
                    section: "require".to_string(),
                    package: parts[0].trim_matches('"').to_string(),
                    spec: Some(parts[1].to_string()),
                });
            }
        }
    }

    ParsedManifest {
        manifest: "go.mod".to_string(),
        declared,
        deps,
    }
}

fn parse_pyproject_toml(text: &str) -> ParsedManifest {
    let mut declared = Vec::new();
    let mut deps = Vec::new();
    if let Ok(doc) = toml::from_str::<toml::Value>(text) {
        if let Some(name) = doc
            .get("project")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
        {
            declared.push(name.to_string());
        } else if let Some(name) = doc
            .get("tool")
            .and_then(|t| t.get("poetry"))
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
        {
            declared.push(name.to_string());
        }

        if let Some(arr) = doc
            .get("project")
            .and_then(|p| p.get("dependencies"))
            .and_then(|d| d.as_array())
        {
            for item in arr {
                if let Some(raw) = item.as_str()
                    && let Some((pkg, spec)) = parse_pep508_dep(raw)
                {
                    deps.push(RawDep {
                        manifest: "pyproject.toml".to_string(),
                        ecosystem: "python".to_string(),
                        section: "project.dependencies".to_string(),
                        package: pkg,
                        spec,
                    });
                }
            }
        }

        if let Some(opt_tbl) = doc
            .get("project")
            .and_then(|p| p.get("optional-dependencies"))
            .and_then(|d| d.as_table())
        {
            for (group, val) in opt_tbl {
                if let Some(arr) = val.as_array() {
                    for item in arr {
                        if let Some(raw) = item.as_str()
                            && let Some((pkg, spec)) = parse_pep508_dep(raw)
                        {
                            deps.push(RawDep {
                                manifest: "pyproject.toml".to_string(),
                                ecosystem: "python".to_string(),
                                section: format!("project.optional-dependencies.{group}"),
                                package: pkg,
                                spec,
                            });
                        }
                    }
                }
            }
        }

        if let Some(poetry_deps) = doc
            .get("tool")
            .and_then(|t| t.get("poetry"))
            .and_then(|p| p.get("dependencies"))
            .and_then(|d| d.as_table())
        {
            for (pkg, val) in poetry_deps {
                if pkg.eq_ignore_ascii_case("python") {
                    continue;
                }
                let spec = match val {
                    toml::Value::String(v) => Some(v.clone()),
                    toml::Value::Table(t) => t
                        .get("git")
                        .and_then(|v| v.as_str())
                        .or_else(|| t.get("version").and_then(|v| v.as_str()))
                        .map(ToString::to_string),
                    _ => None,
                };
                deps.push(RawDep {
                    manifest: "pyproject.toml".to_string(),
                    ecosystem: "python".to_string(),
                    section: "tool.poetry.dependencies".to_string(),
                    package: pkg.clone(),
                    spec,
                });
            }
        }
    }

    ParsedManifest {
        manifest: "pyproject.toml".to_string(),
        declared,
        deps,
    }
}

fn parse_pep508_dep(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((left, right)) = trimmed.split_once('@') {
        let name = left.split('[').next().unwrap_or(left).trim();
        if name.is_empty() {
            return None;
        }
        let spec = right.trim();
        return Some((
            name.to_string(),
            if spec.is_empty() {
                None
            } else {
                Some(spec.to_string())
            },
        ));
    }
    let split_idx = trimmed
        .find(['[', '=', '<', '>', '!', '~', ';', ' '])
        .unwrap_or(trimmed.len());
    let name = trimmed[..split_idx].trim();
    if name.is_empty() {
        return None;
    }
    let rest = trimmed[split_idx..].trim();
    Some((
        name.to_string(),
        if rest.is_empty() {
            None
        } else {
            Some(rest.to_string())
        },
    ))
}

// -----------------------------------------------------------------------------
// 4. Linked References (ACL-Filtered Cross-Repo & Intra-Repo)
// -----------------------------------------------------------------------------

/// Single resolved reference between issues, patches, and commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedReference {
    /// Source entity kind (`issue`, `patch`, or `commit`).
    pub source_kind: String,
    /// Source identifier (`#N`, `!N`, or short commit SHA).
    pub source_id: String,
    /// Source repository canonical path.
    pub source_repo: String,
    /// Target entity kind (`issue`, `patch`, or `commit`).
    pub target_kind: String,
    /// Target identifier (`#N`, `!N`, or commit SHA).
    pub target_id: String,
    /// Target repository canonical path (only resolved when ACL-visible).
    pub target_repo: String,
    /// Whether this reference targets a different repository.
    pub cross_repo: bool,
    /// Resolved target title or commit subject, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_title: Option<String>,
    /// Resolved target lifecycle state (`open`, `closed`, `merged`, `draft`, `archived`, `commit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_state: Option<String>,
}

/// Extracted and ACL-resolved references for a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedReferencesReport {
    /// Source repository canonical path.
    pub repo_path: String,
    /// Resolved references visible to the caller.
    pub references: Vec<LinkedReference>,
}

fn cross_repo_ref_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|[^A-Za-z0-9_./-])([A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)+)([#!])([0-9]+)\b").ok()
    })
    .as_ref()
}

fn local_ref_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|[^A-Za-z0-9_./-])([#!])([0-9]+)\b").ok())
        .as_ref()
}

fn commit_sha_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b([0-9a-f]{7,40})\b").ok())
        .as_ref()
}

struct RepoRefCache {
    issues: HashMap<u64, (String, String)>,
    patches: HashMap<u64, (String, String)>,
}

impl RepoRefCache {
    fn load(bare_dir: &Path) -> Self {
        let issues = CobStore::list_issues(bare_dir, None)
            .unwrap_or_default()
            .into_iter()
            .map(|i| {
                let state = match i.state {
                    IssueState::Open => "open",
                    IssueState::Closed => "closed",
                };
                (i.number, (i.title, state.to_string()))
            })
            .collect();
        let patches = CobStore::list_patches(bare_dir, None)
            .unwrap_or_default()
            .into_iter()
            .map(|p| {
                let state = match p.state {
                    PatchState::Open => "open",
                    PatchState::Draft => "draft",
                    PatchState::Merged => "merged",
                    PatchState::Archived => "archived",
                };
                (p.number, (p.title, state.to_string()))
            })
            .collect();
        Self { issues, patches }
    }
}

/// Extracts cross-repo and intra-repo references from issues, patches, and commits, omitting inaccessible targets.
pub fn linked_references(
    cfg: &VecoConfig,
    store: &StateStore,
    acl: &AclEngine,
    viewer: &Principal,
    repo_path: &RepoPath,
    max_commits: usize,
) -> Result<LinkedReferencesReport> {
    let parent = repo_path.parent_repo();
    let source_rec = store
        .get_repo_by_path(&parent)?
        .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
    if !can_read_repo(acl, viewer, &parent, Some(source_rec.clone()))? {
        return Err(VecoError::Forbidden(format!(
            "read access denied for {parent}"
        )));
    }

    let commit_cap = if max_commits == 0 {
        DEFAULT_LINKED_REF_COMMITS
    } else {
        max_commits.min(MAX_LINKED_REF_COMMITS)
    };
    let bare_dir = parent.bare_disk_path(&cfg.repos_dir);
    let source_canon = source_rec.path.clone();

    let issues = CobStore::list_issues(&bare_dir, None).unwrap_or_default();
    let patches = CobStore::list_patches(&bare_dir, None).unwrap_or_default();
    let commits = list_commits(&bare_dir, None, commit_cap, 0, None).unwrap_or_default();

    let local_cache = RepoRefCache::load(&bare_dir);
    let gix_repo = open_gix(&bare_dir).ok();
    let mut remote_cache: HashMap<String, Option<(String, RepoRefCache)>> = HashMap::new();
    let mut seen: HashSet<(String, String, String, String, String)> = HashSet::new();
    let mut references = Vec::new();

    let mut texts: Vec<(String, String, String)> = Vec::new();
    for issue in &issues {
        let mut combined = format!("{}\n{}", issue.title, issue.description);
        for comment in &issue.comments {
            combined.push('\n');
            combined.push_str(&comment.body);
        }
        texts.push(("issue".to_string(), format!("#{}", issue.number), combined));
    }
    for patch in &patches {
        let mut combined = format!("{}\n{}", patch.title, patch.description);
        for comment in &patch.comments {
            combined.push('\n');
            combined.push_str(&comment.body);
        }
        for review in &patch.reviews {
            combined.push('\n');
            combined.push_str(&review.summary);
        }
        texts.push(("patch".to_string(), format!("!{}", patch.number), combined));
    }
    for commit in &commits {
        texts.push((
            "commit".to_string(),
            commit.short_oid.clone(),
            commit.message.clone(),
        ));
    }

    for (source_kind, source_id, text) in texts {
        if let Some(re) = cross_repo_ref_regex() {
            for cap in re.captures_iter(&text) {
                let (Some(path_m), Some(sigil_m), Some(num_m)) =
                    (cap.get(1), cap.get(2), cap.get(3))
                else {
                    continue;
                };
                let Ok(num) = num_m.as_str().parse::<u64>() else {
                    continue;
                };
                let sigil = sigil_m.as_str();
                let raw_target = path_m.as_str();
                let key = raw_target.to_ascii_lowercase();

                if !remote_cache.contains_key(&key) {
                    let loaded = load_visible_remote_cache(cfg, store, acl, viewer, raw_target);
                    remote_cache.insert(key.clone(), loaded);
                }
                let Some(Some((target_canon, cache))) = remote_cache.get(&key) else {
                    continue;
                };

                let (target_kind, target_id, resolved) = resolve_cob_in_cache(cache, sigil, num);
                let Some((title, state)) = resolved else {
                    continue;
                };
                let dedup = (
                    source_kind.clone(),
                    source_id.clone(),
                    target_kind.to_string(),
                    target_id.clone(),
                    target_canon.clone(),
                );
                if seen.insert(dedup) {
                    references.push(LinkedReference {
                        source_kind: source_kind.clone(),
                        source_id: source_id.clone(),
                        source_repo: source_canon.clone(),
                        target_kind: target_kind.to_string(),
                        target_id,
                        target_repo: target_canon.clone(),
                        cross_repo: !target_canon.eq_ignore_ascii_case(&source_canon),
                        target_title: Some(title),
                        target_state: Some(state),
                    });
                }
            }
        }

        if let Some(re) = local_ref_regex() {
            for cap in re.captures_iter(&text) {
                let (Some(sigil_m), Some(num_m)) = (cap.get(1), cap.get(2)) else {
                    continue;
                };
                let Ok(num) = num_m.as_str().parse::<u64>() else {
                    continue;
                };
                let sigil = sigil_m.as_str();
                let (target_kind, target_id, resolved) =
                    resolve_cob_in_cache(&local_cache, sigil, num);
                let Some((title, state)) = resolved else {
                    continue;
                };
                if source_kind == target_kind && source_id == target_id {
                    continue;
                }
                let dedup = (
                    source_kind.clone(),
                    source_id.clone(),
                    target_kind.to_string(),
                    target_id.clone(),
                    source_canon.clone(),
                );
                if seen.insert(dedup) {
                    references.push(LinkedReference {
                        source_kind: source_kind.clone(),
                        source_id: source_id.clone(),
                        source_repo: source_canon.clone(),
                        target_kind: target_kind.to_string(),
                        target_id,
                        target_repo: source_canon.clone(),
                        cross_repo: false,
                        target_title: Some(title),
                        target_state: Some(state),
                    });
                }
            }
        }

        if let (Some(re), Some(repo)) = (commit_sha_regex(), gix_repo.as_ref()) {
            for cap in re.captures_iter(&text) {
                let Some(sha_m) = cap.get(1) else {
                    continue;
                };
                let candidate = sha_m.as_str();
                if candidate.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let Ok(id) = repo.rev_parse_single(candidate) else {
                    continue;
                };
                let Ok(obj) = id.object() else {
                    continue;
                };
                let Ok(commit) = obj.peel_to_commit() else {
                    continue;
                };
                let Ok(info) = commit_to_info(&commit) else {
                    continue;
                };
                if source_kind == "commit" && source_id == info.short_oid {
                    continue;
                }
                let dedup = (
                    source_kind.clone(),
                    source_id.clone(),
                    "commit".to_string(),
                    info.oid.clone(),
                    source_canon.clone(),
                );
                if seen.insert(dedup) {
                    references.push(LinkedReference {
                        source_kind: source_kind.clone(),
                        source_id: source_id.clone(),
                        source_repo: source_canon.clone(),
                        target_kind: "commit".to_string(),
                        target_id: info.oid,
                        target_repo: source_canon.clone(),
                        cross_repo: false,
                        target_title: Some(info.subject),
                        target_state: Some("commit".to_string()),
                    });
                }
            }
        }
    }

    Ok(LinkedReferencesReport {
        repo_path: source_canon,
        references,
    })
}

fn load_visible_remote_cache(
    cfg: &VecoConfig,
    store: &StateStore,
    acl: &AclEngine,
    viewer: &Principal,
    raw_target: &str,
) -> Option<(String, RepoRefCache)> {
    let rp = RepoPath::parse(raw_target).ok()?;
    let parent = rp.parent_repo();
    let rec = store.get_repo_by_path(&parent).ok()??;
    let allowed = can_read_repo(acl, viewer, &parent, Some(rec.clone())).ok()?;
    if !allowed {
        return None;
    }
    let bare = parent.bare_disk_path(&cfg.repos_dir);
    Some((rec.path, RepoRefCache::load(&bare)))
}

fn resolve_cob_in_cache(
    cache: &RepoRefCache,
    sigil: &str,
    num: u64,
) -> (&'static str, String, Option<(String, String)>) {
    if sigil == "!" {
        ("patch", format!("!{num}"), cache.patches.get(&num).cloned())
    } else if let Some(issue) = cache.issues.get(&num) {
        ("issue", format!("#{num}"), Some(issue.clone()))
    } else if let Some(patch) = cache.patches.get(&num) {
        ("patch", format!("!{num}"), Some(patch.clone()))
    } else {
        ("issue", format!("#{num}"), None)
    }
}

// -----------------------------------------------------------------------------
// 5. Global Symbol Navigation
// -----------------------------------------------------------------------------

/// Bounded parameters for `search_symbols`.
#[derive(Debug, Clone)]
pub struct SymbolSearchOptions {
    /// Case-insensitive substring query matched against symbol names.
    pub query: String,
    /// Optional symbol kind filter (`fn`, `struct`, `enum`, `trait`, `class`, etc.).
    pub kind: Option<String>,
    /// Optional single repository filter.
    pub repo_filter: Option<RepoPath>,
    /// Optional revision to inspect (defaults to `HEAD`).
    pub rev: Option<String>,
    /// Maximum number of ACL-visible repositories to scan (default `50`).
    pub max_repos: usize,
    /// Maximum number of source files to inspect per repository (default `250`).
    pub max_files_per_repo: usize,
    /// Maximum total symbol hits to return (default `100`).
    pub limit: usize,
}

impl Default for SymbolSearchOptions {
    fn default() -> Self {
        Self {
            query: String::new(),
            kind: None,
            repo_filter: None,
            rev: None,
            max_repos: DEFAULT_SYMBOL_MAX_REPOS,
            max_files_per_repo: DEFAULT_SYMBOL_MAX_FILES,
            limit: DEFAULT_SYMBOL_LIMIT,
        }
    }
}

/// Single symbol match across ACL-visible repositories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalSymbolHit {
    /// Owning repository UUID.
    pub repo_uuid: Uuid,
    /// Owning repository canonical path.
    pub repo_path: String,
    /// Repository-relative file path containing the symbol.
    pub file_path: String,
    /// Symbol identifier or heading text.
    pub name: String,
    /// Normalized symbol kind (`fn`, `struct`, `enum`, `trait`, `class`, etc.).
    pub kind: String,
    /// 1-based starting line number.
    pub line: usize,
    /// 1-based ending line number (inclusive).
    pub end_line: usize,
}

/// Searches source symbols across one or all ACL-visible repositories with strict traversal bounds.
pub fn search_symbols(
    cfg: &VecoConfig,
    store: &StateStore,
    acl: &AclEngine,
    viewer: &Principal,
    opts: &SymbolSearchOptions,
) -> Result<Vec<GlobalSymbolHit>> {
    let query_trimmed = opts.query.trim();
    if query_trimmed.is_empty() {
        return Err(VecoError::InvalidInput(
            "symbol search query must not be empty".to_string(),
        ));
    }
    if query_trimmed.len() > MAX_SYMBOL_QUERY_BYTES {
        return Err(VecoError::InvalidInput(format!(
            "symbol search query exceeds {MAX_SYMBOL_QUERY_BYTES} bytes"
        )));
    }

    let needle = query_trimmed.to_ascii_lowercase();
    let kind_filter = opts
        .kind
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let max_repos = if opts.max_repos == 0 {
        DEFAULT_SYMBOL_MAX_REPOS
    } else {
        opts.max_repos.min(MAX_SYMBOL_REPOS)
    };
    let max_files = if opts.max_files_per_repo == 0 {
        DEFAULT_SYMBOL_MAX_FILES
    } else {
        opts.max_files_per_repo.min(MAX_SYMBOL_FILES)
    };
    let limit = if opts.limit == 0 {
        DEFAULT_SYMBOL_LIMIT
    } else {
        opts.limit.min(MAX_SYMBOL_LIMIT)
    };

    let registry =
        LanguageRegistry::load(&cfg.state_dir).unwrap_or_else(|_| LanguageRegistry::builtin());

    let visible_repos: Vec<(RepoPath, RepoRecord)> = if let Some(ref target_rp) = opts.repo_filter {
        let parent = target_rp.parent_repo();
        let rec = store
            .get_repo_by_path(&parent)?
            .ok_or_else(|| VecoError::NotFound(format!("repository not found: {parent}")))?;
        if !can_read_repo(acl, viewer, &parent, Some(rec.clone()))? {
            return Err(VecoError::Forbidden(format!(
                "read access denied for {parent}"
            )));
        }
        vec![(parent, rec)]
    } else {
        let mut out = Vec::new();
        for rec in store.list_repos()? {
            if out.len() >= max_repos {
                break;
            }
            let Ok(rp) = RepoPath::parse(&rec.path) else {
                continue;
            };
            if can_read_repo(acl, viewer, &rp, Some(rec.clone()))? {
                out.push((rp, rec));
            }
        }
        out
    };

    let mut hits = Vec::new();
    for (rp, rec) in visible_repos {
        if hits.len() >= limit {
            break;
        }
        let bare_dir = rp.bare_disk_path(&cfg.repos_dir);
        let Ok(gix_repo) = open_gix(&bare_dir) else {
            continue;
        };
        let Ok(Some(tip_oid)) = resolve_commit_oid(&gix_repo, opts.rev.as_deref()) else {
            continue;
        };
        let Ok(commit) = gix_repo.find_commit(tip_oid) else {
            continue;
        };
        let Ok(root_tree) = commit.tree() else {
            continue;
        };

        let mut candidate_files = Vec::new();
        collect_symbol_candidate_files(
            &gix_repo,
            &root_tree,
            "",
            0,
            max_files,
            &registry,
            &mut candidate_files,
        );

        let rev_oid_str = tip_oid.to_string();
        for file_path in candidate_files {
            if hits.len() >= limit {
                break;
            }
            let Ok(symbols) =
                extract_symbols_with_registry(&bare_dir, Some(&rev_oid_str), &file_path, &registry)
            else {
                continue;
            };
            for sym in symbols {
                if hits.len() >= limit {
                    break;
                }
                if let Some(ref kf) = kind_filter
                    && !sym.kind.eq_ignore_ascii_case(kf)
                {
                    continue;
                }
                if sym.name.to_ascii_lowercase().contains(&needle) {
                    hits.push(GlobalSymbolHit {
                        repo_uuid: rec.uuid,
                        repo_path: rec.path.clone(),
                        file_path: file_path.clone(),
                        name: sym.name,
                        kind: sym.kind,
                        line: sym.line,
                        end_line: sym.end_line,
                    });
                }
            }
        }
    }

    hits.sort_by(|a, b| {
        let a_lower = a.name.to_ascii_lowercase();
        let b_lower = b.name.to_ascii_lowercase();
        let a_rank = if a_lower == needle {
            0u8
        } else if a_lower.starts_with(&needle) {
            1u8
        } else {
            2u8
        };
        let b_rank = if b_lower == needle {
            0u8
        } else if b_lower.starts_with(&needle) {
            1u8
        } else {
            2u8
        };
        a_rank
            .cmp(&b_rank)
            .then(a.repo_path.cmp(&b.repo_path))
            .then(a.file_path.cmp(&b.file_path))
            .then(a.line.cmp(&b.line))
    });

    Ok(hits)
}

fn collect_symbol_candidate_files(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
    prefix: &str,
    depth: usize,
    max_files: usize,
    registry: &LanguageRegistry,
    out: &mut Vec<String>,
) {
    if depth > MAX_TREE_WALK_DEPTH || out.len() >= max_files {
        return;
    }
    for item in tree.iter() {
        if out.len() >= max_files {
            break;
        }
        let Ok(entry) = item else { continue };
        let name = entry.filename().to_str_lossy().into_owned();
        let rel_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        match entry.mode().kind() {
            EntryKind::Tree => {
                if let Ok(sub) = repo.find_tree(entry.oid()) {
                    collect_symbol_candidate_files(
                        repo,
                        &sub,
                        &rel_path,
                        depth + 1,
                        max_files,
                        registry,
                        out,
                    );
                }
            }
            EntryKind::Blob | EntryKind::BlobExecutable => {
                let size = repo.find_header(entry.oid()).map(|h| h.size()).unwrap_or(0);
                if size == 0 || size as usize > MAX_SYMBOL_BYTES {
                    continue;
                }
                if registry.detect_for_path(&rel_path, None).is_some() {
                    out.push(rel_path);
                }
            }
            _ => {}
        }
    }
}

// -----------------------------------------------------------------------------
// 6. Release Comparison & Editable Changelog
// -----------------------------------------------------------------------------

/// Single classified commit entry inside a release comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangelogCommit {
    /// Full 40-character commit SHA.
    pub oid: String,
    /// Short 7-character commit SHA.
    pub short_oid: String,
    /// Conventional commit category (`feat`, `fix`, `refactor`, `perf`, `docs`, `chore`, `other`).
    pub category: String,
    /// Optional conventional commit scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Whether the commit marks a breaking change.
    pub breaking: bool,
    /// Commit subject line.
    pub subject: String,
    /// Author name.
    pub author: String,
    /// Author timestamp.
    pub timestamp: DateTime<Utc>,
}

/// Merged patch linked to a release comparison window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseLinkedPatch {
    /// Patch ordinal number.
    pub number: u64,
    /// Patch title.
    pub title: String,
    /// Patch author.
    pub author: String,
    /// Recorded merge commit OID, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit_oid: Option<String>,
    /// Recorded merge timestamp, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_at: Option<DateTime<Utc>>,
}

/// Closed issue linked to a release comparison window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseLinkedIssue {
    /// Issue ordinal number.
    pub number: u64,
    /// Issue title.
    pub title: String,
    /// Issue author.
    pub author: String,
    /// Last update (close) timestamp.
    pub closed_at: DateTime<Utc>,
}

/// Release comparison report with grouped commits, linked COBs, contributors, and editable markdown changelog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseComparisonReport {
    /// Starting revision label (`from_ref`).
    pub from_ref: String,
    /// Ending revision label (`to_ref`).
    pub to_ref: String,
    /// Resolved base commit OID.
    pub base_oid: String,
    /// Resolved target commit OID.
    pub head_oid: String,
    /// Number of commits in `from_ref..to_ref`.
    pub commit_count: usize,
    /// Number of files changed across the range.
    pub files_changed: usize,
    /// Total lines added across the range.
    pub total_additions: usize,
    /// Total lines deleted across the range.
    pub total_deletions: usize,
    /// Commits grouped by conventional commit type.
    pub groups: BTreeMap<String, Vec<ChangelogCommit>>,
    /// Merged patches linked to this release range.
    pub merged_patches: Vec<ReleaseLinkedPatch>,
    /// Closed issues linked to this release range.
    pub closed_issues: Vec<ReleaseLinkedIssue>,
    /// Unique sorted contributor names.
    pub contributors: Vec<String>,
    /// Clean editable markdown changelog string.
    pub markdown_changelog: String,
}

/// Compares `from_ref..to_ref`, classifies commits, links patches/issues, and generates an editable markdown changelog.
pub fn compare_releases(
    bare_dir: &Path,
    from_ref: &str,
    to_ref: &str,
) -> Result<ReleaseComparisonReport> {
    let cmp = compare_revs(bare_dir, from_ref, to_ref)?;
    let repo = open_gix(bare_dir)?;

    let base_ts = gix::ObjectId::from_hex(cmp.base_oid.as_bytes())
        .ok()
        .and_then(|oid| repo.find_commit(oid).ok())
        .and_then(|c| commit_to_info(&c).ok())
        .map(|i| i.committed_at);
    let head_ts = gix::ObjectId::from_hex(cmp.head_oid.as_bytes())
        .ok()
        .and_then(|oid| repo.find_commit(oid).ok())
        .and_then(|c| commit_to_info(&c).ok())
        .map(|i| i.committed_at);

    let mut groups: BTreeMap<String, Vec<ChangelogCommit>> = BTreeMap::new();
    let mut contributors_set: BTreeSet<String> = BTreeSet::new();
    let mut ahead_oids: HashSet<String> = HashSet::new();
    let mut mentioned_issues: HashSet<u64> = HashSet::new();

    for c in &cmp.ahead_commits {
        ahead_oids.insert(c.oid.clone());
        if !c.author_name.trim().is_empty() {
            contributors_set.insert(c.author_name.clone());
        }
        collect_issue_numbers_from_text(&c.message, &mut mentioned_issues);

        let (category, scope, header_breaking) = classify_conventional_commit(&c.subject);
        let breaking = header_breaking
            || c.message.contains("BREAKING CHANGE:")
            || c.message.contains("BREAKING-CHANGE:");

        let entry = ChangelogCommit {
            oid: c.oid.clone(),
            short_oid: c.short_oid.clone(),
            category: category.to_string(),
            scope,
            breaking,
            subject: c.subject.clone(),
            author: c.author_name.clone(),
            timestamp: c.authored_at,
        };
        groups.entry(category.to_string()).or_default().push(entry);
    }

    let mut merged_patches = Vec::new();
    for patch in CobStore::list_patches(bare_dir, Some(PatchState::Merged)).unwrap_or_default() {
        let last_merge = patch.merges.last();
        let matched_by_oid = ahead_oids.contains(&patch.head_oid)
            || patch
                .merges
                .iter()
                .any(|m| ahead_oids.contains(&m.commit_oid));
        let matched_by_window = match (base_ts, head_ts, last_merge) {
            (Some(from_t), Some(to_t), Some(m)) => m.merged_at > from_t && m.merged_at <= to_t,
            _ => false,
        };
        if matched_by_oid || matched_by_window {
            collect_issue_numbers_from_text(&patch.title, &mut mentioned_issues);
            collect_issue_numbers_from_text(&patch.description, &mut mentioned_issues);
            if !patch.author.trim().is_empty() {
                contributors_set.insert(patch.author.clone());
            }
            merged_patches.push(ReleaseLinkedPatch {
                number: patch.number,
                title: patch.title,
                author: patch.author,
                merge_commit_oid: last_merge.map(|m| m.commit_oid.clone()),
                merged_at: last_merge.map(|m| m.merged_at),
            });
        }
    }

    let mut closed_issues = Vec::new();
    for issue in CobStore::list_issues(bare_dir, Some(IssueState::Closed)).unwrap_or_default() {
        let matched_by_ref = mentioned_issues.contains(&issue.number);
        let matched_by_window = match (base_ts, head_ts) {
            (Some(from_t), Some(to_t)) => issue.updated_at > from_t && issue.updated_at <= to_t,
            _ => false,
        };
        if matched_by_ref || matched_by_window {
            closed_issues.push(ReleaseLinkedIssue {
                number: issue.number,
                title: issue.title,
                author: issue.author,
                closed_at: issue.updated_at,
            });
        }
    }

    let contributors: Vec<String> = contributors_set.into_iter().collect();
    let total_additions = cmp.files.iter().map(|f| f.additions).sum();
    let total_deletions = cmp.files.iter().map(|f| f.deletions).sum();
    let markdown_changelog = render_markdown_changelog(
        from_ref,
        to_ref,
        &groups,
        &merged_patches,
        &closed_issues,
        &contributors,
    );

    Ok(ReleaseComparisonReport {
        from_ref: from_ref.to_string(),
        to_ref: to_ref.to_string(),
        base_oid: cmp.base_oid,
        head_oid: cmp.head_oid,
        commit_count: cmp.ahead_commits.len(),
        files_changed: cmp.files.len(),
        total_additions,
        total_deletions,
        groups,
        merged_patches,
        closed_issues,
        contributors,
        markdown_changelog,
    })
}

fn classify_conventional_commit(subject: &str) -> (&'static str, Option<String>, bool) {
    let trimmed = subject.trim();
    let Some((prefix, _)) = trimmed.split_once(':') else {
        return ("other", None, false);
    };
    let (prefix_no_bang, breaking) = match prefix.strip_suffix('!') {
        Some(rest) => (rest, true),
        None => (prefix, false),
    };
    let (raw_type, scope) = if let Some((ty, rest)) = prefix_no_bang.split_once('(')
        && let Some(sc) = rest.strip_suffix(')')
    {
        let sc_clean = sc.trim();
        (
            ty.trim(),
            if sc_clean.is_empty() {
                None
            } else {
                Some(sc_clean.to_string())
            },
        )
    } else {
        (prefix_no_bang.trim(), None)
    };

    let category = match raw_type.to_ascii_lowercase().as_str() {
        "feat" => "feat",
        "fix" => "fix",
        "refactor" => "refactor",
        "perf" => "perf",
        "docs" => "docs",
        "chore" | "build" | "ci" | "style" | "test" | "revert" => "chore",
        _ => "other",
    };
    (category, scope, breaking)
}

fn collect_issue_numbers_from_text(text: &str, out: &mut HashSet<u64>) {
    if let Some(re) = local_ref_regex() {
        for cap in re.captures_iter(text) {
            if let (Some(sigil), Some(num_m)) = (cap.get(1), cap.get(2))
                && sigil.as_str() == "#"
                && let Ok(num) = num_m.as_str().parse::<u64>()
            {
                out.insert(num);
            }
        }
    }
}

fn render_markdown_changelog(
    from_ref: &str,
    to_ref: &str,
    groups: &BTreeMap<String, Vec<ChangelogCommit>>,
    merged_patches: &[ReleaseLinkedPatch],
    closed_issues: &[ReleaseLinkedIssue],
    contributors: &[String],
) -> String {
    let mut md = String::new();
    md.push_str(&format!("## What's Changed ({from_ref}..{to_ref})\n\n"));

    let breaking: Vec<&ChangelogCommit> = groups
        .values()
        .flat_map(|v| v.iter())
        .filter(|c| c.breaking)
        .collect();
    if !breaking.is_empty() {
        md.push_str("### Breaking Changes\n\n");
        for c in breaking {
            md.push_str(&format!(
                "- {} ({}) by {}\n",
                c.subject, c.short_oid, c.author
            ));
        }
        md.push('\n');
    }

    let ordered_sections = [
        ("feat", "Features"),
        ("fix", "Bug Fixes"),
        ("perf", "Performance"),
        ("refactor", "Refactoring"),
        ("docs", "Documentation"),
        ("chore", "Maintenance"),
        ("other", "Other Changes"),
    ];
    for (key, heading) in ordered_sections {
        if let Some(items) = groups.get(key)
            && !items.is_empty()
        {
            md.push_str(&format!("### {heading}\n\n"));
            for c in items {
                md.push_str(&format!(
                    "- {} ({}) by {}\n",
                    c.subject, c.short_oid, c.author
                ));
            }
            md.push('\n');
        }
    }

    if !merged_patches.is_empty() {
        md.push_str("### Merged Patches\n\n");
        for p in merged_patches {
            md.push_str(&format!("- !{} {} ({})\n", p.number, p.title, p.author));
        }
        md.push('\n');
    }

    if !closed_issues.is_empty() {
        md.push_str("### Closed Issues\n\n");
        for i in closed_issues {
            md.push_str(&format!("- #{} {}\n", i.number, i.title));
        }
        md.push('\n');
    }

    if !contributors.is_empty() {
        md.push_str("### Contributors\n\n");
        md.push_str(&contributors.join(", "));
        md.push('\n');
    }

    md.trim_end().to_string()
}

// -----------------------------------------------------------------------------
// 7. Repository Health Summary
// -----------------------------------------------------------------------------

/// Documentation and automation hygiene indicators for a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoHygieneChecks {
    /// Whether a root README file is present.
    pub has_readme: bool,
    /// Whether a root LICENSE/COPYING file is present.
    pub has_license: bool,
    /// Whether a `CODEOWNERS` file is present.
    pub has_codeowners: bool,
    /// Whether a CI build configuration (`.cast.toml`, `flake.nix`, workflows, etc.) is present.
    pub has_ci_config: bool,
}

/// Recent repository commit velocity and contributor concentration metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoActivityHealth {
    /// Number of commits in the last 30 days.
    pub commits_30d: u32,
    /// Number of distinct contributors active in the last 90 days.
    pub active_contributors_90d: usize,
    /// Estimated bus factor (minimum contributors covering at least 50% of 90-day commits).
    pub bus_factor: usize,
}

/// Patch review queue metrics for a repository.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoReviewHealth {
    /// Number of open non-draft patches.
    pub open_patches: usize,
    /// Number of draft patches.
    pub draft_patches: usize,
    /// Number of open or draft patches without activity for more than 14 days.
    pub stale_patches: usize,
    /// Mean review count across all repository patches.
    pub average_review_count: f64,
}

/// Build and CI pass-rate metrics derived from recorded check statuses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoBuildHealth {
    /// Total evaluated latest CI check contexts.
    pub total_checks: usize,
    /// Number of passing (`success`) checks.
    pub passed: usize,
    /// Number of failing (`failure` or `error`) checks.
    pub failed: usize,
    /// Number of pending or warning checks.
    pub pending: usize,
    /// Percentage of passing checks (`0.0..=100.0`), or `None` when no CI statuses exist.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_rate: Option<f64>,
}

/// API links to the detailed intelligence endpoints backing `RepoHealthSummary`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoHealthLinks {
    /// Pulse endpoint (`/api/v1/veco/repo/<path>/-/pulse`).
    pub pulse: String,
    /// Patches endpoint (`/api/v1/veco/repo/<path>/-/patches`).
    pub patches: String,
    /// CI statuses endpoint (`/api/v1/veco/repo/<path>/-/ci`).
    pub ci: String,
    /// Ownership and churn endpoint (`/api/v1/veco/repo/<path>/-/ownership`).
    pub ownership: String,
}

/// Structured repository health report with composite `0..=100` score and deep links.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoHealthSummary {
    /// Canonical repository path.
    pub repo_path: String,
    /// Documentation and configuration hygiene checks.
    pub hygiene: RepoHygieneChecks,
    /// Commit velocity and bus-factor metrics.
    pub activity: RepoActivityHealth,
    /// Patch review queue health metrics.
    pub review: RepoReviewHealth,
    /// Latest CI build health metrics.
    pub build: RepoBuildHealth,
    /// Composite health score (`0..=100`).
    pub score: u8,
    /// Links to underlying `/api/v1/veco/repo/<path>/-/{pulse,patches,ci,ownership}` endpoints.
    pub links: RepoHealthLinks,
}

/// Computes hygiene, activity, review, build health, composite score, and links for a repository.
pub fn repo_health(
    bare_dir: &Path,
    repo_record: &RepoRecord,
    rev: Option<&str>,
) -> Result<RepoHealthSummary> {
    let root_entries = list_tree(bare_dir, rev, None).unwrap_or_default();
    let has_readme = root_entries
        .iter()
        .any(|e| e.kind == "blob" && e.name.to_ascii_lowercase().starts_with("readme"));
    let has_license = root_entries.iter().any(|e| {
        if e.kind != "blob" {
            return false;
        }
        let lower = e.name.to_ascii_lowercase();
        lower.starts_with("license")
            || lower.starts_with("licence")
            || lower.starts_with("copying")
            || lower.starts_with("unlicense")
    });

    let repo = open_gix(bare_dir).ok();
    let tip_oid = repo
        .as_ref()
        .and_then(|r| resolve_commit_oid(r, rev).ok().flatten());
    let tip_oid_str = tip_oid.map(|o| o.to_string());

    let has_codeowners = tip_oid_str
        .as_deref()
        .is_some_and(|r| load_codeowners(bare_dir, r).0.is_some());
    let has_ci_config = root_entries.iter().any(|e| {
        let lower = e.name.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            ".cast.toml"
                | "cast.toml"
                | ".cast.lua"
                | "cast.lua"
                | "flake.nix"
                | ".gitlab-ci.yml"
                | ".woodpecker.yml"
                | ".woodpecker.yaml"
        )
    }) || list_tree(bare_dir, rev, Some(".github/workflows"))
        .is_ok_and(|entries| !entries.is_empty());

    let hygiene = RepoHygieneChecks {
        has_readme,
        has_license,
        has_codeowners,
        has_ci_config,
    };

    let pulse_30 = build_repo_pulse(bare_dir, rev, 30)?;
    let pulse_90 = build_repo_pulse(bare_dir, rev, 90)?;
    let bus_factor = estimate_bus_factor(&pulse_90.authors, pulse_90.total_commits);
    let activity = RepoActivityHealth {
        commits_30d: pulse_30.total_commits,
        active_contributors_90d: pulse_90.authors.len(),
        bus_factor,
    };

    let patches = CobStore::list_patches(bare_dir, None).unwrap_or_default();
    let stale_cutoff = Utc::now() - Duration::days(14);
    let mut open_patches = 0usize;
    let mut draft_patches = 0usize;
    let mut stale_patches = 0usize;
    let mut total_reviews = 0usize;
    for p in &patches {
        total_reviews += p.reviews.len();
        match p.state {
            PatchState::Open => {
                open_patches += 1;
                if p.updated_at < stale_cutoff {
                    stale_patches += 1;
                }
            }
            PatchState::Draft => {
                draft_patches += 1;
                if p.updated_at < stale_cutoff {
                    stale_patches += 1;
                }
            }
            PatchState::Merged | PatchState::Archived => {}
        }
    }
    let average_review_count = if patches.is_empty() {
        0.0
    } else {
        ((total_reviews as f64 / patches.len() as f64) * 100.0).round() / 100.0
    };
    let review = RepoReviewHealth {
        open_patches,
        draft_patches,
        stale_patches,
        average_review_count,
    };

    let build = summarize_ci_health(repo_record, tip_oid_str.as_deref());
    let score = compute_health_score(&hygiene, &activity, &review, &build);
    let p = &repo_record.path;
    let links = RepoHealthLinks {
        pulse: format!("/api/v1/veco/repo/{p}/-/pulse"),
        patches: format!("/api/v1/veco/repo/{p}/-/patches"),
        ci: format!("/api/v1/veco/repo/{p}/-/ci"),
        ownership: format!("/api/v1/veco/repo/{p}/-/ownership"),
    };

    Ok(RepoHealthSummary {
        repo_path: repo_record.path.clone(),
        hygiene,
        activity,
        review,
        build,
        score,
        links,
    })
}

fn estimate_bus_factor(authors: &[crate::git::read::AuthorStat], total_commits: u32) -> usize {
    if total_commits == 0 || authors.is_empty() {
        return 0;
    }
    let mut counts: Vec<u32> = authors.iter().map(|a| a.commits).collect();
    counts.sort_unstable_by(|a, b| b.cmp(a));
    let mut cumulative = 0u32;
    let mut factor = 0usize;
    for c in counts {
        cumulative += c;
        factor += 1;
        if cumulative.saturating_mul(2) >= total_commits {
            break;
        }
    }
    factor
}

fn summarize_ci_health(repo: &RepoRecord, tip_oid: Option<&str>) -> RepoBuildHealth {
    let tip_matches: Vec<_> = tip_oid
        .map(|oid| {
            repo.ci_statuses
                .iter()
                .filter(|s| {
                    s.commit.eq_ignore_ascii_case(oid)
                        || oid
                            .to_ascii_lowercase()
                            .starts_with(&s.commit.to_ascii_lowercase())
                })
                .collect()
        })
        .unwrap_or_default();

    let source_items: Vec<&crate::store::CiStatusRecord> = if !tip_matches.is_empty() {
        tip_matches
    } else {
        repo.ci_statuses.iter().collect()
    };

    let mut latest_by_context: HashMap<String, &crate::store::CiStatusRecord> = HashMap::new();
    for status in source_items {
        let key = status.context.to_ascii_lowercase();
        let replace = latest_by_context
            .get(&key)
            .is_none_or(|prev| status.updated_at >= prev.updated_at);
        if replace {
            latest_by_context.insert(key, status);
        }
    }

    let total_checks = latest_by_context.len();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut pending = 0usize;
    for st in latest_by_context.values() {
        match st.state.to_ascii_lowercase().as_str() {
            "success" => passed += 1,
            "failure" | "error" => failed += 1,
            _ => pending += 1,
        }
    }
    let pass_rate = if total_checks > 0 {
        Some(((passed as f64 / total_checks as f64) * 10_000.0).round() / 100.0)
    } else {
        None
    };

    RepoBuildHealth {
        total_checks,
        passed,
        failed,
        pending,
        pass_rate,
    }
}

fn compute_health_score(
    hygiene: &RepoHygieneChecks,
    activity: &RepoActivityHealth,
    review: &RepoReviewHealth,
    build: &RepoBuildHealth,
) -> u8 {
    let mut score: u32 = 0;
    if hygiene.has_readme {
        score += 10;
    }
    if hygiene.has_license {
        score += 10;
    }
    if hygiene.has_codeowners {
        score += 10;
    }
    if hygiene.has_ci_config {
        score += 10;
    }

    if activity.commits_30d > 0 {
        score += 10;
    }
    if activity.active_contributors_90d >= 2 {
        score += 8;
    } else if activity.active_contributors_90d == 1 {
        score += 4;
    }
    if activity.bus_factor >= 2 {
        score += 7;
    } else if activity.bus_factor == 1 {
        score += 3;
    }

    let stale_penalty = (review.stale_patches as u32).saturating_mul(3).min(15);
    score += 15 - stale_penalty;

    let build_pts = match build.pass_rate {
        Some(rate) => ((rate / 100.0) * 20.0).round() as u32,
        None => 10,
    };
    score += build_pts;

    score.min(100) as u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::Policy;
    use crate::events::EventBus;
    use crate::git::RepoManager;
    use crate::git::write::{
        CommitAuthor, FileWriteRequest, create_tag, delete_file_in_bare_repo,
        write_file_in_bare_repo,
    };
    use crate::store::CiStatusRecord;
    use tempfile::tempdir;

    fn setup_env() -> (
        tempfile::TempDir,
        VecoConfig,
        StateStore,
        RepoManager,
        AclEngine,
    ) {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("alice", None, None, false, false)
            .unwrap();
        store.create_user("bob", None, None, false, false).unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let acl = AclEngine::new(Policy::starter(), store.clone());
        (tmp, cfg, store, mgr, acl)
    }

    #[test]
    fn file_evolution_follows_renames_and_rejects_traversal() {
        let (_tmp, cfg, _store, mgr, _acl) = setup_env();
        let rp = RepoPath::parse("alice/evolve").unwrap();
        mgr.create_repo(&rp, Some(false), None, None).unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let alice = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };

        assert!(file_evolution(&bare, None, "../etc/passwd", 10).is_err());
        assert!(file_evolution(&bare, None, "/abs/path.rs", 10).is_err());
        assert!(file_evolution(&bare, None, ".git/config", 10).is_err());

        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/old_name.rs".into(),
                content: b"pub fn alpha() -> i32 {\n    1\n}\n".to_vec(),
                message: "feat: add alpha".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let _ = delete_file_in_bare_repo(
            &bare,
            "main",
            "src/old_name.rs",
            "chore: drop old",
            &alice,
            None,
        );
        // Create an identical rename commit directly in git history for deterministic rename tracking.
        let r_rename = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/new_name.rs".into(),
                content: b"pub fn alpha() -> i32 {\n    1\n}\npub fn beta() -> i32 { 2 }\n"
                    .to_vec(),
                message: "refactor: move alpha to new_name".into(),
                author: alice,
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let report =
            file_evolution(&bare, Some(&r_rename.commit_oid), "src/new_name.rs", 50).unwrap();
        assert_eq!(report.path, "src/new_name.rs");
        assert!(!report.entries.is_empty());
        assert_eq!(report.entries[0].path_at_commit, "src/new_name.rs");
        assert!(report.entries[0].additions > 0);
    }

    #[test]
    fn ownership_churn_and_codeowners_work() {
        let (_tmp, cfg, _store, mgr, _acl) = setup_env();
        let rp = RepoPath::parse("alice/churn").unwrap();
        mgr.create_repo(&rp, Some(false), None, None).unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let alice = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };
        let bob = CommitAuthor {
            name: "Bob".into(),
            email: "bob@example.com".into(),
        };

        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: ".github/CODEOWNERS".into(),
                content: b"* @alice\nsrc/ @alice @bob\n".to_vec(),
                message: "chore: add codeowners".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/lib.rs".into(),
                content: b"pub fn one() {}\n".to_vec(),
                message: "feat: add one".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/lib.rs".into(),
                content: b"pub fn one() {}\npub fn two() {}\n".to_vec(),
                message: "feat: add two".into(),
                author: bob,
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let report = repo_ownership_and_churn(&bare, None, 100, 10).unwrap();
        assert_eq!(report.scanned_commits, 3);
        assert_eq!(
            report.codeowners_path.as_deref(),
            Some(".github/CODEOWNERS")
        );
        assert_eq!(report.codeowners_rules.len(), 2);
        let src_dir = report
            .dir_ownership
            .iter()
            .find(|d| d.directory == "src")
            .unwrap();
        assert_eq!(src_dir.total_commits, 2);
        assert_eq!(src_dir.codeowners, vec!["@alice", "@bob"]);
        assert_eq!(report.hotspots[0].path, "src/lib.rs");
        assert_eq!(report.hotspots[0].distinct_authors, 2);
        assert!(!report.churn_series.is_empty());
    }

    #[test]
    fn dependency_graph_and_linked_refs_never_leak_private_repos() {
        let (_tmp, cfg, store, mgr, acl) = setup_env();
        let pub_app = RepoPath::parse("alice/app").unwrap();
        let pub_lib = RepoPath::parse("alice/publib").unwrap();
        let priv_secret = RepoPath::parse("bob/secretlib").unwrap();

        mgr.create_repo(&pub_app, Some(false), None, None).unwrap();
        mgr.create_repo(&pub_lib, Some(false), None, None).unwrap();
        mgr.create_repo(&priv_secret, Some(true), None, None)
            .unwrap();

        let alice = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };
        let bob = CommitAuthor {
            name: "Bob".into(),
            email: "bob@example.com".into(),
        };

        write_file_in_bare_repo(
            &pub_lib.bare_disk_path(&cfg.repos_dir),
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "Cargo.toml".into(),
                content: b"[package]\nname = \"publib\"\nversion = \"0.1.0\"\n".to_vec(),
                message: "init publib".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        write_file_in_bare_repo(
            &priv_secret.bare_disk_path(&cfg.repos_dir),
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "Cargo.toml".into(),
                content: b"[package]\nname = \"secretlib\"\nversion = \"0.1.0\"\n".to_vec(),
                message: "init secretlib".into(),
                author: bob.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        write_file_in_bare_repo(
            &pub_app.bare_disk_path(&cfg.repos_dir),
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "Cargo.toml".into(),
                content: b"[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\npublib = \"0.1\"\nsecretlib = \"0.1\"\n".to_vec(),
                message: "init app".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        CobStore::create_issue(
            &pub_lib.bare_disk_path(&cfg.repos_dir),
            "Public issue",
            "body",
            vec![],
            vec![],
            &alice,
        )
        .unwrap();
        CobStore::create_issue(
            &priv_secret.bare_disk_path(&cfg.repos_dir),
            "Secret issue",
            "classified",
            vec![],
            vec![],
            &bob,
        )
        .unwrap();
        CobStore::create_issue(
            &pub_app.bare_disk_path(&cfg.repos_dir),
            "Cross refs",
            "Depends on alice/publib#1 and bob/secretlib#1",
            vec![],
            vec![],
            &alice,
        )
        .unwrap();

        let graph = dependency_graph(&cfg, &store, &acl, &Principal::Anonymous, None).unwrap();
        assert!(!graph.nodes.iter().any(|n| n.repo_path == "bob/secretlib"));
        let pub_edge = graph
            .edges
            .iter()
            .find(|e| e.from_repo == "alice/app" && e.package == "publib")
            .unwrap();
        assert!(pub_edge.internal);
        assert_eq!(pub_edge.target_repo.as_deref(), Some("alice/publib"));

        let secret_edge = graph
            .edges
            .iter()
            .find(|e| e.from_repo == "alice/app" && e.package == "secretlib")
            .unwrap();
        assert!(!secret_edge.internal);
        assert!(secret_edge.target_repo.is_none());
        assert!(secret_edge.target_repo_uuid.is_none());

        let refs =
            linked_references(&cfg, &store, &acl, &Principal::Anonymous, &pub_app, 50).unwrap();
        assert!(
            refs.references
                .iter()
                .any(|r| r.target_repo == "alice/publib" && r.target_id == "#1")
        );
        assert!(
            !refs
                .references
                .iter()
                .any(|r| r.target_repo.contains("secret"))
        );
    }

    #[test]
    fn symbols_release_comparison_and_repo_health_work() {
        let (_tmp, cfg, store, mgr, acl) = setup_env();
        let rp = RepoPath::parse("alice/core").unwrap();
        let rec = mgr.create_repo(&rp, Some(false), None, None).unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let alice = CommitAuthor {
            name: "Alice".into(),
            email: "alice@example.com".into(),
        };

        let c1 = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# Core\n".to_vec(),
                message: "docs: add readme".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        create_tag(&bare, "v0.1.0", &c1.commit_oid, Some("v0.1.0"), &alice).unwrap();

        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "LICENSE".into(),
                content: b"MIT\n".to_vec(),
                message: "chore: add license".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        let c3 = write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "src/engine.rs".into(),
                content: b"pub fn compute_matrix() -> usize { 42 }\n".to_vec(),
                message: "feat(math): add compute_matrix".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        create_tag(&bare, "v0.2.0", &c3.commit_oid, Some("v0.2.0"), &alice).unwrap();

        let sym_hits = search_symbols(
            &cfg,
            &store,
            &acl,
            &Principal::Anonymous,
            &SymbolSearchOptions {
                query: "compute_matrix".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(sym_hits.len(), 1);
        assert_eq!(sym_hits[0].repo_path, "alice/core");
        assert_eq!(sym_hits[0].kind, "fn");

        let rel = compare_releases(&bare, "v0.1.0", "v0.2.0").unwrap();
        assert_eq!(rel.commit_count, 2);
        assert!(rel.groups.contains_key("feat"));
        assert!(rel.markdown_changelog.contains("### Features"));
        assert!(rel.markdown_changelog.contains("compute_matrix"));

        let updated = store
            .update_repo(rec.uuid, |r| {
                r.ci_statuses.push(CiStatusRecord {
                    commit: c3.commit_oid.clone(),
                    context: "cast/build".into(),
                    state: "success".into(),
                    target_url: None,
                    description: "ok".into(),
                    updated_at: Utc::now(),
                });
                Ok(())
            })
            .unwrap();

        let health = repo_health(&bare, &updated, None).unwrap();
        assert!(health.hygiene.has_readme);
        assert!(health.hygiene.has_license);
        assert_eq!(health.build.passed, 1);
        assert_eq!(health.build.pass_rate, Some(100.0));
        assert!(health.score > 50);
        assert_eq!(
            health.links.ownership,
            "/api/v1/veco/repo/alice/core/-/ownership"
        );
    }
}
