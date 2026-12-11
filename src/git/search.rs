//! Parallel in-process `gix` code and commit search using `rayon`, `memchr`, and `regex`.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use gix::bstr::ByteSlice;
use gix::object::tree::EntryKind;
use memchr::memmem;
use rayon::prelude::*;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

use crate::error::{Result, VecoError};
use crate::git::read::{commit_to_info, is_binary_bytes, open_gix, resolve_commit_oid};

/// Maximum allowed length in bytes of a search query.
pub const MAX_SEARCH_QUERY_BYTES: usize = 512;

/// Maximum compiled regex and DFA size in bytes (256 KiB).
const MAX_REGEX_BYTES: usize = 256 * 1024;

/// Maximum blob size in bytes inspected during code search (1 MiB).
const MAX_SEARCH_BLOB_BYTES: u64 = 1024 * 1024;

/// Maximum number of commits inspected per repository during commit search.
const MAX_COMMIT_WALK_DEPTH: usize = 10_000;

/// Search query parameters.
#[derive(Debug, Clone)]
pub struct SearchOptions {
    /// Query text or regular expression.
    pub query: String,
    /// Treat `query` as a regular expression instead of a case-insensitive substring.
    pub is_regex: bool,
    /// Search commit messages instead of tree file contents.
    pub search_commits: bool,
    /// Optional revision to search (defaults to `HEAD`).
    pub rev: Option<String>,
    /// Maximum total matches to return across repositories.
    pub limit: usize,
}

/// Target repository descriptor passed into parallel search.
#[derive(Debug, Clone)]
pub struct SearchTarget {
    /// Canonical repository path (e.g. `bresilla/veco`).
    pub repo_path: String,
    /// On-disk bare repository directory.
    pub bare_dir: PathBuf,
}

/// Single code or commit search hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchMatch {
    /// Canonical repository path.
    pub repo: String,
    /// Hit kind (`code` or `commit`).
    pub kind: String,
    /// Relative file path (for code) or commit SHA (for commits).
    pub location: String,
    /// 1-based line number (for code hits).
    #[serde(default)]
    pub line_no: Option<usize>,
    /// Matched line or commit subject.
    pub snippet: String,
}

enum Matcher {
    Substring { lower_needle: String },
    Regex(regex::Regex),
}

impl Matcher {
    fn compile(query: &str, is_regex: bool) -> Result<Self> {
        if query.is_empty() {
            return Err(VecoError::InvalidInput(
                "search query must not be empty".to_string(),
            ));
        }
        if query.len() > MAX_SEARCH_QUERY_BYTES {
            return Err(VecoError::InvalidInput(format!(
                "search query exceeds {MAX_SEARCH_QUERY_BYTES} byte limit"
            )));
        }
        if is_regex {
            let re = RegexBuilder::new(query)
                .case_insensitive(true)
                .size_limit(MAX_REGEX_BYTES)
                .dfa_size_limit(MAX_REGEX_BYTES)
                .build()
                .map_err(|e| VecoError::InvalidInput(format!("invalid regex: {e}")))?;
            Ok(Self::Regex(re))
        } else {
            Ok(Self::Substring {
                lower_needle: query.to_ascii_lowercase(),
            })
        }
    }

    fn matches_line(&self, line: &str) -> bool {
        match self {
            Self::Substring { lower_needle } => {
                let hay = line.to_ascii_lowercase();
                memmem::find(hay.as_bytes(), lower_needle.as_bytes()).is_some()
            }
            Self::Regex(re) => re.is_match(line),
        }
    }
}

/// Executes a parallel search across one or more bare repositories.
pub fn search_repos(targets: &[SearchTarget], opts: &SearchOptions) -> Result<Vec<SearchMatch>> {
    let matcher = Matcher::compile(&opts.query, opts.is_regex)?;
    let limit = if opts.limit == 0 { 100 } else { opts.limit };
    let counter = AtomicUsize::new(0);

    let per_repo: Vec<Vec<SearchMatch>> = targets
        .par_iter()
        .map(|target| {
            if counter.load(Ordering::Relaxed) >= limit {
                return Vec::new();
            }
            if opts.search_commits {
                search_single_repo_commits(target, &matcher, opts.rev.as_deref(), limit, &counter)
            } else {
                search_single_repo_code(target, &matcher, opts.rev.as_deref(), limit, &counter)
            }
        })
        .collect();

    let mut all: Vec<SearchMatch> = per_repo.into_iter().flatten().collect();
    all.sort_by(|a, b| {
        a.repo
            .cmp(&b.repo)
            .then(a.location.cmp(&b.location))
            .then(a.line_no.cmp(&b.line_no))
    });
    all.truncate(limit);
    Ok(all)
}

fn search_single_repo_code(
    target: &SearchTarget,
    matcher: &Matcher,
    rev: Option<&str>,
    limit: usize,
    counter: &AtomicUsize,
) -> Vec<SearchMatch> {
    let Ok(repo) = open_gix(&target.bare_dir) else {
        return Vec::new();
    };
    let Ok(Some(oid)) = resolve_commit_oid(&repo, rev) else {
        return Vec::new();
    };
    let Ok(commit) = repo.find_commit(oid) else {
        return Vec::new();
    };
    let Ok(tree) = commit.tree() else {
        return Vec::new();
    };

    let mut blobs = Vec::new();
    collect_blobs(&repo, &tree, "", &mut blobs);

    let mut matches = Vec::new();
    for (path, blob_oid) in blobs {
        if counter.load(Ordering::Relaxed) >= limit {
            break;
        }
        if let Ok(hdr) = repo.find_header(blob_oid)
            && hdr.size() > MAX_SEARCH_BLOB_BYTES
        {
            continue;
        }
        let Ok(blob) = repo.find_blob(blob_oid) else {
            continue;
        };
        if blob.data.len() as u64 > MAX_SEARCH_BLOB_BYTES || is_binary_bytes(&blob.data) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&blob.data) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            if matcher.matches_line(line) {
                let prev = counter.fetch_add(1, Ordering::Relaxed);
                if prev >= limit {
                    return matches;
                }
                matches.push(SearchMatch {
                    repo: target.repo_path.clone(),
                    kind: "code".to_string(),
                    location: path.clone(),
                    line_no: Some(idx + 1),
                    snippet: line.chars().take(240).collect(),
                });
            }
        }
    }
    matches
}

fn collect_blobs(
    repo: &gix::Repository,
    tree: &gix::Tree<'_>,
    prefix: &str,
    out: &mut Vec<(String, gix::ObjectId)>,
) {
    for item in tree.iter() {
        let Ok(entry) = item else { continue };
        let name = entry.filename().to_str_lossy();
        let full = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        match entry.mode().kind() {
            EntryKind::Tree => {
                if let Ok(sub) = repo.find_tree(entry.oid()) {
                    collect_blobs(repo, &sub, &full, out);
                }
            }
            EntryKind::Blob | EntryKind::BlobExecutable => {
                out.push((full, entry.oid().to_owned()));
            }
            _ => {}
        }
    }
}

fn search_single_repo_commits(
    target: &SearchTarget,
    matcher: &Matcher,
    rev: Option<&str>,
    limit: usize,
    counter: &AtomicUsize,
) -> Vec<SearchMatch> {
    let Ok(repo) = open_gix(&target.bare_dir) else {
        return Vec::new();
    };
    let Ok(Some(oid)) = resolve_commit_oid(&repo, rev) else {
        return Vec::new();
    };
    let Ok(walk) = repo.rev_walk([oid]).all() else {
        return Vec::new();
    };

    let mut matches = Vec::new();
    for (walked, item) in walk.enumerate() {
        if walked >= MAX_COMMIT_WALK_DEPTH || counter.load(Ordering::Relaxed) >= limit {
            break;
        }
        let Ok(info) = item else { continue };
        let Ok(commit) = info.object() else { continue };
        let Ok(ci) = commit_to_info(&commit) else {
            continue;
        };
        if matcher.matches_line(&ci.message) {
            let prev = counter.fetch_add(1, Ordering::Relaxed);
            if prev >= limit {
                break;
            }
            matches.push(SearchMatch {
                repo: target.repo_path.clone(),
                kind: "commit".to_string(),
                location: ci.oid,
                line_no: None,
                snippet: ci.subject,
            });
        }
    }
    matches
}
