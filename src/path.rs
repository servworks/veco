//! Validated path segments, nested namespaces, and repository paths.

use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, VecoError};

const MAX_SEGMENT_LEN: usize = 100;

const RESERVED_ROOT_NAMES: &[&str] = &[
    "api",
    "bff",
    "org",
    "orgs",
    "u",
    "user",
    "users",
    "explore",
    "radicle",
    "mirrors",
    "mirror",
    "health",
    "healthz",
    "readyz",
    "metrics",
    "settings",
    "login",
    "logout",
    "auth",
    "oauth",
    "static",
    "assets",
    "robots.txt",
    "favicon.ico",
    "sitemap.xml",
    "search",
    "snippets",
    "trash",
    "new",
    "admin",
    "system",
    "internal",
    "webhooks",
    "ci",
    "lfs",
];

/// Checks whether a top-level user/org name conflicts with a reserved Veco or Halo route.
pub fn is_reserved_root_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    RESERVED_ROOT_NAMES.contains(&lower.as_str())
}

/// Single validated path component used for owners, folders, and repository names.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Segment(String);

impl Segment {
    /// Parses and validates a single namespace or repository path segment.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() {
            return Err(VecoError::InvalidPath("empty path segment".to_string()));
        }
        if raw.len() > MAX_SEGMENT_LEN {
            return Err(VecoError::InvalidPath(format!(
                "segment exceeds {MAX_SEGMENT_LEN} characters: {raw}"
            )));
        }
        if raw == "." || raw == ".." {
            return Err(VecoError::InvalidPath(format!(
                "dot traversal segment rejected: {raw}"
            )));
        }
        if raw.starts_with('.') || raw.starts_with('-') {
            return Err(VecoError::InvalidPath(format!(
                "segment cannot start with '.' or '-': {raw}"
            )));
        }
        let lower = raw.to_ascii_lowercase();
        if lower.ends_with(".git") || lower.ends_with(".wiki") {
            return Err(VecoError::InvalidPath(format!(
                "segment cannot end with '.git' or '.wiki': {raw}"
            )));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(VecoError::InvalidPath(format!(
                "segment contains invalid characters: {raw}"
            )));
        }
        Ok(Self(raw.to_string()))
    }

    /// Returns the segment string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the ASCII lowercase form for case-insensitive collision checks.
    pub fn to_lower(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Segment {
    type Error = VecoError;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

impl From<Segment> for String {
    fn from(value: Segment) -> Self {
        value.0
    }
}

/// Validated namespace path of one or more segments (`owner` or `owner/folder/...`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct NamespacePath {
    segments: Vec<Segment>,
}

impl NamespacePath {
    /// Parses a slash-separated namespace path.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.starts_with('/') || raw.ends_with('/') {
            return Err(VecoError::InvalidPath(format!(
                "invalid namespace path: {raw}"
            )));
        }
        let mut segments = Vec::new();
        for part in raw.split('/') {
            segments.push(Segment::parse(part)?);
        }
        Ok(Self { segments })
    }

    /// Creates a namespace path from validated segments.
    pub fn from_segments(segments: Vec<Segment>) -> Result<Self> {
        if segments.is_empty() {
            return Err(VecoError::InvalidPath(
                "namespace requires at least one segment".to_string(),
            ));
        }
        Ok(Self { segments })
    }

    /// Returns all segments of this namespace.
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Returns the root owner segment (user or organization name).
    pub fn owner(&self) -> &Segment {
        &self.segments[0]
    }

    /// Returns the nested folder segments beneath the root owner.
    pub fn folders(&self) -> &[Segment] {
        &self.segments[1..]
    }

    /// Resolves this namespace directory under `repos_dir`.
    pub fn disk_path(&self, repos_dir: &Path) -> PathBuf {
        let mut path = repos_dir.to_path_buf();
        for seg in &self.segments {
            path.push(seg.as_str());
        }
        path
    }

    /// Returns canonical slash-joined string representation.
    pub fn canonical(&self) -> String {
        self.segments
            .iter()
            .map(Segment::as_str)
            .collect::<Vec<_>>()
            .join("/")
    }
}

impl fmt::Display for NamespacePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

impl TryFrom<String> for NamespacePath {
    type Error = VecoError;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

impl From<NamespacePath> for String {
    fn from(value: NamespacePath) -> Self {
        value.canonical()
    }
}

/// Validated repository path (`owner`, `owner/[folder/.../]repo`, optionally `.wiki`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RepoPath {
    parent: Option<NamespacePath>,
    name: Segment,
    is_wiki: bool,
}

impl RepoPath {
    /// Parses a repository path such as `owner`, `owner/repo`, `owner/a/b/repo.git`, or `owner/repo.wiki.git`.
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.starts_with('/') || raw.ends_with('/') {
            return Err(VecoError::InvalidPath(format!(
                "invalid repository path: {raw}"
            )));
        }
        let parts: Vec<&str> = raw.split('/').collect();

        let parent = if parts.len() >= 2 {
            let mut ns_segments = Vec::with_capacity(parts.len() - 1);
            for part in &parts[..parts.len() - 1] {
                ns_segments.push(Segment::parse(part)?);
            }
            Some(NamespacePath {
                segments: ns_segments,
            })
        } else {
            None
        };

        let last = parts[parts.len() - 1];
        let stripped_git = last.strip_suffix(".git").unwrap_or(last);
        let (base_name, is_wiki) = if let Some(base) = stripped_git.strip_suffix(".wiki") {
            (base, true)
        } else {
            (stripped_git, false)
        };

        let name = Segment::parse(base_name)?;
        Ok(Self {
            parent,
            name,
            is_wiki,
        })
    }

    /// Parses a Git transport path (SSH or Smart HTTP), tolerating a single leading `/`.
    pub fn parse_transport(raw: &str) -> Result<Self> {
        let trimmed = raw.strip_prefix('/').unwrap_or(raw);
        Self::parse(trimmed)
    }

    /// Returns whether this path targets a top-level user or organization root repository (`owner.git`).
    pub fn is_root_repo(&self) -> bool {
        self.parent.is_none()
    }

    /// Returns the parent namespace prefix (`None` for 1-segment root repositories).
    pub fn parent_namespace(&self) -> Option<&NamespacePath> {
        self.parent.as_ref()
    }

    /// Returns the full namespace path corresponding to this repository's container path.
    pub fn as_namespace(&self) -> NamespacePath {
        let mut segments = self
            .parent
            .as_ref()
            .map(|p| p.segments().to_vec())
            .unwrap_or_default();
        segments.push(self.name.clone());
        NamespacePath { segments }
    }

    /// Returns the root owner segment.
    pub fn owner(&self) -> &Segment {
        self.parent
            .as_ref()
            .map(NamespacePath::owner)
            .unwrap_or(&self.name)
    }

    /// Returns the repository leaf name (without `.git` or `.wiki`).
    pub fn name(&self) -> &Segment {
        &self.name
    }

    /// Returns whether this path targets a repository wiki.
    pub fn is_wiki(&self) -> bool {
        self.is_wiki
    }

    /// Returns the parent code repository path (identical for non-wiki paths).
    pub fn parent_repo(&self) -> Self {
        Self {
            parent: self.parent.clone(),
            name: self.name.clone(),
            is_wiki: false,
        }
    }

    /// Returns the sibling wiki repository path.
    pub fn wiki_repo(&self) -> Self {
        Self {
            parent: self.parent.clone(),
            name: self.name.clone(),
            is_wiki: true,
        }
    }

    /// Returns the canonical path string (`owner`, `owner/folder/repo`, or `*.wiki`).
    pub fn canonical(&self) -> String {
        let leaf = if self.is_wiki {
            format!("{}.wiki", self.name)
        } else {
            self.name.as_str().to_string()
        };
        match &self.parent {
            Some(ns) => format!("{}/{leaf}", ns.canonical()),
            None => leaf,
        }
    }

    /// Returns the on-disk bare repository directory under `repos_dir`.
    pub fn bare_disk_path(&self, repos_dir: &Path) -> PathBuf {
        let mut dir = match &self.parent {
            Some(ns) => ns.disk_path(repos_dir),
            None => repos_dir.to_path_buf(),
        };
        let leaf = if self.is_wiki {
            format!("{}.wiki.git", self.name)
        } else {
            format!("{}.git", self.name)
        };
        dir.push(leaf);
        dir
    }

    /// Checks whether this repository strictly resides inside the given namespace prefix.
    pub fn is_under_namespace(&self, prefix: &NamespacePath) -> bool {
        let Some(parent) = &self.parent else {
            return false;
        };
        let segs = parent.segments();
        let p_segs = prefix.segments();
        if segs.len() < p_segs.len() {
            return false;
        }
        segs[..p_segs.len()]
            .iter()
            .zip(p_segs.iter())
            .all(|(a, b)| a.to_lower() == b.to_lower())
    }

    /// Checks whether this repository is the container repo for `prefix` or strictly resides beneath it.
    pub fn matches_namespace_or_descendant(&self, prefix: &NamespacePath) -> bool {
        if self.is_under_namespace(prefix) {
            return true;
        }
        let own = self.as_namespace();
        let own_segs = own.segments();
        let p_segs = prefix.segments();
        own_segs.len() == p_segs.len()
            && own_segs
                .iter()
                .zip(p_segs.iter())
                .all(|(a, b)| a.to_lower() == b.to_lower())
    }

    /// Rewrites the namespace prefix when a parent folder is moved (including the folder's own repo).
    pub fn rebase_namespace(&self, from: &NamespacePath, to: &NamespacePath) -> Result<Self> {
        if let Some(parent) = &self.parent
            && self.is_under_namespace(from)
        {
            let mut new_segs = to.segments().to_vec();
            new_segs.extend_from_slice(&parent.segments()[from.segments().len()..]);
            return Ok(Self {
                parent: Some(NamespacePath { segments: new_segs }),
                name: self.name.clone(),
                is_wiki: self.is_wiki,
            });
        }
        if self.matches_namespace_or_descendant(from) {
            let to_segs = to.segments();
            let leaf = to_segs.last().expect("non-empty namespace").clone();
            let parent = if to_segs.len() > 1 {
                Some(NamespacePath {
                    segments: to_segs[..to_segs.len() - 1].to_vec(),
                })
            } else {
                None
            };
            return Ok(Self {
                parent,
                name: leaf,
                is_wiki: self.is_wiki,
            });
        }
        Err(VecoError::InvalidPath(format!(
            "{} is not under {}",
            self.canonical(),
            from.canonical()
        )))
    }
}

impl fmt::Display for RepoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

impl TryFrom<String> for RepoPath {
    type Error = VecoError;

    fn try_from(value: String) -> Result<Self> {
        Self::parse(&value)
    }
}

impl From<RepoPath> for String {
    fn from(value: RepoPath) -> Self {
        value.canonical()
    }
}

/// Validates whether a Git reference name is safe for client pushes (blocks internal namespaces).
pub fn is_internal_ref(ref_name: &str) -> bool {
    ref_name == "refs/veco"
        || ref_name.starts_with("refs/veco/")
        || ref_name == "refs/forge"
        || ref_name.starts_with("refs/forge/")
        || ref_name == "refs/cobs"
        || ref_name.starts_with("refs/cobs/")
        || ref_name == "refs/pull"
        || ref_name.starts_with("refs/pull/")
}

/// Checks whether a Git reference name targets the Desk state namespace (`refs/desk/*`).
pub fn is_desk_ref(ref_name: &str) -> bool {
    ref_name
        .strip_prefix("refs/desk/")
        .is_some_and(|rest| !rest.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_root_nested_and_wiki_paths() {
        let root = RepoPath::parse("servworks.git").unwrap();
        assert!(root.is_root_repo());
        assert!(root.parent_namespace().is_none());
        assert_eq!(root.canonical(), "servworks");
        assert_eq!(root.owner().as_str(), "servworks");
        assert_eq!(root.name().as_str(), "servworks");
        assert_eq!(
            root.bare_disk_path(Path::new("/repos")),
            PathBuf::from("/repos/servworks.git")
        );

        let root_wiki = RepoPath::parse("servworks.wiki.git").unwrap();
        assert!(root_wiki.is_root_repo());
        assert!(root_wiki.is_wiki());
        assert_eq!(root_wiki.canonical(), "servworks.wiki");
        assert_eq!(root_wiki.parent_repo().canonical(), "servworks");

        let p = RepoPath::parse("bresilla/tools/sub/veco.git").unwrap();
        assert!(!p.is_root_repo());
        assert_eq!(p.canonical(), "bresilla/tools/sub/veco");
        assert_eq!(p.owner().as_str(), "bresilla");
        assert!(!p.is_wiki());

        let w = RepoPath::parse("bresilla/tools/veco.wiki.git").unwrap();
        assert_eq!(w.canonical(), "bresilla/tools/veco.wiki");
        assert!(w.is_wiki());
        assert_eq!(w.parent_repo().canonical(), "bresilla/tools/veco");

        let ns = NamespacePath::parse("org1/folder1").unwrap();
        let folder_repo = RepoPath::parse("org1/folder1.git").unwrap();
        assert!(!folder_repo.is_under_namespace(&ns));
        assert!(folder_repo.matches_namespace_or_descendant(&ns));
        let rebased = folder_repo
            .rebase_namespace(&ns, &NamespacePath::parse("org1/folder2").unwrap())
            .unwrap();
        assert_eq!(rebased.canonical(), "org1/folder2");
    }

    #[test]
    fn rejects_invalid_segments() {
        for bad in [
            "",
            "/leading/slash",
            "trailing/slash/",
            "owner/.veco/repo",
            "owner/.forge/repo",
            "owner/../repo",
            "owner/-bad/repo",
            "owner/mid.git/repo",
            "owner/mid.wiki/repo",
            "owner/bad space/repo",
            "owner/repo.git.git",
        ] {
            assert!(RepoPath::parse(bad).is_err(), "expected error for {bad}");
        }
        assert!(is_reserved_root_name("orgs"));
        assert!(is_reserved_root_name("API"));
        assert!(is_reserved_root_name("radicle"));
        assert!(!is_reserved_root_name("servworks"));
        assert!(!is_reserved_root_name("bresilla"));
    }

    #[test]
    fn detects_internal_refs() {
        assert!(is_internal_ref("refs/veco/meta"));
        assert!(is_internal_ref("refs/forge/meta"));
        assert!(is_internal_ref("refs/cobs/xyz.radicle.issue/1"));
        assert!(is_internal_ref("refs/pull/1/head"));
        assert!(!is_internal_ref("refs/heads/main"));
        assert!(!is_internal_ref("refs/tags/v1.0.0"));
        assert!(is_desk_ref("refs/desk/state"));
        assert!(is_desk_ref("refs/desk/proj/state"));
        assert!(!is_desk_ref("refs/desk"));
        assert!(!is_desk_ref("refs/desk/"));
        assert!(!is_desk_ref("refs/heads/main"));
    }
}
