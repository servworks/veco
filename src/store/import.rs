//! One-time idempotent importer from legacy bare repositories, `.forge/` metadata, and mirror state.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::VecoConfig;
use crate::error::Result;
use crate::git::configure_bare_repo;
use crate::path::RepoPath;
use crate::store::{
    MirrorDirection, MirrorLink, MirrorSyncState, RadicleRepoConfig, RepoRecord, StateStore,
};

/// Summary returned by `import_legacy`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportReport {
    /// Users auto-created from discovered root namespaces.
    pub users_created: usize,
    /// Repositories newly registered in `StateStore`.
    pub repos_imported: usize,
    /// Repositories skipped because they were already tracked.
    pub repos_skipped: usize,
    /// Mirror links imported from legacy `.forge/` or mirror JSON files.
    pub mirrors_imported: usize,
    /// Warnings encountered during discovery.
    pub warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct LegacyRepoMeta {
    #[serde(default)]
    private: bool,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    description: String,
    #[serde(default)]
    default_branch: Option<String>,
    #[serde(default)]
    rid: Option<String>,
    #[serde(default)]
    mirrors: Vec<LegacyMirrorEntry>,
}

#[derive(Debug, Deserialize)]
struct LegacyMirrorEntry {
    #[serde(default = "default_mirror_name")]
    name: String,
    remote_url: String,
    #[serde(default)]
    direction: MirrorDirection,
}

fn default_mirror_name() -> String {
    "origin".to_string()
}

/// Scans `repos_dir` for bare `*.git` repositories and imports them idempotently into `StateStore`.
pub fn import_legacy(
    cfg: &VecoConfig,
    store: &StateStore,
    legacy_forge_dir: Option<&Path>,
) -> Result<ImportReport> {
    let mut report = ImportReport::default();
    if !cfg.repos_dir.exists() {
        return Ok(report);
    }

    let mut discovered = Vec::new();
    walk_bare_repos(&cfg.repos_dir, &cfg.repos_dir, &mut discovered)?;

    for rel_repo in discovered {
        let rp = match RepoPath::parse(&rel_repo) {
            Ok(p) => p,
            Err(e) => {
                report.warnings.push(format!("skipped '{rel_repo}': {e}"));
                continue;
            }
        };
        if rp.is_wiki() {
            continue;
        }

        // Ensure root namespace user exists.
        let owner = rp.owner().to_lower();
        if !store.root_namespace_exists(&owner)? {
            store.create_user(&owner, None, None, false, false)?;
            report.users_created += 1;
        }

        let disk = rp.bare_disk_path(&cfg.repos_dir);
        let _ = configure_bare_repo(&disk);

        if store.get_repo_by_path(&rp)?.is_some() {
            report.repos_skipped += 1;
            continue;
        }

        // Load optional legacy `.forge/<owner>/<repo>.json` metadata if supplied.
        let legacy_meta = legacy_forge_dir.and_then(|dir| {
            let candidate = dir.join(format!("{}.json", rp.canonical()));
            fs::read_to_string(candidate)
                .ok()
                .and_then(|s| serde_json::from_str::<LegacyRepoMeta>(&s).ok())
        });

        let mut mirrors = Vec::new();
        let (private, archived, description, default_branch, rid) = match legacy_meta {
            Some(m) => {
                for lm in m.mirrors {
                    mirrors.push(MirrorLink {
                        id: Uuid::new_v4(),
                        name: lm.name,
                        remote_url: lm.remote_url,
                        direction: lm.direction,
                        enabled: true,
                        state: MirrorSyncState::Idle,
                        last_synced_refs: BTreeMap::new(),
                        last_sync_at: None,
                        last_error: None,
                    });
                    report.mirrors_imported += 1;
                }
                (
                    m.private,
                    m.archived,
                    m.description,
                    m.default_branch
                        .unwrap_or_else(|| detect_head_branch(&disk, &cfg.default_branch)),
                    m.rid,
                )
            }
            None => (
                cfg.private_by_default,
                false,
                String::new(),
                detect_head_branch(&disk, &cfg.default_branch),
                None,
            ),
        };

        let has_wiki = rp.wiki_repo().bare_disk_path(&cfg.repos_dir).exists();
        let now = Utc::now();
        let record = RepoRecord {
            uuid: Uuid::new_v4(),
            path: rp.canonical(),
            rid: rid.clone(),
            private,
            archived,
            is_template: false,
            description,
            default_branch,
            topics: Vec::new(),
            stars: Vec::new(),
            watchers: Vec::new(),
            forked_from: None,
            has_wiki,
            webhooks: Vec::new(),
            mirrors,
            radicle: RadicleRepoConfig {
                published: rid.is_some(),
                rid,
                delegates: Vec::new(),
                last_sync_at: None,
            },
            ci_statuses: Vec::new(),
            release_links: Vec::new(),
            deployments: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        store.insert_repo(record)?;
        report.repos_imported += 1;
    }

    Ok(report)
}

fn walk_bare_repos(root: &Path, current: &Path, out: &mut Vec<String>) -> Result<()> {
    for entry in fs::read_dir(current)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        if name.ends_with(".git") {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                out.push(rel_str);
            }
        } else {
            walk_bare_repos(root, &path, out)?;
        }
    }
    Ok(())
}

fn detect_head_branch(bare_dir: &Path, fallback: &str) -> String {
    if let Ok(head) = fs::read_to_string(bare_dir.join("HEAD"))
        && let Some(sym) = head.trim().strip_prefix("ref: refs/heads/")
        && !sym.is_empty()
    {
        return sym.to_string();
    }
    fallback.to_string()
}
