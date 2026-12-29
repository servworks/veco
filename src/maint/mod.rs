//! Maintenance subsystem: built-in scheduler, `doctor`, `gc`, `fsck`, `commit-graph`, `stats`, `trash-prune`, and verified backups.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::acl::Policy;
use crate::config::{S3BackupConfig, VecoConfig};
use crate::error::{Result, VecoError};
use crate::git::RepoManager;
use crate::path::RepoPath;
use crate::radicle::{CobStore, RadicleEngine};
use crate::store::StateStore;

/// Individual health check item inside `DoctorReport`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    /// Check name.
    pub name: String,
    /// Outcome (`ok`, `warn`, `fail`).
    pub status: String,
    /// Human-readable diagnostic detail.
    pub detail: String,
}

/// Complete system health report produced by `veco doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    /// True if zero checks failed (`warn` does not flip `ok` to false).
    pub ok: bool,
    /// Ordered diagnostic check results.
    pub checks: Vec<DoctorCheck>,
}

/// Outcome of a per-repository maintenance pass (`gc`, `fsck`, `commit-graph`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintTaskResult {
    /// Repository canonical path.
    pub repo_path: String,
    /// Operation name (`gc`, `fsck`, `commit-graph`).
    pub operation: String,
    /// Whether the Git command exited cleanly.
    pub ok: bool,
    /// Command stderr or diagnostic output.
    pub detail: String,
}

/// Aggregate repository, user, COB, and storage statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageStats {
    /// Total users.
    pub users: usize,
    /// Total organizations.
    pub orgs: usize,
    /// Total active repositories.
    pub repos: usize,
    /// Total trashed repositories.
    pub trash_entries: usize,
    /// Total native Radicle issues across all active repos.
    pub total_issues: usize,
    /// Total native Radicle patches across all active repos.
    pub total_patches: usize,
    /// Total disk bytes under `repos_dir`.
    pub repos_bytes: u64,
    /// Total disk bytes under `state_dir`.
    pub state_bytes: u64,
    /// Total disk bytes under `RAD_HOME/storage`.
    #[serde(default)]
    pub radicle_storage_bytes: u64,
    /// Total disk bytes under `<state_dir>/jj`.
    #[serde(default)]
    pub jj_storage_bytes: u64,
    /// Total disk bytes under `<state_dir>/attachments`.
    #[serde(default)]
    pub attachments_bytes: u64,
}

/// Verified backup archive summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupReport {
    /// Output `.tar.gz` path.
    pub output: PathBuf,
    /// Compressed archive size in bytes.
    pub bytes: u64,
    /// SHA-256 hex checksum of the archive.
    pub sha256: String,
    /// Number of archive entries verified upon read-back.
    pub entries_verified: usize,
    /// Optional uploaded S3 object URI (`s3://<bucket>/<key>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_uri: Option<String>,
}

/// Runs comprehensive health checks across config, disk layout, policy, repos, and Git/Radicle binaries.
pub fn run_doctor(cfg: &VecoConfig, store: &StateStore) -> Result<DoctorReport> {
    let mut checks = Vec::new();

    // 1. Git binary check.
    match Command::new("git").arg("--version").output() {
        Ok(out) if out.status.success() => checks.push(DoctorCheck {
            name: "git-binary".into(),
            status: "ok".into(),
            detail: String::from_utf8_lossy(&out.stdout).trim().to_string(),
        }),
        _ => checks.push(DoctorCheck {
            name: "git-binary".into(),
            status: "fail".into(),
            detail: "git binary not found in PATH".into(),
        }),
    }

    // 2. State dir & repos dir existence.
    if cfg.state_dir.exists() {
        checks.push(DoctorCheck {
            name: "state-dir".into(),
            status: "ok".into(),
            detail: cfg.state_dir.display().to_string(),
        });
    } else {
        checks.push(DoctorCheck {
            name: "state-dir".into(),
            status: "fail".into(),
            detail: format!("missing state_dir: {}", cfg.state_dir.display()),
        });
    }

    if cfg.repos_dir.exists() {
        checks.push(DoctorCheck {
            name: "repos-dir".into(),
            status: "ok".into(),
            detail: cfg.repos_dir.display().to_string(),
        });
    } else {
        checks.push(DoctorCheck {
            name: "repos-dir".into(),
            status: "warn".into(),
            detail: format!("repos_dir not created yet: {}", cfg.repos_dir.display()),
        });
    }

    // 3. Policy validation.
    match Policy::load_or_default(&cfg.policy_path()) {
        Ok(pol) => checks.push(DoctorCheck {
            name: "policy".into(),
            status: "ok".into(),
            detail: format!(
                "valid ({} rules, {} groups)",
                pol.rules.len(),
                pol.groups.len()
            ),
        }),
        Err(e) => checks.push(DoctorCheck {
            name: "policy".into(),
            status: "fail".into(),
            detail: e.to_string(),
        }),
    }

    // 4. Repository metadata vs disk consistency.
    let repos = store.list_repos()?;
    let mut missing_on_disk = Vec::new();
    for r in &repos {
        if let Ok(rp) = RepoPath::parse(&r.path)
            && !rp.bare_disk_path(&cfg.repos_dir).exists()
        {
            missing_on_disk.push(r.path.clone());
        }
    }
    if missing_on_disk.is_empty() {
        checks.push(DoctorCheck {
            name: "repo-consistency".into(),
            status: "ok".into(),
            detail: format!("all {} tracked repo(s) present on disk", repos.len()),
        });
    } else {
        checks.push(DoctorCheck {
            name: "repo-consistency".into(),
            status: "fail".into(),
            detail: format!("missing bare dir(s): {}", missing_on_disk.join(", ")),
        });
    }

    // 5. Radicle node reachability, storage validation, and storage cap check.
    let rad = RadicleEngine::new(cfg.clone(), store.clone());
    if rad.node_online() {
        checks.push(DoctorCheck {
            name: "radicle-node".into(),
            status: "ok".into(),
            detail: "control socket online".into(),
        });
    } else {
        checks.push(DoctorCheck {
            name: "radicle-node".into(),
            status: "warn".into(),
            detail: "radicle-node control socket offline (local COBs still work)".into(),
        });
    }

    if cfg.radicle.enabled {
        if let Some(max_mb) = cfg.radicle.max_storage_mb {
            let cap = max_mb.saturating_mul(1024 * 1024);
            let used = rad.storage_usage_bytes();
            if used >= cap {
                checks.push(DoctorCheck {
                    name: "radicle-storage-cap".into(),
                    status: "warn".into(),
                    detail: format!(
                        "RAD_HOME/storage reached cap ({used} / {cap} bytes); unseed unused repos or raise max_storage_mb"
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    name: "radicle-storage-cap".into(),
                    status: "ok".into(),
                    detail: format!("{used} / {cap} bytes"),
                });
            }
        }

        if let Ok(profile) = crate::radicle::node::ensure_profile(cfg) {
            use radicle::storage::{
                ReadStorage as _, RemoteRepository as _, ValidateRepository as _,
            };
            let mut missing_rad = Vec::new();
            let mut invalid_rad = Vec::new();
            let mut validated = 0usize;
            for r in &repos {
                if !r.radicle.published {
                    continue;
                }
                let Some(rid_str) = r.rid.as_deref().or(r.radicle.rid.as_deref()) else {
                    missing_rad.push(r.path.clone());
                    continue;
                };
                let Ok(rid) = rid_str.parse::<radicle::identity::RepoId>() else {
                    invalid_rad.push(format!("{}: invalid rid {rid_str}", r.path));
                    continue;
                };
                match profile.storage.repository(rid) {
                    Ok(stored) => {
                        validated += 1;
                        match stored.remote(&profile.public_key) {
                            Ok(remote) => match stored.validate_remote(&remote) {
                                Ok(errs) if !errs.is_empty() => {
                                    invalid_rad.push(format!(
                                        "{} ({}): {} validation errors",
                                        r.path,
                                        rid,
                                        errs.len()
                                    ));
                                }
                                Err(e) => {
                                    invalid_rad.push(format!(
                                        "{} ({}): validation failed: {e}",
                                        r.path, rid
                                    ));
                                }
                                Ok(_) => {}
                            },
                            Err(e) => {
                                invalid_rad.push(format!(
                                    "{} ({}): missing local remote: {e}",
                                    r.path, rid
                                ));
                            }
                        }
                    }
                    Err(_) => missing_rad.push(format!("{} ({rid})", r.path)),
                }
            }
            if missing_rad.is_empty() && invalid_rad.is_empty() {
                checks.push(DoctorCheck {
                    name: "radicle-storage".into(),
                    status: "ok".into(),
                    detail: format!("validated {validated} published Radicle repo(s)"),
                });
            } else {
                let mut parts = Vec::new();
                if !missing_rad.is_empty() {
                    parts.push(format!("missing: {}", missing_rad.join(", ")));
                }
                if !invalid_rad.is_empty() {
                    parts.push(format!("invalid: {}", invalid_rad.join(", ")));
                }
                checks.push(DoctorCheck {
                    name: "radicle-storage".into(),
                    status: "warn".into(),
                    detail: parts.join("; "),
                });
            }
        }
        match Command::new("sqlite3").arg("--version").output() {
            Ok(out) if out.status.success() => checks.push(DoctorCheck {
                name: "sqlite3-binary".into(),
                status: "ok".into(),
                detail: String::from_utf8_lossy(&out.stdout).trim().to_string(),
            }),
            _ => checks.push(DoctorCheck {
                name: "sqlite3-binary".into(),
                status: "warn".into(),
                detail: "sqlite3 CLI not found in PATH (online RAD_HOME SQLite snapshots require sqlite3)".into(),
            }),
        }
    }

    // 6. JJ sidecar storage consistency check.
    let jj_root = cfg.state_dir.join("jj");
    if jj_root.exists() {
        let known_uuids: std::collections::HashSet<String> = repos
            .iter()
            .map(|r| r.uuid.to_string())
            .chain(
                store
                    .list_trash()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|t| t.repo.uuid.to_string()),
            )
            .collect();
        let mut active_sidecars = 0usize;
        let mut orphaned = Vec::new();
        if let Ok(entries) = fs::read_dir(&jj_root) {
            for entry in entries.flatten() {
                if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if known_uuids.contains(&name) {
                    active_sidecars += 1;
                } else {
                    orphaned.push(name);
                }
            }
        }
        if orphaned.is_empty() {
            checks.push(DoctorCheck {
                name: "jj-sidecar".into(),
                status: "ok".into(),
                detail: format!("{active_sidecars} JJ sidecar(s) consistent"),
            });
        } else {
            checks.push(DoctorCheck {
                name: "jj-sidecar".into(),
                status: "warn".into(),
                detail: format!("{} orphaned JJ sidecar dir(s)", orphaned.len()),
            });
        }
    }

    // 7. Attachments storage consistency check.
    let att_root = cfg.state_dir.join("attachments");
    if att_root.exists() {
        let known_uuids: std::collections::HashSet<String> = repos
            .iter()
            .map(|r| r.uuid.to_string())
            .chain(
                store
                    .list_trash()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|t| t.repo.uuid.to_string()),
            )
            .collect();
        let mut active_dirs = 0usize;
        let mut orphaned = Vec::new();
        if let Ok(entries) = fs::read_dir(&att_root) {
            for entry in entries.flatten() {
                if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                if known_uuids.contains(&name) {
                    active_dirs += 1;
                } else {
                    orphaned.push(name);
                }
            }
        }
        if orphaned.is_empty() {
            checks.push(DoctorCheck {
                name: "attachments".into(),
                status: "ok".into(),
                detail: format!("{active_dirs} attachment dir(s) consistent"),
            });
        } else {
            checks.push(DoctorCheck {
                name: "attachments".into(),
                status: "warn".into(),
                detail: format!("{} orphaned attachment dir(s)", orphaned.len()),
            });
        }
    }

    let ok = !checks.iter().any(|c| c.status == "fail");
    Ok(DoctorReport { ok, checks })
}

/// Runs `git gc --auto` on one or all tracked bare repositories (and `RAD_HOME/storage` when unfiltered).
pub fn run_gc(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_filter: Option<&RepoPath>,
) -> Result<Vec<MaintTaskResult>> {
    let mut results =
        run_git_maint_op(cfg, store, repo_filter, "gc", &["gc", "--auto", "--quiet"])?;
    if repo_filter.is_none() {
        run_radicle_git_maint_op(cfg, "gc", &["gc", "--auto", "--quiet"], &mut results)?;
    }
    Ok(results)
}

/// Runs `git fsck --full --no-dangling` on one or all tracked bare repositories (and `RAD_HOME/storage` when unfiltered).
pub fn run_fsck(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_filter: Option<&RepoPath>,
) -> Result<Vec<MaintTaskResult>> {
    let mut results = run_git_maint_op(
        cfg,
        store,
        repo_filter,
        "fsck",
        &["fsck", "--full", "--no-dangling"],
    )?;
    if repo_filter.is_none() {
        run_radicle_git_maint_op(
            cfg,
            "fsck",
            &["fsck", "--full", "--no-dangling"],
            &mut results,
        )?;
    }
    Ok(results)
}

fn run_radicle_git_maint_op(
    cfg: &VecoConfig,
    op_name: &str,
    git_args: &[&str],
    results: &mut Vec<MaintTaskResult>,
) -> Result<()> {
    if !cfg.radicle.enabled {
        return Ok(());
    }
    let Ok(profile) = crate::radicle::node::ensure_profile(cfg) else {
        return Ok(());
    };
    use radicle::storage::ReadStorage as _;
    let Ok(infos) = profile.storage.repositories() else {
        return Ok(());
    };
    for info in infos {
        let repo_dir = profile.storage.path_of(&info.rid);
        if !repo_dir.exists() {
            continue;
        }
        let out = Command::new("git")
            .env_remove("VECO_PROXY_SECRET")
            .env_remove("VECO_CAST_TOKEN")
            .env_remove("VECO_MUROS_TOKEN")
            .env_remove("VECO_LFS_TOKEN")
            .arg("--git-dir")
            .arg(&repo_dir)
            .args(git_args)
            .output()?;
        results.push(MaintTaskResult {
            repo_path: format!("radicle:{}", info.rid),
            operation: op_name.to_string(),
            ok: out.status.success(),
            detail: if out.status.success() {
                "ok".to_string()
            } else {
                String::from_utf8_lossy(&out.stderr).trim().to_string()
            },
        });
    }
    Ok(())
}

/// Runs `git commit-graph write --reachable --changed-paths` on one or all repositories.
pub fn run_commit_graph(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_filter: Option<&RepoPath>,
) -> Result<Vec<MaintTaskResult>> {
    run_git_maint_op(
        cfg,
        store,
        repo_filter,
        "commit-graph",
        &["commit-graph", "write", "--reachable", "--changed-paths"],
    )
}

fn run_git_maint_op(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_filter: Option<&RepoPath>,
    op_name: &str,
    git_args: &[&str],
) -> Result<Vec<MaintTaskResult>> {
    let targets = match repo_filter {
        Some(rp) => {
            let rec = store
                .get_repo_by_path(rp)?
                .ok_or_else(|| VecoError::NotFound(format!("repository not found: {rp}")))?;
            vec![rec]
        }
        None => store.list_repos()?,
    };

    let mut results = Vec::new();
    for rec in targets {
        let Ok(rp) = RepoPath::parse(&rec.path) else {
            continue;
        };
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        if !bare.exists() {
            results.push(MaintTaskResult {
                repo_path: rec.path,
                operation: op_name.to_string(),
                ok: false,
                detail: "bare directory missing".into(),
            });
            continue;
        }
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(git_args)
            .output()?;
        let detail = if out.status.success() {
            "ok".to_string()
        } else {
            String::from_utf8_lossy(&out.stderr).trim().to_string()
        };
        results.push(MaintTaskResult {
            repo_path: rec.path,
            operation: op_name.to_string(),
            ok: out.status.success(),
            detail,
        });
    }
    Ok(results)
}

/// Computes aggregate storage, user, repository, and COB statistics.
pub fn compute_stats(cfg: &VecoConfig, store: &StateStore) -> Result<StorageStats> {
    let users = store.list_users()?.len();
    let orgs = store.list_orgs()?.len();
    let repos = store.list_repos()?;
    let trash_entries = store.list_trash()?.len();

    let mut total_issues = 0usize;
    let mut total_patches = 0usize;
    for r in &repos {
        if let Ok(rp) = RepoPath::parse(&r.path) {
            let bare = rp.bare_disk_path(&cfg.repos_dir);
            if bare.exists() {
                total_issues += CobStore::list_issues(&bare, None)
                    .map(|v| v.len())
                    .unwrap_or(0);
                total_patches += CobStore::list_patches(&bare, None)
                    .map(|v| v.len())
                    .unwrap_or(0);
            }
        }
    }

    Ok(StorageStats {
        users,
        orgs,
        repos: repos.len(),
        trash_entries,
        total_issues,
        total_patches,
        repos_bytes: dir_size_bytes(&cfg.repos_dir),
        state_bytes: dir_size_bytes(&cfg.state_dir),
        radicle_storage_bytes: dir_size_bytes(&cfg.radicle.rad_home.join("storage")),
        jj_storage_bytes: dir_size_bytes(&cfg.state_dir.join("jj")),
        attachments_bytes: dir_size_bytes(&cfg.state_dir.join("attachments")),
    })
}

/// Permanently purges trash entries older than `retention_days` (default `cfg.trash_retention_days`).
pub fn prune_trash(
    cfg: &VecoConfig,
    store: &StateStore,
    retention_days_override: Option<u64>,
) -> Result<Vec<String>> {
    let days = retention_days_override.unwrap_or(cfg.trash_retention_days);
    let cutoff = Utc::now() - ChronoDuration::days(days as i64);
    let mgr = RepoManager::new(
        cfg.clone(),
        store.clone(),
        crate::events::EventBus::default(),
    );

    let mut purged = Vec::new();
    for entry in store.list_trash()? {
        if entry.deleted_at <= cutoff {
            mgr.purge_trash(&entry.id)?;
            purged.push(entry.id);
        }
    }
    Ok(purged)
}

/// Creates and verifies a `0600` `.tar.gz` backup containing `state_dir`, `repos_dir`, and `RAD_HOME`.
pub fn create_verified_backup(cfg: &VecoConfig, output: &Path) -> Result<BackupReport> {
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }

    let sqlite_scratch = tempfile::tempdir()?;
    let tmp_out = output.with_extension(format!("tar.gz.tmp.{}", uuid::Uuid::new_v4().simple()));
    let canonical_output = output
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .and_then(|p| output.file_name().map(|f| p.join(f)));
    let backups_dir = fs::canonicalize(cfg.state_dir.join("backups")).ok();

    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp_out)?;
        let encoder = GzEncoder::new(file, Compression::default());
        let mut tar = tar::Builder::new(encoder);
        tar.follow_symlinks(false);

        let state_dir_canon = fs::canonicalize(&cfg.state_dir).ok();
        let rad_home_canon = fs::canonicalize(&cfg.radicle.rad_home).ok();
        let has_sqlite3 = sqlite3_available();
        let mut sqlite_snapshots = std::collections::BTreeMap::new();
        if has_sqlite3 && let Some(ref rh) = rad_home_canon {
            for rel_db in RADICLE_SQLITE_ALLOWLIST {
                let db_path = rh.join(rel_db);
                if db_path.is_file()
                    && let Ok(canon_db) = fs::canonicalize(&db_path)
                {
                    if let Some(snap) = snapshot_sqlite_db(&canon_db, sqlite_scratch.path()) {
                        sqlite_snapshots.insert(canon_db, snap);
                    } else {
                        tracing::warn!(
                            db = %canon_db.display(),
                            "sqlite3 VACUUM INTO failed; archiving raw db alongside WAL"
                        );
                    }
                }
            }
        }
        let ctx = BackupWalkCtx {
            backups_dir: backups_dir.as_deref(),
            output_path: canonical_output.as_deref(),
            tmp_out_path: fs::canonicalize(&tmp_out).ok(),
            sqlite_snapshots,
        };

        if cfg.state_dir.exists() {
            append_dir_filtered(&mut tar, &cfg.state_dir, Path::new("state"), &ctx)?;
        }
        if cfg.repos_dir.exists() {
            append_dir_filtered(&mut tar, &cfg.repos_dir, Path::new("repos"), &ctx)?;
        }
        let rad_inside_state = match (rad_home_canon.as_deref(), state_dir_canon.as_deref()) {
            (Some(rh), Some(sd)) => rh.starts_with(sd),
            _ => cfg.radicle.rad_home.starts_with(&cfg.state_dir),
        };
        if cfg.radicle.enabled && cfg.radicle.rad_home.exists() && !rad_inside_state {
            append_dir_filtered(&mut tar, &cfg.radicle.rad_home, Path::new("radicle"), &ctx)?;
        }

        let encoder = tar.into_inner()?;
        encoder.finish()?;
    }
    fs::rename(&tmp_out, output)?;

    // Verify archive integrity by streaming through GzDecoder + tar::Archive and computing SHA-256.
    let mut file = fs::File::open(output)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total_bytes = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_bytes += n as u64;
        hasher.update(&buf[..n]);
    }
    let sha256 = hex::encode(hasher.finalize());

    let verify_file = fs::File::open(output)?;
    let mut archive = tar::Archive::new(GzDecoder::new(verify_file));
    let mut entries_verified = 0usize;
    for item in archive.entries()? {
        let _ = item?;
        entries_verified += 1;
    }

    Ok(BackupReport {
        output: output.to_path_buf(),
        bytes: total_bytes,
        sha256,
        entries_verified,
        s3_uri: None,
    })
}

/// Uploads a verified backup archive to an S3-compatible endpoint via `oath::s3` (with optional encryption & pruning).
pub async fn upload_backup_to_s3(
    s3: &S3BackupConfig,
    archive_path: &Path,
    _archive_sha256: &str,
) -> Result<String> {
    s3.validate()?;
    let filename = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| VecoError::InvalidInput("invalid backup filename".into()))?;
    let client = oath::s3::S3Client::with_timeout(s3.to_oath_config(), Duration::from_secs(300))
        .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
    let key = client
        .put_backup_file(archive_path, filename)
        .await
        .map_err(|e| VecoError::Internal(format!("S3 backup upload failed: {e}")))?;
    if let Some(keep) = s3.retention_count {
        let _ = client.prune_prefix("", keep).await;
    }
    Ok(format!("s3://{}/{key}", s3.bucket.trim()))
}

/// Downloads and optionally decrypts a backup object from `[backup.s3]` to verify readability.
pub async fn verify_s3_backup(s3: &S3BackupConfig, object_name: &str) -> Result<usize> {
    s3.validate()?;
    let client = oath::s3::S3Client::new(s3.to_oath_config())
        .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
    let bytes = client
        .get_backup_bytes(object_name)
        .await
        .map_err(|e| VecoError::Internal(format!("S3 backup verify failed: {e}")))?
        .ok_or_else(|| VecoError::NotFound(format!("backup object {object_name:?} not found")))?;
    Ok(bytes.len())
}

/// Spawns the built-in background maintenance scheduler (`gc`, `commit-graph`, `trash-prune`, language cache refresh, and optional S3 backup).
pub fn spawn_scheduler(cfg: VecoConfig, store: StateStore) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let startup_cfg = cfg.clone();
        let startup_store = store.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ =
                crate::git::summary::refresh_all_repo_language_caches(&startup_cfg, &startup_store);
        })
        .await;

        let gc_hours = cfg.maint.gc_interval_hours.max(1);
        let trash_hours = cfg.maint.trash_prune_interval_hours.max(1);
        let mut gc_tick = tokio::time::interval(Duration::from_secs(gc_hours * 3600));
        let mut trash_tick = tokio::time::interval(Duration::from_secs(trash_hours * 3600));
        let mut lang_tick = tokio::time::interval(Duration::from_secs(15 * 60));
        let mut backup_tick = cfg.maint.backup_interval_hours.and_then(|h| {
            let s3 = cfg.backup.s3.as_ref()?;
            if s3.endpoint.trim().is_empty() || s3.bucket.trim().is_empty() {
                return None;
            }
            Some(tokio::time::interval(Duration::from_secs(h.max(1) * 3600)))
        });
        gc_tick.tick().await;
        trash_tick.tick().await;
        lang_tick.tick().await;
        if let Some(ref mut bt) = backup_tick {
            bt.tick().await;
        }

        loop {
            tokio::select! {
                _ = lang_tick.tick() => {
                    let c = cfg.clone();
                    let s = store.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = crate::git::summary::refresh_all_repo_language_caches(&c, &s);
                    }).await;
                }
                _ = gc_tick.tick() => {
                    let c = cfg.clone();
                    let s = store.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = run_gc(&c, &s, None);
                        let _ = run_commit_graph(&c, &s, None);
                    }).await;
                }
                _ = trash_tick.tick() => {
                    let c = cfg.clone();
                    let s = store.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = prune_trash(&c, &s, None);
                    }).await;
                }
                _ = async {
                    match backup_tick.as_mut() {
                        Some(bt) => { bt.tick().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if let Some(ref s3_cfg) = cfg.backup.s3 {
                        let c = cfg.clone();
                        if let Ok(tmp) = tempfile::tempdir() {
                            let stamp = Utc::now().format("%Y%m%dT%H%M%SZ");
                            let snap = tmp.path().join(format!("veco-{stamp}.tar.gz"));
                            let snap_bg = snap.clone();
                            if let Ok(Ok(rep)) = tokio::task::spawn_blocking(move || {
                                create_verified_backup(&c, &snap_bg)
                            }).await {
                                let _ = upload_backup_to_s3(s3_cfg, &snap, &rep.sha256).await;
                            }
                        }
                    }
                }
            }
        }
    })
}

struct BackupWalkCtx<'a> {
    backups_dir: Option<&'a Path>,
    output_path: Option<&'a Path>,
    tmp_out_path: Option<PathBuf>,
    sqlite_snapshots: std::collections::BTreeMap<PathBuf, PathBuf>,
}

const RADICLE_SQLITE_ALLOWLIST: &[&str] = &[
    "node/radicle.db",
    "node/node.db",
    "node/policies.db",
    "node/notifications.db",
    "cobs/cache.db",
];

fn append_dir_filtered<W: std::io::Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    archive_prefix: &Path,
    ctx: &BackupWalkCtx<'_>,
) -> Result<()> {
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".locks"
            || name_str.ends_with(".sock")
            || name_str.contains(".tmp.")
            || name_str.ends_with(".tmp")
        {
            continue;
        }
        let path = entry.path();
        let canon = fs::canonicalize(&path).ok();
        if let Some(ref c) = canon
            && (ctx.backups_dir.is_some_and(|b| c == b)
                || ctx.output_path.is_some_and(|o| c == o)
                || ctx.tmp_out_path.as_deref().is_some_and(|t| c == t))
        {
            continue;
        }
        let rel = archive_prefix.join(&name);
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        if meta.is_dir() {
            if path.ends_with(Path::new("mirror/work")) {
                continue;
            }
            if let Err(e) = tar.append_dir(&rel, &path) {
                if e.kind() == std::io::ErrorKind::NotFound {
                    continue;
                }
                return Err(e.into());
            }
            append_dir_filtered(tar, &path, &rel, ctx)?;
        } else if meta.is_file() {
            if let Some(ref c) = canon
                && let Some(snap) = ctx.sqlite_snapshots.get(c)
            {
                tar.append_path_with_name(snap, &rel)?;
                continue;
            }
            if name_str.ends_with(".db-wal") || name_str.ends_with(".db-shm") {
                let base_name = name_str
                    .strip_suffix("-wal")
                    .or_else(|| name_str.strip_suffix("-shm"))
                    .unwrap_or(&name_str);
                let parent_db = path.with_file_name(base_name);
                if let Ok(canon_parent) = fs::canonicalize(&parent_db)
                    && ctx.sqlite_snapshots.contains_key(&canon_parent)
                {
                    continue;
                }
            }
            if let Err(e) = tar.append_path_with_name(&path, &rel) {
                if e.kind() == std::io::ErrorKind::NotFound {
                    continue;
                }
                return Err(e.into());
            }
        }
    }
    Ok(())
}

fn sqlite3_available() -> bool {
    Command::new("sqlite3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn snapshot_sqlite_db(db_path: &Path, scratch_dir: &Path) -> Option<PathBuf> {
    let fname = db_path.file_name()?.to_string_lossy();
    let dst = scratch_dir.join(format!("snap-{}-{fname}", uuid::Uuid::new_v4().simple()));
    let escaped = dst.to_string_lossy().replace('\'', "''");
    let sql = format!("PRAGMA busy_timeout=10000; VACUUM INTO '{escaped}';");
    let out = Command::new("sqlite3")
        .arg("-cmd")
        .arg(".timeout 10000")
        .arg("--")
        .arg(db_path)
        .arg(&sql)
        .output()
        .ok()?;
    if out.status.success() && dst.exists() {
        Some(dst)
    } else {
        let _ = fs::remove_file(&dst);
        None
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    crate::radicle::sync::dir_size_bytes(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::EventBus;
    use tempfile::tempdir;

    #[test]
    fn doctor_gc_fsck_and_backup() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("bresilla", None, None, false, false)
            .unwrap();
        let repos = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let rp = RepoPath::parse("bresilla/tools/demo").unwrap();
        let rec = repos
            .create_repo(&rp, Some(false), None, Some("main"))
            .unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        crate::git::write::write_file_in_bare_repo(
            &bare,
            &crate::git::write::FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# demo\n".to_vec(),
                message: "init".into(),
                author: crate::git::write::CommitAuthor::default(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        // Populate JJ sidecar, LFS lock, and attachment state to verify doctor, stats, backup, and purge.
        crate::jj::sync_from_git(
            &cfg.state_dir,
            &bare,
            rec.uuid,
            "bresilla",
            "bresilla@localhost",
        )
        .unwrap();
        let _ = store
            .create_lfs_lock(rec.uuid, "assets/model.bin", "bresilla")
            .unwrap();
        let att_dir = cfg.state_dir.join("attachments").join(rec.uuid.to_string());
        fs::create_dir_all(&att_dir).unwrap();
        fs::write(att_dir.join("abc-note.txt"), b"hello attachment").unwrap();

        let doc = run_doctor(&cfg, &store).unwrap();
        assert!(doc.ok);
        assert!(
            doc.checks
                .iter()
                .any(|c| c.name == "jj-sidecar" && c.status == "ok")
        );
        assert!(
            doc.checks
                .iter()
                .any(|c| c.name == "attachments" && c.status == "ok")
        );

        let gc = run_gc(&cfg, &store, None).unwrap();
        assert_eq!(gc.len(), 1);
        assert!(gc[0].ok);
        let fsck = run_fsck(&cfg, &store, None).unwrap();
        assert!(fsck[0].ok);

        let backup_file = tmp.path().join("backup.tar.gz");
        let rep = create_verified_backup(&cfg, &backup_file).unwrap();
        assert!(rep.bytes > 0);
        assert!(rep.entries_verified > 0);
        assert_eq!(rep.sha256.len(), 64);

        let mut tar_paths = Vec::new();
        let mut archive = tar::Archive::new(GzDecoder::new(fs::File::open(&backup_file).unwrap()));
        for entry in archive.entries().unwrap() {
            let e = entry.unwrap();
            tar_paths.push(e.path().unwrap().to_string_lossy().into_owned());
        }
        assert!(tar_paths.iter().any(|p| p.starts_with("state/jj/")));
        assert!(tar_paths.iter().any(|p| p == "state/lfs_locks.json"));
        assert!(
            tar_paths
                .iter()
                .any(|p| p.starts_with("state/attachments/"))
        );

        let stats = compute_stats(&cfg, &store).unwrap();
        assert_eq!(stats.repos, 1);
        assert_eq!(stats.users, 1);
        assert!(stats.jj_storage_bytes > 0);
        assert!(stats.attachments_bytes > 0);

        let trashed = repos.trash_repo(&rp, "bresilla").unwrap();
        repos.purge_trash(&trashed.id).unwrap();
        assert!(!cfg.state_dir.join("jj").join(rec.uuid.to_string()).exists());
        assert!(!att_dir.exists());
        assert!(store.list_lfs_locks(rec.uuid).unwrap().is_empty());
    }
}
