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
                        if let Ok(remote) = stored.remote(&profile.public_key)
                            && let Ok(errs) = stored.validate_remote(&remote)
                            && !errs.is_empty()
                        {
                            invalid_rad.push(format!(
                                "{} ({}): {} validation errors",
                                r.path,
                                rid,
                                errs.len()
                            ));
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
    if repo_filter.is_none()
        && cfg.radicle.enabled
        && let Ok(profile) = crate::radicle::node::ensure_profile(cfg)
    {
        use radicle::storage::{ReadStorage as _, WriteStorage as _};
        if let Ok(infos) = profile.storage.repositories() {
            for info in infos {
                let _ = profile.storage.clean(info.rid);
                let repo_dir = profile.storage.path_of(&info.rid);
                if repo_dir.exists() {
                    let out = Command::new("git")
                        .arg("--git-dir")
                        .arg(&repo_dir)
                        .args(["gc", "--auto", "--quiet"])
                        .output()?;
                    results.push(MaintTaskResult {
                        repo_path: format!("radicle:{}", info.rid),
                        operation: "gc".to_string(),
                        ok: out.status.success(),
                        detail: if out.status.success() {
                            "ok".to_string()
                        } else {
                            String::from_utf8_lossy(&out.stderr).trim().to_string()
                        },
                    });
                }
            }
        }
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
    if repo_filter.is_none()
        && cfg.radicle.enabled
        && let Ok(profile) = crate::radicle::node::ensure_profile(cfg)
    {
        use radicle::storage::ReadStorage as _;
        if let Ok(infos) = profile.storage.repositories() {
            for info in infos {
                let repo_dir = profile.storage.path_of(&info.rid);
                if repo_dir.exists() {
                    let out = Command::new("git")
                        .arg("--git-dir")
                        .arg(&repo_dir)
                        .args(["fsck", "--full", "--no-dangling"])
                        .output()?;
                    results.push(MaintTaskResult {
                        repo_path: format!("radicle:{}", info.rid),
                        operation: "fsck".to_string(),
                        ok: out.status.success(),
                        detail: if out.status.success() {
                            "ok".to_string()
                        } else {
                            String::from_utf8_lossy(&out.stderr).trim().to_string()
                        },
                    });
                }
            }
        }
    }
    Ok(results)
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

/// Creates and verifies a `.tar.gz` backup containing `state_dir`, `repos_dir`, and `RAD_HOME` (with SQLite online snapshots).
pub fn create_verified_backup(cfg: &VecoConfig, output: &Path) -> Result<BackupReport> {
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }

    let sqlite_scratch = tempfile::tempdir()?;
    {
        let file = fs::File::create(output)?;
        let encoder = GzEncoder::new(file, Compression::default());
        let mut tar = tar::Builder::new(encoder);

        if cfg.state_dir.exists() {
            append_dir_filtered(
                &mut tar,
                &cfg.state_dir,
                Path::new("state"),
                sqlite_scratch.path(),
            )?;
        }
        if cfg.repos_dir.exists() {
            append_dir_filtered(
                &mut tar,
                &cfg.repos_dir,
                Path::new("repos"),
                sqlite_scratch.path(),
            )?;
        }
        if cfg.radicle.enabled
            && cfg.radicle.rad_home.exists()
            && !cfg.radicle.rad_home.starts_with(&cfg.state_dir)
        {
            append_dir_filtered(
                &mut tar,
                &cfg.radicle.rad_home,
                Path::new("radicle"),
                sqlite_scratch.path(),
            )?;
        }

        let encoder = tar.into_inner()?;
        encoder.finish()?;
    }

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

fn append_dir_filtered<W: std::io::Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    archive_prefix: &Path,
    sqlite_scratch: &Path,
) -> Result<()> {
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Skip transient lock files, Unix sockets, SQLite WAL/SHM sidecars, and mirror scratch work repos.
        if name_str == ".locks"
            || name_str.ends_with(".sock")
            || name_str.ends_with(".db-wal")
            || name_str.ends_with(".db-shm")
        {
            continue;
        }
        let path = entry.path();
        let rel = archive_prefix.join(&name);
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            if path.ends_with(Path::new("mirror/work")) {
                continue;
            }
            tar.append_dir(&rel, &path)?;
            append_dir_filtered(tar, &path, &rel, sqlite_scratch)?;
        } else if meta.is_file() {
            if name_str.ends_with(".db")
                && let Some(snap) = snapshot_sqlite_db(&path, sqlite_scratch)
            {
                tar.append_path_with_name(&snap, &rel)?;
                let _ = fs::remove_file(&snap);
                continue;
            }
            tar.append_path_with_name(&path, &rel)?;
        }
    }
    Ok(())
}

fn snapshot_sqlite_db(db_path: &Path, scratch_dir: &Path) -> Option<PathBuf> {
    let fname = db_path.file_name()?.to_string_lossy();
    let dst = scratch_dir.join(format!("snap-{}-{fname}", uuid::Uuid::new_v4().simple()));
    let escaped = dst.to_string_lossy().replace('\'', "''");
    let sql = format!("VACUUM INTO '{escaped}';");
    let out = Command::new("sqlite3")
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
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.is_dir() {
                sum += dir_size_bytes(&p);
            } else if meta.is_file() {
                sum += meta.len();
            }
        }
    }
    sum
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
        repos
            .create_repo(
                &RepoPath::parse("bresilla/tools/demo").unwrap(),
                Some(false),
                None,
                Some("main"),
            )
            .unwrap();

        let doc = run_doctor(&cfg, &store).unwrap();
        assert!(doc.ok);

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

        let stats = compute_stats(&cfg, &store).unwrap();
        assert_eq!(stats.repos, 1);
        assert_eq!(stats.users, 1);
    }
}
