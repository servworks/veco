//! Maintenance subsystem: built-in scheduler, `doctor`, `gc`, `fsck`, `commit-graph`, `stats`, `trash-prune`, and verified backups.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use hmac::{Hmac, Mac};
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

    // 5. Radicle node reachability (informational warning when offline).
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

    let ok = !checks.iter().any(|c| c.status == "fail");
    Ok(DoctorReport { ok, checks })
}

/// Runs `git gc --auto` on one or all tracked bare repositories.
pub fn run_gc(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_filter: Option<&RepoPath>,
) -> Result<Vec<MaintTaskResult>> {
    run_git_maint_op(cfg, store, repo_filter, "gc", &["gc", "--auto", "--quiet"])
}

/// Runs `git fsck --full --no-dangling` on one or all tracked bare repositories.
pub fn run_fsck(
    cfg: &VecoConfig,
    store: &StateStore,
    repo_filter: Option<&RepoPath>,
) -> Result<Vec<MaintTaskResult>> {
    run_git_maint_op(
        cfg,
        store,
        repo_filter,
        "fsck",
        &["fsck", "--full", "--no-dangling"],
    )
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

/// Creates and verifies a `.tar.gz` backup containing `state_dir` and `repos_dir`.
pub fn create_verified_backup(cfg: &VecoConfig, output: &Path) -> Result<BackupReport> {
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }

    {
        let file = fs::File::create(output)?;
        let encoder = GzEncoder::new(file, Compression::default());
        let mut tar = tar::Builder::new(encoder);

        if cfg.state_dir.exists() {
            append_dir_filtered(&mut tar, &cfg.state_dir, Path::new("state"))?;
        }
        if cfg.repos_dir.exists() {
            append_dir_filtered(&mut tar, &cfg.repos_dir, Path::new("repos"))?;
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

/// Resolved S3 SigV4 credentials for backup uploads.
#[derive(Debug, Clone)]
pub struct S3Credentials {
    /// S3 access key identifier.
    pub access_key_id: String,
    /// S3 secret access key.
    pub secret_access_key: String,
    /// Optional ephemeral session token.
    pub session_token: Option<String>,
}

/// Signed S3 SigV4 `PUT` headers produced by [`sign_s3_v4_put`].
#[derive(Debug, Clone)]
pub struct SignedS3PutHeaders {
    /// Canonical `Host` header value.
    pub host: String,
    /// `x-amz-date` UTC timestamp (`YYYYMMDDTHHMMSSZ`).
    pub amz_date: String,
    /// `x-amz-content-sha256` lowercase hex payload digest.
    pub content_sha256: String,
    /// Optional `x-amz-security-token` value.
    pub security_token: Option<String>,
    /// Computed SigV4 `Authorization` header value.
    pub authorization: String,
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn s3_uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.as_bytes() {
        let b = *byte;
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    if out.starts_with('/') {
        out
    } else {
        format!("/{out}")
    }
}

/// Computes pure-Rust S3 Signature Version 4 headers for a `PUT` object request.
pub fn sign_s3_v4_put(
    url: &url::Url,
    region: &str,
    creds: &S3Credentials,
    payload_sha256: &str,
    now: DateTime<Utc>,
) -> Result<SignedS3PutHeaders> {
    let host_raw = url
        .host_str()
        .ok_or_else(|| VecoError::InvalidInput("S3 upload URL missing host".into()))?;
    let host = match (url.scheme(), url.port()) {
        ("http", Some(80)) | ("https", Some(443)) | (_, None) => host_raw.to_string(),
        (_, Some(port)) => format!("{host_raw}:{port}"),
    };
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let canonical_uri = s3_uri_encode_path(url.path());
    let payload_hash = payload_sha256.trim().to_ascii_lowercase();

    let (canonical_headers, signed_headers) = if let Some(ref tok) = creds.session_token {
        (
            format!(
                "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\nx-amz-security-token:{tok}\n"
            ),
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
        )
    } else {
        (
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"),
            "host;x-amz-content-sha256;x-amz-date",
        )
    };

    let canonical_request =
        format!("PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let k_date = hmac_sha256_bytes(
        format!("AWS4{}", creds.secret_access_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256_bytes(&k_date, region.as_bytes());
    let k_service = hmac_sha256_bytes(&k_region, b"s3");
    let k_signing = hmac_sha256_bytes(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256_bytes(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );

    Ok(SignedS3PutHeaders {
        host,
        amz_date,
        content_sha256: payload_hash,
        security_token: creds.session_token.clone(),
        authorization,
    })
}

async fn resolve_s3_credentials(
    client: &reqwest::Client,
    s3: &S3BackupConfig,
) -> Result<S3Credentials> {
    if let (Some(ak_path), Some(sk_path)) = (&s3.access_key_file, &s3.secret_key_file) {
        let ak = oath::config::load_secret_file(ak_path, "backup.s3.access_key_file")
            .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
        let sk = oath::config::load_secret_file(sk_path, "backup.s3.secret_key_file")
            .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
        return Ok(S3Credentials {
            access_key_id: ak.to_string(),
            secret_access_key: sk.to_string(),
            session_token: None,
        });
    }
    if let Some(ref cred_url) = s3.credentials_url
        && !cred_url.trim().is_empty()
    {
        let mut req = client.post(cred_url.trim());
        if let Some(ref tok_path) = s3.token_file {
            let tok = oath::config::load_secret_file(tok_path, "backup.s3.token_file")
                .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
            req = req.bearer_auth(tok.as_str());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| VecoError::Internal(format!("S3 credentials exchange failed: {e}")))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(VecoError::Internal(format!(
                "S3 credentials endpoint returned HTTP {}",
                status.as_u16()
            )));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| VecoError::Internal(format!("decoding S3 credentials response: {e}")))?;
        let ak = val
            .get("access_key_id")
            .or_else(|| val.get("access_key"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                VecoError::Internal("S3 credentials response missing access_key_id".into())
            })?
            .to_string();
        let sk = val
            .get("secret_access_key")
            .or_else(|| val.get("secret_key"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                VecoError::Internal("S3 credentials response missing secret_access_key".into())
            })?
            .to_string();
        let session_token = val
            .get("session_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned);
        return Ok(S3Credentials {
            access_key_id: ak,
            secret_access_key: sk,
            session_token,
        });
    }
    Err(VecoError::InvalidInput(
        "S3 backup upload requires access_key_file + secret_key_file or credentials_url".into(),
    ))
}

/// Uploads a verified backup archive to an S3-compatible endpoint using pure-Rust SigV4 `PUT`.
pub async fn upload_backup_to_s3(
    s3: &S3BackupConfig,
    archive_path: &Path,
    archive_sha256: &str,
) -> Result<String> {
    s3.validate()?;
    let endpoint = s3.endpoint.trim().trim_end_matches('/');
    let bucket = s3.bucket.trim().trim_matches('/');
    if endpoint.is_empty() || bucket.is_empty() {
        return Err(VecoError::InvalidInput(
            "S3 backup upload requires non-empty endpoint and bucket".into(),
        ));
    }
    let filename = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| VecoError::InvalidInput("invalid backup filename".into()))?;
    let prefix = s3.prefix.trim().trim_matches('/');
    let key = if prefix.is_empty() {
        filename.to_string()
    } else {
        format!("{prefix}/{filename}")
    };

    let target_url = if s3.force_path_style {
        url::Url::parse(&format!("{endpoint}/{bucket}/{key}"))
            .map_err(|e| VecoError::InvalidInput(format!("invalid S3 path-style URL: {e}")))?
    } else {
        let mut parsed = url::Url::parse(endpoint)
            .map_err(|e| VecoError::InvalidInput(format!("invalid S3 endpoint URL: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| VecoError::InvalidInput("S3 endpoint missing host".into()))?
            .to_string();
        parsed
            .set_host(Some(&format!("{bucket}.{host}")))
            .map_err(|e| VecoError::InvalidInput(format!("invalid S3 virtual-host URL: {e}")))?;
        parsed.set_path(&format!("/{key}"));
        parsed
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| VecoError::Internal(format!("building S3 HTTP client: {e}")))?;

    let creds = resolve_s3_credentials(&client, s3).await?;
    let region = if s3.region.trim().is_empty() {
        "us-east-1"
    } else {
        s3.region.trim()
    };
    let signed = sign_s3_v4_put(&target_url, region, &creds, archive_sha256, Utc::now())?;
    let payload = fs::read(archive_path)?;

    let mut req = client
        .put(target_url.as_str())
        .header("host", &signed.host)
        .header("content-type", "application/gzip")
        .header("x-amz-content-sha256", &signed.content_sha256)
        .header("x-amz-date", &signed.amz_date)
        .header("authorization", &signed.authorization)
        .body(payload);
    if let Some(ref tok) = signed.security_token {
        req = req.header("x-amz-security-token", tok);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| VecoError::Internal(format!("S3 PUT upload failed: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(VecoError::Internal(format!(
            "S3 backup upload returned HTTP {}: {}",
            status.as_u16(),
            text.trim()
        )));
    }

    Ok(format!("s3://{bucket}/{key}"))
}

/// Spawns the built-in background maintenance scheduler (`gc`, `commit-graph`, `trash-prune`).
pub fn spawn_scheduler(cfg: VecoConfig, store: StateStore) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let gc_hours = cfg.maint.gc_interval_hours.max(1);
        let trash_hours = cfg.maint.trash_prune_interval_hours.max(1);
        let mut gc_tick = tokio::time::interval(Duration::from_secs(gc_hours * 3600));
        let mut trash_tick = tokio::time::interval(Duration::from_secs(trash_hours * 3600));
        // Skip immediate startup tick.
        gc_tick.tick().await;
        trash_tick.tick().await;

        loop {
            tokio::select! {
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
            }
        }
    })
}

fn append_dir_filtered<W: std::io::Write>(
    tar: &mut tar::Builder<W>,
    src_dir: &Path,
    archive_prefix: &Path,
) -> Result<()> {
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        // Skip transient lock files, Unix sockets, and mirror scratch work repos.
        if name_str == ".locks" || name_str.ends_with(".sock") {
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
            append_dir_filtered(tar, &path, &rel)?;
        } else if meta.is_file() {
            tar.append_path_with_name(&path, &rel)?;
        }
    }
    Ok(())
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
    use crate::git::init_bare_git_dir;
    use crate::store::import::import_legacy;
    use tempfile::tempdir;

    #[test]
    fn doctor_gc_fsck_backup_and_legacy_import() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();

        // Create an untracked bare repo in nested folders and import via import_legacy.
        let legacy_bare = cfg.repos_dir.join("bresilla/tools/legacy.git");
        init_bare_git_dir(&legacy_bare, "main").unwrap();

        let imp1 = import_legacy(&cfg, &store, None).unwrap();
        assert_eq!(imp1.users_created, 1);
        assert_eq!(imp1.repos_imported, 1);

        // Re-running import_legacy is idempotent.
        let imp2 = import_legacy(&cfg, &store, None).unwrap();
        assert_eq!(imp2.repos_imported, 0);
        assert_eq!(imp2.repos_skipped, 1);

        // Doctor passes cleanly.
        let doc = run_doctor(&cfg, &store).unwrap();
        assert!(doc.ok);

        // GC and fsck pass.
        let gc = run_gc(&cfg, &store, None).unwrap();
        assert_eq!(gc.len(), 1);
        assert!(gc[0].ok);
        let fsck = run_fsck(&cfg, &store, None).unwrap();
        assert!(fsck[0].ok);

        // Verified backup archive succeeds.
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
