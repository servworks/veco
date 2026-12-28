//! Post-quantum Compact JWS (`HS512`, `ML-DSA-65`, legacy `HS256`) engine backed by `oath` and local token ledger.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use oath::token::{
    TokenVerifier, generate_hs512_key_b64, generate_mldsa65_keypair_b64, load_hmac_key_file,
    load_mldsa65_pubkey_file, load_mldsa65_secret_file, parse_hmac_key_bytes,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::TokenAuthConfig;
use crate::error::{Result, VecoError};
use crate::store::{FileLock, lock_file, read_json_or_default, write_json_atomic};

pub use oath::claims::{
    Audience, ReadWriteAdmin as VecoRepoPerm, SERVWORKS_CLAIMS_KEY as SERVWORKS_CLAIMS_NS,
    ServworksClaims, VecoAccess as VecoJwtClaims,
};
pub use oath::token::{Claims as JwtClaims, TokenAlg as JwtAlg};

/// Parses a JWS algorithm identifier from CLI or config input.
pub fn parse_jwt_alg(raw: &str) -> Result<JwtAlg> {
    raw.trim()
        .parse::<JwtAlg>()
        .map_err(|e| VecoError::InvalidInput(e.to_string()))
}

/// Veco-specific action evaluation helpers on `VecoRepoPerm` (`oath::claims::ReadWriteAdmin`).
pub trait VecoRepoPermExt {
    /// Returns whether any permission flag is granted.
    fn any(&self) -> bool;
    /// Evaluates whether these repository permission flags permit `action`.
    fn allows_action(&self, action: &str) -> bool;
}

impl VecoRepoPermExt for VecoRepoPerm {
    fn any(&self) -> bool {
        self.read || self.write || self.admin
    }

    fn allows_action(&self, action: &str) -> bool {
        if self.admin {
            return true;
        }
        if is_read_action(action) {
            return self.read || self.write;
        }
        if self.write {
            return matches!(
                action,
                "repo:write"
                    | "repo:create"
                    | "folder:create"
                    | "desk:write"
                    | "ref:push"
                    | "tag:create"
                    | "issue:write"
                    | "patch:write"
                    | "patch:review"
                    | "patch:merge"
                    | "release:write"
                    | "wiki:write"
            );
        }
        false
    }
}

fn is_read_action(action: &str) -> bool {
    matches!(
        action,
        "repo:read"
            | "folder:read"
            | "issue:read"
            | "patch:read"
            | "release:read"
            | "acl:check"
            | "acl:explain"
    )
}

/// Evaluates OR-merged repository permissions across all matching glob patterns.
pub fn eval_repo_grants(
    grants: &BTreeMap<String, VecoRepoPerm>,
    canonical_repo_path: &str,
) -> VecoRepoPerm {
    let mut merged = VecoRepoPerm::default();
    for (pattern, perm) in grants {
        if oath::claims::glob_matches(pattern, canonical_repo_path) {
            merged.merge_or(perm);
        }
    }
    merged
}

/// Result of successful JWS verification.
#[derive(Debug, Clone)]
pub struct VerifiedJwt {
    /// Verified JWT claims.
    pub claims: JwtClaims,
    /// Algorithm that verified the signature.
    pub alg: JwtAlg,
}

#[derive(Deserialize)]
struct RawAlgHeader {
    alg: String,
}

/// Local ledger and tombstone revocation entry stored in `<state_dir>/jwt_tokens.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtTokenEntry {
    /// Unique JWT identifier (`jti`).
    pub jti: String,
    /// Human-readable token label.
    pub name: String,
    /// Subject (`sub`) of the minted token, or empty for external tombstones.
    pub subject: String,
    /// Signing algorithm (`HS512`, `ML-DSA-65`, or empty for external tombstones).
    #[serde(default)]
    pub alg: String,
    /// Expiration Unix timestamp (seconds).
    pub expires_at: i64,
    /// Whether this `jti` has been revoked.
    pub revoked: bool,
    /// Creation or revocation timestamp.
    pub created_at: DateTime<Utc>,
    /// Whether this token carries global administrator privileges.
    #[serde(default)]
    pub admin: bool,
    /// Optional veco scope restrictions recorded for rotation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// Optional veco repository grants recorded for rotation.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub repos: BTreeMap<String, VecoRepoPerm>,
    /// Optional audience entries recorded for rotation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audiences: Vec<String>,
    /// Optional parent token `jti` for transitive revocation cascade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_jti: Option<String>,
}

/// Concurrent-safe token ledger and denylist persisted at `<state_dir>/jwt_tokens.json` (`0600`).
#[derive(Debug, Clone)]
pub struct JwtTokenLedger {
    state_dir: PathBuf,
}

impl JwtTokenLedger {
    /// Opens a token ledger rooted in `state_dir`.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
        }
    }

    fn ledger_path(&self) -> PathBuf {
        self.state_dir.join("jwt_tokens.json")
    }

    fn lock_path(&self) -> PathBuf {
        lock_file(&self.state_dir, "jwt_tokens")
    }

    /// Returns the path where the background revocation poller persists its cursor (`<state_dir>/revocation.cursor`).
    pub fn revocation_cursor_path(&self) -> PathBuf {
        self.state_dir.join("revocation.cursor")
    }

    /// Maximum parent-token chain depth walked before failing closed as revoked.
    pub const MAX_PARENT_JTI_CHAIN_DEPTH: usize = 16;

    /// Records a newly minted token in the ledger and prunes expired non-tombstone entries.
    pub fn record(&self, entry: JwtTokenEntry) -> Result<JwtTokenEntry> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        let mut entries: Vec<JwtTokenEntry> = read_json_or_default(&self.ledger_path())?;
        if let Some(existing) = entries.iter_mut().find(|e| e.jti == entry.jti) {
            *existing = entry.clone();
        } else {
            entries.push(entry.clone());
        }
        let now = Utc::now().timestamp();
        Self::prune_expired_entries(&mut entries, now);
        write_json_atomic(&self.ledger_path(), &entries, true)?;
        Ok(entry)
    }

    /// Atomically verifies `old_jti` is active and unexpired, revokes it, and records `new_entry`.
    pub fn rotate_atomic(
        &self,
        old_jti: &str,
        now: i64,
        new_entry: JwtTokenEntry,
    ) -> Result<JwtTokenEntry> {
        let _lock = FileLock::exclusive(&self.lock_path())?;
        let mut entries: Vec<JwtTokenEntry> = read_json_or_default(&self.ledger_path())?;
        let existing_idx = entries
            .iter()
            .position(|e| e.jti == old_jti)
            .ok_or_else(|| VecoError::NotFound(format!("token not found: {old_jti}")))?;
        if entries[existing_idx].revoked {
            return Err(VecoError::Conflict(format!(
                "token already revoked: {old_jti}"
            )));
        }
        if entries[existing_idx].expires_at <= now {
            return Err(VecoError::Conflict(format!(
                "token already expired: {old_jti}"
            )));
        }
        if Self::is_jti_revoked_chain_in_entries(&entries, old_jti) {
            return Err(VecoError::Unauthorized(
                "parent token has been revoked".into(),
            ));
        }
        entries[existing_idx].revoked = true;
        entries.push(new_entry.clone());
        Self::prune_expired_entries(&mut entries, now);
        write_json_atomic(&self.ledger_path(), &entries, true)?;
        Ok(new_entry)
    }

    fn prune_expired_entries(entries: &mut Vec<JwtTokenEntry>, now: i64) {
        let mut keep: HashSet<String> = entries
            .iter()
            .filter(|e| !(e.expires_at > 0 && e.expires_at < now))
            .filter_map(|e| e.parent_jti.clone())
            .collect();
        loop {
            let mut added = false;
            for e in entries.iter() {
                if keep.contains(&e.jti)
                    && let Some(ref p) = e.parent_jti
                    && keep.insert(p.clone())
                {
                    added = true;
                }
            }
            if !added {
                break;
            }
        }
        entries.retain(|e| !(e.expires_at > 0 && e.expires_at < now) || keep.contains(&e.jti));
    }

    fn is_jti_revoked_chain_in_entries(entries: &[JwtTokenEntry], start_jti: &str) -> bool {
        let by_jti: HashMap<&str, &JwtTokenEntry> =
            entries.iter().map(|e| (e.jti.as_str(), e)).collect();
        let mut visited: HashSet<&str> = HashSet::new();
        let mut current: Option<&str> = Some(start_jti);
        let mut depth: usize = 0;

        while let Some(jti) = current {
            if depth > Self::MAX_PARENT_JTI_CHAIN_DEPTH || !visited.insert(jti) {
                return true;
            }
            let Some(entry) = by_jti.get(jti) else {
                return false;
            };
            if entry.revoked {
                return true;
            }
            current = entry.parent_jti.as_deref().filter(|p| !p.is_empty());
            depth += 1;
        }
        false
    }

    /// Walks `jti` and its `parent_jti` lineage; returns `true` if any ancestor is revoked, cyclic, or exceeds depth 16.
    pub fn is_jti_revoked_chain(&self, jti: &str) -> Result<bool> {
        let _lock = FileLock::shared(&self.lock_path())?;
        let entries: Vec<JwtTokenEntry> = read_json_or_default(&self.ledger_path())?;
        Ok(Self::is_jti_revoked_chain_in_entries(&entries, jti))
    }

    /// Lists all ledger entries sorted newest first.
    pub fn list(&self) -> Result<Vec<JwtTokenEntry>> {
        let _lock = FileLock::shared(&self.lock_path())?;
        let mut entries: Vec<JwtTokenEntry> = read_json_or_default(&self.ledger_path())?;
        entries.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(entries)
    }

    /// Returns a single ledger entry by `jti`, if present.
    pub fn get(&self, jti: &str) -> Result<Option<JwtTokenEntry>> {
        let _lock = FileLock::shared(&self.lock_path())?;
        let entries: Vec<JwtTokenEntry> = read_json_or_default(&self.ledger_path())?;
        Ok(entries.into_iter().find(|e| e.jti == jti))
    }

    /// Revokes `jti`, upserting a tombstone entry even if `jti` was minted externally.
    pub fn revoke(&self, jti: &str) -> Result<JwtTokenEntry> {
        self.revoke_tombstone(jti, None, None)
    }

    /// Revokes `jti` with optional `subject` and `expires_at` metadata, upserting a tombstone entry.
    pub fn revoke_tombstone(
        &self,
        jti: &str,
        subject: Option<&str>,
        expires_at: Option<i64>,
    ) -> Result<JwtTokenEntry> {
        let trimmed = jti.trim();
        if trimmed.is_empty() {
            return Err(VecoError::InvalidInput("jti must be non-empty".into()));
        }
        let _lock = FileLock::exclusive(&self.lock_path())?;
        let mut entries: Vec<JwtTokenEntry> = read_json_or_default(&self.ledger_path())?;
        let updated = if let Some(existing) = entries.iter_mut().find(|e| e.jti == trimmed) {
            existing.revoked = true;
            if existing.subject.is_empty()
                && let Some(sub) = subject
                && !sub.trim().is_empty()
            {
                existing.subject = sub.trim().to_string();
            }
            if existing.expires_at == 0
                && let Some(exp) = expires_at
                && exp > 0
            {
                existing.expires_at = exp;
            }
            existing.clone()
        } else {
            let tombstone = JwtTokenEntry {
                jti: trimmed.to_string(),
                name: "revoked-external".to_string(),
                subject: subject.unwrap_or_default().trim().to_string(),
                alg: String::new(),
                expires_at: expires_at.unwrap_or(0).max(0),
                revoked: true,
                created_at: Utc::now(),
                admin: false,
                scopes: Vec::new(),
                repos: BTreeMap::new(),
                audiences: Vec::new(),
                parent_jti: None,
            };
            entries.push(tombstone.clone());
            tombstone
        };
        let now = Utc::now().timestamp();
        Self::prune_expired_entries(&mut entries, now);
        write_json_atomic(&self.ledger_path(), &entries, true)?;
        Ok(updated)
    }

    /// Verifies revocation (including transitive `parent_jti` chain) and optional registration policy for a token `jti`.
    pub fn check_jti(&self, jti: Option<&str>, require_registered_jti: bool) -> Result<()> {
        let _lock = FileLock::shared(&self.lock_path())?;
        let entries: Vec<JwtTokenEntry> = read_json_or_default(&self.ledger_path())?;
        match jti {
            Some(id) => {
                if Self::is_jti_revoked_chain_in_entries(&entries, id) {
                    return Err(VecoError::Unauthorized("token has been revoked".into()));
                }
                if require_registered_jti && !entries.iter().any(|e| e.jti == id) {
                    return Err(VecoError::Unauthorized(
                        "token jti is not registered on this server".into(),
                    ));
                }
                Ok(())
            }
            None if require_registered_jti => Err(VecoError::Unauthorized(
                "token missing required jti claim".into(),
            )),
            None => Ok(()),
        }
    }
}

/// Configured post-quantum JWS signer and verifier delegating cryptography to `oath::token`.
#[derive(Debug, Clone)]
pub struct JwtEngine {
    verifier: TokenVerifier,
    require_registered_jti: bool,
    ledger: JwtTokenLedger,
    jwks_url: Option<String>,
    jwks_refresh_secs: u64,
    revocations_url: Option<String>,
    revocations_bearer_token_file: Option<PathBuf>,
    revocation_webhook_secret_file: Option<PathBuf>,
}

impl JwtEngine {
    /// Builds a `JwtEngine` from optional `[auth.token]` configuration and `state_dir`.
    pub fn from_config(cfg: Option<&TokenAuthConfig>, state_dir: &Path) -> Result<Self> {
        let ledger = JwtTokenLedger::new(state_dir);
        let Some(cfg) = cfg else {
            let verifier = TokenVerifier::from_materials(None, None, None, None, None, None)
                .map_err(|e| VecoError::Internal(e.to_string()))?;
            return Ok(Self {
                verifier,
                require_registered_jti: false,
                ledger,
                jwks_url: None,
                jwks_refresh_secs: 300,
                revocations_url: None,
                revocations_bearer_token_file: None,
                revocation_webhook_secret_file: None,
            });
        };

        let hs512 = match cfg.hs512_secret_file.as_deref() {
            Some(p) => {
                let resolved = oath::config::resolve_credential_path(p);
                Some(
                    load_hmac_key_file(&resolved, 64)
                        .map_err(|e| VecoError::InvalidInput(e.to_string()))?,
                )
            }
            None => None,
        };
        let mldsa65_sk = match cfg.mldsa65_secret_file.as_deref() {
            Some(p) => {
                let resolved = oath::config::resolve_credential_path(p);
                Some(
                    load_mldsa65_secret_file(&resolved)
                        .map_err(|e| VecoError::InvalidInput(e.to_string()))?,
                )
            }
            None => None,
        };
        let mldsa65_pk = match cfg.mldsa65_pubkey_file.as_deref() {
            Some(p) => {
                let resolved = oath::config::resolve_credential_path(p);
                Some(
                    load_mldsa65_pubkey_file(&resolved)
                        .map_err(|e| VecoError::InvalidInput(e.to_string()))?,
                )
            }
            None => None,
        };
        let hs256 = match cfg.hs256_secret_file.as_deref() {
            Some(p) => {
                let resolved = oath::config::resolve_credential_path(p);
                Some(
                    load_hmac_key_file(&resolved, 32)
                        .map_err(|e| VecoError::InvalidInput(e.to_string()))?,
                )
            }
            None => None,
        };

        let default_alg = if hs512.is_some() {
            Some(JwtAlg::Hs512)
        } else {
            None
        };
        let verifier = TokenVerifier::from_materials(
            hs512,
            mldsa65_sk,
            mldsa65_pk,
            hs256,
            cfg.issuer.clone(),
            cfg.audience.clone(),
        )
        .map_err(|e| VecoError::InvalidInput(e.to_string()))?
        .with_default_alg(default_alg);

        Ok(Self {
            verifier,
            require_registered_jti: cfg.require_registered_jti,
            ledger,
            jwks_url: cfg
                .jwks_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            jwks_refresh_secs: cfg.jwks_refresh_secs.max(15),
            revocations_url: cfg
                .revocations_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
            revocations_bearer_token_file: cfg.revocations_bearer_token_file.clone(),
            revocation_webhook_secret_file: cfg.revocation_webhook_secret_file.clone(),
        })
    }

    /// Returns a reference to the underlying `oath::token::TokenVerifier`.
    pub fn verifier(&self) -> &TokenVerifier {
        &self.verifier
    }

    /// Returns whether at least one verification key or dynamic JWKS URL is configured.
    pub fn is_configured(&self) -> bool {
        self.verifier.has_any_verifier() || self.jwks_url.is_some()
    }

    /// Loads the configured HMAC-SHA256 secret used to verify `POST /api/v1/internal/revocations` webhooks.
    pub fn revocation_webhook_secret(&self) -> Result<Option<String>> {
        let Some(ref path) = self.revocation_webhook_secret_file else {
            return Ok(None);
        };
        let secret = oath::config::load_secret_file(path, "revocation-webhook-secret-file")
            .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
        Ok(Some(secret.to_string()))
    }

    /// Spawns configured background JWKS refresher and revocation feed poller tasks.
    pub fn spawn_background_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::new();
        if let Some(ref jwks_url) = self.jwks_url {
            handles.push(self.verifier.spawn_jwks_refresher(
                jwks_url.clone(),
                std::time::Duration::from_secs(self.jwks_refresh_secs),
            ));
        }
        if let Some(ref revocations_url) = self.revocations_url {
            let ledger = self.ledger.clone();
            let cursor_path = self.ledger.revocation_cursor_path();
            let cfg = oath::revocation::RevocationPollerConfig::new(
                revocations_url.clone(),
                None,
                self.revocations_bearer_token_file.clone(),
                std::time::Duration::from_secs(60),
            );
            handles.push(oath::revocation::spawn_revocation_poller_with_cursor(
                cfg,
                Some(cursor_path),
                move |entries| {
                    let ledger = ledger.clone();
                    async move {
                        for entry in entries {
                            let _ = ledger.revoke_tombstone(
                                &entry.jti,
                                Some(&entry.subject),
                                Some(entry.expires_at),
                            );
                        }
                        Ok(())
                    }
                },
            ));
        }
        handles
    }

    /// Returns whether at least one signing key (`HS512` or `ML-DSA-65`) is configured.
    pub fn can_sign(&self) -> bool {
        self.verifier.default_signing_alg().is_ok()
    }

    /// Returns the preferred signing algorithm (`HS512` default, falling back to `ML-DSA-65`).
    pub fn default_signing_alg(&self) -> Result<JwtAlg> {
        self.verifier
            .default_signing_alg()
            .map_err(|e| VecoError::Internal(e.to_string()))
    }

    /// Returns the configured issuer, if any.
    pub fn issuer(&self) -> Option<&str> {
        self.verifier.issuer.as_deref()
    }

    /// Returns the configured audience, if any.
    pub fn audience(&self) -> Option<&str> {
        self.verifier.audience.as_deref()
    }

    /// Returns the backing token ledger.
    pub fn ledger(&self) -> &JwtTokenLedger {
        &self.ledger
    }

    /// Signs `claims` into a Compact JWS using `alg`.
    pub fn sign(&self, claims: &JwtClaims, alg: JwtAlg) -> Result<String> {
        self.verifier
            .sign_claims(claims, alg)
            .map_err(|e| VecoError::InvalidInput(e.to_string()))
    }

    /// Mints a new token for `sub`, records it in the local ledger, and returns `(token, entry)`.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_and_record(
        &self,
        sub: &str,
        name: &str,
        alg: Option<JwtAlg>,
        ttl_secs: i64,
        admin: bool,
        veco_claims: Option<VecoJwtClaims>,
        aud_override: Option<Audience>,
        iss_override: Option<String>,
    ) -> Result<(String, JwtTokenEntry)> {
        self.mint_and_record_with_parent(
            sub,
            name,
            alg,
            ttl_secs,
            admin,
            veco_claims,
            aud_override,
            iss_override,
            None,
        )
    }

    /// Mints a new token for `sub` with an optional `parent_jti`, records it in the ledger, and returns `(token, entry)`.
    #[allow(clippy::too_many_arguments)]
    pub fn mint_and_record_with_parent(
        &self,
        sub: &str,
        name: &str,
        alg: Option<JwtAlg>,
        ttl_secs: i64,
        admin: bool,
        veco_claims: Option<VecoJwtClaims>,
        aud_override: Option<Audience>,
        iss_override: Option<String>,
        parent_jti: Option<String>,
    ) -> Result<(String, JwtTokenEntry)> {
        let (token, entry) = self.build_signed_entry(
            sub,
            name,
            alg,
            ttl_secs,
            admin,
            veco_claims,
            aud_override,
            iss_override,
            parent_jti,
        )?;
        let recorded = self.ledger.record(entry)?;
        Ok((token, recorded))
    }

    /// Mints a replacement token and atomically revokes `old_jti` under one exclusive ledger lock.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_and_record(
        &self,
        old_jti: &str,
        sub: &str,
        name: &str,
        alg: Option<JwtAlg>,
        ttl_secs: i64,
        admin: bool,
        veco_claims: Option<VecoJwtClaims>,
        aud_override: Option<Audience>,
        iss_override: Option<String>,
        parent_jti: Option<String>,
    ) -> Result<(String, JwtTokenEntry)> {
        let now = Utc::now().timestamp();
        let (token, entry) = self.build_signed_entry(
            sub,
            name,
            alg,
            ttl_secs,
            admin,
            veco_claims,
            aud_override,
            iss_override,
            parent_jti,
        )?;
        let recorded = self.ledger.rotate_atomic(old_jti, now, entry)?;
        Ok((token, recorded))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_signed_entry(
        &self,
        sub: &str,
        name: &str,
        alg: Option<JwtAlg>,
        ttl_secs: i64,
        admin: bool,
        veco_claims: Option<VecoJwtClaims>,
        aud_override: Option<Audience>,
        iss_override: Option<String>,
        parent_jti: Option<String>,
    ) -> Result<(String, JwtTokenEntry)> {
        let chosen_alg = match alg {
            Some(a) => a,
            None => self.default_signing_alg()?,
        };
        let now_i64 = Utc::now().timestamp();
        let exp_i64 = now_i64.saturating_add(ttl_secs.max(1));
        let now = u64::try_from(now_i64).unwrap_or(0);
        let exp = u64::try_from(exp_i64).unwrap_or(0);
        let jti = Uuid::new_v4().to_string();
        let aud = aud_override.or_else(|| {
            Some(Audience::One(
                self.verifier
                    .audience
                    .clone()
                    .unwrap_or_else(|| "veco".to_string()),
            ))
        });
        let iss = iss_override.or_else(|| self.verifier.issuer.clone());

        let recorded_scopes = veco_claims
            .as_ref()
            .map(|v| v.scopes.clone())
            .unwrap_or_default();
        let recorded_repos = veco_claims
            .as_ref()
            .map(|v| v.repos.clone())
            .unwrap_or_default();
        let recorded_audiences = aud.as_ref().map(Audience::to_vec).unwrap_or_default();

        let claims = JwtClaims {
            sub: sub.to_string(),
            iss,
            aud,
            iat: now,
            nbf: now,
            exp,
            jti: jti.clone(),
            servworks: ServworksClaims {
                admin,
                veco: veco_claims,
                ..Default::default()
            },
        };

        let token = self.sign(&claims, chosen_alg)?;
        let entry = JwtTokenEntry {
            jti,
            name: name.to_string(),
            subject: sub.to_string(),
            alg: chosen_alg.as_str().to_string(),
            expires_at: exp_i64,
            revoked: false,
            created_at: Utc::now(),
            admin,
            scopes: recorded_scopes,
            repos: recorded_repos,
            audiences: recorded_audiences,
            parent_jti,
        };
        Ok((token, entry))
    }

    /// Verifies a Compact JWS against the current wall-clock time and local revocation ledger.
    pub fn verify(&self, token: &str) -> Result<VerifiedJwt> {
        self.verify_at(token, Utc::now().timestamp())
    }

    /// Verifies a Compact JWS at explicit Unix timestamp `now` against keys, claims, and ledger.
    pub fn verify_at(&self, token: &str, now: i64) -> Result<VerifiedJwt> {
        let now_u64 = u64::try_from(now)
            .map_err(|_| VecoError::Unauthorized("invalid verification timestamp".into()))?;
        let trimmed = token.trim();
        let claims = self
            .verifier
            .verify_at(trimmed, now_u64)
            .map_err(|e| VecoError::Unauthorized(e.to_string()))?;

        if claims.sub.len() > 256
            || claims
                .sub
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
            || crate::path::Segment::parse(&claims.sub).is_err()
        {
            return Err(VecoError::Unauthorized("invalid token sub claim".into()));
        }

        let jti_opt = (!claims.jti.is_empty()).then_some(claims.jti.as_str());
        self.ledger
            .check_jti(jti_opt, self.require_registered_jti)?;

        let alg = parse_verified_header_alg(trimmed)?;
        Ok(VerifiedJwt { claims, alg })
    }
}

fn parse_verified_header_alg(token: &str) -> Result<JwtAlg> {
    let header_b64 = token
        .split('.')
        .next()
        .ok_or_else(|| VecoError::Unauthorized("malformed compact JWS".into()))?;
    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| VecoError::Unauthorized("invalid base64url JWS header".into()))?;
    let header: RawAlgHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| VecoError::Unauthorized("invalid JSON JWS header".into()))?;
    header
        .alg
        .parse::<JwtAlg>()
        .map_err(|e| VecoError::Unauthorized(e.to_string()))
}

/// Generates a 64-byte random `HS512` key, returning `(raw_bytes, base64url_nopad)`.
pub fn keygen_hs512() -> ([u8; 64], String) {
    let encoded = generate_hs512_key_b64();
    let raw = parse_hmac_key_bytes(encoded.as_bytes(), 64).expect("generated HS512 key is valid");
    let bytes: [u8; 64] = raw.try_into().expect("generated HS512 key is 64 bytes");
    (bytes, encoded)
}

/// Generates a 32-byte random `ML-DSA-65` seed and derives its public key, returning `(seed_b64, pubkey_b64)`.
pub fn keygen_mldsa65() -> (String, String) {
    generate_mldsa65_keypair_b64()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use hmac::{Hmac, KeyInit, Mac};
    use oath::golden::{
        GOLDEN_HS512_KEY_HEX, GOLDEN_HS512_TOKEN, GOLDEN_MLDSA65_PK_B64, GOLDEN_MLDSA65_SEED_HEX,
        GOLDEN_MLDSA65_TOKEN,
    };
    use sha2::Sha256;
    use tempfile::tempdir;

    use super::*;

    fn golden_engine(state_dir: &Path) -> JwtEngine {
        let hs512_path = state_dir.join("hs512.key");
        let seed_path = state_dir.join("mldsa65.seed");
        let pub_path = state_dir.join("mldsa65.pub");
        fs::write(&hs512_path, hex::decode(GOLDEN_HS512_KEY_HEX).unwrap()).unwrap();
        fs::write(&seed_path, hex::decode(GOLDEN_MLDSA65_SEED_HEX).unwrap()).unwrap();
        fs::write(&pub_path, GOLDEN_MLDSA65_PK_B64).unwrap();

        let cfg = TokenAuthConfig {
            hs512_secret_file: Some(hs512_path),
            mldsa65_secret_file: Some(seed_path),
            mldsa65_pubkey_file: Some(pub_path),
            hs256_secret_file: None,
            issuer: Some("https://auth.servworks.dev/".to_string()),
            audience: Some("veco".to_string()),
            require_registered_jti: false,
            ..TokenAuthConfig::default()
        };
        JwtEngine::from_config(Some(&cfg), state_dir).unwrap()
    }

    #[test]
    fn golden_vectors_hs512_and_mldsa65() {
        let tmp = tempdir().unwrap();
        let engine = golden_engine(tmp.path());
        assert_eq!(
            engine.verifier.mldsa65_public_key_b64().as_deref(),
            Some(GOLDEN_MLDSA65_PK_B64)
        );
        let valid_now = 1_763_308_800 + 60;

        for (tok, expected_alg) in [
            (GOLDEN_HS512_TOKEN, JwtAlg::Hs512),
            (GOLDEN_MLDSA65_TOKEN, JwtAlg::MlDsa65),
        ] {
            let verified = engine.verify_at(tok, valid_now).unwrap();
            assert_eq!(verified.alg, expected_alg);
            assert_eq!(verified.claims.sub, "alice");
            assert_eq!(
                verified.claims.iss.as_deref(),
                Some("https://auth.servworks.dev/")
            );
            assert!(verified.claims.aud.as_ref().unwrap().contains("veco"));
            assert_eq!(
                verified.claims.jti.as_str(),
                "0195f3a4-0000-7000-8000-000000000001"
            );
            let sw = &verified.claims.servworks;
            assert!(!sw.admin);
            let vc = sw.veco.as_ref().unwrap();
            assert_eq!(vc.scopes, vec!["repo:read", "repo:write"]);
            let perm = eval_repo_grants(&vc.repos, "servworks/veco");
            assert!(perm.read && perm.write && !perm.admin);
            let other = eval_repo_grants(&vc.repos, "other/repo");
            assert!(!other.any());
        }

        let pub_only_cfg = TokenAuthConfig {
            mldsa65_pubkey_file: Some(tmp.path().join("mldsa65.pub")),
            issuer: Some("https://auth.servworks.dev/".to_string()),
            audience: Some("veco".to_string()),
            ..TokenAuthConfig::default()
        };
        let verify_only = JwtEngine::from_config(Some(&pub_only_cfg), tmp.path()).unwrap();
        assert!(!verify_only.can_sign());
        let v = verify_only
            .verify_at(GOLDEN_MLDSA65_TOKEN, valid_now)
            .unwrap();
        assert_eq!(v.claims.sub, "alice");
    }

    #[test]
    fn negative_cases_and_revocation_tombstone() {
        let tmp = tempdir().unwrap();
        let engine = golden_engine(tmp.path());
        let valid_now = 1_763_308_800 + 60;

        let none_hdr = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"none"}"#);
        let payload = GOLDEN_HS512_TOKEN.split('.').nth(1).unwrap();
        let none_tok = format!("{none_hdr}.{payload}.AAAA");
        assert_eq!(
            engine
                .verify_at(&none_tok, valid_now)
                .unwrap_err()
                .http_status(),
            401
        );

        let parts: Vec<&str> = GOLDEN_HS512_TOKEN.split('.').collect();
        let mut tampered_payload = parts[1].as_bytes().to_vec();
        tampered_payload[5] = if tampered_payload[5] == b'a' {
            b'b'
        } else {
            b'a'
        };
        let tampered = format!(
            "{}.{}.{}",
            parts[0],
            String::from_utf8(tampered_payload).unwrap(),
            parts[2]
        );
        assert_eq!(
            engine
                .verify_at(&tampered, valid_now)
                .unwrap_err()
                .http_status(),
            401
        );

        assert_eq!(
            engine
                .verify_at(GOLDEN_HS512_TOKEN, 4_102_444_800)
                .unwrap_err()
                .http_status(),
            401
        );
        assert_eq!(
            engine
                .verify_at(GOLDEN_HS512_TOKEN, 1_763_308_799)
                .unwrap_err()
                .http_status(),
            401
        );

        let bad_iss_cfg = TokenAuthConfig {
            hs512_secret_file: Some(tmp.path().join("hs512.key")),
            issuer: Some("https://wrong.example/".to_string()),
            audience: Some("veco".to_string()),
            ..TokenAuthConfig::default()
        };
        let bad_iss_eng = JwtEngine::from_config(Some(&bad_iss_cfg), tmp.path()).unwrap();
        assert_eq!(
            bad_iss_eng
                .verify_at(GOLDEN_HS512_TOKEN, valid_now)
                .unwrap_err()
                .http_status(),
            401
        );

        let bad_aud_cfg = TokenAuthConfig {
            hs512_secret_file: Some(tmp.path().join("hs512.key")),
            issuer: Some("https://auth.servworks.dev/".to_string()),
            audience: Some("other-svc".to_string()),
            ..TokenAuthConfig::default()
        };
        let bad_aud_eng = JwtEngine::from_config(Some(&bad_aud_cfg), tmp.path()).unwrap();
        assert_eq!(
            bad_aud_eng
                .verify_at(GOLDEN_HS512_TOKEN, valid_now)
                .unwrap_err()
                .http_status(),
            401
        );

        engine
            .ledger()
            .revoke("0195f3a4-0000-7000-8000-000000000001")
            .unwrap();
        assert_eq!(
            engine
                .verify_at(GOLDEN_HS512_TOKEN, valid_now)
                .unwrap_err()
                .http_status(),
            401
        );
    }

    #[test]
    fn roundtrip_sign_keygen_or_merge_and_legacy_hs256() {
        let tmp = tempdir().unwrap();

        let (_, hs512_b64) = keygen_hs512();
        let (seed_b64, pk_b64) = keygen_mldsa65();
        let hs512_path = tmp.path().join("hs512.txt");
        let mldsa_sk_path = tmp.path().join("mldsa.key");
        let mldsa_pk_path = tmp.path().join("mldsa.pub");
        let hs256_path = tmp.path().join("hs256.key");
        fs::write(&hs512_path, format!("{hs512_b64}\n")).unwrap();
        fs::write(&mldsa_sk_path, format!("{seed_b64}\n")).unwrap();
        fs::write(&mldsa_pk_path, format!("{pk_b64}\n")).unwrap();
        fs::write(&hs256_path, [9u8; 32]).unwrap();

        let cfg = TokenAuthConfig {
            hs512_secret_file: Some(hs512_path),
            mldsa65_secret_file: Some(mldsa_sk_path),
            mldsa65_pubkey_file: Some(mldsa_pk_path),
            hs256_secret_file: Some(hs256_path),
            issuer: Some("https://git.local/".to_string()),
            audience: Some("veco".to_string()),
            require_registered_jti: true,
            ..TokenAuthConfig::default()
        };
        let eng = JwtEngine::from_config(Some(&cfg), tmp.path()).unwrap();

        let (tok_hs, entry_hs) = eng
            .mint_and_record(
                "alice",
                "cli",
                Some(JwtAlg::Hs512),
                3600,
                false,
                None,
                None,
                None,
            )
            .unwrap();
        let v1 = eng.verify(&tok_hs).unwrap();
        assert_eq!(v1.alg, JwtAlg::Hs512);
        assert_eq!(v1.claims.sub, "alice");

        let (tok_pq, _) = eng
            .mint_and_record(
                "bob",
                "pq",
                Some(JwtAlg::MlDsa65),
                3600,
                true,
                None,
                None,
                None,
            )
            .unwrap();
        let v2 = eng.verify(&tok_pq).unwrap();
        assert_eq!(v2.alg, JwtAlg::MlDsa65);
        assert!(v2.claims.servworks.admin);

        eng.ledger().revoke(&entry_hs.jti).unwrap();
        assert_eq!(eng.verify(&tok_hs).unwrap_err().http_status(), 401);

        let mut grants = BTreeMap::new();
        grants.insert(
            "servworks/*".to_string(),
            VecoRepoPerm {
                read: true,
                write: false,
                admin: false,
            },
        );
        grants.insert(
            "servworks/veco".to_string(),
            VecoRepoPerm {
                read: false,
                write: true,
                admin: false,
            },
        );
        let merged = eval_repo_grants(&grants, "servworks/veco");
        assert!(merged.read && merged.write && !merged.admin);

        let now = Utc::now().timestamp() as u64;
        let hdr = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"HS256"}"#);
        let legacy_payload = serde_json::json!({
            "sub": "legacy",
            "iss": "https://git.local/",
            "aud": "veco",
            "iat": now,
            "nbf": now,
            "exp": now + 3600,
        });
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&legacy_payload).unwrap());
        let input = format!("{hdr}.{payload}");
        let mut mac = <Hmac<Sha256>>::new_from_slice(&[9u8; 32]).unwrap();
        mac.update(input.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let hs256_tok = format!("{input}.{sig}");

        let legacy_cfg = TokenAuthConfig {
            hs256_secret_file: Some(tmp.path().join("hs256.key")),
            issuer: Some("https://git.local/".to_string()),
            audience: Some("veco".to_string()),
            require_registered_jti: false,
            ..TokenAuthConfig::default()
        };
        let legacy_eng = JwtEngine::from_config(Some(&legacy_cfg), tmp.path()).unwrap();
        let vl = legacy_eng.verify(&hs256_tok).unwrap();
        assert_eq!(vl.alg, JwtAlg::Hs256);
        assert_eq!(vl.claims.sub, "legacy");
    }
}
