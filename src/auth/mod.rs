//! Authentication primitives for local users, SSH keys, deploy keys, PATs, PQ JWS, and reverse-proxy login.

pub mod external;
pub mod jwt;
pub mod ssh_login;

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::error::{Result, VecoError};
use crate::store::{SshKeyKind, SshKeyRecord, StateStore, TokenRecord, TokenScope};

pub use external::{ExternalAuthAdapter, ExternalLoginHeaders};
pub use jwt::{JwtAlg, JwtEngine, JwtTokenEntry, JwtTokenLedger, VecoRepoPerm, VecoRepoPermExt};
pub use ssh_login::{CliLoginGrant, CliLoginStore, SshChallengeStore};

/// Authentication mechanism that produced a `Principal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// Post-quantum Compact JWS (`HS512`, `ML-DSA-65`, or legacy `HS256`).
    Jwt,
    /// Trusted reverse-proxy forwarded headers (`[auth.proxy]` or legacy `external_login`).
    Proxy,
    /// Stateful `veco_*` personal access token.
    Pat,
    /// Unauthenticated request.
    Anonymous,
}

/// Authenticated identity evaluated by the ACL and transport layers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Principal {
    /// Unauthenticated visitor.
    Anonymous,
    /// Authenticated user (local, JWT, or externally logged-in), optionally constrained by scopes/grants.
    User {
        /// Canonical lowercase username.
        username: String,
        /// Global administrator flag.
        is_admin: bool,
        /// Token scope restriction when authenticated via PAT or scoped JWT.
        #[serde(default)]
        token_scopes: Option<Vec<TokenScope>>,
        /// Optional glob-keyed repository grants carried by a Servworks JWT.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo_grants: Option<BTreeMap<String, VecoRepoPerm>>,
    },
    /// Repository-scoped SSH deploy key.
    DeployKey {
        /// Deploy key record UUID.
        key_id: Uuid,
        /// Bound repository UUID.
        repo_uuid: Uuid,
        /// Whether write/push operations are permitted.
        writable: bool,
    },
    /// Internal or integrated service identity (e.g. `service:cast`).
    Service {
        /// Service identifier.
        name: String,
    },
}

impl Principal {
    /// Returns a compact display label suitable for audit logs and push hooks.
    pub fn label(&self) -> String {
        match self {
            Self::Anonymous => "anonymous".to_string(),
            Self::User { username, .. } => format!("user:{username}"),
            Self::DeployKey { key_id, .. } => format!("deploy:{key_id}"),
            Self::Service { name } => format!("service:{name}"),
        }
    }

    /// Returns the canonical username if this principal is a user.
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::User { username, .. } => Some(username),
            _ => None,
        }
    }

    /// Returns whether this principal holds unrestricted global administrator rights.
    pub fn is_admin(&self) -> bool {
        match self {
            Self::User {
                is_admin: true,
                token_scopes,
                repo_grants,
                ..
            } => {
                if repo_grants.as_ref().is_some_and(|g| !g.is_empty()) {
                    return false;
                }
                match token_scopes {
                    None => true,
                    Some(scopes) => scopes.contains(&TokenScope::Admin),
                }
            }
            _ => false,
        }
    }
}

/// Computes the hex-encoded SHA-256 digest of a raw token string.
pub fn hash_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

/// Maximum allowed length in bytes of a raw OpenSSH public key line.
pub const MAX_SSH_PUBLIC_KEY_BYTES: usize = 4096;

/// Minimum RSA modulus size in bits accepted for SSH public keys.
pub const MIN_RSA_KEY_BITS: usize = 2048;

/// Maximum number of SSH public keys permitted per user account.
pub const MAX_SSH_KEYS_PER_USER: usize = 50;

/// Parses an OpenSSH public key via `oath::flows`, enforces size/DSA rules, strips comments, and returns `(normalized, sha256_fp)`.
pub fn parse_ssh_public_key(raw: &str) -> Result<(String, String)> {
    if raw.len() > MAX_SSH_PUBLIC_KEY_BYTES {
        return Err(VecoError::InvalidInput(format!(
            "SSH public key exceeds {MAX_SSH_PUBLIC_KEY_BYTES} byte limit"
        )));
    }
    let validated = oath::flows::parse_and_validate_ssh_pubkey(raw)
        .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
    if validated.public_key.starts_with("ssh-dss ") {
        return Err(VecoError::InvalidInput(
            "DSA SSH public keys are rejected".to_string(),
        ));
    }
    let stripped = validated
        .public_key
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    Ok((stripped, validated.fingerprint))
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Authentication service backed by `StateStore`.
#[derive(Debug, Clone)]
pub struct AuthService {
    store: StateStore,
}

impl AuthService {
    /// Creates an authentication service bound to `store`.
    pub fn new(store: StateStore) -> Self {
        Self { store }
    }

    /// Registers an OpenSSH public key for an existing user.
    pub fn add_user_ssh_key(
        &self,
        username: &str,
        title: &str,
        public_key: &str,
    ) -> Result<SshKeyRecord> {
        self.add_user_ssh_key_with_cap(username, title, public_key, None, None, None)
    }

    /// Registers an OpenSSH public key for an existing user with optional permission and expiry caps.
    pub fn add_user_ssh_key_with_cap(
        &self,
        username: &str,
        title: &str,
        public_key: &str,
        repo_grants: Option<BTreeMap<String, VecoRepoPerm>>,
        admin_cap: Option<bool>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<SshKeyRecord> {
        self.add_user_ssh_key_full(
            username,
            title,
            public_key,
            repo_grants,
            None,
            admin_cap,
            expires_at,
            None,
        )
    }

    /// Registers an OpenSSH public key with full permission caps, expiry, and parent JTI tracking.
    #[allow(clippy::too_many_arguments)]
    pub fn add_user_ssh_key_full(
        &self,
        username: &str,
        title: &str,
        public_key: &str,
        repo_grants: Option<BTreeMap<String, VecoRepoPerm>>,
        token_scopes: Option<Vec<TokenScope>>,
        admin_cap: Option<bool>,
        expires_at: Option<DateTime<Utc>>,
        parent_jti: Option<String>,
    ) -> Result<SshKeyRecord> {
        let user = self
            .store
            .get_user(username)?
            .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
        let (normalized, fingerprint) = parse_ssh_public_key(public_key)?;
        let record = SshKeyRecord {
            id: Uuid::new_v4(),
            fingerprint,
            public_key: normalized,
            title: title.trim().to_string(),
            kind: SshKeyKind::User {
                username: user.username,
            },
            created_at: Utc::now(),
            last_used: None,
            repo_grants,
            admin_cap,
            expires_at,
            parent_jti,
            token_scopes,
        };
        self.store.insert_ssh_key(record)
    }

    /// Registers a repository-scoped deploy key.
    pub fn add_deploy_key(
        &self,
        repo_uuid: Uuid,
        title: &str,
        public_key: &str,
        writable: bool,
    ) -> Result<SshKeyRecord> {
        if self.store.get_repo_by_uuid(repo_uuid)?.is_none() {
            return Err(VecoError::NotFound(format!(
                "repository not found: {repo_uuid}"
            )));
        }
        let (normalized, fingerprint) = parse_ssh_public_key(public_key)?;
        let record = SshKeyRecord {
            id: Uuid::new_v4(),
            fingerprint,
            public_key: normalized,
            title: title.trim().to_string(),
            kind: SshKeyKind::Deploy {
                repo_uuid,
                writable,
            },
            created_at: Utc::now(),
            last_used: None,
            repo_grants: None,
            admin_cap: None,
            expires_at: None,
            parent_jti: None,
            token_scopes: None,
        };
        self.store.insert_ssh_key(record)
    }

    /// Authenticates an SSH connection by its SHA-256 public key fingerprint.
    pub fn authenticate_ssh_fingerprint(&self, fingerprint: &str) -> Result<Principal> {
        let key = self
            .store
            .find_ssh_key_by_fingerprint(fingerprint)?
            .ok_or_else(|| VecoError::Unauthorized("unknown SSH public key".to_string()))?;

        if let Some(exp) = key.expires_at
            && Utc::now() > exp
        {
            return Err(VecoError::Unauthorized(
                "SSH public key expired".to_string(),
            ));
        }

        if let Some(ref parent_jti) = key.parent_jti {
            let ledger = JwtTokenLedger::new(self.store.state_dir());
            if ledger.is_jti_revoked_chain(parent_jti)? {
                return Err(VecoError::Unauthorized(
                    "parent token for SSH key has been revoked".into(),
                ));
            }
        }

        let _ = self.store.touch_ssh_key(fingerprint);

        match key.kind {
            SshKeyKind::User { username } => {
                let user = self
                    .store
                    .get_user(&username)?
                    .ok_or_else(|| VecoError::Unauthorized("key owner does not exist".into()))?;
                Ok(Principal::User {
                    username: user.username,
                    is_admin: user.is_admin && key.admin_cap.unwrap_or(true),
                    token_scopes: key.token_scopes,
                    repo_grants: key.repo_grants,
                })
            }
            SshKeyKind::Deploy {
                repo_uuid,
                writable,
            } => Ok(Principal::DeployKey {
                key_id: key.id,
                repo_uuid,
                writable,
            }),
        }
    }

    /// Creates a new personal access token, returning `(plaintext_token, stored_record)`.
    pub fn create_token(
        &self,
        username: &str,
        name: &str,
        scopes: Vec<TokenScope>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(String, TokenRecord)> {
        self.create_token_with_grants(username, name, scopes, expires_at, None, None)
    }

    /// Creates a new personal access token with an optional `admin_cap`.
    pub fn create_token_with_cap(
        &self,
        username: &str,
        name: &str,
        scopes: Vec<TokenScope>,
        expires_at: Option<DateTime<Utc>>,
        admin_cap: Option<bool>,
    ) -> Result<(String, TokenRecord)> {
        self.create_token_with_grants(username, name, scopes, expires_at, admin_cap, None)
    }

    /// Creates a new personal access token with optional `admin_cap` and repo/folder/org `repo_grants`.
    pub fn create_token_with_grants(
        &self,
        username: &str,
        name: &str,
        scopes: Vec<TokenScope>,
        expires_at: Option<DateTime<Utc>>,
        admin_cap: Option<bool>,
        repo_grants: Option<BTreeMap<String, VecoRepoPerm>>,
    ) -> Result<(String, TokenRecord)> {
        let user = self
            .store
            .get_user(username)?
            .ok_or_else(|| VecoError::NotFound(format!("user not found: {username}")))?;
        if scopes.is_empty() {
            return Err(VecoError::InvalidInput(
                "token must specify at least one scope".to_string(),
            ));
        }

        let normalized_grants = repo_grants.and_then(|map| {
            let clean: BTreeMap<String, VecoRepoPerm> = map
                .into_iter()
                .filter_map(|(k, v)| {
                    let pat = k.trim().trim_matches('/').to_string();
                    if pat.is_empty() { None } else { Some((pat, v)) }
                })
                .collect();
            if clean.is_empty() { None } else { Some(clean) }
        });
        let effective_admin_cap = if normalized_grants.is_some() {
            Some(false)
        } else {
            admin_cap
        };

        let mut bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        let raw = format!("veco_{}", hex::encode(bytes));
        let prefix = raw[..13].to_string();
        let hash = hash_token(&raw);

        let record = TokenRecord {
            id: Uuid::new_v4(),
            name: name.trim().to_string(),
            username: user.username,
            prefix,
            hash,
            scopes,
            expires_at,
            created_at: Utc::now(),
            last_used: None,
            admin_cap: effective_admin_cap,
            repo_grants: normalized_grants,
        };
        let saved = self.store.insert_token(record)?;
        Ok((raw, saved))
    }

    /// Authenticates a bearer or basic-auth PAT string.
    pub fn authenticate_token(&self, raw_token: &str) -> Result<Principal> {
        Ok(self.authenticate_token_with_expiry(raw_token)?.0)
    }

    /// Authenticates a PAT string and returns `(principal, optional_expiry_unix_secs)`.
    pub fn authenticate_token_with_expiry(
        &self,
        raw_token: &str,
    ) -> Result<(Principal, Option<i64>)> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Err(VecoError::Unauthorized("empty token".to_string()));
        }
        let digest = hash_token(trimmed);
        let record = self
            .store
            .find_token_by_hash(&digest)?
            .ok_or_else(|| VecoError::Unauthorized("invalid access token".to_string()))?;

        if let Some(exp) = record.expires_at
            && Utc::now() > exp
        {
            return Err(VecoError::Unauthorized("access token expired".to_string()));
        }

        let user = self
            .store
            .get_user(&record.username)?
            .ok_or_else(|| VecoError::Unauthorized("token owner does not exist".into()))?;

        let _ = self.store.touch_token(record.id);

        let exp_ts = record.expires_at.map(|dt| dt.timestamp());
        let has_grants = record.repo_grants.as_ref().is_some_and(|g| !g.is_empty());
        Ok((
            Principal::User {
                username: user.username,
                is_admin: user.is_admin && !has_grants && record.admin_cap.unwrap_or(true),
                token_scopes: Some(record.scopes),
                repo_grants: record.repo_grants,
            },
            exp_ts,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use ssh_key::{PrivateKey, PublicKey};
    use tempfile::tempdir;

    #[test]
    fn token_lifecycle_and_expiry() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();

        let auth = AuthService::new(store.clone());
        let (raw, rec) = auth
            .create_token("alice", "ci", vec![TokenScope::RepoRead], None)
            .unwrap();
        assert!(raw.starts_with("veco_"));
        assert_ne!(rec.hash, raw);

        let principal = auth.authenticate_token(&raw).unwrap();
        match principal {
            Principal::User {
                username,
                is_admin,
                token_scopes,
                ..
            } => {
                assert_eq!(username, "alice");
                assert!(is_admin);
                assert_eq!(token_scopes, Some(vec![TokenScope::RepoRead]));
            }
            _ => panic!("expected user principal"),
        }

        let (expired_raw, _) = auth
            .create_token(
                "alice",
                "old",
                vec![TokenScope::Read],
                Some(Utc::now() - Duration::seconds(5)),
            )
            .unwrap();
        assert!(auth.authenticate_token(&expired_raw).is_err());

        store.revoke_token(&rec.id.to_string()).unwrap();
        assert!(auth.authenticate_token(&raw).is_err());
    }

    #[test]
    fn scoped_pat_enforces_repo_folder_and_org_grants() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();
        let auth = AuthService::new(store);

        let mut grants = BTreeMap::new();
        grants.insert(
            "servworks/infra/*".to_string(),
            VecoRepoPerm {
                read: true,
                write: true,
                admin: false,
            },
        );
        let (raw, rec) = auth
            .create_token_with_grants(
                "alice",
                "infra-folder",
                vec![TokenScope::RepoRead, TokenScope::RepoWrite],
                None,
                Some(true),
                Some(grants),
            )
            .unwrap();
        assert_eq!(rec.admin_cap, Some(false));
        let principal = auth.authenticate_token(&raw).unwrap();
        match principal {
            Principal::User {
                is_admin,
                repo_grants: Some(g),
                ..
            } => {
                assert!(!is_admin);
                let p_direct = crate::auth::jwt::eval_repo_grants(&g, "servworks/infra/nix");
                assert!(p_direct.read && p_direct.write && !p_direct.admin);
                let p_nested = crate::auth::jwt::eval_repo_grants(&g, "servworks/infra/sub/deep");
                assert!(p_nested.read && p_nested.write);
                let p_other = crate::auth::jwt::eval_repo_grants(&g, "servworks/desk");
                assert!(!p_other.read && !p_other.write);
            }
            _ => panic!("expected scoped user principal"),
        }
    }

    #[test]
    fn ssh_user_key_authentication() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path()).unwrap();
        store.create_user("bob", None, None, false, false).unwrap();

        let priv_key = PrivateKey::from_bytes(&[7u8; 32]).ok();
        let _ = priv_key;
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[42u8; 32]);
        let pub_key = PublicKey::from(kp.public).to_openssh().unwrap();

        let auth = AuthService::new(store);
        let rec = auth.add_user_ssh_key("bob", "laptop", &pub_key).unwrap();
        let principal = auth.authenticate_ssh_fingerprint(&rec.fingerprint).unwrap();
        assert_eq!(principal.username(), Some("bob"));
    }
}
