//! Ephemeral 60-second single-use stores for `--web` and `--ssh` login backed by `oath::flows`.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use oath::flows::{
    AuthFlows, FLOW_TTL, ssh_login_namespace, validate_login_state, validate_loopback_callback,
    verify_ssh_signature,
};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::auth::jwt::VecoRepoPerm;
use crate::error::{Result, VecoError};
use crate::store::{SshKeyKind, StateStore, TokenScope};

/// Normative OpenSSH `SSHSIG` namespace for `veco` CLI login.
pub const SSH_LOGIN_NAMESPACE: &str = "servworks-login:veco";

/// Lifetime in seconds for ephemeral `--web` login codes and `--ssh` challenges.
pub const EPHEMERAL_TTL_SECS: u64 = FLOW_TTL.as_secs();

const MAX_CHALLENGES_PER_IP: usize = 16;

/// Identity and permission grant bound to a single-use `--web` CLI login code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliLoginGrant {
    /// Authenticated username (`sub`).
    pub sub: String,
    /// Administrator status.
    pub is_admin: bool,
    /// Optional token scope cap inherited from caller.
    pub token_scopes: Option<Vec<TokenScope>>,
    /// Optional repository grant cap inherited from caller.
    pub repo_grants: Option<BTreeMap<String, VecoRepoPerm>>,
    /// Optional upper bound on minted token expiration timestamp (Unix seconds).
    pub max_exp: Option<i64>,
    /// Optional parent token `jti` for transitive revocation cascade.
    #[serde(default)]
    pub parent_jti: Option<String>,
}

/// In-memory 60-second single-use store for `--web` CLI login exchange codes.
#[derive(Clone)]
pub struct CliLoginStore {
    flows: AuthFlows<CliLoginGrant>,
}

impl std::fmt::Debug for CliLoginStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliLoginStore").finish()
    }
}

impl Default for CliLoginStore {
    fn default() -> Self {
        Self::new()
    }
}

impl CliLoginStore {
    /// Creates an empty CLI login code store.
    pub fn new() -> Self {
        Self {
            flows: AuthFlows::new(),
        }
    }

    /// Validates that `callback` is strictly `http://127.0.0.1:<port>/...` or `http://[::1]:<port>/...`.
    pub fn validate_callback_url(raw: &str) -> Result<Url> {
        let parsed = validate_loopback_callback(raw.trim())
            .map_err(|e| VecoError::InvalidInput(e.to_string()))?;
        if parsed.port() == Some(0) {
            return Err(VecoError::InvalidInput(
                "callback URL must specify a non-zero loopback port".into(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(VecoError::InvalidInput(
                "callback URL must not contain query or fragment".into(),
            ));
        }
        Ok(parsed)
    }

    /// Validates that `state` consists of 16..=256 ASCII URL-safe characters.
    pub fn validate_state(state: &str) -> Result<()> {
        validate_login_state(state).map_err(|e| VecoError::InvalidInput(e.to_string()))
    }

    /// Mints a 60-second single-use code bound to `grant` and `state`.
    pub fn issue(&self, grant: CliLoginGrant, state: &str) -> Result<String> {
        Self::validate_state(state)?;
        let sub = grant.sub.clone();
        self.flows
            .mint_web_code(sub, state.to_string(), grant)
            .map_err(|e| VecoError::Internal(e.to_string()))
    }

    /// Atomically consumes `code`, validating TTL and `state` in constant time.
    pub fn consume(&self, code: &str, state: &str) -> Result<CliLoginGrant> {
        let entry = self
            .flows
            .consume_web_code(code, state)
            .map_err(|e| VecoError::Unauthorized(e.to_string()))?;
        Ok(entry.scope)
    }
}

/// Issued SSH login challenge returned by `POST /api/v1/auth/ssh/challenge`.
#[derive(Debug, Clone)]
pub struct IssuedSshChallenge {
    /// Challenge UUID.
    pub challenge_id: String,
    /// 64-character hex random nonce.
    pub challenge: String,
    /// Exact signing namespace (`servworks-login:veco`).
    pub namespace: &'static str,
    /// Challenge lifetime in seconds.
    pub expires_in: u64,
}

/// Verified user identity returned after `SSHSIG` verification against `ssh_keys.json`.
#[derive(Debug, Clone)]
pub struct VerifiedSshLogin {
    /// Canonical lowercase username (`sub`).
    pub username: String,
    /// User's global admin status (capped by the key's `admin_cap`).
    pub is_admin: bool,
    /// Optional repo-grant cap bound to this SSH key.
    pub repo_grants: Option<BTreeMap<String, VecoRepoPerm>>,
    /// Optional token scope cap bound to this SSH key.
    pub token_scopes: Option<Vec<TokenScope>>,
    /// Optional expiration timestamp bound to this SSH key.
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Optional parent JTI bound to this SSH key for revocation cascade.
    pub parent_jti: Option<String>,
}

/// In-memory 60-second single-use store for OpenSSH `SSHSIG` login challenges.
#[derive(Clone)]
pub struct SshChallengeStore {
    flows: AuthFlows<()>,
    peer_challenges: Arc<Mutex<HashMap<String, (String, Instant)>>>,
}

impl std::fmt::Debug for SshChallengeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshChallengeStore").finish()
    }
}

impl Default for SshChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SshChallengeStore {
    /// Creates an empty SSH challenge store.
    pub fn new() -> Self {
        Self {
            flows: AuthFlows::new(),
            peer_challenges: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Issues a new 60-second single-use 32-byte random hex challenge.
    pub fn issue(&self, username: Option<String>) -> Result<IssuedSshChallenge> {
        self.issue_for_peer(username, "local")
    }

    /// Issues a new 60-second single-use challenge subject to per-peer concurrency limits.
    pub fn issue_for_peer(
        &self,
        username: Option<String>,
        peer_key: &str,
    ) -> Result<IssuedSshChallenge> {
        let mut peers = self
            .peer_challenges
            .lock()
            .map_err(|_| VecoError::Internal("ssh challenge store lock poisoned".into()))?;
        let now = Instant::now();
        peers.retain(|_, (_, created)| now.duration_since(*created) <= FLOW_TTL);
        let peer_active = peers.values().filter(|(p, _)| p == peer_key).count();
        if peer_active >= MAX_CHALLENGES_PER_IP {
            return Err(VecoError::TooManyRequests(
                "too many pending SSH login challenges for this IP".into(),
            ));
        }

        let normalized_user = username
            .map(|u| u.trim().to_ascii_lowercase())
            .filter(|u| !u.is_empty());
        let namespace =
            ssh_login_namespace("veco").map_err(|e| VecoError::Internal(e.to_string()))?;
        let (challenge_id, challenge) = self
            .flows
            .mint_ssh_challenge(normalized_user, namespace)
            .map_err(|e| VecoError::TooManyRequests(e.to_string()))?;
        peers.insert(challenge_id.clone(), (peer_key.to_string(), now));

        Ok(IssuedSshChallenge {
            challenge_id,
            challenge,
            namespace: SSH_LOGIN_NAMESPACE,
            expires_in: EPHEMERAL_TTL_SECS,
        })
    }

    /// Atomically consumes `challenge_id`, verifies OpenSSH `SSHSIG`, and resolves the key owner in `store`.
    pub fn verify_and_consume(
        &self,
        challenge_id: &str,
        public_key_raw: &str,
        signature_pem: &str,
        store: &StateStore,
    ) -> Result<VerifiedSshLogin> {
        let trimmed_id = challenge_id.trim();
        if let Ok(mut peers) = self.peer_challenges.lock() {
            peers.remove(trimmed_id);
        }
        let entry = self
            .flows
            .consume_ssh_challenge(trimmed_id)
            .map_err(|e| VecoError::Unauthorized(e.to_string()))?;

        let fingerprint = verify_ssh_signature(
            public_key_raw,
            &entry.namespace,
            &entry.challenge,
            signature_pem,
        )
        .map_err(|e| VecoError::Unauthorized(e.to_string()))?;

        let key_record = store
            .find_ssh_key_by_fingerprint(&fingerprint)?
            .ok_or_else(|| VecoError::Unauthorized("SSH public key is not registered".into()))?;

        if let Some(exp) = key_record.expires_at
            && chrono::Utc::now() > exp
        {
            return Err(VecoError::Unauthorized("SSH public key expired".into()));
        }

        if let Some(ref parent_jti) = key_record.parent_jti {
            let ledger = crate::auth::JwtTokenLedger::new(store.state_dir());
            if ledger.is_jti_revoked_chain(parent_jti)? {
                return Err(VecoError::Unauthorized(
                    "parent token for SSH key has been revoked".into(),
                ));
            }
        }

        let username = match key_record.kind {
            SshKeyKind::User { username } => username,
            SshKeyKind::Deploy { .. } => {
                return Err(VecoError::Unauthorized(
                    "deploy keys cannot be used for user login".into(),
                ));
            }
        };

        if let Some(ref expected_user) = entry.username
            && !username.eq_ignore_ascii_case(expected_user)
        {
            return Err(VecoError::Unauthorized(
                "SSH key does not belong to requested user".into(),
            ));
        }

        let user = store
            .get_user(&username)?
            .ok_or_else(|| VecoError::Unauthorized("SSH key owner does not exist".into()))?;
        let _ = store.touch_ssh_key(&fingerprint);

        Ok(VerifiedSshLogin {
            username: user.username,
            is_admin: user.is_admin && key_record.admin_cap.unwrap_or(true),
            repo_grants: key_record.repo_grants,
            token_scopes: key_record.token_scopes,
            expires_at: key_record.expires_at,
            parent_jti: key_record.parent_jti,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthService;
    use ssh_key::{HashAlg, LineEnding, PrivateKey};
    use tempfile::tempdir;

    #[test]
    fn cli_login_callback_validation_and_single_use_code() {
        assert!(CliLoginStore::validate_callback_url("http://127.0.0.1:43210/callback").is_ok());
        assert!(CliLoginStore::validate_callback_url("http://[::1]:43210/cb").is_ok());
        assert!(CliLoginStore::validate_callback_url("https://127.0.0.1:43210/cb").is_err());
        assert!(CliLoginStore::validate_callback_url("http://evil.example:43210/cb").is_err());
        assert!(CliLoginStore::validate_callback_url("http://127.0.0.1/cb").is_err());
        assert!(CliLoginStore::validate_callback_url("http://localhost:43210/cb").is_err());

        let store = CliLoginStore::new();
        let state = "abcdefghijklmnop123456";
        let code = store
            .issue(
                CliLoginGrant {
                    sub: "alice".to_string(),
                    is_admin: true,
                    token_scopes: None,
                    repo_grants: None,
                    max_exp: None,
                    parent_jti: None,
                },
                state,
            )
            .unwrap();
        assert!(store.consume(&code, "wrong-state-value-12345").is_err());
        assert!(store.consume(&code, state).is_err());

        let code2 = store
            .issue(
                CliLoginGrant {
                    sub: "alice".to_string(),
                    is_admin: false,
                    token_scopes: None,
                    repo_grants: None,
                    max_exp: None,
                    parent_jti: None,
                },
                state,
            )
            .unwrap();
        let grant = store.consume(&code2, state).unwrap();
        assert_eq!(grant.sub, "alice");
        assert!(store.consume(&code2, state).is_err());
    }

    #[test]
    fn sshsig_challenge_verify_against_veco_user_keys() {
        let tmp = tempdir().unwrap();
        let state_store = StateStore::open(tmp.path()).unwrap();
        state_store
            .create_user("alice", None, None, true, false)
            .unwrap();

        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[17u8; 32]);
        let priv_key = PrivateKey::from(kp);
        let pub_openssh = priv_key.public_key().to_openssh().unwrap();

        AuthService::new(state_store.clone())
            .add_user_ssh_key("alice", "laptop", &pub_openssh)
            .unwrap();

        let challenges = SshChallengeStore::new();
        let issued = challenges.issue(Some("alice".to_string())).unwrap();
        assert_eq!(issued.namespace, SSH_LOGIN_NAMESPACE);
        assert_eq!(issued.challenge.len(), 64);

        let sig = priv_key
            .sign(
                SSH_LOGIN_NAMESPACE,
                HashAlg::Sha512,
                issued.challenge.as_bytes(),
            )
            .unwrap();
        let sig_pem = sig.to_pem(LineEnding::LF).unwrap();

        let verified = challenges
            .verify_and_consume(&issued.challenge_id, &pub_openssh, &sig_pem, &state_store)
            .unwrap();
        assert_eq!(verified.username, "alice");
        assert!(verified.is_admin);

        assert!(
            challenges
                .verify_and_consume(&issued.challenge_id, &pub_openssh, &sig_pem, &state_store)
                .is_err()
        );
    }
}
