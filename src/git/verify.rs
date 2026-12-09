//! Pure-Rust cryptographic SSH commit signature verification (`ssh-key::SshSig`).

use std::path::Path;

use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PublicKey, SshSig};

use crate::error::{Result, VecoError};
use crate::git::read::{open_gix, resolve_commit_oid};
use crate::store::{SshKeyKind, StateStore};

/// Cryptographic signature verification metadata for a Git commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitSignature {
    /// Whether the commit signature is cryptographically valid and trusted.
    pub verified: bool,
    /// Signature format (`ssh`, `pgp`, or `unsigned`).
    pub format: String,
    /// Matched veco username owning the registered signing key, if verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// SHA-256 fingerprint of the signing SSH public key, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Human-readable verification outcome.
    pub reason: String,
}

/// Extracts `(signature_pem, signed_payload_bytes)` from a raw Git commit object buffer.
pub fn extract_commit_signature_and_payload(raw_commit: &[u8]) -> Option<(String, Vec<u8>)> {
    let header_end = find_header_end(raw_commit);
    let header_bytes = &raw_commit[..header_end];
    let rest_bytes = &raw_commit[header_end..];

    let mut payload = Vec::with_capacity(raw_commit.len());
    let mut sig_lines: Vec<String> = Vec::new();
    let mut in_sig = false;
    let mut found_sig = false;

    let mut pos = 0;
    while pos < header_bytes.len() {
        let next_nl = header_bytes[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|rel| pos + rel);
        let (line_no_nl, line_end) = match next_nl {
            Some(nl) => (&header_bytes[pos..nl], nl + 1),
            None => (&header_bytes[pos..], header_bytes.len()),
        };

        if in_sig {
            if let Some(cont) = line_no_nl.strip_prefix(b" ") {
                sig_lines.push(String::from_utf8_lossy(cont).into_owned());
                pos = line_end;
                continue;
            }
            in_sig = false;
        }

        if let Some(first) = line_no_nl
            .strip_prefix(b"gpgsig ")
            .or_else(|| line_no_nl.strip_prefix(b"gpgsig-sha256 "))
        {
            in_sig = true;
            found_sig = true;
            sig_lines.push(String::from_utf8_lossy(first).into_owned());
            pos = line_end;
            continue;
        }

        payload.extend_from_slice(&header_bytes[pos..line_end]);
        pos = line_end;
    }

    if !found_sig {
        return None;
    }

    payload.extend_from_slice(rest_bytes);
    let mut pem = sig_lines.join("\n");
    if !pem.ends_with('\n') {
        pem.push('\n');
    }
    Some((pem, payload))
}

fn find_header_end(raw: &[u8]) -> usize {
    for i in 0..raw.len().saturating_sub(1) {
        if raw[i] == b'\n' && raw[i + 1] == b'\n' {
            return i + 1;
        }
    }
    raw.len()
}

/// Verifies a commit's cryptographic signature without consulting `StateStore` (self-consistency check).
pub fn verify_commit_signature_self(
    repo: &gix::Repository,
    oid_hex: &str,
) -> Result<CommitSignature> {
    verify_commit_inner(repo, oid_hex, None)
}

/// Verifies a commit's cryptographic SSH signature against registered user keys in `StateStore`.
pub fn verify_commit_signature(
    repo: &gix::Repository,
    oid_hex: &str,
    store: &StateStore,
) -> Result<CommitSignature> {
    verify_commit_inner(repo, oid_hex, Some(store))
}

/// Verifies a commit's cryptographic SSH signature inside a repository directory,
/// falling back to `git cat-file commit` when objects live in a `pre-receive` quarantine.
pub fn verify_commit_signature_in_dir(
    bare_dir: &Path,
    oid_hex: &str,
    store: &StateStore,
) -> Result<CommitSignature> {
    if std::env::var_os("GIT_OBJECT_DIRECTORY").is_none()
        && let Ok(repo) = open_gix(bare_dir)
        && let Ok(sig) = verify_commit_inner(&repo, oid_hex, Some(store))
    {
        return Ok(sig);
    }
    let out = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .args(["cat-file", "commit", oid_hex])
        .output()?;
    if !out.status.success() {
        return Err(VecoError::Git(format!(
            "git cat-file commit '{oid_hex}' failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    verify_raw_commit_bytes(&out.stdout, Some(store))
}

/// Resolves `rev` in a bare repository and verifies its commit signature against `StateStore`.
pub fn verify_commit_at_rev(
    bare_dir: &Path,
    rev: &str,
    store: &StateStore,
) -> Result<CommitSignature> {
    let repo = open_gix(bare_dir)?;
    let oid = resolve_commit_oid(&repo, Some(rev))?
        .ok_or_else(|| VecoError::NotFound(format!("commit not found: {rev}")))?;
    verify_commit_signature(&repo, &oid.to_string(), store)
}

fn verify_commit_inner(
    repo: &gix::Repository,
    oid_hex: &str,
    store: Option<&StateStore>,
) -> Result<CommitSignature> {
    let oid = gix::ObjectId::from_hex(oid_hex.as_bytes())
        .map_err(|e| VecoError::Git(format!("invalid commit oid '{oid_hex}': {e}")))?;
    let obj = repo
        .find_object(oid)
        .map_err(|e| VecoError::Git(format!("commit lookup failed for '{oid_hex}': {e}")))?;
    if obj.kind != gix::object::Kind::Commit {
        return Err(VecoError::InvalidInput(format!(
            "object '{oid_hex}' is not a commit"
        )));
    }
    verify_raw_commit_bytes(&obj.data, store)
}

/// Verifies raw Git commit object bytes against optional registered user keys in `StateStore`.
pub fn verify_raw_commit_bytes(
    raw_commit: &[u8],
    store: Option<&StateStore>,
) -> Result<CommitSignature> {
    let Some((pem, payload)) = extract_commit_signature_and_payload(raw_commit) else {
        return Ok(CommitSignature {
            verified: false,
            format: "unsigned".to_string(),
            signer: None,
            fingerprint: None,
            reason: "commit is not signed".to_string(),
        });
    };

    if pem.contains("BEGIN PGP SIGNATURE") {
        return Ok(CommitSignature {
            verified: false,
            format: "pgp".to_string(),
            signer: None,
            fingerprint: None,
            reason: "PGP signature present (SSH signatures required for native verification)"
                .to_string(),
        });
    }

    if !pem.contains("BEGIN SSH SIGNATURE") {
        return Ok(CommitSignature {
            verified: false,
            format: "unknown".to_string(),
            signer: None,
            fingerprint: None,
            reason: "unrecognized commit signature format".to_string(),
        });
    }

    let sig = match SshSig::from_pem(pem.as_bytes()) {
        Ok(s) => s,
        Err(e) => {
            return Ok(CommitSignature {
                verified: false,
                format: "ssh".to_string(),
                signer: None,
                fingerprint: None,
                reason: format!("malformed SSH signature: {e}"),
            });
        }
    };

    let embedded_pk = PublicKey::new(sig.public_key().clone(), "");
    let fp = embedded_pk.fingerprint(HashAlg::Sha256).to_string();

    if let Err(e) = embedded_pk.verify("git", &payload, &sig) {
        return Ok(CommitSignature {
            verified: false,
            format: "ssh".to_string(),
            signer: None,
            fingerprint: Some(fp),
            reason: format!("invalid SSH signature: {e}"),
        });
    }

    let Some(store) = store else {
        return Ok(CommitSignature {
            verified: true,
            format: "ssh".to_string(),
            signer: None,
            fingerprint: Some(fp),
            reason: "valid cryptographic SSH signature".to_string(),
        });
    };

    for key_rec in store.list_ssh_keys()? {
        let SshKeyKind::User { username } = key_rec.kind else {
            continue;
        };
        if let Ok(registered_pk) = PublicKey::from_openssh(&key_rec.public_key)
            && registered_pk.key_data() == embedded_pk.key_data()
            && registered_pk.verify("git", &payload, &sig).is_ok()
        {
            return Ok(CommitSignature {
                verified: true,
                format: "ssh".to_string(),
                signer: Some(username),
                fingerprint: Some(fp),
                reason: "valid SSH signature".to_string(),
            });
        }
    }

    Ok(CommitSignature {
        verified: false,
        format: "ssh".to_string(),
        signer: None,
        fingerprint: Some(fp),
        reason: "SSH signing key is not registered to any user".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthService;
    use std::fs;
    use std::process::Command;
    use tempfile::tempdir;

    #[test]
    fn verifies_real_git_ssh_signed_commits_and_rejects_unregistered_keys() {
        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path().join("state")).unwrap();
        store
            .create_user("alice", None, None, false, false)
            .unwrap();
        let auth = AuthService::new(store.clone());

        let key_path = tmp.path().join("id_ed25519");
        assert!(
            Command::new("ssh-keygen")
                .args([
                    "-t",
                    "ed25519",
                    "-N",
                    "",
                    "-f",
                    key_path.to_str().unwrap(),
                    "-q"
                ])
                .status()
                .unwrap()
                .success()
        );
        let pub_key = fs::read_to_string(tmp.path().join("id_ed25519.pub")).unwrap();

        let wt = tmp.path().join("wt");
        fs::create_dir_all(&wt).unwrap();
        assert!(
            Command::new("git")
                .args(["init", "-b", "main"])
                .current_dir(&wt)
                .status()
                .unwrap()
                .success()
        );
        fs::write(wt.join("hello.txt"), "signed content\n").unwrap();
        assert!(
            Command::new("git")
                .args(["add", "."])
                .current_dir(&wt)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=Alice",
                    "-c",
                    "user.email=alice@example.com",
                    "-c",
                    "gpg.format=ssh",
                    "-c",
                    &format!("user.signingkey={}", key_path.display()),
                    "commit",
                    "-S",
                    "-m",
                    "signed commit",
                ])
                .current_dir(&wt)
                .status()
                .unwrap()
                .success()
        );

        let oid_out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&wt)
            .output()
            .unwrap();
        let oid = String::from_utf8_lossy(&oid_out.stdout).trim().to_string();
        let repo = open_gix(&wt).unwrap();

        // Before registering Alice's key: self-check passes, store check rejects as unregistered.
        let self_sig = verify_commit_signature_self(&repo, &oid).unwrap();
        assert!(self_sig.verified, "{self_sig:?}");
        assert_eq!(self_sig.format, "ssh");

        let unreg = verify_commit_signature(&repo, &oid, &store).unwrap();
        assert!(!unreg.verified, "{unreg:?}");
        assert!(unreg.reason.contains("not registered"));

        // Register Alice's key -> verified with signer = "alice".
        auth.add_user_ssh_key("alice", "signing", &pub_key).unwrap();
        let reg = verify_commit_signature(&repo, &oid, &store).unwrap();
        assert!(reg.verified, "{reg:?}");
        assert_eq!(reg.signer.as_deref(), Some("alice"));
        assert!(reg.fingerprint.as_deref().unwrap().starts_with("SHA256:"));

        // Unsigned commit -> unsigned.
        fs::write(wt.join("u.txt"), "unsigned\n").unwrap();
        assert!(
            Command::new("git")
                .args(["add", "."])
                .current_dir(&wt)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args([
                    "-c",
                    "user.name=Alice",
                    "-c",
                    "user.email=alice@example.com",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-m",
                    "unsigned commit",
                ])
                .current_dir(&wt)
                .status()
                .unwrap()
                .success()
        );
        let u_oid_out = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&wt)
            .output()
            .unwrap();
        let u_oid = String::from_utf8_lossy(&u_oid_out.stdout)
            .trim()
            .to_string();
        let unsig = verify_commit_signature(&repo, &u_oid, &store).unwrap();
        assert!(!unsig.verified);
        assert_eq!(unsig.format, "unsigned");
    }
}
