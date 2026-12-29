//! Pure-Rust cryptographic SSH (`ssh-key::SshSig`) and OpenPGP (`pgp`) commit & tag signature verification.

use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::path::Path;

use pgp::composed::{Deserializable as _, DetachedSignature, SignedPublicKey};
use pgp::packet::SignatureType;
use pgp::types::KeyDetails as _;
use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PublicKey, SshSig};

use crate::error::{Result, VecoError};
use crate::git::read::{TagInfo, open_gix, resolve_commit_oid};
use crate::store::{SshKeyKind, StateStore};

/// Cryptographic signature verification metadata for a Git commit or annotated tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitSignature {
    /// Whether the signature is cryptographically valid and trusted.
    pub verified: bool,
    /// Signature format (`ssh`, `pgp`, or `unsigned`).
    pub format: String,
    /// Matched veco username owning the registered signing key, if verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Fingerprint of the signing SSH (SHA-256) or OpenPGP key, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    /// Human-readable verification outcome.
    pub reason: String,
}

/// Parses an armored OpenPGP public key, validates its self-signature bindings, and returns
/// `(primary_fingerprint_hex, all_primary_and_subkey_fingerprints_hex)`.
pub fn parse_and_validate_pgp_public_key(armored: &str) -> Result<(String, HashSet<String>)> {
    let (pk, _) = SignedPublicKey::from_armor_single(Cursor::new(armored.as_bytes()))
        .map_err(|e| VecoError::InvalidInput(format!("invalid armored OpenPGP public key: {e}")))?;
    pk.details.verify_bindings(&pk.primary_key).map_err(|e| {
        VecoError::InvalidInput(format!(
            "OpenPGP public key failed self-signature binding verification: {e}"
        ))
    })?;
    let primary_fp = hex::encode_upper(pk.primary_key.fingerprint().as_bytes());
    let mut fps = HashSet::new();
    fps.insert(primary_fp.clone());
    for sub in &pk.public_subkeys {
        fps.insert(hex::encode_upper(sub.key.fingerprint().as_bytes()));
    }
    Ok((primary_fp, fps))
}

struct ParsedPgpUserKey {
    username: String,
    pk: SignedPublicKey,
}

/// Pre-loaded in-memory keyring built once from `StateStore` to verify many commits or tags efficiently.
pub struct VerificationKeyRing {
    ssh_keys: Vec<(String, PublicKey)>,
    pgp_keys: Vec<ParsedPgpUserKey>,
    pgp_by_fp: HashMap<String, Vec<usize>>,
    pgp_by_key_id: HashMap<String, Vec<usize>>,
}

impl VerificationKeyRing {
    /// Loads and parses all registered user SSH and OpenPGP keys from `StateStore`.
    pub fn load(store: &StateStore) -> Result<Self> {
        let mut ssh_keys = Vec::new();
        for key_rec in store.list_ssh_keys()? {
            if let SshKeyKind::User { username } = key_rec.kind
                && let Ok(pk) = PublicKey::from_openssh(&key_rec.public_key)
            {
                ssh_keys.push((username, pk));
            }
        }
        let mut pgp_keys = Vec::new();
        let mut pgp_by_fp: HashMap<String, Vec<usize>> = HashMap::new();
        let mut pgp_by_key_id: HashMap<String, Vec<usize>> = HashMap::new();
        for user in store.list_users()? {
            for gpg_rec in &user.gpg_keys {
                let Ok((pk, _)) =
                    SignedPublicKey::from_armor_single(Cursor::new(gpg_rec.public_key.as_bytes()))
                else {
                    continue;
                };
                let idx = pgp_keys.len();
                let p_fp = hex::encode_upper(pk.primary_key.fingerprint().as_bytes());
                let p_kid = hex::encode_upper(pk.primary_key.legacy_key_id().as_ref());
                pgp_by_fp.entry(p_fp).or_default().push(idx);
                pgp_by_key_id.entry(p_kid).or_default().push(idx);
                for sub in &pk.public_subkeys {
                    let s_fp = hex::encode_upper(sub.key.fingerprint().as_bytes());
                    let s_kid = hex::encode_upper(sub.key.legacy_key_id().as_ref());
                    pgp_by_fp.entry(s_fp).or_default().push(idx);
                    pgp_by_key_id.entry(s_kid).or_default().push(idx);
                }
                pgp_keys.push(ParsedPgpUserKey {
                    username: user.username.clone(),
                    pk,
                });
            }
        }
        Ok(Self {
            ssh_keys,
            pgp_keys,
            pgp_by_fp,
            pgp_by_key_id,
        })
    }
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

/// Verifies a commit's cryptographic SSH or OpenPGP signature against registered user keys in `StateStore`.
pub fn verify_commit_signature(
    repo: &gix::Repository,
    oid_hex: &str,
    store: &StateStore,
) -> Result<CommitSignature> {
    verify_commit_inner(repo, oid_hex, Some(store))
}

/// Verifies a commit's cryptographic SSH or OpenPGP signature inside a repository directory,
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

/// Extracts `(signature_armor, signed_payload_bytes)` from a raw Git annotated tag object buffer.
///
/// Only accepts an armored SSH or OpenPGP signature anchored at a line boundary inside the tag
/// message body and terminating at the end of the tag object (trailing whitespace only).
pub fn extract_tag_signature_and_payload(raw_tag: &[u8]) -> Option<(String, Vec<u8>)> {
    const MARKERS: &[(&[u8], &[u8])] = &[
        (
            b"-----BEGIN PGP SIGNATURE-----",
            b"-----END PGP SIGNATURE-----",
        ),
        (
            b"-----BEGIN SSH SIGNATURE-----",
            b"-----END SSH SIGNATURE-----",
        ),
    ];
    let body_start = find_header_end(raw_tag).checked_add(1)?;
    if body_start >= raw_tag.len() {
        return None;
    }
    let mut best: Option<(usize, &[u8])> = None;
    for (begin, end) in MARKERS {
        let mut search_from = body_start;
        while search_from < raw_tag.len() {
            let Some(rel) = raw_tag[search_from..]
                .windows(begin.len())
                .position(|w| w == *begin)
            else {
                break;
            };
            let abs = search_from + rel;
            let at_line_start = abs == body_start || raw_tag[abs - 1] == b'\n';
            if at_line_start && best.is_none_or(|(prev, _)| abs > prev) {
                best = Some((abs, *end));
            }
            search_from = abs + 1;
        }
    }
    let (idx, end_marker) = best?;
    let sig_slice = &raw_tag[idx..];
    let end_rel = sig_slice
        .windows(end_marker.len())
        .rposition(|w| w == end_marker)?;
    let after_end = &sig_slice[end_rel + end_marker.len()..];
    if after_end.iter().any(|&b| b != b'\r' && b != b'\n') {
        return None;
    }
    let payload = raw_tag[..idx].to_vec();
    let mut pem = String::from_utf8_lossy(sig_slice).into_owned();
    if !pem.ends_with('\n') {
        pem.push('\n');
    }
    Some((pem, payload))
}

/// Resolves `rev` as an annotated tag or commit and verifies its SSH or OpenPGP signature.
pub fn verify_object_at_rev(
    bare_dir: &Path,
    rev: &str,
    store: &StateStore,
) -> Result<CommitSignature> {
    let repo = open_gix(bare_dir)?;
    let ring = VerificationKeyRing::load(store)?;
    verify_object_at_rev_with_ring(&repo, rev, Some(&ring))
}

/// Hydrates cryptographic signature verification metadata for all annotated tags using a single keyring load.
pub fn verify_tags_in_bare_repo(
    bare_dir: &Path,
    tags: &mut [TagInfo],
    store: &StateStore,
) -> Result<()> {
    if !tags.iter().any(|t| t.is_annotated) {
        return Ok(());
    }
    let repo = open_gix(bare_dir)?;
    let ring = VerificationKeyRing::load(store)?;
    for tag in tags.iter_mut().filter(|t| t.is_annotated) {
        if let Ok(sig) = verify_object_at_rev_with_ring(&repo, &tag.full_ref, Some(&ring))
            && sig.format != "unsigned"
        {
            tag.signature = Some(sig);
        }
    }
    Ok(())
}

fn verify_object_at_rev_with_ring(
    repo: &gix::Repository,
    rev: &str,
    ring: Option<&VerificationKeyRing>,
) -> Result<CommitSignature> {
    let trimmed = rev.trim();
    if trimmed.starts_with("refs/tags/")
        && let Ok(r) = repo.find_reference(trimmed)
        && let Some(id) = r.target().try_id()
        && let Ok(obj) = repo.find_object(id)
        && obj.kind == gix::object::Kind::Tag
    {
        return verify_raw_tag_bytes_with_ring(&obj.data, ring);
    }
    if trimmed.len() == 40
        && let Ok(oid) = gix::ObjectId::from_hex(trimmed.as_bytes())
        && let Ok(obj) = repo.find_object(oid)
    {
        return match obj.kind {
            gix::object::Kind::Tag => verify_raw_tag_bytes_with_ring(&obj.data, ring),
            gix::object::Kind::Commit => verify_raw_commit_bytes_with_ring(&obj.data, ring),
            _ => Err(VecoError::InvalidInput(format!(
                "object '{trimmed}' is neither a commit nor a tag"
            ))),
        };
    }
    let head_ref = format!("refs/heads/{trimmed}");
    if repo.try_find_reference(&head_ref).ok().flatten().is_none() {
        let tag_ref = format!("refs/tags/{trimmed}");
        if let Ok(r) = repo.find_reference(&tag_ref)
            && let Some(id) = r.target().try_id()
            && let Ok(obj) = repo.find_object(id)
            && obj.kind == gix::object::Kind::Tag
        {
            return verify_raw_tag_bytes_with_ring(&obj.data, ring);
        }
    }
    let oid = resolve_commit_oid(repo, Some(rev))?
        .ok_or_else(|| VecoError::NotFound(format!("commit not found: {rev}")))?;
    let obj = repo
        .find_object(oid)
        .map_err(|e| VecoError::Git(format!("commit lookup failed for '{oid}': {e}")))?;
    if obj.kind != gix::object::Kind::Commit {
        return Err(VecoError::InvalidInput(format!(
            "object '{oid}' is not a commit"
        )));
    }
    verify_raw_commit_bytes_with_ring(&obj.data, ring)
}

/// Verifies raw Git annotated tag object bytes against registered SSH and GPG keys in `StateStore`.
pub fn verify_raw_tag_bytes(raw_tag: &[u8], store: Option<&StateStore>) -> Result<CommitSignature> {
    let ring = match store {
        Some(s) => Some(VerificationKeyRing::load(s)?),
        None => None,
    };
    verify_raw_tag_bytes_with_ring(raw_tag, ring.as_ref())
}

fn verify_raw_tag_bytes_with_ring(
    raw_tag: &[u8],
    ring: Option<&VerificationKeyRing>,
) -> Result<CommitSignature> {
    let Some((pem, payload)) = extract_tag_signature_and_payload(raw_tag) else {
        return Ok(CommitSignature {
            verified: false,
            format: "unsigned".to_string(),
            signer: None,
            fingerprint: None,
            reason: "tag is not signed".to_string(),
        });
    };
    verify_signature_pem_and_payload(&pem, &payload, ring)
}

/// Verifies raw Git commit object bytes against optional registered user keys in `StateStore`.
pub fn verify_raw_commit_bytes(
    raw_commit: &[u8],
    store: Option<&StateStore>,
) -> Result<CommitSignature> {
    let ring = match store {
        Some(s) => Some(VerificationKeyRing::load(s)?),
        None => None,
    };
    verify_raw_commit_bytes_with_ring(raw_commit, ring.as_ref())
}

fn verify_raw_commit_bytes_with_ring(
    raw_commit: &[u8],
    ring: Option<&VerificationKeyRing>,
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
    verify_signature_pem_and_payload(&pem, &payload, ring)
}

fn verify_signature_pem_and_payload(
    pem: &str,
    payload: &[u8],
    ring: Option<&VerificationKeyRing>,
) -> Result<CommitSignature> {
    if pem.contains("BEGIN PGP SIGNATURE") {
        return verify_pgp_signature(pem, payload, ring);
    }

    if !pem.contains("BEGIN SSH SIGNATURE") {
        return Ok(CommitSignature {
            verified: false,
            format: "unknown".to_string(),
            signer: None,
            fingerprint: None,
            reason: "unrecognized signature format".to_string(),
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

    if let Err(e) = embedded_pk.verify("git", payload, &sig) {
        return Ok(CommitSignature {
            verified: false,
            format: "ssh".to_string(),
            signer: None,
            fingerprint: Some(fp),
            reason: format!("invalid SSH signature: {e}"),
        });
    }

    let Some(ring) = ring else {
        return Ok(CommitSignature {
            verified: true,
            format: "ssh".to_string(),
            signer: None,
            fingerprint: Some(fp),
            reason: "valid cryptographic SSH signature".to_string(),
        });
    };

    for (username, registered_pk) in &ring.ssh_keys {
        if registered_pk.key_data() == embedded_pk.key_data()
            && registered_pk.verify("git", payload, &sig).is_ok()
        {
            return Ok(CommitSignature {
                verified: true,
                format: "ssh".to_string(),
                signer: Some(username.clone()),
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

fn pgp_primary_can_sign_at(pk: &SignedPublicKey, now_secs: u64) -> bool {
    if pk.details.verify_bindings(&pk.primary_key).is_err() {
        return false;
    }
    if pk
        .details
        .revocation_signatures
        .iter()
        .any(|s| s.verify_key(&pk.primary_key).is_ok())
    {
        return false;
    }
    let self_sigs: Vec<&pgp::packet::Signature> = pk
        .details
        .direct_signatures
        .iter()
        .chain(pk.details.users.iter().flat_map(|u| u.signatures.iter()))
        .collect();
    let Some(latest) = self_sigs
        .into_iter()
        .max_by_key(|s| s.created().map(|t| t.as_secs()).unwrap_or(0))
    else {
        return false;
    };
    if let Some(exp) = latest.key_expiration_time().and_then(|d| d.as_secs()) {
        let expires_at = u64::from(pk.primary_key.created_at().as_secs()) + u64::from(exp);
        if expires_at <= now_secs {
            return false;
        }
    }
    latest.key_flags().sign()
}

fn pgp_subkey_can_sign_at(
    pk: &SignedPublicKey,
    sub: &pgp::composed::SignedPublicSubKey,
    now_secs: u64,
) -> bool {
    if sub.signatures.iter().any(|s| {
        s.typ() == Some(SignatureType::SubkeyRevocation)
            && s.verify_subkey_binding(&pk.primary_key, &sub.key).is_ok()
    }) {
        return false;
    }
    let latest_binding = sub
        .signatures
        .iter()
        .filter(|s| {
            s.typ() == Some(SignatureType::SubkeyBinding)
                && s.verify_subkey_binding(&pk.primary_key, &sub.key).is_ok()
        })
        .max_by_key(|s| s.created().map(|t| t.as_secs()).unwrap_or(0));
    let Some(binding) = latest_binding else {
        return false;
    };
    if let Some(exp) = binding.key_expiration_time().and_then(|d| d.as_secs()) {
        let expires_at = u64::from(sub.key.created_at().as_secs()) + u64::from(exp);
        if expires_at <= now_secs {
            return false;
        }
    }
    binding.key_flags().sign()
}

fn verify_pgp_signature(
    pem: &str,
    payload: &[u8],
    ring: Option<&VerificationKeyRing>,
) -> Result<CommitSignature> {
    let (detached, _) = match DetachedSignature::from_armor_single(Cursor::new(pem.as_bytes())) {
        Ok(parsed) => parsed,
        Err(e) => {
            return Ok(CommitSignature {
                verified: false,
                format: "pgp".to_string(),
                signer: None,
                fingerprint: None,
                reason: format!("malformed OpenPGP signature: {e}"),
            });
        }
    };
    let issuer_fps: Vec<String> = detached
        .signature
        .issuer_fingerprint()
        .into_iter()
        .map(|fp| hex::encode_upper(fp.as_bytes()))
        .collect();
    let issuer_kids: Vec<String> = detached
        .signature
        .issuer_key_id()
        .into_iter()
        .map(|id| hex::encode_upper(id.as_ref()))
        .collect();
    let issuer_fp = issuer_fps.first().cloned();

    let now_secs = chrono::Utc::now().timestamp().max(0) as u64;
    if let Some(sig_exp) = detached
        .signature
        .signature_expiration_time()
        .and_then(|d| d.as_secs())
        && let Some(sig_created) = detached.signature.created()
        && u64::from(sig_created.as_secs()) + u64::from(sig_exp) <= now_secs
    {
        return Ok(CommitSignature {
            verified: false,
            format: "pgp".to_string(),
            signer: None,
            fingerprint: issuer_fp,
            reason: "OpenPGP signature has expired".to_string(),
        });
    }

    let Some(ring) = ring else {
        return Ok(CommitSignature {
            verified: false,
            format: "pgp".to_string(),
            signer: None,
            fingerprint: issuer_fp,
            reason: "OpenPGP verification requires registered user GPG keys".to_string(),
        });
    };

    let mut candidate_indices: Vec<usize> = Vec::new();
    for fp in &issuer_fps {
        if let Some(idxs) = ring.pgp_by_fp.get(fp) {
            candidate_indices.extend(idxs.iter().copied());
        }
    }
    if candidate_indices.is_empty() {
        for kid in &issuer_kids {
            if let Some(idxs) = ring.pgp_by_key_id.get(kid) {
                candidate_indices.extend(idxs.iter().copied());
            }
        }
    }
    if candidate_indices.is_empty() && issuer_fps.is_empty() && issuer_kids.is_empty() {
        candidate_indices.extend(0..ring.pgp_keys.len());
    }
    candidate_indices.sort_unstable();
    candidate_indices.dedup();

    let mut invalid_key_reason: Option<String> = None;
    for idx in candidate_indices {
        let entry = &ring.pgp_keys[idx];
        let pk = &entry.pk;
        let primary_fp = hex::encode_upper(pk.primary_key.fingerprint().as_bytes());
        if detached.verify(&pk.primary_key, payload).is_ok() {
            if pgp_primary_can_sign_at(pk, now_secs) {
                return Ok(CommitSignature {
                    verified: true,
                    format: "pgp".to_string(),
                    signer: Some(entry.username.clone()),
                    fingerprint: Some(primary_fp),
                    reason: "valid OpenPGP signature".to_string(),
                });
            }
            invalid_key_reason =
                Some("OpenPGP primary key is revoked, expired, or lacks signing capability".into());
        }
        if pk.details.verify_bindings(&pk.primary_key).is_ok()
            && !pk
                .details
                .revocation_signatures
                .iter()
                .any(|s| s.verify_key(&pk.primary_key).is_ok())
        {
            for sub in &pk.public_subkeys {
                if detached.verify(&sub.key, payload).is_ok() {
                    if pgp_subkey_can_sign_at(pk, sub, now_secs) {
                        let sub_fp = hex::encode_upper(sub.key.fingerprint().as_bytes());
                        return Ok(CommitSignature {
                            verified: true,
                            format: "pgp".to_string(),
                            signer: Some(entry.username.clone()),
                            fingerprint: Some(sub_fp),
                            reason: "valid OpenPGP subkey signature".to_string(),
                        });
                    }
                    invalid_key_reason = Some(
                        "OpenPGP subkey is revoked, expired, or lacks signing capability".into(),
                    );
                }
            }
        }
    }

    Ok(CommitSignature {
        verified: false,
        format: "pgp".to_string(),
        signer: None,
        fingerprint: issuer_fp,
        reason: invalid_key_reason.unwrap_or_else(|| {
            "OpenPGP signing key is not registered or signature mismatch".to_string()
        }),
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

        // Signed annotated SSH tag verifies cleanly via `verify_object_at_rev`.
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
                    "tag",
                    "-s",
                    "v1.0.0-ssh",
                    "-m",
                    "signed ssh release tag",
                ])
                .current_dir(&wt)
                .status()
                .unwrap()
                .success()
        );
        let tag_sig = verify_object_at_rev(&wt, "v1.0.0-ssh", &store).unwrap();
        assert!(tag_sig.verified, "{tag_sig:?}");
        assert_eq!(tag_sig.format, "ssh");
        assert_eq!(tag_sig.signer.as_deref(), Some("alice"));
    }

    #[test]
    fn verifies_pure_rust_openpgp_signed_commits_and_tags() {
        use pgp::composed::{ArmorOptions, KeyType, SecretKeyParamsBuilder};
        use pgp::crypto::hash::HashAlgorithm;
        use pgp::types::{KeyVersion, Password};

        let tmp = tempdir().unwrap();
        let store = StateStore::open(tmp.path().join("state")).unwrap();
        store
            .create_user("alice", None, None, false, false)
            .unwrap();

        struct TestPgpRng(rand::rngs::ThreadRng);
        impl hmac::digest::rand_core::TryRng for TestPgpRng {
            type Error = std::convert::Infallible;
            fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
                Ok(rand::RngCore::next_u32(&mut self.0))
            }
            fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
                Ok(rand::RngCore::next_u64(&mut self.0))
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
                rand::RngCore::fill_bytes(&mut self.0, dst);
                Ok(())
            }
        }
        impl hmac::digest::rand_core::TryCryptoRng for TestPgpRng {}

        let mut rng = TestPgpRng(rand::rng());
        let key_params = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("Alice <alice@example.com>".into())
            .build()
            .unwrap();
        let secret_key = key_params.generate(&mut rng).unwrap();
        let public_key = secret_key.to_public_key();
        let armored_pub = public_key
            .to_armored_string(ArmorOptions::default())
            .unwrap();

        let commit_payload = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice <alice@example.com> 1700000000 +0000\ncommitter Alice <alice@example.com> 1700000000 +0000\n\npgp signed commit\n";
        let detached = DetachedSignature::sign_binary_data(
            &mut rng,
            &secret_key.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            &commit_payload[..],
        )
        .unwrap();
        let sig_armor = detached.to_armored_string(ArmorOptions::default()).unwrap();

        let mut raw_commit = String::from(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice <alice@example.com> 1700000000 +0000\ncommitter Alice <alice@example.com> 1700000000 +0000\ngpgsig ",
        );
        for (idx, line) in sig_armor.lines().enumerate() {
            if idx == 0 {
                raw_commit.push_str(line);
                raw_commit.push('\n');
            } else {
                raw_commit.push(' ');
                raw_commit.push_str(line);
                raw_commit.push('\n');
            }
        }
        raw_commit.push_str("\npgp signed commit\n");

        // Before registering Alice's GPG key -> unverified.
        let before = verify_raw_commit_bytes(raw_commit.as_bytes(), Some(&store)).unwrap();
        assert!(!before.verified);
        assert_eq!(before.format, "pgp");

        // Register GPG key -> commit verifies with signer = "alice" and format = "pgp"!
        let fp = hex::encode_upper(public_key.primary_key.fingerprint().as_bytes());
        store.add_user_gpg_key("alice", &fp, &armored_pub).unwrap();
        let after = verify_raw_commit_bytes(raw_commit.as_bytes(), Some(&store)).unwrap();
        assert!(after.verified, "{after:?}");
        assert_eq!(after.format, "pgp");
        assert_eq!(after.signer.as_deref(), Some("alice"));

        // Verify a PGP-signed annotated tag object too!
        let tag_payload = b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v2.0.0\ntagger Alice <alice@example.com> 1700000000 +0000\n\nrelease v2.0.0\n";
        let tag_sig = DetachedSignature::sign_binary_data(
            &mut rng,
            &secret_key.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            &tag_payload[..],
        )
        .unwrap();
        let mut raw_tag = tag_payload.to_vec();
        raw_tag.extend_from_slice(
            tag_sig
                .to_armored_string(ArmorOptions::default())
                .unwrap()
                .as_bytes(),
        );
        let tag_res = verify_raw_tag_bytes(&raw_tag, Some(&store)).unwrap();
        assert!(tag_res.verified, "{tag_res:?}");
        assert_eq!(tag_res.format, "pgp");
        assert_eq!(tag_res.signer.as_deref(), Some("alice"));

        // Trailing unsigned text appended after the signature block must fail verification.
        let mut tampered_tag = raw_tag.clone();
        tampered_tag.extend_from_slice(b"injected unsigned trailer\n");
        let tampered_res = verify_raw_tag_bytes(&tampered_tag, Some(&store)).unwrap();
        assert!(!tampered_res.verified);

        // Another user cannot steal Alice's GPG key fingerprint (global uniqueness).
        store
            .create_user("aardvark", None, None, false, false)
            .unwrap();
        let dup_err = store
            .add_user_gpg_key("aardvark", "FAKEID", &armored_pub)
            .unwrap_err();
        assert_eq!(dup_err.http_status(), 409);

        // An OpenPGP key without signing capability must be rejected.
        let nosign_params = SecretKeyParamsBuilder::default()
            .version(KeyVersion::V4)
            .key_type(KeyType::Ed25519Legacy)
            .can_certify(true)
            .can_sign(false)
            .primary_user_id("Bob <bob@example.com>".into())
            .build()
            .unwrap();
        let nosign_sk = nosign_params.generate(&mut rng).unwrap();
        let nosign_pk = nosign_sk.to_public_key();
        let nosign_armored = nosign_pk
            .to_armored_string(ArmorOptions::default())
            .unwrap();
        let nosign_fp = hex::encode_upper(nosign_pk.primary_key.fingerprint().as_bytes());
        store.create_user("bob", None, None, false, false).unwrap();
        store
            .add_user_gpg_key("bob", &nosign_fp, &nosign_armored)
            .unwrap();
        let nosign_sig = DetachedSignature::sign_binary_data(
            &mut rng,
            &nosign_sk.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            &tag_payload[..],
        )
        .unwrap();
        let mut nosign_tag = tag_payload.to_vec();
        nosign_tag.extend_from_slice(
            nosign_sig
                .to_armored_string(ArmorOptions::default())
                .unwrap()
                .as_bytes(),
        );
        let nosign_res = verify_raw_tag_bytes(&nosign_tag, Some(&store)).unwrap();
        assert!(!nosign_res.verified);
    }
}
