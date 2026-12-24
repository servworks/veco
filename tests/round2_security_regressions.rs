//! Regression tests for Round 2 production hardening (C-1..C-3, H-1..H-9, M-1..M-7, L-1..L-4).

use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use chrono::{Duration, Utc};
use serde_json::{Value, json};
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use tempfile::tempdir;

use veco::acl::{AuditFilter, AuditLog};
use veco::auth::jwt::{JwtAlg, JwtClaims, JwtTokenEntry, ServworksClaims};
use veco::auth::{AuthService, JwtEngine, Principal, VecoRepoPerm};
use veco::config::{CiConfig, ProxyAuthConfig, TokenAuthConfig, VecoConfig};
use veco::events::EventBus;
use veco::git::archive::{ArchiveFormat, build_archive_bytes_with_limits};
use veco::git::init_bare_git_dir;
use veco::git::search::{SearchOptions, search_repos};
use veco::git::write::{CommitAuthor, FileWriteRequest, create_branch, write_file_in_bare_repo};
use veco::hooks::pre_receive::parse_principal_env;
use veco::hooks::validate_git_protocol;
use veco::http::{AppState, serve_tcp};
use veco::path::RepoPath;
use veco::radicle::{CobStore, NewPatchRequest, RadicleEngine};
use veco::ssh::commands::execute_ssh_command;
use veco::ssh::format_authorized_keys;
use veco::store::{OrgVisibility, StateStore, TokenScope};

fn make_ed25519_keypair(seed_byte: u8) -> (PrivateKey, String) {
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&[seed_byte; 32]);
    let sk = PrivateKey::from(kp);
    let pk = sk.public_key().to_openssh().unwrap();
    (sk, pk)
}

fn setup_jwt_cfg(tmp: &std::path::Path) -> (VecoConfig, StateStore, AppState) {
    let repos_dir = tmp.join("repos");
    let state_dir = tmp.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let hs512_path = tmp.join("hs512.key");
    let (_, hs512_b64) = veco::auth::jwt::keygen_hs512();
    fs::write(&hs512_path, hs512_b64).unwrap();

    let proxy_secret_path = tmp.join("proxy.secret");
    fs::write(&proxy_secret_path, "secret123\n").unwrap();

    let mut cfg = VecoConfig::for_dirs(&repos_dir, &state_dir);
    cfg.auth.token = Some(TokenAuthConfig {
        hs512_secret_file: Some(hs512_path),
        mldsa65_secret_file: None,
        mldsa65_pubkey_file: None,
        hs256_secret_file: None,
        issuer: Some("https://auth.test/".into()),
        audience: Some("veco".into()),
        require_registered_jti: false,
        ..TokenAuthConfig::default()
    });
    cfg.auth.proxy = Some(ProxyAuthConfig {
        trusted_proxies: vec!["127.0.0.1".into(), "10.0.0.0/8".into()],
        trusted_unix_socket: false,
        proxy_secret_file: Some(proxy_secret_path),
        header: "X-Forwarded-Preferred-Username".into(),
        groups_header: "X-Forwarded-Groups".into(),
        admin_group: "servworks_admins".into(),
    });
    let store = StateStore::open(&state_dir).unwrap();
    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    (cfg, store, state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_c2_c3_pat_admin_cap_jwt_demotion_scopes_and_sub_validation() {
    let tmp = tempdir().unwrap();
    let (_cfg, store, state) = setup_jwt_cfg(tmp.path());

    // Create an external admin user and an organization named `acme`.
    store
        .create_user("extadmin", None, None, true, true)
        .unwrap();
    store
        .create_org("acme", None, None, OrgVisibility::Private, Some("extadmin"))
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("acme/secret").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::new();

    // C-1: Demoted unscoped JWT syncs external user `is_admin` from true -> false and caps created PAT.
    let (demoted_jwt, demoted_entry) = state
        .jwt
        .mint_and_record("extadmin", "demoted", None, 120, false, None, None, None)
        .unwrap();

    let pat_resp = http
        .post(format!("{base}/api/v1/veco/tokens"))
        .bearer_auth(&demoted_jwt)
        .json(&json!({ "name": "escalate", "scopes": ["admin"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(pat_resp.status(), 201);
    let pat_body: Value = pat_resp.json().await.unwrap();
    let new_pat = pat_body["token"].as_str().unwrap().to_string();

    // Stored external user must have been demoted to is_admin = false.
    assert!(!store.get_user("extadmin").unwrap().unwrap().is_admin);

    // PAT expiration must be capped by the calling JWT's expiration.
    let pat_exp_str = pat_body["record"]["expires_at"].as_str().unwrap();
    let pat_exp = chrono::DateTime::parse_from_rfc3339(pat_exp_str)
        .unwrap()
        .timestamp();
    assert!(pat_exp <= demoted_entry.expires_at);

    // Even if user is re-promoted later, the PAT's admin_cap=Some(false) blocks admin elevation.
    store
        .update_user("extadmin", |u| {
            u.is_admin = true;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/stats"))
            .bearer_auth(&new_pat)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let compat_user: Value = http
        .get(format!("{base}/api/v1/user"))
        .bearer_auth(&new_pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(compat_user["is_admin"], false);

    // C-1/H-1: Short-lived PAT cannot mint a PAT that outlives it.
    let pat2_resp: Value = http
        .post(format!("{base}/api/v1/veco/tokens"))
        .bearer_auth(&new_pat)
        .json(&json!({ "name": "child", "scopes": ["read"] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pat2_exp =
        chrono::DateTime::parse_from_rfc3339(pat2_resp["record"]["expires_at"].as_str().unwrap())
            .unwrap()
            .timestamp();
    assert!(pat2_exp <= pat_exp);

    // C-2: TokenScope::RepoWrite & TokenScope::Write exclude privileged and destructive actions.
    for denied in [
        "repo:admin",
        "repo:purge",
        "repo:trash",
        "repo:mv",
        "repo:archive",
        "ref:force-push",
        "ref:delete",
        "tag:delete",
        "folder:delete",
        "folder:move",
        "webhook:admin",
        "mirror:admin",
        "radicle:admin",
    ] {
        assert!(
            !TokenScope::RepoWrite.allows_action(denied),
            "RepoWrite must deny {denied}"
        );
    }
    for allowed in [
        "repo:read",
        "repo:write",
        "repo:create",
        "folder:read",
        "folder:create",
        "ref:push",
        "tag:create",
        "release:read",
        "release:write",
        "wiki:write",
        "issue:read",
        "issue:write",
        "patch:read",
        "patch:write",
        "patch:review",
        "patch:merge",
        "ci:read",
        "ci:trigger",
        "ci:write",
    ] {
        assert!(
            TokenScope::RepoWrite.allows_action(allowed),
            "RepoWrite must allow {allowed}"
        );
    }
    for denied in [
        "repo:admin",
        "webhook:admin",
        "mirror:admin",
        "radicle:admin",
        "org:admin",
        "repo:purge",
        "repo:trash",
        "repo:mv",
        "repo:archive",
        "org:create",
        "acl:check",
        "system:gc",
        "user:create",
    ] {
        assert!(
            !TokenScope::Write.allows_action(denied),
            "Write must deny {denied}"
        );
    }

    // C-3: Invalid JWT `sub` values are rejected with 401.
    let now = Utc::now().timestamp() as u64;
    let long_sub = "a".repeat(257);
    for bad_sub in ["../evil", "alice bob", "alice\nbob", "repo.git", &long_sub] {
        let claims = JwtClaims {
            sub: bad_sub.to_string(),
            iss: Some("https://auth.test/".into()),
            aud: Some(veco::auth::jwt::Audience::One("veco".into())),
            iat: now,
            nbf: now,
            exp: now + 300,
            jti: String::new(),
            servworks: ServworksClaims::default(),
        };
        let signed = state.jwt.sign(&claims, JwtAlg::Hs512).unwrap();
        assert!(
            state.jwt.verify(&signed).is_err(),
            "JWT verify must reject sub={bad_sub:?}"
        );
        assert_eq!(
            http.get(format!("{base}/api/v1/auth/whoami"))
                .bearer_auth(&signed)
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
    }

    // C-3: JWT `sub` matching an existing organization (`acme`) is rejected with 401.
    let (org_jwt, _) = state
        .jwt
        .mint_and_record("acme", "org-takeover", None, 300, false, None, None, None)
        .unwrap();
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/repo/acme/secret/-/info"))
            .bearer_auth(&org_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_short_lived_jwt_ssh_key_expiry_cap_and_enforcement() {
    let tmp = tempdir().unwrap();
    let (_cfg, store, state) = setup_jwt_cfg(tmp.path());
    store
        .create_user("alice", None, None, false, false)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::new();

    // Short-lived JWT (60s) registers an SSH key via /api/v1/auth/ssh-keys.
    let (short_jwt, short_entry) = state
        .jwt
        .mint_and_record("alice", "short", None, 60, false, None, None, None)
        .unwrap();
    let (sk, pk) = make_ed25519_keypair(31);
    let add_resp = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&short_jwt)
        .json(&json!({ "name": "ephemeral", "public_key": pk }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_resp.status(), 201);

    // Verify stored SSH key carries expires_at <= short_entry.expires_at.
    let stored_key = store
        .list_ssh_keys()
        .unwrap()
        .into_iter()
        .find(|k| k.title == "ephemeral")
        .unwrap();
    assert!(stored_key.expires_at.unwrap().timestamp() <= short_entry.expires_at);

    // Minting a --ssh JWT via ssh/challenge + ssh/verify MUST cap exp <= key.expires_at (not 30d).
    let chal: Value = http
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({ "username": "alice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sig = sk
        .sign(
            chal["namespace"].as_str().unwrap(),
            HashAlg::Sha512,
            chal["challenge"].as_str().unwrap().as_bytes(),
        )
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();
    let verified: Value = http
        .post(format!("{base}/api/v1/auth/ssh/verify"))
        .json(&json!({
            "challenge_id": chal["challenge_id"],
            "public_key": pk,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ssh_jwt_exp = verified["expires_at"].as_i64().unwrap();
    assert!(
        ssh_jwt_exp <= short_entry.expires_at,
        "ssh JWT exp {ssh_jwt_exp} must not exceed caller exp {}",
        short_entry.expires_at
    );

    // An expired SSH key is rejected by authenticate_ssh_fingerprint, ssh_verify, and format_authorized_keys.
    let (exp_sk, exp_pk) = make_ed25519_keypair(32);
    let exp_rec = state
        .auth
        .add_user_ssh_key_with_cap(
            "alice",
            "expired",
            &exp_pk,
            None,
            Some(false),
            Some(Utc::now() - Duration::seconds(10)),
        )
        .unwrap();
    assert!(
        state
            .auth
            .authenticate_ssh_fingerprint(&exp_rec.fingerprint)
            .is_err()
    );
    let authz_keys = format_authorized_keys(&store, "/usr/bin/veco").unwrap();
    assert!(!authz_keys.contains(&exp_rec.id.to_string()));

    let chal2: Value = http
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({ "username": "alice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sig2 = exp_sk
        .sign(
            chal2["namespace"].as_str().unwrap(),
            HashAlg::Sha512,
            chal2["challenge"].as_str().unwrap().as_bytes(),
        )
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();
    assert_eq!(
        http.post(format!("{base}/api/v1/auth/ssh/verify"))
            .json(&json!({
                "challenge_id": chal2["challenge_id"],
                "public_key": exp_pk,
                "signature": sig2,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_h7_h8_patch_delete_branch_repo_sanitization_and_acl_oracle() {
    let tmp = tempdir().unwrap();
    let (cfg, store, state) = setup_jwt_cfg(tmp.path());
    store
        .create_user("alice", None, None, false, false)
        .unwrap();
    store.create_user("bob", None, None, false, false).unwrap();

    let rp = RepoPath::parse("alice/demo").unwrap();
    let rec = state
        .repos
        .create_repo(&rp, Some(false), None, Some("main"))
        .unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);
    let author = CommitAuthor {
        name: "alice".into(),
        email: "alice@localhost".into(),
    };
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"hello\n".to_vec(),
            message: "init".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    create_branch(&bare, "feat", "main").unwrap();
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat".into(),
            file_path: "feat.txt".into(),
            content: b"feat\n".to_vec(),
            message: "feat".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    // Attach webhook and mirror metadata to alice/demo to test H-7 sanitization.
    store
        .update_repo(rec.uuid, |r| {
            r.webhooks.push(veco::store::WebhookConfig {
                id: uuid::Uuid::new_v4(),
                url: "https://hooks.internal.example/secret".into(),
                events: vec!["push".into()],
                active: true,
                content_type: "application/json".into(),
                created_at: Utc::now(),
            });
            r.mirrors.push(veco::store::MirrorLink {
                id: uuid::Uuid::new_v4(),
                name: "gh".into(),
                remote_url: "https://github.com/example/private.git".into(),
                direction: veco::store::MirrorDirection::Push,
                enabled: true,
                state: veco::store::MirrorSyncState::Idle,
                last_synced_refs: BTreeMap::new(),
                last_sync_at: None,
                last_error: None,
            });
            Ok(())
        })
        .unwrap();

    // Archived private repo for H-8 oracle redaction check.
    let priv_rp = RepoPath::parse("alice/archived-priv").unwrap();
    state
        .repos
        .create_repo(&priv_rp, Some(true), None, Some("main"))
        .unwrap();
    state.repos.set_archived(&priv_rp, true).unwrap();

    let patch_feat = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "add feat".into(),
            description: String::new(),
            base_branch: "main".into(),
            head_branch: "feat".into(),
            labels: Vec::new(),
            draft: false,
            author: author.clone(),
        },
    )
    .unwrap();
    let patch_default = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "delete main attempt".into(),
            description: String::new(),
            base_branch: "feat".into(),
            head_branch: "main".into(),
            labels: Vec::new(),
            draft: false,
            author: author.clone(),
        },
    )
    .unwrap();

    let (alice_rw_pat, _) = state
        .auth
        .create_token("alice", "rw", vec![TokenScope::RepoWrite], None)
        .unwrap();
    let (alice_adm_pat, _) = state
        .auth
        .create_token("alice", "adm", vec![TokenScope::Admin], None)
        .unwrap();
    let (bob_ro_pat, _) = state
        .auth
        .create_token("bob", "ro", vec![TokenScope::RepoRead], None)
        .unwrap();
    let (bob_rw_pat, _) = state
        .auth
        .create_token("bob", "rw", vec![TokenScope::RepoWrite], None)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::new();

    // H-2: RepoWrite token lacks `ref:delete`, so merge with `delete_branch: true` must fail with 403.
    let merge_denied = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/demo/-/patches/merge"
        ))
        .bearer_auth(&alice_rw_pat)
        .json(&json!({ "id": patch_feat.id, "delete_branch": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(merge_denied.status(), 403);

    // H-2: Attempting to delete default branch via `delete_branch: true` must be refused even with Admin PAT.
    let del_default = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/demo/-/patches/merge"
        ))
        .bearer_auth(&alice_adm_pat)
        .json(&json!({ "id": patch_default.id, "delete_branch": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_default.status(), 403);

    // H-7: Read-only token cannot star or watch.
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/demo/-/star"))
            .bearer_auth(&bob_ro_pat)
            .json(&json!({ "starred": true }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/demo/-/watch"))
            .bearer_auth(&bob_ro_pat)
            .json(&json!({ "watching": true }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // H-7: Writable non-admin bob starring/watching receives sanitized webhooks/mirrors (empty).
    let star_val: Value = http
        .post(format!("{base}/api/v1/veco/repo/alice/demo/-/star"))
        .bearer_auth(&bob_rw_pat)
        .json(&json!({ "starred": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(star_val["webhooks"].as_array().unwrap().is_empty());
    assert!(star_val["mirrors"].as_array().unwrap().is_empty());

    let watch_val: Value = http
        .post(format!("{base}/api/v1/veco/repo/alice/demo/-/watch"))
        .bearer_auth(&bob_rw_pat)
        .json(&json!({ "watching": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(watch_val["webhooks"].as_array().unwrap().is_empty());
    assert!(watch_val["mirrors"].as_array().unwrap().is_empty());

    // H-8: acl_check for scoped non-admin evaluates using caller's scoped principal.
    let (alice_ro_pat, _) = state
        .auth
        .create_token("alice", "ro", vec![TokenScope::RepoRead], None)
        .unwrap();
    let scoped_check: Value = http
        .post(format!("{base}/api/v1/veco/acl/check"))
        .bearer_auth(&alice_ro_pat)
        .json(&json!({
            "principal": "user:alice",
            "action": "repo:write",
            "path": "alice/demo",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scoped_check["allowed"], false);
    assert_eq!(scoped_check["reason"], "token_scope_denied");

    // H-8: Non-admin querying unreadable archived private repo gets redacted trace and default_deny (not archived_lock).
    let oracle_check: Value = http
        .post(format!("{base}/api/v1/veco/acl/check"))
        .bearer_auth(&bob_rw_pat)
        .json(&json!({
            "principal": "user:bob",
            "action": "repo:write",
            "path": "alice/archived-priv",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(oracle_check["allowed"], false);
    assert_eq!(oracle_check["reason"], "default_deny");
    assert!(oracle_check["trace"].as_array().unwrap().is_empty());

    // H-8 + L-2: SSH `perm explain` redacts trace & normalizes ArchivedLock; `whoami` prints effective admin.
    let bob_principal = Principal::User {
        username: "bob".into(),
        is_admin: false,
        token_scopes: None,
        repo_grants: None,
    };
    let explain = execute_ssh_command(
        "perm explain repo:write alice/archived-priv",
        &bob_principal,
        &cfg,
        &store,
        &EventBus::default(),
    )
    .unwrap();
    assert!(explain.contains("DefaultDeny"));
    assert!(!explain.contains("ArchivedLock"));
    assert!(!explain.contains("invariant:archived-lock"));
    assert_eq!(explain.lines().count(), 1);

    let mut grants = BTreeMap::new();
    grants.insert(
        "alice/demo".into(),
        VecoRepoPerm {
            read: true,
            write: false,
            admin: false,
        },
    );
    let capped_admin = Principal::User {
        username: "alice".into(),
        is_admin: true,
        token_scopes: None,
        repo_grants: Some(grants),
    };
    let whoami_out =
        execute_ssh_command("whoami", &capped_admin, &cfg, &store, &EventBus::default()).unwrap();
    assert!(whoami_out.contains("admin:     false"));

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_h4_h5_h9_m1_m2_m3_http_hardening_and_limits() {
    let tmp = tempdir().unwrap();
    let (mut cfg, store, _) = setup_jwt_cfg(tmp.path());
    cfg.server.rate_limit_rpm = 100;
    cfg.server.auth_max_failures_per_min = 3;
    cfg.ci.bank_url = Some("https://bank.example.com".into());
    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();

    store.create_user("admin", None, None, true, false).unwrap();
    store
        .create_user("alice", None, None, false, false)
        .unwrap();

    // Repos literally named `alice/tags` and `alice/issues` (M-1).
    let demo_rp = RepoPath::parse("alice/demo").unwrap();
    state
        .repos
        .create_repo(&demo_rp, Some(false), None, Some("main"))
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("alice/tags").unwrap(),
            Some(false),
            None,
            Some("main"),
        )
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("alice/issues").unwrap(),
            Some(false),
            None,
            Some("main"),
        )
        .unwrap();
    write_file_in_bare_repo(
        &demo_rp.bare_disk_path(&cfg.repos_dir),
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "hello.txt".into(),
            content: b"archive content 1234567890\n".to_vec(),
            message: "seed".into(),
            author: CommitAuthor {
                name: "alice".into(),
                email: "alice@localhost".into(),
            },
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let (admin_tok, _) = state
        .auth
        .create_token("admin", "adm", vec![TokenScope::Admin], None)
        .unwrap();
    let (alice_ro_tok, _) = state
        .auth
        .create_token("alice", "ro", vec![TokenScope::RepoRead], None)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // H-9: Cross-site state-changing request via Proxy auth or Cookie rejected with 403.
    let csrf_proxy = http
        .post(format!("{base}/api/v1/veco/repos"))
        .header("X-Forwarded-Preferred-Username", "admin")
        .header("X-Forwarded-Groups", "servworks_admins")
        .header("X-Proxy-Secret", "secret123")
        .header("Sec-Fetch-Site", "cross-site")
        .json(&json!({ "path": "admin/csrf-repo" }))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_proxy.status(), 403);

    let csrf_cookie = http
        .post(format!("{base}/api/v1/veco/repos"))
        .header("Cookie", "session=abc")
        .header("Sec-Fetch-Site", "cross-site")
        .json(&json!({ "path": "admin/csrf-cookie" }))
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_cookie.status(), 403);

    // H-4: Cross-site GET push-to-create via Proxy auth rejected with 403 and does not create repo.
    let csrf_ptc = http
        .get(format!(
            "{base}/admin/cross-site-ptc.git/info/refs?service=git-receive-pack"
        ))
        .header("X-Forwarded-Preferred-Username", "admin")
        .header("X-Forwarded-Groups", "servworks_admins")
        .header("X-Proxy-Secret", "secret123")
        .header("Sec-Fetch-Site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(csrf_ptc.status(), 403);
    assert!(
        store
            .get_repo_by_path(&RepoPath::parse("admin/cross-site-ptc").unwrap())
            .unwrap()
            .is_none()
    );

    // H-4: git-upload-pack rejects Content-Length > 32 MiB even when max_upload_bytes is 2 GiB.
    let oversized_upload_pack = http
        .post(format!("{base}/alice/demo.git/git-upload-pack"))
        .header("Content-Length", (33 * 1024 * 1024_u64).to_string())
        .header("Connection", "close")
        .body(Vec::<u8>::new())
        .send()
        .await
        .unwrap();
    assert_eq!(oversized_upload_pack.status(), 413);

    // H-5: Archive endpoint returns Content-Disposition attachment header; size & entry limits enforced.
    let arch_resp = http
        .get(format!(
            "{base}/api/v1/veco/repo/alice/demo/-/archive?format=tar.gz"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(arch_resp.status(), 200);
    let cd = arch_resp
        .headers()
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cd.starts_with("attachment; filename=\"demo-"));
    assert!(
        build_archive_bytes_with_limits(
            &demo_rp.bare_disk_path(&cfg.repos_dir),
            Some("main"),
            "demo",
            ArchiveFormat::TarGz,
            5,
            100,
        )
        .is_err()
    );
    assert!(
        build_archive_bytes_with_limits(
            &demo_rp.bare_disk_path(&cfg.repos_dir),
            Some("main"),
            "demo",
            ArchiveFormat::TarGz,
            1024 * 1024,
            0,
        )
        .is_err()
    );

    // M-1: Repos named `alice/tags` and `alice/issues` are retrievable via compat API,
    //      overflowing page does not panic, and compat check_acl writes audit entries.
    let tags_repo: Value = http
        .get(format!("{base}/api/v1/repos/alice/tags"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tags_repo["full_name"], "alice/tags");
    let issues_repo: Value = http
        .get(format!("{base}/api/v1/repos/alice/issues"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(issues_repo["full_name"], "alice/issues");

    let big_page = http
        .get(format!(
            "{base}/api/v1/repos/search?page={}&limit=50",
            usize::MAX
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(big_page.status(), 200);

    let audit_entries = AuditLog::new(&cfg.state_dir)
        .query(&AuditFilter {
            path: Some("alice/tags".into()),
            ..AuditFilter::default()
        })
        .unwrap();
    assert!(!audit_entries.is_empty());

    // M-2: /metrics rejects non-loopback XFF without admin auth (401/403), allows admin & loopback.
    assert_eq!(
        http.get(format!("{base}/metrics"))
            .header("X-Forwarded-For", "203.0.113.10")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base}/metrics"))
            .header("X-Forwarded-For", "203.0.113.10")
            .bearer_auth(&alice_ro_tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.get(format!("{base}/metrics"))
            .header("X-Forwarded-For", "203.0.113.10")
            .bearer_auth(&admin_tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // H-3: Right-to-left XFF parsing ignores spoofed leftmost IP and blocks brute-force on cli-exchange.
    for i in 0..3 {
        let r = http
            .post(format!("{base}/api/v1/auth/cli-exchange"))
            .header(
                "X-Forwarded-For",
                format!("1.2.3.{i}, 198.51.100.77, 10.0.0.2"),
            )
            .json(&json!({ "code": "bad", "state": "0123456789abcdef" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }
    // 4th attempt from same rightmost untrusted IP (even with new spoofed left IP) -> 429!
    let blocked = http
        .post(format!("{base}/api/v1/auth/cli-exchange"))
        .header("X-Forwarded-For", "9.9.9.9, 198.51.100.77, 10.0.0.3")
        .json(&json!({ "code": "bad", "state": "0123456789abcdef" }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 429);

    // M-3: Per-IP SSH challenge cap (16 active -> 17th returns 429).
    for _ in 0..16 {
        let r = http
            .post(format!("{base}/api/v1/auth/ssh/challenge"))
            .header("X-Forwarded-For", "198.51.100.88")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let chal_17 = http
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .header("X-Forwarded-For", "198.51.100.88")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(chal_17.status(), 429);

    // L-1: list_ssh_keys returns accurate "list" error message and list_user_keys blocks scoped tokens.
    let list_auth_err = http
        .get(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_ro_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(list_auth_err.status(), 403);
    let list_auth_body: Value = list_auth_err.json().await.unwrap();
    assert_eq!(list_auth_body["error"], "forbidden");
    assert!(
        list_auth_body["message"].as_str().unwrap().contains("list"),
        "expected 'list' error message, got: {list_auth_body}"
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/users/alice/keys"))
            .bearer_auth(&alice_ro_tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // L-3: LFS redirect uses stored canonical path (even if request path differed in case).
    let lfs_resp = http
        .post(format!("{base}/ALICE/DEMO.git/info/lfs/objects/batch"))
        .json(&json!({ "operation": "download", "objects": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(lfs_resp.status(), 307);
    assert_eq!(
        lfs_resp.headers()["location"].to_str().unwrap(),
        "https://bank.example.com/lfs/lfs/alice/demo/objects/batch"
    );

    srv.abort();
}

#[test]
fn m2_m4_m5_m6_m7_l3_l4_unit_regressions() {
    let tmp = tempdir().unwrap();

    // M-2: Search rejects > 512 byte query and overly large regexes.
    let long_query = "x".repeat(513);
    assert!(
        search_repos(
            &[],
            &SearchOptions {
                query: long_query,
                is_regex: false,
                search_commits: false,
                rev: None,
                limit: 10,
            }
        )
        .is_err()
    );
    assert!(
        search_repos(
            &[],
            &SearchOptions {
                query: "a{10000}".into(),
                is_regex: true,
                search_commits: false,
                rev: None,
                limit: 10,
            }
        )
        .is_err()
    );

    // M-4: SSH key validation strips comments, rejects >4KiB, rejects <2048-bit RSA, caps at 50 keys/user.
    let store = StateStore::open(tmp.path().join("state")).unwrap();
    store.create_user("bob", None, None, false, false).unwrap();
    let auth = AuthService::new(store.clone());

    let (_, ed_pk) = make_ed25519_keypair(1);
    let with_comment = format!("{ed_pk} evil-comment@host");
    let (norm, _) = veco::auth::parse_ssh_public_key(&with_comment).unwrap();
    assert!(!norm.contains("evil-comment"));
    assert!(veco::auth::parse_ssh_public_key(&"a".repeat(4097)).is_err());

    // Weak 1024-bit RSA key generated via ssh-keygen must be rejected.
    let rsa_path = tmp.path().join("id_rsa_1024");
    assert!(
        Command::new("ssh-keygen")
            .args([
                "-t",
                "rsa",
                "-b",
                "1024",
                "-N",
                "",
                "-f",
                rsa_path.to_str().unwrap(),
                "-q",
            ])
            .status()
            .unwrap()
            .success()
    );
    let rsa_pub = fs::read_to_string(rsa_path.with_extension("pub")).unwrap();
    assert!(veco::auth::parse_ssh_public_key(&rsa_pub).is_err());

    // 50 keys succeed, 51st fails.
    for i in 0..50u8 {
        let (_, pk) = make_ed25519_keypair(100 + i);
        auth.add_user_ssh_key("bob", &format!("k{i}"), &pk).unwrap();
    }
    let (_, pk51) = make_ed25519_keypair(250);
    assert!(auth.add_user_ssh_key("bob", "k50", &pk51).is_err());

    // M-5: JwtTokenLedger prunes expired non-tombstone entries on write while preserving tombstones.
    let hs512_path = tmp.path().join("hs512_m5.key");
    let (_, hs512_b64) = veco::auth::jwt::keygen_hs512();
    fs::write(&hs512_path, hs512_b64).unwrap();
    let jwt_eng = JwtEngine::from_config(
        Some(&TokenAuthConfig {
            hs512_secret_file: Some(hs512_path),
            ..TokenAuthConfig::default()
        }),
        &tmp.path().join("state"),
    )
    .unwrap();
    jwt_eng.ledger().revoke("external-tombstone-jti").unwrap();
    jwt_eng
        .ledger()
        .record(JwtTokenEntry {
            jti: "expired-jti".into(),
            name: "old".into(),
            subject: "bob".into(),
            alg: "HS512".into(),
            expires_at: Utc::now().timestamp() - 60,
            revoked: false,
            created_at: Utc::now(),
            admin: false,
            scopes: Vec::new(),
            repos: std::collections::BTreeMap::new(),
            audiences: Vec::new(),
            parent_jti: None,
        })
        .unwrap();
    jwt_eng
        .ledger()
        .record(JwtTokenEntry {
            jti: "live-jti".into(),
            name: "live".into(),
            subject: "bob".into(),
            alg: "HS512".into(),
            expires_at: Utc::now().timestamp() + 3600,
            revoked: false,
            created_at: Utc::now(),
            admin: false,
            scopes: Vec::new(),
            repos: std::collections::BTreeMap::new(),
            audiences: Vec::new(),
            parent_jti: None,
        })
        .unwrap();
    let ledger_entries = jwt_eng.ledger().list().unwrap();
    assert!(
        ledger_entries
            .iter()
            .any(|e| e.jti == "external-tombstone-jti")
    );
    assert!(ledger_entries.iter().any(|e| e.jti == "live-jti"));
    assert!(!ledger_entries.iter().any(|e| e.jti == "expired-jti"));

    // M-6: Invalid default_branch rejected in init_bare_git_dir; invalid VECO_JWT_REPOS fails closed.
    assert!(init_bare_git_dir(&tmp.path().join("bad.git"), "../evil").is_err());
    assert!(init_bare_git_dir(&tmp.path().join("bad2.git"), "-flag").is_err());

    // SAFETY: unit test runs isolated env check and cleans up immediately.
    unsafe {
        std::env::set_var("VECO_JWT_REPOS", "{not-valid-json");
    }
    let parsed_res = parse_principal_env("user:bob", &store);
    // SAFETY: clean up env var.
    unsafe {
        std::env::remove_var("VECO_JWT_REPOS");
    }
    assert!(parsed_res.is_err());

    // M-7: RadicleEngine does not write to rad_home when disabled.
    let mut rad_cfg = VecoConfig::for_dirs(tmp.path().join("repos_m7"), tmp.path().join("state"));
    rad_cfg.radicle.enabled = false;
    rad_cfg.radicle.rad_home = tmp.path().join("disabled_rad_home");
    let rad = RadicleEngine::new(rad_cfg.clone(), store.clone());
    let status = rad.status(None).unwrap();
    assert!(!status.enabled);
    assert!(!status.node_online);
    assert!(rad.nid().is_err());
    assert!(!rad_cfg.radicle.rad_home.exists());

    // L-3: CiConfig validates bank_url and cast_url.
    let bad_ci = CiConfig {
        bank_url: Some("javascript:alert(1)".into()),
        ..CiConfig::default()
    };
    assert!(bad_ci.validate().is_err());
    let bad_ci2 = CiConfig {
        cast_url: Some("https://user:pass@cast.example.com".into()),
        ..CiConfig::default()
    };
    assert!(bad_ci2.validate().is_err());
    let ok_ci = CiConfig {
        bank_url: Some("https://bank.example.com".into()),
        cast_url: Some("https://cast.example.com".into()),
        bank_lfs_cache: Some("lfs".into()),
        ..CiConfig::default()
    };
    assert!(ok_ci.validate().is_ok());

    // L-4: GIT_PROTOCOL validation.
    assert_eq!(validate_git_protocol("version=0"), Some("version=0"));
    assert_eq!(validate_git_protocol("version=1"), Some("version=1"));
    assert_eq!(validate_git_protocol("version=2"), Some("version=2"));
    assert_eq!(validate_git_protocol("version=3"), None);
    assert_eq!(validate_git_protocol("version=2:evil=1"), None);
    assert_eq!(validate_git_protocol(&"a".repeat(65)), None);
}
