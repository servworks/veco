//! Regression tests for Round 3 security and CLI audit fixes.

use std::collections::BTreeMap;
use std::fs;

use chrono::Utc;
use clap::Parser;
use serde_json::{Value, json};
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use tempfile::tempdir;

use veco::auth::VecoRepoPerm;
use veco::auth::jwt::{JwtTokenEntry, VecoJwtClaims};
use veco::cli::{Cli, Command, RepoAction, RepoCmd, git};
use veco::config::{TokenAuthConfig, VecoConfig};
use veco::error::VecoError;
use veco::events::EventBus;
use veco::http::schema::build_openapi_schema;
use veco::http::{AppState, serve_tcp};
use veco::mirror::validate_remote_url;
use veco::path::RepoPath;
use veco::store::{OrgVisibility, StateStore, TokenScope};

fn make_ed25519_keypair(seed: u8) -> (PrivateKey, String) {
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]);
    let sk = PrivateKey::from(kp);
    let pk = sk.public_key().to_openssh().unwrap();
    (sk, pk)
}

fn setup_server(tmp: &std::path::Path) -> (VecoConfig, StateStore, AppState) {
    let repos_dir = tmp.join("repos");
    let state_dir = tmp.join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let hs512_path = tmp.join("hs512.key");
    let (_, hs512_b64) = veco::auth::jwt::keygen_hs512();
    fs::write(&hs512_path, hs512_b64).unwrap();

    let mut cfg = VecoConfig::for_dirs(&repos_dir, &state_dir);
    cfg.auth.token = Some(TokenAuthConfig {
        hs512_secret_file: Some(hs512_path),
        issuer: Some("https://auth.test/".into()),
        audience: Some("veco".into()),
        ..TokenAuthConfig::default()
    });
    let store = StateStore::open(&state_dir).unwrap();
    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    (cfg, store, state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c1_non_admin_ssh_key_escalation_rejected() {
    let tmp = tempdir().unwrap();
    let (_cfg, store, state) = setup_server(tmp.path());
    store
        .create_user("alice", None, None, false, false)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::new();

    let (alice_jwt, _) = state
        .jwt
        .mint_and_record("alice", "session", None, 3600, false, None, None, None)
        .unwrap();

    // Unscoped non-admin cannot mint repo_grants via top-level `repos`.
    let (_, pk1) = make_ed25519_keypair(1);
    let r1 = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "name": "esc-repos",
            "public_key": pk1,
            "repos": { "*": { "read": true, "write": true, "admin": true } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 403);

    // Unscoped non-admin cannot mint admin scope via `scopes: ["admin"]` or `"*"`.
    let (_, pk2) = make_ed25519_keypair(2);
    let r2 = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "name": "esc-admin-scope",
            "public_key": pk2,
            "scopes": ["admin"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 403);

    let (_, pk3) = make_ed25519_keypair(3);
    let r3 = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "name": "esc-star-scope",
            "public_key": pk3,
            "scopes": ["*"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 403);

    // Unscoped non-admin cannot mint claims.admin=true or claims.veco.repos.
    let (_, pk4) = make_ed25519_keypair(4);
    let r4 = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "name": "esc-claims-repos",
            "public_key": pk4,
            "claims": { "veco": { "repos": { "victim/secret": { "read": true } } } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 403);

    // Unscoped non-admin can still narrow an SSH key to non-admin scopes without repo grants.
    let (_, pk5) = make_ed25519_keypair(5);
    let r5 = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&alice_jwt)
        .json(&json!({
            "name": "narrow-ro",
            "public_key": pk5,
            "scopes": ["repo:read"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r5.status(), 201);

    // Repo-scoped JWT caller cannot register SSH key with wider repos.
    let mut grants = BTreeMap::new();
    grants.insert(
        "alice/app".to_string(),
        VecoRepoPerm {
            read: true,
            write: false,
            admin: false,
        },
    );
    let (scoped_jwt, _) = state
        .jwt
        .mint_and_record(
            "alice",
            "scoped",
            None,
            3600,
            false,
            Some(VecoJwtClaims {
                scopes: Vec::new(),
                repos: grants,
            }),
            None,
            None,
        )
        .unwrap();
    let (_, pk6) = make_ed25519_keypair(6);
    let r6 = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&scoped_jwt)
        .json(&json!({
            "name": "wider-repo",
            "public_key": pk6,
            "repos": { "bob/secret": { "read": true } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r6.status(), 403);

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c4_tokens_endpoints_block_scoped_pats_expired_revival_and_cap_ttl() {
    let tmp = tempdir().unwrap();
    let (_cfg, store, state) = setup_server(tmp.path());
    store
        .create_user("alice", None, None, false, false)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::new();

    let (alice_jwt, active_entry) = state
        .jwt
        .mint_and_record("alice", "active", None, 120, false, None, None, None)
        .unwrap();
    let (scoped_pat, _) = state
        .auth
        .create_token("alice", "ro-pat", vec![TokenScope::RepoRead], None)
        .unwrap();

    // Scoped PAT must receive 403 on list, get, rotate, and revoke JWT endpoints.
    assert_eq!(
        http.get(format!("{base}/api/v1/tokens"))
            .bearer_auth(&scoped_pat)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/tokens/{}", active_entry.jti))
            .bearer_auth(&scoped_pat)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/tokens/{}/rotate", active_entry.jti))
            .bearer_auth(&scoped_pat)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.delete(format!("{base}/api/v1/tokens/{}", active_entry.jti))
            .bearer_auth(&scoped_pat)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Record an already-expired JWT in the ledger; rotation must reject with 409 Conflict.
    let expired_jti = "expired-jti-test-001";
    state
        .jwt
        .ledger()
        .record(JwtTokenEntry {
            jti: expired_jti.to_string(),
            name: "expired".to_string(),
            subject: "alice".to_string(),
            alg: "HS512".to_string(),
            expires_at: Utc::now().timestamp() - 10,
            revoked: false,
            created_at: Utc::now(),
            admin: false,
            scopes: Vec::new(),
            repos: BTreeMap::new(),
            audiences: vec!["veco".to_string()],
            parent_jti: None,
        })
        .unwrap();
    // Re-insert directly without pruning by ensuring entry exists via future-minus check:
    // Use expires_at == now (boundary: expires_at <= now, not pruned since prune checks `< now`).
    let boundary_jti = "expired-boundary-jti-002";
    state
        .jwt
        .ledger()
        .record(JwtTokenEntry {
            jti: boundary_jti.to_string(),
            name: "boundary-expired".to_string(),
            subject: "alice".to_string(),
            alg: "HS512".to_string(),
            expires_at: Utc::now().timestamp(),
            revoked: false,
            created_at: Utc::now(),
            admin: false,
            scopes: Vec::new(),
            repos: BTreeMap::new(),
            audiences: vec!["veco".to_string()],
            parent_jti: None,
        })
        .unwrap();
    let exp_resp = http
        .post(format!("{base}/api/v1/tokens/{boundary_jti}/rotate"))
        .bearer_auth(&alice_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(exp_resp.status(), 409);

    // Non-admin rotation caps TTL to min(caller_remaining, existing_remaining).
    let (short_target_tok, short_target) = state
        .jwt
        .mint_and_record("alice", "short-target", None, 40, false, None, None, None)
        .unwrap();
    let _ = short_target_tok;
    let rot_resp = http
        .post(format!("{base}/api/v1/tokens/{}/rotate", short_target.jti))
        .bearer_auth(&alice_jwt)
        .json(&json!({ "ttl_seconds": 86400 }))
        .send()
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), 200);
    let rot_body: Value = rot_resp.json().await.unwrap();
    assert!(
        rot_body["expires_at"].as_i64().unwrap() <= short_target.expires_at,
        "rotated exp must not exceed existing exp"
    );

    // Second rotation of the same JTI must fail with 409 Conflict.
    assert_eq!(
        http.post(format!("{base}/api/v1/tokens/{}/rotate", short_target.jti))
            .bearer_auth(&alice_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        409
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h5_edit_org_enforces_scopes_and_repo_grants() {
    let tmp = tempdir().unwrap();
    let (_cfg, store, state) = setup_server(tmp.path());
    store
        .create_user("alice", None, None, false, false)
        .unwrap();
    store
        .create_org("acme", None, None, OrgVisibility::Public, Some("alice"))
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::new();

    // Read-only PAT owned by org owner must be rejected with 403.
    let (ro_pat, _) = state
        .auth
        .create_token("alice", "ro", vec![TokenScope::Read], None)
        .unwrap();
    assert_eq!(
        http.patch(format!("{base}/api/v1/veco/orgs/acme"))
            .bearer_auth(&ro_pat)
            .json(&json!({ "description": "hijacked" }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Repo-scoped JWT owned by org owner must be rejected with 403.
    let mut grants = BTreeMap::new();
    grants.insert(
        "acme/*".to_string(),
        VecoRepoPerm {
            read: true,
            write: true,
            admin: true,
        },
    );
    let (repo_jwt, _) = state
        .jwt
        .mint_and_record(
            "alice",
            "repo-scoped",
            None,
            3600,
            false,
            Some(VecoJwtClaims {
                scopes: Vec::new(),
                repos: grants,
            }),
            None,
            None,
        )
        .unwrap();
    assert_eq!(
        http.patch(format!("{base}/api/v1/veco/orgs/acme"))
            .bearer_auth(&repo_jwt)
            .json(&json!({ "description": "hijacked-jwt" }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // OrgAdmin PAT owned by org owner succeeds.
    let (org_pat, _) = state
        .auth
        .create_token("alice", "org-adm", vec![TokenScope::OrgAdmin], None)
        .unwrap();
    assert_eq!(
        http.patch(format!("{base}/api/v1/veco/orgs/acme"))
            .bearer_auth(&org_pat)
            .json(&json!({ "description": "updated" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m3_transitive_parent_jti_cascade_and_cycle_depth_guards() {
    let tmp = tempdir().unwrap();
    let (_cfg, store, state) = setup_server(tmp.path());
    store
        .create_user("alice", None, None, false, false)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // T1 -> cli-login -> cli-exchange -> T2 -> add SSH key -> K2.
    let (t1, t1_entry) = state
        .jwt
        .mint_and_record("alice", "root-t1", None, 3600, false, None, None, None)
        .unwrap();

    let state_param = "state1234567890abcdef";
    let login_resp = http
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=http%3A%2F%2F127.0.0.1%3A43210%2Fcb&state={state_param}"
        ))
        .bearer_auth(&t1)
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), 302);
    let loc = login_resp
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let parsed_loc = url::Url::parse(loc).unwrap();
    let code = parsed_loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    let exch_resp: Value = http
        .post(format!("{base}/api/v1/auth/cli-exchange"))
        .json(&json!({ "code": code, "state": state_param }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let t2 = exch_resp["token"].as_str().unwrap().to_string();
    let t2_jti = exch_resp["jti"].as_str().unwrap().to_string();
    assert_eq!(
        state
            .jwt
            .ledger()
            .get(&t2_jti)
            .unwrap()
            .unwrap()
            .parent_jti
            .as_deref(),
        Some(t1_entry.jti.as_str())
    );

    let (sk2, pk2) = make_ed25519_keypair(44);
    let key_resp = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&t2)
        .json(&json!({ "name": "k2", "public_key": pk2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(key_resp.status(), 201);
    let key_body: Value = key_resp.json().await.unwrap();
    let k2_fp = key_body["fingerprint"].as_str().unwrap().to_string();

    // Before revoking T1, T2 and K2 both work.
    assert_eq!(
        http.get(format!("{base}/api/v1/auth/whoami"))
            .bearer_auth(&t2)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(state.auth.authenticate_ssh_fingerprint(&k2_fp).is_ok());

    // Issue another cli-login code from T1, then revoke T1 BEFORE cli-exchange.
    let login_resp2 = http
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback=http%3A%2F%2F127.0.0.1%3A43210%2Fcb&state={state_param}"
        ))
        .bearer_auth(&t1)
        .send()
        .await
        .unwrap();
    let loc2 = login_resp2
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap();
    let code2 = url::Url::parse(loc2)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();

    // Revoke root T1 -> cascades transitively to T2, K2 (SSH auth + ssh_verify), and pending cli-exchange!
    state.jwt.ledger().revoke(&t1_entry.jti).unwrap();

    assert_eq!(
        http.post(format!("{base}/api/v1/auth/cli-exchange"))
            .json(&json!({ "code": code2, "state": state_param }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/auth/whoami"))
            .bearer_auth(&t2)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert!(state.auth.authenticate_ssh_fingerprint(&k2_fp).is_err());

    let chal: Value = http
        .post(format!("{base}/api/v1/auth/ssh/challenge"))
        .json(&json!({ "username": "alice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sig = sk2
        .sign(
            chal["namespace"].as_str().unwrap(),
            HashAlg::Sha512,
            chal["challenge"].as_str().unwrap().as_bytes(),
        )
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();
    assert_eq!(
        http.post(format!("{base}/api/v1/auth/ssh/verify"))
            .json(&json!({
                "challenge_id": chal["challenge_id"],
                "public_key": pk2,
                "signature": sig,
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Cycle and depth > 16 must fail closed (return true).
    let future_exp = Utc::now().timestamp() + 3600;
    for (jti, parent) in [("cyc-a", "cyc-b"), ("cyc-b", "cyc-a")] {
        state
            .jwt
            .ledger()
            .record(JwtTokenEntry {
                jti: jti.into(),
                name: "cyc".into(),
                subject: "alice".into(),
                alg: "HS512".into(),
                expires_at: future_exp,
                revoked: false,
                created_at: Utc::now(),
                admin: false,
                scopes: Vec::new(),
                repos: BTreeMap::new(),
                audiences: Vec::new(),
                parent_jti: Some(parent.into()),
            })
            .unwrap();
    }
    assert!(state.jwt.ledger().is_jti_revoked_chain("cyc-a").unwrap());

    for i in 0..=17 {
        let parent = (i > 0).then(|| format!("deep-{}", i - 1));
        state
            .jwt
            .ledger()
            .record(JwtTokenEntry {
                jti: format!("deep-{i}"),
                name: "deep".into(),
                subject: "alice".into(),
                alg: "HS512".into(),
                expires_at: future_exp,
                revoked: false,
                created_at: Utc::now(),
                admin: false,
                scopes: Vec::new(),
                repos: BTreeMap::new(),
                audiences: Vec::new(),
                parent_jti: parent,
            })
            .unwrap();
    }
    assert!(state.jwt.ledger().is_jti_revoked_chain("deep-17").unwrap());

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn l2_l3_maint_backup_filename_file_rm_message_dns_and_exit_codes() {
    let tmp = tempdir().unwrap();
    let (_cfg, store, state) = setup_server(tmp.path());
    store.create_user("admin", None, None, true, false).unwrap();
    let rp = RepoPath::parse("admin/demo").unwrap();
    state
        .repos
        .create_repo(&rp, Some(false), None, None)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::new();

    let (admin_jwt, _) = state
        .jwt
        .mint_and_record("admin", "root", None, 3600, true, None, None, None)
        .unwrap();

    // Invalid backup filenames rejected with 400.
    for bad in [
        ".",
        "..",
        "../escape.tar.gz",
        "a/b.tar.gz",
        "bad name.tar.gz",
        "x$y.tar.gz",
        "",
    ] {
        let resp = http
            .post(format!("{base}/api/v1/veco/maint/backup"))
            .bearer_auth(&admin_jwt)
            .json(&json!({ "filename": bad }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "filename {bad:?} must be rejected");
    }

    // Valid backup filename succeeds.
    let ok_resp = http
        .post(format!("{base}/api/v1/veco/maint/backup"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "filename": "backup_2026-01.tar.gz" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);

    // File create + delete with custom commit message.
    let set_resp = http
        .post(format!("{base}/api/v1/veco/repo/admin/demo/-/file"))
        .bearer_auth(&admin_jwt)
        .json(&json!({
            "branch": "main",
            "path": "hello.txt",
            "content": "world\n",
            "message": "add hello",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_resp.status(), 200);

    let rm_resp = http
        .delete(format!(
            "{base}/api/v1/veco/repo/admin/demo/-/file?rev=main&path=hello.txt"
        ))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "message": "custom remove hello" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rm_resp.status(), 200);

    let log: Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/admin/demo/-/commits?limit=1"
        ))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(log[0]["subject"].as_str(), Some("custom remove hello"));

    // File delete with no JSON body still succeeds and defaults to "delete file".
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/admin/demo/-/file"))
            .bearer_auth(&admin_jwt)
            .json(&json!({
                "branch": "main",
                "path": "hello2.txt",
                "content": "world2\n",
                "message": "add hello2",
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.delete(format!(
            "{base}/api/v1/veco/repo/admin/demo/-/file?rev=main&path=hello2.txt"
        ))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    let log2: Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/admin/demo/-/commits?limit=1"
        ))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(log2[0]["subject"].as_str(), Some("delete file"));

    // Unresolvable DNS host fails closed in validate_remote_url.
    assert!(validate_remote_url("https://nonexistent.invalid/org/repo.git").is_err());

    // Exit codes aligned to 0..=6.
    assert_eq!(VecoError::Locked("archived".into()).exit_code(), 6);
    assert_eq!(VecoError::TooManyRequests("rl".into()).exit_code(), 1);
    assert_eq!(VecoError::ServiceUnavailable("busy".into()).exit_code(), 1);

    // OpenAPI schema documents release/edit, mirrors/probe, and webhooks/replay.
    let schema = build_openapi_schema("git.example.com");
    assert!(schema["paths"]["/api/v1/veco/mirrors/probe"].is_object());
    assert!(schema["paths"]["/api/v1/veco/webhooks/replay"].is_object());
    assert!(
        schema["paths"]["/api/v1/veco/repo/{repo_path}/-/{op}"]["post"]["description"]
            .as_str()
            .unwrap()
            .contains("release/edit")
    );

    srv.abort();
}

#[test]
fn cli_flag_non_collision_regression() {
    let cli = Cli::try_parse_from([
        "veco",
        "repo",
        "git",
        "archive",
        "--archive-format",
        "zip",
        "-o",
        "snap.zip",
        "alice/myrepo",
    ])
    .unwrap();
    assert!(cli.global.url.is_none());
    assert_eq!(cli.global.format, oath::cli::OutputFormat::Table);
    assert!(matches!(
        cli.command,
        Command::Repo(RepoCmd {
            action: RepoAction::Git(git::RepoGitCmd {
                action: git::RepoGitAction::Archive(ref a)
            })
        }) if a.archive_format == "zip" && a.repo == "alice/myrepo"
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn round2_audit_repo_scoped_ssh_key_and_rotate_regressions() {
    let tmp = tempdir().unwrap();
    let (cfg, store, state) = setup_server(tmp.path());
    store.create_user("admin", None, None, true, false).unwrap();
    store
        .create_user("alice", None, None, false, false)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::new();

    // Repo-scoped JWT (token_scopes: None, repo_grants: Some) can narrow scopes on add_ssh_key.
    let mut grants = BTreeMap::new();
    grants.insert(
        "alice/app".to_string(),
        VecoRepoPerm {
            read: true,
            write: true,
            admin: false,
        },
    );
    let (scoped_jwt, _) = state
        .jwt
        .mint_and_record(
            "alice",
            "repo-scoped",
            None,
            3600,
            false,
            Some(VecoJwtClaims {
                scopes: Vec::new(),
                repos: grants,
            }),
            None,
            None,
        )
        .unwrap();

    let (_, pk1) = make_ed25519_keypair(61);
    let r_narrow = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&scoped_jwt)
        .json(&json!({
            "name": "narrow-read-only",
            "public_key": pk1,
            "scopes": ["read"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_narrow.status(), 201);
    let narrow_body: Value = r_narrow.json().await.unwrap();
    let narrow_fp = narrow_body["fingerprint"].as_str().unwrap();
    let key1 = store
        .find_ssh_key_by_fingerprint(narrow_fp)
        .unwrap()
        .unwrap();
    assert_eq!(key1.token_scopes, Some(vec![TokenScope::Read]));
    assert!(key1.repo_grants.as_ref().unwrap().contains_key("alice/app"));

    let (_, pk2) = make_ed25519_keypair(62);
    let r_narrow_both = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&scoped_jwt)
        .json(&json!({
            "name": "narrow-read-and-repo",
            "public_key": pk2,
            "scopes": ["read"],
            "repos": { "alice/app": { "read": true } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_narrow_both.status(), 201);
    let narrow_both_body: Value = r_narrow_both.json().await.unwrap();
    let key2 = store
        .find_ssh_key_by_fingerprint(narrow_both_body["fingerprint"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(key2.token_scopes, Some(vec![TokenScope::Read]));
    let app_perm = &key2.repo_grants.as_ref().unwrap()["alice/app"];
    assert!(app_perm.read && !app_perm.write && !app_perm.admin);

    // Escalation attempts from the same repo-scoped JWT remain rejected with 403.
    for (seed, payload) in [
        (63u8, json!({ "name": "esc-admin", "scopes": ["admin"] })),
        (64u8, json!({ "name": "esc-star", "scopes": ["*"] })),
        (
            65u8,
            json!({ "name": "esc-claims-admin", "claims": { "admin": true } }),
        ),
        (
            66u8,
            json!({
                "name": "esc-repo-admin",
                "scopes": ["read"],
                "repos": { "alice/app": { "read": true, "write": true, "admin": true } }
            }),
        ),
        (
            67u8,
            json!({
                "name": "esc-other-repo",
                "scopes": ["read"],
                "repos": { "bob/secret": { "read": true } }
            }),
        ),
    ] {
        let (_, pk) = make_ed25519_keypair(seed);
        let mut body = payload;
        body["public_key"] = json!(pk);
        let resp = http
            .post(format!("{base}/api/v1/auth/ssh-keys"))
            .bearer_auth(&scoped_jwt)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403);
    }

    // Admin rotating another user's root token preserves parent_jti: None.
    let (admin_jwt, admin_entry) = state
        .jwt
        .mint_and_record("admin", "admin-root", None, 3600, true, None, None, None)
        .unwrap();
    let (_, alice_root_entry) = state
        .jwt
        .mint_and_record("alice", "alice-root", None, 3600, false, None, None, None)
        .unwrap();
    assert!(alice_root_entry.parent_jti.is_none());

    let rot_resp = http
        .post(format!(
            "{base}/api/v1/tokens/{}/rotate",
            alice_root_entry.jti
        ))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), 200);
    let rot_body: Value = rot_resp.json().await.unwrap();
    let rot_jti = rot_body["jti"].as_str().unwrap();
    let rot_tok = rot_body["token"].as_str().unwrap();
    let rot_entry = state.jwt.ledger().get(rot_jti).unwrap().unwrap();
    assert_eq!(rot_entry.parent_jti, None);

    state.jwt.ledger().revoke(&admin_entry.jti).unwrap();
    assert_eq!(
        http.get(format!("{base}/api/v1/auth/whoami"))
            .bearer_auth(rot_tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Non-admin attempting to rotate a same-subject admin token is rejected 403 without revoking it.
    let (_, alice_admin_entry) = state
        .jwt
        .mint_and_record("alice", "alice-admin", None, 3600, true, None, None, None)
        .unwrap();
    let (alice_nonadmin_jwt, _) = state
        .jwt
        .mint_and_record("alice", "alice-user", None, 3600, false, None, None, None)
        .unwrap();
    let forbid_resp = http
        .post(format!(
            "{base}/api/v1/tokens/{}/rotate",
            alice_admin_entry.jti
        ))
        .bearer_auth(&alice_nonadmin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(forbid_resp.status(), 403);
    let still_active = state
        .jwt
        .ledger()
        .get(&alice_admin_entry.jti)
        .unwrap()
        .unwrap();
    assert!(!still_active.revoked);
    assert!(still_active.admin);

    // Uppercase SSH:// remote URL still receives GIT_SSH_COMMAND from apply_ssh_env.
    let mut git_cmd = std::process::Command::new("git");
    veco::mirror::ssh::apply_ssh_env(
        &mut git_cmd,
        &cfg,
        "SSH://git@github.com/org/repo.git",
        false,
    )
    .unwrap();
    assert!(
        git_cmd
            .get_envs()
            .any(|(k, v)| k == "GIT_SSH_COMMAND" && v.is_some())
    );

    srv.abort();
}
