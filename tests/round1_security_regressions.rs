use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;

use axum::http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use ssh_key::{PrivateKey, PublicKey};
use tempfile::tempdir;
use veco::acl::{AclEngine, AuthzRequest, Policy};
use veco::auth::{CliLoginStore, JwtAlg, Principal, VecoRepoPerm};
use veco::ci::CiEngine;
use veco::config::{CiConfig, ProxyAuthConfig, TokenAuthConfig, VecoConfig};
use veco::events::EventBus;
use veco::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};
use veco::hooks::{hook_env_vars, pre_receive::parse_principal_env};
use veco::http::ratelimit::RateLimiter;
use veco::http::raw::{render_svg_badge, serve_raw_blob};
use veco::http::{AppState, serve_tcp};
use veco::mirror::{MirrorEngine, probe_remote, validate_remote_url};
use veco::path::RepoPath;
use veco::ssh::serve_openssh_stdio;
use veco::store::{MirrorDirection, StateStore, TokenScope};
use veco::webhooks::{WebhookEngine, is_blocked_ssrf_ip};

fn gen_test_ssh_pubkey(seed: u8) -> String {
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]);
    let pk = PrivateKey::from(kp);
    PublicKey::from(pk.public_key().key_data().clone())
        .to_openssh()
        .unwrap()
}

fn make_jwt_config(dir: &std::path::Path) -> VecoConfig {
    let mut cfg = VecoConfig::for_dirs(dir.join("repos"), dir.join("state"));
    let (_, hs512_b64) = veco::auth::jwt::keygen_hs512();
    let key_file = dir.join("hs512.key");
    fs::write(&key_file, hs512_b64).unwrap();
    cfg.auth.token = Some(TokenAuthConfig {
        hs512_secret_file: Some(key_file),
        audience: Some("veco".to_string()),
        ..TokenAuthConfig::default()
    });
    cfg
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn privilege_escalation_and_permission_caps_enforced() {
    let tmp = tempdir().unwrap();
    let cfg = make_jwt_config(tmp.path());
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("admin", None, None, true, false).unwrap();
    store.create_user("bob", None, None, false, false).unwrap();

    // 1. Principal::is_admin() must be false when repo_grants is non-empty or scopes lack Admin.
    let mut grants = BTreeMap::new();
    grants.insert(
        "admin/allowed".to_string(),
        VecoRepoPerm {
            read: true,
            write: false,
            admin: false,
        },
    );
    let capped_admin = Principal::User {
        username: "admin".to_string(),
        is_admin: true,
        token_scopes: None,
        repo_grants: Some(grants.clone()),
    };
    assert!(!capped_admin.is_admin());

    let pat_admin = Principal::User {
        username: "admin".to_string(),
        is_admin: true,
        token_scopes: Some(vec![TokenScope::RepoRead]),
        repo_grants: None,
    };
    assert!(!pat_admin.is_admin());

    let real_admin = Principal::User {
        username: "admin".to_string(),
        is_admin: true,
        token_scopes: None,
        repo_grants: None,
    };
    assert!(real_admin.is_admin());

    // 2. expand_identities must NOT grant @admins to capped/scoped admin principals.
    let policy = Policy::from_toml(
        r#"
[[rules]]
id = "admins-all"
principals = ["@admins"]
paths = ["**"]
actions = ["*"]
effect = "allow"
"#,
    )
    .unwrap();
    let acl = AclEngine::new(policy, store.clone());
    let secret_rp = RepoPath::parse("bob/secret").unwrap();
    let dec_scoped = acl
        .evaluate(&AuthzRequest {
            principal: pat_admin.clone(),
            action: "repo:read".into(),
            path: secret_rp.clone(),
            ref_name: None,
            repo: None,
        })
        .unwrap();
    assert!(!dec_scoped.allowed);

    let dec_capped = acl
        .evaluate(&AuthzRequest {
            principal: capped_admin.clone(),
            action: "repo:read".into(),
            path: secret_rp.clone(),
            ref_name: None,
            repo: None,
        })
        .unwrap();
    assert!(!dec_capped.allowed);

    // 3. hook_env_vars exports VECO_IS_ADMIN and parse_principal_env honors it (fail-closed).
    let env_real = hook_env_vars(&cfg, &secret_rp, &real_admin);
    assert!(
        env_real
            .iter()
            .any(|(k, v)| k == "VECO_IS_ADMIN" && v == "1")
    );
    let env_capped = hook_env_vars(&cfg, &secret_rp, &capped_admin);
    assert!(
        env_capped
            .iter()
            .any(|(k, v)| k == "VECO_IS_ADMIN" && v == "0")
    );
    // Without VECO_IS_ADMIN set, even a store admin reconstructs with is_admin=false.
    let parsed_default = parse_principal_env("user:admin", &store).unwrap();
    assert!(!parsed_default.is_admin());

    // 4. HTTP server tests for SSH keys, tokens, orgs caps.
    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::new(64)).unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("admin/allowed").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("admin/forbidden").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();

    // Scoped PAT for admin user (only repo:read).
    let (read_pat, _) = state
        .auth
        .create_token("admin", "ro", vec![TokenScope::RepoRead], None)
        .unwrap();
    // Unrestricted PAT (admin scope) for baseline key creation.
    let (admin_pat, _) = state
        .auth
        .create_token("admin", "full", vec![TokenScope::Admin], None)
        .unwrap();
    // Repo-scoped JWT for admin user (admin=false in JWT with repo_grants).
    let (scoped_jwt, _) = state
        .jwt
        .mint_and_record(
            "admin",
            "scoped-jwt",
            Some(JwtAlg::Hs512),
            3600,
            false,
            Some(veco::auth::jwt::VecoJwtClaims {
                scopes: vec![],
                repos: grants.clone(),
            }),
            None,
            None,
        )
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));
    let http = reqwest::Client::new();

    // Scoped PAT on admin user CANNOT add SSH keys on either /api/v1/auth/ssh-keys or /api/v1/veco/users/admin/keys.
    let pk1 = gen_test_ssh_pubkey(11);
    let r1 = http
        .post(format!("{base}/api/v1/auth/ssh-keys"))
        .bearer_auth(&read_pat)
        .json(&json!({ "name": "k1", "public_key": pk1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 403);

    let r2 = http
        .post(format!("{base}/api/v1/veco/users/admin/keys"))
        .bearer_auth(&read_pat)
        .json(&json!({ "title": "k1", "key": pk1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 403);

    // Repo-scoped JWT adding key via /api/v1/veco/users/admin/keys propagates repo_grants + admin_cap=false.
    let pk2 = gen_test_ssh_pubkey(22);
    let r3 = http
        .post(format!("{base}/api/v1/veco/users/admin/keys"))
        .bearer_auth(&scoped_jwt)
        .json(&json!({ "title": "capped-key", "key": pk2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 201);
    let created_key: Value = r3.json().await.unwrap();
    let key_id = created_key["id"].as_str().unwrap().to_string();
    let key_rec = store
        .list_ssh_keys()
        .unwrap()
        .into_iter()
        .find(|k| k.id.to_string() == key_id)
        .unwrap();
    assert_eq!(key_rec.admin_cap, Some(false));
    assert_eq!(key_rec.repo_grants, Some(grants.clone()));

    // Scoped PAT and repo-scoped JWT CANNOT delete user SSH keys on any endpoint.
    for tok in [&read_pat, &scoped_jwt] {
        assert_eq!(
            http.delete(format!("{base}/api/v1/auth/ssh-keys/{key_id}"))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            http.delete(format!("{base}/api/v1/veco/users/admin/keys/{key_id}"))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            http.delete(format!("{base}/api/v1/veco/ssh-keys/{key_id}"))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
    }

    // Repo-scoped JWT CANNOT create/revoke PATs or create orgs.
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/tokens"))
            .bearer_auth(&scoped_jwt)
            .json(&json!({ "name": "esc", "scopes": ["admin"] }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let tok_id = store.list_tokens().unwrap()[0].id.to_string();
    assert_eq!(
        http.delete(format!("{base}/api/v1/veco/tokens/{tok_id}"))
            .bearer_auth(&scoped_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/orgs"))
            .bearer_auth(&scoped_jwt)
            .json(&json!({ "name": "rogue-org" }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 5. OpenSSH stdio fallback enforces key.admin_cap and key.repo_grants!
    let bus = EventBus::new(16);
    let denied = serve_openssh_stdio(
        &cfg,
        &store,
        &bus,
        &key_id,
        "git-upload-pack 'admin/forbidden.git'",
    )
    .await;
    assert!(
        denied.is_err(),
        "capped SSH key must not access admin/forbidden via serve_openssh_stdio"
    );

    // Admin PAT can delete the key normally.
    assert_eq!(
        http.delete(format!("{base}/api/v1/auth/ssh-keys/{key_id}"))
            .bearer_auth(&admin_pat)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );

    srv.abort();
}

#[tokio::test]
async fn mirror_url_blocks_file_bare_paths_unsafe_schemes_and_ssrf() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, None, false, false)
        .unwrap();
    let mgr = veco::git::RepoManager::new(cfg.clone(), store.clone(), EventBus::new(16));
    let rp = RepoPath::parse("alice/app").unwrap();
    mgr.create_repo(&rp, Some(false), None, None).unwrap();

    for bad in [
        "file:///etc/passwd",
        "file:///srv/gitea/repositories/alice/secret.git",
        "/srv/gitea/repositories/alice/secret.git",
        "./local-repo.git",
        "../escape.git",
        "git://github.com/bresilla/veco.git",
        "http://93.184.216.34/bresilla/veco.git",
        "https://127.0.0.1/a/b.git",
        "https://localhost/a/b.git",
        "https://[::1]/a/b.git",
        "https://169.254.169.254/latest/meta-data",
        "ssh://git@127.0.0.1/a/b.git",
        "ssh://git@10.0.0.1/a/b.git",
        "ssh://-oProxyCommand=id@93.184.216.34/a/b.git",
        "git@127.0.0.1:a/b.git",
        "git@localhost:a/b.git",
        "git@192.168.1.1:a/b.git",
        "git@github.com:../etc/passwd",
        "ext::sh -c id",
        "-u /bin/sh",
    ] {
        assert!(
            validate_remote_url(bad).is_err(),
            "expected validate_remote_url to reject '{bad}'"
        );
    }

    for good in [
        "https://93.184.216.34/bresilla/veco.git",
        "ssh://git@93.184.216.34:22/bresilla/veco.git",
        "git@93.184.216.34:bresilla/veco.git",
        "git@github.com:bresilla/veco.git",
    ] {
        assert!(
            validate_remote_url(good).is_ok(),
            "expected validate_remote_url to accept '{good}'"
        );
    }

    let engine = MirrorEngine::new(cfg.clone(), store);
    assert!(
        engine
            .add_mirror(&rp, "local", "file:///etc/passwd", MirrorDirection::Pull)
            .is_err()
    );
    assert!(
        engine
            .add_mirror(&rp, "bare", "/tmp/bare.git", MirrorDirection::Pull)
            .is_err()
    );
    assert!(probe_remote(&cfg, "file:///etc/passwd").await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lfs_auth_acl_and_bank_lfs_cache_validation() {
    // Invalid bank_lfs_cache rejected at config validation time.
    let bad_ci = CiConfig {
        bank_lfs_cache: Some("../evil".into()),
        ..CiConfig::default()
    };
    assert!(bad_ci.validate().is_err());

    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.ci.bank_url = Some("https://bank.example.org".to_string());
    cfg.ci.bank_lfs_cache = Some("assets".to_string());

    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, None, false, false)
        .unwrap();
    store.create_user("bob", None, None, false, false).unwrap();

    let state = AppState::try_new(cfg, store, EventBus::new(32)).unwrap();
    let pub_rp = RepoPath::parse("alice/pub").unwrap();
    let priv_rp = RepoPath::parse("alice/priv").unwrap();
    let arch_rp = RepoPath::parse("alice/arch").unwrap();
    state
        .repos
        .create_repo(&pub_rp, Some(false), None, None)
        .unwrap();
    state
        .repos
        .create_repo(&priv_rp, Some(true), None, None)
        .unwrap();
    state
        .repos
        .create_repo(&arch_rp, Some(false), None, None)
        .unwrap();
    state.repos.set_archived(&arch_rp, true).unwrap();

    let (alice_rw, _) = state
        .auth
        .create_token("alice", "rw", vec![TokenScope::Write], None)
        .unwrap();
    let (bob_ro, _) = state
        .auth
        .create_token("bob", "ro", vec![TokenScope::Read], None)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // Private repo vs nonexistent repo both return 401 with WWW-Authenticate for unauthenticated callers.
    for path in ["alice/priv.git", "alice/doesnotexist.git"] {
        let r = http
            .post(format!("{base}/{path}/info/lfs/objects/batch"))
            .json(&json!({ "operation": "download", "objects": [] }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401, "path {path}");
        assert!(r.headers().contains_key("www-authenticate"));
    }

    // Anonymous upload on public repo -> 401.
    let r_anon_up = http
        .post(format!("{base}/alice/pub.git/info/lfs/objects/batch"))
        .json(&json!({ "operation": "upload", "objects": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_anon_up.status(), 401);

    // Non-writer upload on public repo -> 403.
    let r_bob_up = http
        .post(format!("{base}/alice/pub.git/info/lfs/objects/batch"))
        .bearer_auth(&bob_ro)
        .json(&json!({ "operation": "upload", "objects": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bob_up.status(), 403);

    // Writer upload on archived repo -> 423 LOCKED.
    let r_arch_up = http
        .post(format!("{base}/alice/arch.git/info/lfs/objects/batch"))
        .bearer_auth(&alice_rw)
        .json(&json!({ "operation": "upload", "objects": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_arch_up.status(), 423);

    // Authorized writer upload on private repo -> 307 redirect.
    let r_ok_up = http
        .post(format!("{base}/alice/priv.git/info/lfs/objects/batch"))
        .bearer_auth(&alice_rw)
        .json(&json!({ "operation": "upload", "objects": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok_up.status(), 307);
    assert_eq!(
        r_ok_up.headers()["location"].to_str().unwrap(),
        "https://bank.example.org/assets/lfs/alice/priv/objects/batch"
    );

    // Invalid operation -> 400; oversized body (>64 KiB) -> 413.
    let r_bad_op = http
        .post(format!("{base}/alice/pub.git/info/lfs/objects/batch"))
        .json(&json!({ "operation": "delete" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_op.status(), 400);

    let big_body = "x".repeat(70 * 1024);
    let r_big = http
        .post(format!("{base}/alice/pub.git/info/lfs/objects/batch"))
        .body(big_body)
        .send()
        .await
        .unwrap();
    assert_eq!(r_big.status(), 413);

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhook_replay_idor_and_additional_ssrf_cidrs() {
    // Additional SSRF CIDRs blocked: NAT64, benchmark 198.18.0.0/15, IPv4-compatible ::/96.
    for ip_str in [
        "64:ff9b::7f00:1",
        "198.18.0.1",
        "198.19.255.254",
        "::127.0.0.1",
    ] {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_blocked_ssrf_ip(ip), "expected SSRF block for {ip_str}");
    }

    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, None, false, false)
        .unwrap();
    store.create_user("bob", None, None, false, false).unwrap();

    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::new(16)).unwrap();
    let rp_a = RepoPath::parse("alice/repo-a").unwrap();
    let rp_b = RepoPath::parse("bob/repo-b").unwrap();
    let rec_a = state
        .repos
        .create_repo(&rp_a, Some(true), None, None)
        .unwrap();
    let rec_b = state
        .repos
        .create_repo(&rp_b, Some(true), None, None)
        .unwrap();

    let (bob_tok, _) = state
        .auth
        .create_token("bob", "wh", vec![TokenScope::WebhookAdmin], None)
        .unwrap();

    // Seed a webhook on repo A and record a delivery for it.
    let wh_eng = WebhookEngine::new(cfg.clone(), store.clone());
    let wh = wh_eng
        .add_webhook(
            &rp_a,
            "https://93.184.216.34/hook",
            vec!["push".into()],
            None,
        )
        .unwrap();
    let fake_delivery_id = uuid::Uuid::new_v4();
    let log_dir = cfg.state_dir.join("logs");
    fs::create_dir_all(&log_dir).unwrap();
    let entry = json!({
        "id": fake_delivery_id,
        "repo_uuid": rec_a.uuid,
        "webhook_id": wh.id,
        "url": wh.url,
        "event": "push",
        "payload": "{\"secret\":\"alice-only\"}",
        "status_code": 200,
        "success": true,
        "attempts": 1,
        "error": null,
        "timestamp": chrono::Utc::now(),
    });
    fs::write(
        log_dir.join("webhook-deliveries.jsonl"),
        format!("{entry}\n"),
    )
    .unwrap();

    // Direct engine call: replaying repo A's delivery under repo B fails with NotFound.
    assert!(
        wh_eng
            .replay_delivery(rec_b.uuid, fake_delivery_id)
            .await
            .is_err()
    );

    // HTTP call: Bob cannot replay Alice's delivery via bob/repo-b/-/webhooks/replay.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));
    let http = reqwest::Client::new();
    let resp = http
        .post(format!(
            "{base}/api/v1/veco/repo/bob/repo-b/-/webhooks/replay"
        ))
        .bearer_auth(&bob_tok)
        .json(&json!({ "delivery_id": fake_delivery_id.to_string() }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);

    // After removing the webhook from repo A, replaying it on repo A also fails with NotFound.
    wh_eng.remove_webhook(&rp_a, wh.id).unwrap();
    assert!(
        wh_eng
            .replay_delivery(rec_a.uuid, fake_delivery_id)
            .await
            .is_err()
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_headers_cli_login_ratelimit_mv_raw_ci_and_config_hardening() {
    let tmp = tempdir().unwrap();
    let secret_file = tmp.path().join("proxy.secret");
    fs::write(&secret_file, "super-proxy-secret\n").unwrap();

    let mut cfg = make_jwt_config(tmp.path());
    cfg.server.rate_limit_rpm = 100;
    cfg.auth.proxy = Some(ProxyAuthConfig {
        trusted_proxies: vec!["127.0.0.1".to_string()],
        trusted_unix_socket: false,
        proxy_secret_file: Some(secret_file),
        header: "X-Forwarded-Preferred-Username".to_string(),
        groups_header: "X-Forwarded-Groups".to_string(),
        admin_group: "servworks_admins".to_string(),
    });

    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, None, false, false)
        .unwrap();
    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::new(32)).unwrap();
    let rp = RepoPath::parse("alice/demo").unwrap();
    state
        .repos
        .create_repo(&rp, Some(false), None, None)
        .unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "doc.pdf".into(),
            content: b"%PDF-1.4\n".to_vec(),
            message: "add pdf".into(),
            author: CommitAuthor::default(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state.clone(), listener));

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Duplicate proxy headers and conflicting proxy secrets -> 401.
    let mut dup_headers = reqwest::header::HeaderMap::new();
    dup_headers.append("x-forwarded-preferred-username", "alice".parse().unwrap());
    dup_headers.append("x-forwarded-preferred-username", "admin".parse().unwrap());
    dup_headers.insert("x-proxy-secret", "super-proxy-secret".parse().unwrap());
    assert_eq!(
        http.get(format!("{base}/api/v1/auth/whoami"))
            .headers(dup_headers)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let mut conflict_secret = reqwest::header::HeaderMap::new();
    conflict_secret.insert("x-forwarded-preferred-username", "alice".parse().unwrap());
    conflict_secret.insert("x-proxy-secret", "super-proxy-secret".parse().unwrap());
    conflict_secret.insert("x-veco-proxy-secret", "super-proxy-secret".parse().unwrap());
    assert_eq!(
        http.get(format!("{base}/api/v1/auth/whoami"))
            .headers(conflict_secret)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Trusted proxy sending malformed username fails closed with 401 (even on public routes).
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/repos"))
            .header("x-forwarded-preferred-username", "   ")
            .header("x-proxy-secret", "super-proxy-secret")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 2. cli-login hardening: Sec-Fetch-Site: cross-site -> 403, headers, callback validation, exp cap.
    assert!(CliLoginStore::validate_callback_url("http://127.0.0.1:0/cb").is_err());
    assert!(CliLoginStore::validate_callback_url("http://127.0.0.1:4321/cb?foo=bar").is_err());
    assert!(CliLoginStore::validate_callback_url("http://127.0.0.1:4321/cb#frag").is_err());
    assert!(CliLoginStore::validate_callback_url("http://u:p@127.0.0.1:4321/cb").is_err());

    let (short_jwt, short_entry) = state
        .jwt
        .mint_and_record(
            "alice",
            "short",
            Some(JwtAlg::Hs512),
            120,
            false,
            None,
            None,
            None,
        )
        .unwrap();

    let state_param = "abcdef1234567890abcdef";
    let cb = "http://127.0.0.1:43210/callback";
    let cross_site = http
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback={cb}&state={state_param}"
        ))
        .bearer_auth(&short_jwt)
        .header("sec-fetch-site", "cross-site")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_site.status(), 403);

    let login_ok = http
        .get(format!(
            "{base}/api/v1/auth/cli-login?callback={cb}&state={state_param}"
        ))
        .bearer_auth(&short_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(login_ok.status(), 302);
    assert_eq!(
        login_ok.headers()["cache-control"].to_str().unwrap(),
        "no-store"
    );
    assert_eq!(
        login_ok.headers()["referrer-policy"].to_str().unwrap(),
        "no-referrer"
    );
    let loc = url::Url::parse(login_ok.headers()["location"].to_str().unwrap()).unwrap();
    let code = loc
        .query_pairs()
        .find(|(k, _)| k == "code")
        .unwrap()
        .1
        .into_owned();
    let exch: Value = http
        .post(format!("{base}/api/v1/auth/cli-exchange"))
        .json(&json!({ "code": code, "state": state_param }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let minted_exp = exch["expires_at"].as_i64().unwrap();
    assert!(
        minted_exp <= short_entry.expires_at,
        "minted exp {minted_exp} must not exceed caller exp {}",
        short_entry.expires_at
    );

    // 3. ACL `repo:mv` works for a user granted only `repo:mv` + `repo:create`.
    let mv_policy = Policy::from_toml(
        r#"
[[rules]]
id = "allow-mv"
principals = ["user:alice"]
paths = ["alice/**"]
actions = ["repo:mv", "repo:create", "repo:read"]
effect = "allow"
"#,
    )
    .unwrap();
    mv_policy.save(&cfg.policy_path()).unwrap();
    let (alice_tok, _) = state
        .auth
        .create_token("alice", "mv", vec![TokenScope::Admin], None)
        .unwrap();
    let mv_resp = http
        .post(format!("{base}/api/v1/veco/repo/alice/demo/-/mv"))
        .bearer_auth(&alice_tok)
        .json(&json!({ "dst": "alice/demo-renamed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mv_resp.status(), 200);

    // 4. patches/merge authorizes repo:read before get_patch (returns 401/403 instead of leaking 404).
    let priv_rp = RepoPath::parse("alice/private-patch").unwrap();
    state
        .repos
        .create_repo(&priv_rp, Some(true), None, None)
        .unwrap();
    let unauth_merge = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/private-patch/-/patches/merge"
        ))
        .json(&json!({ "id": "nonexistent-patch" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_merge.status(), 401);

    // 5. Invalid default_branch in repo settings rejected.
    let (alice_admin_tok, _) = state
        .auth
        .create_token("alice", "adm", vec![TokenScope::Admin], None)
        .unwrap();
    // Policy allowing repo:admin for alice.
    Policy::from_toml(
        r#"
[[rules]]
id = "alice-admin"
principals = ["user:alice"]
paths = ["alice/**"]
actions = ["*"]
effect = "allow"
"#,
    )
    .unwrap()
    .save(&cfg.policy_path())
    .unwrap();
    let bad_branch = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/demo-renamed/-/settings"
        ))
        .bearer_auth(&alice_admin_tok)
        .json(&json!({ "default_branch": "../evil" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_branch.status(), 400);

    srv.abort();

    // 6. Raw blob CSP + PDF attachment & SVG badge CSP/nosniff/color validation.
    let renamed_bare = RepoPath::parse("alice/demo-renamed")
        .unwrap()
        .bare_disk_path(&cfg.repos_dir);
    let pdf_resp = serve_raw_blob(
        &renamed_bare,
        Some("main"),
        "doc.pdf",
        &HeaderMap::new(),
        false,
    )
    .unwrap();
    assert_eq!(
        pdf_resp.headers()["content-security-policy"]
            .to_str()
            .unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(
        pdf_resp.headers()["content-disposition"].to_str().unwrap(),
        "attachment"
    );

    let badge = render_svg_badge("ci", "ok", "red\" onclick=\"alert(1)");
    assert_eq!(
        badge.headers()["content-security-policy"].to_str().unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(
        badge.headers()["x-content-type-options"].to_str().unwrap(),
        "nosniff"
    );
    let badge_bytes = axum::body::to_bytes(badge.into_body(), 16 * 1024)
        .await
        .unwrap();
    let badge_svg = String::from_utf8(badge_bytes.to_vec()).unwrap();
    assert!(!badge_svg.contains("onclick"));

    // 7. CI status validation (target_url XSS, userinfo, invalid SHA, bounded count).
    let ci = CiEngine::new(cfg.clone(), store.clone(), EventBus::new(16));
    let moved_rp = RepoPath::parse("alice/demo-renamed").unwrap();
    assert!(
        ci.record_status(
            &moved_rp,
            "deadbeef",
            "cast",
            "success",
            Some("javascript:alert(1)".into()),
            "xss",
        )
        .is_err()
    );
    assert!(
        ci.record_status(
            &moved_rp,
            "deadbeef",
            "cast",
            "success",
            Some("https://user:pass@ci.example.org/run/1".into()),
            "userinfo",
        )
        .is_err()
    );
    assert!(
        ci.record_status(&moved_rp, "not-a-sha!", "cast", "success", None, "bad sha")
            .is_err()
    );
    for i in 0..505usize {
        let sha = format!("{i:040x}");
        ci.record_status(&moved_rp, &sha, "cast", "success", None, "ok")
            .unwrap();
    }
    assert!(ci.list_statuses(&moved_rp, None).unwrap().len() <= 500);

    // 8. VecoConfig::load errors on non-existent path and on client CLI config.
    let missing_cfg = tmp.path().join("does-not-exist.toml");
    assert!(VecoConfig::load(Some(&missing_cfg)).is_err());
    let client_cfg = tmp.path().join("client.toml");
    fs::write(
        &client_cfg,
        "default_server = \"prod\"\n[servers.prod]\nurl = \"https://git.example.com\"\n",
    )
    .unwrap();
    assert!(VecoConfig::load(Some(&client_cfg)).is_err());

    // 9. RateLimiter map size stays bounded and untrusted XFF cannot bypass rate limits.
    let rl = RateLimiter::new(5, 5);
    for i in 0..9000usize {
        let _ = rl.check_request(&format!("198.51.100.{i}"));
        rl.record_auth_failure(&format!("203.0.113.{i}"));
    }
    assert!(rl.tracked_peers() <= 8192);

    // Untrusted server (no trusted_proxies) ignores spoofed X-Forwarded-For / X-Real-Ip.
    let mut strict_cfg = VecoConfig::for_dirs(tmp.path().join("r2"), tmp.path().join("s2"));
    strict_cfg.server.rate_limit_rpm = 3;
    let strict_store = StateStore::open(&strict_cfg.state_dir).unwrap();
    let strict_state = AppState::try_new(strict_cfg, strict_store, EventBus::new(16)).unwrap();
    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let srv2 = tokio::spawn(serve_tcp(strict_state, l2));
    let mut got_429 = false;
    for i in 0..6 {
        let r = http
            .get(format!("http://{a2}/api/v1/veco/health"))
            .header(
                "x-forwarded-for",
                HeaderValue::from_str(&format!("198.51.100.{i}")).unwrap(),
            )
            .header(
                "x-real-ip",
                HeaderValue::from_str(&format!("203.0.113.{i}")).unwrap(),
            )
            .send()
            .await
            .unwrap();
        if r.status() == 429 {
            got_429 = true;
            break;
        }
    }
    assert!(
        got_429,
        "untrusted peer must not bypass rate limit by rotating X-Forwarded-For/X-Real-Ip"
    );
    srv2.abort();
}
