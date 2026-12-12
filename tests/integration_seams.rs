//! Integration tests for standard Gitea/Forgejo compat API, `pull_request` webhooks + SSRF allowlist,
//! signed `/api/v1/internal/revocations`, `/healthz` + `/readyz`, Git LFS auth proxy, and S3 SigV4 backups.

use std::fs;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{post, put};
use serde_json::{Value, json};
use tempfile::tempdir;
use tokio::sync::Mutex;

use veco::auth::AuthService;
use veco::config::{S3BackupConfig, TokenAuthConfig, VecoConfig};
use veco::events::{EventBus, VecoEvent};
use veco::git::write::{CommitAuthor, FileWriteRequest, create_branch, write_file_in_bare_repo};
use veco::http::{AppState, serve_tcp};
use veco::maint::{create_verified_backup, upload_backup_to_s3};
use veco::path::RepoPath;
use veco::radicle::{CobStore, NewPatchRequest};
use veco::store::{StateStore, TokenScope};
use veco::webhooks::{WebhookEngine, sign_hmac_sha256, validate_webhook_url};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gitea_compat_statuses_comments_releases_and_assets() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    fs::create_dir_all(&cfg.repos_dir).unwrap();
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user(
            "alice",
            Some("Alice"),
            Some("alice@example.com"),
            true,
            false,
        )
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (tok, _) = auth
        .create_token("alice", "ci-bot", vec![TokenScope::Admin], None)
        .unwrap();

    let bus = EventBus::default();
    let state = AppState::try_new(cfg.clone(), store.clone(), bus.clone()).unwrap();
    let rp = RepoPath::parse("alice/app").unwrap();
    state
        .repos
        .create_repo(&rp, Some(false), Some("demo"), None)
        .unwrap();

    let bare = rp.bare_disk_path(&cfg.repos_dir);
    let author = CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    };
    let main_write = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# demo\n".to_vec(),
            message: "initial commit".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    create_branch(&bare, "feat/ci", &main_write.commit_oid).unwrap();
    let feat_write = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat/ci".into(),
            file_path: "feature.txt".into(),
            content: b"hello\n".to_vec(),
            message: "add feature".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let issue =
        CobStore::create_issue(&bare, "Bug report", "details", vec![], vec![], &author).unwrap();
    assert_eq!(issue.number, 1);

    let patch = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "Add feature".into(),
            description: "implements feature".into(),
            base_branch: "main".into(),
            head_branch: "feat/ci".into(),
            labels: vec![],
            draft: false,
            author: author.clone(),
        },
    )
    .unwrap();
    assert_eq!(patch.number, 1);

    // Also create a second patch so patches have #1 and #2, and /issues/2/comments resolves directly to patch #2.
    let _patch2 = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "Second patch".into(),
            description: "second".into(),
            base_branch: "main".into(),
            head_branch: "feat/ci".into(),
            labels: vec![],
            draft: false,
            author: author.clone(),
        },
    )
    .unwrap();
    assert_eq!(CobStore::list_patches(&bare, None).unwrap().len(), 2);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::new();

    // 1. POST & GET commit statuses (both SHA and branch ref).
    let st_resp = http
        .post(format!(
            "{base_url}/api/v1/repos/alice/app/statuses/{}",
            feat_write.commit_oid
        ))
        .header("Authorization", format!("token {tok}"))
        .json(&json!({
            "state": "success",
            "context": "ci/build",
            "target_url": "https://ci.example.com/runs/123",
            "description": "All checks passed",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(st_resp.status().as_u16(), 201);
    let st_json: Value = st_resp.json().await.unwrap();
    assert_eq!(st_json["state"], "success");
    assert_eq!(st_json["context"], "ci/build");
    assert_eq!(st_json["target_url"], "https://ci.example.com/runs/123");

    let warn_resp = http
        .post(format!(
            "{base_url}/api/v1/repos/alice/app/statuses/{}",
            feat_write.commit_oid
        ))
        .bearer_auth(&tok)
        .json(&json!({
            "state": "warning",
            "context": "ci/lint",
            "description": "Minor style warning",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(warn_resp.status().as_u16(), 201);

    let list_by_ref: Value = http
        .get(format!(
            "{base_url}/api/v1/repos/alice/app/commits/feat/ci/statuses"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = list_by_ref.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert!(
        arr.iter()
            .any(|s| s["context"] == "ci/build" && s["state"] == "success")
    );
    assert!(
        arr.iter()
            .any(|s| s["context"] == "ci/lint" && s["state"] == "warning")
    );

    // 2. POST /issues/{index}/comments on issue #1 AND patch #2.
    let ic_resp = http
        .post(format!(
            "{base_url}/api/v1/repos/alice/app/issues/1/comments"
        ))
        .bearer_auth(&tok)
        .json(&json!({ "body": "Confirmed on issue 1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ic_resp.status().as_u16(), 201);
    let ic_json: Value = ic_resp.json().await.unwrap();
    assert_eq!(ic_json["body"], "Confirmed on issue 1");
    assert_eq!(CobStore::get_issue(&bare, "1").unwrap().comments.len(), 1);

    let pc_resp = http
        .post(format!(
            "{base_url}/api/v1/repos/alice/app/issues/2/comments"
        ))
        .bearer_auth(&tok)
        .json(&json!({ "body": "CI report on patch 2" }))
        .send()
        .await
        .unwrap();
    assert_eq!(pc_resp.status().as_u16(), 201);
    assert_eq!(CobStore::get_patch(&bare, "2").unwrap().comments.len(), 1);

    // 3. POST/GET /releases, GET /releases/tags/{tag}, and POST /releases/{id}/assets?external_url=...
    let rel_resp = http
        .post(format!("{base_url}/api/v1/repos/alice/app/releases"))
        .bearer_auth(&tok)
        .json(&json!({
            "tag_name": "v1.0.0",
            "target_commitish": main_write.commit_oid,
            "name": "Release v1.0.0",
            "body": "Initial stable release",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rel_resp.status().as_u16(), 201);
    let rel_json: Value = rel_resp.json().await.unwrap();
    let release_id = rel_json["id"].as_u64().expect("integer release id");
    assert_eq!(rel_json["tag_name"], "v1.0.0");
    assert_eq!(rel_json["name"], "Release v1.0.0");

    let asset_resp = http
        .post(format!(
            "{base_url}/api/v1/repos/alice/app/releases/{release_id}/assets?name=app-linux.tar.gz&external_url=https://artifacts.example.com/v1.0.0/app-linux.tar.gz&sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(asset_resp.status().as_u16(), 201);
    let asset_json: Value = asset_resp.json().await.unwrap();
    assert_eq!(asset_json["name"], "app-linux.tar.gz");
    assert_eq!(
        asset_json["browser_download_url"],
        "https://artifacts.example.com/v1.0.0/app-linux.tar.gz"
    );

    let by_tag: Value = http
        .get(format!(
            "{base_url}/api/v1/repos/alice/app/releases/tags/v1.0.0"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(by_tag["id"].as_u64(), Some(release_id));
    let assets = by_tag["assets"].as_array().unwrap();
    assert_eq!(assets.len(), 1);
    assert_eq!(assets[0]["name"], "app-linux.tar.gz");
    assert_eq!(
        assets[0]["sha256"],
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    let all_releases: Value = http
        .get(format!("{base_url}/api/v1/repos/alice/app/releases"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(all_releases.as_array().unwrap().len(), 1);

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pull_request_webhook_payload_and_allowed_cidrs() {
    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    fs::create_dir_all(&cfg.repos_dir).unwrap();
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, Some("alice@example.com"), true, false)
        .unwrap();

    let bus = EventBus::default();
    let mgr = veco::git::RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    let rp = RepoPath::parse("alice/app").unwrap();
    let rec = mgr.create_repo(&rp, Some(false), None, None).unwrap();

    // Default SSRF guard rejects loopback targets.
    assert!(validate_webhook_url("http://127.0.0.1:9999/hook").is_err());
    let strict_engine = WebhookEngine::new(cfg.clone(), store.clone());
    assert!(
        strict_engine
            .add_webhook(
                &rp,
                "http://127.0.0.1:9999/hook",
                vec!["pull_request".into()],
                None
            )
            .is_err()
    );

    // Start local receiver capturing Gitea webhook headers + body.
    let received: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let rx_clone = Arc::clone(&received);
    let secret = "wh-pr-secret".to_string();
    let sec_clone = secret.clone();

    let hook_app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| {
            let rx = Arc::clone(&rx_clone);
            let sec = sec_clone.clone();
            async move {
                let event = headers
                    .get("x-gitea-event")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let sig = headers
                    .get("x-gitea-signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert_eq!(sig, sign_hmac_sha256(&sec, &body));
                let val: Value = serde_json::from_slice(&body).unwrap();
                rx.lock().await.push((event, val));
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hook_srv = tokio::spawn(async move { axum::serve(listener, hook_app).await.unwrap() });

    // Allow 127.0.0.1/32 via [webhooks] allowed_cidrs without bypassing SSRF globally.
    cfg.webhooks.allowed_cidrs = vec!["127.0.0.1/32".to_string()];
    let engine = WebhookEngine::new(cfg.clone(), store.clone());
    // Still blocks non-whitelisted private ranges.
    assert!(
        engine
            .add_webhook(
                &rp,
                "http://10.0.0.1/hook",
                vec!["pull_request".into()],
                None
            )
            .is_err()
    );
    // Allows explicitly whitelisted loopback CIDR.
    engine
        .add_webhook(
            &rp,
            &format!("http://{addr}/hook"),
            vec!["pull_request".into()],
            Some(secret),
        )
        .unwrap();

    // Seed commits + Radicle patch COB.
    let bare = rp.bare_disk_path(&cfg.repos_dir);
    let author = CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    };
    let c1 = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "a.txt".into(),
            content: b"1\n".to_vec(),
            message: "base".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    create_branch(&bare, "feat/pr", &c1.commit_oid).unwrap();
    let c2 = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat/pr".into(),
            file_path: "b.txt".into(),
            content: b"2\n".to_vec(),
            message: "head".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let patch = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "My PR".into(),
            description: "body".into(),
            base_branch: "main".into(),
            head_branch: "feat/pr".into(),
            labels: vec![],
            draft: false,
            author,
        },
    )
    .unwrap();

    let worker = engine.spawn_event_listener(bus.clone());
    tokio::time::sleep(Duration::from_millis(30)).await;

    for action in ["create", "synchronize", "close"] {
        bus.publish(VecoEvent::CobChanged {
            repo_uuid: rec.uuid,
            kind: "patch".into(),
            object_id: patch.id.clone(),
            action: action.into(),
            actor: "alice".into(),
        });
    }

    for _ in 0..40 {
        if received.lock().await.len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let captured = received.lock().await;
    assert_eq!(
        captured.len(),
        3,
        "expected 3 pull_request webhook deliveries"
    );
    assert_eq!(captured[0].0, "pull_request");
    assert_eq!(captured[0].1["action"], "opened");
    assert_eq!(captured[0].1["number"], patch.number);
    assert_eq!(captured[0].1["pull_request"]["head"]["sha"], c2.commit_oid);
    assert_eq!(captured[0].1["pull_request"]["head"]["ref"], "feat/pr");
    assert_eq!(captured[0].1["pull_request"]["base"]["sha"], c1.commit_oid);
    assert_eq!(captured[0].1["pull_request"]["base"]["ref"], "main");
    assert_eq!(captured[0].1["repository"]["full_name"], "alice/app");

    assert_eq!(captured[1].1["action"], "synchronize");
    assert_eq!(captured[2].1["action"], "closed");

    worker.abort();
    hook_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn internal_revocation_webhook_rejects_previously_valid_jwt() {
    let tmp = tempdir().unwrap();
    let hs512_path = tmp.path().join("hs512.key");
    let (_, hs512_b64) = veco::auth::jwt::keygen_hs512();
    fs::write(&hs512_path, hs512_b64).unwrap();

    let rev_secret = "revocation-hmac-secret-value";
    let rev_secret_path = tmp.path().join("revocation.secret");
    fs::write(&rev_secret_path, format!("{rev_secret}\n")).unwrap();

    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    fs::create_dir_all(&cfg.repos_dir).unwrap();
    cfg.auth.token = Some(TokenAuthConfig {
        hs512_secret_file: Some(hs512_path),
        revocation_webhook_secret_file: Some(rev_secret_path),
        issuer: Some("https://auth.example.com/".into()),
        audience: Some("veco".into()),
        ..TokenAuthConfig::default()
    });

    let store = StateStore::open(&cfg.state_dir).unwrap();
    let state = AppState::try_new(cfg, store, EventBus::default()).unwrap();

    let (user_jwt, user_entry) = state
        .jwt
        .mint_and_record("alice", "cli", None, 3600, false, None, None, None)
        .unwrap();
    let (admin_jwt, _) = state
        .jwt
        .mint_and_record("rootadmin", "admin", None, 3600, true, None, None, None)
        .unwrap();
    let (second_jwt, second_entry) = state
        .jwt
        .mint_and_record("bob", "cli", None, 3600, false, None, None, None)
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::new();

    // Token is initially valid.
    let who = http
        .get(format!("{base_url}/api/v1/auth/whoami"))
        .bearer_auth(&user_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(who.status().as_u16(), 200);

    // Unauthenticated revocation request fails with 401.
    let unauth = http
        .post(format!("{base_url}/api/v1/internal/revocations"))
        .json(&json!({ "jti": user_entry.jti }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    // Invalid HMAC signature fails with 401.
    let body_bytes = serde_json::to_vec(&json!({
        "jti": user_entry.jti,
        "subject": "alice",
        "expires_at": user_entry.expires_at,
    }))
    .unwrap();
    let bad_sig = http
        .post(format!("{base_url}/api/v1/internal/revocations"))
        .header("content-type", "application/json")
        .header(oath::token::REVOCATION_SIGNATURE_HEADER, "sha256=deadbeef")
        .body(body_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sig.status().as_u16(), 401);

    // Valid X-Oath-Signature-256 revokes user_jwt immediately.
    let sig = oath::token::sign_revocation_webhook(rev_secret.as_bytes(), &body_bytes).unwrap();
    let ok_rev = http
        .post(format!("{base_url}/api/v1/internal/revocations"))
        .header("content-type", "application/json")
        .header(oath::token::REVOCATION_SIGNATURE_HEADER, sig)
        .body(body_bytes)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_rev.status().as_u16(), 200);

    let rejected = http
        .get(format!("{base_url}/api/v1/auth/whoami"))
        .bearer_auth(&user_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status().as_u16(), 401);

    // Admin Bearer JWT can also push a revocation without HMAC header.
    let admin_rev = http
        .post(format!("{base_url}/api/v1/internal/revocations"))
        .bearer_auth(&admin_jwt)
        .json(&json!({ "jti": second_entry.jti, "subject": "bob" }))
        .send()
        .await
        .unwrap();
    assert_eq!(admin_rev.status().as_u16(), 200);

    let rejected2 = http
        .get(format!("{base_url}/api/v1/auth/whoami"))
        .bearer_auth(&second_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected2.status().as_u16(), 401);

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn healthz_and_readyz_observability_endpoints() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    fs::create_dir_all(&cfg.repos_dir).unwrap();
    let store = StateStore::open(&cfg.state_dir).unwrap();
    let state = AppState::try_new(cfg.clone(), store, EventBus::default()).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::new();

    let hz = http
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(hz.status().as_u16(), 200);
    let hz_body: Value = hz.json().await.unwrap();
    assert_eq!(hz_body["status"], "ok");
    assert_eq!(hz_body["service"], "veco");
    assert_eq!(hz_body["version"], env!("CARGO_PKG_VERSION"));

    let rz = http.get(format!("{base_url}/readyz")).send().await.unwrap();
    assert_eq!(rz.status().as_u16(), 200);
    let rz_body: Value = rz.json().await.unwrap();
    assert_eq!(rz_body["status"], "ready");

    // Removing repos_dir degrades /readyz to 503 while /healthz remains 200.
    fs::remove_dir_all(&cfg.repos_dir).unwrap();
    let rz_bad = http.get(format!("{base_url}/readyz")).send().await.unwrap();
    assert_eq!(rz_bad.status().as_u16(), 503);
    let rz_bad_body: Value = rz_bad.json().await.unwrap();
    assert_eq!(rz_bad_body["status"], "degraded");

    let hz_still = http
        .get(format!("{base_url}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(hz_still.status().as_u16(), 200);

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn git_lfs_batch_proxy_with_bank_token_file() {
    let tmp = tempdir().unwrap();
    let bank_tok_path = tmp.path().join("bank.token");
    fs::write(&bank_tok_path, "upstream-lfs-bearer-token\n").unwrap();

    let mock_lfs = Router::new().route(
        "/lfs/lfs/alice/app/objects/batch",
        post(|headers: HeaderMap, body: Bytes| async move {
            assert_eq!(
                headers.get("authorization").and_then(|v| v.to_str().ok()),
                Some("Bearer upstream-lfs-bearer-token")
            );
            let req_json: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(req_json["operation"], "download");
            (
                StatusCode::OK,
                [("content-type", "application/vnd.git-lfs+json")],
                serde_json::to_string(&json!({
                    "transfer": "basic",
                    "objects": [{ "oid": "abc", "size": 12 }]
                }))
                .unwrap(),
            )
        }),
    );
    let lfs_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lfs_addr = lfs_listener.local_addr().unwrap();
    let lfs_srv = tokio::spawn(async move { axum::serve(lfs_listener, mock_lfs).await.unwrap() });

    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    fs::create_dir_all(&cfg.repos_dir).unwrap();
    cfg.ci.bank_url = Some(format!("http://{lfs_addr}"));
    cfg.ci.bank_token_file = Some(bank_tok_path);

    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();
    let auth = AuthService::new(store.clone());
    let (pat, _) = auth
        .create_token("alice", "git", vec![TokenScope::RepoRead], None)
        .unwrap();
    let state = AppState::try_new(cfg, store, EventBus::default()).unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("alice/app").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();

    let veco_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let veco_addr = veco_listener.local_addr().unwrap();
    let veco_srv = tokio::spawn(serve_tcp(state, veco_listener));

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let resp = http
        .post(format!(
            "http://{veco_addr}/alice/app.git/info/lfs/objects/batch"
        ))
        .basic_auth("alice", Some(&pat))
        .json(&json!({
            "operation": "download",
            "objects": [{ "oid": "abc", "size": 12 }]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["transfer"], "basic");
    assert_eq!(body["objects"][0]["oid"], "abc");

    veco_srv.abort();
    lfs_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generic_s3_sigv4_backup_upload() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    fs::create_dir_all(&cfg.repos_dir).unwrap();
    let _store = StateStore::open(&cfg.state_dir).unwrap();

    let backup_path = tmp.path().join("veco-snap.tar.gz");
    let report = create_verified_backup(&cfg, &backup_path).unwrap();
    let expected_sha = report.sha256.clone();

    let seen_put = Arc::new(Mutex::new(false));
    let seen_clone = Arc::clone(&seen_put);
    let mock_s3 = Router::new().route(
        "/backups/nightly/veco-snap.tar.gz",
        put(move |headers: HeaderMap, body: Bytes| {
            let seen = Arc::clone(&seen_clone);
            let sha = expected_sha.clone();
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert!(
                    auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIA_TEST/"),
                    "unexpected SigV4 Authorization header: {auth}"
                );
                assert_eq!(
                    headers
                        .get("x-amz-content-sha256")
                        .and_then(|v| v.to_str().ok()),
                    Some(sha.as_str())
                );
                assert!(headers.contains_key("x-amz-date"));
                assert!(!body.is_empty());
                *seen.lock().await = true;
                StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let s3_srv = tokio::spawn(async move { axum::serve(listener, mock_s3).await.unwrap() });

    let ak_path = tmp.path().join("s3.ak");
    let sk_path = tmp.path().join("s3.sk");
    fs::write(&ak_path, "AKIA_TEST\n").unwrap();
    fs::write(&sk_path, "SUPER_SECRET_KEY\n").unwrap();

    let s3_cfg = S3BackupConfig {
        endpoint: format!("http://{addr}"),
        bucket: "backups".into(),
        prefix: "nightly".into(),
        region: "us-east-1".into(),
        force_path_style: true,
        access_key_file: Some(ak_path),
        secret_key_file: Some(sk_path),
        credentials_url: None,
        token_file: None,
        ..Default::default()
    };

    let uri = upload_backup_to_s3(&s3_cfg, &backup_path, &report.sha256)
        .await
        .unwrap();
    assert_eq!(uri, "s3://backups/nightly/veco-snap.tar.gz");
    assert!(*seen_put.lock().await);

    s3_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multipart_release_asset_upload_download_and_percent2f_nested_repo() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    fs::create_dir_all(&cfg.repos_dir).unwrap();
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user(
            "alice",
            Some("Alice"),
            Some("alice@example.com"),
            true,
            false,
        )
        .unwrap();
    let auth = AuthService::new(store.clone());
    let (tok, _) = auth
        .create_token("alice", "rel", vec![TokenScope::Admin], None)
        .unwrap();

    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    let rp = RepoPath::parse("alice/team/app").unwrap();
    state
        .repos
        .create_repo(&rp, Some(false), Some("nested"), None)
        .unwrap();

    let bare = rp.bare_disk_path(&cfg.repos_dir);
    let author = CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    };
    let c1 = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# nested\n".to_vec(),
            message: "init".into(),
            author,
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::new();

    // Create release via URL-encoded `%2F` nested repo path.
    let rel_resp = http
        .post(format!("{base_url}/api/v1/repos/alice%2Fteam/app/releases"))
        .bearer_auth(&tok)
        .json(&json!({
            "tag_name": "v1.0.0",
            "target_commitish": c1.commit_oid,
            "name": "v1.0.0",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rel_resp.status().as_u16(), 201);
    let rel_json: Value = rel_resp.json().await.unwrap();
    let rel_id = rel_json["id"].as_u64().unwrap();

    // Upload binary release asset via multipart/form-data.
    let payload_bytes = b"binary-tarball-payload-0123456789".to_vec();
    let boundary = "veco-test-boundary-999";
    let mut mp = Vec::new();
    mp.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    mp.extend_from_slice(
        b"Content-Disposition: form-data; name=\"attachment\"; filename=\"app-v1.tar.gz\"\r\n",
    );
    mp.extend_from_slice(b"Content-Type: application/gzip\r\n\r\n");
    mp.extend_from_slice(&payload_bytes);
    mp.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let up_resp = http
        .post(format!(
            "{base_url}/api/v1/repos/alice%2Fteam/app/releases/{rel_id}/assets?name=app-v1.tar.gz"
        ))
        .bearer_auth(&tok)
        .header(
            "content-type",
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(mp)
        .send()
        .await
        .unwrap();
    assert_eq!(up_resp.status().as_u16(), 201);
    let up_json: Value = up_resp.json().await.unwrap();
    assert_eq!(up_json["name"], "app-v1.tar.gz");
    assert_eq!(up_json["size"].as_u64(), Some(payload_bytes.len() as u64));
    let expected_sha = up_json["sha256"].as_str().unwrap().to_string();
    assert_eq!(expected_sha.len(), 64);

    // Verify file persisted under <state_dir>/release_assets/<repo>/<tag>/<name>.
    let stored_path = cfg
        .state_dir
        .join("release_assets/alice/team/app/v1.0.0/app-v1.tar.gz");
    assert_eq!(fs::read(&stored_path).unwrap(), payload_bytes);

    // Download asset back via GET /api/v1/repos/.../releases/{id}/assets/{name}.
    let dl_resp = http
        .get(format!(
            "{base_url}/api/v1/repos/alice%2Fteam/app/releases/{rel_id}/assets/app-v1.tar.gz"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert_eq!(dl_resp.status().as_u16(), 200);
    assert_eq!(
        dl_resp
            .headers()
            .get("x-checksum-sha256")
            .and_then(|v| v.to_str().ok()),
        Some(expected_sha.as_str())
    );
    assert_eq!(
        dl_resp.bytes().await.unwrap().as_ref(),
        payload_bytes.as_slice()
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ci_patch_change_trigger_and_gitea_webhook_format() {
    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    fs::create_dir_all(&cfg.repos_dir).unwrap();
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, Some("alice@example.com"), true, false)
        .unwrap();
    let bus = EventBus::default();
    let mgr = veco::git::RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    let rp = RepoPath::parse("alice/app").unwrap();
    mgr.create_repo(&rp, Some(false), None, None).unwrap();

    let bare = rp.bare_disk_path(&cfg.repos_dir);
    let author = CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    };
    let c1 = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "a.txt".into(),
            content: b"1\n".to_vec(),
            message: "base".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    create_branch(&bare, "feat/ci", &c1.commit_oid).unwrap();
    let c2 = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat/ci".into(),
            file_path: "b.txt".into(),
            content: b"2\n".to_vec(),
            message: "head".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let patch = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "CI patch".into(),
            description: "desc".into(),
            base_branch: "main".into(),
            head_branch: "feat/ci".into(),
            labels: vec![],
            draft: false,
            author,
        },
    )
    .unwrap();

    // 1. cast_v1 patch trigger sends kind="change" with change.{id,base_ref,head_ref}.
    let seen_change: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let seen_ch_clone = Arc::clone(&seen_change);
    let seen_hook: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_hk_clone = Arc::clone(&seen_hook);
    let hook_secret = "ci-hook-secret".to_string();
    let hs_clone = hook_secret.clone();

    let ci_app = Router::new()
        .route(
            "/api/v1/repos/alice/app/triggers",
            post(move |axum::Json(body): axum::Json<Value>| {
                let s = Arc::clone(&seen_ch_clone);
                async move {
                    *s.lock().await = Some(body);
                    (
                        StatusCode::ACCEPTED,
                        axum::Json(json!({ "run_id": "r-change-1" })),
                    )
                }
            }),
        )
        .route(
            "/gitea-hook",
            post(move |headers: HeaderMap, body: Bytes| {
                let s = Arc::clone(&seen_hk_clone);
                let sec = hs_clone.clone();
                async move {
                    let ev = headers
                        .get("x-gitea-event")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    let sig = headers
                        .get("x-gitea-signature")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    assert_eq!(sig, sign_hmac_sha256(&sec, &body));
                    let val: Value = serde_json::from_slice(&body).unwrap();
                    s.lock().await.push((ev, val));
                    StatusCode::ACCEPTED
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, ci_app).await.unwrap() });

    cfg.ci.cast_url = Some(format!("http://{addr}"));
    let ci = veco::ci::CiEngine::new(cfg.clone(), store.clone(), bus.clone());
    let pull_ref = format!("refs/pull/{}/head", patch.number);
    let rep = ci
        .trigger(&rp, &c2.commit_oid, &pull_ref, "alice")
        .await
        .unwrap();
    assert!(rep.triggered);
    let ch_body = seen_change
        .lock()
        .await
        .clone()
        .expect("change trigger body");
    assert_eq!(ch_body["kind"], "change");
    assert_eq!(ch_body["ref"], pull_ref);
    assert_eq!(ch_body["commit"], c2.commit_oid);
    assert_eq!(ch_body["change"]["id"], patch.number.to_string());
    assert_eq!(ch_body["change"]["base_ref"], "refs/heads/main");
    assert_eq!(ch_body["change"]["head_ref"], "refs/heads/feat/ci");

    // 2. gitea_webhook trigger format delivers signed Gitea push + pull_request webhooks.
    let tok_path = tmp.path().join("ci.secret");
    fs::write(&tok_path, format!("{hook_secret}\n")).unwrap();
    let mut wh_cfg = cfg;
    wh_cfg.ci.cast_url = Some(format!("http://{addr}/gitea-hook"));
    wh_cfg.ci.cast_token_file = Some(tok_path);
    wh_cfg.ci.trigger_format = Some("gitea_webhook".into());
    let wh_ci = veco::ci::CiEngine::new(wh_cfg, store, bus);
    assert!(
        wh_ci
            .trigger(&rp, &c1.commit_oid, "refs/heads/main", "alice")
            .await
            .unwrap()
            .triggered
    );
    assert!(
        wh_ci
            .trigger(&rp, &c2.commit_oid, &pull_ref, "alice")
            .await
            .unwrap()
            .triggered
    );
    let hooks = seen_hook.lock().await;
    assert_eq!(hooks.len(), 2);
    assert_eq!(hooks[0].0, "push");
    assert_eq!(hooks[0].1["after"], c1.commit_oid);
    assert_eq!(hooks[1].0, "pull_request");
    assert_eq!(hooks[1].1["number"], patch.number);
    assert_eq!(hooks[1].1["pull_request"]["head"]["sha"], c2.commit_oid);

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generic_lfs_config_section_and_ssh_keys_health_error_envelope() {
    let tmp = tempdir().unwrap();
    let lfs_tok_path = tmp.path().join("lfs.token");
    fs::write(&lfs_tok_path, "generic-lfs-token\n").unwrap();

    let mock_lfs = Router::new().route(
        "/blobs/lfs/alice/app/objects/batch",
        post(|headers: HeaderMap| async move {
            assert_eq!(
                headers.get("authorization").and_then(|v| v.to_str().ok()),
                Some("Bearer generic-lfs-token")
            );
            (
                StatusCode::OK,
                [("content-type", "application/vnd.git-lfs+json")],
                r#"{"transfer":"basic","objects":[]}"#,
            )
        }),
    );
    let lfs_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let lfs_addr = lfs_listener.local_addr().unwrap();
    let lfs_srv = tokio::spawn(async move { axum::serve(lfs_listener, mock_lfs).await.unwrap() });

    // Configure ONLY generic [lfs] (no ci.bank_* fields).
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    fs::create_dir_all(&cfg.repos_dir).unwrap();
    cfg.lfs.endpoint = Some(format!("http://{lfs_addr}"));
    cfg.lfs.cache = Some("blobs".into());
    cfg.lfs.token_file = Some(lfs_tok_path);

    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();
    let auth = AuthService::new(store.clone());
    let (admin_pat, _) = auth
        .create_token("alice", "admin", vec![TokenScope::Admin], None)
        .unwrap();
    let state = AppState::try_new(cfg, store, EventBus::default()).unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("alice/app").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::new();

    // 1. Generic [lfs] endpoint proxies LFS batch cleanly.
    let lfs_resp = http
        .post(format!("{base_url}/alice/app.git/info/lfs/objects/batch"))
        .basic_auth("alice", Some(&admin_pat))
        .json(&json!({ "operation": "download", "objects": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(lfs_resp.status().as_u16(), 200);

    // 2. /health alias matches /healthz.
    let health = http.get(format!("{base_url}/health")).send().await.unwrap();
    assert_eq!(health.status().as_u16(), 200);
    let h_json: Value = health.json().await.unwrap();
    assert_eq!(h_json["status"], "ok");
    assert_eq!(h_json["service"], "veco");

    // 3. Normalized /api/v1/auth/ssh-keys: GET returns {"ssh_keys":[...]} and DELETE returns 204.
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&[77u8; 32]);
    let pub_line = ssh_key::PublicKey::from(kp.public).to_openssh().unwrap();
    let add_resp = http
        .post(format!("{base_url}/api/v1/auth/ssh-keys"))
        .bearer_auth(&admin_pat)
        .json(&json!({ "name": "laptop", "public_key": pub_line }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_resp.status().as_u16(), 201);
    let key_id = add_resp.json::<Value>().await.unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    let list_json: Value = http
        .get(format!("{base_url}/api/v1/auth/ssh-keys"))
        .bearer_auth(&admin_pat)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_json["ssh_keys"].as_array().unwrap().len(), 1);

    let del_resp = http
        .delete(format!("{base_url}/api/v1/auth/ssh-keys/{key_id}"))
        .bearer_auth(&admin_pat)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status().as_u16(), 204);
    assert!(del_resp.bytes().await.unwrap().is_empty());

    // 4. Uniform JSON error envelope includes {"error":"<code>","message":"<detail>"}.
    let err_resp = http
        .get(format!("{base_url}/api/v1/auth/whoami"))
        .send()
        .await
        .unwrap();
    assert_eq!(err_resp.status().as_u16(), 401);
    let err_json: Value = err_resp.json().await.unwrap();
    assert_eq!(err_json["error"], "unauthorized");
    assert!(err_json["message"].as_str().is_some_and(|s| !s.is_empty()));

    srv.abort();
    lfs_srv.abort();
}
