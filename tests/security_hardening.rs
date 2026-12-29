//! Security hardening, trust-boundary, deploy-key, Unix-socket, and concurrency integration tests.

use std::fs;
use std::process::Command;
use std::sync::Arc;

use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use veco::acl::{BranchRequirements, Policy};
use veco::auth::{AuthService, Principal};
use veco::config::VecoConfig;
use veco::events::{EventBus, RefUpdate, VecoEvent};
use veco::git::RepoManager;
use veco::git::merge::{MergeRequest, MergeStrategy, merge_branches};
use veco::git::write::{
    CommitAuthor, FileWriteRequest, create_branch, validate_ref_short_name, write_file_in_bare_repo,
};
use veco::hooks::pre_receive::check_pre_receive;
use veco::http::{AppState, serve_tcp, serve_unix};
use veco::mirror::{MirrorEngine, validate_remote_url};
use veco::path::RepoPath;
use veco::radicle::CobStore;
use veco::ssh::{VecoSshServer, format_authorized_keys};
use veco::store::{MirrorDirection, OrgVisibility, StateStore, TokenScope};
use veco::webhooks::{is_blocked_ssrf_ip, validate_webhook_url};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_authorization_redaction_and_escalation_guards() {
    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.server.max_upload_bytes = 64;
    let store = StateStore::open(&cfg.state_dir).unwrap();

    store
        .create_user(
            "admin",
            Some("Admin"),
            Some("admin@internal.local"),
            true,
            false,
        )
        .unwrap();
    store
        .create_user(
            "alice",
            Some("Alice"),
            Some("alice@private.local"),
            false,
            false,
        )
        .unwrap();
    store
        .create_user("bob", Some("Bob"), Some("bob@private.local"), false, false)
        .unwrap();
    store
        .create_org("puborg", None, None, OrgVisibility::Public, Some("alice"))
        .unwrap();
    store
        .create_org("limorg", None, None, OrgVisibility::Limited, Some("alice"))
        .unwrap();
    store
        .create_org("privorg", None, None, OrgVisibility::Private, Some("alice"))
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (admin_full_tok, _) = auth
        .create_token("admin", "full", vec![TokenScope::Admin], None)
        .unwrap();
    let (admin_ro_tok, _) = auth
        .create_token("admin", "ro", vec![TokenScope::RepoRead], None)
        .unwrap();
    let (alice_rw_tok, _) = auth
        .create_token(
            "alice",
            "rw",
            vec![TokenScope::RepoRead, TokenScope::RepoWrite],
            None,
        )
        .unwrap();
    let (bob_rw_tok, _) = auth
        .create_token(
            "bob",
            "rw",
            vec![TokenScope::RepoRead, TokenScope::RepoWrite],
            None,
        )
        .unwrap();

    let bus = EventBus::default();
    let state = AppState::new(cfg.clone(), store.clone(), bus.clone());

    state
        .repos
        .create_repo(
            &RepoPath::parse("alice/pubrepo").unwrap(),
            Some(false),
            None,
            None,
        )
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("alice/secret/privrepo").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();
    let trashed = state
        .repos
        .trash_repo(&RepoPath::parse("alice/secret/privrepo").unwrap(), "alice")
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("alice/secret/privrepo2").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));
    let http = reqwest::Client::new();

    // 1. PAT privilege escalation blocked: read-only/write PATs cannot mint admin PATs.
    let esc1 = http
        .post(format!("{base}/api/v1/veco/tokens"))
        .bearer_auth(&alice_rw_tok)
        .json(&serde_json::json!({ "name": "escalated", "scopes": ["admin"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(esc1.status(), 403);

    let esc2 = http
        .post(format!("{base}/api/v1/veco/tokens"))
        .bearer_auth(&admin_ro_tok)
        .json(&serde_json::json!({ "name": "escalated", "scopes": ["admin"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(esc2.status(), 403);

    // Admin PAT with Admin scope can mint tokens, and token hash is never leaked.
    let minted = http
        .post(format!("{base}/api/v1/veco/tokens"))
        .bearer_auth(&admin_full_tok)
        .json(&serde_json::json!({ "name": "ok-tok", "scopes": ["repo:read"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(minted.status(), 201);
    let minted_json: serde_json::Value = minted.json().await.unwrap();
    assert!(minted_json["record"].get("hash").is_none());

    let listed_tokens: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/tokens"))
        .bearer_auth(&admin_full_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for tok in listed_tokens.as_array().unwrap() {
        assert!(
            tok.get("hash").is_none(),
            "token hash must never be exposed"
        );
    }

    // Admin's read-only PAT cannot read admin endpoints (policy, stats, doctor).
    for ep in [
        "/api/v1/veco/acl/policy",
        "/api/v1/veco/stats",
        "/api/v1/veco/doctor",
    ] {
        let r = http
            .get(format!("{base}{ep}"))
            .bearer_auth(&admin_ro_tok)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403, "expected 403 for read-only PAT on {ep}");
    }

    // 2. Org visibility enforcement.
    let anon_orgs: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/orgs"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let anon_names: Vec<&str> = anon_orgs
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["name"].as_str())
        .collect();
    assert_eq!(anon_names, vec!["puborg"]);

    assert_eq!(
        http.get(format!("{base}/api/v1/veco/orgs/privorg"))
            .bearer_auth(&bob_rw_tok)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/orgs/limorg"))
            .bearer_auth(&bob_rw_tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/orgs/privorg"))
            .bearer_auth(&alice_rw_tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 3. Folder listing hides private folders/repos from anonymous callers.
    let anon_folders: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/folders?path=alice"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let folder_names: Vec<&str> = anon_folders
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["name"].as_str())
        .collect();
    assert_eq!(folder_names, vec!["pubrepo"]);

    // 4. User email/admin PII redacted from anonymous callers.
    let anon_user: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/users/alice"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(anon_user["username"], "alice");
    assert!(anon_user.get("email").is_none());
    assert!(anon_user.get("is_admin").is_none());

    // 5. Cross-owner trash restore hijack blocked.
    let hijack = http
        .post(format!("{base}/api/v1/veco/trash/{}/restore", trashed.id))
        .bearer_auth(&bob_rw_tok)
        .json(&serde_json::json!({ "to": "bob/stolen" }))
        .send()
        .await
        .unwrap();
    assert_eq!(hijack.status(), 403);

    // 6. Cross-user acl/check blocked for non-admin, self-check allowed.
    let probe_other = http
        .post(format!("{base}/api/v1/veco/acl/check"))
        .bearer_auth(&bob_rw_tok)
        .json(&serde_json::json!({
            "principal": "alice",
            "action": "repo:read",
            "path": "alice/secret/privrepo2"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(probe_other.status(), 403);

    let probe_self = http
        .post(format!("{base}/api/v1/veco/acl/check"))
        .bearer_auth(&bob_rw_tok)
        .json(&serde_json::json!({
            "principal": "bob",
            "action": "repo:read",
            "path": "alice/pubrepo"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(probe_self.status(), 200);

    // 7. Internal event ingestion blocked over TCP.
    let ext_event = http
        .post(format!("{base}/api/v1/veco/internal/event"))
        .bearer_auth(&admin_full_tok)
        .json(&VecoEvent::RepoCreated {
            repo_uuid: uuid::Uuid::new_v4(),
            repo_path: "alice/fake".into(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(ext_event.status(), 403);

    // 8. Smart HTTP Content-Length exceeding max_upload_bytes returns 413 immediately.
    let too_big = http
        .post(format!("{base}/alice/pubrepo.git/git-upload-pack"))
        .body(vec![b'x'; 256])
        .send()
        .await
        .unwrap();
    assert_eq!(too_big.status(), 413);

    // 9. Repo mirrors & webhooks endpoints require authentication (401) and repo admin rights (403).
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/repo/alice/pubrepo/-/mirrors"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/repo/alice/pubrepo/-/webhooks"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/repo/alice/pubrepo/-/mirrors"))
            .bearer_auth(&bob_rw_tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/repo/alice/pubrepo/-/webhooks"))
            .bearer_auth(&bob_rw_tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    srv.abort();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unix_socket_permissions_external_login_and_internal_event_bus() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.auth.external_login = true;
    cfg.auth.trusted_unix_socket = true;
    cfg.auth.admin_group = "git_admins".into();

    let store = StateStore::open(&cfg.state_dir).unwrap();
    let bus = EventBus::default();
    let mut rx = bus.subscribe();
    let state = AppState::new(cfg.clone(), store.clone(), bus);

    let sock = cfg.server.unix_socket.clone();
    let sock_for_srv = sock.clone();
    let srv = tokio::spawn(async move { serve_unix(state, &sock_for_srv).await.unwrap() });

    // Wait briefly for Unix socket bind.
    for _ in 0..40 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(sock.exists());

    let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660, "Unix socket must be mode 0660");

    // Verify external login headers over trusted Unix socket auto-provision admin.
    let mut stream = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let req = concat!(
        "GET /api/v1/veco/whoami HTTP/1.1\r\n",
        "Host: localhost\r\n",
        "X-Forwarded-Preferred-Username: kanidm_user\r\n",
        "X-Forwarded-Groups: git_admins,devs\r\n",
        "Connection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(resp.contains("200 OK"), "resp: {resp}");
    assert!(resp.contains("\"username\":\"kanidm_user\""));
    assert!(resp.contains("\"is_admin\":true"));

    // Verify internal hook event ingestion works over Unix socket and publishes to EventBus.
    let ev = VecoEvent::Push {
        repo_uuid: uuid::Uuid::new_v4(),
        repo_path: "kanidm_user/app".into(),
        actor: "user:kanidm_user".into(),
        updates: vec![RefUpdate {
            old_oid: "0".repeat(40),
            new_oid: "1".repeat(40),
            ref_name: "refs/heads/main".into(),
        }],
        ci_skip: false,
        push_options: Vec::new(),
    };
    let body = serde_json::to_vec(&ev).unwrap();
    let mut stream2 = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let req2 = format!(
        "POST /api/v1/veco/internal/event HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream2.write_all(req2.as_bytes()).await.unwrap();
    stream2.write_all(&body).await.unwrap();
    let mut resp2 = String::new();
    stream2.read_to_string(&mut resp2).await.unwrap();
    assert!(resp2.contains("202 Accepted"), "resp2: {resp2}");

    let received = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(received, VecoEvent::Push { repo_path, .. } if repo_path == "kanidm_user/app")
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deploy_key_ssh_isolation_and_transfer_revocation() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, None, false, false)
        .unwrap();
    store.create_user("bob", None, None, false, false).unwrap();

    let bus = EventBus::default();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    let r1 = mgr
        .create_repo(
            &RepoPath::parse("alice/r1").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();
    let _r2 = mgr
        .create_repo(
            &RepoPath::parse("alice/r2").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();

    // Seed an initial commit on r1.
    let author = CommitAuthor {
        name: "Alice".into(),
        email: "alice@example.com".into(),
    };
    write_file_in_bare_repo(
        &RepoPath::parse("alice/r1")
            .unwrap()
            .bare_disk_path(&cfg.repos_dir),
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "init.txt".into(),
            content: b"hello\n".to_vec(),
            message: "init".into(),
            author,
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let ro_key = tmp.path().join("deploy_ro");
    let rw_key = tmp.path().join("deploy_rw");
    for k in [&ro_key, &rw_key] {
        assert!(
            Command::new("ssh-keygen")
                .args(["-t", "ed25519", "-N", "", "-f", k.to_str().unwrap(), "-q"])
                .status()
                .unwrap()
                .success()
        );
    }

    let auth = AuthService::new(store.clone());
    auth.add_deploy_key(
        r1.uuid,
        "ro",
        &fs::read_to_string(tmp.path().join("deploy_ro.pub")).unwrap(),
        false,
    )
    .unwrap();
    auth.add_deploy_key(
        r1.uuid,
        "rw",
        &fs::read_to_string(tmp.path().join("deploy_rw.pub")).unwrap(),
        true,
    )
    .unwrap();

    let veco_bin = env!("CARGO_BIN_EXE_veco");
    // SAFETY: test configures hook binary path.
    unsafe { std::env::set_var("VECO_HOOK_BIN", veco_bin) };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ssh_task =
        tokio::spawn(VecoSshServer::new(cfg.clone(), store.clone(), bus).serve_on(listener));

    let ssh_cmd = |key: &std::path::Path| {
        format!(
            "ssh -i {} -p {} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes",
            key.display(),
            port
        )
    };

    // RO deploy key can clone r1, cannot clone r2, cannot push r1.
    let wt1 = tmp.path().join("wt1");
    assert!(
        Command::new("git")
            .env("GIT_SSH_COMMAND", ssh_cmd(&ro_key))
            .args([
                "clone",
                &format!("ssh://veco@127.0.0.1:{port}/alice/r1.git"),
                wt1.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success()
    );
    let wt2 = tmp.path().join("wt2");
    assert!(
        !Command::new("git")
            .env("GIT_SSH_COMMAND", ssh_cmd(&ro_key))
            .args([
                "clone",
                &format!("ssh://veco@127.0.0.1:{port}/alice/r2.git"),
                wt2.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success(),
        "deploy key bound to r1 must not read r2"
    );

    Command::new("git")
        .current_dir(&wt1)
        .args(["config", "user.name", "Bot"])
        .status()
        .unwrap();
    Command::new("git")
        .current_dir(&wt1)
        .args(["config", "user.email", "bot@example.com"])
        .status()
        .unwrap();
    fs::write(wt1.join("a.txt"), "change\n").unwrap();
    Command::new("git")
        .current_dir(&wt1)
        .args(["add", "."])
        .status()
        .unwrap();
    Command::new("git")
        .current_dir(&wt1)
        .args(["commit", "-m", "bot commit"])
        .status()
        .unwrap();

    assert!(
        !Command::new("git")
            .env("GIT_SSH_COMMAND", ssh_cmd(&ro_key))
            .current_dir(&wt1)
            .args(["push", "origin", "HEAD:refs/heads/dev"])
            .status()
            .unwrap()
            .success(),
        "read-only deploy key must not push"
    );

    // RW deploy key CAN push to refs/heads/dev on r1.
    assert!(
        Command::new("git")
            .env("GIT_SSH_COMMAND", ssh_cmd(&rw_key))
            .current_dir(&wt1)
            .args(["push", "origin", "HEAD:refs/heads/dev"])
            .status()
            .unwrap()
            .success(),
        "writable deploy key should push to non-protected branch"
    );

    // Transferring r1 from alice -> bob revokes all deploy keys on r1 immediately.
    mgr.move_repo(
        &RepoPath::parse("alice/r1").unwrap(),
        &RepoPath::parse("bob/r1").unwrap(),
    )
    .unwrap();
    assert!(
        !Command::new("git")
            .env("GIT_SSH_COMMAND", ssh_cmd(&rw_key))
            .args([
                "ls-remote",
                &format!("ssh://veco@127.0.0.1:{port}/bob/r1.git"),
            ])
            .status()
            .unwrap()
            .success(),
        "transferred repo must have revoked deploy keys"
    );

    ssh_task.abort();
}

#[test]
fn injection_ssrf_signed_commits_and_concurrent_cob_hardening() {
    // 1. Mirror URL and ref name injection guards.
    for bad_url in [
        "",
        "-u /bin/sh",
        "--upload-pack=id",
        "ext::sh -c id",
        "fd::1",
        "https://example.com/\nfoo",
    ] {
        assert!(
            validate_remote_url(bad_url).is_err(),
            "expected reject for {bad_url}"
        );
    }
    assert!(validate_remote_url("git@github.com:bresilla/veco.git").is_ok());

    for bad_ref in [
        "",
        "-flag",
        "a..b",
        "a@{0}",
        "a~1",
        "a^2",
        "a:b",
        "a?b",
        "a*b",
        ".hidden",
        "dir/.hidden",
        "branch.lock",
        "trailing.",
    ] {
        assert!(
            validate_ref_short_name(bad_ref).is_err(),
            "expected reject for {bad_ref}"
        );
    }
    assert!(validate_ref_short_name("feat/v1.0-alpha_2").is_ok());

    // 2. IPv4-mapped IPv6 and CGNAT SSRF guards.
    assert!(is_blocked_ssrf_ip("::ffff:127.0.0.1".parse().unwrap()));
    assert!(is_blocked_ssrf_ip("100.64.0.1".parse().unwrap()));
    assert!(validate_webhook_url("http://[::ffff:127.0.0.1]/hook").is_err());

    // 3. authorized_keys injection guard.
    let tmp = tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("state")).unwrap();
    assert!(format_authorized_keys(&store, "/bin/veco\nssh-ed25519 AAAA").is_err());
    assert!(format_authorized_keys(&store, "/bin/\"bad\"/veco").is_err());

    // 4. Signed commit enforcement in merge and pre-receive.
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state2"));
    let store2 = StateStore::open(&cfg.state_dir).unwrap();
    store2
        .create_user("alice", None, None, false, false)
        .unwrap();
    let mgr = RepoManager::new(cfg.clone(), store2.clone(), EventBus::default());
    let rp = RepoPath::parse("alice/signed").unwrap();
    mgr.create_repo(&rp, Some(false), None, None).unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);
    let author = CommitAuthor {
        name: "Alice".into(),
        email: "alice@example.com".into(),
    };
    let c1 = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "a.txt".into(),
            content: b"1\n".to_vec(),
            message: "unsigned".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    create_branch(&bare, "feat/u", "main").unwrap();
    let c2 = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat/u".into(),
            file_path: "b.txt".into(),
            content: b"2\n".to_vec(),
            message: "unsigned feat".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let merge_err = merge_branches(
        &bare,
        &MergeRequest {
            base_branch: "main".into(),
            head_rev: "feat/u".into(),
            strategy: MergeStrategy::Merge,
            message: "merge".into(),
            author: author.clone(),
            expected_base_oid: None,
            requirements: BranchRequirements {
                require_approvals: 0,
                require_ci: false,
                require_signed_commits: true,
                require_codeowners: false,
                commit_message_regex: None,
                commit_message_regexes: Vec::new(),
            },
            approvals: 0,
            ci_statuses: vec![],
            signature_store: None,
        },
    )
    .unwrap_err();
    assert_eq!(merge_err.http_status(), 403);

    // Pre-receive also rejects unsigned commits when policy requires signatures.
    let signed_policy = Policy::from_toml(
        r#"
[[rules]]
id = "owner-all"
principals = ["$OWNER"]
paths = ["**"]
actions = ["*"]
effect = "allow"

[[rules]]
id = "require-sig"
principals = ["*"]
paths = ["**"]
refs = ["refs/heads/main"]
actions = ["ref:push"]
require_signed_commits = true
"#,
    )
    .unwrap();
    signed_policy.save(&cfg.policy_path()).unwrap();
    let pre_err = check_pre_receive(
        &cfg,
        &store2,
        &bare,
        &rp,
        &Principal::User {
            username: "alice".into(),
            is_admin: false,
            token_scopes: None,
            repo_grants: None,
        },
        &[RefUpdate {
            old_oid: c1.commit_oid,
            new_oid: c2.commit_oid,
            ref_name: "refs/heads/main".into(),
        }],
    )
    .unwrap_err();
    assert_eq!(pre_err.http_status(), 403);

    // MirrorEngine::add_mirror rejects malicious URLs.
    let mirror = MirrorEngine::new(cfg.clone(), store2);
    assert!(
        mirror
            .add_mirror(&rp, "evil", "ext::sh -c id", MirrorDirection::Push)
            .is_err()
    );

    // 5. Concurrent Radicle COB comments via CAS retries.
    let issue =
        CobStore::create_issue(&bare, "Concurrent issue", "", vec![], vec![], &author).unwrap();
    let bare_arc = Arc::new(bare);
    let id_arc = Arc::new(issue.id);
    let mut handles = Vec::new();
    for i in 0..5 {
        let b = Arc::clone(&bare_arc);
        let id = Arc::clone(&id_arc);
        handles.push(std::thread::spawn(move || {
            let a = CommitAuthor {
                name: format!("user{i}"),
                email: format!("user{i}@example.com"),
            };
            CobStore::comment_issue(&b, &id, &format!("comment {i}"), None, &a)
        }));
    }
    let mut ok_count = 0usize;
    for h in handles {
        if h.join().unwrap().is_ok() {
            ok_count += 1;
        }
    }
    assert!(ok_count >= 1);
    let final_issue = CobStore::get_issue(&bare_arc, &id_arc).unwrap();
    assert_eq!(final_issue.comments.len(), ok_count);
}
