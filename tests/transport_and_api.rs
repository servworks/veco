//! End-to-end integration tests for Smart HTTP Git, russh SSH server, hooks, and `/api/v1/*` APIs.

use std::fs;
use std::process::Command;

use flate2::Compression;
use flate2::write::GzEncoder;
use std::io::Write;
use tempfile::tempdir;

use veco::auth::AuthService;
use veco::cli::client::RemoteClient;
use veco::config::VecoConfig;
use veco::events::EventBus;
use veco::git::RepoManager;
use veco::http::{AppState, serve_tcp};
use veco::path::RepoPath;
use veco::ssh::VecoSshServer;
use veco::store::{OrgVisibility, StateStore, TokenScope};

fn configure_git_identity(wt: &std::path::Path) {
    for (k, v) in [("user.name", "Alice"), ("user.email", "alice@example.com")] {
        assert!(
            Command::new("git")
                .current_dir(wt)
                .args(["config", k, v])
                .status()
                .unwrap()
                .success()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smart_http_git_clone_push_hooks_pat_scopes_and_compat_api() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user(
            "alice",
            Some("Alice"),
            Some("alice@example.com"),
            false,
            false,
        )
        .unwrap();
    store
        .create_org("acme", None, None, OrgVisibility::Public, Some("alice"))
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (rw_token, _) = auth
        .create_token(
            "alice",
            "rw",
            vec![
                TokenScope::RepoRead,
                TokenScope::RepoWrite,
                TokenScope::IssueWrite,
            ],
            None,
        )
        .unwrap();
    let (ro_token, _) = auth
        .create_token("alice", "ro", vec![TokenScope::RepoRead], None)
        .unwrap();

    // Point hook shims to the compiled `veco` binary.
    let veco_bin = env!("CARGO_BIN_EXE_veco");
    // SAFETY: integration test runs with a single bin path for hooks.
    unsafe { std::env::set_var("VECO_HOOK_BIN", veco_bin) };

    let bus = EventBus::default();
    let state = AppState::new(cfg.clone(), store.clone(), bus.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let server_task = tokio::spawn(serve_tcp(state.clone(), listener));

    // 1. Test /api/v1/* Gitea-compat shim endpoints.
    let http = reqwest::Client::new();
    let user_resp: serde_json::Value = http
        .get(format!("{base_url}/api/v1/user"))
        .header("Authorization", format!("token {rw_token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(user_resp["username"], "alice");

    let created_user_repo = http
        .post(format!("{base_url}/api/v1/user/repos"))
        .header("Authorization", format!("Bearer {rw_token}"))
        .json(&serde_json::json!({ "name": "demo", "description": "smart http test", "private": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_user_repo.status(), 201);

    let created_org_repo = http
        .post(format!("{base_url}/api/v1/orgs/acme/repos"))
        .header("Authorization", format!("Bearer {rw_token}"))
        .json(&serde_json::json!({ "name": "robot", "private": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_org_repo.status(), 201);

    let search_resp: serde_json::Value = http
        .get(format!("{base_url}/api/v1/repos/search?q=demo"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(search_resp["data"].as_array().unwrap().len(), 1);

    let info_resp: serde_json::Value = http
        .get(format!("{base_url}/api/v1/repos/alice/demo"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_resp["full_name"], "alice/demo");
    assert_eq!(info_resp["ssh_url"], "ssh://veco@localhost/alice/demo.git");

    // Create & patch an issue via Gitea-compat shim (backed by native Radicle COB!).
    let issue_created: serde_json::Value = http
        .post(format!("{base_url}/api/v1/repos/alice/demo/issues"))
        .bearer_auth(&rw_token)
        .json(&serde_json::json!({ "title": "First COB issue", "body": "Via compat API" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(issue_created["number"], 1);
    assert_eq!(issue_created["state"], "open");

    let issue_patched: serde_json::Value = http
        .patch(format!("{base_url}/api/v1/repos/alice/demo/issues/1"))
        .bearer_auth(&rw_token)
        .json(&serde_json::json!({ "state": "closed" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(issue_patched["state"], "closed");

    // 2. Real `git clone` and `git push` over Smart HTTP with PAT.
    let wt = tmp.path().join("wt_http");
    let clone_url = format!("http://alice:{rw_token}@{addr}/alice/demo.git");
    assert!(
        Command::new("git")
            .args(["clone", &clone_url, wt.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    configure_git_identity(&wt);
    fs::write(wt.join("hello.txt"), "hello smart http\n").unwrap();
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["add", "."])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["commit", "-m", "initial commit"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["push", "origin", "HEAD:refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );

    // Push a tag and verify `/api/v1/repos/alice/demo/tags` returns real commit SHA.
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["tag", "-a", "v0.1.0", "-m", "first release"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["push", "origin", "refs/tags/v0.1.0"])
            .status()
            .unwrap()
            .success()
    );
    let tags_resp: serde_json::Value = http
        .get(format!("{base_url}/api/v1/repos/alice/demo/tags"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tags_resp.as_array().unwrap().len(), 1);
    assert_eq!(tags_resp[0]["name"], "v0.1.0");

    // Verify read-only PAT is rejected on push.
    fs::write(wt.join("second.txt"), "blocked\n").unwrap();
    Command::new("git")
        .current_dir(&wt)
        .args(["add", "."])
        .status()
        .unwrap();
    Command::new("git")
        .current_dir(&wt)
        .args(["commit", "-m", "second"])
        .status()
        .unwrap();
    let ro_url = format!("http://alice:{ro_token}@{addr}/alice/demo.git");
    let ro_push = Command::new("git")
        .current_dir(&wt)
        .args(["push", &ro_url, "HEAD:refs/heads/dev"])
        .status()
        .unwrap();
    assert!(
        !ro_push.success(),
        "read-only PAT must not be allowed to push"
    );

    // Verify protected branch force-push on `refs/heads/main` is rejected by `pre-receive`!
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["reset", "--hard", "HEAD~1"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["commit", "--amend", "-m", "rewritten initial commit"])
            .status()
            .unwrap()
            .success()
    );
    let force_push = Command::new("git")
        .current_dir(&wt)
        .args(["push", "--force", "origin", "HEAD:refs/heads/main"])
        .status()
        .unwrap();
    assert!(
        !force_push.success(),
        "non-admin force-push to main must be denied"
    );

    // Verify pushing to internal `refs/veco/hack` is rejected!
    let internal_push = Command::new("git")
        .current_dir(&wt)
        .args(["push", "origin", "HEAD:refs/veco/hack"])
        .status()
        .unwrap();
    assert!(
        !internal_push.success(),
        "internal refs/veco/* must be denied"
    );

    // Verify gzip Content-Encoding is handled on Smart HTTP POST.
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"0000").unwrap();
    let gz_body = gz.finish().unwrap();
    let gz_resp = http
        .post(format!("{base_url}/alice/demo.git/git-upload-pack"))
        .header("Content-Encoding", "gzip")
        .header("Content-Type", "application/x-git-upload-pack-request")
        .body(gz_body)
        .send()
        .await
        .unwrap();
    assert_eq!(gz_resp.status(), 200);

    // Verify archived repository rejects pushes with HTTP 423.
    state
        .repos
        .set_archived(&RepoPath::parse("alice/demo").unwrap(), true)
        .unwrap();
    let archived_push = Command::new("git")
        .current_dir(&wt)
        .args(["push", "origin", "HEAD:refs/heads/feature-blocked"])
        .status()
        .unwrap();
    assert!(!archived_push.success(), "archived repo must reject pushes");

    // Verify RemoteClient works against `/api/v1/veco/*`.
    let rc = RemoteClient::new(&base_url, Some(rw_token));
    let listed = rc.list_repos(None).await.unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 2);
    let hits = rc
        .search("smart http", Some("alice/demo"), false, false, 10)
        .await
        .unwrap();
    assert_eq!(hits.as_array().unwrap().len(), 1);

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn russh_ssh_server_quick_commands_clone_push_and_archive() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("bresilla", Some("Trim"), Some("t@example.com"), true, false)
        .unwrap();

    // Generate a real OpenSSH client keypair with ssh-keygen.
    let client_key = tmp.path().join("id_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args([
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                client_key.to_str().unwrap(),
                "-q",
            ])
            .status()
            .unwrap()
            .success()
    );
    let pub_key_str = fs::read_to_string(tmp.path().join("id_ed25519.pub")).unwrap();
    AuthService::new(store.clone())
        .add_user_ssh_key("bresilla", "test-key", &pub_key_str)
        .unwrap();

    let veco_bin = env!("CARGO_BIN_EXE_veco");
    // SAFETY: integration test sets hook binary path.
    unsafe { std::env::set_var("VECO_HOOK_BIN", veco_bin) };

    let bus = EventBus::default();
    let _repos = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    let ssh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_addr = ssh_listener.local_addr().unwrap();

    let ssh_server = VecoSshServer::new(cfg.clone(), store.clone(), bus.clone());
    let ssh_task = tokio::spawn(ssh_server.serve_on(ssh_listener));

    let ssh_opts = format!(
        "ssh -i {} -p {} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes",
        client_key.display(),
        ssh_addr.port()
    );

    // 1. SSH quick commands: whoami, create, ls, perm check.
    let whoami = Command::new("ssh")
        .args([
            "-i",
            client_key.to_str().unwrap(),
            "-p",
            &ssh_addr.port().to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "veco@127.0.0.1",
            "whoami",
        ])
        .output()
        .unwrap();
    assert!(
        whoami.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&whoami.stderr)
    );
    assert!(String::from_utf8_lossy(&whoami.stdout).contains("user:bresilla"));

    // `git@` alias is also accepted alongside `veco@`.
    let git_alias = Command::new("ssh")
        .args([
            "-i",
            client_key.to_str().unwrap(),
            "-p",
            &ssh_addr.port().to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "git@127.0.0.1",
            "whoami",
        ])
        .output()
        .unwrap();
    assert!(git_alias.status.success());
    assert!(String::from_utf8_lossy(&git_alias.stdout).contains("user:bresilla"));

    // Wrong SSH username (e.g. root@) is rejected even with a valid key.
    let bad_user = Command::new("ssh")
        .args([
            "-i",
            client_key.to_str().unwrap(),
            "-p",
            &ssh_addr.port().to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "root@127.0.0.1",
            "whoami",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_user.status.success(),
        "wrong SSH user must be rejected"
    );

    let create = Command::new("ssh")
        .args([
            "-i",
            client_key.to_str().unwrap(),
            "-p",
            &ssh_addr.port().to_string(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "BatchMode=yes",
            "veco@127.0.0.1",
            "create bresilla/tools/sshdemo --private",
        ])
        .output()
        .unwrap();
    assert!(
        create.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&create.stderr)
    );
    assert!(String::from_utf8_lossy(&create.stdout).contains("created bresilla/tools/sshdemo"));

    // 2. Real `git clone`, `git push`, and `git archive --remote` over built-in russh!
    let wt = tmp.path().join("wt_ssh");
    let ssh_url = format!(
        "ssh://veco@127.0.0.1:{}/bresilla/tools/sshdemo.git",
        ssh_addr.port()
    );
    assert!(
        Command::new("git")
            .env("GIT_SSH_COMMAND", &ssh_opts)
            .args(["clone", &ssh_url, wt.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    configure_git_identity(&wt);
    fs::write(wt.join("ssh.txt"), "over russh\n").unwrap();
    Command::new("git")
        .current_dir(&wt)
        .args(["add", "."])
        .status()
        .unwrap();
    Command::new("git")
        .current_dir(&wt)
        .args(["commit", "-m", "ssh commit"])
        .status()
        .unwrap();
    assert!(
        Command::new("git")
            .env("GIT_SSH_COMMAND", &ssh_opts)
            .current_dir(&wt)
            .args(["push", "origin", "HEAD:refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );

    let archive_out = Command::new("git")
        .env("GIT_SSH_COMMAND", &ssh_opts)
        .args(["archive", "--remote", &ssh_url, "--format=tar", "main"])
        .output()
        .unwrap();
    assert!(
        archive_out.status.success(),
        "git archive --remote failed: {}",
        String::from_utf8_lossy(&archive_out.stderr)
    );
    assert!(archive_out.stdout.len() > 50);

    ssh_task.abort();
}

#[tokio::test]
async fn git_lfs_batch_redirects_to_bank_when_configured() {
    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.ci.bank_url = Some("https://bank.example.org".to_owned());
    cfg.ci.bank_lfs_cache = Some("assets".to_owned());
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("acme", None, None, false, false).unwrap();
    let state = AppState::new(cfg, store, EventBus::new(64));
    state
        .repos
        .create_repo(
            &RepoPath::parse("acme/demo").unwrap(),
            Some(false),
            None,
            None,
        )
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = serve_tcp(state, listener).await;
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let res = client
        .post(format!(
            "http://{addr}/acme/demo.git/info/lfs/objects/batch"
        ))
        .json(&serde_json::json!({ "operation": "download", "objects": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        res.headers()["location"].to_str().unwrap(),
        "https://bank.example.org/assets/lfs/acme/demo/objects/batch"
    );
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn desk_write_pat_allows_refs_desk_and_issues_only() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user(
            "alice",
            Some("Alice"),
            Some("alice@example.com"),
            false,
            false,
        )
        .unwrap();
    store
        .create_org("acme", None, None, OrgVisibility::Public, Some("alice"))
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (rw_token, _) = auth
        .create_token(
            "alice",
            "rw",
            vec![TokenScope::RepoRead, TokenScope::RepoWrite],
            None,
        )
        .unwrap();
    let mut demo_grants = std::collections::BTreeMap::new();
    demo_grants.insert(
        "alice/demo".to_string(),
        veco::auth::VecoRepoPerm {
            read: true,
            write: true,
            admin: false,
        },
    );
    let (desk_token, _) = auth
        .create_token_with_grants(
            "alice",
            "desk-sync",
            vec![TokenScope::DeskWrite],
            None,
            Some(false),
            Some(demo_grants),
        )
        .unwrap();

    let veco_bin = env!("CARGO_BIN_EXE_veco");
    // SAFETY: integration test runs with a single bin path for hooks.
    unsafe { std::env::set_var("VECO_HOOK_BIN", veco_bin) };

    let bus = EventBus::default();
    let state = AppState::new(cfg.clone(), store.clone(), bus.clone());
    state
        .repos
        .create_repo(
            &RepoPath::parse("alice/demo").unwrap(),
            Some(false),
            None,
            None,
        )
        .unwrap();
    state
        .repos
        .create_repo(
            &RepoPath::parse("acme/robot").unwrap(),
            Some(false),
            None,
            None,
        )
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server_task = tokio::spawn(serve_tcp(state.clone(), listener));

    // Seed main branch using full rw token.
    let wt = tmp.path().join("wt_desk");
    let rw_url = format!("http://alice:{rw_token}@{addr}/alice/demo.git");
    assert!(
        Command::new("git")
            .args(["clone", &rw_url, wt.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    configure_git_identity(&wt);
    fs::write(wt.join("README.md"), "hello\n").unwrap();
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["add", "."])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["commit", "-m", "init"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["push", "origin", "HEAD:refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );

    // Create orphan desk snapshot commit and push to refs/desk/state using desk:write PAT.
    let desk_wt = tmp.path().join("desk_state");
    fs::create_dir_all(&desk_wt).unwrap();
    assert!(
        Command::new("git")
            .current_dir(&desk_wt)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    configure_git_identity(&desk_wt);
    fs::write(
        desk_wt.join("DESK-1.json"),
        r#"{"title":"ship desk:write"}"#,
    )
    .unwrap();
    assert!(
        Command::new("git")
            .current_dir(&desk_wt)
            .args(["add", "."])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&desk_wt)
            .args(["commit", "-m", "desk: sync 1"])
            .status()
            .unwrap()
            .success()
    );

    let desk_demo_url = format!("http://alice:{desk_token}@{addr}/alice/demo.git");
    let push_desk_1 = Command::new("git")
        .current_dir(&desk_wt)
        .args(["push", &desk_demo_url, "HEAD:refs/desk/state"])
        .output()
        .unwrap();
    assert!(
        push_desk_1.status.success(),
        "desk:write PAT must allow creating refs/desk/state: {}",
        String::from_utf8_lossy(&push_desk_1.stderr)
    );

    // Fast-forward update to refs/desk/state succeeds.
    fs::write(desk_wt.join("DESK-2.json"), r#"{"title":"follow-up"}"#).unwrap();
    assert!(
        Command::new("git")
            .current_dir(&desk_wt)
            .args(["add", "."])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&desk_wt)
            .args(["commit", "-m", "desk: sync 2"])
            .status()
            .unwrap()
            .success()
    );
    let push_desk_2 = Command::new("git")
        .current_dir(&desk_wt)
        .args(["push", &desk_demo_url, "HEAD:refs/desk/state"])
        .output()
        .unwrap();
    assert!(
        push_desk_2.status.success(),
        "desk:write PAT must allow fast-forward refs/desk/state: {}",
        String::from_utf8_lossy(&push_desk_2.stderr)
    );

    // Pushing code branches or tags with desk:write PAT is rejected.
    let push_branch = Command::new("git")
        .current_dir(&desk_wt)
        .args(["push", &desk_demo_url, "HEAD:refs/heads/hijack"])
        .status()
        .unwrap();
    assert!(
        !push_branch.success(),
        "desk:write PAT must not push code branches"
    );

    assert!(
        Command::new("git")
            .current_dir(&desk_wt)
            .args(["tag", "v9.9.9"])
            .status()
            .unwrap()
            .success()
    );
    let push_tag = Command::new("git")
        .current_dir(&desk_wt)
        .args(["push", &desk_demo_url, "refs/tags/v9.9.9"])
        .status()
        .unwrap();
    assert!(!push_tag.success(), "desk:write PAT must not push tags");

    // Force-pushing or deleting refs/desk/state with desk:write PAT is rejected.
    assert!(
        Command::new("git")
            .current_dir(&desk_wt)
            .args(["commit", "--amend", "-m", "rewritten desk sync"])
            .status()
            .unwrap()
            .success()
    );
    let force_desk = Command::new("git")
        .current_dir(&desk_wt)
        .args(["push", "--force", &desk_demo_url, "HEAD:refs/desk/state"])
        .status()
        .unwrap();
    assert!(
        !force_desk.success(),
        "desk:write PAT must not force-push refs/desk/state"
    );
    let delete_desk = Command::new("git")
        .current_dir(&desk_wt)
        .args(["push", &desk_demo_url, ":refs/desk/state"])
        .status()
        .unwrap();
    assert!(
        !delete_desk.success(),
        "desk:write PAT must not delete refs/desk/state"
    );

    // Pushing refs/desk/state to another repo outside repo_grants is rejected.
    let desk_other_url = format!("http://alice:{desk_token}@{addr}/acme/robot.git");
    let push_other = Command::new("git")
        .current_dir(&desk_wt)
        .args(["push", &desk_other_url, "HEAD:refs/desk/state"])
        .status()
        .unwrap();
    assert!(
        !push_other.success(),
        "repo-scoped desk:write PAT must not push to another repo"
    );

    // API checks: Radicle issue creation allowed on alice/demo, denied on acme/robot, patches & repo creation denied.
    let http = reqwest::Client::new();
    let issue_ok = http
        .post(format!("{base_url}/api/v1/repos/alice/demo/issues"))
        .bearer_auth(&desk_token)
        .json(&serde_json::json!({ "title": "Synced from Desk", "body": "COB mirror" }))
        .send()
        .await
        .unwrap();
    assert_eq!(issue_ok.status(), 201);

    let issue_other = http
        .post(format!("{base_url}/api/v1/repos/acme/robot/issues"))
        .bearer_auth(&desk_token)
        .json(&serde_json::json!({ "title": "Out of scope", "body": "denied" }))
        .send()
        .await
        .unwrap();
    assert_eq!(issue_other.status(), 403);

    let patches_read = http
        .get(format!("{base_url}/api/v1/veco/repo/alice/demo/-/patches"))
        .bearer_auth(&desk_token)
        .send()
        .await
        .unwrap();
    assert_eq!(patches_read.status(), 200);

    let patch_denied = http
        .post(format!("{base_url}/api/v1/veco/repo/alice/demo/-/patches"))
        .bearer_auth(&desk_token)
        .json(&serde_json::json!({
            "title": "Blocked patch",
            "description": "",
            "base_branch": "main",
            "head_branch": "main"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_denied.status(), 403);

    let create_repo_denied = http
        .post(format!("{base_url}/api/v1/user/repos"))
        .bearer_auth(&desk_token)
        .json(&serde_json::json!({ "name": "blocked-repo" }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_repo_denied.status(), 403);

    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn container_repos_smart_http_api_and_folder_move() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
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
    store
        .create_org("acme", None, None, OrgVisibility::Public, Some("alice"))
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (token, _) = auth
        .create_token("alice", "admin", vec![TokenScope::Admin], None)
        .unwrap();

    let state = AppState::new(cfg.clone(), store.clone(), EventBus::new(64));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let server_task = tokio::spawn(async move {
        let _ = serve_tcp(state, listener).await;
    });

    let http = reqwest::Client::new();

    // Create user root repo, org root repo, folder, folder repo, and child repo.
    for path in ["alice", "acme"] {
        let r = http
            .post(format!("{base_url}/api/v1/veco/repos"))
            .bearer_auth(&token)
            .json(&serde_json::json!({ "path": path, "private": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201, "failed to create root repo {path}");
    }
    let mk = http
        .post(format!("{base_url}/api/v1/veco/folders"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "path": "acme/libs" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mk.status(), 201);
    for path in ["acme/libs", "acme/libs/core"] {
        let r = http
            .post(format!("{base_url}/api/v1/veco/repos"))
            .bearer_auth(&token)
            .json(&serde_json::json!({ "path": path, "private": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 201, "failed to create {path}");
    }

    // Push README.md to org root repo `acme.git` and folder repo `acme/libs.git`.
    for (repo_rel, body) in [
        ("acme", "# Acme Org\n"),
        ("acme/libs", "# Acme Libraries\n"),
    ] {
        let wt = tmp
            .path()
            .join(format!("wt_{}", repo_rel.replace('/', "_")));
        fs::create_dir_all(&wt).unwrap();
        assert!(
            Command::new("git")
                .current_dir(&wt)
                .args(["init", "-b", "main"])
                .status()
                .unwrap()
                .success()
        );
        configure_git_identity(&wt);
        fs::write(wt.join("README.md"), body).unwrap();
        assert!(
            Command::new("git")
                .current_dir(&wt)
                .args(["add", "."])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .current_dir(&wt)
                .args(["commit", "-m", "initial readme"])
                .status()
                .unwrap()
                .success()
        );
        let remote = format!("http://alice:{token}@{addr}/{repo_rel}.git");
        let push = Command::new("git")
            .current_dir(&wt)
            .args(["push", &remote, "HEAD:refs/heads/main"])
            .output()
            .unwrap();
        assert!(
            push.status.success(),
            "push to {repo_rel}.git failed: {}",
            String::from_utf8_lossy(&push.stderr)
        );
    }

    // Verify raw shortcut, native repo summary, org/user has_repo, folder_ls has_repo, and subtree list.
    let raw = http
        .get(format!("{base_url}/acme/raw/main/README.md"))
        .send()
        .await
        .unwrap();
    assert_eq!(raw.status(), 200);
    assert_eq!(raw.text().await.unwrap(), "# Acme Org\n");

    let sum: serde_json::Value = http
        .get(format!("{base_url}/api/v1/veco/repo/acme/-/summary"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sum["repo"]["path"], "acme");

    let org_v: serde_json::Value = http
        .get(format!("{base_url}/api/v1/veco/orgs/acme"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(org_v["has_repo"], true);

    let user_v: serde_json::Value = http
        .get(format!("{base_url}/api/v1/veco/users/alice"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(user_v["has_repo"], true);

    let folders: serde_json::Value = http
        .get(format!("{base_url}/api/v1/veco/folders?path=acme"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let libs_entry = folders
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "folder" && e["name"] == "libs")
        .unwrap();
    assert_eq!(libs_entry["has_repo"], true);

    let subtree: serde_json::Value = http
        .get(format!("{base_url}/api/v1/veco/repos?namespace=acme"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let paths: Vec<&str> = subtree
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["path"].as_str())
        .collect();
    assert!(paths.contains(&"acme"));
    assert!(paths.contains(&"acme/libs"));
    assert!(paths.contains(&"acme/libs/core"));

    // Move folder `acme/libs` -> `acme/packages` and clone moved folder repo via Smart HTTP.
    let mv = http
        .post(format!("{base_url}/api/v1/veco/folders/mv"))
        .bearer_auth(&token)
        .json(&serde_json::json!({ "src": "acme/libs", "dst": "acme/packages" }))
        .send()
        .await
        .unwrap();
    assert_eq!(mv.status(), 200);

    let clone_dst = tmp.path().join("cloned_packages");
    let clone = Command::new("git")
        .args([
            "clone",
            &format!("http://alice:{token}@{addr}/acme/packages.git"),
            clone_dst.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        clone.status.success(),
        "clone of moved folder repo failed: {}",
        String::from_utf8_lossy(&clone.stderr)
    );
    assert_eq!(
        fs::read_to_string(clone_dst.join("README.md")).unwrap(),
        "# Acme Libraries\n"
    );

    server_task.abort();
}
