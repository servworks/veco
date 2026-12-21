//! End-to-end integration tests for HTTP API parity, remote CLI, push-to-create,
//! Git push options, SSH commit signature verification, SSE live events, metrics,
//! rate limiting, shell completions, and OpenAPI schema.

use std::fs;
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::tempdir;

use veco::acl::Policy;
use veco::auth::AuthService;
use veco::config::VecoConfig;
use veco::events::{EventBus, RefUpdate, VecoEvent};
use veco::git::RepoManager;
use veco::http::{AppState, serve_tcp, serve_unix};
use veco::path::RepoPath;
use veco::radicle::CobStore;
use veco::ssh::VecoSshServer;
use veco::store::{StateStore, TokenScope};

fn veco_bin() -> &'static str {
    env!("CARGO_BIN_EXE_veco")
}

fn run_remote_veco(base_url: &str, token: &str, args: &[&str]) -> Value {
    let out = Command::new(veco_bin())
        .env("VECO_URL", base_url)
        .env("VECO_TOKEN", token)
        .arg("--json")
        .args(args)
        .output()
        .expect("spawn veco");
    assert!(
        out.status.success(),
        "veco {:?} failed:\nstdout={}\nstderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from veco {:?}: {e}\nraw={}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn gen_ssh_keypair(dir: &std::path::Path, name: &str) -> (std::path::PathBuf, String) {
    let key_path = dir.join(name);
    let st = Command::new("ssh-keygen")
        .args([
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            key_path.to_str().unwrap(),
            "-q",
        ])
        .status()
        .unwrap();
    assert!(st.success(), "ssh-keygen failed");
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub"))).unwrap();
    (key_path, pub_key)
}

fn init_git_repo_with_commit(wt: &std::path::Path, file: &str, content: &str) {
    fs::create_dir_all(wt).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(wt)
            .status()
            .unwrap()
            .success()
    );
    fs::write(wt.join(file), content).unwrap();
    assert!(
        Command::new("git")
            .args(["add", "."])
            .current_dir(wt)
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
                "initial commit",
            ])
            .current_dir(wt)
            .status()
            .unwrap()
            .success()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn http_api_parity_summary_remote_cli_completions_and_schema() {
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
        .create_user("bob", Some("Bob"), Some("bob@example.com"), false, false)
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (admin_tok, _) = auth
        .create_token("alice", "admin", vec![TokenScope::Admin], None)
        .unwrap();

    let bus = EventBus::default();
    let state = AppState::new(cfg.clone(), store.clone(), bus);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    // Remote CLI: orgs, members, teams, folders, repos, settings.
    let org = run_remote_veco(&base_url, &admin_tok, &["org", "create", "acme"]);
    assert_eq!(org["name"], "acme");
    run_remote_veco(
        &base_url,
        &admin_tok,
        &["org", "member", "add", "acme", "bob"],
    );
    run_remote_veco(
        &base_url,
        &admin_tok,
        &[
            "org",
            "team",
            "create",
            "acme",
            "core",
            "--permission",
            "write",
        ],
    );
    run_remote_veco(
        &base_url,
        &admin_tok,
        &["org", "team", "add", "acme", "core", "bob"],
    );
    run_remote_veco(
        &base_url,
        &admin_tok,
        &["org", "team", "remove", "acme", "core", "bob"],
    );
    run_remote_veco(
        &base_url,
        &admin_tok,
        &["org", "team", "rm", "acme", "core"],
    );
    run_remote_veco(
        &base_url,
        &admin_tok,
        &["org", "member", "rm", "acme", "bob"],
    );

    run_remote_veco(
        &base_url,
        &admin_tok,
        &["repo", "folder", "mkdir", "alice/libs"],
    );
    run_remote_veco(
        &base_url,
        &admin_tok,
        &["repo", "create", "alice/libs/core", "--public"],
    );
    let updated = run_remote_veco(
        &base_url,
        &admin_tok,
        &[
            "repo",
            "settings",
            "alice/libs/core",
            "--description",
            "Core engine",
            "--topics",
            "rust,git,radicle",
        ],
    );
    assert_eq!(updated["description"], "Core engine");
    assert_eq!(updated["topics"].as_array().unwrap().len(), 3);

    // Populate README + Rust + TypeScript files via HTTP bare write API.
    let http = reqwest::Client::new();
    for (path, content) in [
        ("README.md", "# Core Engine\nHello veco!\n"),
        ("src/main.rs", "fn main() { println!(\"hello\"); }\n"),
        ("web/app.ts", "export const ok: boolean = true;\n"),
    ] {
        let resp = http
            .post(format!(
                "{base_url}/api/v1/veco/repo/alice/libs/core/-/file"
            ))
            .bearer_auth(&admin_tok)
            .json(&json!({
                "branch": "main",
                "path": path,
                "content": content,
                "message": format!("add {path}"),
            }))
            .send()
            .await
            .unwrap();
        assert!(
            resp.status().is_success(),
            "write {path}: {}",
            resp.status()
        );
    }

    // Create issue + full lifecycle via remote CLI.
    let issue = run_remote_veco(
        &base_url,
        &admin_tok,
        &["issue", "new", "alice/libs/core", "--title", "First issue"],
    );
    assert_eq!(issue["number"], 1);
    let edited = run_remote_veco(
        &base_url,
        &admin_tok,
        &[
            "issue",
            "edit",
            "alice/libs/core",
            "1",
            "--title",
            "Updated issue",
        ],
    );
    assert_eq!(edited["title"], "Updated issue");
    let labeled = run_remote_veco(
        &base_url,
        &admin_tok,
        &["issue", "label", "alice/libs/core", "1", "--add", "bug,p1"],
    );
    assert_eq!(labeled["labels"].as_array().unwrap().len(), 2);
    let closed = run_remote_veco(
        &base_url,
        &admin_tok,
        &["issue", "close", "alice/libs/core", "1"],
    );
    assert_eq!(closed["state"], "closed");
    let reopened = run_remote_veco(
        &base_url,
        &admin_tok,
        &["issue", "reopen", "alice/libs/core", "1"],
    );
    assert_eq!(reopened["state"], "open");

    // Verify single-call `repo summary` via remote CLI.
    let summary = run_remote_veco(
        &base_url,
        &admin_tok,
        &["repo", "summary", "alice/libs/core"],
    );
    assert_eq!(summary["branch_count"], 1);
    assert_eq!(summary["commit_count"], 3);
    assert_eq!(summary["open_issues"], 1);
    assert_eq!(summary["readme_path"], "README.md");
    assert!(
        summary["readme_content"]
            .as_str()
            .unwrap()
            .contains("# Core Engine")
    );
    let langs: Vec<&str> = summary["languages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|l| l["language"].as_str())
        .collect();
    assert!(langs.contains(&"Rust"), "langs: {langs:?}");
    assert!(langs.contains(&"TypeScript"), "langs: {langs:?}");

    // Star, watch, fork, deploy keys, user SSH keys over remote CLI.
    let starred = run_remote_veco(&base_url, &admin_tok, &["repo", "star", "alice/libs/core"]);
    assert_eq!(starred["stars"].as_array().unwrap().len(), 1);
    let watched = run_remote_veco(&base_url, &admin_tok, &["repo", "watch", "alice/libs/core"]);
    assert_eq!(watched["watchers"].as_array().unwrap().len(), 1);
    let forked = run_remote_veco(
        &base_url,
        &admin_tok,
        &["repo", "fork", "alice/libs/core", "alice/core-fork"],
    );
    assert_eq!(forked["path"], "alice/core-fork");

    let (_, pub_key) = gen_ssh_keypair(tmp.path(), "user_k");
    let (_, deploy_pub) = gen_ssh_keypair(tmp.path(), "deploy_k");
    let ukey = run_remote_veco(
        &base_url,
        &admin_tok,
        &["user", "key", "add", "alice", "--title", "laptop", &pub_key],
    );
    let ukey_id = ukey["id"].as_str().unwrap().to_string();
    let ukeys = run_remote_veco(&base_url, &admin_tok, &["user", "key", "ls", "alice"]);
    assert_eq!(ukeys.as_array().unwrap().len(), 1);
    run_remote_veco(&base_url, &admin_tok, &["user", "key", "rm", &ukey_id]);

    let dkey = run_remote_veco(
        &base_url,
        &admin_tok,
        &[
            "repo",
            "deploy-key",
            "add",
            "alice/libs/core",
            "--title",
            "ci",
            &deploy_pub,
        ],
    );
    let dkey_id = dkey["id"].as_str().unwrap().to_string();
    let dkeys = run_remote_veco(
        &base_url,
        &admin_tok,
        &["repo", "deploy-key", "ls", "alice/libs/core"],
    );
    assert_eq!(dkeys.as_array().unwrap().len(), 1);
    run_remote_veco(
        &base_url,
        &admin_tok,
        &["repo", "deploy-key", "rm", &dkey_id],
    );

    // OpenAPI 3.1 schema via HTTP and remote CLI + shell completions.
    let schema = run_remote_veco(&base_url, &admin_tok, &["system", "schema"]);
    assert_eq!(schema["openapi"], "3.1.0");
    assert!(schema["paths"]["/api/v1/veco/events"].is_object());

    let comp_out = Command::new(veco_bin())
        .args(["system", "completions", "bash"])
        .output()
        .unwrap();
    assert!(comp_out.status.success());
    let comp_str = String::from_utf8_lossy(&comp_out.stdout);
    assert!(
        comp_str.contains("_veco"),
        "completion output missing _veco"
    );

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn push_to_create_ssh_and_http_with_push_options() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, Some("alice@example.com"), false, false)
        .unwrap();

    // Configure folder_defaults so `alice/work/**` auto-creates as private.
    let policy = Policy::from_toml(
        r#"
[[folder_defaults]]
pattern = "alice/work/**"
private = true
default_branch = "main"

[[rules]]
id = "owner-all"
principals = ["$OWNER"]
paths = ["**"]
actions = ["*"]
effect = "allow"
"#,
    )
    .unwrap();
    policy.save(&cfg.policy_path()).unwrap();

    let auth = AuthService::new(store.clone());
    let (tok, _) = auth
        .create_token(
            "alice",
            "rw",
            vec![
                TokenScope::RepoRead,
                TokenScope::RepoWrite,
                TokenScope::PatchWrite,
                TokenScope::Admin,
            ],
            None,
        )
        .unwrap();
    let (ssh_key_path, ssh_pub) = gen_ssh_keypair(tmp.path(), "alice_ed25519");
    auth.add_user_ssh_key("alice", "laptop", &ssh_pub).unwrap();

    // SAFETY: test-local hook binary path.
    unsafe { std::env::set_var("VECO_HOOK_BIN", veco_bin()) };

    let bus = EventBus::default();
    let mut bus_rx = bus.subscribe();
    let state = AppState::new(cfg.clone(), store.clone(), bus.clone());

    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_task = tokio::spawn(serve_tcp(state.clone(), http_listener));

    let sock_path = cfg.server.unix_socket.clone();
    let unix_state = state.clone();
    let unix_task = tokio::spawn(async move {
        let _ = serve_unix(unix_state, &sock_path).await;
    });

    let ssh_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ssh_port = ssh_listener.local_addr().unwrap().port();
    let ssh_task = tokio::spawn(
        VecoSshServer::new(cfg.clone(), store.clone(), bus.clone()).serve_on(ssh_listener),
    );
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Smart HTTP Push-to-Create into `alice/work/autopush` (non-existent -> auto-created private!).
    let wt = tmp.path().join("wt_http");
    init_git_repo_with_commit(&wt, "hello.txt", "push to create\n");
    let http_remote = format!("http://alice:{tok}@{http_addr}/alice/work/autopush.git");
    let out = Command::new("git")
        .current_dir(&wt)
        .args(["push", &http_remote, "main"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "HTTP push-to-create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rec = store
        .get_repo_by_path(&RepoPath::parse("alice/work/autopush").unwrap())
        .unwrap()
        .expect("repo auto-created");
    assert!(
        rec.private,
        "folder_defaults should mark alice/work/autopush private"
    );

    // 2. Push options: `-o patch.create -o patch.title=AutoPatch -o ci.skip -o repo.private=false`.
    assert!(
        Command::new("git")
            .current_dir(&wt)
            .args(["checkout", "-b", "feat/opt"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(wt.join("opt.txt"), "feature via push option\n").unwrap();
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
            .args([
                "-c",
                "user.name=Alice",
                "-c",
                "user.email=alice@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                "add opt feature",
            ])
            .status()
            .unwrap()
            .success()
    );
    let opt_out = Command::new("git")
        .current_dir(&wt)
        .args([
            "push",
            "-o",
            "patch.create",
            "-o",
            "patch.title=AutoPatch",
            "-o",
            "ci.skip",
            "-o",
            "repo.private=false",
            &http_remote,
            "feat/opt",
        ])
        .output()
        .unwrap();
    let opt_stderr = String::from_utf8_lossy(&opt_out.stderr);
    assert!(
        opt_out.status.success(),
        "push options failed: {opt_stderr}"
    );
    assert!(
        opt_stderr.contains("created patch !1"),
        "expected remote patch message, got: {opt_stderr}"
    );

    let updated_rec = store
        .get_repo_by_path(&RepoPath::parse("alice/work/autopush").unwrap())
        .unwrap()
        .unwrap();
    assert!(
        !updated_rec.private,
        "repo.private=false should flip visibility"
    );

    let bare = RepoPath::parse("alice/work/autopush")
        .unwrap()
        .bare_disk_path(&cfg.repos_dir);
    let patches = CobStore::list_patches(&bare, None).unwrap();
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0].title, "AutoPatch");
    assert_eq!(patches[0].head_branch, "feat/opt");

    // Verify Unix-socket forwarded events include `ci_skip: true` and `CobChanged`.
    let mut saw_ci_skip = false;
    let mut saw_cob = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !(saw_ci_skip && saw_cob) {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(200), bus_rx.recv()).await {
            match ev {
                VecoEvent::Push { ci_skip: true, .. } => saw_ci_skip = true,
                VecoEvent::CobChanged { kind, .. } if kind == "patch" => saw_cob = true,
                _ => {}
            }
        }
    }
    assert!(saw_ci_skip, "expected VecoEvent::Push with ci_skip=true");
    assert!(
        saw_cob,
        "expected VecoEvent::CobChanged for auto-created patch"
    );

    // 3. SSH Push-to-Create (`veco@127.0.0.1:<port>/alice/ssh-auto.git`).
    let ssh_cmd = format!(
        "ssh -i {} -p {ssh_port} -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes",
        ssh_key_path.display()
    );
    let ssh_remote = format!("ssh://veco@127.0.0.1:{ssh_port}/alice/ssh-auto.git");
    let ssh_out = Command::new("git")
        .current_dir(&wt)
        .env("GIT_SSH_COMMAND", &ssh_cmd)
        .args(["push", &ssh_remote, "main"])
        .output()
        .unwrap();
    assert!(
        ssh_out.status.success(),
        "SSH push-to-create failed: {}",
        String::from_utf8_lossy(&ssh_out.stderr)
    );
    assert!(
        store
            .get_repo_by_path(&RepoPath::parse("alice/ssh-auto").unwrap())
            .unwrap()
            .is_some()
    );

    http_task.abort();
    unix_task.abort();
    ssh_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_commit_signature_verification_e2e_and_policy_enforcement() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, Some("alice@example.com"), false, false)
        .unwrap();

    let policy = Policy::from_toml(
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
    policy.save(&cfg.policy_path()).unwrap();

    let auth = AuthService::new(store.clone());
    let (tok, _) = auth
        .create_token(
            "alice",
            "rw",
            vec![TokenScope::RepoRead, TokenScope::RepoWrite],
            None,
        )
        .unwrap();

    let (alice_key, alice_pub) = gen_ssh_keypair(tmp.path(), "alice_sign");
    let (stranger_key, _) = gen_ssh_keypair(tmp.path(), "stranger_sign");
    auth.add_user_ssh_key("alice", "signing", &alice_pub)
        .unwrap();

    let bus = EventBus::default();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    mgr.create_repo(
        &RepoPath::parse("alice/signed").unwrap(),
        Some(false),
        None,
        None,
    )
    .unwrap();

    // SAFETY: test-local hook binary path.
    unsafe { std::env::set_var("VECO_HOOK_BIN", veco_bin()) };

    let state = AppState::new(cfg.clone(), store.clone(), bus);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let remote = format!("http://alice:{tok}@{addr}/alice/signed.git");

    // 1. Unsigned commit -> rejected by pre-receive.
    let wt_unsig = tmp.path().join("wt_unsig");
    init_git_repo_with_commit(&wt_unsig, "a.txt", "unsigned\n");
    let unsig_push = Command::new("git")
        .current_dir(&wt_unsig)
        .args(["push", &remote, "main"])
        .output()
        .unwrap();
    assert!(
        !unsig_push.status.success(),
        "unsigned commit must be rejected"
    );

    // 2. Commit signed with unregistered stranger key -> rejected by pre-receive.
    let wt_stranger = tmp.path().join("wt_stranger");
    fs::create_dir_all(&wt_stranger).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&wt_stranger)
            .status()
            .unwrap()
            .success()
    );
    fs::write(wt_stranger.join("b.txt"), "stranger\n").unwrap();
    assert!(
        Command::new("git")
            .args(["add", "."])
            .current_dir(&wt_stranger)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-c",
                "user.name=Stranger",
                "-c",
                "user.email=s@example.com",
                "-c",
                "gpg.format=ssh",
                "-c",
                &format!("user.signingkey={}", stranger_key.display()),
                "commit",
                "-S",
                "-m",
                "stranger signed",
            ])
            .current_dir(&wt_stranger)
            .status()
            .unwrap()
            .success()
    );
    let stranger_push = Command::new("git")
        .current_dir(&wt_stranger)
        .args(["push", &remote, "main"])
        .output()
        .unwrap();
    assert!(
        !stranger_push.status.success(),
        "unregistered SSH signing key must be rejected"
    );

    // 3. Commit signed with Alice's registered SSH key -> accepted and verified via API.
    let wt_alice = tmp.path().join("wt_alice");
    fs::create_dir_all(&wt_alice).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&wt_alice)
            .status()
            .unwrap()
            .success()
    );
    fs::write(wt_alice.join("ok.txt"), "verified\n").unwrap();
    assert!(
        Command::new("git")
            .args(["add", "."])
            .current_dir(&wt_alice)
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
                &format!("user.signingkey={}", alice_key.display()),
                "commit",
                "-S",
                "-m",
                "alice verified commit",
            ])
            .current_dir(&wt_alice)
            .status()
            .unwrap()
            .success()
    );
    let ok_push = Command::new("git")
        .current_dir(&wt_alice)
        .args(["push", &remote, "main"])
        .output()
        .unwrap();
    assert!(
        ok_push.status.success(),
        "registered SSH key push failed: {}",
        String::from_utf8_lossy(&ok_push.stderr)
    );

    let http = reqwest::Client::new();
    let verify_val: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/signed/-/verify?rev=HEAD"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify_val["verified"], true);
    assert_eq!(verify_val["format"], "ssh");
    assert_eq!(verify_val["signer"], "alice");
    assert!(
        verify_val["fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("SHA256:")
    );

    let commit_val: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/signed/-/commit?rev=HEAD"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(commit_val["signature"]["verified"], true);
    assert_eq!(commit_val["signature"]["signer"], "alice");

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sse_live_events_acl_isolation_metrics_and_rate_limit() {
    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.server.rate_limit_rpm = 8;
    cfg.auth.proxy = Some(veco::config::ProxyAuthConfig {
        trusted_proxies: vec!["127.0.0.1".to_string()],
        ..veco::config::ProxyAuthConfig::default()
    });
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, None, false, false)
        .unwrap();
    store.create_user("bob", None, None, false, false).unwrap();

    let auth = AuthService::new(store.clone());
    let (alice_tok, _) = auth
        .create_token("alice", "a", vec![TokenScope::RepoRead], None)
        .unwrap();
    let (bob_tok, _) = auth
        .create_token("bob", "b", vec![TokenScope::RepoRead], None)
        .unwrap();

    let bus = EventBus::default();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    let pub_rec = mgr
        .create_repo(
            &RepoPath::parse("alice/public-ev").unwrap(),
            Some(false),
            None,
            None,
        )
        .unwrap();
    let priv_rec = mgr
        .create_repo(
            &RepoPath::parse("alice/secret-ev").unwrap(),
            Some(true),
            None,
            None,
        )
        .unwrap();

    let state = AppState::new(cfg.clone(), store.clone(), bus.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::new();
    let mut bob_stream = http
        .get(format!("{base_url}/api/v1/veco/events"))
        .header("x-forwarded-for", "198.51.100.1")
        .bearer_auth(&bob_tok)
        .send()
        .await
        .unwrap();
    assert!(bob_stream.status().is_success());

    let mut alice_stream = http
        .get(format!("{base_url}/api/v1/veco/events"))
        .header("x-forwarded-for", "198.51.100.2")
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap();
    assert!(alice_stream.status().is_success());

    tokio::time::sleep(Duration::from_millis(50)).await;

    // Publish private repo push first, then public repo push.
    bus.publish(VecoEvent::Push {
        repo_uuid: priv_rec.uuid,
        repo_path: priv_rec.path.clone(),
        actor: "alice".into(),
        updates: vec![RefUpdate {
            old_oid: "0".repeat(40),
            new_oid: "1".repeat(40),
            ref_name: "refs/heads/main".into(),
        }],
        ci_skip: false,
        push_options: vec![],
    });
    bus.publish(VecoEvent::Push {
        repo_uuid: pub_rec.uuid,
        repo_path: pub_rec.path.clone(),
        actor: "alice".into(),
        updates: vec![RefUpdate {
            old_oid: "0".repeat(40),
            new_oid: "2".repeat(40),
            ref_name: "refs/heads/main".into(),
        }],
        ci_skip: false,
        push_options: vec![],
    });

    // Bob's very first delivered event MUST be `alice/public-ev` (never `alice/secret-ev`).
    let bob_chunk = tokio::time::timeout(Duration::from_secs(2), bob_stream.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let bob_text = String::from_utf8_lossy(&bob_chunk);
    assert!(
        bob_text.contains("alice/public-ev"),
        "expected public event for bob, got: {bob_text}"
    );
    assert!(
        !bob_text.contains("alice/secret-ev"),
        "private event leaked to bob: {bob_text}"
    );

    // Alice receives both private and public events.
    let mut alice_buf = String::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline
        && !(alice_buf.contains("alice/secret-ev") && alice_buf.contains("alice/public-ev"))
    {
        if let Ok(Ok(Some(chunk))) =
            tokio::time::timeout(Duration::from_millis(300), alice_stream.chunk()).await
        {
            alice_buf.push_str(&String::from_utf8_lossy(&chunk));
        }
    }
    assert!(
        alice_buf.contains("alice/secret-ev"),
        "alice_buf: {alice_buf}"
    );
    assert!(
        alice_buf.contains("alice/public-ev"),
        "alice_buf: {alice_buf}"
    );

    // Rate limit enforcement: distinct IP exceeds 8 rpm -> 429 Too Many Requests + Retry-After.
    let mut hit_429 = false;
    for _ in 0..12 {
        let r = http
            .get(format!("{base_url}/api/v1/veco/health"))
            .header("x-forwarded-for", "203.0.113.55")
            .send()
            .await
            .unwrap();
        if r.status().as_u16() == 429 {
            assert!(r.headers().contains_key("retry-after"));
            hit_429 = true;
            break;
        }
    }
    assert!(
        hit_429,
        "expected 429 Too Many Requests after exceeding rate_limit_rpm"
    );

    // Prometheus `/metrics` endpoint reflects requests, rate-limited responses, and live gauges (loopback scrape).
    let metrics_text = http
        .get(format!("{base_url}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics_text.contains("veco_http_requests_total"));
    assert!(metrics_text.contains("veco_http_rate_limited_total 1"));
    assert!(metrics_text.contains("veco_users_total 2"));
    assert!(metrics_text.contains("veco_repos_total 2"));

    srv.abort();
}
