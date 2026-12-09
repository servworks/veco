//! End-to-end integration tests for dynamic Tree-sitter highlighting (`fol`),
//! native `cast`/`bank` workflows (`refs/pull/N/head`, inline patch comments,
//! revision auto-updates, mergeability, `delete_branch`, `Fixes #N` auto-close,
//! external `bank` release links), raw `ETag`/`304`, SVG badges, Atom feeds,
//! `--template` repo creation, and `sync-fork`.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::tempdir;

use veco::auth::AuthService;
use veco::config::VecoConfig;
use veco::events::{EventBus, VecoEvent};
use veco::git::RepoManager;
use veco::http::{AppState, serve_tcp, serve_unix};
use veco::path::RepoPath;
use veco::radicle::{CobStore, IssueState};
use veco::store::{StateStore, TokenScope};

fn veco_bin() -> &'static str {
    env!("CARGO_BIN_EXE_veco")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fol_dynamic_tree_sitter_highlighting_and_gitattributes_summary() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("bresilla", None, Some("b@example.com"), true, false)
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (tok, _) = auth
        .create_token("bresilla", "admin", vec![TokenScope::Admin], None)
        .unwrap();

    // If the local `fol` Tree-sitter grammar exists on disk, compile it into a runtime `.so` plugin.
    let fol_ts_dir =
        Path::new("/home/bresilla/data/code/bresilla/fol/lang/tooling/fol-editor/tree-sitter");
    let fol_parser_c = fol_ts_dir.join("src/parser.c");
    let fol_highlights = fol_ts_dir.join("queries/fol/highlights.scm");
    let fol_locals = fol_ts_dir.join("queries/fol/locals.scm");
    let mut compiled_fol_grammar = false;

    if fol_parser_c.is_file() && fol_highlights.is_file() {
        let gram_dir = cfg.state_dir.join("grammars/fol");
        fs::create_dir_all(&gram_dir).unwrap();
        let so_out = gram_dir.join("libtree-sitter-fol.so");
        let cc_status = Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-O1",
                "-I",
                fol_ts_dir.join("src").to_str().unwrap(),
                fol_parser_c.to_str().unwrap(),
                "-o",
                so_out.to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(
            cc_status.success(),
            "compiling fol tree-sitter grammar failed"
        );
        fs::copy(&fol_highlights, gram_dir.join("highlights.scm")).unwrap();
        if fol_locals.is_file() {
            fs::copy(&fol_locals, gram_dir.join("locals.scm")).unwrap();
        }
        compiled_fol_grammar = true;
    }

    let bus = EventBus::default();
    let state = AppState::new(cfg.clone(), store.clone(), bus);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::new();

    // Create repo and commit a real FOL file + .gitattributes ignoring generated Rust code.
    let resp = http
        .post(format!("{base_url}/api/v1/veco/repos"))
        .bearer_auth(&tok)
        .json(&json!({ "path": "bresilla/fol-demo", "private": false }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    let fol_code =
        "fun add(a: int, b: int): int = {\n    var sum: int = a + b;\n    return sum;\n};\n";
    for (path, content) in [
        ("src/main.fol", fol_code),
        (".gitattributes", "generated/** linguist-generated\n"),
        ("generated/junk.rs", "pub fn ignored() {}\n"),
    ] {
        let w = http
            .post(format!(
                "{base_url}/api/v1/veco/repo/bresilla/fol-demo/-/file"
            ))
            .bearer_auth(&tok)
            .json(&json!({
                "branch": "main",
                "path": path,
                "content": content,
                "message": format!("add {path}"),
            }))
            .send()
            .await
            .unwrap();
        assert!(w.status().is_success(), "write {path}: {}", w.status());
    }

    // Verify /api/v1/veco/languages reports FOL with color #b380ff and grammar status.
    let langs: Value = http
        .get(format!("{base_url}/api/v1/veco/languages"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fol_entry = langs
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["id"] == "fol")
        .expect("FOL must be registered");
    assert_eq!(fol_entry["color"], "#b380ff");
    assert_eq!(fol_entry["has_grammar"], compiled_fol_grammar);

    // Verify summary classifies 100% FOL and ignores generated/junk.rs via .gitattributes.
    let summary: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/bresilla/fol-demo/-/summary"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let summary_langs = summary["languages"].as_array().unwrap();
    assert_eq!(
        summary_langs.len(),
        1,
        "expected only FOL: {summary_langs:?}"
    );
    assert_eq!(summary_langs[0]["language"], "FOL");
    assert_eq!(summary_langs[0]["color"], "#b380ff");
    assert_eq!(summary_langs[0]["percentage"], 100.0);

    // Verify blob highlighting returns real Tree-sitter spans & sanitized HTML for FOL!
    let blob: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/bresilla/fol-demo/-/blob?path=src/main.fol&highlight=both"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(blob["language"], "FOL");
    assert_eq!(blob["language_color"], "#b380ff");
    if compiled_fol_grammar {
        let spans = blob["highlight_spans"].as_array().unwrap();
        assert!(
            !spans.is_empty(),
            "expected non-empty Tree-sitter highlight spans for FOL"
        );
        assert!(
            spans.iter().any(|s| s["scope"] == "keyword.function"),
            "expected keyword.function span in FOL highlights: {spans:?}"
        );
        let html = blob["highlight_html"].as_str().unwrap();
        assert!(
            html.contains("hl-keyword-function") && html.contains(">fun</span>"),
            "expected highlighted fun keyword in HTML: {html}"
        );
    }

    srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_cast_bank_workflow_pull_refs_inline_review_autoclose_and_links() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, Some("alice@example.com"), true, false)
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (tok, _) = auth
        .create_token("alice", "admin", vec![TokenScope::Admin], None)
        .unwrap();

    // SAFETY: test-local hook binary path.
    unsafe { std::env::set_var("VECO_HOOK_BIN", veco_bin()) };

    let bus = EventBus::default();
    let mut bus_rx = bus.subscribe();
    let state = AppState::new(cfg.clone(), store.clone(), bus.clone());

    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = http_listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let http_task = tokio::spawn(serve_tcp(state.clone(), http_listener));

    let sock_path = cfg.server.unix_socket.clone();
    let unix_state = state.clone();
    let unix_task = tokio::spawn(async move {
        let _ = serve_unix(unix_state, &sock_path).await;
    });
    tokio::time::sleep(Duration::from_millis(60)).await;

    let http = reqwest::Client::new();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    mgr.create_repo(
        &RepoPath::parse("alice/app").unwrap(),
        Some(false),
        None,
        None,
    )
    .unwrap();

    // Push initial commit on `main`.
    let remote = format!("http://alice:{tok}@{addr}/alice/app.git");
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
    fs::write(wt.join("app.txt"), "v1\n").unwrap();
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
                "init",
            ])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", &remote, "main"])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );

    // Open issue #1.
    let issue: Value = http
        .post(format!("{base_url}/api/v1/veco/repo/alice/app/-/issues"))
        .bearer_auth(&tok)
        .json(&json!({ "title": "Fix bug", "body": "needs fixing" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(issue["number"], 1);

    // Push feature branch `feat/fix` and open patch !1.
    assert!(
        Command::new("git")
            .args(["checkout", "-b", "feat/fix"])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );
    fs::write(wt.join("fix.txt"), "first attempt\n").unwrap();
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
                "first fix",
            ])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", &remote, "feat/fix"])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );

    let patch: Value = http
        .post(format!("{base_url}/api/v1/veco/repo/alice/app/-/patches"))
        .bearer_auth(&tok)
        .json(&json!({ "title": "Fix it", "head": "feat/fix", "base": "main" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patch["number"], 1);

    // Verify `cast` can `git fetch` `refs/pull/1/head`, while direct push to `refs/pull/1/head` is rejected!
    let fetch_ok = Command::new("git")
        .args(["fetch", &remote, "refs/pull/1/head"])
        .current_dir(&wt)
        .status()
        .unwrap()
        .success();
    assert!(fetch_ok, "fetching refs/pull/1/head must succeed");

    let push_pull_ref = Command::new("git")
        .args(["push", &remote, "HEAD:refs/pull/99/head"])
        .current_dir(&wt)
        .output()
        .unwrap();
    assert!(
        !push_pull_ref.status.success(),
        "direct client push to refs/pull/* must be rejected"
    );

    // Push a second commit on `feat/fix` -> auto-appends revision #2 + emits `synchronize` event!
    fs::write(wt.join("fix.txt"), "second attempt\n").unwrap();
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
                "second fix",
            ])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", &remote, "feat/fix"])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );

    let mut saw_sync = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while tokio::time::Instant::now() < deadline && !saw_sync {
        if let Ok(Ok(VecoEvent::CobChanged { kind, action, .. })) =
            tokio::time::timeout(Duration::from_millis(200), bus_rx.recv()).await
            && kind == "patch"
            && action == "synchronize"
        {
            saw_sync = true;
        }
    }
    assert!(
        saw_sync,
        "expected CobChanged synchronize event on patch head push"
    );

    let patch_after: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/app/-/patches?id=1"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patch_after["revisions"].as_array().unwrap().len(), 2);

    // Inline code-review comment on line 1 of `fix.txt`.
    let commented: Value = http
        .post(format!(
            "{base_url}/api/v1/veco/repo/alice/app/-/patches/comment"
        ))
        .bearer_auth(&tok)
        .json(&json!({
            "id": "1",
            "body": "Looks clean!",
            "file_path": "fix.txt",
            "line": 1,
            "side": "new"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let loc = &commented["comments"][0]["location"];
    assert_eq!(loc["file_path"], "fix.txt");
    assert_eq!(loc["line"], 1);
    assert_eq!(loc["side"], "new");

    // Check mergeability dry-run + merge with `delete_branch: true`.
    let mergeable: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/app/-/patches/mergeable?id=1"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mergeable["mergeable"], true);

    let merge_resp: Value = http
        .post(format!(
            "{base_url}/api/v1/veco/repo/alice/app/-/patches/merge"
        ))
        .bearer_auth(&tok)
        .json(&json!({ "id": "1", "strategy": "squash", "delete_branch": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(merge_resp["patch"]["state"], "merged");

    let branches: Value = http
        .get(format!("{base_url}/api/v1/veco/repo/alice/app/-/branches"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        !branches
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "feat/fix"),
        "feat/fix should have been deleted on merge"
    );

    // Push `Fixes #1` to `main` -> auto-closes issue #1 with commit comment!
    assert!(
        Command::new("git")
            .args(["checkout", "main"])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["pull", "--ff-only", &remote, "main"])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );
    fs::write(wt.join("done.txt"), "fixed\n").unwrap();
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
                "Finish fix\n\nFixes #1",
            ])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", &remote, "main"])
            .current_dir(&wt)
            .status()
            .unwrap()
            .success()
    );

    let bare = RepoPath::parse("alice/app")
        .unwrap()
        .bare_disk_path(&cfg.repos_dir);
    let closed_issue = CobStore::get_issue(&bare, "1").unwrap();
    assert_eq!(closed_issue.state, IssueState::Closed);
    assert!(
        closed_issue
            .comments
            .iter()
            .any(|c| c.body.contains("Closed automatically by commit")),
        "expected auto-close comment: {:?}",
        closed_issue.comments
    );

    // Release + external `bank` binary artifact link.
    let rel_resp = http
        .post(format!("{base_url}/api/v1/veco/repo/alice/app/-/release"))
        .bearer_auth(&tok)
        .json(&json!({ "tag": "v1.0.0", "title": "First Release", "body": "Notes" }))
        .send()
        .await
        .unwrap();
    assert!(rel_resp.status().is_success());

    let link_resp = http
        .post(format!(
            "{base_url}/api/v1/veco/repo/alice/app/-/releases/links"
        ))
        .bearer_auth(&tok)
        .json(&json!({
            "tag": "v1.0.0",
            "name": "app-v1.0.0-x86_64-linux",
            "url": "https://bank.example.com/artifacts/app/v1.0.0/app-x86_64-linux",
            "sha256": "deadbeef",
            "size": 42000,
            "platform": "x86_64-linux"
        }))
        .send()
        .await
        .unwrap();
    assert!(link_resp.status().is_success());

    let releases: Value = http
        .get(format!("{base_url}/api/v1/veco/repo/alice/app/-/releases"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(releases[0]["links"].as_array().unwrap().len(), 1);
    assert_eq!(releases[0]["links"][0]["platform"], "x86_64-linux");

    let del_link = http
        .delete(format!(
            "{base_url}/api/v1/veco/repo/alice/app/-/releases/links?tag=v1.0.0&name=app-v1.0.0-x86_64-linux"
        ))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap();
    assert!(del_link.status().is_success());

    http_task.abort();
    unix_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn raw_etag_304_svg_badges_atom_feeds_templates_and_sync_fork() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store
        .create_user("alice", None, Some("alice@example.com"), true, false)
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (tok, _) = auth
        .create_token("alice", "admin", vec![TokenScope::Admin], None)
        .unwrap();

    let bus = EventBus::default();
    let state = AppState::new(cfg.clone(), store.clone(), bus);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    let srv = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::new();

    // Create template repo with 2 commits.
    http.post(format!("{base_url}/api/v1/veco/repos"))
        .bearer_auth(&tok)
        .json(&json!({ "path": "alice/tmpl", "private": false }))
        .send()
        .await
        .unwrap();
    for (p, c) in [
        ("README.md", "# Template\n"),
        ("hello.fol", "fun hi() = {};\n"),
    ] {
        http.post(format!("{base_url}/api/v1/veco/repo/alice/tmpl/-/file"))
            .bearer_auth(&tok)
            .json(&json!({ "branch": "main", "path": p, "content": c, "message": p }))
            .send()
            .await
            .unwrap();
    }

    // Create `alice/from-tmpl` from template -> must have 1 fresh root commit (no template history)!
    let created = http
        .post(format!("{base_url}/api/v1/veco/repos"))
        .bearer_auth(&tok)
        .json(&json!({
            "path": "alice/from-tmpl",
            "private": false,
            "template": "alice/tmpl"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);

    let summary: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/from-tmpl/-/summary"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(summary["commit_count"], 1);
    let head_sha = summary["latest_commit"]["oid"]
        .as_str()
        .unwrap()
        .to_string();

    // Raw file shortcut + ETag + 304 Not Modified.
    let raw1 = http
        .get(format!("{base_url}/alice/from-tmpl/raw/main/hello.fol"))
        .send()
        .await
        .unwrap();
    assert_eq!(raw1.status().as_u16(), 200);
    assert_eq!(
        raw1.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let etag = raw1
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(raw1.text().await.unwrap(), "fun hi() = {};\n");

    let raw304 = http
        .get(format!("{base_url}/alice/from-tmpl/raw/main/hello.fol"))
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(raw304.status().as_u16(), 304);

    // Record CI status + release -> verify SVG badges and Atom XML feeds.
    http.post(format!(
        "{base_url}/api/v1/veco/repo/alice/from-tmpl/-/ci/status"
    ))
    .bearer_auth(&tok)
    .json(&json!({ "commit": head_sha, "context": "cast", "state": "success" }))
    .send()
    .await
    .unwrap();
    http.post(format!(
        "{base_url}/api/v1/veco/repo/alice/from-tmpl/-/release"
    ))
    .bearer_auth(&tok)
    .json(&json!({ "tag": "v0.2.0", "title": "Beta", "body": "Notes" }))
    .send()
    .await
    .unwrap();
    http.post(format!(
        "{base_url}/api/v1/veco/repo/alice/from-tmpl/-/issues"
    ))
    .bearer_auth(&tok)
    .json(&json!({ "title": "Track progress" }))
    .send()
    .await
    .unwrap();

    for (badge, expected) in [
        ("ci.svg", "passing"),
        ("release.svg", "v0.2.0"),
        ("issues.svg", "1 open"),
    ] {
        let r = http
            .get(format!(
                "{base_url}/api/v1/veco/repo/alice/from-tmpl/-/badge/{badge}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert!(
            r.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("image/svg+xml")
        );
        let body = r.text().await.unwrap();
        assert!(
            body.contains("<svg") && body.contains(expected),
            "{badge}: {body}"
        );
    }

    for (feed, expected) in [
        ("commits.atom", "Initial commit from template"),
        ("releases.atom", "v0.2.0"),
        ("issues.atom", "Track progress"),
    ] {
        let r = http
            .get(format!(
                "{base_url}/api/v1/veco/repo/alice/from-tmpl/-/feed/{feed}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 200);
        assert!(
            r.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("application/atom+xml")
        );
        let body = r.text().await.unwrap();
        assert!(
            body.contains("<feed xmlns=\"http://www.w3.org/2005/Atom\"") && body.contains(expected),
            "{feed}: {body}"
        );
    }

    // Fork `alice/from-tmpl` -> `alice/forked`, advance upstream, then sync-fork!
    let forked = http
        .post(format!(
            "{base_url}/api/v1/veco/repo/alice/from-tmpl/-/fork"
        ))
        .bearer_auth(&tok)
        .json(&json!({ "dst": "alice/forked" }))
        .send()
        .await
        .unwrap();
    assert!(forked.status().is_success());

    http.post(format!(
        "{base_url}/api/v1/veco/repo/alice/from-tmpl/-/file"
    ))
    .bearer_auth(&tok)
    .json(&json!({
        "branch": "main",
        "path": "upstream.txt",
        "content": "new upstream commit\n",
        "message": "upstream update"
    }))
    .send()
    .await
    .unwrap();

    let sync1: Value = http
        .post(format!(
            "{base_url}/api/v1/veco/repo/alice/forked/-/sync-fork"
        ))
        .bearer_auth(&tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sync1["status"], "fast_forwarded");

    let sync2: Value = http
        .post(format!(
            "{base_url}/api/v1/veco/repo/alice/forked/-/sync-fork"
        ))
        .bearer_auth(&tok)
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sync2["status"], "up_to_date");

    srv.abort();
}
