//! Integration tests for v0.2.6 Jujutsu graph/revsets, symbols, treemap, pulse, and activity heatmap APIs.

use serde_json::Value;
use tempfile::tempdir;

use veco::auth::AuthService;
use veco::config::VecoConfig;
use veco::events::EventBus;
use veco::git::RepoManager;
use veco::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};
use veco::http::{AppState, serve_tcp};
use veco::path::RepoPath;
use veco::store::{StateStore, TokenScope};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jj_graph_symbols_treemap_pulse_and_heatmap_rbac() {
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

    let auth = AuthService::new(store.clone());
    let (token, _) = auth
        .create_token(
            "alice",
            "ro",
            vec![TokenScope::RepoRead, TokenScope::RepoWrite],
            None,
        )
        .unwrap();

    let bus = EventBus::default();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());

    let pub_rp = RepoPath::parse("alice/public-app").unwrap();
    let priv_rp = RepoPath::parse("alice/secret-app").unwrap();
    mgr.create_repo(&pub_rp, Some(false), Some("public"), None)
        .unwrap();
    mgr.create_repo(&priv_rp, Some(true), Some("private"), None)
        .unwrap();

    let author = CommitAuthor {
        name: "Alice".into(),
        email: "alice@example.com".into(),
    };
    let pub_bare = pub_rp.bare_disk_path(&cfg.repos_dir);
    write_file_in_bare_repo(
        &pub_bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "src/lib.rs".into(),
            content: b"pub struct Engine;\npub fn boot() -> Engine { Engine }\n".to_vec(),
            message: "add engine".into(),
            author: author.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let priv_bare = priv_rp.bare_disk_path(&cfg.repos_dir);
    write_file_in_bare_repo(
        &priv_bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# Secret\n".to_vec(),
            message: "secret init".into(),
            author,
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let state = AppState::new(cfg, store, bus);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(serve_tcp(state, listener));
    let http = reqwest::Client::new();

    // Anonymous access to private repo endpoints is rejected.
    for op in [
        "graph",
        "symbols?path=README.md",
        "treemap",
        "pulse?days=30",
    ] {
        let resp = http
            .get(format!(
                "{base_url}/api/v1/veco/repo/alice/secret-app/-/{op}"
            ))
            .send()
            .await
            .unwrap();
        assert!(
            resp.status() == 401 || resp.status() == 403,
            "expected 401/403 for private {op}, got {}",
            resp.status()
        );
    }

    // Graph with revset filter on public repo.
    let graph: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/public-app/-/graph?limit=50&revset=author(substring-i:%22alice%22)%20%26%20bookmarks()"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(graph["commits"].as_array().unwrap().len(), 1);
    assert_eq!(graph["commits"][0]["author"], "Alice");

    // Symbols extraction on Rust source.
    let syms: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/public-app/-/symbols?path=src/lib.rs"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = syms.as_array().unwrap();
    assert!(
        arr.iter()
            .any(|s| s["name"] == "Engine" && s["kind"] == "struct")
    );
    assert!(arr.iter().any(|s| s["name"] == "boot" && s["kind"] == "fn"));

    // Treemap.
    let tm: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/public-app/-/treemap"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tm["file_count"], 1);
    assert!(tm["total_bytes"].as_u64().unwrap() > 0);

    // Pulse.
    let pulse: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/public-app/-/pulse?days=30"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pulse["total_commits"], 1);
    assert_eq!(pulse["active_days"], 1);
    assert_eq!(pulse["daily"].as_array().unwrap().len(), 30);

    // Activity heatmap respects read RBAC: anon sees only 1 public repo, alice sees both.
    let anon_hm: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/activity/heatmap?owner=alice&days=30"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(anon_hm["repo_count"], 1);
    assert_eq!(anon_hm["total_commits"], 1);

    let auth_hm: Value = http
        .get(format!(
            "{base_url}/api/v1/veco/activity/heatmap?owner=alice&days=30"
        ))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(auth_hm["repo_count"], 2);
    assert_eq!(auth_hm["total_commits"], 2);

    server.abort();
}
