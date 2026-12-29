//! End-to-end integration tests for Phase 0 seams and Gitea forge parity features.

use tempfile::tempdir;

use veco::auth::AuthService;
use veco::config::VecoConfig;
use veco::events::EventBus;
use veco::git::RepoManager;
use veco::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};
use veco::http::{AppState, serve_tcp};
use veco::path::RepoPath;
use veco::store::{StateStore, TokenScope};

fn alice() -> CommitAuthor {
    CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase0_collaborators_branch_protections_releases_wiki_website_and_mirror_ns() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();
    store.create_user("bob", None, None, false, false).unwrap();
    store
        .create_user("carol", None, None, false, false)
        .unwrap();
    store
        .create_org(
            "acme",
            Some("Acme"),
            None,
            veco::store::OrgVisibility::Public,
            Some("alice"),
        )
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (alice_tok, _) = auth
        .create_token("alice", "alice-admin", vec![TokenScope::Admin], None)
        .unwrap();
    let (bob_tok, _) = auth
        .create_token("bob", "bob-rw", vec![TokenScope::Write], None)
        .unwrap();
    let (bob_owner_tok, _) = auth
        .create_token("bob", "bob-owner", vec![TokenScope::Admin], None)
        .unwrap();
    let (carol_tok, _) = auth
        .create_token("carol", "carol-rw", vec![TokenScope::Write], None)
        .unwrap();

    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
    let rp_a = RepoPath::parse("alice/app").unwrap();
    let rp_b = RepoPath::parse("bob/other").unwrap();
    mgr.create_repo(&rp_a, Some(true), Some("private app"), None)
        .unwrap();
    mgr.create_repo(&rp_b, Some(false), Some("bob repo"), None)
        .unwrap();
    write_file_in_bare_repo(
        &rp_a.bare_disk_path(&cfg.repos_dir),
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# App\n".to_vec(),
            message: "init".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = serve_tcp(state, listener).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. Collaborators CRUD backed by policy.toml actually grants access to private repo.
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/repo/alice/app/-/summary"))
            .bearer_auth(&bob_tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let add_collab = http
        .post(format!("{base}/api/v1/veco/repo/alice/app/-/collaborators"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "username": "bob", "permission": "write" }))
        .send()
        .await
        .unwrap();
    assert_eq!(add_collab.status(), 200);

    let sum_bob = http
        .get(format!("{base}/api/v1/veco/repo/alice/app/-/summary"))
        .bearer_auth(&bob_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(sum_bob.status(), 200);
    let sum_json: serde_json::Value = sum_bob.json().await.unwrap();
    assert_eq!(sum_json["repo"]["collaborators"][0]["username"], "bob");
    assert_eq!(sum_json["repo"]["collaborators"][0]["permission"], "write");

    // Non-admin bob cannot remove collaborators on alice/app.
    assert_eq!(
        http.delete(format!(
            "{base}/api/v1/veco/repo/alice/app/-/collaborators/bob"
        ))
        .bearer_auth(&bob_tok)
        .send()
        .await
        .unwrap()
        .status(),
        403
    );
    assert_eq!(
        http.delete(format!(
            "{base}/api/v1/veco/repo/alice/app/-/collaborators/bob"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/repo/alice/app/-/summary"))
            .bearer_auth(&bob_tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 2. Branch protections CRUD + require_signed_commits + cross-repo delete isolation.
    let bp_resp = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/app/-/branch-protections"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "branch_pattern": "release/*",
            "block_force_push": true,
            "require_approvals": 2,
            "require_ci": true,
            "require_signed_commits": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bp_resp.status(), 200);
    let bp_json: serde_json::Value = bp_resp.json().await.unwrap();
    let bp_id = bp_json["id"].as_str().unwrap().to_string();
    assert_eq!(bp_json["require_signed_commits"], true);

    let bps: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/alice/app/-/branch-protections"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bps.as_array().unwrap().len(), 1);
    assert_eq!(bps[0]["require_approvals"], 2);
    assert_eq!(bps[0]["require_signed_commits"], true);

    // Bob (owner/admin of bob/other) must NOT be able to delete alice/app's branch protection!
    let cross_del = http
        .delete(format!(
            "{base}/api/v1/veco/repo/bob/other/-/branch-protections/{bp_id}"
        ))
        .bearer_auth(&bob_owner_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_del.status(), 404);

    assert_eq!(
        http.delete(format!(
            "{base}/api/v1/veco/repo/alice/app/-/branch-protections/{bp_id}"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .status(),
        200
    );

    // 3. Repo website persists in settings and rejects non-HTTP schemes.
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/app/-/settings"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({ "website": "javascript:alert(1)" }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/app/-/settings"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({ "website": "https://docs.example.org" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let info_json: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/repo/alice/app/-/info"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_json["website"], "https://docs.example.org");

    // 4. Releases persist draft & prerelease across native & Gitea compat endpoints and edit.
    let rel_create = http
        .post(format!("{base}/api/v1/veco/repo/alice/app/-/release"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "tag": "v0.1.0-rc1",
            "title": "RC 1",
            "body": "testing",
            "draft": true,
            "prerelease": true
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(rel_create.status(), 200);
    let rel_list: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/repo/alice/app/-/releases"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rel_list[0]["draft"], true);
    assert_eq!(rel_list[0]["prerelease"], true);

    let compat_rels: serde_json::Value = http
        .get(format!("{base}/api/v1/repos/alice/app/releases"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(compat_rels[0]["draft"], true);
    assert_eq!(compat_rels[0]["prerelease"], true);

    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/app/-/release/edit"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({
                "tag": "v0.1.0-rc1",
                "title": "RC 1 Published",
                "body": "ready",
                "draft": false,
                "prerelease": true
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let rel_after: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/repo/alice/app/-/releases"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rel_after[0]["draft"], false);
    assert_eq!(rel_after[0]["prerelease"], true);

    // 5. Nested wiki slugs work end-to-end and reject path traversal.
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/app/-/wiki"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({ "slug": "../escape", "content": "bad" }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/app/-/wiki"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({ "slug": "guide/setup", "content": "# Setup\nHello" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let wiki_pages: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/repo/alice/app/-/wiki"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        wiki_pages
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["slug"] == "guide/setup")
    );
    let wiki_body: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/alice/app/-/wiki?path=guide/setup"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(wiki_body["content"].as_str().unwrap().contains("Setup"));

    // 6. Mirror namespace HTTP endpoint enforces owner/admin auth for both users and orgs.
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/mirrors/namespace/bob"))
            .bearer_auth(&carol_tok)
            .json(&serde_json::json!({ "namespace": "hijack" }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/mirrors/namespace/bob"))
            .bearer_auth(&bob_tok)
            .json(&serde_json::json!({ "namespace": "github.com/bob" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/mirrors/namespace/acme"))
            .bearer_auth(&bob_tok)
            .json(&serde_json::json!({ "namespace": "github.com/evil" }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/mirrors/namespace/acme"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({ "namespace": "github.com/acme" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 7. CI trigger accepts ref alias and HEAD without explicit commit OID.
    let ci_resp = http
        .post(format!("{base}/api/v1/veco/repo/alice/app/-/ci/trigger"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "ref": "main" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ci_resp.status(), 200);
    let ci_head = http
        .post(format!("{base}/api/v1/veco/repo/alice/app/-/ci/trigger"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "ref": "HEAD" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ci_head.status(), 200);

    // 8. Regression checks from Phase 0 audit:
    // - Leading slash wiki slug rejected
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/app/-/wiki"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({ "slug": "/leading", "content": "bad" }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    // - Repo-scoped token rejected on global mirror namespace endpoint
    let mut grants = std::collections::BTreeMap::new();
    grants.insert(
        "bob/other".to_string(),
        veco::auth::VecoRepoPerm {
            read: true,
            write: true,
            admin: false,
        },
    );
    let (bob_scoped_tok, _) = auth
        .create_token_with_grants(
            "bob",
            "bob-repo-only",
            vec![TokenScope::Write],
            None,
            None,
            Some(grants),
        )
        .unwrap();
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/mirrors/namespace/bob"))
            .bearer_auth(&bob_scoped_tok)
            .json(&serde_json::json!({ "namespace": "github.com/scoped" }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // - Public repo collaborator list is hidden from read-only / non-writer callers
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/repo/bob/other/-/collaborators"))
            .bearer_auth(&carol_tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let carol_sum: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/repo/bob/other/-/summary"))
        .bearer_auth(&carol_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(carol_sum["repo"].get("collaborators").is_none());

    // - DELETE /-/tag clears release_meta for that tag
    assert_eq!(
        http.delete(format!(
            "{base}/api/v1/veco/repo/alice/app/-/tag?rev=v0.1.0-rc1"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    let rec_after_tag_del = store.get_repo_by_path(&rp_a).unwrap().unwrap();
    assert!(!rec_after_tag_del.release_meta.contains_key("v0.1.0-rc1"));

    // - Moving and trashing repos migrates/cleans up collab & branch-protection rules
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/app/-/collaborators"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({ "username": "bob", "permission": "write" }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let rp_a_moved = RepoPath::parse("alice/app-renamed").unwrap();
    mgr.move_repo(&rp_a, &rp_a_moved).unwrap();
    let policy_moved = veco::acl::Policy::load_or_default(&cfg.policy_path()).unwrap();
    assert!(
        policy_moved
            .rules
            .iter()
            .any(|r| r.id == "collab:alice/app-renamed:bob")
    );
    assert!(
        !policy_moved
            .rules
            .iter()
            .any(|r| r.id == "collab:alice/app:bob")
    );
    mgr.trash_repo(&rp_a_moved, "alice").unwrap();
    let policy_trashed = veco::acl::Policy::load_or_default(&cfg.policy_path()).unwrap();
    assert!(
        !policy_trashed
            .rules
            .iter()
            .any(|r| r.id == "collab:alice/app-renamed:bob")
    );

    server.abort();
}

#[tokio::test]
async fn phase3_cross_fork_codeowners_gitea_compat_templates_reactions_and_lfs_locks() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();
    store.create_user("bob", None, None, false, false).unwrap();
    store
        .create_user("carol", None, None, false, false)
        .unwrap();
    store
        .create_org(
            "acme",
            None,
            None,
            veco::store::OrgVisibility::Public,
            Some("alice"),
        )
        .unwrap();
    store
        .create_org_team("acme", "core", None, veco::store::TeamPermission::Write)
        .unwrap();
    store
        .add_org_member("acme", "carol", veco::store::OrgRole::Member)
        .unwrap();
    store.add_team_member("acme", "core", "carol").unwrap();

    let auth = AuthService::new(store.clone());
    let (alice_tok, _) = auth
        .create_token("alice", "t", vec![TokenScope::Admin], None)
        .unwrap();
    let (bob_tok, _) = auth
        .create_token("bob", "t", vec![TokenScope::Admin], None)
        .unwrap();
    let (carol_tok, _) = auth
        .create_token("carol", "t", vec![TokenScope::Admin], None)
        .unwrap();

    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
    let rp_up = RepoPath::parse("alice/upstream").unwrap();
    mgr.create_repo(&rp_up, Some(false), Some("upstream"), Some("main"))
        .unwrap();
    let up_bare = rp_up.bare_disk_path(&cfg.repos_dir);
    let alice = CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    };
    let bob = CommitAuthor {
        name: "bob".into(),
        email: "bob@example.com".into(),
    };
    write_file_in_bare_repo(
        &up_bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# Upstream\n".to_vec(),
            message: "init".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    write_file_in_bare_repo(
        &up_bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: ".github/CODEOWNERS".into(),
            content: b"src/* @acme/core\n*.md @bob\n".to_vec(),
            message: "add codeowners".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    write_file_in_bare_repo(
        &up_bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: ".veco/ISSUE_TEMPLATE/bug.md".into(),
            content: b"---\nname: Bug Report\nabout: Report a defect\ntitle: \"bug: \"\nlabels: [bug, triage]\n---\nSteps to reproduce:\n".to_vec(),
            message: "add issue template".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    write_file_in_bare_repo(
        &up_bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: ".veco/PATCH_TEMPLATE.md".into(),
            content: b"---\nname: Patch Summary\n---\nDescribe your change.\n".to_vec(),
            message: "add patch template".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    // Fork into bob/upstream and create a feature branch only in Bob's fork.
    let rp_fork = RepoPath::parse("bob/upstream").unwrap();
    mgr.fork_repo(&rp_up, &rp_fork, Some(false)).unwrap();
    let fork_bare = rp_fork.bare_disk_path(&cfg.repos_dir);
    veco::git::write::create_branch(&fork_bare, "fork-feat", "main").unwrap();
    write_file_in_bare_repo(
        &fork_bare,
        &FileWriteRequest {
            branch: "fork-feat".into(),
            file_path: "src/lib.rs".into(),
            content: b"pub fn hi() -> i32 { 42 }\n".to_vec(),
            message: "feat from fork".into(),
            author: bob.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    // Also create a private fork under bob/secret-fork to verify ACL enforcement on cross-fork PRs.
    let rp_priv_fork = RepoPath::parse("bob/secret-fork").unwrap();
    mgr.fork_repo(&rp_up, &rp_priv_fork, Some(true)).unwrap();
    let priv_fork_bare = rp_priv_fork.bare_disk_path(&cfg.repos_dir);
    veco::git::write::create_branch(&priv_fork_bare, "secret-branch", "main").unwrap();

    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = serve_tcp(state, listener).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Grant bob write collaborator on alice/upstream so bob can open patches, and grant carol write to review.
    for u in ["bob", "carol"] {
        assert_eq!(
            http.post(format!(
                "{base}/api/v1/veco/repo/alice/upstream/-/collaborators"
            ))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({ "username": u, "permission": "write" }))
            .send()
            .await
            .unwrap()
            .status(),
            200
        );
    }

    // 1. Templates discovery (`GET /-/templates`) parses YAML frontmatter.
    let tmpl: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/alice/upstream/-/templates"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(tmpl["issue_templates"].as_array().unwrap().len(), 1);
    assert_eq!(tmpl["issue_templates"][0]["name"], "Bug Report");
    assert_eq!(tmpl["issue_templates"][0]["labels"][0], "bug");
    assert_eq!(tmpl["patch_templates"].as_array().unwrap().len(), 1);

    // 2. Forks listing (`GET /-/forks`) respects private fork ACL (carol sees bob/upstream, not bob/secret-fork).
    let carol_forks: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/repo/alice/upstream/-/forks"))
        .bearer_auth(&carol_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let fork_paths: Vec<&str> = carol_forks
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["path"].as_str())
        .collect();
    assert!(fork_paths.contains(&"bob/upstream"));
    assert!(!fork_paths.contains(&"bob/secret-fork"));

    // 3. Cross-fork patch ACL: carol cannot open PR from bob's private fork!
    let forbidden_pr = http
        .post(format!("{base}/api/v1/veco/repo/alice/upstream/-/patches"))
        .bearer_auth(&carol_tok)
        .json(&serde_json::json!({
            "title": "Leak secret",
            "base": "main",
            "head": "secret-branch",
            "head_repo": "bob/secret-fork"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_pr.status(), 403);

    // 4. Enable `require_codeowners` branch protection on `main`.
    let bp_resp: serde_json::Value = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/upstream/-/branch-protections"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "branch_pattern": "main",
            "block_force_push": true,
            "require_codeowners": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bp_resp["require_codeowners"], true);

    // 5. Bob opens cross-fork PR from `bob/upstream:fork-feat` -> `alice/upstream:main`.
    // CODEOWNERS (`src/* @acme/core` -> carol) must auto-populate `requested_reviewers`!
    let pr: serde_json::Value = http
        .post(format!("{base}/api/v1/veco/repo/alice/upstream/-/patches"))
        .bearer_auth(&bob_tok)
        .json(&serde_json::json!({
            "title": "Add src/lib.rs from fork",
            "base": "main",
            "head": "fork-feat",
            "head_repo": "bob/upstream"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pr["head_repo_path"], "bob/upstream");
    assert!(
        pr["requested_reviewers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "carol"),
        "expected carol auto-requested via @acme/core CODEOWNERS, got: {pr}"
    );
    let pr_id = pr["id"].as_str().unwrap().to_string();

    // Suggested reviewers prioritizes CODEOWNER `carol` with `is_codeowner: true`.
    let suggested: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/alice/upstream/-/patches/reviewers/suggest?id={pr_id}"
        ))
        .bearer_auth(&bob_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(suggested[0]["username"], "carol");
    assert_eq!(suggested[0]["is_codeowner"], true);

    // Merge readiness reports `require_codeowners: true`, `codeowners_satisfied: false`, `ready: false`.
    let readiness: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/alice/upstream/-/patches/readiness?id={pr_id}"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(readiness["require_codeowners"], true);
    assert_eq!(readiness["codeowners_satisfied"], false);
    assert_eq!(readiness["ready"], false);

    // Merging before CODEOWNER approval fails with 403!
    let blocked_merge = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/upstream/-/patches/merge"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "id": pr_id, "strategy": "merge" }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked_merge.status(), 403);

    // 6. Emoji reactions on patch body & comments (plus rejecting unsupported emojis).
    let bad_react = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/upstream/-/patches/react"
        ))
        .bearer_auth(&bob_tok)
        .json(&serde_json::json!({ "id": pr_id, "emoji": "invalid_emoji", "add": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_react.status(), 400);

    let reacted: serde_json::Value = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/upstream/-/patches/react"
        ))
        .bearer_auth(&bob_tok)
        .json(&serde_json::json!({ "id": pr_id, "emoji": "rocket", "add": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reacted["reactions"]["rocket"][0], "bob");

    // 7. Carol approves via Gitea-compat `/pulls/1/reviews` -> readiness passes -> merge via Gitea-compat `/pulls/1/merge`!
    let rev_resp = http
        .post(format!(
            "{base}/api/v1/repos/alice/upstream/pulls/1/reviews"
        ))
        .bearer_auth(&carol_tok)
        .json(&serde_json::json!({ "event": "APPROVED", "body": "LGTM from core" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), 200);

    let merge_compat: serde_json::Value = http
        .post(format!("{base}/api/v1/repos/alice/upstream/pulls/1/merge"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "Do": "merge", "delete_branch_after_merge": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(merge_compat["merged"], true);

    // 8. Gitea-compat branches, contents (protected main blocks direct push -> 403; dev branch POST/GET/PUT/DELETE base64 + sha CAS), labels, milestones, hooks, keys, orgs.
    let branches_compat: serde_json::Value = http
        .get(format!("{base}/api/v1/repos/alice/upstream/branches"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        branches_compat
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["name"] == "main")
    );

    // Protected `main` (require_codeowners=true) blocks direct `/contents` commit with 403!
    assert_eq!(
        http.post(format!(
            "{base}/api/v1/repos/alice/upstream/contents/docs/blocked.txt"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "content": B64.encode(b"blocked\n"),
            "message": "blocked",
            "branch": "main"
        }))
        .send()
        .await
        .unwrap()
        .status(),
        403
    );

    veco::git::write::create_branch(&up_bare, "dev", "main").unwrap();
    let create_file = http
        .post(format!(
            "{base}/api/v1/repos/alice/upstream/contents/docs/hello.txt"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "content": B64.encode(b"hello compat\n"),
            "message": "add hello",
            "branch": "dev"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(create_file.status(), 201);
    let get_file: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/repos/alice/upstream/contents/docs/hello.txt?ref=dev"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        B64.decode(get_file["content"].as_str().unwrap()).unwrap(),
        b"hello compat\n"
    );
    let file_sha = get_file["sha"].as_str().unwrap().to_string();
    assert_eq!(
        http.put(format!(
            "{base}/api/v1/repos/alice/upstream/contents/docs/hello.txt"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "content": B64.encode(b"stale\n"),
            "message": "stale sha",
            "branch": "dev",
            "sha": "0000000000000000000000000000000000000000"
        }))
        .send()
        .await
        .unwrap()
        .status(),
        409
    );
    assert_eq!(
        http.put(format!(
            "{base}/api/v1/repos/alice/upstream/contents/docs/hello.txt"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "content": B64.encode(b"updated compat\n"),
            "message": "update hello",
            "branch": "dev",
            "sha": file_sha
        }))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    assert_eq!(
        http.delete(format!(
            "{base}/api/v1/repos/alice/upstream/contents/docs/hello.txt"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "message": "rm hello", "branch": "dev" }))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );

    let lbl_resp = http
        .post(format!("{base}/api/v1/repos/alice/upstream/labels"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "name": "enhancement", "color": "#00ff00" }))
        .send()
        .await
        .unwrap();
    assert_eq!(lbl_resp.status(), 201);
    assert_eq!(
        http.delete(format!("{base}/api/v1/repos/alice/upstream/labels/1"))
            .bearer_auth(&alice_tok)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );

    let org_compat: serde_json::Value = http
        .get(format!("{base}/api/v1/orgs/acme"))
        .bearer_auth(&carol_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(org_compat["username"], "acme");
    let user_orgs: serde_json::Value = http
        .get(format!("{base}/api/v1/user/orgs"))
        .bearer_auth(&carol_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        user_orgs
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["username"] == "acme")
    );

    // 9. Git LFS Locks API (create, duplicate 409, list, verify, non-owner unlock 403, admin force unlock 200).
    let lock_create = http
        .post(format!("{base}/alice/upstream.git/info/lfs/locks"))
        .bearer_auth(&bob_tok)
        .json(&serde_json::json!({ "path": "assets/model.bin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(lock_create.status(), 201);
    let lock_json: serde_json::Value = lock_create.json().await.unwrap();
    let lock_id = lock_json["lock"]["id"].as_str().unwrap().to_string();
    assert_eq!(lock_json["lock"]["owner"]["name"], "bob");

    let lock_dup = http
        .post(format!("{base}/alice/upstream.git/info/lfs/locks"))
        .bearer_auth(&carol_tok)
        .json(&serde_json::json!({ "path": "assets/model.bin" }))
        .send()
        .await
        .unwrap();
    assert_eq!(lock_dup.status(), 409);

    let verify_carol: serde_json::Value = http
        .post(format!("{base}/alice/upstream.git/info/lfs/locks/verify"))
        .bearer_auth(&carol_tok)
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify_carol["ours"].as_array().unwrap().len(), 0);
    assert_eq!(verify_carol["theirs"].as_array().unwrap().len(), 1);

    let veco_locks: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/alice/upstream/-/lfs/locks"
        ))
        .bearer_auth(&carol_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(veco_locks[0]["path"], "assets/model.bin");

    // Carol cannot unlock Bob's lock (even with force: true, since Carol is not repo:admin).
    assert_eq!(
        http.post(format!(
            "{base}/alice/upstream.git/info/lfs/locks/{lock_id}/unlock"
        ))
        .bearer_auth(&carol_tok)
        .json(&serde_json::json!({ "force": true }))
        .send()
        .await
        .unwrap()
        .status(),
        403
    );

    // Alice (owner/admin) can force-unlock Bob's lock cleanly.
    assert_eq!(
        http.post(format!(
            "{base}/alice/upstream.git/info/lfs/locks/{lock_id}/unlock"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "force": true }))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );

    server.abort();
}

#[tokio::test]
async fn phase4_revert_cherry_pick_multifile_attachments_wiki_history_notify_and_quotas() {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as B64;

    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.webhooks.allowed_cidrs = vec!["127.0.0.1/32".into()];
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();

    let auth = AuthService::new(store.clone());
    let (alice_tok, _) = auth
        .create_token("alice", "t", vec![TokenScope::Admin], None)
        .unwrap();

    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
    let rp = RepoPath::parse("alice/ergo").unwrap();
    mgr.create_repo(&rp, Some(false), Some("ergonomics"), Some("main"))
        .unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);
    let alice = CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    };
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# Ergo\n".to_vec(),
            message: "feat: initial".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    veco::git::write::create_branch(&bare, "release", "main").unwrap();
    veco::git::write::create_branch(&bare, "feat-1", "main").unwrap();
    let feat_commit = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat-1".into(),
            file_path: "feature.txt".into(),
            content: b"new feature\n".to_vec(),
            message: "feat: add feature".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap()
    .commit_oid;

    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = serve_tcp(state, listener).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. Multi-file atomic web commit (create + update + rename + delete in 1 commit!).
    let mf: serde_json::Value = http
        .post(format!("{base}/api/v1/veco/repo/alice/ergo/-/commit-files"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "branch": "main",
            "message": "feat: atomic multi-file commit",
            "operations": [
                { "action": "create", "path": "a.txt", "content": "alpha\n" },
                { "action": "create", "path": "b.txt", "content": "beta\n" },
                { "action": "update", "path": "README.md", "content": "# Ergo Updated\n" },
                { "action": "rename", "old_path": "a.txt", "path": "docs/a.txt" },
                { "action": "delete", "path": "b.txt" }
            ]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mf["files_changed"], 5);
    assert_eq!(mf["change_id"].as_str().unwrap().len(), 32);

    // 2. Commit cherry-pick onto `release` + commit revert on `release`!
    let cp: serde_json::Value = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/ergo/-/commit/cherry-pick"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "rev": feat_commit,
            "target_branch": "release"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cp["branch"], "release");
    let cp_oid = cp["commit_oid"].as_str().unwrap().to_string();
    assert!(veco::git::read::read_blob(&bare, Some("release"), "feature.txt").is_ok());

    let rev_c: serde_json::Value = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/ergo/-/commit/revert"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "rev": cp_oid,
            "target_branch": "release"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rev_c["branch"], "release");
    assert!(veco::git::read::read_blob(&bare, Some("release"), "feature.txt").is_err());

    // 3. Create patch, merge it, then web-revert merged patch (`POST /-/patches/revert`)!
    let p: serde_json::Value = http
        .post(format!("{base}/api/v1/veco/repo/alice/ergo/-/patches"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "title": "Land feat-1",
            "base": "main",
            "head": "feat-1"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let pid = p["id"].as_str().unwrap().to_string();
    assert_eq!(
        http.post(format!(
            "{base}/api/v1/veco/repo/alice/ergo/-/patches/merge"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "id": pid, "strategy": "merge" }))
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    let rev_p: serde_json::Value = http
        .post(format!(
            "{base}/api/v1/veco/repo/alice/ergo/-/patches/revert"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "id": pid }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(rev_p["title"].as_str().unwrap().starts_with("Revert"));
    assert_eq!(rev_p["state"], "open");

    // 4. Markdown attachments (sandboxed CSP + nosniff + active content rejection).
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/ergo/-/attachments"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({
                "filename": "xss.svg",
                "content_base64": B64.encode(b"<svg onload=alert(1)/>"),
                "content_type": "image/svg+xml"
            }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    let att: serde_json::Value = http
        .post(format!("{base}/api/v1/veco/repo/alice/ergo/-/attachments"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "filename": "shot.png",
            "content_base64": B64.encode(b"\x89PNG\r\n\x1a\nhello"),
            "content_type": "image/png"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let att_url = att["url"].as_str().unwrap().to_string();
    let att_get = http
        .get(format!("{base}{att_url}"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(att_get.status(), 200);
    assert_eq!(
        att_get.headers().get("content-security-policy").unwrap(),
        "default-src 'none'; sandbox"
    );
    assert_eq!(
        att_get.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(
        att_get.headers().get("cache-control").unwrap(),
        "private, no-store"
    );

    // Anonymous attachment upload returns 401; invalid commit-files encoding returns 400.
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/ergo/-/attachments"))
            .json(&serde_json::json!({
                "filename": "anon.txt",
                "content_base64": B64.encode(b"hi")
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/veco/repo/alice/ergo/-/commit-files"))
            .bearer_auth(&alice_tok)
            .json(&serde_json::json!({
                "branch": "main",
                "message": "chore: bad encoding",
                "operations": [{ "action": "create", "path": "x.txt", "content": "hi", "encoding": "hex" }]
            }))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );

    // 5. Wiki revision history + diff (`GET /-/wiki/history`).
    for (msg, body_txt) in [("v1", "# Home v1\n"), ("v2", "# Home v2\nMore info\n")] {
        assert_eq!(
            http.post(format!("{base}/api/v1/veco/repo/alice/ergo/-/wiki"))
                .bearer_auth(&alice_tok)
                .json(&serde_json::json!({ "slug": "Home", "content": body_txt, "message": msg }))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    let wh: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/alice/ergo/-/wiki/history?slug=Home"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wh["commits"].as_array().unwrap().len(), 2);
    let latest_wiki_oid = wh["commits"][0]["oid"].as_str().unwrap();
    let wh_diff: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/veco/repo/alice/ergo/-/wiki/history?slug=Home&commit={latest_wiki_oid}"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        wh_diff["diff"]["files"][0]["patch"]
            .as_str()
            .unwrap()
            .contains("More info")
    );

    // 6. Pre-receive commit-message lint policy rejects non-matching commits and accepts matching ones.
    let mut lint_cfg = cfg.clone();
    lint_cfg.limits.commit_message_regex = Some("^(feat|fix|chore): .+".into());
    let bad_oid = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "release".into(),
            file_path: "lint.txt".into(),
            content: b"lint\n".to_vec(),
            message: "bad message without prefix".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap()
    .commit_oid;
    let alice_principal = veco::auth::Principal::User {
        username: "alice".into(),
        is_admin: true,
        token_scopes: None,
        repo_grants: None,
    };
    let lint_err = veco::hooks::pre_receive::check_pre_receive(
        &lint_cfg,
        &store,
        &bare,
        &rp,
        &alice_principal,
        &[veco::events::RefUpdate {
            old_oid: cp_oid.clone(),
            new_oid: bad_oid,
            ref_name: "refs/heads/release".into(),
        }],
    );
    assert!(lint_err.is_err());

    // 7. Outbound notifications dispatcher delivers to configured SSRF-validated webhook sink.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<serde_json::Value>(2);
    let sink_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink_listener.local_addr().unwrap();
    let sink_app = axum::Router::new().route(
        "/hook",
        axum::routing::post(
            move |axum::Json(v): axum::Json<serde_json::Value>| async move {
                let _ = tx.send(v).await;
                axum::http::StatusCode::OK
            },
        ),
    );
    let sink_srv = tokio::spawn(async move {
        let _ = axum::serve(sink_listener, sink_app).await;
    });
    let mut notify_cfg = cfg.clone();
    notify_cfg.notifications.enabled = true;
    notify_cfg.notifications.webhook_url = Some(format!("http://{sink_addr}/hook"));
    let count = veco::workspace::notify::dispatch_notification(
        &notify_cfg,
        &http,
        &veco::events::VecoEvent::CobChanged {
            repo_uuid: uuid::Uuid::new_v4(),
            kind: "patch".into(),
            object_id: pid,
            action: "merge".into(),
            actor: "alice".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(count, 1);
    let received = rx.recv().await.unwrap();
    assert_eq!(received["kind"], "cob");

    // SSRF guard blocks loopback when allowed_cidrs is empty.
    let mut blocked_notify = notify_cfg.clone();
    blocked_notify.webhooks.allowed_cidrs.clear();
    let blocked_count = veco::workspace::notify::dispatch_notification(
        &blocked_notify,
        &http,
        &veco::events::VecoEvent::CobChanged {
            repo_uuid: uuid::Uuid::new_v4(),
            kind: "patch".into(),
            object_id: "p2".into(),
            action: "create".into(),
            actor: "alice".into(),
        },
    )
    .await
    .unwrap();
    assert_eq!(blocked_count, 0);

    // ZERO_OID new-branch pre_receive push-lint only inspects newly pushed commits, not full history.
    veco::git::write::create_branch(&bare, "new-lint-branch", "main").unwrap();
    let good_new_oid = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "new-lint-branch".into(),
            file_path: "ok.txt".into(),
            content: b"ok\n".to_vec(),
            message: "feat: clean new branch commit".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap()
    .commit_oid;
    let zero_oid = "0000000000000000000000000000000000000000".to_string();
    assert!(
        veco::hooks::pre_receive::check_pre_receive(
            &lint_cfg,
            &store,
            &bare,
            &rp,
            &alice_principal,
            &[veco::events::RefUpdate {
                old_oid: zero_oid,
                new_oid: good_new_oid,
                ref_name: "refs/heads/new-lint-branch".into(),
            }],
        )
        .is_ok()
    );

    // Multi-commit rebase patch revert reverts ALL rebased commits.
    veco::git::write::create_branch(&bare, "rebase-multi", "main").unwrap();
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "rebase-multi".into(),
            file_path: "multi1.txt".into(),
            content: b"one\n".to_vec(),
            message: "feat: first rebase commit".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "rebase-multi".into(),
            file_path: "multi2.txt".into(),
            content: b"two\n".to_vec(),
            message: "feat: second rebase commit".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let multi_patch = veco::radicle::CobStore::create_patch(
        &bare,
        &veco::radicle::NewPatchRequest {
            title: "feat: multi rebase".into(),
            description: "two commits".into(),
            base_branch: "main".into(),
            head_branch: "rebase-multi".into(),
            labels: Vec::new(),
            draft: false,
            author: alice.clone(),
        },
    )
    .unwrap();
    let (merged_multi, multi_res) = veco::radicle::CobStore::merge_patch_with_store(
        &bare,
        &multi_patch.id,
        veco::git::merge::MergeStrategy::Rebase,
        &alice,
        Default::default(),
        Vec::new(),
        false,
        Some(&store),
    )
    .unwrap();
    assert_eq!(multi_res.commits_created, 2);
    let rev_multi =
        veco::review::revert_merged_patch(&bare, &merged_multi.id, None, false, &alice).unwrap();
    assert!(
        veco::git::read::read_blob(&bare, Some(&rev_multi.head_branch), "multi1.txt").is_err(),
        "first rebased commit file should be reverted"
    );
    assert!(
        veco::git::read::read_blob(&bare, Some(&rev_multi.head_branch), "multi2.txt").is_err(),
        "second rebased commit file should be reverted"
    );

    // Trashing + purging repo cleans up state_dir/attachments/<uuid>.
    let rec_before_purge = store.get_repo_by_path(&rp).unwrap().unwrap();
    let att_dir = cfg
        .state_dir
        .join("attachments")
        .join(rec_before_purge.uuid.to_string());
    assert!(att_dir.exists());
    let trashed = mgr.trash_repo(&rp, "alice").unwrap();
    mgr.purge_trash(&trashed.id.to_string()).unwrap();
    assert!(!att_dir.exists());

    sink_srv.abort();
    server.abort();
}

#[tokio::test]
async fn tea_cli_gitea_sdk_compat() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();
    store
        .create_org(
            "acme",
            Some("Acme Corp"),
            Some("Acme org"),
            veco::store::OrgVisibility::Public,
            Some("alice"),
        )
        .unwrap();

    let auth = AuthService::new(store.clone());
    let (alice_tok, _) = auth
        .create_token("alice", "tea-pat", vec![TokenScope::Admin], None)
        .unwrap();

    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
    let rp = RepoPath::parse("alice/demo").unwrap();
    mgr.create_repo(&rp, Some(false), Some("Demo repo for tea"), Some("main"))
        .unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);
    let alice = CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    };
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# Demo\n".to_vec(),
            message: "feat: initial commit".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    veco::git::write::create_branch(&bare, "feat/tea", "main").unwrap();
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat/tea".into(),
            file_path: "tea.txt".into(),
            content: b"tea compat\n".to_vec(),
            message: "feat: tea branch commit".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    veco::git::write::create_branch(&bare, "feat/gt", "main").unwrap();
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat/gt".into(),
            file_path: "gt.txt".into(),
            content: b"gt compat\n".to_vec(),
            message: "feat: gt branch commit".into(),
            author: alice.clone(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let wiki_dir = mgr.ensure_wiki_repo(&rp).unwrap();
    veco::git::write::wiki_save(&wiki_dir, "main", "Home", "# Demo Wiki\n", None, &alice).unwrap();
    let rec = store.get_repo_by_path(&rp).unwrap().unwrap();
    store
        .update_repo(rec.uuid, |r| {
            r.has_wiki = true;
            Ok(())
        })
        .unwrap();
    veco::git::write::create_release(&bare, "v1.0.0", "main", "Release v1.0.0", "Notes", &alice)
        .unwrap();
    let state = AppState::try_new(cfg, store, EventBus::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let app = veco::http::build_router(state, false);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = reqwest::Client::new();
    assert_eq!(
        http.post(format!("{base}/api/v1/repos/alice/demo/labels"))
            .header("Authorization", format!("token {alice_tok}"))
            .json(&serde_json::json!({ "name": "bug", "color": "#e11d48", "description": "Bug report" }))
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        http.post(format!("{base}/api/v1/repos/alice/demo/milestones"))
            .header("Authorization", format!("token {alice_tok}"))
            .json(&serde_json::json!({ "title": "v1", "description": "First milestone" }))
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    let ver: serde_json::Value = http
        .get(format!("{base}/api/v1/version"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ver["version"].as_str().unwrap().starts_with("1.22.0"));

    let me: serde_json::Value = http
        .get(format!("{base}/api/v1/user"))
        .header("Authorization", format!("token {alice_tok}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(me["id"].as_i64().unwrap() > 0);
    assert_eq!(me["login"], "alice");

    let user_repos: serde_json::Value = http
        .get(format!("{base}/api/v1/user/repos"))
        .header("Authorization", format!("token {alice_tok}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(user_repos.as_array().unwrap().len(), 1);
    assert!(user_repos[0]["id"].as_i64().unwrap() > 0);

    let orgs: serde_json::Value = http
        .get(format!("{base}/api/v1/orgs"))
        .header("Authorization", format!("token {alice_tok}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(orgs[0]["username"], "acme");
    assert!(orgs[0]["id"].as_i64().unwrap() > 0);

    // Create issue with numeric label ID (as `tea` / `gitea-sdk` sends).
    let created_issue: serde_json::Value = http
        .post(format!("{base}/api/v1/repos/alice/demo/issues"))
        .header("Authorization", format!("token {alice_tok}"))
        .json(&serde_json::json!({
            "title": "Test tea issue",
            "body": "Created via Gitea SDK payload",
            "labels": [1],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(created_issue["id"].as_i64().unwrap() > 0);
    assert_eq!(created_issue["number"], 1);
    assert_eq!(created_issue["labels"][0]["name"], "bug");

    // Verify Go nil-slice `null` arrays on issue creation, raw blob download, commits, wiki, and pagination.
    let null_arrays_resp = http
        .post(format!("{base}/api/v1/repos/alice/demo/issues"))
        .header("Authorization", format!("token {alice_tok}"))
        .json(&serde_json::json!({
            "title": "Issue with null arrays",
            "body": null,
            "labels": null,
            "assignees": null,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(null_arrays_resp.status(), 201);

    let raw_readme = http
        .get(format!("{base}/api/v1/repos/alice/demo/raw/README.md"))
        .header("Authorization", format!("token {alice_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(raw_readme.status(), 200);
    assert_eq!(raw_readme.text().await.unwrap(), "# Demo\n");

    let commits: serde_json::Value = http
        .get(format!("{base}/api/v1/repos/alice/demo/commits"))
        .header("Authorization", format!("token {alice_tok}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(commits.as_array().unwrap().len(), 1);
    assert_eq!(
        commits[0]["commit"]["message"].as_str().unwrap().trim(),
        "feat: initial commit"
    );

    let wiki_pages: serde_json::Value = http
        .get(format!("{base}/api/v1/repos/alice/demo/wiki/pages"))
        .header("Authorization", format!("token {alice_tok}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wiki_pages[0]["title"], "Home");

    let wiki_home: serde_json::Value = http
        .get(format!("{base}/api/v1/repos/alice/demo/wiki/page/Home"))
        .header("Authorization", format!("token {alice_tok}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wiki_home["title"], "Home");
    assert!(wiki_home["content_base64"].as_str().unwrap().len() > 4);

    let ms_page1 = http
        .get(format!(
            "{base}/api/v1/repos/alice/demo/milestones?page=1&limit=1"
        ))
        .header("Authorization", format!("token {alice_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        ms_page1
            .headers()
            .get("x-total-count")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        ms_page1
            .json::<serde_json::Value>()
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let ms_page2: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/repos/alice/demo/milestones?page=2&limit=1"
        ))
        .header("Authorization", format!("token {alice_tok}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ms_page2.as_array().unwrap().is_empty());

    // If real `tea` CLI is available in PATH, run end-to-end `tea` commands against this server.
    if std::process::Command::new("tea")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let tea_xdg = tmp.path().join("tea-xdg");
        std::fs::create_dir_all(&tea_xdg).unwrap();
        let run_tea = |label: &str, args: &[&str]| {
            let tea_xdg = tea_xdg.clone();
            let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            let label = label.to_string();
            async move {
                eprintln!("==> tea {label}: {:?}", owned_args);
                let out = tokio::process::Command::new("tea")
                    .args(&owned_args)
                    .stdin(std::process::Stdio::null())
                    .env("XDG_CONFIG_HOME", &tea_xdg)
                    .env("XDG_CACHE_HOME", &tea_xdg)
                    .env("HOME", &tea_xdg)
                    .output()
                    .await
                    .expect("run tea");
                (
                    out.status.success(),
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                )
            }
        };

        for (label, args) in [
            (
                "login add",
                vec![
                    "login",
                    "add",
                    "--name",
                    "localveco",
                    "--url",
                    &base,
                    "--token",
                    &alice_tok,
                ],
            ),
            ("whoami", vec!["whoami"]),
            ("repos ls", vec!["repos", "ls", "-l", "localveco"]),
            ("org ls", vec!["org", "ls", "-l", "localveco"]),
            (
                "issues ls",
                vec!["issues", "ls", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "issues create",
                vec![
                    "issues",
                    "create",
                    "-l",
                    "localveco",
                    "-r",
                    "alice/demo",
                    "-t",
                    "From real tea",
                    "-d",
                    "Body from tea",
                ],
            ),
            (
                "issues detail",
                vec!["issues", "1", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "comment",
                vec![
                    "comment",
                    "1",
                    "hello from tea",
                    "-l",
                    "localveco",
                    "-r",
                    "alice/demo",
                ],
            ),
            (
                "pulls create",
                vec![
                    "pulls",
                    "create",
                    "-l",
                    "localveco",
                    "-r",
                    "alice/demo",
                    "--head",
                    "feat/tea",
                    "--base",
                    "main",
                    "-t",
                    "Tea PR",
                ],
            ),
            (
                "pulls ls",
                vec!["pulls", "ls", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "pulls detail",
                vec!["pulls", "1", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "releases ls",
                vec!["releases", "ls", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "labels ls",
                vec!["labels", "ls", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "milestones ls",
                vec!["milestones", "ls", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "branches ls",
                vec!["branches", "ls", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "hooks ls",
                vec!["hooks", "ls", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "notifications (repo)",
                vec!["notifications", "-l", "localveco", "-r", "alice/demo"],
            ),
            (
                "notifications (mine)",
                vec!["notifications", "--mine", "-l", "localveco"],
            ),
        ] {
            let (ok, stdout, stderr) = run_tea(label, &args).await;
            assert!(
                ok,
                "tea {label} failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
            );
            assert!(
                !stdout.contains("error while loading"),
                "tea {label} had partial API error:\n{stdout}"
            );
            eprintln!(
                "   OK: {}",
                stdout.lines().take(3).collect::<Vec<_>>().join(" | ")
            );
        }
    }

    // If real `gt` (gitea/cli) is available in PATH, run end-to-end `gt` commands against this server.
    if std::process::Command::new("gt")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let gt_xdg = tmp.path().join("gt-xdg");
        std::fs::create_dir_all(&gt_xdg).unwrap();
        let run_gt = |label: &str, args: &[&str]| {
            let gt_xdg = gt_xdg.clone();
            let base = base.clone();
            let tok = alice_tok.clone();
            let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
            let label = label.to_string();
            async move {
                eprintln!("==> gt {label}: {:?}", owned_args);
                let out = tokio::process::Command::new("gt")
                    .args(&owned_args)
                    .stdin(std::process::Stdio::null())
                    .env("XDG_CONFIG_HOME", &gt_xdg)
                    .env("XDG_CACHE_HOME", &gt_xdg)
                    .env("HOME", &gt_xdg)
                    .env("GITEA_TOKEN", &tok)
                    .env("GITEA_CLI_HOST", &base)
                    .output()
                    .await
                    .expect("run gt");
                (
                    out.status.success(),
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                )
            }
        };

        let mut failures = Vec::new();
        for (label, args) in [
            ("auth status", vec!["auth", "status"]),
            ("repo list", vec!["repo", "list"]),
            ("repo view", vec!["repo", "view", "alice/demo"]),
            ("org list", vec!["org", "list"]),
            ("issue list", vec!["issue", "list", "-R", "alice/demo"]),
            (
                "issue create",
                vec![
                    "issue",
                    "create",
                    "-R",
                    "alice/demo",
                    "--title",
                    "From real gt",
                    "--body",
                    "Body from gt",
                ],
            ),
            ("issue view", vec!["issue", "view", "1", "-R", "alice/demo"]),
            (
                "issue comment",
                vec![
                    "issue",
                    "comment",
                    "1",
                    "-R",
                    "alice/demo",
                    "--body",
                    "hi from gt",
                ],
            ),
            (
                "pr create",
                vec![
                    "pr",
                    "create",
                    "-R",
                    "alice/demo",
                    "--head",
                    "feat/gt",
                    "--base",
                    "main",
                    "--title",
                    "GT PR",
                    "--body",
                    "Created by gt",
                ],
            ),
            ("pr list", vec!["pr", "list", "-R", "alice/demo"]),
            ("pr view", vec!["pr", "view", "1", "-R", "alice/demo"]),
            ("release list", vec!["release", "list", "-R", "alice/demo"]),
            ("label list", vec!["label", "list", "-R", "alice/demo"]),
            (
                "milestone list",
                vec!["milestone", "list", "-R", "alice/demo"],
            ),
            ("branch list", vec!["branch", "list", "-R", "alice/demo"]),
            ("tag list", vec!["tag", "list", "-R", "alice/demo"]),
            ("webhook list", vec!["webhook", "list", "-R", "alice/demo"]),
            ("ssh-key list", vec!["ssh-key", "list"]),
            ("notification list", vec!["notification", "list"]),
            ("commit list", vec!["commit", "list", "-R", "alice/demo"]),
            ("wiki list", vec!["wiki", "list", "-R", "alice/demo"]),
            (
                "wiki view",
                vec!["wiki", "view", "Home", "-R", "alice/demo"],
            ),
        ] {
            let (ok, stdout, stderr) = run_gt(label, &args).await;
            if ok {
                eprintln!(
                    "   GT OK: {}",
                    stdout.lines().take(2).collect::<Vec<_>>().join(" | ")
                );
            } else {
                eprintln!("   GT FAIL ({label}): stderr={stderr} stdout={stdout}");
                failures.push(format!("{label}: {stderr}"));
            }
        }
        assert!(
            failures.is_empty(),
            "gt commands failed:\n{}",
            failures.join("\n")
        );
    }

    server.abort();
}
