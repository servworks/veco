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
