//! End-to-end verification suite for `veco/PLAN.md` Section 10 (Developer workspace roadmap, Phases 1–6).

use std::process::Command;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use veco::acl::{AclEngine, AuthzRequest, Effect, Policy, PolicyRule};
use veco::auth::Principal;
use veco::config::{ProxyAuthConfig, VecoConfig};
use veco::events::EventBus;
use veco::git::RepoManager;
use veco::git::write::{CommitAuthor, FileWriteRequest, write_file_in_bare_repo};
use veco::http::{AppState, build_router};
use veco::path::RepoPath;
use veco::radicle::{CobStore, CommentLocation, NewPatchRequest, ReviewVerdict};
use veco::store::{CiStatusRecord, StateStore};
use veco::workspace::{ActivityIndexStore, PinnedItem, WatchPreset, WorkspaceEngine};

fn test_harness() -> (TempDir, VecoConfig, StateStore, EventBus, Router) {
    let dir = TempDir::new().expect("tempdir");
    let mut cfg = VecoConfig {
        repos_dir: dir.path().join("repos"),
        state_dir: dir.path().join("state"),
        domain: "git.test.local".to_string(),
        ..Default::default()
    };
    cfg.radicle.enabled = false;
    cfg.radicle.node_enabled = false;
    cfg.auth.proxy = Some(ProxyAuthConfig {
        trusted_unix_socket: true,
        trusted_proxies: vec!["127.0.0.1".to_string()],
        ..Default::default()
    });

    let store = StateStore::open(&cfg.state_dir).expect("open store");
    store
        .create_user(
            "alice",
            Some("Alice"),
            Some("alice@test.local"),
            true,
            false,
        )
        .expect("alice");
    store
        .create_user("bob", Some("Bob"), Some("bob@test.local"), false, false)
        .expect("bob");
    store
        .create_user(
            "carol",
            Some("Carol"),
            Some("carol@test.local"),
            false,
            false,
        )
        .expect("carol");

    let bus = EventBus::new(128);
    let state = AppState::try_new(cfg.clone(), store.clone(), bus.clone()).expect("app state");
    let router = build_router(state, true);
    (dir, cfg, store, bus, router)
}

async fn send_json(
    router: &Router,
    method: &str,
    uri: &str,
    user: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(u) = user {
        builder = builder.header("x-forwarded-preferred-username", u);
    }
    let req = if let Some(b) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(b.to_string()))
            .expect("req")
    } else {
        builder.body(Body::empty()).expect("req")
    };
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("to_bytes");
    let val = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, val)
}

fn author(name: &str) -> CommitAuthor {
    CommitAuthor {
        name: name.to_string(),
        email: format!("{name}@test.local"),
    }
}

fn git_run(dir: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "alice")
        .env("GIT_AUTHOR_EMAIL", "alice@test.local")
        .env("GIT_COMMITTER_NAME", "alice")
        .env("GIT_COMMITTER_EMAIL", "alice@test.local")
        .output()
        .expect("git run");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn save_file(
    cfg: &VecoConfig,
    rp: &RepoPath,
    branch: &str,
    path: &str,
    content: &[u8],
    msg: &str,
    who: &str,
) -> String {
    let bare = rp.bare_disk_path(&cfg.repos_dir);
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: branch.to_string(),
            file_path: path.to_string(),
            content: content.to_vec(),
            message: msg.to_string(),
            author: author(who),
            expected_old_oid: None,
            mode: None,
        },
    )
    .expect("save_file")
    .commit_oid
}

#[tokio::test]
async fn phase1_dashboard_inbox_restart_reconcile_and_acl_revocation() {
    let (_dir, cfg, store, bus, router) = test_harness();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());

    let net_rp = RepoPath::parse("alice/infra/net").unwrap();
    let app_rp = RepoPath::parse("alice/infra/app").unwrap();
    let net_rec = mgr
        .create_repo(&net_rp, Some(false), Some("net"), Some("main"))
        .unwrap();
    let app_rec = mgr
        .create_repo(&app_rp, Some(true), Some("app"), Some("main"))
        .unwrap();

    // Grant bob read access to alice/infra/app via policy.
    let mut policy = Policy::load_or_default(&cfg.policy_path()).unwrap();
    policy.rules.push(PolicyRule {
        id: "bob-read-app".into(),
        principals: vec!["user:bob".into()],
        paths: vec!["alice/infra/app".into()],
        refs: vec![],
        actions: vec!["repo:read".into(), "patch:read".into(), "issue:read".into()],
        effect: Effect::Allow,
        bypass: vec![],
        require_approvals: None,
        require_ci: None,
        require_signed_commits: None,
        require_codeowners: None,
        commit_message_regex: None,
    });
    policy.save(&cfg.policy_path()).unwrap();

    // Seed commits + branches + patch with review request for bob + CI failure.
    save_file(
        &cfg,
        &net_rp,
        "main",
        "README.md",
        b"# net\n",
        "init net",
        "alice",
    );
    let app_base = save_file(
        &cfg,
        &app_rp,
        "main",
        "README.md",
        b"# app\n",
        "init app",
        "alice",
    );
    let app_bare = app_rp.bare_disk_path(&cfg.repos_dir);
    git_run(&app_bare, &["branch", "feat/fix", &app_base]);
    let app_head = save_file(
        &cfg,
        &app_rp,
        "feat/fix",
        "lib.rs",
        b"pub fn fix() {}\n",
        "feat: fix",
        "alice",
    );
    let patch = CobStore::create_patch(
        &app_bare,
        &NewPatchRequest {
            title: "Fix pipeline".into(),
            description: "Needs @bob review".into(),
            base_branch: "main".into(),
            head_branch: "feat/fix".into(),
            labels: vec![],
            draft: false,
            author: author("alice"),
        },
    )
    .unwrap();
    CobStore::request_patch_reviewers(
        &app_bare,
        &patch.id,
        vec!["bob".into()],
        vec![],
        &author("alice"),
    )
    .unwrap();

    store
        .update_repo(app_rec.uuid, |r| {
            r.ci_statuses.push(CiStatusRecord {
                commit: app_head.clone(),
                context: "cast/build".into(),
                state: "failure".into(),
                target_url: None,
                description: "unit tests failed".into(),
                updated_at: Utc::now(),
            });
            Ok(())
        })
        .unwrap();

    WorkspaceEngine::set_watch_preset(&store, "bob", app_rec.uuid, WatchPreset::Releases).unwrap();
    mgr.set_watch(&app_rp, "bob", false).unwrap();
    let user = veco::workspace::PersonalStateStore::load(&store, "bob").unwrap();
    assert_eq!(
        user.watch_presets.get(&app_rec.uuid.to_string()),
        Some(&WatchPreset::Ignore)
    );
    // Bob follows both nested repos, pins net, and saves a search.
    WorkspaceEngine::set_watch_preset(&store, "bob", net_rec.uuid, WatchPreset::All).unwrap();
    WorkspaceEngine::set_watch_preset(&store, "bob", app_rec.uuid, WatchPreset::All).unwrap();
    WorkspaceEngine::add_pin(
        &store,
        "bob",
        PinnedItem::Repo {
            repo_uuid: net_rec.uuid,
            pinned_at: Utc::now(),
        },
    )
    .unwrap();
    WorkspaceEngine::add_saved_search(
        &store,
        "bob",
        "Rust fns".to_string(),
        "pub fn".to_string(),
        None,
        false,
        false,
    )
    .unwrap();

    // Reconcile twice (simulating daemon restart) -> each event must appear exactly once.
    ActivityIndexStore::reconcile(&cfg, &store).unwrap();
    ActivityIndexStore::reconcile(&cfg, &store).unwrap();

    let (status, dash) =
        send_json(&router, "GET", "/api/v1/veco/dashboard", Some("bob"), None).await;
    assert_eq!(status, StatusCode::OK);
    let queued = &dash["review_queue"]["awaiting_my_review"][0];
    assert_eq!(queued["patch_id"], patch.id);
    assert_eq!(queued["explicitly_requested"], true);
    let (st, inbox_before) =
        send_json(&router, "GET", "/api/v1/veco/inbox", Some("bob"), None).await;
    assert_eq!(st, StatusCode::OK);
    let items = inbox_before["items"].as_array().unwrap();
    let mut seen_ids = std::collections::BTreeSet::new();
    for it in items {
        let id = it["id"].as_str().unwrap().to_string();
        assert!(
            seen_ids.insert(id),
            "duplicate inbox item after double reconcile"
        );
    }
    assert!(items.iter().any(|i| i["kind"] == "review_request"));
    assert!(items.iter().any(|i| i["kind"] == "ci_failure"));
    let unread_before = inbox_before["unread_count"].as_u64().unwrap();
    assert!(unread_before >= 2);

    // Mark first item read, wipe & rebuild index, confirm read state persists!
    let first_id = items[0]["id"].as_str().unwrap().to_string();
    let (st, _) = send_json(
        &router,
        "POST",
        "/api/v1/veco/inbox/read",
        Some("bob"),
        Some(json!({ "ids": [first_id] })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    ActivityIndexStore::clear(&store).unwrap();
    ActivityIndexStore::reconcile(&cfg, &store).unwrap();
    let (_, inbox_after_rebuild) =
        send_json(&router, "GET", "/api/v1/veco/inbox", Some("bob"), None).await;
    assert_eq!(
        inbox_after_rebuild["unread_count"].as_u64().unwrap(),
        unread_before - 1
    );

    // Revoke bob's access to private alice/infra/app -> entries & unread counts drop immediately!
    let mut pol2 = Policy::load_or_default(&cfg.policy_path()).unwrap();
    pol2.rules.retain(|r| r.id != "bob-read-app");
    pol2.save(&cfg.policy_path()).unwrap();

    let (_, inbox_revoked) =
        send_json(&router, "GET", "/api/v1/veco/inbox", Some("bob"), None).await;
    assert_eq!(inbox_revoked["unread_count"].as_u64().unwrap(), 0);
    assert!(
        inbox_revoked["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["repo_path"] != "alice/infra/app")
    );

    // Moving pinned repo preserves pin by stable repo_uuid.
    let moved_rp = RepoPath::parse("alice/infra/net-v2").unwrap();
    mgr.move_repo(&net_rp, &moved_rp).unwrap();
    let (st, dash) = send_json(&router, "GET", "/api/v1/veco/dashboard", Some("bob"), None).await;
    assert_eq!(st, StatusCode::OK);
    let pins = dash["pinned"].as_array().unwrap();
    assert!(pins.iter().any(|p| p["repo_path"] == "alice/infra/net-v2"));
}

#[tokio::test]
async fn phase2_social_privacy_isolation_and_endorsement_acl_independence() {
    let (_dir, cfg, store, bus, router) = test_harness();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus);

    let pub_rp = RepoPath::parse("alice/open").unwrap();
    let priv_rp = RepoPath::parse("alice/secret").unwrap();
    let pub_rec = mgr
        .create_repo(&pub_rp, Some(false), Some("public project"), Some("main"))
        .unwrap();
    let priv_rec = mgr
        .create_repo(&priv_rp, Some(true), Some("top secret"), Some("main"))
        .unwrap();

    store
        .update_repo(pub_rec.uuid, |r| {
            r.topics = vec!["rust".into()];
            Ok(())
        })
        .unwrap();
    store
        .update_repo(priv_rec.uuid, |r| {
            r.topics = vec!["classified-topic".into()];
            Ok(())
        })
        .unwrap();

    save_file(
        &cfg,
        &pub_rp,
        "main",
        "main.rs",
        b"fn main() {}\n",
        "public commit",
        "alice",
    );
    save_file(
        &cfg,
        &priv_rp,
        "main",
        "secret.rs",
        b"fn secret() {}\n",
        "private commit",
        "alice",
    );

    // Alice endorses bob on the private repo, and bob curates a public collection with both repos.
    let (st, end_val) = send_json(
        &router,
        "POST",
        "/api/v1/veco/endorsements",
        Some("alice"),
        Some(json!({ "to_user": "bob", "repo_path": "alice/secret", "note": "great dev" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let end_id = end_val["id"].as_str().unwrap().to_string();

    // Vouching MUST NOT change bob's ACL on alice/secret!
    let policy = Policy::load_or_default(&cfg.policy_path()).unwrap();
    let acl = AclEngine::new(policy, store.clone());
    let bob_principal = Principal::User {
        username: "bob".into(),
        is_admin: false,
        token_scopes: None,
        repo_grants: None,
    };
    let decision = acl
        .evaluate(&AuthzRequest {
            principal: bob_principal,
            action: "repo:read".into(),
            path: priv_rp.clone(),
            ref_name: None,
            repo: Some(priv_rec.clone()),
        })
        .unwrap();
    assert!(!decision.allowed);

    // Anonymous profile & trending MUST NOT leak private commits or private topics!
    let (st, prof) = send_json(
        &router,
        "GET",
        "/api/v1/veco/users/alice/profile?days=30",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let timeline = prof["timeline"].as_array().unwrap();
    assert!(timeline.iter().all(|e| e["repo_path"] != "alice/secret"));
    assert!(timeline.iter().any(|e| e["repo_path"] == "alice/open"));
    let (st, public) = send_json(
        &router,
        "GET",
        "/api/v1/veco/users/alice/profile?public_only=true&days=30",
        Some("alice"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(public["timeline"], prof["timeline"]);

    let (st, trending) = send_json(
        &router,
        "GET",
        "/api/v1/veco/discover/trending?days=30&limit=10",
        None,
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        trending["repos"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["repo_path"] != "alice/secret")
    );
    assert!(
        trending["topics"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["topic"] != "classified-topic")
    );

    // Revoking endorsement succeeds.
    let (st, _) = send_json(
        &router,
        "DELETE",
        &format!("/api/v1/veco/endorsements/{end_id}"),
        Some("alice"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn phase3_patch_stacks_review_delta_suggestions_and_merge_queue_invariants() {
    let (_dir, cfg, store, bus, router) = test_harness();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus);

    let rp = RepoPath::parse("alice/core").unwrap();
    let rec = mgr
        .create_repo(&rp, Some(false), Some("core"), Some("main"))
        .unwrap();

    // Configure branch protection requiring 1 approval and CI on main.
    let mut policy = Policy::load_or_default(&cfg.policy_path()).unwrap();
    policy.rules.push(PolicyRule {
        id: "bob-write".into(),
        principals: vec!["user:bob".into()],
        paths: vec!["alice/core".into()],
        refs: vec![],
        actions: vec!["repo:read".into(), "patch:*".into()],
        effect: Effect::Allow,
        bypass: vec![],
        require_approvals: None,
        require_ci: None,
        require_signed_commits: None,
        require_codeowners: None,
        commit_message_regex: None,
    });
    policy.rules.push(PolicyRule {
        id: "protect-main-ci".into(),
        principals: vec!["*".into()],
        paths: vec!["alice/core".into()],
        refs: vec!["refs/heads/main".into()],
        actions: vec!["patch:merge".into()],
        effect: Effect::Allow,
        bypass: vec![],
        require_approvals: Some(1),
        require_ci: Some(true),
        require_signed_commits: None,
        require_codeowners: None,
        commit_message_regex: None,
    });
    policy.save(&cfg.policy_path()).unwrap();

    save_file(
        &cfg,
        &rp,
        "main",
        "lib.rs",
        b"pub fn val() -> i32 {\n    1\n}\n",
        "init",
        "alice",
    );
    let bare = rp.bare_disk_path(&cfg.repos_dir);
    let main_oid = git_run(&bare, &["rev-parse", "refs/heads/main"]);
    git_run(&bare, &["branch", "feat-a", &main_oid]);
    save_file(
        &cfg,
        &rp,
        "feat-a",
        "lib.rs",
        b"pub fn val() -> i32 {\n    2\n}\n",
        "feat a",
        "alice",
    );
    let feat_a_oid = git_run(&bare, &["rev-parse", "refs/heads/feat-a"]);
    git_run(&bare, &["branch", "feat-b", &feat_a_oid]);
    save_file(
        &cfg,
        &rp,
        "feat-b",
        "extra.rs",
        b"pub fn extra() {}\n",
        "feat b",
        "alice",
    );

    let p1 = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "Stack part 1".into(),
            description: "First patch".into(),
            base_branch: "main".into(),
            head_branch: "feat-a".into(),
            labels: vec![],
            draft: false,
            author: author("alice"),
        },
    )
    .unwrap();
    let p2 = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "Stack part 2".into(),
            description: "Second patch".into(),
            base_branch: "main".into(),
            head_branch: "feat-b".into(),
            labels: vec![],
            draft: false,
            author: author("alice"),
        },
    )
    .unwrap();
    CobStore::set_patch_stack(
        &bare,
        &p1.id,
        Some("chg-a".into()),
        Some("stk-1".into()),
        None,
        &author("alice"),
    )
    .unwrap();
    CobStore::set_patch_stack(
        &bare,
        &p2.id,
        Some("chg-b".into()),
        Some("stk-1".into()),
        Some("chg-a".into()),
        &author("alice"),
    )
    .unwrap();

    // 1. Stack dependency view & merge order
    let (st, stack) = send_json(
        &router,
        "GET",
        &format!("/api/v1/veco/repo/alice/core/-/patches/stack?id={}", p1.id),
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let order = stack["merge_order"].as_array().unwrap();
    assert_eq!(order.len(), 2);
    assert_eq!(order[0].as_str().unwrap(), p1.id);
    assert_eq!(order[1].as_str().unwrap(), p2.id);

    // 2. Bob reviews lib.rs on device A + submits batch pending comment with suggestion
    let (st, _) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/review-file",
        Some("bob"),
        Some(json!({ "id": p1.id, "file_path": "lib.rs", "reviewed": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/pending",
        Some("bob"),
        Some(json!({
            "id": p1.id,
            "body": "Use 3 instead",
            "location": CommentLocation {
                file_path: "lib.rs".into(),
                line: 2,
                end_line: Some(2),
                side: Some("new".into()),
                commit_oid: None,
                suggestion: Some("    3".into()),
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, batch) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/pending/submit",
        Some("bob"),
        Some(json!({ "id": p1.id, "verdict": "accept", "summary": "LGTM with suggestion" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let comment_id = batch["patch"]["comments"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let (st, _) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/apply-suggestion",
        Some("bob"),
        Some(json!({"id":p1.id,"comment_id":comment_id})),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // 3. Alice applies inline suggestion (creates new revision!) -> Bob checks "Changes since last review" on device B
    let (st, applied) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/apply-suggestion",
        Some("alice"),
        Some(json!({ "id": p1.id, "comment_id": comment_id })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let new_head = applied["commit_oid"].as_str().unwrap().to_string();

    let (st, delta) = send_json(
        &router,
        "GET",
        &format!(
            "/api/v1/veco/repo/alice/core/-/patches/changes?id={}",
            p1.id
        ),
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let files = delta["files"].as_array().unwrap();
    assert!(
        files
            .iter()
            .any(|f| f["path"] == "lib.rs" && f["review_status"] == "changed_since_review")
    );

    // 4. Merge queue guards: revoked approval / failed CI / moved base MUST prevent stale merge!
    CobStore::review_patch(
        &bare,
        &p1.id,
        ReviewVerdict::Accept,
        "re-approved",
        &author("bob"),
    )
    .unwrap();
    store
        .update_repo(rec.uuid, |r| {
            r.ci_statuses.push(CiStatusRecord {
                commit: new_head.clone(),
                context: "cast/build".into(),
                state: "success".into(),
                target_url: None,
                description: "green".into(),
                updated_at: Utc::now(),
            });
            Ok(())
        })
        .unwrap();

    // Enqueue when green + approved
    let (st, _) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/queue",
        Some("alice"),
        Some(json!({ "id": p1.id, "strategy": "merge" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Now bob revokes approval (Reject) -> processing queue MUST block!
    CobStore::review_patch(
        &bare,
        &p1.id,
        ReviewVerdict::Reject,
        "wait!",
        &author("bob"),
    )
    .unwrap();
    let (st, outcome_revoked) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/queue/process",
        Some("alice"),
        Some(json!({ "id": p1.id })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(outcome_revoked["merged"], false);

    // Re-approve, then advance main -> stale base MUST block!
    CobStore::review_patch(
        &bare,
        &p1.id,
        ReviewVerdict::Accept,
        "ok again",
        &author("bob"),
    )
    .unwrap();
    let (st, _) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/queue",
        Some("alice"),
        Some(json!({ "id": p1.id, "strategy": "merge" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    save_file(
        &cfg,
        &rp,
        "main",
        "README.md",
        b"base moved\n",
        "advance base",
        "alice",
    );
    let (st, outcome_stale) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/queue/process",
        Some("alice"),
        Some(json!({ "id": p1.id })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(outcome_stale["merged"], false);
    assert_eq!(outcome_stale["reason_code"], "stale_base");

    // 5. Conflict visualization and resolution
    let base_conflict = save_file(
        &cfg,
        &rp,
        "main",
        "conflict.txt",
        b"base\n",
        "base conflict",
        "alice",
    );
    git_run(&bare, &["branch", "feat/conflict", &base_conflict]);
    save_file(
        &cfg,
        &rp,
        "feat/conflict",
        "conflict.txt",
        b"branch-side\n",
        "branch edit",
        "bob",
    );
    save_file(
        &cfg,
        &rp,
        "main",
        "conflict.txt",
        b"main-side\n",
        "main edit",
        "alice",
    );
    let pc = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "Conflicting patch".into(),
            description: "triggers conflict".into(),
            base_branch: "main".into(),
            head_branch: "feat/conflict".into(),
            labels: vec![],
            draft: false,
            author: author("bob"),
        },
    )
    .unwrap();
    let (st, conf) = send_json(
        &router,
        "GET",
        &format!(
            "/api/v1/veco/repo/alice/core/-/patches/conflicts?id={}",
            pc.id
        ),
        Some("alice"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(conf["has_conflicts"], true);
    assert!(conf["files"].as_array().unwrap().iter().any(|f| {
        f["path"] == "conflict.txt"
            && f["merged_content"]
                .as_str()
                .unwrap_or("")
                .contains("<<<<<<<")
    }));

    let (st, resolved) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repo/alice/core/-/patches/resolve-conflicts",
        Some("alice"),
        Some(json!({
            "id": pc.id,
            "resolutions": { "conflict.txt": "main-side\nbranch-side\n" }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(resolved["head_oid"].as_str().is_some());

    let (st, conf_after) = send_json(
        &router,
        "GET",
        &format!(
            "/api/v1/veco/repo/alice/core/-/patches/conflicts?id={}",
            pc.id
        ),
        Some("alice"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(conf_after["has_conflicts"], false);
}

#[tokio::test]
async fn phase4_intel_renames_ownership_restricted_deps_symbols_changelog_and_health() {
    let (_dir, cfg, store, bus, router) = test_harness();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus);

    let app_rp = RepoPath::parse("alice/app").unwrap();
    let secret_rp = RepoPath::parse("alice/secret-lib").unwrap();
    mgr.create_repo(&app_rp, Some(false), Some("app"), Some("main"))
        .unwrap();
    mgr.create_repo(&secret_rp, Some(true), Some("secret lib"), Some("main"))
        .unwrap();

    // Seed secret-lib Cargo.toml
    save_file(
        &cfg,
        &secret_rp,
        "main",
        "Cargo.toml",
        b"[package]\nname = \"secret-lib\"\nversion = \"0.1.0\"\n",
        "init secret-lib",
        "alice",
    );

    // Build real git history with a rename and tags in alice/app
    let work = TempDir::new().unwrap();
    let bare = app_rp.bare_disk_path(&cfg.repos_dir);
    git_run(work.path(), &["init", "-b", "main"]);
    std::fs::write(work.path().join("README.md"), "# app\n").unwrap();
    std::fs::write(work.path().join("LICENSE"), "MIT\n").unwrap();
    std::fs::write(work.path().join("CODEOWNERS"), "* @alice\n").unwrap();
    std::fs::write(
        work.path().join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nsecret-lib = \"0.1\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(work.path().join("src")).unwrap();
    std::fs::write(
        work.path().join("src/old.rs"),
        "pub fn greet() -> &'static str {\n    let prefix = \"hi\";\n    let suffix = \"!\";\n    let _ = (prefix, suffix);\n    \"hi\"\n}\n",
    )
    .unwrap();
    git_run(work.path(), &["add", "."]);
    git_run(work.path(), &["commit", "-m", "feat: initial greet"]);
    git_run(work.path(), &["tag", "v0.1.0"]);

    git_run(work.path(), &["mv", "src/old.rs", "src/new.rs"]);
    std::fs::write(
        work.path().join("src/new.rs"),
        "pub fn greet() -> &'static str {\n    let prefix = \"hi\";\n    let suffix = \"!\";\n    let _ = (prefix, suffix);\n    \"hello\"\n}\npub fn farewell() {}\n",
    )
    .unwrap();
    git_run(work.path(), &["add", "."]);
    git_run(work.path(), &["commit", "-m", "fix: rename greet module"]);
    git_run(work.path(), &["tag", "v0.2.0"]);
    git_run(
        work.path(),
        &["push", bare.to_str().unwrap(), "main", "--tags"],
    );

    // 1. File evolution follows rename old.rs -> new.rs
    let (st, evo) = send_json(
        &router,
        "GET",
        "/api/v1/veco/repo/alice/app/-/evolution?path=src/new.rs&rev=main",
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let entries = evo["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().any(|e| e["renamed"] == true));

    // 2. Ownership, CODEOWNERS, heatmap, churn & hotspots
    let (st, own) = send_json(
        &router,
        "GET",
        "/api/v1/veco/repo/alice/app/-/ownership?rev=main",
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!own["codeowners_rules"].as_array().unwrap().is_empty());
    assert!(!own["hotspots"].as_array().unwrap().is_empty());

    // 3. Restricted dependency target MUST NOT leak to bob (who lacks read on alice/secret-lib)
    let (st, deps_bob) = send_json(
        &router,
        "GET",
        "/api/v1/veco/intel/deps?repo=alice/app",
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let edges = deps_bob["edges"].as_array().unwrap();
    assert!(edges.iter().all(|e| e["target_repo"] != "alice/secret-lib"));

    // 4. Global symbol search finds `greet`
    let (st, syms) = send_json(
        &router,
        "GET",
        "/api/v1/veco/intel/symbols?q=greet",
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        syms.as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "greet")
    );

    // 5. Release comparison & editable changelog
    let (st, rel) = send_json(
        &router,
        "GET",
        "/api/v1/veco/repo/alice/app/-/releases/compare?from=v0.1.0&to=v0.2.0",
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        rel["markdown_changelog"]
            .as_str()
            .unwrap()
            .contains("rename greet module")
    );

    // 6. Repository health summary
    let (st, health) = send_json(
        &router,
        "GET",
        "/api/v1/veco/repo/alice/app/-/health",
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health["hygiene"]["has_readme"], true);
    assert_eq!(health["hygiene"]["has_license"], true);
    assert_eq!(health["hygiene"]["has_codeowners"], true);
}

#[tokio::test]
async fn phase5_integrations_commit_trace_and_graceful_degradation() {
    let (_dir, mut cfg, store, bus, _router) = test_harness();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());

    let rp = RepoPath::parse("alice/svc").unwrap();
    mgr.create_repo(&rp, Some(false), Some("svc"), Some("main"))
        .unwrap();
    let oid = save_file(
        &cfg,
        &rp,
        "main",
        "main.rs",
        b"fn main() {}\n",
        "init",
        "alice",
    );

    // 1. With Cast/Bank disabled -> trace succeeds cleanly with NotConfigured (not Failed!).
    let state_unconf = AppState::try_new(cfg.clone(), store.clone(), bus.clone()).unwrap();
    let router_unconf = build_router(state_unconf, true);
    let (st, tr_unconf) = send_json(
        &router_unconf,
        "GET",
        "/api/v1/veco/repo/alice/svc/-/trace?rev=main",
        Some("alice"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(tr_unconf["commit_oid"], oid);
    assert_eq!(tr_unconf["cast_status"], "not_configured");
    assert_eq!(tr_unconf["bank_status"], "not_configured");

    // 2. With mock Cast & Bank servers + recorded deployment + Gate profile link
    let oid_clone = oid.clone();
    let mock_cast = Router::new()
        .route("/api/v1/runs/run-42",get(||async{Json(json!({"id":"run-42","repo_id":"repo-1"}))}))
        .route("/api/v1/repos",get(||async{Json(json!([{"id":"repo-1","owner":"alice","name":"svc"}]))}))
        .route(
            "/api/v1/runs",
            get(move || {
                let c = oid_clone.clone();
                async move {
                    Json(json!([
                        {"id":"run-42","repo_id":"repo-1","branch":"main","commit":c,"status":"succeeded"},
                        {"id":"run-43","repo_id":"missing","branch":"main","commit":c,"status":"succeeded"},
                        {"id":"run-44","repo_id":"repo-1","branch":"main","commit":&c[..7],"status":"succeeded"}
                    ]))
                }
            }),
        )
        .route(
            "/api/v1/runs/run-42/jobs",
            get(|| async {
                Json(json!([{"id":"job-1","name":"build","system":"x86_64-linux","status":"succeeded"}]))
            }),
        )
        .route("/api/v1/jobs/job-1/log", get(|| async { "build ok\n" }));
    let cast_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cast_addr = cast_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(cast_listener, mock_cast).await.unwrap();
    });

    let mock_bank = Router::new().route(
        "/releases/artifacts",
        get(|axum::extract::Query(q):axum::extract::Query<std::collections::BTreeMap<String,String>>| async move {
            assert_eq!(q["repo"],"alice/svc");
            Json(json!([
                {"repo":"alice/svc","ref":q["ref"],"path":"build/svc-linux.tar.gz","url":"/releases/files/build/svc-linux.tar.gz"},
                {"repo":"other/svc","ref":q["ref"],"path":"build/wrong-project"},
                {"repo":"alice/svc","ref":"other-revision","path":"build/wrong-revision"}
            ]))
        }),
    );
    let bank_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bank_addr = bank_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(bank_listener, mock_bank).await.unwrap();
    });

    cfg.ci.cast_url = Some(format!("http://{cast_addr}"));
    cfg.ci.bank_url = Some(format!("http://{bank_addr}"));
    let state_live = AppState::try_new(cfg, store, bus).unwrap();
    let router_live = build_router(state_live, true);

    let (st, _) = send_json(
        &router_live,
        "POST",
        "/api/v1/veco/repo/alice/svc/-/deployments",
        Some("alice"),
        Some(json!({ "environment": "hive", "commit_oid": oid, "status": "success", "cast_run_id": "run-42" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &router_live,
        "POST",
        "/api/v1/veco/users/alice/gate-link",
        Some("alice"),
        Some(json!({ "gate_subject": "gate-sub-alice", "display_name": "Alice B." })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, trace) = send_json(
        &router_live,
        "GET",
        "/api/v1/veco/repo/alice/svc/-/trace?rev=main",
        Some("alice"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(trace["cast_status"], "ok");
    assert_eq!(trace["cast_runs"].as_array().unwrap().len(), 1);
    assert_eq!(trace["bank_status"], "ok");
    assert_eq!(trace["artifacts"].as_array().unwrap().len(), 1);
    assert_eq!(trace["artifacts"][0]["version"], oid);
    assert_eq!(trace["artifacts"][0]["name"], "svc-linux.tar.gz");
    assert_eq!(
        trace["artifacts"][0]["url"],
        format!("http://{bank_addr}/releases/files/build/svc-linux.tar.gz")
    );
    assert_eq!(trace["deployments"].as_array().unwrap().len(), 1);
    for viewer in [Some("alice"), None] {
        let (st, profile) = send_json(
            &router_live,
            "GET",
            "/api/v1/veco/users/alice/profile?public_only=true",
            viewer,
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            profile.get("gate_linked").and_then(Value::as_bool),
            viewer.map(|_| true)
        );
        assert!(profile.get("gate_subject").is_none());
    }

    let (st, _) = send_json(
        &router_live,
        "GET",
        "/api/v1/veco/cast/jobs/job-2/log?repo=alice/svc&run_id=run-42",
        Some("alice"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, log_resp) = send_json(
        &router_live,
        "GET",
        "/api/v1/veco/cast/jobs/job-1/log?repo=alice/svc&run_id=run-42",
        Some("alice"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(log_resp["log"], "build ok\n");
}

#[tokio::test]
async fn phase6_dx_permalinks_across_moves_bulk_preview_palette_templates_and_snippets() {
    let (_dir, cfg, store, bus, router) = test_harness();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus);

    let r1 = RepoPath::parse("bob/tools/cli").unwrap();
    let r2 = RepoPath::parse("alice/locked").unwrap();
    let r1_rec = mgr
        .create_repo(&r1, Some(false), Some("cli"), Some("main"))
        .unwrap();
    mgr.create_repo(&r2, Some(false), Some("locked"), Some("main"))
        .unwrap();
    save_file(
        &cfg,
        &r1,
        "main",
        "src/lib.rs",
        b"v1 content\n",
        "v1",
        "bob",
    );

    // 1. Resolve permalink, then advance branch AND move repo -> permalink still opens v1 content!
    let (st, perm) = send_json(
        &router,
        "GET",
        "/api/v1/veco/repo/bob/tools/cli/-/permalink?rev=main&path=src/lib.rs&start_line=1&end_line=1",
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let pinned_oid = perm["commit_oid"].as_str().unwrap().to_string();

    save_file(
        &cfg,
        &r1,
        "main",
        "src/lib.rs",
        b"v2 overwritten\n",
        "v2",
        "bob",
    );
    let r1_moved = RepoPath::parse("bob/apps/cli-next").unwrap();
    mgr.move_repo(&r1, &r1_moved).unwrap();

    let (st, opened) = send_json(
        &router,
        "GET",
        &format!(
            "/api/v1/veco/permalink/{}/{}/src/lib.rs",
            r1_rec.uuid, pinned_oid
        ),
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(opened["repo_path"], "bob/apps/cli-next");
    assert_eq!(opened["blob"]["text"], "v1 content\n");

    // 2. Bulk action preview across repos with different permissions (bob owns r1_moved, read-only on r2)
    let (st, preview) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repos/bulk",
        Some("bob"),
        Some(json!({
            "repos": ["bob/apps/cli-next", "alice/locked"],
            "action": { "action": "add_topic", "topic": "dx" },
            "dry_run": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(preview["dry_run"], true);
    let res_arr = preview["results"].as_array().unwrap();
    assert_eq!(res_arr[0]["allowed"], true);
    assert_eq!(res_arr[0]["applied"], false);
    assert_eq!(res_arr[1]["allowed"], false);

    // Execute bulk action -> applies ONLY to bob/apps/cli-next
    let (st, applied) = send_json(
        &router,
        "POST",
        "/api/v1/veco/repos/bulk",
        Some("bob"),
        Some(json!({
            "repos": ["bob/apps/cli-next", "alice/locked"],
            "action": { "action": "set_template", "enabled": true },
            "dry_run": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(applied["results"][0]["applied"], true);
    assert_eq!(applied["results"][1]["applied"], false);

    // 3. Template catalog, palette, copy-ready commands, multi-repo compare, and private snippet isolation
    let (st, tmpls) = send_json(&router, "GET", "/api/v1/veco/templates", Some("bob"), None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        tmpls
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["path"] == "bob/apps/cli-next")
    );

    let (st, pal) = send_json(
        &router,
        "GET",
        "/api/v1/veco/palette?q=cli-next",
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(!pal.as_array().unwrap().is_empty());

    let (st, cmds) = send_json(
        &router,
        "GET",
        "/api/v1/veco/repo/bob/apps/cli-next/-/commands?rev=main",
        Some("bob"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        cmds["ssh_clone"]
            .as_str()
            .unwrap()
            .contains("bob/apps/cli-next")
    );

    let (st, snip) = send_json(
        &router,
        "POST",
        "/api/v1/veco/snippets",
        Some("bob"),
        Some(json!({
            "title": "Secret script",
            "visibility": "private",
            "files": [{ "filename": "run.sh", "content": "echo hi\n" }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let snip_id = snip["id"].as_str().unwrap().to_string();

    // Carol cannot see Bob's private snippet
    let (st, _) = send_json(
        &router,
        "GET",
        &format!("/api/v1/veco/snippets/{snip_id}"),
        Some("carol"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
}
