//! End-to-end tests for the native `jj-lib` engine (`veco::jj`).

use std::collections::BTreeMap;

use tempfile::tempdir;

use veco::auth::AuthService;
use veco::config::VecoConfig;
use veco::events::EventBus;
use veco::git::RepoManager;
use veco::git::merge::{MergeRequest, MergeStrategy, merge_branches};
use veco::git::read::{open_gix, read_commit_change_id, resolve_commit_oid};
use veco::git::write::{CommitAuthor, FileWriteRequest, create_tag, write_file_in_bare_repo};
use veco::http::{AppState, serve_tcp};
use veco::jj::revset::{build_commit_graph_jj, evaluate_revset_for_repo, list_commits_revset_jj};
use veco::jj::rewrite::{
    rebase_branch_preserving_change_id, rewrite_commit_tree_preserving_change_id,
};
use veco::jj::store::{JjSidecarStore, remove_sidecar, sync_from_git};
use veco::path::RepoPath;
use veco::radicle::{CobStore, CommentLocation, NewPatchRequest};
use veco::review::{apply_suggestion, resolve_conflicts};
use veco::store::{StateStore, TokenScope};

fn alice() -> CommitAuthor {
    CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    }
}

fn commit_with_change_id(
    bare_dir: &std::path::Path,
    branch: &str,
    file_path: &str,
    content: &[u8],
    message: &str,
    change_id: &str,
) -> String {
    let written = write_file_in_bare_repo(
        bare_dir,
        &FileWriteRequest {
            branch: branch.into(),
            file_path: file_path.into(),
            content: content.to_vec(),
            message: message.into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let repo = open_gix(bare_dir).unwrap();
    let old_oid = gix::ObjectId::from_hex(written.commit_oid.as_bytes()).unwrap();
    let commit = repo.find_commit(old_oid).unwrap();
    let tree_oid = commit.tree_id().unwrap().detach().to_string();
    let parents: Vec<String> = commit
        .parent_ids()
        .map(|p| p.detach().to_string())
        .collect();
    let parent_refs: Vec<&str> = parents.iter().map(String::as_str).collect();
    let new_oid = rewrite_commit_tree_preserving_change_id(
        bare_dir,
        &tree_oid,
        &parent_refs,
        "alice",
        "alice@example.com",
        None,
        &alice(),
        message,
        Some(change_id),
    )
    .unwrap();
    let out = std::process::Command::new("git")
        .arg("--git-dir")
        .arg(bare_dir)
        .args(["update-ref", &written.full_ref, &new_oid])
        .output()
        .unwrap();
    assert!(out.status.success());
    new_oid
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase1_jj_sidecar_revsets_change_id_resolution_and_preservation() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();

    let auth = AuthService::new(store.clone());
    let (alice_tok, _) = auth
        .create_token("alice", "alice-admin", vec![TokenScope::Admin], None)
        .unwrap();

    let bus = EventBus::default();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    let rp = RepoPath::parse("alice/jjapp").unwrap();
    let rec = mgr
        .create_repo(&rp, Some(false), Some("jj native test"), None)
        .unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);

    // 1. Seed commits with explicit reverse-hex change-ids and a Change-Id trailer commit.
    let cid_base = "kzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    let cid_feat = "lzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    let cid_trailer_hex = "0123456789abcdef0123456789abcdef01234567";

    let base_oid = commit_with_change_id(
        &bare,
        "main",
        "README.md",
        b"line1\nline2\nline3\n",
        "base commit",
        cid_base,
    );
    create_tag(&bare, "v0.1.0", &base_oid, Some("v0.1.0"), &alice()).unwrap();

    // Branch `feat` from base commit.
    assert!(
        std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "refs/heads/feat", &base_oid])
            .status()
            .unwrap()
            .success()
    );
    let feat_oid = commit_with_change_id(
        &bare,
        "feat",
        "feat.rs",
        b"pub fn hello() -> &'static str {\n    \"hi\"\n}\n",
        "feat: add hello",
        cid_feat,
    );

    // Advance main with a trailer-only Change-Id commit.
    let main_trailer = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "CHANGELOG.md".into(),
            content: b"initial\n".to_vec(),
            message: format!("docs: changelog\n\nChange-Id: I{cid_trailer_hex}\n"),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    // Verify Change-Id trailer fallback works in gix reader.
    let gix_repo = open_gix(&bare).unwrap();
    let trailer_oid_gix = gix::ObjectId::from_hex(main_trailer.commit_oid.as_bytes()).unwrap();
    let trailer_cid = read_commit_change_id(&gix_repo, trailer_oid_gix).unwrap();
    assert!(!trailer_cid.is_empty());

    // 2. Sidecar lazy init + idempotent sync.
    sync_from_git(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        "alice",
        "alice@example.com",
    )
    .unwrap();
    assert!(JjSidecarStore::sidecar_dir(&cfg.state_dir, rec.uuid).exists());
    // Second sync with no changes must succeed cleanly.
    sync_from_git(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        "alice",
        "alice@example.com",
    )
    .unwrap();

    // 3. Full upstream `jj-lib` revset queries: range, bookmarks, tags, files, diff_contains, trunk, mutable, heads.
    let all_res =
        evaluate_revset_for_repo(&cfg.state_dir, &bare, rec.uuid, Some("main"), "all()", 50)
            .unwrap();
    assert_eq!(all_res.commits.len(), 3);

    let range_res = evaluate_revset_for_repo(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        Some("main"),
        "trunk()..feat",
        50,
    )
    .unwrap();
    assert_eq!(range_res.commits.len(), 1);
    assert_eq!(range_res.commits[0].commit_oid, feat_oid);
    assert_eq!(range_res.commits[0].change_id, cid_feat);

    let files_res = evaluate_revset_for_repo(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        Some("main"),
        "files(\"feat.rs\")",
        50,
    )
    .unwrap();
    assert_eq!(files_res.commits.len(), 1);
    assert_eq!(files_res.commits[0].commit_oid, feat_oid);

    let diff_res = evaluate_revset_for_repo(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        Some("main"),
        "diff_lines(substring:\"hello\")",
        50,
    )
    .unwrap();
    assert_eq!(diff_res.commits.len(), 1);
    assert_eq!(diff_res.commits[0].commit_oid, feat_oid);

    let heads_res = evaluate_revset_for_repo(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        Some("main"),
        "heads(all())",
        50,
    )
    .unwrap();
    assert_eq!(heads_res.commits.len(), 2);

    let mutable_res = evaluate_revset_for_repo(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        Some("main"),
        "mutable()",
        50,
    )
    .unwrap();
    assert_eq!(mutable_res.commits.len(), 1);
    assert_eq!(mutable_res.commits[0].commit_oid, feat_oid);

    let graph = build_commit_graph_jj(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        Some("main"),
        Some("all"),
        50,
        Some("bookmarks() | tags()"),
    )
    .unwrap();
    assert_eq!(graph.commits.len(), 3);

    let revset_commits = list_commits_revset_jj(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        Some("main"),
        None,
        None,
        "author(substring:\"alice\") & description(substring:\"hello\")",
        10,
        0,
    )
    .unwrap();
    assert_eq!(revset_commits.len(), 1);
    assert_eq!(revset_commits[0].oid, feat_oid);

    // 4. First-class change_id resolution in `resolve_commit_oid` and `CobStore::get_patch`.
    let resolved = resolve_commit_oid(&gix_repo, Some("lzzzzzzz"))
        .unwrap()
        .unwrap();
    assert_eq!(resolved.to_string(), feat_oid);

    let patch = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "Add hello".into(),
            description: "jj feat".into(),
            base_branch: "main".into(),
            head_branch: "feat".into(),
            labels: Vec::new(),
            draft: false,
            author: alice(),
        },
    )
    .unwrap();
    assert_eq!(patch.change_id.as_deref(), Some(cid_feat));
    let by_cid = CobStore::get_patch(&bare, "lzzzzzzz").unwrap();
    assert_eq!(by_cid.id, patch.id);

    // 5. Inline suggestion apply assigns a fresh non-divergent 32-char `change-id`
    // while keeping the parent commit's `change-id` uniquely resolvable.
    let commented = CobStore::comment_patch_inline(
        &bare,
        &patch.id,
        "use greeting",
        None,
        Some(CommentLocation {
            file_path: "feat.rs".into(),
            line: 2,
            end_line: Some(2),
            side: Some("new".into()),
            commit_oid: Some(feat_oid.clone()),
            suggestion: Some("    \"hello\"".into()),
        }),
        &alice(),
    )
    .unwrap();
    let comment_id = commented.comments.last().unwrap().id.clone();
    let applied =
        apply_suggestion(&bus, &rec, &bare, &patch.id, &comment_id, None, &alice()).unwrap();
    let applied_oid = gix::ObjectId::from_hex(applied.commit_oid.as_bytes()).unwrap();
    let applied_cid = read_commit_change_id(&open_gix(&bare).unwrap(), applied_oid).unwrap();
    assert_eq!(applied_cid.len(), 32);
    assert_ne!(applied_cid, cid_feat);
    assert_eq!(
        resolve_commit_oid(&open_gix(&bare).unwrap(), Some(&applied_cid[..8]))
            .unwrap()
            .unwrap()
            .to_string(),
        applied.commit_oid
    );

    // 6. Native `jj-lib` rebase preserves every commit's `change-id` and exports updated bookmark to bare Git.
    let rebased = rebase_branch_preserving_change_id(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        "main",
        "feat",
        &alice(),
    )
    .unwrap();
    assert!(rebased.commits_rebased >= 1);
    assert_eq!(rebased.tip_change_id, applied_cid);
    let rebased_oid = gix::ObjectId::from_hex(rebased.new_head_oid.as_bytes()).unwrap();
    assert_eq!(
        read_commit_change_id(&open_gix(&bare).unwrap(), rebased_oid).as_deref(),
        Some(applied_cid.as_str())
    );

    // 7. Rebase merge in `git/merge.rs` also preserves `change-id`.
    let cid_rb = "mzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    assert!(
        std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "refs/heads/rb-feat", &base_oid])
            .status()
            .unwrap()
            .success()
    );
    let _rb_oid = commit_with_change_id(&bare, "rb-feat", "rb.txt", b"rebased\n", "add rb", cid_rb);
    let merged = merge_branches(
        &bare,
        &MergeRequest {
            base_branch: "main".into(),
            head_rev: "rb-feat".into(),
            strategy: MergeStrategy::Rebase,
            message: "rebase rb-feat".into(),
            author: alice(),
            expected_base_oid: None,
            requirements: veco::acl::BranchRequirements::default(),
            approvals: 0,
            ci_statuses: Vec::new(),
            signature_store: None,
        },
    )
    .unwrap();
    let merged_oid = gix::ObjectId::from_hex(merged.commit_oid.as_bytes()).unwrap();
    assert_eq!(
        read_commit_change_id(&open_gix(&bare).unwrap(), merged_oid).as_deref(),
        Some(cid_rb)
    );

    // 8. Conflict resolution in `review/mod.rs` preserves `change-id`.
    let cid_conf = "nzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    assert!(
        std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "refs/heads/conf-feat", &base_oid])
            .status()
            .unwrap()
            .success()
    );
    let _ = commit_with_change_id(
        &bare,
        "conf-feat",
        "README.md",
        b"from branch\nline2\nline3\n",
        "branch edit",
        cid_conf,
    );
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"from main\nline2\nline3\n".to_vec(),
            message: "main edit".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let conf_patch = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "Conflicting patch".into(),
            description: "".into(),
            base_branch: "main".into(),
            head_branch: "conf-feat".into(),
            labels: Vec::new(),
            draft: false,
            author: alice(),
        },
    )
    .unwrap();
    let mut resolutions = BTreeMap::new();
    resolutions.insert("README.md".into(), "resolved\nline2\nline3\n".into());
    let resolved_patch = resolve_conflicts(&bare, &conf_patch.id, resolutions, &alice()).unwrap();
    let res_oid = gix::ObjectId::from_hex(resolved_patch.head_oid.as_bytes()).unwrap();
    let res_cid = read_commit_change_id(&open_gix(&bare).unwrap(), res_oid).unwrap();
    assert_eq!(res_cid.len(), 32);
    assert_ne!(res_cid, cid_conf);
    assert_eq!(
        resolve_commit_oid(&open_gix(&bare).unwrap(), Some(&res_cid[..8]))
            .unwrap()
            .unwrap()
            .to_string(),
        resolved_patch.head_oid
    );

    // 9. HTTP API: `/-/graph?revset=...`, `/-/commits?revset=...`, `/-/commit?rev=<change_id_prefix>`.
    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = serve_tcp(state, listener).await;
    });
    let base_url = format!("http://{addr}");
    let http = reqwest::Client::new();

    // While `rb-feat` still points at the un-rebased commit, `cid_rb` is divergent (409).
    let div_status = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/jjapp/-/commit?rev=mzzzzzzz"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(div_status, 409);

    // Delete `rb-feat` so `cid_rb` resolves uniquely to the rebased commit on `main`.
    assert!(
        std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "-d", "refs/heads/rb-feat"])
            .status()
            .unwrap()
            .success()
    );

    let commit_resp: serde_json::Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/jjapp/-/commit?rev=mzzzzzzz"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(commit_resp["commit"]["oid"], merged.commit_oid);
    assert_eq!(commit_resp["commit"]["change_id"], cid_rb);
    assert!(
        commit_resp["commit"]["change_id_prefix_len"]
            .as_u64()
            .unwrap()
            >= 4
    );

    let graph_resp: serde_json::Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/jjapp/-/graph?rev=all&revset=files(%22rb.txt%22)"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(graph_resp["commits"].as_array().unwrap().len(), 1);
    assert_eq!(graph_resp["commits"][0]["sha"], merged.commit_oid);

    let commits_resp: serde_json::Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/jjapp/-/commits?revset=diff_contains(%22rebased%22)"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(commits_resp.as_array().unwrap().len(), 1);
    assert_eq!(commits_resp[0]["oid"], merged.commit_oid);

    // Compare resolves change_id prefixes seamlessly.
    let cmp_resp: serde_json::Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/jjapp/-/compare?base=kzzzzzzz&head=mzzzzzzz"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cmp_resp["base_oid"], base_oid);
    assert_eq!(cmp_resp["head_oid"], merged.commit_oid);

    // Empty unborn repository returns empty commit graph (200), not 400.
    let rp_empty = RepoPath::parse("alice/emptyjj").unwrap();
    mgr.create_repo(&rp_empty, Some(false), Some("empty"), None)
        .unwrap();
    let empty_graph_resp = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/emptyjj/-/graph?rev=HEAD"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap();
    assert_eq!(empty_graph_resp.status(), 200);
    let empty_graph: serde_json::Value = empty_graph_resp.json().await.unwrap();
    assert!(empty_graph["commits"].as_array().unwrap().is_empty());

    server.abort();

    // 10. Sidecar target update on move and cleanup on purge.
    let rp_moved = RepoPath::parse("alice/jjapp-moved").unwrap();
    mgr.move_repo(&rp, &rp_moved).unwrap();
    let eval_after_move = evaluate_revset_for_repo(
        &cfg.state_dir,
        &rp_moved.bare_disk_path(&cfg.repos_dir),
        rec.uuid,
        Some("main"),
        "all()",
        50,
    )
    .unwrap();
    assert!(!eval_after_move.commits.is_empty());

    let trash = mgr.trash_repo(&rp_moved, "alice").unwrap();
    mgr.purge_trash(&trash.id).unwrap();
    assert!(!JjSidecarStore::sidecar_dir(&cfg.state_dir, rec.uuid).exists());
    // Idempotent remove_sidecar on already-deleted dir.
    remove_sidecar(&cfg.state_dir, rec.uuid).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase2_interdiff_evolog_oplog_undo_conflicts_stacks_and_bookmark_rename() {
    let tmp = tempdir().unwrap();
    let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();

    let auth = AuthService::new(store.clone());
    let (alice_tok, _) = auth
        .create_token("alice", "alice-admin", vec![TokenScope::Admin], None)
        .unwrap();

    let bus = EventBus::default();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), bus.clone());
    let rp = RepoPath::parse("alice/jjux").unwrap();
    let rec = mgr
        .create_repo(&rp, Some(false), Some("jj ux"), None)
        .unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);

    let cid_base = "kqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    let cid_p1 = "lqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    let cid_p2 = "mqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";

    let base1_oid =
        commit_with_change_id(&bare, "main", "base.txt", b"v1\n", "initial base", cid_base);

    // Create stacked branches: main -> stack-1 (2 commits!) -> stack-2
    assert!(
        std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "refs/heads/stack-1", &base1_oid])
            .status()
            .unwrap()
            .success()
    );
    let _s1_mid = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "stack-1".into(),
            file_path: "part1a.txt".into(),
            content: b"mid\n".to_vec(),
            message: "stack-1 intermediate".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let s1_oid = commit_with_change_id(
        &bare,
        "stack-1",
        "part1.txt",
        b"one\n",
        "stack part 1",
        cid_p1,
    );

    assert!(
        std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "refs/heads/stack-2", &s1_oid])
            .status()
            .unwrap()
            .success()
    );
    let _s2_mid = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "stack-2".into(),
            file_path: "part2a.txt".into(),
            content: b"mid2\n".to_vec(),
            message: "stack-2 intermediate".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let _s2_oid = commit_with_change_id(
        &bare,
        "stack-2",
        "part2.txt",
        b"two\n",
        "stack part 2",
        cid_p2,
    );

    // Sync sidecar so op_log records initial state.
    sync_from_git(
        &cfg.state_dir,
        &bare,
        rec.uuid,
        "alice",
        "alice@example.com",
    )
    .unwrap();

    // Advance `main` with unrelated upstream noise file so rebase-aware interdiff can prove it hides upstream noise!
    let base2_oid = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "upstream_noise.txt".into(),
            content: b"noise\n".to_vec(),
            message: "upstream unrelated change".into(),
            author: alice(),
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
    let base_url = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. One-command stack sync discovers multi-commit stack-1 & stack-2, creates patches, and links them across multi-hop ancestry!
    let sync_resp: serde_json::Value = http
        .post(format!(
            "{base_url}/api/v1/veco/repo/alice/jjux/-/patches/stack/sync"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "base_branch": "main" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sync_resp["created"].as_array().unwrap().len(), 2);
    assert_eq!(sync_resp["linked"], 2);
    let stack_id = sync_resp["stack_ids"][0].as_str().unwrap().to_string();

    // 2. Restack stack onto updated `main` via `jj-lib` preserving change-ids!
    let restack_resp: serde_json::Value = http
        .post(format!(
            "{base_url}/api/v1/veco/repo/alice/jjux/-/patches/stack/restack"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "stack_id": stack_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(restack_resp["restacked"].as_array().unwrap().len(), 2);
    assert_eq!(restack_resp["restacked"][0]["change_id"], cid_p1);
    assert_eq!(restack_resp["restacked"][1]["change_id"], cid_p2);
    let p1_new_oid = restack_resp["restacked"][0]["new_head_oid"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Rebase-aware interdiff between (base1..s1_oid) and (base2..p1_new_oid) must have ZERO files (no upstream_noise.txt)!
    let interdiff: serde_json::Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/jjux/-/interdiff?from_base={base1_oid}&from_head={s1_oid}&to_base={base2_oid}&to_head={p1_new_oid}"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        interdiff["files"].as_array().unwrap().is_empty(),
        "pure rebase interdiff should hide upstream_noise.txt, got: {interdiff}"
    );

    // Patch interdiff endpoint also works cleanly on patch !1.
    let p_interdiff: serde_json::Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/jjux/-/patches/interdiff?id=1&from_rev=1&to_rev=2"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(p_interdiff["files"].as_array().unwrap().is_empty());

    // 4. Evolog shows chronological evolution of cid_p1 (pre-rebase and post-rebase)!
    let evolog: serde_json::Value = http
        .get(format!(
            "{base_url}/api/v1/veco/repo/alice/jjux/-/jj/evolog?change_id={cid_p1}"
        ))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(evolog["change_id"], cid_p1);
    assert_eq!(evolog["divergent"], false);
    assert!(evolog["entries"].as_array().unwrap().len() >= 2);

    // 5. Op log lists server operations, and dry-run + real atomic Undo reverts the latest rebase!
    let ops: serde_json::Value = http
        .get(format!("{base_url}/api/v1/veco/repo/alice/jjux/-/jj/ops"))
        .bearer_auth(&alice_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!ops.as_array().unwrap().is_empty());

    let undo_preview: serde_json::Value = http
        .post(format!("{base_url}/api/v1/veco/repo/alice/jjux/-/jj/undo"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "dry_run": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(undo_preview["dry_run"], true);
    assert!(
        !undo_preview["bookmark_changes"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 6. Bookmark rename tracking via change-id push updates `patch.head_branch`.
    assert!(
        std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "refs/heads/stack-1-renamed", &p1_new_oid])
            .status()
            .unwrap()
            .success()
    );
    let _ = veco::hooks::post_receive::sync_jj_patches_on_push(
        &bare,
        &[veco::events::RefUpdate {
            old_oid: "0000000000000000000000000000000000000000".into(),
            new_oid: p1_new_oid.clone(),
            ref_name: "refs/heads/stack-1-renamed".into(),
        }],
        &alice(),
    );
    let p1_after_rename = CobStore::get_patch(&bare, "1").unwrap();
    assert_eq!(p1_after_rename.head_branch, "stack-1-renamed");

    // 7. Merge entire stack cleanly in topological order!
    let stack_merge: serde_json::Value = http
        .post(format!(
            "{base_url}/api/v1/veco/repo/alice/jjux/-/patches/stack/merge"
        ))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "stack_id": stack_id,
            "strategy": "rebase",
            "delete_branches": false
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stack_merge["merged"].as_array().unwrap().len(), 2);
    assert!(stack_merge["stopped_at"].is_null());

    // 8. Structured N-way JJ conflict inspection on a conflicting virtual merge.
    assert!(
        std::process::Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "refs/heads/conflict-a", &base1_oid])
            .status()
            .unwrap()
            .success()
    );
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "conflict-a".into(),
            file_path: "base.txt".into(),
            content: b"side-a\n".to_vec(),
            message: "side a edit".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "base.txt".into(),
            content: b"side-main\n".to_vec(),
            message: "main edit".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let jj_confs =
        veco::jj::inspect_merge_conflicts_jj(&cfg.state_dir, &bare, rec.uuid, "main", "conflict-a")
            .unwrap();
    assert_eq!(jj_confs.len(), 1);
    assert_eq!(jj_confs[0].path, "base.txt");
    assert_eq!(jj_confs[0].bases.len(), 1);
    assert_eq!(jj_confs[0].adds.len(), 2);
    assert!(jj_confs[0].conflict_markers.contains("<<<<<<<"));

    // 9. Real non-dry-run atomic undo reverts the latest ref update cleanly.
    let main_before_undo = veco::git::read::resolve_commit_oid(
        &veco::git::read::open_gix(&bare).unwrap(),
        Some("main"),
    )
    .unwrap()
    .unwrap()
    .to_string();
    let undo_exec: serde_json::Value = http
        .post(format!("{base_url}/api/v1/veco/repo/alice/jjux/-/jj/undo"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({ "dry_run": false }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(undo_exec["dry_run"], false);
    assert!(undo_exec["restored_op_id"].as_str().is_some());
    assert!(undo_exec["new_op_id"].as_str().is_some());
    let main_after_undo = veco::git::read::resolve_commit_oid(
        &veco::git::read::open_gix(&bare).unwrap(),
        Some("main"),
    )
    .unwrap()
    .unwrap()
    .to_string();
    assert_ne!(main_before_undo, main_after_undo);

    server.abort();
}
