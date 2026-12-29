//! End-to-end tests for Radicle Phase 0 fixes, `radicle-httpd` seed API, RID Smart HTTP,
//! two-node P2P controls, signed Heartwood COB interop, and `RAD_HOME` maintenance.

use std::process::Command;

use radicle::cob::issue::Issues;
use radicle::cob::patch::Patches;
use radicle::cob::store::access::ReadOnly;
use radicle::crypto::{Seed, Signer as _, SigningKey};
use radicle::identity::doc::GetPayload as _;
use radicle::identity::{Did, RepoId};
use radicle::storage::{ReadRepository as _, ReadStorage as _};
use tempfile::tempdir;

use veco::config::{RadicleSeedingPolicy, VecoConfig};
use veco::events::EventBus;
use veco::git::RepoManager;
use veco::git::write::{
    CommitAuthor, FileWriteRequest, create_branch, create_tag, write_file_in_bare_repo,
};
use veco::http::{AppState, serve_tcp};
use veco::integrations::radicle_availability;
use veco::maint;
use veco::path::RepoPath;
use veco::radicle::cob_bridge;
use veco::radicle::node::ensure_profile;
use veco::radicle::{CobStore, EmbeddedRadicleNode, NewPatchRequest, RadicleEngine};
use veco::store::StateStore;

fn alice() -> CommitAuthor {
    CommitAuthor {
        name: "alice".into(),
        email: "alice@example.com".into(),
    }
}

#[test]
fn phase0_branch_tag_deletion_no_resurrection_quorum_cleanup_and_availability() {
    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.radicle.listen = vec!["127.0.0.1:0".to_string()];
    cfg.radicle.seeding_policy = RadicleSeedingPolicy::Allow;
    cfg.radicle.default_seeds =
        vec!["z6MkrLMMsiPWUcNPHcRajuMi9mDfYckSoJyPwwnknocNYPm7@127.0.0.1:18776".to_string()];

    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
    let rp = RepoPath::parse("alice/phase0").unwrap();
    mgr.create_repo(&rp, Some(false), Some("phase0 repo"), None)
        .unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);

    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# phase0\n".to_vec(),
            message: "init".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    create_branch(&bare, "feat/temp", "main").unwrap();
    create_tag(&bare, "v0.1.0", "main", None, &alice()).unwrap();

    // Start node once to verify config.json persistence, then restart with empty default_seeds.
    let node1 = EmbeddedRadicleNode::start_isolated(&cfg).unwrap();
    let cfg_json = std::fs::read_to_string(cfg.radicle.rad_home.join("config.json")).unwrap();
    assert!(cfg_json.contains("allow"));
    assert!(cfg_json.contains("127.0.0.1:18776"));
    node1.shutdown();

    cfg.radicle.default_seeds.clear();
    let node2 = EmbeddedRadicleNode::start_isolated(&cfg).unwrap();
    let cfg_json2 = std::fs::read_to_string(cfg.radicle.rad_home.join("config.json")).unwrap();
    assert!(
        !cfg_json2.contains("127.0.0.1:18776"),
        "removed default_seeds should not linger in config.json"
    );
    node2.shutdown();

    let rad = RadicleEngine::new(cfg.clone(), store.clone());
    let published = rad.publish(&rp).unwrap();
    let rid_str = published.rid.clone().unwrap();
    let rid: RepoId = rid_str.parse().unwrap();
    let profile = ensure_profile(&cfg).unwrap();
    let nid = profile.public_key.to_string();
    let storage_dir = profile.storage.path_of(&rid);

    // Both branch and tag must exist in storage namespace.
    let check_ref = |r: &str| {
        Command::new("git")
            .arg("--git-dir")
            .arg(&storage_dir)
            .args(["show-ref", "--verify", "--quiet", r])
            .status()
            .unwrap()
            .success()
    };
    let ns_branch = format!("refs/namespaces/{nid}/refs/heads/feat/temp");
    let ns_tag = format!("refs/namespaces/{nid}/refs/tags/v0.1.0");
    assert!(check_ref(&ns_branch));
    assert!(check_ref(&ns_tag));

    // Delete branch and tag in bare repo and sync: neither may resurrect.
    assert!(
        Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "-d", "refs/heads/feat/temp"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "-d", "refs/tags/v0.1.0"])
            .status()
            .unwrap()
            .success()
    );
    rad.sync(&rp).unwrap();
    assert!(!check_ref(&ns_branch), "deleted branch resurrected");
    assert!(!check_ref(&ns_tag), "deleted tag resurrected");

    // Multi-delegate quorum safety: add delegate 2, then propose raising threshold to 2.
    let key2 = SigningKey::from_seed(Seed::new([2u8; 32]));
    let did2 = Did::from(*key2.public_key()).to_string();

    let dels = rad.update_delegates(&rp, Some(&did2), None).unwrap();
    assert_eq!(dels.len(), 2);

    // Raising threshold from 1 -> 2 across 2 delegates requires 2 signatures in Heartwood,
    // so rad/id stays valid at accepted threshold=1 and creates a pending `active` proposal.
    let thresh_res = rad.update_threshold(&rp, 2).unwrap();
    assert_eq!(thresh_res["threshold"], 1);
    assert_eq!(thresh_res["accepted"], false);
    assert!(thresh_res["revision_id"].is_string());

    let stored = profile.storage.repository(rid).unwrap();
    let doc = stored.identity_doc().unwrap();
    assert_eq!(doc.delegates().len(), 2);
    assert_eq!(doc.threshold(), 1);
    let proposals = rad.list_identity_proposals(&rp).unwrap();
    assert!(
        proposals
            .iter()
            .any(|p| p.state == "active" && p.threshold == 2),
        "expected an active pending proposal for threshold=2"
    );

    // Offline availability reports real offline status (no falsified connected=true).
    cfg.radicle.default_seeds =
        vec!["z6MkrLMMsiPWUcNPHcRajuMi9mDfYckSoJyPwwnknocNYPm7@127.0.0.1:18776".to_string()];
    let avail = radicle_availability(&cfg, &store, &rp).unwrap();
    assert!(!avail.node_online);
    assert!(avail.peers.iter().all(|s| !s.connected));

    // Unpublish removes RAD_HOME/storage/<rid> while preserving local bare repo.
    CobStore::create_issue(&bare, "Keep local", "body", vec![], vec![], &alice()).unwrap();
    rad.unpublish(&rp).unwrap();
    assert!(!storage_dir.exists());
    assert_eq!(CobStore::list_issues(&bare, None).unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phase1_radicle_httpd_api_cors_private_guard_and_smart_http_clone() {
    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.radicle.allow_private_publish = true;
    cfg.radicle.web.enabled = true;
    cfg.radicle.web.public_read = true;
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());

    // Public repo with commits, issue, and patch.
    let pub_rp = RepoPath::parse("alice/public-seed").unwrap();
    mgr.create_repo(&pub_rp, Some(false), Some("Public Radicle repo"), None)
        .unwrap();
    let pub_bare = pub_rp.bare_disk_path(&cfg.repos_dir);
    write_file_in_bare_repo(
        &pub_bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# Public Seed\nHello Heartwood\n".to_vec(),
            message: "initial commit".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    create_branch(&pub_bare, "feat/api", "main").unwrap();
    write_file_in_bare_repo(
        &pub_bare,
        &FileWriteRequest {
            branch: "feat/api".into(),
            file_path: "api.txt".into(),
            content: b"api\n".to_vec(),
            message: "add api".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    CobStore::create_issue(
        &pub_bare,
        "Seed API issue",
        "Check native Heartwood COB",
        vec!["bug".into()],
        vec![],
        &alice(),
    )
    .unwrap();
    CobStore::create_patch(
        &pub_bare,
        &NewPatchRequest {
            title: "Seed API patch".into(),
            description: "Adds api.txt".into(),
            base_branch: "main".into(),
            head_branch: "feat/api".into(),
            labels: vec!["feat".into()],
            draft: false,
            author: alice(),
        },
    )
    .unwrap();

    // Opt-in private repo (Visibility::Private).
    let priv_rp = RepoPath::parse("alice/secret-seed").unwrap();
    mgr.create_repo(&priv_rp, Some(true), Some("Private Radicle repo"), None)
        .unwrap();
    write_file_in_bare_repo(
        &priv_rp.bare_disk_path(&cfg.repos_dir),
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "SECRET.txt".into(),
            content: b"top secret\n".to_vec(),
            message: "secret".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    let rad = RadicleEngine::new(cfg.clone(), store.clone());
    let pub_rid = rad.publish(&pub_rp).unwrap().rid.unwrap();
    let priv_rid = rad.publish(&priv_rp).unwrap().rid.unwrap();
    cfg.radicle.web.pinned_repos = vec![pub_rid.clone()];

    let state = AppState::new(cfg.clone(), store.clone(), EventBus::default());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let server = tokio::spawn(serve_tcp(state, listener));

    let http = reqwest::Client::new();

    // 1. Discovery + CORS headers.
    let root_resp = http
        .get(format!("{base}/api/v1/radicle"))
        .send()
        .await
        .unwrap();
    assert_eq!(root_resp.status(), 200);
    assert_eq!(
        root_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    let root_json: serde_json::Value = root_resp.json().await.unwrap();
    assert_eq!(root_json["service"], "radicle-httpd");

    // 2. Public repo catalog hides private RIDs from anonymous callers.
    let repos_json: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = repos_json.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["rid"], pub_rid);

    // 3. Private RID is refused to anonymous callers with uniform 404 (no existence oracle).
    let priv_resp = http
        .get(format!("{base}/api/v1/radicle/repos/{priv_rid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(priv_resp.status().as_u16(), 404);

    // 4. Read-only code, remotes, signed Heartwood issues & patches, raw sandboxed file, archive.
    let readme: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{pub_rid}/readme/head"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        readme["content"]
            .as_str()
            .unwrap()
            .contains("Hello Heartwood")
    );

    let issues: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{pub_rid}/issues"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(issues.as_array().unwrap().len(), 1);
    assert_eq!(issues[0]["title"], "Seed API issue");

    let patches: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{pub_rid}/patches"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patches.as_array().unwrap().len(), 1);
    assert_eq!(patches[0]["title"], "Seed API patch");

    let raw_resp = http
        .get(format!("{base}/raw/{pub_rid}/head/README.md"))
        .send()
        .await
        .unwrap();
    assert_eq!(raw_resp.status(), 200);
    assert_eq!(
        raw_resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; sandbox")
    );
    assert!(raw_resp.text().await.unwrap().contains("Hello Heartwood"));

    let arch_resp = http
        .get(format!("{base}/rad/{pub_rid}/archive/head.tar.gz"))
        .send()
        .await
        .unwrap();
    assert_eq!(arch_resp.status(), 200);
    assert!(!arch_resp.bytes().await.unwrap().is_empty());

    // 5. Real `git clone http://.../<pub_rid>.git` over Smart HTTP succeeds, push rejected, private clone rejected.
    let clone_dir = tmp.path().join("cloned-rid");
    let clone_url = format!("{base}/{pub_rid}.git");
    let clone_out = Command::new("git")
        .args(["clone", "--quiet", &clone_url])
        .arg(&clone_dir)
        .output()
        .unwrap();
    assert!(
        clone_out.status.success(),
        "git clone over RID failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    let cloned_readme = std::fs::read_to_string(clone_dir.join("README.md")).unwrap();
    assert!(cloned_readme.contains("Hello Heartwood"));

    // Push to read-only RID Smart HTTP must return 403.
    let push_info = http
        .get(format!(
            "{base}/{pub_rid}.git/info/refs?service=git-receive-pack"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(push_info.status(), 403);

    // Anonymous clone of private RID must return uniform 404 (no existence oracle).
    let priv_info = http
        .get(format!(
            "{base}/{priv_rid}.git/info/refs?service=git-upload-pack"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        priv_info.status(),
        404,
        "unexpected status for anonymous private RID clone: {}",
        priv_info.status()
    );

    server.abort();
}

#[test]
fn phase2_and_phase4_two_node_p2p_routing_debug_import_and_heartwood_cob_bridge() {
    let tmp_a = tempdir().unwrap();
    let mut cfg_a = VecoConfig::for_dirs(tmp_a.path().join("repos"), tmp_a.path().join("state"));
    cfg_a.radicle.listen = vec!["127.0.0.1:0".to_string()];
    let store_a = StateStore::open(&cfg_a.state_dir).unwrap();
    store_a
        .create_user("alice", None, None, true, false)
        .unwrap();
    let mgr_a = RepoManager::new(cfg_a.clone(), store_a.clone(), EventBus::default());
    let rp_a = RepoPath::parse("alice/p2p-cobs").unwrap();
    mgr_a
        .create_repo(&rp_a, Some(false), Some("P2P COB demo"), None)
        .unwrap();
    let bare_a = rp_a.bare_disk_path(&cfg_a.repos_dir);
    write_file_in_bare_repo(
        &bare_a,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# P2P COBs\n".to_vec(),
            message: "init".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    CobStore::create_issue(
        &bare_a,
        "Federated issue",
        "Must replicate as signed Heartwood COB",
        vec!["p2p".into()],
        vec![],
        &alice(),
    )
    .unwrap();

    let node_a = EmbeddedRadicleNode::start_isolated(&cfg_a).unwrap();
    let rad_a = RadicleEngine::new(cfg_a.clone(), store_a.clone());
    let rid_str = rad_a.publish(&rp_a).unwrap().rid.unwrap();
    let rid: RepoId = rid_str.parse().unwrap();

    let tmp_b = tempdir().unwrap();
    let mut cfg_b = VecoConfig::for_dirs(tmp_b.path().join("repos"), tmp_b.path().join("state"));
    cfg_b.radicle.listen = vec!["127.0.0.1:0".to_string()];
    cfg_b.radicle.rad_home = tmp_b.path().join("external-rad-home");
    let store_b = StateStore::open(&cfg_b.state_dir).unwrap();
    store_b.create_user("bob", None, None, true, false).unwrap();
    let node_b = EmbeddedRadicleNode::start_isolated(&cfg_b).unwrap();
    let rad_b = RadicleEngine::new(cfg_b.clone(), store_b.clone());

    // Persistent connect, seed + fetch, debug, routing, seeds_for.
    let peer_a = format!("{}@{}", node_a.nid(), node_a.local_addrs()[0]);
    let sess = rad_b.connect_peer_opts(&peer_a, true).unwrap();
    assert!(sess.connected);

    let (_, fetch_rep) = rad_b
        .seed_external(&rid_str, Some(radicle::node::policy::Scope::All), true)
        .unwrap();
    assert!(fetch_rep.unwrap().ok);

    let debug = rad_b.debug_info().unwrap();
    assert_eq!(debug["nid"], node_b.nid().to_string());
    assert!(!debug["listen_addrs"].as_array().unwrap().is_empty());

    let _seeds = rad_b.repo_seeds(&rid_str).unwrap();
    let routing = rad_b.routing_table(Some(&rid_str), None, 20).unwrap();
    assert!(!routing.is_empty());

    // Signed Heartwood issue from Node A must be readable directly via radicle::cob::issue::Issues::open on Node B!
    let profile_b = ensure_profile(&cfg_b).unwrap();
    let stored_b = profile_b.storage.repository(rid).unwrap();
    let issues_b = Issues::open(&stored_b, ReadOnly).unwrap();
    let list_b: Vec<_> = issues_b.all().unwrap().flatten().collect();
    assert_eq!(list_b.len(), 1);
    assert_eq!(list_b[0].1.title(), "Federated issue");

    // Also verify Patches::open succeeds cleanly on Node B.
    let _patches_b = Patches::open(&stored_b, ReadOnly).unwrap();

    // Import external RID into a local Veco repository on Node B.
    let imported_rp = RepoPath::parse("bob/imported-p2p").unwrap();
    let imported = rad_b
        .import_external_rid(&rid_str, &imported_rp, false, true, EventBus::default())
        .unwrap();
    assert_eq!(imported.path, "bob/imported-p2p");
    let imp_bare = imported_rp.bare_disk_path(&cfg_b.repos_dir);
    let blob = veco::git::read::read_blob(&imp_bare, Some("main"), "README.md").unwrap();
    assert!(blob.text.as_deref().unwrap_or("").contains("P2P COBs"));

    // Inbound Heartwood -> Veco pull imports Node A's issue cleanly with zero duplicate echo on repeat.
    let bob_did = Did::from(profile_b.public_key).to_string();
    let pulled1 =
        cob_bridge::pull_from_heartwood(&imp_bare, &stored_b, &bob_did, &cfg_b.radicle.rad_home)
            .unwrap();
    assert_eq!(pulled1, 1);
    let pulled2 =
        cob_bridge::pull_from_heartwood(&imp_bare, &stored_b, &bob_did, &cfg_b.radicle.rad_home)
            .unwrap();
    assert_eq!(pulled2, 0);
    let local_issues = CobStore::list_issues(&imp_bare, None).unwrap();
    assert_eq!(local_issues.len(), 1);
    assert_eq!(local_issues[0].title, "Federated issue");

    // Phase 5 maintenance & backup checks with external RAD_HOME.
    let stats = maint::compute_stats(&cfg_b, &store_b).unwrap();
    assert!(stats.radicle_storage_bytes > 0);
    let doc_rep = maint::run_doctor(&cfg_a, &store_a).unwrap();
    assert!(doc_rep.ok);
    let gc_res = maint::run_gc(&cfg_a, &store_a, None).unwrap();
    assert!(gc_res.iter().any(|r| r.repo_path.starts_with("radicle:")));

    // GC on Node B must NEVER delete the externally seeded repository or peer namespaces!
    let gc_b = maint::run_gc(&cfg_b, &store_b, None).unwrap();
    assert!(gc_b.iter().any(|r| r.repo_path.starts_with("radicle:")));
    assert!(
        profile_b.storage.path_of(&rid).exists(),
        "run_gc must preserve externally seeded repos"
    );
    let stored_b_after_gc = profile_b.storage.repository(rid).unwrap();
    assert!(
        stored_b_after_gc.remote_ids().unwrap().count() >= 1,
        "run_gc must preserve peer namespaces"
    );

    let backup_path = tmp_b.path().join("rad-backup.tar.gz");
    let backup = maint::create_verified_backup(&cfg_b, &backup_path).unwrap();
    assert!(backup.entries_verified > 0);

    node_b.shutdown();
    node_a.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_security_auth_gc_backup_and_trash() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use veco::auth::{AuthService, VecoRepoPerm};
    use veco::store::TokenScope;

    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.radicle.allow_private_publish = true;
    cfg.radicle.web.enabled = true;
    cfg.radicle.web.public_read = false;
    cfg.radicle.web.cors_allow_origins = vec!["https://explorer.example".to_string()];

    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("admin", None, None, true, false).unwrap();
    store.create_user("bob", None, None, false, false).unwrap();
    let auth = AuthService::new(store.clone());

    // Create a non-admin PAT with RadicleAdmin scope (must NOT grant node-admin privileges!).
    let (bob_rad_token, _) = auth
        .create_token(
            "bob",
            "bob-rad-admin-pat",
            vec![TokenScope::RadicleAdmin, TokenScope::RepoRead],
            None,
        )
        .unwrap();
    // Create a repo-scoped PAT for bob (must be rejected on node-wide radicle endpoints when !public_read).
    let mut grants = BTreeMap::new();
    grants.insert(
        "admin/pub".to_string(),
        VecoRepoPerm {
            read: true,
            ..Default::default()
        },
    );
    let (bob_scoped_token, _) = auth
        .create_token_with_grants(
            "bob",
            "bob-repo-scoped",
            vec![TokenScope::RepoRead],
            None,
            None,
            Some(grants),
        )
        .unwrap();
    let (admin_token, _) = auth
        .create_token("admin", "admin-pat", vec![TokenScope::Admin], None)
        .unwrap();

    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
    let pub_rp = RepoPath::parse("admin/pub").unwrap();
    mgr.create_repo(&pub_rp, Some(false), Some("Public repo"), None)
        .unwrap();
    let priv_rp = RepoPath::parse("admin/secret").unwrap();
    mgr.create_repo(&priv_rp, Some(true), Some("Private repo"), None)
        .unwrap();
    for rp in [&pub_rp, &priv_rp] {
        write_file_in_bare_repo(
            &rp.bare_disk_path(&cfg.repos_dir),
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# hello\n".to_vec(),
                message: "init".into(),
                author: alice(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
    }

    let rad = RadicleEngine::new(cfg.clone(), store.clone());
    let pub_rid = rad.publish(&pub_rp).unwrap().rid.unwrap();
    let priv_rid = rad.publish(&priv_rp).unwrap().rid.unwrap();

    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = serve_tcp(state, listener).await;
    });

    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 1. Anonymous rejected with 401 when public_read = false.
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/rad/status"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/radicle/repos"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!(
            "{base}/{pub_rid}.git/info/refs?service=git-upload-pack"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        401
    );

    // 2. Repo-scoped token rejected with 403 on node-wide radicle endpoints when !public_read.
    assert_eq!(
        http.get(format!("{base}/api/v1/veco/rad/status"))
            .bearer_auth(&bob_scoped_token)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        http.get(format!("{base}/api/v1/radicle/repos"))
            .bearer_auth(&bob_scoped_token)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 3. Non-admin with RadicleAdmin PAT rejected (403) on ALL 14 node-admin endpoints!
    let dummy_nid = rad.nid().unwrap();
    for (method, path, body) in [
        ("GET", "/api/v1/veco/rad/sessions".to_string(), None),
        ("GET", "/api/v1/veco/rad/following".to_string(), None),
        ("GET", "/api/v1/veco/rad/seeds".to_string(), None),
        ("GET", "/api/v1/veco/rad/debug".to_string(), None),
        (
            "POST",
            "/api/v1/veco/rad/connect".to_string(),
            Some(serde_json::json!({ "addr": format!("{dummy_nid}@127.0.0.1:8776") })),
        ),
        (
            "POST",
            "/api/v1/veco/rad/disconnect".to_string(),
            Some(serde_json::json!({ "nid": dummy_nid })),
        ),
        (
            "POST",
            "/api/v1/veco/rad/seed".to_string(),
            Some(serde_json::json!({ "rid": pub_rid })),
        ),
        ("DELETE", format!("/api/v1/veco/rad/seed/{pub_rid}"), None),
        (
            "POST",
            "/api/v1/veco/rad/fetch".to_string(),
            Some(serde_json::json!({ "rid": pub_rid })),
        ),
        (
            "POST",
            "/api/v1/veco/rad/follow".to_string(),
            Some(serde_json::json!({ "nid": dummy_nid })),
        ),
        (
            "DELETE",
            format!("/api/v1/veco/rad/follow/{dummy_nid}"),
            None,
        ),
        (
            "POST",
            "/api/v1/veco/rad/block".to_string(),
            Some(serde_json::json!({ "nid": dummy_nid })),
        ),
        (
            "POST",
            "/api/v1/veco/rad/inventory".to_string(),
            Some(serde_json::json!({})),
        ),
        (
            "POST",
            format!("/api/v1/veco/rad/repos/{pub_rid}/import"),
            Some(serde_json::json!({ "target_path": "bob/stolen" })),
        ),
    ] {
        let req = match method {
            "POST" => http
                .post(format!("{base}{path}"))
                .json(&body.unwrap())
                .bearer_auth(&bob_rad_token),
            "DELETE" => http
                .delete(format!("{base}{path}"))
                .bearer_auth(&bob_rad_token),
            _ => http
                .get(format!("{base}{path}"))
                .bearer_auth(&bob_rad_token),
        };
        assert_eq!(
            req.send().await.unwrap().status(),
            403,
            "non-admin radicle:admin PAT must be rejected on {method} {path}"
        );
    }

    // 4. Private RID returns uniform 404 (or identical 200 [] on seeds) for non-admin bob.
    assert_eq!(
        http.get(format!("{base}/api/v1/radicle/repos/{priv_rid}"))
            .bearer_auth(&bob_rad_token)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let priv_seeds_resp = http
        .get(format!("{base}/api/v1/veco/rad/repos/{priv_rid}/seeds"))
        .bearer_auth(&bob_rad_token)
        .send()
        .await
        .unwrap();
    assert_eq!(priv_seeds_resp.status(), 200);
    assert_eq!(
        priv_seeds_resp.json::<serde_json::Value>().await.unwrap(),
        serde_json::json!([])
    );
    let unknown_seeds_resp = http
        .get(format!(
            "{base}/api/v1/veco/rad/repos/rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5/seeds"
        ))
        .bearer_auth(&bob_rad_token)
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_seeds_resp.status(), 200);
    assert_eq!(
        unknown_seeds_resp
            .json::<serde_json::Value>()
            .await
            .unwrap(),
        serde_json::json!([])
    );
    assert_eq!(
        http.get(format!(
            "{base}/{priv_rid}.git/info/refs?service=git-upload-pack"
        ))
        .bearer_auth(&bob_rad_token)
        .send()
        .await
        .unwrap()
        .status(),
        404
    );

    // 5. Explicit CORS origin returns Vary: Origin; admin private repo gets Cache-Control: private, no-store.
    let priv_admin_resp = http
        .get(format!("{base}/api/v1/radicle/repos/{priv_rid}"))
        .header("Origin", "https://explorer.example")
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(priv_admin_resp.status(), 200);
    assert_eq!(
        priv_admin_resp
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://explorer.example")
    );
    assert!(
        priv_admin_resp
            .headers()
            .get("vary")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("Origin"))
    );
    assert!(
        priv_admin_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("private"))
    );

    // 6. Backup permissions (0o600), no self-archiving in state_dir/backups, ignores untrusted .db.
    let untrusted_dir = cfg.state_dir.join("release_assets");
    std::fs::create_dir_all(&untrusted_dir).unwrap();
    std::fs::write(untrusted_dir.join("exploit.db"), b"not-a-sqlite-db").unwrap();
    let backups_dir = cfg.state_dir.join("backups");
    std::fs::create_dir_all(&backups_dir).unwrap();
    let backup_file = backups_dir.join("self-test.tar.gz");
    let backup_rep = maint::create_verified_backup(&cfg, &backup_file).unwrap();
    assert!(backup_rep.entries_verified > 0);
    let mode = std::fs::metadata(&backup_file)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "backup archive must have 0600 permissions");
    let tar_list = Command::new("tar")
        .args(["-tzf", backup_file.to_str().unwrap()])
        .output()
        .unwrap();
    let tar_entries = String::from_utf8_lossy(&tar_list.stdout);
    assert!(
        !tar_entries.contains("self-test.tar.gz"),
        "backup must not recursively archive state_dir/backups"
    );

    // 7. Trashing a published repository removes its RAD_HOME/storage/<rid> directory!
    let profile = ensure_profile(&cfg).unwrap();
    let pub_storage = profile.storage.path_of(&pub_rid.parse::<RepoId>().unwrap());
    assert!(pub_storage.exists());
    mgr.trash_repo(&pub_rp, "admin").unwrap();
    assert!(
        !pub_storage.exists(),
        "trash_repo must unpublish and remove RAD_HOME/storage/<rid>"
    );

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_seed_api_full_coverage_and_svg_sandbox() {
    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.radicle.web.enabled = true;
    cfg.radicle.web.public_read = true;
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();
    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
    let rp = RepoPath::parse("alice/seed-full").unwrap();
    mgr.create_repo(&rp, Some(false), Some("Full seed coverage"), None)
        .unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);

    let c1 = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# Seed Full\n".to_vec(),
            message: "commit one".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap()
    .commit_oid;
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "logo.svg".into(),
            content: b"<svg><script>alert(1)</script></svg>".to_vec(),
            message: "add svg".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let c2 = write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "bin.dat".into(),
            content: vec![0x00, 0x01, 0x02, 0xff],
            message: "add binary".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap()
    .commit_oid;

    let iss = CobStore::create_issue(
        &bare,
        "Seed issue",
        "Root body only once",
        vec!["bug".into()],
        vec![],
        &alice(),
    )
    .unwrap();
    CobStore::comment_issue(&bare, &iss.id, "Follow-up reply", None, &alice()).unwrap();

    create_branch(&bare, "feat/seed", "main").unwrap();
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat/seed".into(),
            file_path: "feat.txt".into(),
            content: b"feature\n".to_vec(),
            message: "feat commit".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let pat = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "Seed patch".into(),
            description: "desc".into(),
            base_branch: "main".into(),
            head_branch: "feat/seed".into(),
            labels: vec![],
            draft: false,
            author: alice(),
        },
    )
    .unwrap();
    CobStore::review_patch(
        &bare,
        &pat.id,
        veco::radicle::ReviewVerdict::Accept,
        "LGTM",
        &alice(),
    )
    .unwrap();

    let rad = RadicleEngine::new(cfg.clone(), store.clone());
    let rid = rad.publish(&rp).unwrap().rid.unwrap();
    cfg.radicle.web.pinned_repos = vec![rid.clone()];
    let nid = rad.nid().unwrap();
    let did = format!("did:key:{nid}");

    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = serve_tcp(state, listener).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // /api/v1/node & /api/v1/stats
    let node_v: serde_json::Value = http
        .get(format!("{base}/api/v1/node"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(node_v["id"], nid);
    let stats_v: serde_json::Value = http
        .get(format!("{base}/api/v1/stats"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats_v["repos"]["total"], 1);

    // /api/v1/projects?show=pinned and /api/v1/delegates/{did}/repos
    let pinned: serde_json::Value = http
        .get(format!("{base}/api/v1/projects?show=pinned"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pinned.as_array().unwrap().len(), 1);
    assert_eq!(
        pinned[0]["payloads"]["xyz.radicle.project"]["data"]["name"],
        "seed-full"
    );
    let del_repos: serde_json::Value = http
        .get(format!("{base}/api/v1/delegates/{did}/repos"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(del_repos.as_array().unwrap().len(), 1);

    // /tree, /blob (with content + text + binary + is_binary + rev)
    let tree_v: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{rid}/tree/head"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(tree_v["entries"].as_array().unwrap().len() >= 3);
    let blob_v: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/radicle/repos/{rid}/blob/head/README.md"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(blob_v["content"].as_str().unwrap().contains("Seed Full"));
    assert!(blob_v["text"].as_str().unwrap().contains("Seed Full"));
    assert_eq!(blob_v["binary"], false);
    assert_eq!(blob_v["is_binary"], false);

    // /commits pagination + /commits/{sha} + /diff/{base}/{head} + /activity
    let page0: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/radicle/repos/{rid}/commits?page=0&perPage=1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let page1: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/radicle/repos/{rid}/commits?page=1&perPage=1"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_ne!(page0[0]["oid"], page1[0]["oid"]);
    let detail_v: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{rid}/commits/{c2}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail_v["commit"]["oid"], c2);
    let diff_v: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{rid}/diff/{c1}/{c2}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!diff_v.as_array().unwrap().is_empty());
    let act_v: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{rid}/activity"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(act_v["activity"].as_array().unwrap().len() >= 3);

    // /remotes & /remotes/{did}
    let remotes_v: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{rid}/remotes"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(remotes_v.as_array().unwrap().len(), 1);
    let rem_one: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{rid}/remotes/{did}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(rem_one["id"], nid);

    // /issues + /issues/{id}: discussion must NOT duplicate root description!
    let issues_v: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{rid}/issues"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hw_issue_id = issues_v[0]["id"].as_str().unwrap().to_string();
    let issue_one: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/radicle/repos/{rid}/issues/{hw_issue_id}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(issue_one["discussion"].as_array().unwrap().len(), 1);
    assert!(
        issue_one["discussion"][0]["body"]
            .as_str()
            .unwrap()
            .contains("Follow-up reply")
    );

    // /patches + /patches/{id}: top-level timestamp, lowercase target, review id & DID author!
    let patches_v: serde_json::Value = http
        .get(format!("{base}/api/v1/radicle/repos/{rid}/patches"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let hw_patch_id = patches_v[0]["id"].as_str().unwrap().to_string();
    let patch_one: serde_json::Value = http
        .get(format!(
            "{base}/api/v1/radicle/repos/{rid}/patches/{hw_patch_id}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(patch_one["timestamp"].as_u64().unwrap_or(0) > 0);
    assert_eq!(patch_one["target"], "delegates");
    let review0 = &patch_one["revisions"][0]["reviews"][0];
    assert!(review0["id"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(review0["author"].as_str().unwrap().starts_with("did:key:"));

    // /raw binary + SVG served safely as text/plain with strict CSP sandbox!
    let svg_resp = http
        .get(format!("{base}/raw/{rid}/head/logo.svg"))
        .send()
        .await
        .unwrap();
    assert_eq!(svg_resp.status(), 200);
    assert_eq!(
        svg_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    assert_eq!(
        svg_resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; sandbox")
    );
    let bin_resp = http
        .get(format!("{base}/raw/{rid}/head/bin.dat"))
        .send()
        .await
        .unwrap();
    assert_eq!(bin_resp.status(), 200);
    assert_eq!(
        bin_resp.bytes().await.unwrap().as_ref(),
        &[0x00, 0x01, 0x02, 0xff]
    );

    // /rad/{rid}/archive/head.zip
    let zip_resp = http
        .get(format!("{base}/rad/{rid}/archive/head.zip"))
        .send()
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), 200);
    assert_eq!(
        zip_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/zip")
    );
    assert!(zip_resp.bytes().await.unwrap().starts_with(b"PK"));

    server.abort();
}

#[test]
fn audit_cob_bridge_roundtrip_scope_preservation_and_specs() {
    use veco::radicle::node::parse_follow_node_spec;

    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.radicle.allow_private_publish = true;
    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("alice", None, None, true, false).unwrap();
    let rad = RadicleEngine::new(cfg.clone(), store.clone());
    let local_nid = rad.nid().unwrap();

    // 1. parse_follow_node_spec must handle did:key:<nid>:<alias> cleanly!
    let (parsed_nid, parsed_alias) =
        parse_follow_node_spec(&format!("did:key:{local_nid}:seed-primary")).unwrap();
    assert_eq!(parsed_nid.to_string(), local_nid);
    assert_eq!(parsed_alias.unwrap().as_str(), "seed-primary");

    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
    let rp = RepoPath::parse("alice/bridge-rt").unwrap();
    mgr.create_repo(&rp, Some(false), Some("Initial desc"), None)
        .unwrap();
    let bare = rp.bare_disk_path(&cfg.repos_dir);
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"# Bridge RT\n".to_vec(),
            message: "init".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();

    // 2. Publish with --scope followed, then run sync(scope=None) -> scope must stay "followed"!
    let pub_rec = rad
        .publish_with_scope(&rp, Some(radicle::node::policy::Scope::Followed))
        .unwrap();
    let rid_str = pub_rec.rid.unwrap();
    let rid: RepoId = rid_str.parse().unwrap();
    rad.sync(&rp).unwrap();
    let st_after = rad.status(Some(&rp)).unwrap();
    assert_eq!(st_after.repo.as_ref().unwrap().scope, "followed");

    // 3. Edit metadata & sync_project_metadata updates Heartwood rad/id description.
    store
        .update_repo(pub_rec.uuid, |r| {
            r.description = "Updated description".into();
            Ok(())
        })
        .unwrap();
    rad.sync_project_metadata(&rp).unwrap();
    let profile = ensure_profile(&cfg).unwrap();
    let stored = profile.storage.repository(rid).unwrap();
    assert_eq!(
        stored
            .identity_doc()
            .unwrap()
            .project()
            .unwrap()
            .unwrap()
            .description(),
        "Updated description"
    );

    // 4. Rejecting a pending identity proposal works cleanly.
    let key2 = SigningKey::from_seed(Seed::new([7u8; 32]));
    let did2 = Did::from(*key2.public_key()).to_string();
    rad.update_delegates(&rp, Some(&did2), None).unwrap();
    let prop_res = rad.update_threshold(&rp, 2).unwrap();
    let rev_id = prop_res["revision_id"].as_str().unwrap().to_string();
    let redacted = rad.act_identity_proposal(&rp, &rev_id, "redact").unwrap();
    assert_eq!(redacted.state, "redacted");

    // 5. Private allow-list rejects public repo and works on private federated repo.
    assert!(rad.update_private_allow(&rp, Some(&did2), None).is_err());
    let priv_rp = RepoPath::parse("alice/priv-allow").unwrap();
    mgr.create_repo(&priv_rp, Some(true), Some("priv"), None)
        .unwrap();
    write_file_in_bare_repo(
        &priv_rp.bare_disk_path(&cfg.repos_dir),
        &FileWriteRequest {
            branch: "main".into(),
            file_path: "README.md".into(),
            content: b"secret\n".to_vec(),
            message: "init".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    rad.publish(&priv_rp).unwrap();
    let allowed = rad
        .update_private_allow(&priv_rp, Some(&did2), None)
        .unwrap();
    assert!(allowed.contains(&did2));
    let allowed2 = rad
        .update_private_allow(&priv_rp, None, Some(&did2))
        .unwrap();
    assert!(!allowed2.contains(&did2));

    // 6. COB bridge round-trip: issue edit/label/close/reopen/comment + patch rev2 & merged after deleting head branch!
    let issue = CobStore::create_issue(
        &bare,
        "Original title",
        "Initial desc",
        vec!["v1".into()],
        vec![],
        &alice(),
    )
    .unwrap();
    rad.sync(&rp).unwrap();
    CobStore::edit_issue(
        &bare,
        &issue.id,
        Some("Edited title".into()),
        None,
        &alice(),
    )
    .unwrap();
    CobStore::label_issue(
        &bare,
        &issue.id,
        vec!["v2".into()],
        vec!["v1".into()],
        &alice(),
    )
    .unwrap();
    CobStore::comment_issue(&bare, &issue.id, "Local comment", None, &alice()).unwrap();
    CobStore::set_issue_state(
        &bare,
        &issue.id,
        veco::radicle::IssueState::Closed,
        &alice(),
    )
    .unwrap();
    rad.sync(&rp).unwrap();

    // Pull back on same node must produce ZERO echo comments!
    let local_did = Did::from(profile.public_key).to_string();
    let stored_ro = profile.storage.repository(rid).unwrap();
    let pulled =
        cob_bridge::pull_from_heartwood(&bare, &stored_ro, &local_did, &cfg.radicle.rad_home)
            .unwrap();
    assert_eq!(pulled, 0, "local comments must never echo back");

    let hw_issues = Issues::open(&stored_ro, ReadOnly).unwrap();
    let (_, hw_iss) = hw_issues.all().unwrap().flatten().next().unwrap();
    assert_eq!(hw_iss.title(), "Edited title");
    assert!(matches!(
        hw_iss.state(),
        radicle::cob::issue::State::Closed { .. }
    ));

    // Patch revision 2 + merge + delete branch before syncing -> ensure_commit_in_storage bridges it!
    create_branch(&bare, "feat/rev2", "main").unwrap();
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat/rev2".into(),
            file_path: "a.txt".into(),
            content: b"rev1\n".to_vec(),
            message: "rev1".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    let patch = CobStore::create_patch(
        &bare,
        &NewPatchRequest {
            title: "Multi-rev patch".into(),
            description: "first rev".into(),
            base_branch: "main".into(),
            head_branch: "feat/rev2".into(),
            labels: vec![],
            draft: false,
            author: alice(),
        },
    )
    .unwrap();
    rad.sync(&rp).unwrap();
    write_file_in_bare_repo(
        &bare,
        &FileWriteRequest {
            branch: "feat/rev2".into(),
            file_path: "a.txt".into(),
            content: b"rev2\n".to_vec(),
            message: "rev2".into(),
            author: alice(),
            expected_old_oid: None,
            mode: None,
        },
    )
    .unwrap();
    CobStore::add_patch_revision(&bare, &patch.id, "feat/rev2", "second rev", &alice()).unwrap();
    CobStore::merge_patch(
        &bare,
        &patch.id,
        veco::git::merge::MergeStrategy::Merge,
        &alice(),
        veco::acl::BranchRequirements::default(),
        Vec::new(),
    )
    .unwrap();
    // Delete the merged branch before syncing to exercise ensure_commit_in_storage!
    assert!(
        Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["update-ref", "-d", "refs/heads/feat/rev2"])
            .status()
            .unwrap()
            .success()
    );
    rad.sync(&rp).unwrap();

    let stored_ro2 = profile.storage.repository(rid).unwrap();
    let hw_patches = Patches::open(&stored_ro2, ReadOnly).unwrap();
    let (_, hw_pat) = hw_patches.all().unwrap().flatten().next().unwrap();
    assert!(hw_pat.revisions().count() >= 2);
    assert!(hw_pat.is_merged());

    // 7. max_storage_mb cap rejects new external seed when exceeded.
    let mut capped_cfg = cfg.clone();
    capped_cfg.radicle.max_storage_mb = Some(0);
    let capped_rad = RadicleEngine::new(capped_cfg, store);
    let err = capped_rad
        .seed_external("rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5", None, false)
        .unwrap_err();
    assert!(err.to_string().contains("storage cap"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audit_round2_redaction_cache_privacy_disabled_web_and_bridge_integrity() {
    use veco::auth::AuthService;
    use veco::store::TokenScope;

    let tmp = tempdir().unwrap();
    let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
    cfg.radicle.allow_private_publish = true;
    cfg.radicle.web.enabled = true;
    cfg.radicle.web.public_read = true;
    cfg.radicle.proxy = Some("127.0.0.1:9050".to_string());
    cfg.radicle.default_seeds =
        vec!["z6MkrLMMsiPWUcNPHcRajuMi9mDfYckSoJyPwwnknocNYPm7@127.0.0.1:18776".to_string()];

    let store = StateStore::open(&cfg.state_dir).unwrap();
    store.create_user("admin", None, None, true, false).unwrap();
    store.create_user("bob", None, None, false, false).unwrap();
    let auth = AuthService::new(store.clone());
    let (admin_token, _) = auth
        .create_token("admin", "admin-pat", vec![TokenScope::Admin], None)
        .unwrap();
    let (bob_token, _) = auth
        .create_token("bob", "bob-pat", vec![TokenScope::RepoRead], None)
        .unwrap();

    let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
    let pub_rp = RepoPath::parse("admin/r2-pub").unwrap();
    let priv_rp = RepoPath::parse("admin/r2-priv").unwrap();
    mgr.create_repo(&pub_rp, Some(false), Some("pub"), None)
        .unwrap();
    mgr.create_repo(&priv_rp, Some(true), Some("priv"), None)
        .unwrap();
    for rp in [&pub_rp, &priv_rp] {
        write_file_in_bare_repo(
            &rp.bare_disk_path(&cfg.repos_dir),
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# r2\n".to_vec(),
                message: "init".into(),
                author: alice(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
    }

    let rad = RadicleEngine::new(cfg.clone(), store.clone());
    let pub_rid_str = rad.publish(&pub_rp).unwrap().rid.unwrap();
    let pub_rid: RepoId = pub_rid_str.parse().unwrap();
    let _priv_rid_str = rad.publish(&priv_rp).unwrap().rid.unwrap();
    let local_nid = rad.nid().unwrap();

    // 1. Re-seeding a previously blocked RID succeeds during sync.
    {
        let profile = ensure_profile(&cfg).unwrap();
        let mut policies = profile.policies_mut().unwrap();
        policies
            .set_seed_policy(&pub_rid, radicle::node::policy::Policy::Block)
            .unwrap();
    }
    rad.sync(&pub_rp).unwrap();
    {
        let profile = ensure_profile(&cfg).unwrap();
        let policy = profile.policies().unwrap().seed_policy(&pub_rid).unwrap();
        assert!(
            matches!(
                policy.policy,
                radicle::node::policy::SeedingPolicy::Allow { .. }
            ),
            "sync must re-enable Allow policy when RID was previously blocked"
        );
    }

    // 2. Corrupt COB bridge map returns an error instead of silently resetting.
    let map_path = cfg
        .radicle
        .rad_home
        .join("cobs")
        .join(format!("veco-bridge-{}.json", pub_rid.canonical()));
    if let Some(parent) = map_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    let prev_map = std::fs::read(&map_path).ok();
    std::fs::write(&map_path, b"{corrupt-json").unwrap();
    let profile = ensure_profile(&cfg).unwrap();
    let stored = profile.storage.repository(pub_rid).unwrap();
    let bare = pub_rp.bare_disk_path(&cfg.repos_dir);
    let local_did = Did::from(profile.public_key).to_string();
    assert!(
        cob_bridge::pull_from_heartwood(&bare, &stored, &local_did, &cfg.radicle.rad_home).is_err(),
        "corrupt bridge map must fail loudly"
    );
    assert!(
        !profile
            .storage
            .path_of(&pub_rid)
            .join("FETCH_HEAD")
            .exists(),
        "RAD_HOME storage must not accumulate FETCH_HEAD"
    );
    match prev_map {
        Some(bytes) => std::fs::write(&map_path, bytes).unwrap(),
        None => {
            let _ = std::fs::remove_file(&map_path);
        }
    }

    // Start HTTP server with web.enabled = true.
    let state = AppState::try_new(cfg.clone(), store.clone(), EventBus::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = serve_tcp(state, listener).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // 3. GET /api/v1/veco/repo/{rp}/-/rad redacts admin fields for non-admin bob.
    let repo_rad: serde_json::Value = http
        .get(format!("{base}/api/v1/veco/repo/admin/r2-pub/-/rad"))
        .bearer_auth(&bob_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for field in [
        "rad_home",
        "proxy",
        "listen_addrs",
        "storage_bytes",
        "max_storage_bytes",
    ] {
        assert!(
            repo_rad.get(field).is_none(),
            "non-admin /-/rad must omit {field}, got {:?}",
            repo_rad.get(field)
        );
    }
    assert_eq!(repo_rad["seeds"], serde_json::json!([]));
    assert_eq!(repo_rad["followed_peers"], 0);

    // 4. GET /api/v1/nodes/{nid} redacts session & banned for non-admins.
    let peer_resp: serde_json::Value = http
        .get(format!("{base}/api/v1/nodes/{local_nid}"))
        .bearer_auth(&bob_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(peer_resp["session"].is_null());
    assert_eq!(peer_resp["banned"], false);

    // 5. Admin list on /api/v1/radicle/repos must be private/no-store and must NOT emit ACAO: *.
    let admin_list = http
        .get(format!("{base}/api/v1/radicle/repos"))
        .bearer_auth(&admin_token)
        .send()
        .await
        .unwrap();
    assert_eq!(admin_list.status(), 200);
    assert!(
        admin_list
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("private") && v.contains("no-store"))
    );
    assert_ne!(
        admin_list
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );

    // 6. Trashing a published repo marks published = false in TrashEntry.
    let trash_entry = mgr.trash_repo(&pub_rp, "admin").unwrap();
    assert!(!trash_entry.repo.radicle.published);

    server.abort();

    // 7. When radicle.web.enabled = false, GET and OPTIONS return 404.
    let mut cfg_off = cfg.clone();
    cfg_off.radicle.web.enabled = false;
    let state_off = AppState::try_new(cfg_off, store, EventBus::default()).unwrap();
    let listener_off = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_off = listener_off.local_addr().unwrap();
    let server_off = tokio::spawn(async move {
        let _ = serve_tcp(state_off, listener_off).await;
    });
    let base_off = format!("http://{addr_off}");
    assert_eq!(
        http.get(format!("{base_off}/api/v1/radicle"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        http.request(
            reqwest::Method::OPTIONS,
            format!("{base_off}/api/v1/radicle")
        )
        .send()
        .await
        .unwrap()
        .status(),
        404
    );
    server_off.abort();
}
