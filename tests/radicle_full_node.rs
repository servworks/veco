//! End-to-end tests for Radicle Phase 0 fixes, `radicle-httpd` seed API, RID Smart HTTP,
//! two-node P2P controls, signed Heartwood COB interop, and `RAD_HOME` maintenance.

use std::process::Command;

use radicle::cob::issue::Issues;
use radicle::cob::patch::Patches;
use radicle::cob::store::access::ReadOnly;
use radicle::crypto::{Seed, Signer as _, SigningKey};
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

    // 3. Private RID is refused to anonymous callers.
    let priv_resp = http
        .get(format!("{base}/api/v1/radicle/repos/{priv_rid}"))
        .send()
        .await
        .unwrap();
    assert!(priv_resp.status().as_u16() == 403 || priv_resp.status().as_u16() == 404);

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
        Some("sandbox")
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

    // Anonymous clone of private RID must be refused (401/403/404).
    let priv_info = http
        .get(format!(
            "{base}/{priv_rid}.git/info/refs?service=git-upload-pack"
        ))
        .send()
        .await
        .unwrap();
    assert!(
        priv_info.status() == 401 || priv_info.status() == 403 || priv_info.status() == 404,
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
        .import_external_rid(&rid_str, &imported_rp, false, EventBus::default())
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
    let backup_path = tmp_b.path().join("rad-backup.tar.gz");
    let backup = maint::create_verified_backup(&cfg_b, &backup_path).unwrap();
    assert!(backup.entries_verified > 0);

    node_b.shutdown();
    node_a.shutdown();
}
