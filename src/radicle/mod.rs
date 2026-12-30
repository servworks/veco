//! Native Radicle COB (`xyz.radicle.issue` and `xyz.radicle.patch`) and P2P sync subsystem.

pub mod cob;
pub mod cob_bridge;
pub mod node;
pub mod sync;

pub use cob::{
    ALLOWED_REACTION_EMOJIS, CobComment, CobStore, CommentLocation, ISSUE_TYPE_NAME, Issue,
    IssueState, MergeabilityReport, NewPatchRequest, PATCH_TYPE_NAME, Patch, PatchMergeRecord,
    PatchReview, PatchRevision, PatchState, ReviewVerdict,
};
pub use node::EmbeddedRadicleNode;
pub use sync::{
    RadicleEngine, RadicleFetchReport, RadicleFollowEntry, RadicleIdentityProposal,
    RadiclePeerSession, RadicleReconcileItem, RadicleReconcileReport, RadicleRepoSeedStatus,
    RadicleRepoStatus, RadicleRoutingEntry, RadicleSeededRepo, RadicleStatus, RadicleSyncReport,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::BranchRequirements;
    use crate::config::VecoConfig;
    use crate::events::EventBus;
    use crate::git::RepoManager;
    use crate::git::merge::MergeStrategy;
    use crate::git::write::{
        CommitAuthor, FileWriteRequest, create_branch, write_file_in_bare_repo,
    };
    use crate::path::RepoPath;
    use crate::store::StateStore;
    use tempfile::tempdir;

    #[test]
    fn issues_created_in_a_burst_keep_their_numbers() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("bresilla", None, None, true, false)
            .unwrap();
        let mgr = RepoManager::new(cfg.clone(), store, EventBus::default());
        let rp = RepoPath::parse("bresilla/burst").unwrap();
        mgr.create_repo(&rp, None, None, None).unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let alice = CommitAuthor {
            name: "alice".into(),
            email: "alice@example.com".into(),
        };

        let create = || CobStore::create_issue(&bare, "Same", "", vec![], vec![], &alice).unwrap();
        let ids: Vec<String> = (1..=6)
            .map(|number| {
                let issue = create();
                assert_eq!(issue.number, number);
                issue.id
            })
            .collect();
        CobStore::delete_issue(&bare, "2", &alice).unwrap();
        let left = CobStore::list_issues(&bare, None).unwrap();
        let numbers: Vec<u64> = left.iter().map(|i| i.number).collect();
        assert_eq!(numbers, [1, 3, 4, 5, 6]);
        assert_eq!(left[1].id, ids[2]);
    }

    #[test]
    fn native_issue_and_patch_cobs_work_on_private_and_published_repos() {
        let tmp = tempdir().unwrap();
        let cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("bresilla", None, None, true, false)
            .unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let rp = RepoPath::parse("bresilla/engine").unwrap();
        mgr.create_repo(&rp, Some(true), Some("private repo"), None)
            .unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);

        let alice = CommitAuthor {
            name: "alice".into(),
            email: "alice@example.com".into(),
        };
        let bob = CommitAuthor {
            name: "bob".into(),
            email: "bob@example.com".into(),
        };

        // 1. Issue lifecycle on a private repo (zero external daemons needed).
        let issue = CobStore::create_issue(
            &bare,
            "Fix parser",
            "Handles nested paths",
            vec!["bug".into()],
            vec!["alice".into()],
            &alice,
        )
        .unwrap();
        assert_eq!(issue.number, 1);
        assert_eq!(issue.state, IssueState::Open);
        assert_eq!(issue.labels, vec!["bug"]);

        let issue = CobStore::comment_issue(&bare, "#1", "Looking into this", None, &bob).unwrap();
        assert_eq!(issue.comments.len(), 1);
        let issue = CobStore::label_issue(
            &bare,
            &issue.short_id,
            vec!["p1".into()],
            vec!["bug".into()],
            &alice,
        )
        .unwrap();
        assert_eq!(issue.labels, vec!["p1"]);
        let issue = CobStore::set_issue_state(&bare, "1", IssueState::Closed, &alice).unwrap();
        assert_eq!(issue.state, IssueState::Closed);
        let issue = CobStore::set_issue_state(&bare, "1", IssueState::Open, &alice).unwrap();
        assert_eq!(issue.state, IssueState::Open);

        // 2. Patch lifecycle + review + policy-enforced merge.
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"initial\n".to_vec(),
                message: "init".into(),
                author: alice.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();
        create_branch(&bare, "feat/cob", "main").unwrap();
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "feat/cob".into(),
                file_path: "cob.txt".into(),
                content: b"native cob\n".to_vec(),
                message: "add cob file".into(),
                author: bob.clone(),
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let patch = CobStore::create_patch(
            &bare,
            &NewPatchRequest {
                title: "Add COB support".into(),
                description: "Native Git-backed COBs".into(),
                base_branch: "main".into(),
                head_branch: "feat/cob".into(),
                labels: vec!["enhancement".into()],
                draft: false,
                author: bob.clone(),
            },
        )
        .unwrap();
        assert_eq!(patch.number, 1);
        assert_eq!(patch.approval_count(), 0);

        let diff = CobStore::diff_patch(&bare, "1").unwrap();
        assert_eq!(diff.files.len(), 1);
        assert_eq!(diff.files[0].path, "cob.txt");

        // Require 1 approval -> merge fails before review, succeeds after accept review.
        let reqs = BranchRequirements {
            require_approvals: 1,
            require_ci: false,
            require_signed_commits: false,
            require_codeowners: false,
            commit_message_regex: None,
            commit_message_regexes: Vec::new(),
        };
        assert!(
            CobStore::merge_patch(
                &bare,
                "1",
                MergeStrategy::Squash,
                &alice,
                reqs.clone(),
                vec![]
            )
            .is_err()
        );

        let reviewed =
            CobStore::review_patch(&bare, "1", ReviewVerdict::Accept, "LGTM", &alice).unwrap();
        assert_eq!(reviewed.approval_count(), 1);

        let (merged, res) =
            CobStore::merge_patch(&bare, "1", MergeStrategy::Squash, &alice, reqs, vec![]).unwrap();
        assert_eq!(merged.state, PatchState::Merged);
        assert_eq!(res.commits_created, 1);
        assert_eq!(merged.merges.len(), 1);

        // 3. Private repositories are refused by Radicle P2P publishing by default.
        let rad = RadicleEngine::new(cfg.clone(), store.clone());
        let private_err = rad.publish(&rp).unwrap_err();
        assert!(matches!(private_err, crate::error::VecoError::Forbidden(_)));

        // 4. Making the repo public allows real Radicle storage publishing with signed sigrefs.
        let rec = store.get_repo_by_path(&rp).unwrap().unwrap();
        store
            .update_repo(rec.uuid, |r| {
                r.private = false;
                Ok(())
            })
            .unwrap();

        let published = rad.publish(&rp).unwrap();
        assert!(published.radicle.published);
        let rid_str = published.rid.clone().unwrap();
        assert!(rid_str.starts_with("rad:z"));
        let rid: ::radicle::identity::RepoId = rid_str.parse().unwrap();

        let profile = node::ensure_profile(&cfg).unwrap();
        let stored = ::radicle::storage::ReadStorage::repository(&profile.storage, rid).unwrap();
        let doc = ::radicle::storage::ReadRepository::identity_doc(&stored).unwrap();
        assert!(doc.is_public());
        let remote =
            ::radicle::storage::RemoteRepository::remote(&stored, &profile.public_key).unwrap();
        let validations =
            ::radicle::storage::ValidateRepository::validate_remote(&stored, &remote).unwrap();
        assert!(
            validations.is_empty(),
            "unexpected Radicle storage validation errors: {validations:?}"
        );

        let hw_issues =
            ::radicle::cob::issue::Issues::open(&stored, ::radicle::cob::store::access::ReadOnly)
                .unwrap();
        let hw_issue_list: Vec<_> = hw_issues.all().unwrap().flatten().collect();
        assert_eq!(hw_issue_list.len(), 1);
        assert_eq!(hw_issue_list[0].1.title(), "Fix parser");

        let hw_patches =
            ::radicle::cob::patch::Patches::open(&stored, ::radicle::cob::store::access::ReadOnly)
                .unwrap();
        let hw_patch_list: Vec<_> = hw_patches.all().unwrap().flatten().collect();
        assert_eq!(hw_patch_list.len(), 1);
        assert_eq!(hw_patch_list[0].1.title(), "Add COB support");

        // Unpublish keeps local COBs intact.
        let unpublished = rad.unpublish(&rp).unwrap();
        assert!(!unpublished.radicle.published);
        assert_eq!(CobStore::list_issues(&bare, None).unwrap().len(), 1);
    }

    #[test]
    fn embedded_radicle_node_boots_announces_and_shuts_down() {
        let tmp = tempdir().unwrap();
        let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        cfg.radicle.listen = vec!["127.0.0.1:0".to_string()];

        let store = StateStore::open(&cfg.state_dir).unwrap();
        store.create_user("alice", None, None, true, false).unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let rp = RepoPath::parse("alice/p2p-demo").unwrap();
        mgr.create_repo(&rp, Some(false), Some("public p2p demo"), None)
            .unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"hello radicle\n".to_vec(),
                message: "init".into(),
                author: CommitAuthor {
                    name: "alice".into(),
                    email: "alice@example.com".into(),
                },
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let embedded = EmbeddedRadicleNode::start_isolated(&cfg).unwrap();
        assert_eq!(embedded.local_addrs().len(), 1);
        assert!(embedded.socket_path().exists());

        let rad = RadicleEngine::new(cfg.clone(), store.clone());
        assert!(rad.node_online());
        assert_eq!(rad.nid().unwrap(), embedded.nid().to_string());

        let published = rad.publish(&rp).unwrap();
        assert!(published.radicle.published);
        let sync_report = rad.sync(&rp).unwrap();
        assert!(sync_report.pushed_to_storage);
        assert!(sync_report.announced_to_node);

        // Signed delegate update against rad/id identity COB.
        let other_key =
            ::radicle::crypto::SigningKey::from_seed(::radicle::crypto::Seed::new([7u8; 32]));
        let other_did =
            ::radicle::identity::Did::from(*::radicle::crypto::Signer::public_key(&other_key))
                .to_string();
        let delegates = rad.update_delegates(&rp, Some(&other_did), None).unwrap();
        assert!(delegates.contains(&other_did));

        embedded.shutdown();
        assert!(!rad.node_online());
    }

    #[test]
    fn radicle_config_validates_tor_proxy_limits_and_specs() {
        use crate::config::{
            RadicleAddressMode, RadicleConfig, RadicleProxyConfig, RadicleRelayMode,
            RadicleSeedingPolicy, RadicleSeedingScope,
        };

        let mut cfg = RadicleConfig {
            seeding_policy: RadicleSeedingPolicy::Allow,
            seeding_scope: RadicleSeedingScope::All,
            external_addresses: vec![
                "seed.example.org:8776".into(),
                "irisradizskwweumpydlj4oammoshkxxjur3ztcmo7cou5emc6s5lfid.onion:8776".into(),
            ],
            proxy: Some("127.0.0.1:9050".into()),
            onion: RadicleProxyConfig {
                mode: RadicleAddressMode::Proxy,
                address: Some("127.0.0.1:9050".into()),
            },
            relay: RadicleRelayMode::Always,
            workers: Some(4),
            max_storage_mb: Some(2048),
            seed_repos: vec!["rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5:all".into()],
            follow_nodes: vec!["z6MkrLMMsiPWUcNPHcRajuMi9mDfYckSoJyPwwnknocNYPm7:iris".into()],
            ..RadicleConfig::default()
        };
        cfg.limits.fetch_pack_receive_mb = Some(256);
        cfg.limits.fetch_timeout_secs = Some(90);
        cfg.limits.max_inbound = Some(32);
        cfg.limits.max_outbound = Some(16);
        cfg.validate().unwrap();

        // Missing proxy address when mode = proxy fails.
        let mut bad_onion = cfg.clone();
        bad_onion.onion.address = None;
        assert!(bad_onion.validate().is_err());

        // Zero storage cap or workers fails.
        let mut bad_cap = cfg.clone();
        bad_cap.max_storage_mb = Some(0);
        assert!(bad_cap.validate().is_err());

        let mut bad_rid = cfg.clone();
        bad_rid.seed_repos = vec!["not-a-rid".into()];
        assert!(bad_rid.validate().is_err());

        let mut bad_nid = cfg;
        bad_nid.follow_nodes = vec!["not-a-nid".into()];
        assert!(bad_nid.validate().is_err());
    }

    #[test]
    fn two_isolated_nodes_connect_seed_external_repo_follow_and_unseed() {
        let tmp_a = tempdir().unwrap();
        let mut cfg_a =
            VecoConfig::for_dirs(tmp_a.path().join("repos"), tmp_a.path().join("state"));
        cfg_a.radicle.listen = vec!["127.0.0.1:0".to_string()];
        let store_a = StateStore::open(&cfg_a.state_dir).unwrap();
        store_a
            .create_user("alice", None, None, true, false)
            .unwrap();
        let mgr_a = RepoManager::new(cfg_a.clone(), store_a.clone(), EventBus::default());
        let rp = RepoPath::parse("alice/community-lib").unwrap();
        mgr_a
            .create_repo(&rp, Some(false), Some("community radicle lib"), None)
            .unwrap();
        write_file_in_bare_repo(
            &rp.bare_disk_path(&cfg_a.repos_dir),
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# community-lib\n".to_vec(),
                message: "init".into(),
                author: CommitAuthor {
                    name: "alice".into(),
                    email: "alice@example.com".into(),
                },
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let node_a = EmbeddedRadicleNode::start_isolated(&cfg_a).unwrap();
        let rad_a = RadicleEngine::new(cfg_a.clone(), store_a.clone());
        let published = rad_a.publish(&rp).unwrap();
        let rid = published.rid.expect("published repo must have rid");

        let tmp_b = tempdir().unwrap();
        let mut cfg_b =
            VecoConfig::for_dirs(tmp_b.path().join("repos"), tmp_b.path().join("state"));
        cfg_b.radicle.listen = vec!["127.0.0.1:0".to_string()];
        cfg_b.radicle.max_storage_mb = Some(512);
        let store_b = StateStore::open(&cfg_b.state_dir).unwrap();
        let node_b = EmbeddedRadicleNode::start_isolated(&cfg_b).unwrap();
        let rad_b = RadicleEngine::new(cfg_b.clone(), store_b.clone());

        // Connect Node B -> Node A over loopback.
        let peer_a_addr = format!("{}@{}", node_a.nid(), node_a.local_addrs()[0]);
        let sess = rad_b.connect_peer(&peer_a_addr).unwrap();
        assert!(sess.connected);
        assert_eq!(sess.nid, node_a.nid().to_string());
        assert!(
            rad_b
                .list_sessions()
                .unwrap()
                .iter()
                .any(|s| s.connected && s.nid == node_a.nid().to_string())
        );

        // Follow Node A with an alias.
        let followed = rad_b
            .follow_peer(&node_a.nid().to_string(), Some("alice-seed"))
            .unwrap();
        assert_eq!(followed.policy, "allow");
        assert_eq!(followed.alias.as_deref(), Some("alice-seed"));
        assert_eq!(rad_b.list_followed_peers().unwrap().len(), 1);

        // Seed and fetch Node A's repo on Node B as an external community repository.
        let (seeded_view, fetch_report) = rad_b
            .seed_external(&rid, Some(::radicle::node::policy::Scope::All), true)
            .unwrap();
        let fetch = fetch_report.expect("fetch report expected when fetch_now=true");
        assert!(fetch.ok, "expected P2P fetch to succeed: {:?}", fetch.error);
        assert_eq!(seeded_view.kind, "external_seeded");
        assert!(seeded_view.in_storage);
        assert!(seeded_view.disk_bytes > 0);
        assert_eq!(seeded_view.name.as_deref(), Some("community-lib"));

        let st_b = rad_b.status(None).unwrap();
        assert_eq!(st_b.external_seeded_repos, 1);
        assert_eq!(st_b.followed_peers, 1);
        assert!(st_b.connected_peers >= 1);
        assert!(st_b.storage_bytes > 0);
        assert_eq!(st_b.max_storage_bytes, Some(512 * 1024 * 1024));

        // Block and unfollow peer transitions.
        let blocked = rad_b.block_peer(&node_a.nid().to_string()).unwrap();
        assert_eq!(blocked.policy, "block");
        assert!(rad_b.unfollow_peer(&node_a.nid().to_string()).unwrap());
        assert!(rad_b.list_followed_peers().unwrap().is_empty());

        // Unseed removes the external repo from storage.
        assert!(rad_b.unseed_external(&rid).unwrap());
        assert!(
            !rad_b
                .list_seeded_repos()
                .unwrap()
                .iter()
                .any(|r| r.rid == rid)
        );

        node_b.shutdown();
        node_a.shutdown();
    }

    #[test]
    fn reconcile_lists_and_recovers_wiped_storage_offline() {
        let tmp = tempdir().unwrap();
        let mut cfg = VecoConfig::for_dirs(tmp.path().join("repos"), tmp.path().join("state"));
        cfg.radicle.node_enabled = false;
        let store = StateStore::open(&cfg.state_dir).unwrap();
        store
            .create_user("bresilla", None, None, true, false)
            .unwrap();
        let mgr = RepoManager::new(cfg.clone(), store.clone(), EventBus::default());
        let rp = RepoPath::parse("bresilla/reconcile-offline").unwrap();
        mgr.create_repo(&rp, Some(false), Some("offline recovery"), None)
            .unwrap();
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        write_file_in_bare_repo(
            &bare,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# offline\n".to_vec(),
                message: "init".into(),
                author: CommitAuthor {
                    name: "alice".into(),
                    email: "alice@example.com".into(),
                },
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let rad = RadicleEngine::new(cfg.clone(), store.clone());
        let published = rad.publish(&rp).unwrap();
        let old_rid = published.rid.expect("rid");

        // Simulate wiped RAD_HOME/storage while keeping keys and repos/*.json.
        std::fs::remove_dir_all(cfg.radicle.rad_home.join("storage")).unwrap();

        let seeded_before = rad.list_seeded_repos().unwrap();
        let entry = seeded_before
            .iter()
            .find(|r| r.rid == old_rid)
            .expect("published repo must remain listed when storage is missing");
        assert!(!entry.in_storage);
        assert_eq!(entry.policy, "allow");
        assert!(!rad.status(Some(&rp)).unwrap().repo.unwrap().in_storage);

        let report = rad.reconcile_published_repos(false).unwrap();
        assert_eq!(report.total_published, 1);
        assert_eq!(report.reinitialized, 1);
        assert_eq!(report.failed, 0);

        let after_rec = store.get_repo_by_path(&rp).unwrap().unwrap();
        let new_rid = after_rec.rid.expect("new rid");
        assert!(rad.status(Some(&rp)).unwrap().repo.unwrap().in_storage);
        assert!(
            rad.list_seeded_repos()
                .unwrap()
                .iter()
                .any(|r| r.rid == new_rid && r.in_storage)
        );
    }

    #[test]
    fn reconcile_recovers_original_rid_from_connected_peer() {
        let tmp_a = tempdir().unwrap();
        let mut cfg_a =
            VecoConfig::for_dirs(tmp_a.path().join("repos"), tmp_a.path().join("state"));
        cfg_a.radicle.listen = vec!["127.0.0.1:0".to_string()];
        let store_a = StateStore::open(&cfg_a.state_dir).unwrap();
        store_a
            .create_user("bresilla", None, None, true, false)
            .unwrap();
        let mgr_a = RepoManager::new(cfg_a.clone(), store_a.clone(), EventBus::default());
        let rp = RepoPath::parse("bresilla/peer-recover").unwrap();
        mgr_a
            .create_repo(&rp, Some(false), Some("peer recovery"), None)
            .unwrap();
        let bare_a = rp.bare_disk_path(&cfg_a.repos_dir);
        write_file_in_bare_repo(
            &bare_a,
            &FileWriteRequest {
                branch: "main".into(),
                file_path: "README.md".into(),
                content: b"# v1\n".to_vec(),
                message: "init".into(),
                author: CommitAuthor {
                    name: "alice".into(),
                    email: "alice@example.com".into(),
                },
                expected_old_oid: None,
                mode: None,
            },
        )
        .unwrap();

        let node_a = EmbeddedRadicleNode::start_isolated(&cfg_a).unwrap();
        let rad_a = RadicleEngine::new(cfg_a.clone(), store_a.clone());
        let published = rad_a.publish(&rp).unwrap();
        let original_rid = published.rid.expect("rid");

        let tmp_b = tempdir().unwrap();
        let mut cfg_b =
            VecoConfig::for_dirs(tmp_b.path().join("repos"), tmp_b.path().join("state"));
        cfg_b.radicle.listen = vec!["127.0.0.1:0".to_string()];
        let store_b = StateStore::open(&cfg_b.state_dir).unwrap();
        let node_b = EmbeddedRadicleNode::start_isolated(&cfg_b).unwrap();
        let rad_b = RadicleEngine::new(cfg_b.clone(), store_b.clone());

        let peer_a_addr = format!("{}@{}", node_a.nid(), node_a.local_addrs()[0]);
        assert!(rad_b.connect_peer(&peer_a_addr).unwrap().connected);
        let (_, fetch_b) = rad_b
            .seed_external(
                &original_rid,
                Some(::radicle::node::policy::Scope::All),
                true,
            )
            .unwrap();
        assert!(fetch_b.unwrap().ok);

        // Wipe Node A's storage + policies while keeping radicle/keys and repos/*.json.
        node_a.shutdown();
        std::fs::remove_dir_all(cfg_a.radicle.rad_home.join("storage")).unwrap();
        let _ = std::fs::remove_dir_all(cfg_a.radicle.rad_home.join("node"));

        // Restart Node A and connect back to Node B (acting as external seed).
        let node_a = EmbeddedRadicleNode::start_isolated(&cfg_a).unwrap();
        let peer_b_addr = format!("{}@{}", node_b.nid(), node_b.local_addrs()[0]);
        assert!(rad_a.connect_peer(&peer_b_addr).unwrap().connected);

        let report = rad_a.reconcile_published_repos(false).unwrap();
        assert_eq!(report.total_published, 1);
        assert_eq!(report.recovered_from_peers, 1);
        assert_eq!(report.reinitialized, 0);
        assert_eq!(report.failed, 0);

        let after_rec = store_a.get_repo_by_path(&rp).unwrap().unwrap();
        assert_eq!(after_rec.rid.as_deref(), Some(original_rid.as_str()));
        assert!(rad_a.status(Some(&rp)).unwrap().repo.unwrap().in_storage);

        node_b.shutdown();
        node_a.shutdown();
    }
}
