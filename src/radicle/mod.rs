//! Native Radicle COB (`xyz.radicle.issue` and `xyz.radicle.patch`) and P2P sync subsystem.

pub mod cob;
pub mod node;
pub mod sync;

pub use cob::{
    CobComment, CobStore, CommentLocation, ISSUE_TYPE_NAME, Issue, IssueState, MergeabilityReport,
    NewPatchRequest, PATCH_TYPE_NAME, Patch, PatchMergeRecord, PatchReview, PatchRevision,
    PatchState, ReviewVerdict,
};
pub use node::EmbeddedRadicleNode;
pub use sync::{RadicleEngine, RadicleRepoStatus, RadicleStatus, RadicleSyncReport};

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

        let nid_str = profile.public_key.to_string();
        let raw_git = ::radicle::storage::WriteRepository::raw(&stored);
        let issue_ref = format!(
            "refs/namespaces/{nid_str}/refs/cobs/xyz.radicle.issue/{}",
            issue.id
        );
        let patch_ref = format!(
            "refs/namespaces/{nid_str}/refs/cobs/xyz.radicle.patch/{}",
            patch.id
        );
        assert!(raw_git.find_reference(&issue_ref).is_ok());
        assert!(raw_git.find_reference(&patch_ref).is_ok());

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
}
