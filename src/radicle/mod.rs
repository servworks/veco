//! Native Radicle COB (`xyz.radicle.issue` and `xyz.radicle.patch`) and P2P sync subsystem.

pub mod cob;
pub mod sync;

pub use cob::{
    CobComment, CobStore, CommentLocation, ISSUE_TYPE_NAME, Issue, IssueState, MergeabilityReport,
    NewPatchRequest, PATCH_TYPE_NAME, Patch, PatchMergeRecord, PatchReview, PatchRevision,
    PatchState, ReviewVerdict,
};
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

        // 3. Publish private repo to Radicle storage: all issues & patches come along natively!
        let rad = RadicleEngine::new(cfg.clone(), store.clone());
        let published = rad.publish(&rp).unwrap();
        assert!(published.radicle.published);
        let rid = published.rid.clone().unwrap();
        assert!(rid.starts_with("rad:z"));

        let storage_bare = cfg
            .radicle
            .rad_home
            .join("storage")
            .join(rid.strip_prefix("rad:").unwrap());
        let mirrored_issues = CobStore::list_issues(&storage_bare, None).unwrap();
        let mirrored_patches = CobStore::list_patches(&storage_bare, None).unwrap();
        assert_eq!(mirrored_issues.len(), 1);
        assert_eq!(mirrored_issues[0].id, issue.id);
        assert_eq!(mirrored_patches.len(), 1);
        assert_eq!(mirrored_patches[0].state, PatchState::Merged);

        // Unpublish keeps local COBs intact.
        let unpublished = rad.unpublish(&rp).unwrap();
        assert!(!unpublished.radicle.published);
        assert_eq!(CobStore::list_issues(&bare, None).unwrap().len(), 1);
    }
}
