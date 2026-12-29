use super::*;
use crate::git::merge::{MergeRequest, prepare_merge};
use crate::git::write::update_ref_cas;
use crate::store::{FileLock, lock_file, read_json_or_default, write_json_atomic};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Ticket {
    repo: Uuid,
    patch_id: String,
    base: String,
    head: String,
    number: u64,
    principal: Principal,
    author: CommitAuthor,
    entry: MergeQueueEntry,
    pub(super) result: MergeResult,
    pub(super) automatic: bool,
}

fn path(store: &StateStore, repo: Uuid, id: &str) -> PathBuf {
    store
        .state_dir()
        .join("merge-queue")
        .join(format!("{repo}-{id}.json"))
}

pub(super) fn guard(store: &StateStore, repo: Uuid) -> Result<FileLock> {
    FileLock::exclusive(&lock_file(store.state_dir(), &format!("merge-{repo}")))
}

pub(super) fn load(store: &StateStore, repo: Uuid, patch: &Patch) -> Result<Ticket> {
    let ticket: Option<Ticket> = read_json_or_default(&path(store, repo, &patch.id))?;
    ticket
        .filter(|t| {
            t.repo == repo
                && t.patch_id == patch.id
                && t.base == patch.base_branch
                && t.head == patch.head_branch
                && t.number == patch.number
                && Some(&t.entry) == patch.merge_queue.as_ref()
                && (!t.automatic
                    || patch
                        .auto_merge
                        .as_ref()
                        .is_some_and(|a| a.enabled && a.enabled_by == t.author.name))
        })
        .ok_or_else(|| {
            VecoError::Conflict(
                "queue authorization missing or superseded; requeue this patch".into(),
            )
        })
}

impl Ticket {
    pub(super) fn live_principal(&self, store: &StateStore) -> Result<Principal> {
        let mut caller = self.principal.clone();
        let Principal::User {
            username, is_admin, ..
        } = &mut caller
        else {
            return Err(VecoError::Forbidden("merge queue requires a user".into()));
        };
        let user = store
            .get_user(username)?
            .ok_or_else(|| VecoError::Forbidden("queue user no longer exists".into()))?;
        *is_admin &= user.is_admin;
        Ok(caller)
    }
}

impl MergeQueueEngine {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn schedule(
        cfg: &VecoConfig,
        store: &StateStore,
        rp: &RepoPath,
        id: &str,
        strategy: MergeStrategy,
        principal: &Principal,
        author: &CommitAuthor,
        automatic: bool,
    ) -> Result<Patch> {
        let rec = store
            .get_repo_by_path(rp)?
            .ok_or_else(|| VecoError::NotFound("repository not found".into()))?;
        let _guard = guard(store, rec.uuid)?;
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let patch = CobStore::get_patch(&bare, id)?;
        if principal.username() != Some(author.name.as_str())
            || !eval_live_merge_policy(cfg, store, rp, &rec, &patch.base_branch, principal)?.0
        {
            return Err(VecoError::Forbidden(
                "patch merge permission required".into(),
            ));
        }
        let ready = merge_readiness(cfg, store, rp, &bare, &patch.id, principal)?;
        if let Some(item) = ready.items.iter().find(|i| {
            i.required
                && !i.passed
                && !(automatic
                    && matches!(
                        i.key.as_str(),
                        "approvals" | "ci_checks" | "codeowners" | "stack_parent_merged"
                    ))
        }) {
            return Err(VecoError::Conflict(item.detail.clone()));
        }
        crate::git::write::validate_ref_short_name(&patch.head_branch)?;
        let git = open_gix(&bare)?;
        let head_ref = if patch.head_repo_uuid.is_some() {
            format!("refs/pull/{}/head", patch.number)
        } else {
            format!("refs/heads/{}", patch.head_branch)
        };
        if (patch.head_repo_uuid.is_none() && patch.head_branch == patch.base_branch)
            || resolve_exact_ref(&git, &head_ref)?.as_ref() != Some(&patch.head_oid)
        {
            return Err(VecoError::Conflict(
                "patch must track a current, distinct head branch".into(),
            ));
        }
        let (base, result) = prepare_merge(
            &bare,
            &MergeRequest {
                base_branch: patch.base_branch.clone(),
                head_rev: patch.head_oid.clone(),
                strategy,
                message: format!("Merge patch #{}: {}", patch.number, patch.title),
                author: author.clone(),
                expected_base_oid: Some(ready.base_oid),
                requirements: BranchRequirements::default(),
                approvals: patch.approval_count(),
                ci_statuses: vec![],
                signature_store: Some(store.clone()),
            },
        )?;
        let entry = MergeQueueEntry {
            status: "queued".into(),
            strategy,
            queued_by: author.name.clone(),
            expected_base_oid: base,
            expected_head_oid: patch.head_oid.clone(),
            candidate_oid: result.commit_oid.clone(),
            reason: None,
            updated_at: Utc::now(),
        };
        let ticket = Ticket {
            repo: rec.uuid,
            patch_id: patch.id.clone(),
            base: patch.base_branch.clone(),
            head: patch.head_branch.clone(),
            number: patch.number,
            principal: principal.clone(),
            author: author.clone(),
            entry: entry.clone(),
            result,
            automatic,
        };
        let candidate = format!("refs/pull/{}/merge", patch.number);
        let previous = resolve_exact_ref(&git, &candidate)?;
        update_ref_cas(
            &bare,
            &candidate,
            &entry.candidate_oid,
            previous.as_deref().unwrap_or(ZERO_OID),
        )?;
        if automatic || patch.auto_merge.is_some() {
            Self::set_auto_merge(&bare, &patch.id, automatic, strategy, author)?;
        }
        let queued = CobStore::set_patch_merge_queue(&bare, &patch.id, Some(entry), author)?;
        write_json_atomic(&path(store, rec.uuid, &patch.id), &ticket, true)?;
        Ok(queued)
    }

    pub(crate) fn cancel(
        cfg: &VecoConfig,
        store: &StateStore,
        rp: &RepoPath,
        id: &str,
        principal: &Principal,
        author: &CommitAuthor,
    ) -> Result<Patch> {
        let rec = store
            .get_repo_by_path(rp)?
            .ok_or_else(|| VecoError::NotFound("repository not found".into()))?;
        let _guard = guard(store, rec.uuid)?;
        let bare = rp.bare_disk_path(&cfg.repos_dir);
        let patch = CobStore::get_patch(&bare, id)?;
        if !eval_live_merge_policy(cfg, store, rp, &rec, &patch.base_branch, principal)?.0 {
            return Err(VecoError::Forbidden(
                "patch merge permission required".into(),
            ));
        }
        if patch.auto_merge.is_some() {
            Self::set_auto_merge(&bare, &patch.id, false, MergeStrategy::Merge, author)?;
        }
        let updated = Self::dequeue_patch(&bare, &patch.id, author)?;
        if let Some(entry) = patch.merge_queue {
            cleanup(store, rec.uuid, &bare, &patch.id, patch.number, &entry);
        }
        Ok(updated)
    }
}

pub(super) fn cleanup(
    store: &StateStore,
    repo: Uuid,
    bare: &Path,
    id: &str,
    number: u64,
    entry: &MergeQueueEntry,
) {
    let _ = fs::remove_file(path(store, repo, id));
    if !entry.candidate_oid.is_empty() {
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(bare)
            .args([
                "update-ref",
                "-d",
                &format!("refs/pull/{number}/merge"),
                &entry.candidate_oid,
            ])
            .output();
    }
}

fn pending(store: &StateStore) -> Result<Vec<Ticket>> {
    let dir = store.state_dir().join("merge-queue");
    if !dir.exists() {
        return Ok(vec![]);
    }
    let mut tickets = Vec::new();
    for file in fs::read_dir(dir)? {
        let path = file?.path();
        if path.extension().is_some_and(|ext| ext == "json")
            && let Ok(Some(ticket)) = read_json_or_default::<Option<Ticket>>(&path)
        {
            tickets.push(ticket);
        }
    }
    tickets.sort_by_key(|t| t.entry.updated_at);
    Ok(tickets)
}

pub(crate) fn spawn(
    cfg: VecoConfig,
    store: StateStore,
    bus: EventBus,
) -> tokio::task::JoinHandle<()> {
    use tokio::sync::broadcast::error::RecvError;
    let mut rx = bus.subscribe();
    tokio::spawn(async move {
        let ci = crate::ci::CiEngine::new(cfg.clone(), store.clone(), bus.clone());
        let mut timer = tokio::time::interval(Duration::from_secs(30));
        loop {
            tokio::select! {
                _=timer.tick()=>{},
                ev=rx.recv()=>match ev {
                    Err(RecvError::Closed)=>break,
                    Ok(VecoEvent::CobChanged{kind,..}) if kind!="patch"=>continue,
                    Ok(VecoEvent::RepoCreated{..}|VecoEvent::RepoTrashed{..}|VecoEvent::RepoRestored{..}|VecoEvent::RepoMoved{..}|VecoEvent::Radicle{..})=>continue,
                    _=>{}
                }
            }
            let s = store.clone();
            let Ok(Ok(tickets)) = tokio::task::spawn_blocking(move || pending(&s)).await else {
                continue;
            };
            for ticket in tickets {
                let (s, c, b) = (store.clone(), cfg.clone(), bus.clone());
                let result = tokio::task::spawn_blocking(move || -> Result<_> {
                    let Some(repo) = s.get_repo_by_uuid(ticket.repo)? else {
                        return Ok(None);
                    };
                    let rp = RepoPath::parse(&repo.path)?;
                    let outcome = MergeQueueEngine::process_queue_item(
                        &c,
                        &s,
                        &b,
                        &rp,
                        &ticket.patch_id,
                        &ticket.principal,
                        &ticket.author,
                    )?;
                    Ok(
                        (outcome.reason_code.as_deref() == Some("candidate_ci_missing"))
                            .then_some((rp, ticket)),
                    )
                })
                .await;
                match result {
                    Ok(Ok(Some((rp, t)))) => {
                        let change = crate::ci::CiTriggerChange {
                            id: t.number.to_string(),
                            base_ref: format!("refs/heads/{}", t.base),
                            head_ref: None,
                        };
                        if let Err(e) = ci
                            .trigger_with_change(
                                &rp,
                                &t.entry.candidate_oid,
                                &format!("refs/pull/{}/merge", t.number),
                                &t.author.name,
                                Some(&change),
                            )
                            .await
                        {
                            tracing::warn!("candidate CI: {e}");
                        }
                    }
                    Ok(Err(e)) => tracing::warn!("merge queue: {e}"),
                    Err(e) => tracing::warn!("merge worker: {e}"),
                    _ => {}
                }
            }
        }
    })
}
