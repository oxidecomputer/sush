// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Job history and status.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::mem::take;

use chrono::{DateTime, Utc};
use iddqd::id_ord_map::Entry;
use iddqd::{IdOrdItem, IdOrdMap, id_upcast};
use rumors::before::Rank;
use sled_hardware_types::BaseboardId;

use sush_common::jobs::{Access, JobId, JobStatus, JobStatusMap, SessionId, VerifiedJob};
use sush_common::keys::KeyId;

use crate::authz::{AtLeast, Authz, Owner, Write};
use crate::state::QueuedJobs;

/// Maximum number of historical job statuses to retain before evicting them.
/// This is specified as 32 (maximum sleds per rack) times 2,048 (maximum
/// "scrollback" per sled).
const MAX_HISTORY: usize = 32 * 2048;

/// Bounded job status history.
#[derive(Debug, Default)]
pub struct JobHistory {
    /// The set of *all* jobs (running or stopped) *everywhere*, causally
    /// ordered. We use causal ordering to garbage-collect jobs which are the
    /// causally oldest, once the memory representation of our state gets big.
    causal_jobs: BTreeSet<(Rank, JobId, BaseboardId)>,

    /// What we know of *all* jobs *everywhere*, pruned by the causal
    /// ordering in `causal_jobs`, and indexed by job ID so that it's
    /// possible to ask "what's the status of this job across the rack?"
    jobs: IdOrdMap<JobEntry>,

    /// The set of running jobs *everywhere*, tagged by start wall-clock time.
    running: BTreeMap<(JobId, BaseboardId), DateTime<Utc>>,

    /// Access control for known sessions.
    session_access: BTreeMap<SessionId, SessionAccess>,

    /// The most recently started session.
    latest_session: Option<SessionId>,
}

/// What we know about a job and its status, which may arrive before
/// the job request, after it, or instead of it (e.g., a skipped job).
#[derive(Debug)]
enum JobEntry {
    /// We have received and verified the job request.
    Requested {
        request: Box<VerifiedJob>,
        status: JobStatusMap,
    },

    /// The job was skipped before we received its request.
    Skipped {
        job_id: JobId,
        session_id: SessionId,
        status: JobStatusMap,
    },

    /// We heard about its status via gossip, but have not
    /// received either a request or a skip for it.
    Reported { job_id: JobId, status: JobStatusMap },
}

impl JobEntry {
    fn requested(request: VerifiedJob, status: JobStatusMap) -> Self {
        Self::Requested {
            request: Box::new(request),
            status,
        }
    }

    fn skipped(job_id: JobId, session_id: SessionId, status: JobStatusMap) -> Self {
        Self::Skipped {
            job_id,
            session_id,
            status,
        }
    }

    fn reported(job_id: JobId) -> Self {
        Self::Reported {
            job_id,
            status: JobStatusMap::new(),
        }
    }

    fn job_id(&self) -> &JobId {
        use JobEntry::*;
        match self {
            Requested { request, .. } => request.job_id(),
            Skipped { job_id, .. } | Reported { job_id, .. } => job_id,
        }
    }

    fn session_id(&self) -> Option<SessionId> {
        use JobEntry::*;
        match self {
            Requested { request, .. } => Some(request.payload().session_id()),
            Skipped { session_id, .. } => Some(*session_id),
            Reported { .. } => None,
        }
    }

    fn request(&self) -> Option<&VerifiedJob> {
        use JobEntry::*;
        match self {
            Requested { request, .. } => Some(request),
            Skipped { .. } | Reported { .. } => None,
        }
    }

    /// Return the job's status by sled, once it has any.
    fn status(&self) -> Option<&JobStatusMap> {
        use JobEntry::*;
        match self {
            Requested { status, .. } | Skipped { status, .. } | Reported { status, .. } => {
                Some(status).filter(|status| !status.is_empty())
            }
        }
    }

    fn status_mut(&mut self) -> &mut JobStatusMap {
        use JobEntry::*;
        match self {
            Requested { status, .. } | Skipped { status, .. } | Reported { status, .. } => status,
        }
    }
}

impl IdOrdItem for JobEntry {
    type Key<'a> = &'a JobId;

    fn key(&self) -> Self::Key<'_> {
        self.job_id()
    }

    id_upcast!();
}

#[derive(Clone, Debug)]
pub struct SessionAccess {
    owner: KeyId,
    grants: BTreeMap<KeyId, Access>,
}

impl SessionAccess {
    pub fn owner(&self) -> &KeyId {
        &self.owner
    }

    pub fn access(&self, key_id: &KeyId) -> Option<Access> {
        if *key_id == self.owner {
            Some(Access::ReadWrite)
        } else {
            self.grants.get(key_id).copied()
        }
    }
}

impl JobHistory {
    /// Return true if a status is known for the given job.
    pub fn contains(&self, job_id: &JobId) -> bool {
        self.get_job_status(job_id).is_some()
    }

    /// Get the last known status of a job.
    pub fn get_job_status(&self, job_id: &JobId) -> Option<&JobStatusMap> {
        self.jobs.get(job_id).and_then(JobEntry::status)
    }

    pub fn get_job_request(&self, job_id: &JobId) -> Option<&VerifiedJob> {
        self.jobs.get(job_id).and_then(JobEntry::request)
    }

    /// Record a job request in the authorized session.
    pub fn set_job_request(
        &mut self,
        authz: &Authz<impl AtLeast<Write>, SessionId>,
        request: &VerifiedJob,
        queued: Option<&QueuedJobs>,
    ) {
        debug_assert_eq!(
            *authz.target(),
            request.payload().session_id(),
            "invalid authorization"
        );

        // Garbage collect first, so the request can't be evicted
        // before its job is queued.
        self.gc(queued);

        match self.jobs.entry(request.job_id()) {
            Entry::Vacant(entry) => {
                entry.insert(JobEntry::requested(request.to_owned(), JobStatusMap::new()));
            }
            Entry::Occupied(mut entry) => {
                let mut job = entry.get_mut();
                if job.request().is_none() {
                    let status = take(job.status_mut());
                    *job = JobEntry::requested(request.to_owned(), status);
                }
            }
        }
    }

    /// Record a job skip in the authorized session.
    pub fn set_skipped(&mut self, authz: &Authz<impl AtLeast<Write>, SessionId>, job_id: &JobId) {
        let session_id = *authz.target();
        match self.jobs.entry(job_id) {
            Entry::Vacant(entry) => {
                entry.insert(JobEntry::skipped(*job_id, session_id, JobStatusMap::new()));
            }
            Entry::Occupied(mut entry) => {
                let mut job = entry.get_mut();
                if let JobEntry::Reported { status, .. } = &mut *job {
                    let status = take(status);
                    *job = JobEntry::skipped(*job_id, session_id, status);
                }
            }
        }
    }

    pub fn start_session(&mut self, session_id: SessionId, owner: &KeyId) {
        self.session_access
            .entry(session_id)
            .or_insert_with(|| SessionAccess {
                owner: owner.clone(),
                grants: BTreeMap::new(),
            });
        self.latest_session = Some(session_id);
    }

    pub fn latest_session(&self) -> Option<SessionId> {
        self.latest_session
    }

    pub fn session_access(&self, session_id: &SessionId) -> Option<&SessionAccess> {
        self.session_access.get(session_id)
    }

    /// Grant `key_id` access to the session that `authz` owns.
    pub fn allow(&mut self, authz: &Authz<Owner, SessionId>, key_id: &KeyId, access: Access) {
        if let Some(session) = self.session_access.get_mut(authz.target()) {
            session.grants.insert(key_id.clone(), access);
        }
    }

    /// Withdraw `key_id`'s access to the session that `authz` owns.
    pub fn deny(&mut self, authz: &Authz<Owner, SessionId>, key_id: &KeyId) {
        if let Some(session) = self.session_access.get_mut(authz.target()) {
            session.grants.remove(key_id);
        }
    }

    pub fn job_session(&self, job_id: &JobId) -> Option<SessionId> {
        self.jobs.get(job_id).and_then(JobEntry::session_id)
    }

    pub fn job_access(&self, job_id: &JobId, key_id: &KeyId) -> Option<Access> {
        self.job_session(job_id)
            .and_then(|session_id| self.session_access.get(&session_id))
            .and_then(|access| access.access(key_id))
    }

    /// Set the (causal) status of a job.
    pub fn set_job_status(
        &mut self,
        job_id: &JobId,
        target: &BaseboardId,
        status: JobStatus,
        rank: Option<Rank>,
        queued: Option<&QueuedJobs>,
    ) {
        if let JobStatus::Started { time_started, .. } = &status {
            self.running
                .insert((job_id.to_owned(), target.to_owned()), *time_started);
        } else {
            self.running.remove(&(job_id.to_owned(), target.to_owned()));
        }

        self.jobs
            .entry(job_id)
            .or_insert_with(|| JobEntry::reported(*job_id))
            .status_mut()
            .insert(target.to_owned(), status);

        if let Some(rank) = rank {
            self.causal_jobs
                .insert((rank, job_id.to_owned(), target.to_owned()));
        }

        self.gc(queued);
    }

    /// Set the local (causal) status of a job if it has an entry that
    /// matches a predicate.
    pub fn transition_job_status(
        &mut self,
        job_id: &JobId,
        target: &BaseboardId,
        rank: Option<Rank>,
        transition: impl FnOnce(Option<&JobStatus>) -> Option<JobStatus>,
        queued: Option<&QueuedJobs>,
    ) -> Option<JobStatus> {
        let old = self.get_job_status(job_id).and_then(|map| map.get(target));
        if let Some(new) = transition(old) {
            self.set_job_status(job_id, target, new.clone(), rank, queued);
            Some(new)
        } else {
            None
        }
    }

    pub fn running_jobs(&self) -> &BTreeMap<(JobId, BaseboardId), DateTime<Utc>> {
        &self.running
    }

    /// Evict job entries once we exceed `MAX_HISTORY`.
    /// A job may appear more than once in `causal_jobs`
    /// (once per causal event: start, and stop or error), so the
    /// causally-oldest entry isn't automatically safe to evict;
    /// it may be the *start* event of a job that's still running,
    /// whose terminal event (and thus later `causal_jobs` entry)
    /// hasn't happened yet. We only ever evict full job entries,
    /// and only for jobs that aren't currently running anywhere,
    /// queued locally, or awaiting their first status.
    fn gc(&mut self, queued: Option<&QueuedJobs>) {
        // Do nothing if we've still got room.
        if self.jobs.len() <= MAX_HISTORY {
            return;
        }

        // Queued jobs, running jobs, and jobs in the current session
        // still awaiting status will not be collected.
        let mut ineligible = BTreeSet::new();
        if let Some(queued) = queued {
            ineligible.extend(queued.iter().map(|queued| *queued.job.job_id()));
        }
        ineligible.extend(self.running.keys().map(|(id, _)| *id));
        ineligible.extend(
            self.jobs
                .iter()
                .filter(|job| job.status().is_none() && job.session_id() == self.latest_session)
                .map(|job| *job.job_id()),
        );

        // Cache causal jobs.
        let causal = self
            .causal_jobs
            .iter()
            .map(|(_, id, _)| *id)
            .collect::<BTreeSet<JobId>>();

        // Evict jobs with no status first, then non-causal (locally
        // generated) ones, then the causally-oldest ones. Evict down
        // to a low-water mark to amortize the cost of the setup above.
        let low_water_mark = MAX_HISTORY - MAX_HISTORY / 16;
        let excess = self.jobs.len() - low_water_mark;
        let without_status = self.jobs.iter().filter(|job| job.status().is_none());
        let acausal = self
            .jobs
            .iter()
            .filter(|job| job.status().is_some() && !causal.contains(job.job_id()));
        let mut evict = BTreeSet::new();
        for job_id in without_status
            .chain(acausal)
            .map(|job| *job.job_id())
            .chain(self.causal_jobs.iter().map(|(_, id, _)| *id))
            .filter(|id| !ineligible.contains(id))
        {
            if evict.len() == excess {
                break;
            }
            evict.insert(job_id);
        }
        for job_id in &evict {
            self.jobs.remove(job_id);
        }
        self.causal_jobs.retain(|(_, id, _)| !evict.contains(id));

        // Drop access for now-empty sessions.
        let referenced = self
            .jobs
            .iter()
            .filter_map(JobEntry::session_id)
            .collect::<BTreeSet<_>>();
        self.session_access
            .retain(|id, _| referenced.contains(id) || Some(*id) == self.latest_session);
    }

    /// Iterate over each job's ID, request, and status map, acausal
    /// (locally generated) first by "wall clock time", then causally
    /// newest to oldest.
    pub fn iter(&self) -> impl Iterator<Item = (&JobId, Option<&VerifiedJob>, &JobStatusMap)> {
        let causal = BTreeSet::from_iter(self.causal_jobs.iter().map(|(_, id, _)| id));
        let mut acausal = self
            .jobs
            .iter()
            .filter(|job| job.status().is_some() && !causal.contains(job.job_id()))
            .collect::<Vec<_>>();
        acausal.sort_by_key(|job| {
            Reverse(
                job.status()
                    .and_then(|status| status.values().map(JobStatus::time).max()),
            )
        });
        let mut seen = BTreeSet::new();
        acausal
            .into_iter()
            .chain(
                self.causal_jobs
                    .iter()
                    .rev()
                    .filter_map(move |(_, id, _)| seen.insert(id).then_some(id))
                    .filter_map(|id| self.jobs.get(id)),
            )
            .filter_map(|job| Some((job.job_id(), job.request(), job.status()?)))
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use sush_common::jobs::{JobMode, JobStartRequest, ProcessError, SessionId, SkipReason};
    use sush_common::keys::{CertificateUsage, EphemeralKey, KeyType, Signer as _};
    use sush_common::targets::Target;
    use x509_cert::time::Validity;

    use super::*;

    async fn request(job_id: JobId, session_id: SessionId) -> VerifiedJob {
        let mut root = EphemeralKey::new_root(
            KeyType::P384,
            "CN=Test Root,O=Oxide Computer Company,C=US"
                .parse()
                .unwrap(),
            Validity::from_now(Duration::from_secs(60)).unwrap(),
            CertificateUsage::SushJob,
        )
        .unwrap();
        let cert = root.cert().clone();
        root.sign(JobStartRequest::new(
            job_id,
            session_id,
            "true",
            JobMode::Batch,
            Target::All,
        ))
        .await
        .unwrap()
        .verify_with_cert(&cert)
        .unwrap()
    }

    fn baseboard(n: u32) -> BaseboardId {
        BaseboardId {
            part_number: "913-0000019".into(),
            serial_number: format!("BRM{n:08}"),
        }
    }

    fn started(job_id: JobId) -> JobStatus {
        JobStatus::Started {
            job_id,
            time_started: Utc::now(),
        }
    }

    fn error(job_id: JobId) -> JobStatus {
        JobStatus::Error {
            job_id,
            time_error: Utc::now(),
            error: ProcessError::Interrupted,
        }
    }

    fn skipped(job_id: JobId) -> JobStatus {
        JobStatus::Skipped {
            job_id,
            time_skipped: Utc::now(),
            reason: SkipReason::SessionEnded,
        }
    }

    /// Start a test session and return a write token for it.
    fn writer(history: &mut JobHistory, session: SessionId) -> Authz<Write, SessionId> {
        let owner = KeyId::random();
        history.start_session(session, &owner);
        Authz::write(history, &owner, session).unwrap()
    }

    #[test]
    fn running_index_follows_status() {
        let mut history = JobHistory::default();
        let job = JobId::random();
        for sled in [baseboard(1), baseboard(2)] {
            history.set_job_status(&job, &sled, started(job), None, None);
        }
        assert_eq!(history.running_jobs().len(), 2);
        history.set_job_status(&job, &baseboard(1), error(job), None, None);
        history.set_job_status(&job, &baseboard(2), skipped(job), None, None);
        assert!(history.running_jobs().is_empty());
        assert!(history.contains(&job));
    }

    #[test]
    fn transitions_apply_only_on_match() {
        let mut history = JobHistory::default();
        let job = JobId::random();
        let sled = baseboard(1);
        let stop_running = |old: Option<&JobStatus>| match old {
            Some(JobStatus::Started { .. }) => Some(skipped(job)),
            _ => None,
        };
        history.transition_job_status(&job, &sled, None, stop_running, None);
        assert!(!history.contains(&job));
        history.set_job_status(&job, &sled, started(job), None, None);
        history.transition_job_status(&job, &sled, None, stop_running, None);
        assert!(matches!(
            history.get_job_status(&job).unwrap().get(&sled),
            Some(JobStatus::Skipped { .. })
        ));
        history.transition_job_status(&job, &sled, None, stop_running, None);
        assert!(matches!(
            history.get_job_status(&job).unwrap().get(&sled),
            Some(JobStatus::Skipped { .. })
        ));
        assert!(history.running_jobs().is_empty());
    }

    #[tokio::test]
    async fn request_may_follow_status() {
        let mut history = JobHistory::default();
        let job = JobId::random();
        history.set_job_status(&job, &baseboard(1), started(job), None, None);
        assert!(history.get_job_request(&job).is_none());
        let session = SessionId::random();
        let authz = writer(&mut history, session);
        history.set_job_request(&authz, &request(job, session).await, None);
        assert!(history.get_job_request(&job).is_some());
    }

    #[tokio::test]
    async fn request_alone_is_not_history() {
        let mut history = JobHistory::default();
        let job = JobId::random();
        let session = SessionId::random();
        let authz = writer(&mut history, session);
        history.set_job_request(&authz, &request(job, session).await, None);
        assert!(!history.contains(&job));
        assert_eq!(history.iter().count(), 0);
    }

    #[tokio::test]
    async fn request_supersedes_skip() {
        let mut history = JobHistory::default();
        let session = SessionId::random();
        let job = JobId::random();
        let authz = writer(&mut history, session);
        history.set_job_status(&job, &baseboard(1), skipped(job), None, None);
        history.set_skipped(&authz, &job);
        assert_eq!(history.job_session(&job), Some(session));
        history.set_job_request(&authz, &request(job, session).await, None);
        let other = writer(&mut history, SessionId::random());
        history.set_skipped(&other, &job);
        assert!(history.get_job_request(&job).is_some());
        assert_eq!(history.job_session(&job), Some(session));
        assert!(history.contains(&job));
    }

    #[tokio::test]
    async fn eviction_spares_new_request() {
        let mut history = JobHistory::default();
        let sled = baseboard(1);
        for _ in 0..MAX_HISTORY {
            let job = JobId::random();
            history.set_job_status(&job, &sled, error(job), None, None);
        }
        let job = JobId::random();
        let session = SessionId::random();
        let authz = writer(&mut history, session);
        history.set_job_request(&authz, &request(job, session).await, None);
        assert!(history.get_job_request(&job).is_some());
    }

    #[tokio::test]
    async fn eviction_spares_jobs_awaiting_status() {
        let mut history = JobHistory::default();
        let sled = baseboard(1);
        let fill = |history: &mut JobHistory| {
            for _ in 0..=MAX_HISTORY {
                let job = JobId::random();
                history.set_job_status(&job, &sled, error(job), None, None);
            }
        };

        let session = SessionId::random();
        let job = JobId::random();
        let authz = writer(&mut history, session);
        history.set_job_request(&authz, &request(job, session).await, None);
        fill(&mut history);
        assert!(history.get_job_request(&job).is_some());

        history.start_session(SessionId::random(), &KeyId::random());
        fill(&mut history);
        assert!(history.get_job_request(&job).is_none());
    }

    #[tokio::test]
    async fn job_access_follows_session() {
        let mut history = JobHistory::default();
        let session = SessionId::random();
        let owner = KeyId::random();
        let grantee = KeyId::random();
        let stranger = KeyId::random();
        let job = JobId::random();
        history.start_session(session, &owner);
        let authz = Authz::write(&history, &owner, session).unwrap();
        history.set_job_request(&authz, &request(job, session).await, None);
        assert!(Authz::owner(&history, &stranger, session).is_err());
        let authz = Authz::owner(&history, &owner, session).unwrap();
        history.allow(&authz, &grantee, Access::ReadOnly);
        assert_eq!(history.job_access(&job, &owner), Some(Access::ReadWrite));
        assert_eq!(history.job_access(&job, &grantee), Some(Access::ReadOnly));
        assert_eq!(history.job_access(&job, &stranger), None);
        assert!(Authz::owner(&history, &grantee, session).is_err());
        history.deny(&authz, &grantee);
        assert_eq!(history.job_access(&job, &grantee), None);
    }

    #[test]
    fn skipped_job_follows_session() {
        let mut history = JobHistory::default();
        let session = SessionId::random();
        let owner = KeyId::random();
        let job = JobId::random();
        history.start_session(session, &owner);
        let authz = Authz::write(&history, &owner, session).unwrap();
        history.set_skipped(&authz, &job);
        assert_eq!(history.job_access(&job, &owner), Some(Access::ReadWrite));
    }

    #[test]
    fn restarted_session_keeps_owner() {
        let mut history = JobHistory::default();
        let session = SessionId::random();
        let owner = KeyId::random();
        history.start_session(session, &owner);
        history.start_session(session, &KeyId::random());
        assert_eq!(
            history.session_access(&session).unwrap().access(&owner),
            Some(Access::ReadWrite)
        );
    }

    #[test]
    fn eviction_drops_sessions_without_jobs() {
        let mut history = JobHistory::default();
        let sled = baseboard(1);
        let old_session = SessionId::random();
        let old_job = JobId::random();
        let authz = writer(&mut history, old_session);
        history.set_skipped(&authz, &old_job);
        history.set_job_status(&old_job, &sled, error(old_job), None, None);
        let latest_session = SessionId::random();
        history.start_session(latest_session, &KeyId::random());
        for _ in 0..=MAX_HISTORY {
            let job = JobId::random();
            history.set_job_status(&job, &sled, started(job), None, None);
        }
        assert!(!history.contains(&old_job));
        assert!(history.session_access(&old_session).is_none());
        assert!(history.session_access(&latest_session).is_some());
    }

    #[test]
    fn eviction_spares_running_jobs() {
        let mut history = JobHistory::default();
        let sled = baseboard(1);
        let runner = JobId::random();
        history.set_job_status(&runner, &sled, started(runner), None, None);
        for _ in 0..=MAX_HISTORY {
            let job = JobId::random();
            history.set_job_status(&job, &sled, error(job), None, None);
        }
        assert!(history.contains(&runner));
        assert!(history.jobs.len() <= MAX_HISTORY);
        assert!(history.running_jobs().contains_key(&(runner, sled)));
    }
}
