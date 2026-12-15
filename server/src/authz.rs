// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Authorization checks for the manager and the state machine.
//!
//! Each check returns an [`Authz`] token that includes the identity
//! it checked and the session or job it checked against. We support
//! three access levels: read, write, and owner. Each implies access
//! to itself and the levels below it.

use std::marker::PhantomData;

use sush_common::jobs::{Access, JobId, SessionId};
use sush_common::keys::KeyId;

use crate::error::JobError;
use crate::history::JobHistory;
use crate::manager::SessionJob;
use crate::state::State;

/// Proof that `actor` passed an access check at level `A` for `target`,
/// a session or job ID.
#[derive(Debug)]
#[must_use]
pub struct Authz<A, T> {
    actor: KeyId,
    target: T,
    level: PhantomData<A>,
}

impl<A, T> Authz<A, T> {
    fn new(actor: &KeyId, target: T) -> Self {
        Self {
            actor: actor.clone(),
            target,
            level: PhantomData,
        }
    }

    pub fn actor(&self) -> &KeyId {
        &self.actor
    }

    pub fn target(&self) -> &T {
        &self.target
    }
}

/// Read-only access to a job.
#[derive(Debug)]
pub enum Read {}

/// Read-write access to a session or job.
#[derive(Debug)]
pub enum Write {}

/// The owner of a session is the identity that started it.
/// They always have full read-write access, and only they can
/// grant & revoke access to others.
#[derive(Debug)]
pub enum Owner {}

impl Authz<Owner, SessionId> {
    pub fn owner(
        history: &JobHistory,
        authn: &KeyId,
        session_id: SessionId,
    ) -> Result<Self, JobError> {
        match history.session_access(&session_id) {
            None => Err(JobError::SessionNotFound(session_id)),
            Some(access) if access.owner() == authn => Ok(Self::new(authn, session_id)),
            Some(_) => Err(JobError::NotSessionOwner),
        }
    }
}

/// `A: AtLeast<L>` if access level `A` includes level `L`.
pub trait AtLeast<L> {}

impl AtLeast<Read> for Read {}

impl AtLeast<Read> for Write {}
impl AtLeast<Write> for Write {}

impl AtLeast<Read> for Owner {}
impl AtLeast<Write> for Owner {}
impl AtLeast<Owner> for Owner {}

impl Authz<Write, SessionId> {
    /// Check that an identity has full read-write access to a session.
    pub fn write(
        history: &JobHistory,
        authn: &KeyId,
        session_id: SessionId,
    ) -> Result<Self, JobError> {
        let access = history
            .session_access(&session_id)
            .and_then(|access| access.access(authn));
        match access {
            Some(Access::ReadWrite) => Ok(Self::new(authn, session_id)),
            None | Some(Access::ReadOnly) => Err(JobError::NoWriteAccess),
        }
    }

    /// Check that an identity may submit a job in its session.
    pub fn submit(
        history: &JobHistory,
        authn: &KeyId,
        session: &SessionJob,
    ) -> Result<Self, JobError> {
        match session {
            // The submitter of the first job will own the new session.
            SessionJob::First(preimage)
                if history.session_access(&session.session_id()).is_none() =>
            {
                Ok(Self::new(authn, preimage.session_id()))
            }
            _ => Self::write(history, authn, session.session_id()),
        }
    }
}

impl Authz<Write, JobId> {
    /// Check that an identity has read-write access to a job.
    pub fn write_job(state: &State, authn: &KeyId, job_id: &JobId) -> Result<Self, JobError> {
        let not_found = || JobError::JobNotFound(job_id.to_owned());
        if !state.is_job_known(job_id) {
            return Err(not_found());
        }

        let history = state.history();
        let session_id = history.job_session(job_id).ok_or_else(not_found)?;
        let _session = Authz::write(history, authn, session_id)?;
        Ok(Self::new(authn, *job_id))
    }
}

impl Authz<Read, JobId> {
    /// Check that an identity has at least read-only access to a job,
    /// and return the access that it has.
    pub fn read(
        history: &JobHistory,
        authn: &KeyId,
        job_id: &JobId,
    ) -> Result<(Self, Access), JobError> {
        let access = history
            .job_access(job_id, authn)
            .ok_or_else(|| JobError::JobNotFound(job_id.to_owned()))?;
        Ok((Self::new(authn, *job_id), access))
    }
}
