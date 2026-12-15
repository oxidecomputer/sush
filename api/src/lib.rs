// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Oxide Support Shell API

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use dropshot::{
    Body, ClientErrorStatusCode, ClientSpecifiesVersionInHeader, Header, HttpError, HttpResponseOk,
    HttpResponseUpdatedNoContent, Path as PathParams, Query as QueryParams, RequestContext,
    TypedBody, VersionPolicy, WebsocketEndpointResult, WebsocketUpgrade, api_description,
};
use dropshot_api_manager_types::api_versions;
use http_range_header::{SyntacticallyCorrectRange as Range, parse_range_header};
use hyper::Response;
use hyper::header::HeaderName;
use schemars::JsonSchema;
use serde::de::{Deserializer, Error as DeserializeError, IntoDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use sled_hardware_types::{BaseboardId, BaseboardIdParseError};
use strum::{Display, EnumString};

use sush_common::authn::Identity;
use sush_common::jobs::{
    Access, JobId, JobLimits, JobOutputStream, JobRecord, JobStatus, JsonJobStatusMap, Session,
    SessionClientNonce, SessionId, SessionSeq, SessionServerNonce, SessionSignerNonce, SessionView,
    SignedJob, job_status_to_json_map,
};
use sush_common::keys::KeyId;
use sush_common::ssh_keys::SshPublicKey;
use sush_common::targets::SledVersion;
use sush_common::version::VersionInfo;

pub mod v1;

api_versions!([
    // WHEN CHANGING THE API (part 1 of 2):
    //
    // +- Pick a new semver and define it in the list below.  The list MUST
    // |  remain sorted, which generally means that your version should go at
    // |  the very top.
    // |
    // |  Duplicate this line, uncomment the *second* copy, update that copy for
    // |  your new API version, and leave the first copy commented out as an
    // |  example for the next person.
    // v
    // (next_int, IDENT),
    (4, SESSION_SETUP),
    (3, SESSION_ACCESS),
    (2, JOB_RECORDS),
    (1, INITIAL),
]);

// WHEN CHANGING THE API (part 2 of 2):
//
// The call to `api_versions!` above defines constants of type
// `semver::Version` that you can use in your Dropshot API definition to specify
// the version when a particular endpoint was added or removed.  For example, if
// you used:
//
//     (2, ADD_FOOBAR)
//
// Then you could use `VERSION_ADD_FOOBAR` as the version in which endpoints
// were added or removed.

pub const VERSION_HEADER: HeaderName = HeaderName::from_static("api-version");

pub fn version_policy() -> VersionPolicy {
    VersionPolicy::Dynamic(Box::new(version_header_policy()))
}

/// Accept the API versions in the `api-version` header that the
/// servers support. Proxies use this to check the requests they answer.
pub fn version_header_policy() -> ClientSpecifiesVersionInHeader {
    ClientSpecifiesVersionInHeader::new(VERSION_HEADER, latest_version())
        .min_version(oldest_version())
}

/// Oxide Support Shell API
#[api_description]
pub trait SushApi {
    type Context;

    // Certificate management.

    /// Get the certificate chain that validates a key.
    ///
    /// Certificates are in root-to-leaf order, PEM encoded and newline separated.
    #[endpoint { method = GET, path = "/certs/{key_id}" }]
    async fn cert_chain(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<KeyIdParam>,
    ) -> Result<HttpResponseOk<String>, HttpError>;

    // Identity management.

    /// Prove and register identity.
    #[endpoint { method = POST, path = "/iam" }]
    async fn iam(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        query: QueryParams<RoutingParam>,
        body: TypedBody<Option<SshPublicKey>>,
    ) -> Result<HttpResponseOk<Identity>, HttpError>;

    /// Return the caller's identity.
    #[endpoint { method = GET, path = "/iam" }]
    async fn identities(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
    ) -> Result<HttpResponseOk<Vec<Identity>>, HttpError>;

    // Session management.

    /// Get the current session from this server's point of view.
    ///
    /// Full information about a session (who started it, its last
    /// job, etc) is available only to the identity that started it
    /// and identities to whom they have granted access.
    #[endpoint {
        method = GET,
        path = "/session",
        versions = VERSION_SESSION_ACCESS..,
    }]
    async fn session(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
    ) -> Result<HttpResponseOk<SessionView>, HttpError>;

    /// Get the current session from this server's point of view.
    #[endpoint {
        operation_id = "session",
        method = GET,
        path = "/sessions",
        versions = ..VERSION_SESSION_ACCESS,
    }]
    async fn session_v1(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
    ) -> Result<HttpResponseOk<Session>, HttpError> {
        let HttpResponseOk(view) = Self::session(ctx, headers).await?;
        Ok(HttpResponseOk(match view {
            SessionView::Visible(session) => *session,
            SessionView::Hidden(session_id) => Session::new(session_id),
        }))
    }

    /// Check that this server would accept a job in a session for a target.
    ///
    /// Succeeds if the authenticated identity has read-write access to the
    /// current session, or can supply a valid session ID derivation for a
    /// session that would supersede it. The target must also resolve to at
    /// least one sled this server can reach.
    #[endpoint {
        method = GET,
        path = "/sessions/{session_id}/preflight/{target}",
        versions = VERSION_SESSION_SETUP..,
    }]
    async fn job_preflight(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionTargetParams>,
        query: QueryParams<SessionDetailsQuery>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Check that this server would accept a job in a session for a target.
    ///
    /// Succeeds if the session is active or its start is pending, and
    /// the target resolves to at least one sled this server can reach.
    #[endpoint {
        operation_id = "job_preflight",
        method = GET,
        path = "/sessions/{session_id}/preflight/{target}",
        versions = ..VERSION_SESSION_SETUP,
    }]
    async fn job_preflight_v1(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionTargetParams>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Get this server's nonce for the session ceremony.
    ///
    /// The client mixes its own nonce with this one to form the sush
    /// nonce it submits to the signer. Each identity gets its own
    /// nonce, which stays the same until the next session starts.
    #[endpoint { method = GET, path = "/server-nonce" }]
    async fn server_nonce(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
    ) -> Result<HttpResponseOk<SessionServerNonce>, HttpError>;

    /// Start a new support session.
    ///
    /// A session start is not signed, so the rack acts on it only
    /// when it verifies a signed job for the session. The new
    /// session then supersedes the active one: the rack skips the
    /// old session's queued jobs but does not stop its running jobs.
    #[endpoint {
        method = POST,
        path = "/sessions/{session_id}/start",
        versions = ..VERSION_SESSION_SETUP,
    }]
    async fn session_start(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionIdParam>,
        body: TypedBody<v1::SessionStartBody>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// End a support session.
    #[endpoint { method = POST, path = "/sessions/{session_id}/stop" }]
    async fn session_stop(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionIdParam>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Burn a job ID in the current session.
    #[endpoint { method = POST, path = "/sessions/{session_id}/skip/{job_id}" }]
    async fn session_skip_job(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionAndJobIds>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Grant an identity access to a session.
    ///
    /// Only the identity that started the session may grant access.
    #[endpoint {
        method = POST,
        path = "/sessions/{session_id}/allow/{key_id}",
        versions = VERSION_SESSION_ACCESS..,
    }]
    async fn session_allow(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionAndKeyIds>,
        query: QueryParams<AccessParam>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Grant an identity access to a session.
    ///
    /// Only the identity that started the session may grant access.
    #[endpoint {
        operation_id = "session_allow_attach",
        method = POST,
        path = "/sessions/{session_id}/allow/{key_id}",
        versions = ..VERSION_SESSION_ACCESS,
    }]
    async fn session_allow_attach(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionAndKeyIds>,
        query: QueryParams<AccessParam>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::session_allow(ctx, headers, params, query).await
    }

    /// Withdraw access to a session.
    ///
    /// Only the identity that started the session may withdraw access.
    /// Already attached connections are not affected.
    #[endpoint {
        method = POST,
        path = "/sessions/{session_id}/deny/{key_id}",
        versions = VERSION_SESSION_ACCESS..,
    }]
    async fn session_deny(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionAndKeyIds>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Withdraw access to a session.
    ///
    /// Only the identity that started the session may withdraw access.
    /// Already attached connections are not affected.
    #[endpoint {
        operation_id = "session_deny_attach",
        method = POST,
        path = "/sessions/{session_id}/deny/{key_id}",
        versions = ..VERSION_SESSION_ACCESS,
    }]
    async fn session_deny_attach(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionAndKeyIds>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        Self::session_deny(ctx, headers, params).await
    }

    // Job management.

    /// Start an authorized job.
    ///
    /// If session details are provided, also start a new session.
    #[endpoint {
        method = POST,
        path = "/jobs/{job_id}/start/{target}",
        versions = VERSION_SESSION_SETUP..,
    }]
    async fn job_start(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<JobTargetParams>,
        query: QueryParams<JobStartParams>,
        body: TypedBody<JobStartBody>,
    ) -> Result<HttpResponseOk<JobStarted>, HttpError>;

    /// Start an authorized job.
    #[endpoint {
        operation_id = "job_start",
        method = POST,
        path = "/jobs/{job_id}/start/{target}",
        versions = ..VERSION_SESSION_SETUP,
    }]
    async fn job_start_v1(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<JobTargetParams>,
        query: QueryParams<v1::JobStartParams>,
        body: TypedBody<SignedJob>,
    ) -> Result<HttpResponseOk<JobStarted>, HttpError>;

    /// Stop a (running) job.
    #[endpoint { method = POST, path = "/jobs/{job_id}/stop" }]
    async fn job_stop(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<JobIdParam>,
        query: QueryParams<JobStopParams>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError>;

    /// Get the status of a job across the rack.
    #[endpoint {
        method = GET,
        path = "/jobs/{job_id}/status",
        versions = VERSION_JOB_RECORDS..,
    }]
    async fn job_status(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<JobIdParam>,
        query: QueryParams<RoutingParam>,
    ) -> Result<HttpResponseOk<JobRecord>, HttpError>;

    /// Get the status of a job across the rack.
    #[endpoint {
        operation_id = "job_status",
        method = GET,
        path = "/jobs/{job_id}/status",
        versions = ..VERSION_JOB_RECORDS,
    }]
    async fn job_status_v1(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<JobIdParam>,
        query: QueryParams<RoutingParam>,
    ) -> Result<HttpResponseOk<JsonJobStatusMap>, HttpError> {
        let HttpResponseOk(record) = Self::job_status(ctx, headers, params, query).await?;
        Ok(HttpResponseOk(job_status_to_json_map(record.status)))
    }

    /// Get (a subset of) the standard output or standard error of a job.
    #[endpoint { method = GET, path = "/jobs/{job_id}/output/{target}/{stream}" }]
    async fn job_output(
        ctx: RequestContext<Self::Context>,
        headers: Header<AuthorizedRangeRequest>,
        params: PathParams<JobOutputParams>,
        query: QueryParams<RoutingParam>,
    ) -> Result<Response<Body>, HttpError>;

    /// Attach to an interactive job.
    // This should use `channel { protocol = WEBSOCKETS, .. }`, but that
    // does not currently let us return (unauthorized) errors before the
    // connection upgrade.
    #[endpoint { method = GET, path = "/jobs/{job_id}/attach/{target}" }]
    async fn job_attach(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<JobTargetParams>,
        query: QueryParams<RoutingParam>,
        upgrade: WebsocketUpgrade,
    ) -> WebsocketEndpointResult;

    /// List known jobs sorted by start time, most recent first.
    ///
    /// Offsets may shift under concurrent eviction, so pagination
    /// is currently best-effort.
    #[endpoint {
        method = GET,
        path = "/jobs",
        versions = VERSION_JOB_RECORDS..,
    }]
    async fn job_history(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        query: QueryParams<JobHistoryParams>,
    ) -> Result<HttpResponseOk<Vec<JobRecord>>, HttpError>;

    /// List known jobs sorted by start time, most recent first.
    ///
    /// Offsets may shift under concurrent eviction, so pagination
    /// is currently best-effort.
    #[endpoint {
        operation_id = "job_history",
        method = GET,
        path = "/jobs",
        versions = ..VERSION_JOB_RECORDS,
    }]
    async fn job_history_v1(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        query: QueryParams<JobHistoryParams>,
    ) -> Result<HttpResponseOk<Vec<JsonJobStatusMap>>, HttpError> {
        let HttpResponseOk(records) = Self::job_history(ctx, headers, query).await?;
        Ok(HttpResponseOk(
            records
                .into_iter()
                .map(|record| job_status_to_json_map(record.status))
                .collect(),
        ))
    }

    /// Get the baseboard ID of the sled handling this request.
    ///
    /// A client may resolve a target (e.g., a cubby number) to
    /// a baseboard ID by passing it as the `via` parameter when
    /// this request is routed through a proxy. The proxy will
    /// forward the request using its own cubby map.
    ///
    /// Unauthenticated because the proxy probes servers using
    /// this endpoint, and lacks an identity to authenticate with.
    #[endpoint { method = GET, path = "/target" }]
    async fn target(
        ctx: RequestContext<Self::Context>,
        query: QueryParams<RoutingParam>,
    ) -> Result<HttpResponseOk<BaseboardId>, HttpError>;

    /// Get the cubby, baseboard, and build of every known sled.
    ///
    /// Unauthenticated, like `/target`.
    #[endpoint { method = GET, path = "/versions" }]
    async fn versions(
        ctx: RequestContext<Self::Context>,
        query: QueryParams<RoutingParam>,
    ) -> Result<HttpResponseOk<Vec<SledVersion>>, HttpError>;

    /// Get the version and git commit of the server's build.
    ///
    /// Unauthenticated, like `/target`.
    #[endpoint { method = GET, path = "/version" }]
    async fn version(
        ctx: RequestContext<Self::Context>,
        query: QueryParams<RoutingParam>,
    ) -> Result<HttpResponseOk<VersionInfo>, HttpError>;
}

/// A routing hint for a fronting proxy. Sleds ignore it.
#[derive(Deserialize, JsonSchema)]
pub struct RoutingParam {
    /// Where a proxy should route this request.
    pub via: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct KeyIdParam {
    pub key_id: KeyId,
}

#[derive(Deserialize, JsonSchema)]
pub struct SessionIdParam {
    pub session_id: SessionId,
}

#[derive(Deserialize, JsonSchema)]
pub struct SessionTargetParams {
    pub session_id: SessionId,
    pub target: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct SessionAndJobIds {
    pub session_id: SessionId,
    pub job_id: JobId,
}

#[derive(Deserialize, JsonSchema)]
pub struct SessionAndKeyIds {
    pub session_id: SessionId,
    pub key_id: KeyId,
}

#[derive(Deserialize, JsonSchema)]
pub struct AccessParam {
    /// How much access to grant. Read-only if omitted.
    #[serde(default)]
    pub access: Access,
}

#[derive(Deserialize, JsonSchema)]
pub struct JobIdParam {
    pub job_id: JobId,
}

#[derive(Deserialize, JsonSchema)]
pub struct JobTargetParams {
    /// Which job to act on.
    pub job_id: JobId,

    /// Used by proxies for routing.
    pub target: String,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub struct SessionDetails {
    pub baseboard: BaseboardId,
    pub client_nonce: SessionClientNonce,
    pub signer_nonce: SessionSignerNonce,
    pub seq: SessionSeq,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct SessionDetailsQuery {
    pub baseboard: Option<String>,
    pub client_nonce: Option<SessionClientNonce>,
    pub signer_nonce: Option<SessionSignerNonce>,
    pub seq: Option<SessionSeq>,
    pub via: Option<String>,
}

impl SessionDetailsQuery {
    pub fn into_details(self) -> Result<Option<SessionDetails>, BaseboardIdParseError> {
        let Self {
            baseboard: Some(baseboard),
            client_nonce: Some(client_nonce),
            signer_nonce: Some(signer_nonce),
            seq: Some(seq),
            via: _, // only used by the proxy for routing
        } = self
        else {
            return Ok(None);
        };
        Ok(Some(SessionDetails {
            baseboard: baseboard.parse()?,
            client_nonce,
            signer_nonce,
            seq,
        }))
    }
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
pub struct JobStartBody {
    pub job: SignedJob,
    pub session: Option<SessionDetails>,
}

/// Acknowledgement that a job was accepted.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub struct JobStarted {
    /// Which sleds the job will run on.
    pub sleds: BTreeSet<BaseboardId>,
}

/// Job parameters _not_ specified in the signed job request.
#[derive(Clone, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default)]
pub struct JobStartParams {
    #[serde(flatten, deserialize_with = "deserialize_job_limits")]
    pub limits: JobLimits,

    /// Terminal type for interactive jobs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,

    /// Terminal window height for interactive jobs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<u16>,

    /// Terminal window width for interactive jobs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cols: Option<u16>,

    /// Wait for the job to start or stop.
    #[serde(skip_serializing_if = "JobWait::is_none")]
    pub wait: JobWait,

    /// Where a proxy should route the job request.
    #[serde(skip_serializing)]
    pub via: Option<String>,
}

/// Codes for the errors a client may act on. `Display` gives the
/// `error_code` string of the response body.
#[derive(Clone, Copy, Debug, Display, EnumString, Eq, PartialEq)]
pub enum ErrorCode {
    NoSession,
    SessionNotCurrent,
}

/// Whether and until what state is reached to wait for a job start/stop request.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum JobWait {
    #[default]
    None,
    Start,
    Stop,
}

impl JobWait {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Start => "start",
            Self::Stop => "stop",
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    pub fn is_some(&self) -> bool {
        !self.is_none()
    }

    pub fn matches_status(&self, status: &JobStatus) -> bool {
        use JobStatus::*;
        match self {
            Self::None => true,
            Self::Start => !matches!(status, Queued { .. }),
            Self::Stop => status.is_terminal(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, JsonSchema, Serialize)]
#[serde(default)]
pub struct JobStopParams {
    /// Wait for the job process to end.
    pub wait: JobWait,
    /// Where a proxy should route this request. Sleds ignore it.
    pub via: Option<String>,
}

/// Simple pagination for history list.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(default)]
pub struct JobHistoryParams {
    /// Maximum number of jobs to list; 0 means a server-determined maximum.
    pub limit: u32,
    pub offset: u32,
}

/// This deserialization method is a work-around for a bug in Serde; see
/// [sush#3](https://github.com/oxidecomputer/sush/pull/3#discussion_r2613036692) and
/// [serde#1183](https://github.com/serde-rs/serde/issues/1183#issuecomment-668315831).
/// Luckily limits are homogeneous, so it's pretty simple.
pub(crate) fn deserialize_job_limits<'de, D>(de: D) -> Result<JobLimits, D::Error>
where
    D: Deserializer<'de>,
{
    struct LimitsVisitor;

    impl<'de> Visitor<'de> for LimitsVisitor {
        type Value = JobLimits;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a homogeneous map of process limits")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            /// Limits arrive as strings in query parameters and as
            /// integers on binary wires.
            #[derive(Deserialize)]
            #[serde(untagged)]
            enum Limit {
                Number(u64),
                String(String),
            }

            let mut limits = BTreeMap::<String, u64>::new();
            while let Some((key, value)) = map.next_entry::<String, Limit>()? {
                let value = match value {
                    Limit::Number(value) => value,
                    Limit::String(value) => value.parse().map_err(DeserializeError::custom)?,
                };
                limits.insert(key, value);
            }
            <JobLimits as Deserialize>::deserialize(limits.into_deserializer())
        }
    }

    de.deserialize_map(LimitsVisitor)
}

#[derive(Deserialize, JsonSchema)]
pub struct JobOutputParams {
    pub job_id: JobId,
    pub target: String,
    pub stream: JobOutputStream,
}

/// Authorized `Range` request headers.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuthorizedRangeRequest {
    /// Authorization to access the range.
    ///
    /// See: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Authorization>
    pub authorization: Option<String>,

    /// A request to access a portion of the resource, such as `bytes=0-499`
    ///
    /// See: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Range>
    range: Option<String>,
}

impl AuthorizedRangeRequest {
    /// Extract a single range from the `Range` request header.
    /// This is just to avoid the complexity of encoding multiple
    /// ranges as output, not an inherent limitation.
    pub fn range(&self) -> Result<Option<Range>, HttpError> {
        let Some(header) = self.range.as_ref() else {
            return Ok(None);
        };
        let mut parsed = parse_range_header(header).map_err(|e| {
            HttpError::for_client_error(
                None,
                ClientErrorStatusCode::RANGE_NOT_SATISFIABLE,
                e.to_string(),
            )
        })?;
        let range = if parsed.ranges.len() == 1 {
            parsed.ranges.pop().unwrap()
        } else {
            return Err(HttpError::for_client_error(
                None,
                ClientErrorStatusCode::RANGE_NOT_SATISFIABLE,
                String::from("one range at a time, please"),
            ));
        };
        Ok(Some(range))
    }
}

/// HTTP "Authorization" header.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct Authorization {
    /// Authorization to access some resource, such as a signature.
    ///
    /// See: <https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Authorization>
    pub authorization: Option<String>,
}
