// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! API server for the Oxide Support Shell.

use std::sync::Arc;

use dropshot::{
    Body, CONTENT_TYPE_OCTET_STREAM, ClientErrorStatusCode, Header, HttpError, HttpResponseOk,
    HttpResponseUpdatedNoContent, Path as PathParams, Query as QueryParams, RequestContext,
    TypedBody, WebsocketEndpointResult, WebsocketUpgrade,
};
use futures::TryStreamExt as _;
use http::StatusCode;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http_body_util::StreamBody;
use hyper::Response;
use hyper::body::Frame;
use sled_hardware_types::BaseboardId;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use sush_api::{
    AccessParam, Authorization, AuthorizedRangeRequest, JobHistoryParams, JobIdParam,
    JobOutputParams, JobStartBody, JobStartQuery, JobStarted, JobStopParams, JobTargetParams,
    JobWait, KeyIdParam, RoutingParam, SessionAndJobIds, SessionAndKeyIds, SessionDetails,
    SessionDetailsQuery, SessionIdParam, SessionTargetParams, SushApi, v1,
};
use sush_common::authn::{Authn, Identity};
use sush_common::jobs::{JobRecord, SessionServerNonce, SessionView, SignedJob};
use sush_common::keys::{KeyId, pem_cert_chain};
use sush_common::ssh_keys::SshPublicKey;
use sush_common::targets::{SledVersion, Target};
use sush_common::version::VersionInfo;

use crate::error::JobError;
use crate::manager::JobManager;
use crate::messages::latest::JobStartParams;

/// Cap on WebSocket messages.
const MAX_WS_MESSAGE_SIZE: usize = 0x10_0000;

pub struct ApiServer;

/// The key ID claimed by a request in its `Authorization` header.
/// Only the proxy verifies these claims.
fn requester(authorization: Option<String>) -> Result<KeyId, JobError> {
    authorization
        .and_then(|authorization| authorization.parse::<Authn>().ok())
        .map(|authn| authn.key_id().clone())
        .ok_or(JobError::NoRequester)
}

fn preflight(
    mgr: &JobManager,
    headers: Header<Authorization>,
    params: PathParams<SessionTargetParams>,
    details: Option<SessionDetails>,
) -> Result<HttpResponseUpdatedNoContent, HttpError> {
    let Authorization { authorization } = headers.into_inner();
    let authn = requester(authorization)?;
    let SessionTargetParams { session_id, target } = params.into_inner();
    let target = target.parse::<Target>().map_err(|error| {
        HttpError::for_client_error(None, ClientErrorStatusCode::BAD_REQUEST, error.to_string())
    })?;
    mgr.job_preflight(&authn, session_id, &target, details.as_ref())?;
    Ok(HttpResponseUpdatedNoContent())
}

/// Check that the job ID in the path of a start request matches its
/// signed job. Only API versions before `JOB_START_PATH` have one.
fn check_path_job_id(path: PathParams<JobTargetParams>, job: &SignedJob) -> Result<(), HttpError> {
    let JobTargetParams { job_id, target: _ } = path.into_inner();
    if *job.job_id() == job_id {
        Ok(())
    } else {
        Err(HttpError::for_client_error(
            None,
            ClientErrorStatusCode::BAD_REQUEST,
            String::from("Path parameter job ID does not match body"),
        ))
    }
}

async fn start(
    mgr: &JobManager,
    headers: Header<Authorization>,
    params: JobStartParams,
    wait: JobWait,
    job: SignedJob,
    details: Option<SessionDetails>,
) -> Result<HttpResponseOk<JobStarted>, HttpError> {
    let Authorization { authorization } = headers.into_inner();
    let authn = requester(authorization)?;
    let sleds = mgr
        .job_start(&authn, job, params, wait, details.as_ref())
        .await?;
    Ok(HttpResponseOk(JobStarted { sleds }))
}

impl From<JobStartQuery> for JobStartParams {
    fn from(query: JobStartQuery) -> Self {
        let JobStartQuery {
            limits,
            term,
            rows,
            cols,
            wait: _,
            via: _, // only used by the proxy for routing
        } = query;
        Self {
            limits,
            term,
            rows,
            cols,
        }
    }
}

impl From<v1::JobStartParams> for JobStartParams {
    fn from(params: v1::JobStartParams) -> Self {
        let v1::JobStartParams {
            limits,
            term,
            rows,
            cols,
            wait: _,
        } = params;
        Self {
            limits,
            term,
            rows,
            cols,
        }
    }
}

impl SushApi for ApiServer {
    type Context = Arc<JobManager>;

    // Certificate management.

    async fn cert_chain(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<KeyIdParam>,
    ) -> Result<HttpResponseOk<String>, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        let KeyIdParam { key_id } = params.into_inner();
        let certs = mgr.cert_chain(&authn, &key_id)?;
        let chain = pem_cert_chain(certs).map_err(JobError::Key)?;
        Ok(HttpResponseOk(chain))
    }

    // Identity management.

    async fn iam(
        _ctx: RequestContext<Self::Context>,
        _headers: Header<Authorization>,
        _query: QueryParams<RoutingParam>,
        _body: TypedBody<Option<SshPublicKey>>,
    ) -> Result<HttpResponseOk<Identity>, HttpError> {
        Err(JobError::ProxyOnly.into())
    }

    async fn identities(
        _ctx: RequestContext<Self::Context>,
        _headers: Header<Authorization>,
    ) -> Result<HttpResponseOk<Vec<Identity>>, HttpError> {
        Err(JobError::ProxyOnly.into())
    }

    // Session management.

    async fn session(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
    ) -> Result<HttpResponseOk<SessionView>, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        if let Some(view) = mgr.session_view(&authn) {
            Ok(HttpResponseOk(view))
        } else {
            Err(JobError::NoSession.into())
        }
    }

    async fn job_preflight(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionTargetParams>,
        query: QueryParams<SessionDetailsQuery>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let details = query.into_inner().into_details().map_err(|error| {
            HttpError::for_client_error(None, ClientErrorStatusCode::BAD_REQUEST, error.to_string())
        })?;
        preflight(ctx.context(), headers, params, details)
    }

    async fn job_preflight_v1(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionTargetParams>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        preflight(ctx.context(), headers, params, None)
    }

    async fn server_nonce(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
    ) -> Result<HttpResponseOk<SessionServerNonce>, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        Ok(HttpResponseOk(mgr.server_nonce(&authn)))
    }

    async fn session_start(
        _ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        _params: PathParams<SessionIdParam>,
        _body: TypedBody<v1::SessionStartBody>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let Authorization { authorization } = headers.into_inner();
        requester(authorization)?;
        Err(JobError::ClientTooOld.into())
    }

    async fn session_stop(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionIdParam>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        let SessionIdParam { session_id } = params.into_inner();
        mgr.session_stop(&authn, session_id).await?;
        Ok(HttpResponseUpdatedNoContent())
    }

    async fn session_skip_job(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionAndJobIds>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        let SessionAndJobIds { session_id, job_id } = params.into_inner();
        mgr.session_skip_job(&authn, session_id, job_id).await?;
        Ok(HttpResponseUpdatedNoContent())
    }

    async fn session_allow(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionAndKeyIds>,
        query: QueryParams<AccessParam>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        let SessionAndKeyIds { session_id, key_id } = params.into_inner();
        let AccessParam { access } = query.into_inner();
        mgr.session_allow(&authn, session_id, key_id, access)
            .await?;
        Ok(HttpResponseUpdatedNoContent())
    }

    async fn session_deny(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<SessionAndKeyIds>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        let SessionAndKeyIds { session_id, key_id } = params.into_inner();
        mgr.session_deny(&authn, session_id, key_id).await?;
        Ok(HttpResponseUpdatedNoContent())
    }

    // Job management.

    async fn job_start(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        query: QueryParams<JobStartQuery>,
        body: TypedBody<JobStartBody>,
    ) -> Result<HttpResponseOk<JobStarted>, HttpError> {
        let query = query.into_inner();
        let wait = query.wait;
        let JobStartBody { job, session } = body.into_inner();
        start(ctx.context(), headers, query.into(), wait, job, session).await
    }

    async fn job_start_v4(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        path: PathParams<JobTargetParams>,
        query: QueryParams<JobStartQuery>,
        body: TypedBody<JobStartBody>,
    ) -> Result<HttpResponseOk<JobStarted>, HttpError> {
        let query = query.into_inner();
        let wait = query.wait;
        let JobStartBody { job, session } = body.into_inner();
        check_path_job_id(path, &job)?;
        start(ctx.context(), headers, query.into(), wait, job, session).await
    }

    async fn job_start_v1(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        path: PathParams<JobTargetParams>,
        query: QueryParams<v1::JobStartParams>,
        body: TypedBody<SignedJob>,
    ) -> Result<HttpResponseOk<JobStarted>, HttpError> {
        let query = query.into_inner();
        let wait = query.wait;
        let job = body.into_inner();
        check_path_job_id(path, &job)?;
        start(ctx.context(), headers, query.into(), wait, job, None).await
    }

    async fn job_stop(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<JobIdParam>,
        query: QueryParams<JobStopParams>,
    ) -> Result<HttpResponseUpdatedNoContent, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        let JobIdParam { job_id } = params.into_inner();
        mgr.job_stop(&authn, &job_id, query.into_inner()).await?;
        Ok(HttpResponseUpdatedNoContent())
    }

    async fn job_status(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<JobIdParam>,
        _query: QueryParams<RoutingParam>,
    ) -> Result<HttpResponseOk<JobRecord>, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        let JobIdParam { job_id } = params.into_inner();
        Ok(HttpResponseOk(mgr.job_record(&authn, &job_id).await?))
    }

    async fn job_output(
        ctx: RequestContext<Self::Context>,
        headers: Header<AuthorizedRangeRequest>,
        params: PathParams<JobOutputParams>,
        _query: QueryParams<RoutingParam>,
    ) -> Result<Response<Body>, HttpError> {
        let mgr = ctx.context();
        let headers = headers.into_inner();
        let range = headers.range()?;
        let authn = requester(headers.authorization)?;
        let JobOutputParams {
            job_id,
            stream,
            target,
        } = params.into_inner();
        let target = if target == "*" {
            mgr.own_baseboard().clone()
        } else {
            target.parse().map_err(|_| {
                HttpError::for_client_error(
                    None,
                    ClientErrorStatusCode::BAD_REQUEST,
                    String::from("Unable to parse target as baseboard ID"),
                )
            })?
        };

        let stream = mgr
            .job_output(&authn, &job_id, &target, stream, range)
            .await?;
        let length = stream.length();
        let body = Body::wrap(StreamBody::new(stream.map_ok(Frame::data)));
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, CONTENT_TYPE_OCTET_STREAM)
            .header(CONTENT_LENGTH, length)
            .body(body)?)
    }

    async fn job_attach(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        params: PathParams<JobTargetParams>,
        _query: QueryParams<RoutingParam>,
        upgrade: WebsocketUpgrade,
    ) -> WebsocketEndpointResult {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        let JobTargetParams { job_id, target } = params.into_inner();
        let target = if target == "*" {
            mgr.own_baseboard().clone()
        } else {
            target.parse().map_err(|_| {
                HttpError::for_client_error(
                    None,
                    ClientErrorStatusCode::BAD_REQUEST,
                    String::from("Unable to parse target as baseboard ID"),
                )
            })?
        };
        let (attachment, access) = mgr.job_attachment(&authn, &job_id, &target).await?;
        upgrade.handle(async move |conn| {
            let socket = conn.into_inner();
            let config = WebSocketConfig::default()
                .max_message_size(Some(MAX_WS_MESSAGE_SIZE))
                .max_frame_size(Some(MAX_WS_MESSAGE_SIZE));
            let stream = WebSocketStream::from_raw_socket(socket, Role::Server, Some(config)).await;
            attachment.try_send((stream, access)).map_err(|_| {
                HttpError::for_internal_error(String::from("Unable to attach to interactive job"))
            })?;
            Ok(())
        })
    }

    async fn job_history(
        ctx: RequestContext<Self::Context>,
        headers: Header<Authorization>,
        query: QueryParams<JobHistoryParams>,
    ) -> Result<HttpResponseOk<Vec<JobRecord>>, HttpError> {
        let mgr = ctx.context();
        let Authorization { authorization } = headers.into_inner();
        let authn = requester(authorization)?;
        let JobHistoryParams { limit, offset } = query.into_inner();
        Ok(HttpResponseOk(
            mgr.job_history(&authn, limit, offset).await?,
        ))
    }

    async fn target(
        ctx: RequestContext<Self::Context>,
        _query: QueryParams<RoutingParam>,
    ) -> Result<HttpResponseOk<BaseboardId>, HttpError> {
        Ok(HttpResponseOk(ctx.context().own_baseboard().to_owned()))
    }

    async fn versions(
        ctx: RequestContext<Self::Context>,
        _query: QueryParams<RoutingParam>,
    ) -> Result<HttpResponseOk<Vec<SledVersion>>, HttpError> {
        Ok(HttpResponseOk(ctx.context().versions()))
    }

    async fn version(
        _ctx: RequestContext<Self::Context>,
        _query: QueryParams<RoutingParam>,
    ) -> Result<HttpResponseOk<VersionInfo>, HttpError> {
        Ok(HttpResponseOk(VersionInfo::current()))
    }
}
