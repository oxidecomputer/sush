// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Oxide Support Shell integration tests.

use std::collections::BTreeMap;
use std::fs::read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use dropshot::{ConfigDropshot, ServerBuilder};
use function_name::named;
use futures::{SinkExt as _, StreamExt as _};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::test;
use tokio::time::{sleep, timeout};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::accept_hdr_async;
use tokio_tungstenite::tungstenite::handshake::server::{
    Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_util::sync::CancellationToken;

use sprockets_tls_test_utils::{cert_path, root_prefix};
use x509_cert::Certificate;
use x509_cert::der::DecodePem as _;

use sush_api::sush_api_mod::api_description;
use sush_api::{
    JobStartBody, JobWait, VERSION_HEADER, VERSION_INITIAL, VERSION_SESSION_ACCESS, latest_version,
    v1, version_policy,
};
use sush_client::tls::client as tls_client;
use sush_client::tunnel::{Tunnel, pipe};
use sush_client::{AuthzSigner, Client, Error as ClientError};
use sush_common::authn::BoundCredentials;
use sush_common::hash::hash;
use sush_common::interactive::{InteractiveJobControl, InteractiveJobMessage};
use sush_common::jobs::{
    Access, JobLimits, JobOutputState, JobOutputStream, JobStatus, JsonJobStatusMap, Session,
};
use sush_common::ssh_keys::SshEphemeralSigner;
use sush_common::targets::Cubbies;
use sush_proxy::{ProxyServer, Targets, platform_tls};
use sush_server::{ApiServer, JobError};

use crate::test_utils::{
    SignJobRequest as _, authz, http_session_ceremony, manager_and_test_root, test_baseboard_id,
    test_logger, test_pki, vouched_proxy_pems,
};
use sush_common::keys::KeyId;

const TIMEOUT: Duration = Duration::from_secs(10);

fn local_addr() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

#[named]
#[test]
async fn client_server() {
    // Spin up a server.
    let log = test_logger(function_name!());
    let (mgr, mut root, _dir, _shutdown) = manager_and_test_root(log.clone()).await;
    let api = api_description::<ApiServer>().unwrap();
    let server = ServerBuilder::new(api, Arc::new(mgr), log)
        .config(ConfigDropshot {
            bind_address: local_addr(),
            ..Default::default()
        })
        .version_policy(version_policy())
        .start()
        .expect("failed to start server");

    // With no proxy in front, a request must claim a key, and logins
    // are not checked here.
    let addr = server.local_addr();
    let signer = AuthzSigner::default();
    let client = Client::new(&format!("http://{addr}"), signer.clone());
    let ClientError::ErrorResponse(nameless) = client.session().send().await.unwrap_err() else {
        panic!("expected error response")
    };
    assert_eq!(nameless.status(), 400, "expected 400 Bad Request");
    signer.set_claim(KeyId::random());
    let ClientError::ErrorResponse(login) = client.iam().body(None).send().await.unwrap_err()
    else {
        panic!("expected error response")
    };
    assert_eq!(login.status(), 404, "expected 404 Not Found");

    // Start a session and run a job.
    let (session_id, details) = http_session_ceremony(&client, 1).await;
    let session = Session::new(session_id);
    client
        .job_preflight()
        .session_id(session_id)
        .target("*")
        .baseboard(details.baseboard.to_string())
        .client_nonce(details.client_nonce)
        .signer_nonce(details.signer_nonce)
        .seq(details.seq)
        .send()
        .await
        .expect("can't preflight the first job");
    let job_id = session.next_job_id();
    let job = root
        .sign_job_request(job_id, session_id, "echo -n $SUSH_JOB_ID", false)
        .await;
    let JobLimits {
        max_cpu,
        max_mem,
        max_fsize,
    } = JobLimits::default();
    client
        .job_start()
        .job_id(job_id)
        .target("*")
        .max_cpu(max_cpu)
        .max_mem(max_mem)
        .max_fsize(max_fsize)
        .wait(JobWait::Stop)
        .body(JobStartBody {
            job: job.into_signed(),
            session: Some(details),
        })
        .send()
        .await
        .expect("can't start job");

    // Check the job output.
    let mut output = client
        .job_output()
        .job_id(job_id)
        .stream(JobOutputStream::Stdout)
        .target("*")
        .send()
        .await
        .expect("can't get job output")
        .into_inner();
    assert_eq!(
        output
            .next()
            .await
            .expect("can't get next output item")
            .expect("can't get output bytes"),
        job_id.to_string().as_bytes()
    );

    let record = client
        .job_status()
        .job_id(job_id)
        .send()
        .await
        .expect("can't get job record")
        .into_inner();
    assert_eq!(
        record
            .request
            .expect("record should hold the request")
            .payload()
            .command(),
        "echo -n $SUSH_JOB_ID"
    );
    assert_eq!(record.status.len(), 1);
}

#[named]
#[test]
async fn v1_status_maps() {
    let log = test_logger(function_name!());
    let (mgr, mut root, _dir, _shutdown) = manager_and_test_root(log.clone()).await;
    let api = api_description::<ApiServer>().unwrap();
    let server = ServerBuilder::new(api, Arc::new(mgr), log)
        .config(ConfigDropshot {
            bind_address: local_addr(),
            ..Default::default()
        })
        .version_policy(version_policy())
        .start()
        .expect("failed to start server");
    let addr = server.local_addr();
    let login = KeyId::random();
    let signer = AuthzSigner::default();
    signer.set_claim(login.clone());
    let client = Client::new(&format!("http://{addr}"), signer);

    let (session_id, details) = http_session_ceremony(&client, 1).await;
    let session = Session::new(session_id);
    let job_id = session.next_job_id();
    let job = root
        .sign_job_request(job_id, session_id, "true", false)
        .await;
    let JobLimits {
        max_cpu,
        max_mem,
        max_fsize,
    } = JobLimits::default();
    client
        .job_start()
        .job_id(job_id)
        .target("*")
        .max_cpu(max_cpu)
        .max_mem(max_mem)
        .max_fsize(max_fsize)
        .wait(JobWait::Stop)
        .body(JobStartBody {
            job: job.into_signed(),
            session: Some(details),
        })
        .send()
        .await
        .expect("can't start job");

    let claim = BoundCredentials::claim(login).to_string();
    let v1 = async |path: &str| {
        reqwest::Client::new()
            .get(format!("http://{addr}{path}"))
            .header(VERSION_HEADER, VERSION_INITIAL.to_string())
            .header("authorization", &claim)
            .send()
            .await
            .expect("can't send v1 request")
            .error_for_status()
            .expect("v1 request failed")
            .text()
            .await
            .expect("can't read v1 response")
    };
    let status: JsonJobStatusMap =
        serde_json::from_str(&v1(&format!("/jobs/{job_id}/status")).await)
            .expect("v1 status should be a bare status map");
    assert_eq!(status.len(), 1);
    let history: Vec<JsonJobStatusMap> = serde_json::from_str(&v1("/jobs?limit=0").await)
        .expect("v1 history should be a list of bare status maps");
    assert_eq!(history.len(), 1);
    assert_eq!(
        history[0].keys().collect::<Vec<_>>(),
        status.keys().collect::<Vec<_>>()
    );
}

/// Clients from before sessions began with their first job ask the
/// server to start a session, and are told to upgrade.
#[named]
#[test]
async fn old_client_session_start_is_refused() {
    let log = test_logger(function_name!());
    let (mgr, _root, _dir, _shutdown) = manager_and_test_root(log.clone()).await;
    let api = api_description::<ApiServer>().unwrap();
    let server = ServerBuilder::new(api, Arc::new(mgr), log)
        .config(ConfigDropshot {
            bind_address: local_addr(),
            ..Default::default()
        })
        .version_policy(version_policy())
        .start()
        .expect("failed to start server");
    let addr = server.local_addr();
    let login = KeyId::random();
    let signer = AuthzSigner::default();
    signer.set_claim(login.clone());
    let client = Client::new(&format!("http://{addr}"), signer);
    let (session_id, details) = http_session_ceremony(&client, 1).await;
    let body = v1::SessionStartBody {
        client_nonce: details.client_nonce,
        signer_nonce: details.signer_nonce,
        seq: details.seq,
    };

    let claim = BoundCredentials::claim(login).to_string();
    for version in [VERSION_INITIAL, VERSION_SESSION_ACCESS] {
        let response = reqwest::Client::new()
            .post(format!("http://{addr}/sessions/{session_id}/start"))
            .header(VERSION_HEADER, version.to_string())
            .header("authorization", &claim)
            .json(&body)
            .send()
            .await
            .expect("can't send old session start");
        assert_eq!(response.status(), 400, "version {version}");
        let error: serde_json::Value = response.json().await.unwrap();
        assert_eq!(
            error["message"],
            JobError::ClientTooOld.to_string(),
            "version {version}"
        );
    }
}

#[named]
#[test]
async fn client_proxy_server() {
    // Spin up a full server.
    let log = test_logger(function_name!());
    let (mgr, mut root, _dir, _shutdown) = manager_and_test_root(log.clone()).await;
    let login = SshEphemeralSigner::new();
    let api = api_description::<ApiServer>().unwrap();
    let server = ServerBuilder::new(api, Arc::new(mgr), log.clone())
        .config(ConfigDropshot {
            bind_address: local_addr(),
            ..Default::default()
        })
        .version_policy(version_policy())
        .start()
        .expect("failed to start server");
    let server_addr = server.local_addr();

    // Spin up a proxy server routing to it.
    let (tx_targets, tx_cubbies, targets) = Targets::channel();
    tx_targets.send_replace(BTreeMap::from([(test_baseboard_id(), server_addr)]));
    tx_cubbies.send_replace(Cubbies::from([(14, test_baseboard_id())]));
    let shutdown_proxy = CancellationToken::new();
    let proxy = ProxyServer::start(
        &log,
        local_addr(),
        None,
        targets,
        None,
        shutdown_proxy.clone(),
    )
    .await
    .expect("can't start proxy server");
    let proxy_addr = proxy.local_addr();
    assert_ne!(server_addr, proxy_addr);

    // Connect and authenticate to the server via the proxy.
    let signer = AuthzSigner::default();
    let client = Client::new(&format!("http://{proxy_addr}"), signer.clone());
    let ClientError::ErrorResponse(unauthz) = client.iam().body(None).send().await.unwrap_err()
    else {
        panic!("expected error response")
    };
    assert_eq!(unauthz.status(), 401, "expected 401 Unauthorized");
    let (identity, credentials) = authz(&client, unauthz, &login).await;
    signer.set(Some(credentials));
    let iam = client
        .iam()
        .body(None)
        .send()
        .await
        .expect("can't authenticate")
        .into_inner();
    assert_eq!(iam, identity, "who am I?");

    // Claiming a key is not a login at the proxy.
    let claim = AuthzSigner::default();
    claim.set_claim(login.key_id().unwrap());
    let claimant = Client::new(&format!("http://{proxy_addr}"), claim);
    let ClientError::ErrorResponse(claimed) = claimant.session().send().await.unwrap_err() else {
        panic!("expected error response")
    };
    assert_eq!(claimed.status(), 401, "expected 401 Unauthorized");

    // A second `Authorization` header could smuggle an unchecked claim
    // past the proxy, so a request may carry only one.
    let signed = signer.get().unwrap().sign("GET", "/sessions");
    let smuggled = BoundCredentials::claim(KeyId::random()).to_string();
    let response = reqwest::Client::new()
        .get(format!("http://{proxy_addr}/sessions"))
        .header("authorization", signed)
        .header("authorization", smuggled)
        .send()
        .await
        .expect("can't send request");
    assert_eq!(response.status(), 400, "expected 400 Bad Request");
    let message = response.text().await.expect("can't read response");
    assert!(
        message.contains("only one `Authorization` header"),
        "unexpected rejection: {message}"
    );

    // The proxy answers `/version` and `/iam` itself, so it checks
    // their API version as a server would.
    let get = async |path: &str, version: Option<String>| {
        let mut request = reqwest::Client::new().get(format!("http://{proxy_addr}{path}"));
        if let Some(version) = version {
            request = request.header(VERSION_HEADER, version);
        }
        request.send().await.expect("can't send request").status()
    };
    let mut unsupported = latest_version();
    unsupported.major += 1;
    for path in ["/version", "/iam"] {
        assert_eq!(get(path, None).await, 400, "{path} without a version");
        assert_eq!(
            get(path, Some(unsupported.to_string())).await,
            400,
            "{path} at {unsupported}"
        );
    }
    let latest = Some(latest_version().to_string());
    assert_eq!(get("/version", latest.clone()).await, 200);
    assert_eq!(get("/iam", latest).await, 401, "expected a login challenge");

    // Attach to an interactive job through the proxy, routed by the
    // target path segment, and echo bytes over the bridged upgrade.
    let (session_id, details) = http_session_ceremony(&client, 1).await;
    let session = Session::new(session_id);
    let job_id = session.next_job_id();
    let job = root
        .sign_job_request_for(
            job_id,
            session_id,
            "cat > /dev/null",
            true,
            test_baseboard_id().into(),
        )
        .await;
    let JobLimits {
        max_cpu,
        max_mem,
        max_fsize,
    } = JobLimits::default();
    client
        .job_start()
        .job_id(job_id)
        .target(test_baseboard_id().to_string())
        .max_cpu(max_cpu)
        .max_mem(max_mem)
        .max_fsize(max_fsize)
        .rows(24)
        .cols(80)
        .wait(JobWait::Start)
        .body(JobStartBody {
            job: job.into_signed(),
            session: Some(details),
        })
        .send()
        .await
        .expect("can't start job");
    let socket = client
        .job_attach()
        .job_id(job_id)
        .target(test_baseboard_id().to_string())
        .send()
        .await
        .expect("can't attach via proxy")
        .into_inner();
    let mut stream = WebSocketStream::from_raw_socket(socket, Role::Client, None).await;
    let InteractiveJobControl::WindowChange(_) = next_control_message(&mut stream).await;
    let hello = Bytes::from(format!("Hello, {job_id}!"));
    stream
        .send(
            InteractiveJobMessage::Data(hello.clone())
                .try_into()
                .expect("can't encode message"),
        )
        .await
        .expect("can't send message");
    assert_eq!(next_data_message(&mut stream).await, &hello);

    // A target the proxy cannot route is refused at the proxy.
    let Err(unrouted) = client
        .job_output()
        .job_id(job_id)
        .stream(JobOutputStream::Stdout)
        .target("913-0000019:BRM99999999")
        .send()
        .await
    else {
        panic!("expected no route to an unknown baseboard");
    };
    if let ClientError::UnexpectedResponse(response) = unrouted {
        assert_eq!(response.status(), 502);
    }

    // `/target` needs no login and, through the proxy, resolves
    // routing expressions.
    let anon = Client::new(&format!("http://{proxy_addr}"), AuthzSigner::default());
    let resolved = anon
        .target()
        .via("14")
        .send()
        .await
        .expect("can't resolve a cubby via the proxy")
        .into_inner();
    assert_eq!(resolved, test_baseboard_id());

    // With no sleds in the table, everything but logins is refused.
    tx_targets.send_replace(BTreeMap::new());
    client
        .iam()
        .body(None)
        .send()
        .await
        .expect("the proxy answers logins itself");
    let unavailable = client.session().send().await.unwrap_err();
    if let ClientError::UnexpectedResponse(response) = unavailable {
        assert_eq!(response.status(), 503);
    }

    shutdown_proxy.cancel();
    server.close().await.expect("can't shutdown server");
}

async fn next_data_message<S>(stream: &mut WebSocketStream<S>) -> Bytes
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let recvd = timeout(TIMEOUT, stream.next())
        .await
        .expect("timed out waiting for data message")
        .expect("can't get next stream item")
        .expect("can't get next data message");
    let InteractiveJobMessage::Data(bytes) = recvd.try_into().expect("can't decode message") else {
        panic!("expected data message");
    };
    bytes
}

async fn next_control_message<S>(stream: &mut WebSocketStream<S>) -> InteractiveJobControl
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let recvd = timeout(TIMEOUT, stream.next())
        .await
        .expect("timed out waiting for control message")
        .expect("can't get next stream item")
        .expect("can't get next control message");
    let InteractiveJobMessage::Control(message) = recvd.try_into().expect("can't decode message")
    else {
        panic!("expected control message");
    };
    message
}

#[named]
#[test]
async fn interactive_job() {
    // The one true terminal size.
    const ROWS: u16 = 24;
    const COLS: u16 = 80;

    // Spin up a server.
    let log = test_logger(function_name!());
    let (mgr, mut root, _dir, _shutdown) = manager_and_test_root(log.clone()).await;
    let api = api_description::<ApiServer>().unwrap();
    let server = ServerBuilder::new(api, Arc::new(mgr), log)
        .config(ConfigDropshot {
            bind_address: local_addr(),
            ..Default::default()
        })
        .version_policy(version_policy())
        .start()
        .expect("failed to start server");

    // Connect to the server.
    let addr = server.local_addr();
    let signer = AuthzSigner::default();
    signer.set_claim(KeyId::random());
    let client = Client::new(&format!("http://{addr}"), signer.clone());

    // Start a session and run an interactive job.
    let (session_id, details) = http_session_ceremony(&client, 1).await;
    let session = Session::new(session_id);
    let job_id = session.next_job_id();
    let job = root
        .sign_job_request_for(
            job_id,
            session_id,
            "cat > /dev/null",
            true,
            test_baseboard_id().into(),
        )
        .await;
    let JobLimits {
        max_cpu,
        max_mem,
        max_fsize,
    } = JobLimits::default();
    client
        .job_start()
        .job_id(job_id)
        .target(test_baseboard_id().to_string())
        .max_cpu(max_cpu)
        .max_mem(max_mem)
        .max_fsize(max_fsize)
        .rows(ROWS)
        .cols(COLS)
        .wait(JobWait::Start)
        .body(JobStartBody {
            job: job.into_signed(),
            session: Some(details),
        })
        .send()
        .await
        .expect("can't start job");

    // Attach to the job.
    let socket1 = client
        .job_attach()
        .job_id(job_id)
        .target(test_baseboard_id().to_string())
        .send()
        .await
        .expect("can't attach to job")
        .into_inner();
    let mut stream1 = WebSocketStream::from_raw_socket(socket1, Role::Client, None).await;

    // Ensure that we get an initial window size message.
    let InteractiveJobControl::WindowChange(size1) = next_control_message(&mut stream1).await;
    assert_eq!(size1.rows, ROWS);
    assert_eq!(size1.cols, COLS);

    // Send a message and ensure that we can see it echoed.
    let hello = Bytes::from(format!("Hello, {job_id}!"));
    stream1
        .send(
            InteractiveJobMessage::Data(hello.clone())
                .try_into()
                .expect("can't encode message"),
        )
        .await
        .expect("can't send message");
    assert_eq!(next_data_message(&mut stream1).await, &hello);

    // Attach a second client and ensure that it gets a window size
    // and playback.
    let socket2 = client
        .job_attach()
        .job_id(job_id)
        .target(test_baseboard_id().to_string())
        .send()
        .await
        .expect("can't attach second client to job")
        .into_inner();
    let mut stream2 = WebSocketStream::from_raw_socket(socket2, Role::Client, None).await;
    let InteractiveJobControl::WindowChange(size2) = next_control_message(&mut stream2).await;
    assert_eq!(size2, size1);
    assert_eq!(next_data_message(&mut stream2).await, &hello);

    // Send a message from the second client.
    let again = Bytes::from(format!("And hello again, {job_id}!"));
    stream2
        .send(
            InteractiveJobMessage::Data(again.clone())
                .try_into()
                .expect("can't encode message"),
        )
        .await
        .expect("can't send message");

    // Ensure both clients get the new message.
    assert_eq!(next_data_message(&mut stream1).await, &again);
    assert_eq!(next_data_message(&mut stream2).await, &again);

    // A guest key, on its own client, cannot attach until granted.
    let guest = KeyId::random();
    let guest_signer = AuthzSigner::default();
    guest_signer.set_claim(guest.clone());
    let guest_client = Client::new(&format!("http://{addr}"), guest_signer.clone());
    let guest_attach = async || {
        guest_client
            .job_attach()
            .job_id(job_id)
            .target(test_baseboard_id().to_string())
            .send()
            .await
    };
    let not_found = guest_attach().await.unwrap_err();
    assert!(
        matches!(not_found.status(), Some(status) if status.as_u16() == 404),
        "expected 404 Not Found, got {not_found:?}"
    );

    // Grant the guest read-only access and attach.
    client
        .session_allow()
        .session_id(session.session_id())
        .key_id(guest.clone())
        .access(Access::ReadOnly)
        .send()
        .await
        .expect("can't allow attach");
    let socket3 = timeout(TIMEOUT, async {
        loop {
            match guest_attach().await {
                Ok(socket) => break socket.into_inner(),
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
    .expect("grant never took effect");
    let mut stream3 = WebSocketStream::from_raw_socket(socket3, Role::Client, None).await;
    let InteractiveJobControl::WindowChange(size3) = next_control_message(&mut stream3).await;
    assert_eq!(size3, size1);
    let _playback = next_data_message(&mut stream3).await;

    // The read-only guest's input is dropped: the owner's marker,
    // sent after it, echoes without it.
    let intrusion = Bytes::from("intruder input");
    stream3
        .send(
            InteractiveJobMessage::Data(intrusion.clone())
                .try_into()
                .expect("can't encode message"),
        )
        .await
        .expect("can't send message");
    let marker = Bytes::from(format!("Marker, {job_id}!"));
    stream1
        .send(
            InteractiveJobMessage::Data(marker.clone())
                .try_into()
                .expect("can't encode message"),
        )
        .await
        .expect("can't send message");
    assert_eq!(next_data_message(&mut stream1).await, &marker);
    assert_eq!(next_data_message(&mut stream3).await, &marker);

    // Withdraw the grant, so that the next successful attach can only
    // mean the read-write grant that follows.
    client
        .session_deny()
        .session_id(session.session_id())
        .key_id(guest.clone())
        .send()
        .await
        .expect("can't deny attach");
    timeout(TIMEOUT, async {
        while guest_attach().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("denial never took effect");

    // Granted read-write, the guest's input echoes everywhere, and the
    // old read-only socket keeps the access it attached with.
    client
        .session_allow()
        .session_id(session.session_id())
        .key_id(guest.clone())
        .access(Access::ReadWrite)
        .send()
        .await
        .expect("can't allow attach");
    let socket4 = timeout(TIMEOUT, async {
        loop {
            match guest_attach().await {
                Ok(socket) => break socket.into_inner(),
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    })
    .await
    .expect("upgrade never took effect");
    let mut stream4 = WebSocketStream::from_raw_socket(socket4, Role::Client, None).await;
    let InteractiveJobControl::WindowChange(_) = next_control_message(&mut stream4).await;
    let _playback = next_data_message(&mut stream4).await;
    let welcome = Bytes::from(format!("Welcome, {job_id}!"));
    stream4
        .send(
            InteractiveJobMessage::Data(welcome.clone())
                .try_into()
                .expect("can't encode message"),
        )
        .await
        .expect("can't send message");
    assert_eq!(next_data_message(&mut stream1).await, &welcome);
    assert_eq!(next_data_message(&mut stream3).await, &welcome);
    assert_eq!(next_data_message(&mut stream4).await, &welcome);

    // Detach from the job.
    stream1.close(None).await.expect("can't close stream1");
    stream2.close(None).await.expect("can't close stream2");
    stream3.close(None).await.expect("can't close stream3");
    stream4.close(None).await.expect("can't close stream4");

    // Stop the job.
    client
        .job_stop()
        .job_id(job_id)
        .wait(JobWait::Stop)
        .send()
        .await
        .expect("can't stop job");

    // Check that the output contains every echoed message, and nothing
    // from the read-only guest.
    let mut output = client
        .job_output()
        .job_id(job_id)
        .stream(JobOutputStream::Stdout)
        .target(test_baseboard_id().to_string())
        .send()
        .await
        .expect("can't get job output")
        .into_inner();
    let mut hello_again = BytesMut::new();
    hello_again.extend(hello);
    hello_again.extend(again);
    hello_again.extend(marker);
    hello_again.extend(welcome);
    assert_eq!(
        output
            .next()
            .await
            .expect("can't get next output item")
            .expect("can't get output bytes"),
        hello_again,
    );
}

#[named]
#[test]
async fn streaming_job() {
    const LEN: usize = 0x40000;

    // Spin up a server.
    let log = test_logger(function_name!());
    let (mgr, mut root, _dir, _shutdown) = manager_and_test_root(log.clone()).await;
    let api = api_description::<ApiServer>().unwrap();
    let server = ServerBuilder::new(api, Arc::new(mgr), log)
        .config(ConfigDropshot {
            bind_address: local_addr(),
            // The payload might go over 1MB (the default max body size).
            default_request_body_max_bytes: 10 * 1024,
            ..Default::default()
        })
        .version_policy(version_policy())
        .start()
        .expect("failed to start server");

    // Connect to the server.
    let addr = server.local_addr();
    let signer = AuthzSigner::default();
    signer.set_claim(KeyId::random());
    let client = Client::new(&format!("http://{addr}"), signer.clone());

    // Start a streaming job too big for its pipe, so it blocks until we attach.
    let (session_id, details) = http_session_ceremony(&client, 1).await;
    let session = Session::new(session_id);
    let job_id = session.next_job_id();
    let job = root
        .sign_streaming_job_request(
            job_id,
            session.session_id(),
            "dd if=/dev/zero bs=4096 count=64 2>/dev/null",
            test_baseboard_id().into(),
        )
        .await;
    let JobLimits {
        max_cpu,
        max_mem,
        max_fsize,
    } = JobLimits::default();
    client
        .job_start()
        .job_id(job_id)
        .target(test_baseboard_id().to_string())
        .max_cpu(max_cpu)
        .max_mem(max_mem)
        .max_fsize(max_fsize)
        .wait(JobWait::Start)
        .body(JobStartBody {
            job: job.into_signed(),
            session: Some(details),
        })
        .send()
        .await
        .expect("can't start job");

    // Attach and collect the whole stream.
    let socket = client
        .job_attach()
        .job_id(job_id)
        .target(test_baseboard_id().to_string())
        .send()
        .await
        .expect("can't attach to job")
        .into_inner();
    let mut stream = WebSocketStream::from_raw_socket(socket, Role::Client, None).await;
    let mut streamed = BytesMut::new();
    loop {
        let recvd = timeout(TIMEOUT, stream.next())
            .await
            .expect("timed out waiting for streamed output")
            .expect("stream ended without close")
            .expect("can't get next stream item");
        match InteractiveJobMessage::try_from(recvd).expect("can't decode message") {
            InteractiveJobMessage::Data(bytes) => streamed.extend(bytes),
            InteractiveJobMessage::Close => break,
            message => panic!("unexpected message: {message:?}"),
        }
    }
    assert_eq!(streamed.len(), LEN);
    assert!(streamed.iter().all(|byte| *byte == 0));

    // The status records the length and hash of the unrecorded stream.
    let status = timeout(TIMEOUT, async {
        loop {
            let status = client
                .job_status()
                .job_id(job_id)
                .send()
                .await
                .expect("can't get job status")
                .into_inner()
                .status[&test_baseboard_id()]
                .clone();
            if status.is_terminal() {
                break status;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("timed out waiting for job stop");
    let JobStatus::Stopped {
        result,
        output:
            JobOutputState {
                stdout_len,
                stderr_len,
                stdout_hash,
                ..
            },
        ..
    } = status
    else {
        panic!("expected stopped status");
    };
    assert_eq!(result, Ok(0));
    assert_eq!(stdout_len, LEN as u64);
    assert_eq!(stderr_len, 0);
    assert_eq!(stdout_hash, hash(&streamed).into());

    // Streamed output is never stored, so it cannot be fetched.
    let Err(error) = client
        .job_output()
        .job_id(job_id)
        .stream(JobOutputStream::Stdout)
        .target(test_baseboard_id().to_string())
        .send()
        .await
    else {
        panic!("streamed output should not be fetchable")
    };
    assert_eq!(error.status().map(|status| status.as_u16()), Some(404));
}

#[named]
#[test]
async fn streaming_job_linger() {
    // Spin up a server.
    let log = test_logger(function_name!());
    let (mgr, mut root, _dir, _shutdown) = manager_and_test_root(log.clone()).await;
    let api = api_description::<ApiServer>().unwrap();
    let server = ServerBuilder::new(api, Arc::new(mgr), log)
        .config(ConfigDropshot {
            bind_address: local_addr(),
            ..Default::default()
        })
        .version_policy(version_policy())
        .start()
        .expect("failed to start server");

    // Connect to the server.
    let addr = server.local_addr();
    let signer = AuthzSigner::default();
    signer.set_claim(KeyId::random());
    let client = Client::new(&format!("http://{addr}"), signer.clone());

    // Run a streaming job small enough to finish before anyone attaches.
    let (session_id, details) = http_session_ceremony(&client, 1).await;
    let session = Session::new(session_id);
    let job_id = session.next_job_id();
    let job = root
        .sign_streaming_job_request(
            job_id,
            session.session_id(),
            "echo -n hello",
            test_baseboard_id().into(),
        )
        .await;
    let JobLimits {
        max_cpu,
        max_mem,
        max_fsize,
    } = JobLimits::default();
    client
        .job_start()
        .job_id(job_id)
        .target(test_baseboard_id().to_string())
        .max_cpu(max_cpu)
        .max_mem(max_mem)
        .max_fsize(max_fsize)
        .wait(JobWait::Start)
        .body(JobStartBody {
            job: job.into_signed(),
            session: Some(details),
        })
        .send()
        .await
        .expect("can't start job");
    sleep(Duration::from_millis(300)).await;

    // A posthumous attach still collects the whole stream.
    let socket = client
        .job_attach()
        .job_id(job_id)
        .target(test_baseboard_id().to_string())
        .send()
        .await
        .expect("can't attach to job")
        .into_inner();
    let mut stream = WebSocketStream::from_raw_socket(socket, Role::Client, None).await;
    let mut streamed = BytesMut::new();
    loop {
        let recvd = timeout(TIMEOUT, stream.next())
            .await
            .expect("timed out waiting for streamed output")
            .expect("stream ended without close")
            .expect("can't get next stream item");
        match InteractiveJobMessage::try_from(recvd).expect("can't decode message") {
            InteractiveJobMessage::Data(bytes) => streamed.extend(bytes),
            InteractiveJobMessage::Close => break,
            message => panic!("unexpected message: {message:?}"),
        }
    }
    assert_eq!(streamed, "hello");

    // The status records the length and hash of the unrecorded stream.
    let status = timeout(TIMEOUT, async {
        loop {
            let status = client
                .job_status()
                .job_id(job_id)
                .send()
                .await
                .expect("can't get job status")
                .into_inner()
                .status[&test_baseboard_id()]
                .clone();
            if status.is_terminal() {
                break status;
            }
            sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("timed out waiting for job stop");
    let JobStatus::Stopped {
        result,
        output:
            JobOutputState {
                stdout_len,
                stdout_hash,
                ..
            },
        ..
    } = status
    else {
        panic!("expected stopped status");
    };
    assert_eq!(result, Ok(0));
    assert_eq!(stdout_len, streamed.len() as u64);
    assert_eq!(stdout_hash, hash(&streamed).into());
}

/// A client tunneling through a stub Nexus authenticates and works,
/// with the platform TLS crossing the websocket untouched.
// The large Err is tungstenite's callback signature, not ours.
#[allow(clippy::result_large_err)]
#[named]
#[test]
async fn client_tunnels_through_nexus() {
    // The rack side: a sush server behind the platform-TLS proxy.
    let log = test_logger(function_name!());
    let (mgr, _root, _dir, _shutdown) = manager_and_test_root(log.clone()).await;
    let login = SshEphemeralSigner::new();
    let api = api_description::<ApiServer>().unwrap();
    let server = ServerBuilder::new(api, Arc::new(mgr), log.clone())
        .config(ConfigDropshot {
            bind_address: local_addr(),
            ..Default::default()
        })
        .version_policy(version_policy())
        .start()
        .expect("failed to start server");
    let (_pki_dir, pki) = test_pki("sush-tunnel-");
    let (key_path, chain_path) = vouched_proxy_pems(&pki);
    let tls = platform_tls(&key_path, &chain_path).expect("can't build TLS config");
    let (tx_targets, _tx_cubbies, targets) = Targets::channel();
    tx_targets.send_replace(BTreeMap::from([(test_baseboard_id(), server.local_addr())]));
    let shutdown_proxy = CancellationToken::new();
    let proxy = ProxyServer::start(
        &log,
        local_addr(),
        Some(tls),
        targets,
        None,
        shutdown_proxy.clone(),
    )
    .await
    .expect("can't start TLS proxy server");
    let proxy_addr = proxy.local_addr();

    // A stub Nexus: admit the expected bearer and rack, then pipe
    // each websocket to the proxy, as the real one does.
    const RACK_ID: &str = "9ec7a284-b040-4bec-a2f7-cf06e1f10f76";
    const TOKEN: &str = "sesame";
    let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stub_addr = stub.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (conn, _peer) = stub.accept().await.unwrap();
            tokio::spawn(async move {
                let admit = |request: &WsRequest, response: WsResponse| {
                    assert_eq!(
                        request.uri().path(),
                        format!("/v1/system/hardware/racks/{RACK_ID}/support-shell/tunnel"),
                    );
                    assert_eq!(
                        request.headers()["authorization"],
                        format!("Bearer {TOKEN}")
                    );
                    Ok(response)
                };
                let ws = accept_hdr_async(conn, admit).await.expect("stub upgrade");
                let far = TcpStream::connect(proxy_addr)
                    .await
                    .expect("stub can't reach the proxy");
                pipe(far, ws).await;
            });
        }
    });

    // The tunnel probes the path, then stands in for the proxy.
    let tunnel = Tunnel::start(&format!("http://{stub_addr}"), RACK_ID, TOKEN, &[], None)
        .await
        .expect("can't start tunnel");

    // The usual client, aimed through the tunnel, authenticates and works.
    let pem = read(cert_path(pki.clone(), &root_prefix())).unwrap();
    let roots = vec![Certificate::from_pem(&pem).unwrap()];
    let signer = AuthzSigner::default();
    let client = Client::new_with_client(
        &tunnel.url,
        tls_client(roots, None).unwrap(),
        signer.clone(),
    );
    let ClientError::ErrorResponse(unauthz) = client.iam().body(None).send().await.unwrap_err()
    else {
        panic!("expected error response")
    };
    assert_eq!(unauthz.status(), 401, "expected 401 Unauthorized");
    let (identity, credentials) = authz(&client, unauthz, &login).await;
    signer.set(Some(credentials));
    let iam = client
        .iam()
        .body(None)
        .send()
        .await
        .expect("can't authenticate")
        .into_inner();
    assert_eq!(iam, identity, "who am I?");

    // A tunnel whose Nexus URL names an unresolvable host still works
    // when --nexus-resolve supplies the address.
    let resolved = Tunnel::start("http://nexus.invalid", RACK_ID, TOKEN, &[], Some(stub_addr))
        .await
        .expect("can't start resolved tunnel");
    let signer = AuthzSigner::default();
    let pem = read(cert_path(pki.clone(), &root_prefix())).unwrap();
    let roots = vec![Certificate::from_pem(&pem).unwrap()];
    let client = Client::new_with_client(
        &resolved.url,
        tls_client(roots, None).unwrap(),
        signer.clone(),
    );
    let ClientError::ErrorResponse(unauthz) = client.iam().body(None).send().await.unwrap_err()
    else {
        panic!("expected error response")
    };
    let (identity, credentials) = authz(&client, unauthz, &login).await;
    signer.set(Some(credentials));
    let iam = client
        .iam()
        .body(None)
        .send()
        .await
        .expect("can't authenticate via the resolved tunnel")
        .into_inner();
    assert_eq!(iam, identity, "who am I, resolved?");
}
