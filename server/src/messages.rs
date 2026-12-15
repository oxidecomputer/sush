// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Messages gossiped via rumors.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use ciborium::{Value, de::from_reader as from_cbor, ser::into_writer as into_cbor};
use serde::{Deserialize, Serialize};
use sled_hardware_types::BaseboardId;

use sush_api::JobWait;
use sush_common::jobs::JobOutputState;
use sush_common::jobs::{
    Access, JobId, JobLimits, ProcessError, SessionId, SessionPreimage, SignedJob, SkipReason,
};
use sush_common::keys::KeyId;
use sush_common::version::VersionInfo;

use crate::format::{NoFormat, Versioned, Wire};

/// Once a message schema has shipped, it is frozen, since any changes
/// could break decoding of *existing* messages. Each version gets its
/// own module; everything defined there and all of their dependencies
/// (e.g., types shared with the HTTP API, etc.) become part of the frozen
/// version, whose serde shape on the gossip wire must not change. A
/// new version must convert [`From`] the old one; the
/// [`Wire`](crate::format::Wire) chain demands it. New variants must
/// keep this enum's encoding: a single-entry, text-keyed map. Older
/// sleds read an unrecognized text key as [`Unknown`](Self::Unknown)
/// and carry on, but an integer key or an array does not decode at
/// all, and a message that fails to decode aborts gossip sessions
/// instead of being ignored.
///
/// Updates go sled by sled, so mixed gossip networks exist for
/// the whole rollout. A message from a newer peer decodes as
/// [`Unknown`](Self::Unknown), and is ignored rather than poisoning
/// the connection. Rumors relays its original bytes, so old sleds still
/// retain and spread messages they cannot read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VersionedMessage {
    /// The initial message format.
    V0(v0::Message),

    /// Job start requests drop their wait mode (previously ignored).
    /// Concurrent with HTTP API version 5.0.0, which split the query
    /// struct from the gossip struct.
    V1(v1::Message),

    /// A version we don't yet understand.
    Unknown { version: String, message: Vec<u8> },
}

impl Serialize for VersionedMessage {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::V0(message) => {
                serializer.serialize_newtype_variant("VersionedMessage", 0, "V0", message)
            }
            Self::V1(message) => {
                serializer.serialize_newtype_variant("VersionedMessage", 1, "V1", message)
            }
            // Emit what was received.
            Self::Unknown { message, .. } => {
                let value: Value = from_cbor(message.as_slice())
                    .expect("the bytes were encoded from a value this module decoded");
                value.serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for VersionedMessage {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error as _, MapAccess, Visitor};

        struct VersionVisitor;

        impl<'de> Visitor<'de> for VersionVisitor {
            type Value = VersionedMessage;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a versioned message")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let Some(version) = map.next_key::<String>()? else {
                    return Err(A::Error::custom("a versioned message without a version"));
                };
                Ok(match version.as_str() {
                    "V0" => VersionedMessage::V0(map.next_value()?),
                    "V1" => VersionedMessage::V1(map.next_value()?),
                    _ => {
                        let value: Value = map.next_value()?;
                        let whole = Value::Map(vec![(Value::Text(version.clone()), value)]);
                        let mut message = Vec::new();
                        into_cbor(&whole, &mut message).expect("writing to a Vec cannot fail");
                        VersionedMessage::Unknown { version, message }
                    }
                })
            }

            fn visit_str<E: serde::de::Error>(self, version: &str) -> Result<Self::Value, E> {
                let mut message = Vec::new();
                into_cbor(&version, &mut message).expect("writing to a Vec cannot fail");
                Ok(VersionedMessage::Unknown {
                    version: version.to_string(),
                    message,
                })
            }
        }

        deserializer.deserialize_any(VersionVisitor)
    }
}

pub mod v0 {
    use super::*;

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[allow(clippy::large_enum_variant)]
    pub enum Message {
        Request(Request),
        Event(BaseboardId, Event),
    }

    impl From<Message> for VersionedMessage {
        fn from(message: Message) -> Self {
            Self::V0(message)
        }
    }

    /// Version 0 is the initial wire format; see [`crate::format`].
    /// A later format converts up from this one infallibly, and the
    /// state machine handles only the latest.
    impl Versioned for Message {
        const VERSION: u16 = 0;
    }

    impl Wire for Message {
        type Previous = NoFormat;
    }

    impl From<NoFormat> for Message {
        fn from(none: NoFormat) -> Self {
            match none {}
        }
    }

    /// A request and the key that made it.
    ///
    /// The actor is attribution, not authority: it names the key whose
    /// possession the accepting server verified, and the record is only
    /// as truthful as that server. Execution authority comes from the
    /// job signature alone.
    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    pub struct Attributed<T> {
        pub actor: KeyId,
        pub request: T,
    }

    impl<T> Attributed<T> {
        pub fn as_parts(&self) -> (&KeyId, &T) {
            (&self.actor, &self.request)
        }

        pub fn request(&self) -> &T {
            &self.request
        }
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    pub enum Request {
        Session(Box<Attributed<SessionRequest>>),
        Job(Box<Attributed<JobRequest>>),
    }

    impl Request {
        pub fn session(actor: KeyId, request: SessionRequest) -> Self {
            Self::Session(Box::new(Attributed { actor, request }))
        }

        pub fn job(actor: KeyId, request: JobRequest) -> Self {
            Self::Job(Box::new(Attributed { actor, request }))
        }
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    pub enum SessionRequest {
        Stop(SessionId),
        Skip(SessionId, JobId),
        Allow(SessionId, KeyId, Access),
        Deny(SessionId, KeyId),
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[allow(clippy::large_enum_variant)]
    pub enum JobRequest {
        Start(
            SignedJob,
            JobStartParams,
            BTreeSet<BaseboardId>,
            Option<SessionPreimage>,
        ),
        Stop(JobId),
    }

    /// Job parameters _not_ specified in the signed job request.
    #[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(default)]
    pub struct JobStartParams {
        #[serde(flatten, deserialize_with = "JobLimits::deserialize_lenient")]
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
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    pub enum Event {
        Job(JobEvent),
        Version(VersionInfo),
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    pub enum JobEvent {
        Start(JobId, DateTime<Utc>),
        Stop(
            JobId,
            DateTime<Utc>,
            Result<i32, ProcessError>,
            JobOutputState,
        ),
        Error(JobId, DateTime<Utc>, ProcessError),
        Skipped(JobId, DateTime<Utc>, SkipReason),
    }

    impl JobEvent {
        pub fn job_id(&self) -> &JobId {
            match self {
                Self::Start(id, ..)
                | Self::Stop(id, ..)
                | Self::Error(id, ..)
                | Self::Skipped(id, ..) => id,
            }
        }
    }
}

pub use v1 as latest;

pub mod v1 {
    use super::*;

    pub use super::v0::{Attributed, Event, JobEvent, SessionRequest};

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[allow(clippy::large_enum_variant)]
    pub enum Message {
        Request(Request),
        Event(BaseboardId, Event),
    }

    impl From<Message> for VersionedMessage {
        fn from(message: Message) -> Self {
            Self::V1(message)
        }
    }

    impl Versioned for Message {
        const VERSION: u16 = 1;
    }

    impl Wire for Message {
        type Previous = v0::Message;
    }

    impl From<v0::Message> for Message {
        fn from(message: v0::Message) -> Self {
            use v0::Message::*;
            match message {
                Request(request) => Self::Request(request.into()),
                Event(baseboard, event) => Self::Event(baseboard, event),
            }
        }
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    pub enum Request {
        Session(Box<Attributed<SessionRequest>>),
        Job(Box<Attributed<JobRequest>>),
    }

    impl Request {
        pub fn session(actor: KeyId, request: SessionRequest) -> Self {
            Self::Session(Box::new(Attributed { actor, request }))
        }

        pub fn job(actor: KeyId, request: JobRequest) -> Self {
            Self::Job(Box::new(Attributed { actor, request }))
        }

        pub fn actor(&self) -> &KeyId {
            match self {
                Self::Session(r) => r.as_parts().0,
                Self::Job(r) => r.as_parts().0,
            }
        }

        pub fn kind(&self) -> &'static str {
            match self {
                Self::Session(r) => match r.request {
                    SessionRequest::Stop(_) => "session stop",
                    SessionRequest::Skip(..) => "session skip",
                    SessionRequest::Allow(..) => "session allow",
                    SessionRequest::Deny(..) => "session deny",
                },
                Self::Job(r) => match r.request {
                    JobRequest::Start(..) => "job start",
                    JobRequest::Stop(_) => "job stop",
                },
            }
        }
    }

    impl From<v0::Request> for Request {
        fn from(request: v0::Request) -> Self {
            use v0::Request::*;
            match request {
                Session(request) => Self::Session(request),
                Job(request) => {
                    let Attributed { actor, request } = *request;
                    Self::job(actor, request.into())
                }
            }
        }
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[allow(clippy::large_enum_variant)]
    pub enum JobRequest {
        Start(
            SignedJob,
            JobStartParams,
            BTreeSet<BaseboardId>,
            Option<SessionPreimage>,
        ),
        Stop(JobId),
    }

    impl From<v0::JobRequest> for JobRequest {
        fn from(request: v0::JobRequest) -> Self {
            use v0::JobRequest::*;
            match request {
                Start(job, params, sleds, preimage) => {
                    Self::Start(job, params.into(), sleds, preimage)
                }
                Stop(job_id) => Self::Stop(job_id),
            }
        }
    }

    /// Job parameters _not_ specified in the signed job request.
    #[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(default)]
    pub struct JobStartParams {
        #[serde(flatten, deserialize_with = "JobLimits::deserialize_lenient")]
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
    }

    impl From<v0::JobStartParams> for JobStartParams {
        fn from(params: v0::JobStartParams) -> Self {
            let v0::JobStartParams {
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
}

#[cfg(test)]
mod wire_format {
    use std::collections::BTreeSet;
    use std::env;
    use std::fs::{read, read_dir, write};

    use sush_common::hash::hash;
    use sush_common::jobs::{
        JobMode, JobStartRequest, SessionSeq, SessionSignerNonce, SessionSushNonce,
    };
    use sush_common::keys::{EncodedSignature, Signed};

    use super::v1::*;
    use super::*;

    /// Serialize a message as rumors does (CBOR) and compare against
    /// the snapshot in `tests/output/`, or rewrite it under
    /// `EXPECTORATE=overwrite`.
    ///
    /// If this test fails, STOP! You have changed the gossip wire
    /// format! Renaming a type, field, or variant (or editing any
    /// struct these messages contain) silently changes how *old* bytes
    /// decode. Either revert the schema change or introduce a new
    /// [`VersionedMessage`] variant and re-pin the snapshots.
    #[track_caller]
    fn assert_wire_format(name: &str, message: VersionedMessage) {
        let mut bytes = Vec::new();
        into_cbor(&message, &mut bytes).unwrap();
        let path = format!("tests/output/{name}.bin");
        if env::var("EXPECTORATE").as_deref() == Ok("overwrite") {
            write(&path, &bytes).unwrap();
        } else {
            let expected = read(&path).expect("missing snapshot");
            assert_eq!(bytes, expected, "gossip wire format changed: {bytes:02x?}");
        }
        let decoded: VersionedMessage = from_cbor(bytes.as_slice()).unwrap();
        assert_eq!(decoded, message, "wire format should round-trip");
    }

    fn sid(name: &str) -> SessionId {
        name.parse().unwrap()
    }

    fn key(name: &str) -> KeyId {
        name.parse().unwrap()
    }

    /// Maps every message to the snapshot pinning its variant. No
    /// wildcard arms over this module's enums or [`SkipReason`]:
    /// adding a variant fails compilation here until it is named,
    /// built in [`samples`], and its snapshot pinned. Payload enums
    /// with many variants ([`ProcessError`]) are sampled
    /// representatively instead.
    fn snapshot_name(message: &Message) -> &'static str {
        match message {
            Message::Request(Request::Session(r)) => match &r.request {
                SessionRequest::Stop(_) => "session-stop-request",
                SessionRequest::Skip(..) => "session-skip-request",
                SessionRequest::Allow(..) => "session-allow-request",
                SessionRequest::Deny(..) => "session-deny-request",
            },
            Message::Request(Request::Job(r)) => match &r.request {
                JobRequest::Start(_, _, _, Some(_)) => "job-start-first-request",
                JobRequest::Start(_, params, _, None) if params.term.is_some() => {
                    "job-start-interactive-request"
                }
                JobRequest::Start(_, _, _, None) => "job-start-request",
                JobRequest::Stop(_) => "job-stop-request",
            },
            Message::Event(_, event) => match event {
                Event::Version(_) => "version-event",
                Event::Job(JobEvent::Start(..)) => "job-start-event",
                Event::Job(JobEvent::Stop(..)) => "job-stop-event",
                Event::Job(JobEvent::Error(_, _, ProcessError::Interrupted)) => {
                    "job-interrupted-event"
                }
                Event::Job(JobEvent::Error(..)) => "job-error-event",
                Event::Job(JobEvent::Skipped(_, _, reason)) => match reason {
                    SkipReason::SessionSuperseded => "job-skipped-event",
                    SkipReason::SessionEnded => "session-ended-skip-event",
                    SkipReason::NotTargeted => "not-targeted-skip-event",
                    SkipReason::CubbyUnknown => "cubby-unknown-skip-event",
                },
            },
        }
    }

    /// One sample per leaf of [`snapshot_name`]'s match, the inputs
    /// to [`wire_formats`]. Samples are built in the oldest format so
    /// that every format can be pinned by converting them up.
    fn samples() -> Vec<v0::Message> {
        use v0::{JobRequest, JobStartParams, Message, Request};

        let actor = || key("zoo-zero");
        let session = sid("abandon-ability");
        let attach = key("able-about");
        let long_job: JobId = "abandon-abandon-abandon-abandon-abandon-abandon-abandon-ability"
            .parse()
            .unwrap();
        let long_session = sid("bamboo-bamboo-bamboo-bamboo-bamboo-bamboo-bamboo-banana");
        let when = DateTime::from_timestamp(1_756_252_800, 0).unwrap();
        let skip_when = "2026-09-04T20:00:00Z".parse().unwrap();
        let skip_job: JobId = "zoo-zero".parse().unwrap();
        let baseboard = BaseboardId {
            part_number: "913-0000019".to_string(),
            serial_number: "BRM42220030".to_string(),
        };
        let other = BaseboardId {
            part_number: "913-0000019".to_string(),
            serial_number: "BRM42220031".to_string(),
        };
        let signature = EncodedSignature::P384 {
            r: "abandon".parse().unwrap(),
            s: "zoo".parse().unwrap(),
        };

        let batch = Signed::new(
            JobStartRequest::new(
                long_job,
                long_session,
                "echo hello",
                JobMode::Batch,
                "14,16".parse().unwrap(),
            ),
            actor(),
            signature.clone(),
        );
        let interactive = Signed::new(
            JobStartRequest::new(
                long_job,
                long_session,
                "bash",
                JobMode::Interactive,
                "14".parse().unwrap(),
            ),
            actor(),
            signature,
        );
        let interactive_params = JobStartParams {
            term: Some("vt100".to_string()),
            rows: Some(24),
            cols: Some(80),
            wait: JobWait::Start,
            ..Default::default()
        };

        let output = JobOutputState {
            stdout_len: 22,
            stderr_len: 0,
            stdout_hash: hash(b"all pools are healthy\n").into(),
            stderr_hash: hash(b"").into(),
        };
        let preimage = SessionPreimage {
            baseboard: baseboard.clone(),
            sush_nonce: SessionSushNonce::from_be_bytes([0x11; 16]),
            signer_nonce: SessionSignerNonce::from_be_bytes([0x22; 16]),
            seq: SessionSeq::from_unix_millis(1_760_000_000_000).unwrap(),
        };

        vec![
            Message::Request(Request::session(actor(), SessionRequest::Stop(session))),
            Message::Request(Request::session(
                actor(),
                SessionRequest::Skip(long_session, long_job),
            )),
            Message::Request(Request::session(
                actor(),
                SessionRequest::Allow(session, attach.clone(), Access::ReadWrite),
            )),
            Message::Request(Request::session(
                actor(),
                SessionRequest::Deny(session, attach),
            )),
            Message::Request(Request::job(
                actor(),
                JobRequest::Start(
                    batch.clone(),
                    JobStartParams::default(),
                    BTreeSet::from([baseboard.clone(), other.clone()]),
                    None,
                ),
            )),
            Message::Request(Request::job(
                actor(),
                JobRequest::Start(
                    batch,
                    JobStartParams::default(),
                    BTreeSet::from([baseboard.clone(), other.clone()]),
                    Some(preimage),
                ),
            )),
            Message::Request(Request::job(
                actor(),
                JobRequest::Start(
                    interactive,
                    interactive_params,
                    BTreeSet::from([baseboard.clone()]),
                    None,
                ),
            )),
            Message::Request(Request::job(actor(), JobRequest::Stop(long_job))),
            Message::Event(
                baseboard.clone(),
                Event::Version(VersionInfo {
                    version: "0.1.0".to_string(),
                    commit: "f078e863b17359031de072222bb631270f2d5157".to_string(),
                }),
            ),
            Message::Event(
                baseboard.clone(),
                Event::Job(JobEvent::Start(long_job, when)),
            ),
            Message::Event(
                baseboard.clone(),
                Event::Job(JobEvent::Stop(long_job, when, Ok(0), output)),
            ),
            Message::Event(
                baseboard.clone(),
                Event::Job(JobEvent::Error(
                    long_job,
                    when,
                    ProcessError::InvalidJob("interactive jobs cannot stream".to_string()),
                )),
            ),
            Message::Event(
                baseboard.clone(),
                Event::Job(JobEvent::Error(long_job, when, ProcessError::Interrupted)),
            ),
            Message::Event(
                baseboard.clone(),
                Event::Job(JobEvent::Skipped(
                    skip_job,
                    skip_when,
                    SkipReason::SessionSuperseded,
                )),
            ),
            Message::Event(
                baseboard.clone(),
                Event::Job(JobEvent::Skipped(
                    skip_job,
                    skip_when,
                    SkipReason::SessionEnded,
                )),
            ),
            Message::Event(
                baseboard.clone(),
                Event::Job(JobEvent::Skipped(
                    skip_job,
                    skip_when,
                    SkipReason::NotTargeted,
                )),
            ),
            Message::Event(
                baseboard,
                Event::Job(JobEvent::Skipped(
                    skip_job,
                    skip_when,
                    SkipReason::CubbyUnknown,
                )),
            ),
        ]
    }

    /// Every sample round-trips against its pinned snapshot in each
    /// format, and the snapshot directory holds exactly the pinned set,
    /// so a deleted variant cannot leave a stale snapshot behind.
    #[test]
    fn wire_formats() {
        // The boundary module pins its record formats in the same
        // directory.
        let mut expected = BTreeSet::from(["boundary-record-v1.bin".to_string()]);
        for v0 in samples() {
            let v1 = Message::from(v0.clone());
            let name = snapshot_name(&v1);
            assert!(
                expected.insert(format!("{name}.bin")),
                "two samples hit the same arm: {name}"
            );
            expected.insert(format!("{name}-v1.bin"));
            assert_wire_format(name, v0.into());
            assert_wire_format(&format!("{name}-v1"), v1.into());
        }
        let present: BTreeSet<String> = read_dir("tests/output")
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(present, expected, "tests/output and the samples disagree");
    }

    /// A message from a newer build decodes as `Unknown` instead of
    /// failing at the wire boundary, cannot be sent, and corruption
    /// still fails.
    #[test]
    fn unknown_version_tolerated() {
        let newer = Value::Map(vec![(
            Value::Text("V2".to_string()),
            Value::Map(vec![(
                Value::Text("frob".to_string()),
                Value::Integer(3.into()),
            )]),
        )]);
        let mut bytes = Vec::new();
        into_cbor(&newer, &mut bytes).unwrap();
        let decoded: VersionedMessage = from_cbor(bytes.as_slice()).unwrap();
        assert!(matches!(&decoded, VersionedMessage::Unknown { version, .. } if version == "V2"));

        // Rumors panics when a message fails to serialize, so this
        // must not fail, and it must emit what was received.
        let mut resent = Vec::new();
        into_cbor(&decoded, &mut resent).unwrap();
        assert_eq!(resent, bytes);

        let corrupt: Result<VersionedMessage, _> = from_cbor([0x01].as_slice());
        assert!(corrupt.is_err());
    }
}
