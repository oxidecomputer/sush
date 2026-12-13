// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Support Shell commands.
//!
//! May be executed via either the main CLI or the interactive REPL.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::env::args_os;
use std::fs::{File, OpenOptions, read};
use std::io::{self, Seek as _, SeekFrom, Write as _, stdin};
use std::net::SocketAddr;
use std::num::{NonZeroU8, NonZeroU64};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::str::FromStr;
use std::time::Duration;

use async_recursion::async_recursion;
use bytesize::ByteSize;
use clap::{CommandFactory as _, FromArgMatches as _, Parser, Subcommand};
use futures::future::{Fuse, FusedFuture as _};
use futures::stream;
use futures::{FutureExt as _, StreamExt as _};
use http::header::WWW_AUTHENTICATE;
use http::status::StatusCode;
use memmap2::Mmap;
use progenitor_client::ResponseValue;
use reqwest::Upgraded;
use rustix::termios::tcgetwinsize;
use sled_hardware_types::BaseboardId;
use sush_common::hash::{Hasher, hash};
use thiserror::Error;
use tokio::signal::ctrl_c;
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::{MissedTickBehavior, interval, sleep};
use tokio::{pin, select};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::error::Error as WebSocketError;
use tokio_tungstenite::tungstenite::protocol::Role;
use x509_cert::Certificate;
use x509_cert::der::DecodePem as _;

use sush_api::{ErrorCode, JobStartBody, JobWait, SessionDetails};
use sush_common::authn::{
    AuthnError, Challenge, ChallengeResponse, Credentials, Identity, RequestKey,
};
use sush_common::interactive::{InteractiveJobError, InteractiveJobMessage};
use sush_common::jobs::JobOutputStream::{self, Stderr, Stdout};
use sush_common::jobs::{
    Access, JobId, JobLimits, JobMode, JobOutputHash, JobOutputState, JobRecord, JobStartRequest,
    JobStatus, JobStatusMap, ProcessError, Session, SessionClientNonce, SessionId, SessionSeq,
    SessionSignerNonce, SessionSushNonce, SessionView, SignedJob, SkipReason,
};
use sush_common::keys::{KeyError, KeyId, Signer as _};
use sush_common::targets::{SledId, Target};
use sush_common::version::VersionInfo;

use crate::ByteStream;
use crate::config::{ConfigError, SuppliedOptions, parse_and_merge_config};
use crate::context::{
    Authz, CommandContext, OutputFormat, SessionJob, StartedDisplay, StatusDisplayStyle,
};
use crate::identity::{IdentityError, SshAgentConnection};
use crate::interactive::interactive_job;
#[cfg(feature = "permslip")]
use crate::permslip::{PermslipAuthn, PermslipError, PermslipSigner};
use crate::repl::Repl;
use crate::tls;
use crate::tunnel::{Tunnel, TunnelError};
use crate::types::Error as ApiError;
use crate::{AuthzSigner, Client, Error as ClientError};

// Names of environment variables for argument defaults
// (to prevent mispellings).
#[cfg(feature = "permslip")]
pub const PERMSLIP_URL: &str = "PERMSLIP_URL";
pub const SSH_AUTH_SOCK: &str = "SSH_AUTH_SOCK";
pub const SUSH_CONFIG: &str = "SUSH_CONFIG";
pub const SUSH_JOB_ID: &str = "SUSH_JOB_ID";
pub const SUSH_KEY_ID: &str = "SUSH_KEY_ID";
pub const SUSH_MAX_CPU: &str = "SUSH_MAX_CPU";
pub const SUSH_MAX_MEM: &str = "SUSH_MAX_MEM";
pub const SUSH_MAX_FSIZE: &str = "SUSH_MAX_FSIZE";
#[cfg(feature = "permslip")]
pub const SUSH_PERMSLIP_KEY: &str = "SUSH_PERMSLIP_KEY";
#[cfg(feature = "permslip")]
pub const SUSH_PERMSLIP_SSH: &str = "SUSH_PERMSLIP_SSH";
pub const SUSH_PROFILE: &str = "SUSH_PROFILE";
pub const SUSH_OUTPUT_FORMAT: &str = "SUSH_OUTPUT_FORMAT";
pub const SUSH_NEXUS: &str = "SUSH_NEXUS";
pub const SUSH_NEXUS_RESOLVE: &str = "SUSH_NEXUS_RESOLVE";
pub const SUSH_NEXUS_ROOT: &str = "SUSH_NEXUS_ROOT";
pub const SUSH_NEXUS_TOKEN: &str = "SUSH_NEXUS_TOKEN";
pub const SUSH_PROXY_ROOT: &str = "SUSH_PROXY_ROOT";
pub const SUSH_RACK: &str = "SUSH_RACK";
pub const SUSH_URL: &str = "SUSH_URL";

/// Default chunk size for parallel downloads of large output.
const DEFAULT_CHUNK_SIZE: ByteSize = ByteSize::mib(32);

/// Default number of simultaneous downloads for large output.
const PARALLEL_CHUNKS: NonZeroU8 = NonZeroU8::new(8).unwrap();

/// Most simultaneous downloads allowed (see [`parallel_chunks`]).
const MAX_PARALLEL_CHUNKS: NonZeroU8 = NonZeroU8::new(64).unwrap();

// Job polling and spinner update intervals.
const JOB_STOP_RETRY_INTERVAL: Duration = Duration::from_millis(100);

#[cfg(feature = "permslip")]
const SIGNING_UPDATE_INTERVAL: Duration = Duration::from_millis(100);

/// Properties of client commands.
trait ClientCommandProperties {
    /// Whether a command contacts the server.
    fn is_online(&self) -> bool {
        true
    }

    /// Whether a command handles SIGINT itself.
    fn handles_sigint(&self) -> bool {
        false
    }
}

/// An omitted subcommand has the properties of its default.
impl<T: ClientCommandProperties + Default> ClientCommandProperties for Option<T> {
    fn is_online(&self) -> bool {
        match self {
            Some(command) => command.is_online(),
            None => T::default().is_online(),
        }
    }

    fn handles_sigint(&self) -> bool {
        match self {
            Some(command) => command.handles_sigint(),
            None => T::default().handles_sigint(),
        }
    }
}

/// Process limits for job execution.
#[derive(Clone, Debug, Parser)]
pub struct LimitArgs {
    /// Maximum CPU use in seconds.
    #[arg(long, env = SUSH_MAX_CPU)]
    pub max_cpu: Option<u64>,

    /// Maximum size of address space in bytes.
    #[arg(long, env = SUSH_MAX_MEM)]
    pub max_mem: Option<u64>,

    /// Maximum file size in bytes.
    #[arg(long, env = SUSH_MAX_FSIZE)]
    pub max_fsize: Option<u64>,
}

impl LimitArgs {
    pub fn as_limits(&self) -> JobLimits {
        let Self {
            max_cpu,
            max_mem,
            max_fsize,
        } = self;
        let defaults = JobLimits::default();
        JobLimits {
            max_cpu: max_cpu.unwrap_or(defaults.max_cpu),
            max_mem: max_mem.unwrap_or(defaults.max_mem),
            max_fsize: max_fsize.unwrap_or(defaults.max_fsize),
        }
    }
}

/// Optional global arguments, i.e., ones that apply to every command.
#[derive(Clone, Debug, Default, Parser)]
pub struct GlobalArgs {
    /// Configuration file, defaults to XDG config `sush/sush.toml`
    #[arg(long, env = SUSH_CONFIG, value_name = "TOML")]
    #[clap(global = true)]
    pub config: Option<PathBuf>,

    /// Configuration profile
    #[arg(long, env = SUSH_PROFILE, value_name = "NAME")]
    #[clap(global = true)]
    pub profile: Option<String>,

    /// Output format
    #[arg(long,
          env = SUSH_OUTPUT_FORMAT,
          default_value = "text",
          value_name = "FORMAT",
          value_enum)]
    #[clap(global = true)]
    pub output: Option<OutputFormat>,

    /// Shortcut for `--output=json`
    #[arg(short, long, default_value_t = false, conflicts_with_all = ["text", "output"])]
    #[clap(global = true)]
    pub json: bool,

    /// Shortcut for `--output=text`
    #[arg(short, long, default_value_t = false, conflicts_with_all = ["json", "output"])]
    #[clap(global = true)]
    pub text: bool,

    /// Support Shell HTTP API address for online mode
    #[arg(short, long, env = SUSH_URL, value_parser = parse_url_arg)]
    #[clap(global = true)]
    pub url: Option<String>,

    /// Nexus URL to tunnel through instead of a tech port URL
    #[arg(long, env = SUSH_NEXUS, conflicts_with_all = ["url", "offline"])]
    #[clap(global = true)]
    pub nexus: Option<String>,

    /// Token authenticating the tunnel to Nexus
    #[arg(long, env = SUSH_NEXUS_TOKEN, hide_env_values = true)]
    #[clap(global = true)]
    pub nexus_token: Option<String>,

    /// PEM roots that Nexus's TLS certificate must chain to
    #[arg(long = "nexus-root", env = SUSH_NEXUS_ROOT, value_name = "PEM")]
    #[clap(global = true)]
    pub nexus_roots: Vec<PathBuf>,

    /// Dial Nexus at this address instead of resolving its URL's
    /// host, which still names the server for TLS (like curl
    /// --resolve, for racks whose DNS is not yet populated)
    #[arg(long, env = SUSH_NEXUS_RESOLVE, value_name = "IP:PORT")]
    #[clap(global = true)]
    pub nexus_resolve: Option<SocketAddr>,

    /// ID of the rack to tunnel to (try `oxide system hardware rack list`)
    #[arg(long, env = SUSH_RACK, value_name = "UUID")]
    #[clap(global = true)]
    pub rack: Option<String>,

    /// PEM roots that a proxy's TLS certificate must chain to,
    /// replacing the baked-in platform identity roots.
    #[arg(long = "proxy-root", env = SUSH_PROXY_ROOT, value_name = "PEM")]
    #[clap(global = true)]
    pub proxy_roots: Vec<PathBuf>,

    /// Offline mode, i.e., job signing only
    #[arg(long, default_value_t = false, conflicts_with = "url")]
    #[clap(global = true)]
    pub offline: bool,

    /// Authenticate to the signing service with the SSH agent key
    /// named by SUSH_KEY_ID instead of a Google session.
    #[cfg(feature = "permslip")]
    #[arg(long, env = SUSH_PERMSLIP_SSH, default_value_t = false)]
    #[clap(global = true)]
    pub permslip_ssh: bool,

    /// Path to the SSH authentication agent Unix-domain socket.
    #[arg(long, env = SSH_AUTH_SOCK)]
    #[clap(global = true)]
    pub ssh_auth_sock: Option<String>,

    /// Authenticate as this SSH identity (try `iam -l` for a list).
    #[arg(short, long, env = SUSH_KEY_ID)]
    #[clap(global = true)]
    pub ssh_key_id: Option<KeyId>,

    /// Options explicitly supplied on the command line. For REPL
    /// bookkeeping only.
    #[arg(skip)]
    pub supplied: SuppliedOptions,
}

impl GlobalArgs {
    pub fn output_format(&self) -> Option<OutputFormat> {
        if self.json {
            Some(OutputFormat::Json)
        } else if self.text {
            Some(OutputFormat::Text)
        } else {
            self.output
        }
    }
}

#[derive(Debug, Parser)]
#[clap(name = "Oxide Support Shell")]
#[clap(author = "Oxide Computer Company")]
#[clap(about, version = sush_common::version::LONG_VERSION)]
pub struct ClientArgs {
    #[clap(flatten)]
    globals: GlobalArgs,

    #[clap(subcommand)]
    command: Option<ClientCommand>,
}

impl ClientArgs {
    /// Parse the process arguments, taking defaults from the
    /// configuration file. Exits on a parse error, like clap.
    pub fn parse_and_merge_config() -> Result<Self, CommandError> {
        let command = Self::command();
        match parse_and_merge_config(command.clone(), args_os()) {
            Ok(matches) => {
                let mut args =
                    Self::from_arg_matches(&matches).unwrap_or_else(|error| error.exit());
                args.globals.supplied = SuppliedOptions::from_matches(&command, &matches);
                Ok(args)
            }
            Err(CommandError::Clap(error)) => error.exit(),
            Err(error) => Err(error),
        }
    }

    pub async fn execute(&mut self, ctx: &mut impl CommandContext) -> Result<(), CommandError> {
        ctx.set_globals(self.globals.clone());
        self.command.clone().unwrap_or_default().execute(ctx).await
    }
}

/// Arguments for `job-stdout` and `job-stderr`.
#[derive(Clone, Debug, Parser)]
pub struct JobOutputArgs {
    /// The job whose output should be fetched.
    #[clap(env = SUSH_JOB_ID)]
    job_id: Option<JobId>,

    /// Job output is binary, not UTF-8 encoded text.
    #[arg(short, long, default_value_t = false, conflicts_with = "file")]
    binary: bool,

    /// File that output should be written to.
    #[arg(short, long)]
    file: Option<PathBuf>,

    /// Overwrite output file if it exists.
    #[arg(long, requires = "file")]
    force: bool,

    /// Chunk size for parallel downloads of large output.
    #[arg(short, long, default_value_t = DEFAULT_CHUNK_SIZE, requires = "file")]
    chunk_size: ByteSize,

    /// Number of simultaneous downloads for large output [max: 64].
    #[arg(short, long,
          default_value_t = PARALLEL_CHUNKS,
          requires = "file",
          value_parser = parallel_chunks)]
    parallel: NonZeroU8,
}

/// Parse and bound `--parallel`. The ceiling keeps a download's
/// in-flight spread comfortably inside the server's sequence window
/// (see [`sush_common::authn::SEQ_WINDOW`]).
fn parallel_chunks(s: &str) -> Result<NonZeroU8, String> {
    let n: NonZeroU8 = s
        .parse()
        .map_err(|_| String::from("expected a count from 1 to 64"))?;
    if n > MAX_PARALLEL_CHUNKS {
        return Err(format!(
            "at most {MAX_PARALLEL_CHUNKS} simultaneous downloads"
        ));
    }
    Ok(n)
}

/// Parse a URL argument for clap, trimming whitespace and trailing
/// slashes.
fn parse_url_arg(s: &str) -> Result<String, Infallible> {
    Ok(s.trim().trim_end_matches('/').to_string())
}

/// Support Shell job management command
#[derive(Clone, Debug, Default, Subcommand)]
pub enum ClientCommand {
    /// Job-signing certificate management.
    Cert {
        #[clap(subcommand)]
        command: CertCommand,
    },

    /// Identity and access management.
    #[clap(alias = "whoami")]
    Iam {
        #[clap(subcommand)]
        command: Option<IdentityCommand>,
    },

    /// Session management.
    Session {
        #[clap(subcommand)]
        command: Option<SessionCommand>,
    },

    /// Job management.
    Job {
        #[clap(subcommand)]
        command: JobCommand,
    },

    /// Set options for later commands.
    ///
    /// Each option replaces any earlier or conflicting one. Also reload
    /// the config file and show the current options.
    Set {
        #[clap(flatten)]
        args: GlobalArgs,
    },

    /// Unset options supplied earlier.
    Unset {
        /// The long names of the options to unset, without the leading `--`.
        #[arg(required = true, value_name = "OPTION")]
        options: Vec<String>,
    },

    /// Start an interactive REPL (the default).
    #[clap(alias = "repl")]
    #[default]
    Shell,

    /// Report client and sled build versions.
    Version,

    /// Leave the interactive REPL.
    #[clap(alias = "exit")]
    Quit,
}

#[derive(Clone, Debug, Subcommand)]
pub enum CertCommand {
    /// Get the certificate chain that validates a key, in root-to-leaf order.
    Chain {
        key_id: KeyId,

        /// Trusted root certificates (PEM) to verify the chain against.
        /// Without any, only the chain's internal consistency is checked.
        #[arg(long = "root-cert")]
        root_certs: Vec<PathBuf>,
    },
}

impl ClientCommandProperties for CertCommand {}

#[derive(Clone, Debug, Default, Subcommand)]
pub enum IdentityCommand {
    /// List available local SSH agent identities.
    /// Does not communicate with the server.
    #[command(short_flag = 'l')]
    Available,

    /// List SSH identities registered with the server.
    List,

    /// Log in to the server as an SSH identity.
    #[default]
    Login,
}

impl ClientCommandProperties for IdentityCommand {
    fn is_online(&self) -> bool {
        !matches!(self, Self::Available)
    }
}

#[derive(Clone, Debug, Subcommand)]
pub enum SessionCommand {
    /// Grant an identity access to a session.
    Allow {
        /// The identity to grant access to (try `iam` for your own).
        key_id: KeyId,

        /// The session to grant access to. Defaults to the current session.
        #[arg(long)]
        session: Option<SessionId>,

        /// Grant read-write access (start/stop jobs and type into interactive jobs).
        #[arg(short, long)]
        write: bool,
    },

    /// Attach to a current support session.
    Attach {
        session_id: Option<SessionId>,

        /// Reset the chain position of an already-attached session.
        #[arg(short, long)]
        force: bool,
    },

    /// Withdraw access to a session.
    Deny {
        /// The identity to withdraw access from.
        key_id: KeyId,

        /// The session to withdraw access to. Defaults to the current session.
        #[arg(long)]
        session: Option<SessionId>,
    },

    /// Create a session with the signing service from `session start-params`.
    #[cfg(feature = "permslip")]
    Create {
        /// The baseboard ID of the sled that generated the nonce.
        #[arg(value_parser = parse_baseboard_id)]
        baseboard_id: BaseboardId,

        /// The sush nonce from `session start-params`.
        nonce: SessionSushNonce,

        /// Use `permslip` to sign sessions and jobs with this key name.
        #[arg(short, long, env = SUSH_PERMSLIP_KEY, value_name = "KEY_NAME")]
        permslip_key: Option<String>,

        /// The `permslip` server to contact for signing.
        #[arg(long, env = PERMSLIP_URL, value_name = "URL", value_parser = parse_url_arg)]
        permslip_url: Option<String>,
    },

    /// Get the parameters to send to the signer server to start a session.
    StartParams {
        /// Supersede an active session without asking.
        #[arg(short, long)]
        force: bool,
    },

    /// Start a new support session.
    Start {
        /// The session to start.
        #[arg(requires = "nonce")]
        session_id: Option<SessionId>,

        /// The signer nonce for the session.
        #[arg(requires = "seq")]
        nonce: Option<SessionSignerNonce>,

        /// The session sequence number assigned by the signing server.
        seq: Option<SessionSeq>,

        /// Use `permslip` to sign sessions and jobs with this key name.
        #[cfg(feature = "permslip")]
        #[arg(short, long, env = SUSH_PERMSLIP_KEY, value_name = "KEY_NAME")]
        permslip_key: Option<String>,

        /// The `permslip` server to contact for signing.
        #[cfg(feature = "permslip")]
        #[arg(long, env = PERMSLIP_URL, value_name = "URL", value_parser = parse_url_arg)]
        permslip_url: Option<String>,

        /// Supersede an active session without asking.
        #[arg(short, long)]
        force: bool,
    },

    /// Stop a support session.
    ///
    /// Queued jobs are skipped and running jobs are stopped.
    Stop {
        /// The session to stop.
        session_id: Option<SessionId>,
    },
}

impl Default for SessionCommand {
    fn default() -> Self {
        Self::Attach {
            session_id: None,
            force: false,
        }
    }
}

impl ClientCommandProperties for SessionCommand {}

#[derive(Clone, Debug, Subcommand)]
pub enum JobCommand {
    /// Sign and start a job.
    Start {
        #[clap(flatten)]
        start_args: JobStartArgs,
    },

    /// Stop a (running) job.
    #[clap(alias = "abort")]
    Stop {
        /// The job to abort.
        #[clap(env = SUSH_JOB_ID)]
        job_id: Option<JobId>,
    },

    /// Decline to run a job, burning its ID and advancing the session.
    Skip {
        /// The job to skip. By default, the next job in the current session.
        job_id: Option<JobId>,
    },

    /// Get the status of a started job.
    Status {
        /// The job whose status should be fetched.
        #[clap(env = SUSH_JOB_ID)]
        job_id: Option<JobId>,

        /// Show full per-sled status instead of one line per sled.
        #[arg(short, long)]
        full: bool,

        /// Watch the status until the job settles on every sled.
        #[arg(short, long)]
        wait: bool,
    },

    /// Get the standard output of a job.
    #[clap(alias = "output")]
    Stdout {
        /// The sled from which output should be fetched.
        #[arg(short = 'T', long, default_value = "*")]
        target: TargetArg,

        #[clap(flatten)]
        output: JobOutputArgs,
    },

    /// Get the standard error of a job.
    #[clap(alias = "error")]
    Stderr {
        /// The sled from which output should be fetched.
        #[arg(short = 'T', long, default_value = "*")]
        target: TargetArg,

        #[clap(flatten)]
        output: JobOutputArgs,
    },

    /// Attach to an interactive job.
    Attach {
        /// The interactive job to attach to.
        #[clap(env = SUSH_JOB_ID)]
        job_id: Option<JobId>,

        /// The sled to attach to.
        #[arg(short = 'T', long, default_value = "*")]
        target: TargetArg,
    },

    /// Show status of previously started jobs.
    History {
        /// How many jobs' status to show.
        #[arg(short, long, default_value_t = 100)]
        limit: u32,

        /// Where in the list of jobs to start.
        #[arg(short, long, default_value_t = 0)]
        offset: u32,
    },
}

impl ClientCommandProperties for JobCommand {
    fn handles_sigint(&self) -> bool {
        matches!(self, Self::Start { .. } | Self::Attach { .. })
    }
}

#[derive(Clone, Debug, Parser)]
pub struct JobStartArgs {
    #[clap(flatten)]
    limits: LimitArgs,

    /// The command for the job to run. Passed as an argument to
    /// `bash -c`, so may be an arbitrary bash(1) command or pipeline.
    /// Be sure to quote spaces and characters special to your shell!
    command: Option<String>,

    /// Job output is binary, not UTF-8 encoded text.
    #[arg(short, long, default_value_t = false, conflicts_with = "no_wait")]
    binary: bool,

    /// Run the job with a pseudoterminal and allow attaching to it.
    #[arg(short, long)]
    interactive: bool,

    /// Stream the job's output to an attached client instead of recording it.
    #[arg(short = 'S', long, conflicts_with = "interactive")]
    streaming: bool,

    /// File that streamed output should be written to.
    #[arg(short, long)]
    file: Option<PathBuf>,

    /// Overwrite the output file if it exists.
    #[arg(long, requires = "file")]
    force: bool,

    /// Where the job runs: every sled (`*`), or a comma-separated list
    /// of cubby numbers, baseboard IDs, or bare serial numbers.
    #[arg(short = 'T', long, default_value = "*")]
    target: TargetArg,

    /// Use `permslip` to sign job requests with this key name.
    #[cfg(feature = "permslip")]
    #[arg(short, long, env = SUSH_PERMSLIP_KEY, value_name = "KEY_NAME")]
    permslip_key: Option<String>,

    /// The `permslip` server to contact for signing.
    #[cfg(feature = "permslip")]
    #[arg(long, env = PERMSLIP_URL, value_name = "URL", value_parser = parse_url_arg)]
    permslip_url: Option<String>,

    /// Terminal type for interactive jobs.
    #[arg(long, env = "TERM")]
    term: Option<String>,

    /// Return as soon as the job starts, instead of waiting for it to stop
    /// and showing its output.
    #[arg(short, long, conflicts_with_all = ["interactive", "streaming"])]
    no_wait: bool,
}

impl JobStartArgs {
    /// The signing service URL in a build that can sign. Its absence
    /// means an out-of-band request to the signer (support).
    fn signer_url(&self) -> Option<&str> {
        #[cfg(feature = "permslip")]
        return self.permslip_url.as_deref();
        #[cfg(not(feature = "permslip"))]
        None
    }
}

impl ClientCommandProperties for ClientCommand {
    fn is_online(&self) -> bool {
        match self {
            Self::Cert { command } => command.is_online(),
            Self::Iam { command } => command.is_online(),
            Self::Session { command } => command.is_online(),
            Self::Job { command } => command.is_online(),
            Self::Shell | Self::Version | Self::Set { .. } | Self::Unset { .. } | Self::Quit => {
                false
            }
        }
    }

    fn handles_sigint(&self) -> bool {
        match self {
            Self::Cert { command } => command.handles_sigint(),
            Self::Iam { command } => command.handles_sigint(),
            Self::Session { command } => command.handles_sigint(),
            Self::Job { command } => command.handles_sigint(),
            Self::Shell => true,
            Self::Version | Self::Set { .. } | Self::Unset { .. } | Self::Quit => false,
        }
    }
}

/// Await `future`, or fail with [`CommandError::Cancelled`] on ^C.
async fn cancelable<T, E>(future: impl Future<Output = Result<T, E>>) -> Result<T, CommandError>
where
    CommandError: From<E>,
{
    select! {
        result = future => Ok(result?),
        _ = ctrl_c() => Err(CommandError::Cancelled),
    }
}

impl ClientCommand {
    /// Run the command, letting an interrupt cancel it unless the
    /// command handles SIGINT itself.
    #[async_recursion(?Send)]
    pub async fn execute(self, ctx: &mut impl CommandContext) -> Result<(), CommandError> {
        if self.handles_sigint() {
            self.run(ctx).await
        } else {
            cancelable(self.run(ctx)).await
        }
    }

    async fn run(self, ctx: &mut impl CommandContext) -> Result<(), CommandError> {
        let args = ctx.get_globals();
        if let Some(output) = args.output_format() {
            ctx.set_output_format(output);
        }

        let handle = match self.is_online() {
            true => ctx.client_handle(&args).await?,
            false => None,
        };
        let client = handle.as_ref().map(|handle| handle.client.clone());
        match (self, client) {
            (ClientCommand::Cert { command }, Some(client)) => cert(ctx, &client, command).await,

            (ClientCommand::Iam { command }, client) => {
                iam(
                    ctx,
                    client.as_ref(),
                    &args.ssh_auth_sock,
                    &args.ssh_key_id,
                    command.unwrap_or_default(),
                )
                .await
            }

            (ClientCommand::Session { command }, client) => {
                session(ctx, &client, command.unwrap_or_default()).await
            }

            (ClientCommand::Job { command }, client) => job(ctx, &client, command).await,

            (ClientCommand::Set { args }, _) => ctx.set_options(args.supplied),

            (ClientCommand::Unset { options }, _) => ctx.unset_options(&options),

            (ClientCommand::Shell, _) => {
                Repl::default().run(args.clone()).await?;
                Ok(())
            }

            (ClientCommand::Version, _) => {
                let handle = ctx.client_handle(&args).await.unwrap_or_else(|error| {
                    ctx.command_error(&error);
                    None
                });
                let (server, sleds) = match handle.as_ref().map(|handle| &handle.client) {
                    Some(client) => (
                        Some(client.version().send().await?.into_inner()),
                        client
                            .versions()
                            .send()
                            .await
                            .map(|sleds| sleds.into_inner())
                            .unwrap_or_default(),
                    ),
                    None => (None, Vec::new()),
                };
                ctx.versions(&VersionInfo::current(), server.as_ref(), &sleds);
                Ok(())
            }

            (ClientCommand::Quit, _) => Err(CommandError::Quit),

            (_, None) => Err(CommandError::Offline),
        }
    }
}

/// A client and the tunnel it goes through, if any.
/// Dropping the handle closes the tunnel.
#[derive(Debug)]
pub struct ClientHandle {
    pub client: Client,
    _tunnel: Option<Tunnel>,
}

impl ClientHandle {
    /// Make a client and maybe a tunnel, or nothing if offline.
    pub async fn from_args(
        args: &GlobalArgs,
        signer: AuthzSigner,
    ) -> Result<Option<Self>, CommandError> {
        let (url, tunnel) = match &args.nexus {
            Some(nexus) => {
                let rack = args.rack.as_ref().ok_or(CommandError::MissingRack)?;
                let token = args
                    .nexus_token
                    .as_ref()
                    .ok_or(CommandError::MissingNexusToken)?;
                let tunnel =
                    Tunnel::start(nexus, rack, token, &args.nexus_roots, args.nexus_resolve)
                        .await?;
                (Some(tunnel.url.clone()), Some(tunnel))
            }
            None => (args.url.clone(), None),
        };
        let Some(url) = url else {
            return Ok(None);
        };
        let roots = if args.proxy_roots.is_empty() {
            tls::platform_roots()?
        } else {
            let mut roots = Vec::new();
            for path in &args.proxy_roots {
                let pem = read(path).map_err(|err| CommandError::io(path, err))?;
                roots.push(Certificate::from_pem(&pem)?);
            }
            roots
        };
        let (url, resolve) = tls::descope_url(&url)?;
        let client = Client::new_with_client(&url, tls::client(roots, resolve)?, signer);
        Ok(Some(Self {
            client,
            _tunnel: tunnel,
        }))
    }
}

async fn authenticate<E>(
    ctx: &mut impl CommandContext,
    client: &Client,
    response: ResponseValue<E>,
) -> Result<(Identity, Authz), CommandError> {
    let mut ssh_agent = if let Some(ssh_auth_sock) = &ctx.get_globals().ssh_auth_sock {
        SshAgentConnection::connect(ssh_auth_sock).await?
    } else {
        return Err(CommandError::MissingSshAuthSock);
    };
    let public_key = ssh_agent
        .identity(ctx.get_globals().ssh_key_id.as_ref())
        .await?;
    let challenge = response
        .headers()
        .get(WWW_AUTHENTICATE)
        .ok_or(CommandError::InvalidAuthorization)?
        .to_str()
        .map_err(|_| CommandError::InvalidAuthorization)?
        .parse::<Challenge>()?;
    let key = RequestKey::new();
    let response = ChallengeResponse::new(challenge, key.verifier());
    ctx.please_touch(&public_key)?;
    let signed = cancelable(ssh_agent.sign(response)).await?;
    let verified = signed.verify_with_ssh_public_key(&public_key)?;
    let credentials = Credentials::new(verified);
    let request = client
        .iam()
        .authorization(credentials.to_string())
        .body(public_key.to_string());
    let identity = match request.send().await {
        Ok(identity) => identity.into_inner(),
        Err(error) if error.status() == Some(StatusCode::UNAUTHORIZED) => {
            let server = client.version().send().await.ok().map(|v| v.into_inner());
            return Err(login_refused(server, error.into()));
        }
        Err(error) => return Err(error.into()),
    };
    Ok((identity, Authz::new(credentials, key)))
}

/// Record the agent's key ID, so that requests made before logging
/// in claim it. A server with no proxy in front needs nothing more.
/// If the agent has no key to offer, record nothing, and let the
/// login report why.
async fn claim_key(ctx: &impl CommandContext, signer: &AuthzSigner) {
    if signer.get().is_some() || signer.claim().is_some() {
        return;
    }
    let globals = ctx.get_globals();
    if let Some(ssh_auth_sock) = &globals.ssh_auth_sock
        && let Ok(mut ssh_agent) = SshAgentConnection::connect(ssh_auth_sock).await
        && let Ok(public_key) = ssh_agent.identity(globals.ssh_key_id.as_ref()).await
        && let Ok(key_id) = public_key.key_id()
    {
        signer.set_claim(key_id);
    }
}

/// A refused login usually indicates build skew rather than a bad key.
/// Blame the builds when they differ, otherwise return the server error.
fn login_refused(server: Option<VersionInfo>, error: CommandError) -> CommandError {
    let client = VersionInfo::current();
    match server {
        Some(server) if server.commit != client.commit => {
            CommandError::AuthnBuildMismatch { client, server }
        }
        _ => error,
    }
}

/// Make a request as someone who is logged in, logging in if needed.
/// The client's pre-send hook signs each attempt.
async fn with_login<T, E, Req>(
    ctx: &mut impl CommandContext,
    client: &Client,
    mut make_request: Req,
) -> Result<T, CommandError>
where
    Req: AsyncFnMut() -> Result<T, ClientError<E>>,
    CommandError: From<ClientError<E>>,
{
    let signer = ctx.authz_signer();
    claim_key(ctx, &signer).await;
    let mut generation = signer.generation();
    let mut logged_in = false;
    loop {
        match make_request().await {
            Err(ClientError::ErrorResponse(err))
                if err.status() == StatusCode::UNAUTHORIZED && !logged_in =>
            {
                if let Some(_login) = signer.login_needed(generation).await {
                    let (_identity, authz) = authenticate(ctx, client, err).await?;
                    ctx.set_credentials(Some(authz));
                    logged_in = true;
                }
                generation = signer.generation();
            }
            result => return Ok(result?),
        }
    }
}

async fn iam(
    ctx: &mut impl CommandContext,
    client: Option<&Client>,
    ssh_auth_sock: &Option<String>,
    ssh_key_id: &Option<KeyId>,
    command: IdentityCommand,
) -> Result<(), CommandError> {
    match command {
        IdentityCommand::Available => {
            let mut ssh_agent = if let Some(ssh_auth_sock) = ssh_auth_sock {
                SshAgentConnection::connect(ssh_auth_sock).await?
            } else {
                return Err(CommandError::MissingSshAuthSock);
            };
            let mut keys = Vec::new();
            for key in ssh_agent.list_identities().await? {
                if let Some(key_id) = ssh_key_id
                    && key.key_id()? != *key_id
                {
                    continue;
                }
                keys.push(key);
            }
            ctx.identities(&keys)
        }

        IdentityCommand::List => {
            let client = client.ok_or(CommandError::Offline)?;
            let identities = with_login(ctx, client, async || client.identities().send().await)
                .await?
                .into_inner();
            for identity in identities {
                ctx.iam(&identity)?;
            }
            Ok(())
        }

        IdentityCommand::Login => {
            let client = client.ok_or(CommandError::Offline)?;
            let identity = with_login(ctx, client, async || client.iam().body(None).send().await)
                .await?
                .into_inner();
            ctx.iam(&identity)
        }
    }
}

async fn cert(
    ctx: &mut impl CommandContext,
    client: &Client,
    command: CertCommand,
) -> Result<(), CommandError> {
    match command {
        CertCommand::Chain { key_id, root_certs } => {
            let mut roots = Vec::new();
            for path in &root_certs {
                let pem = read(path).map_err(|err| CommandError::io(path, err))?;
                roots.push(Certificate::from_pem(&pem)?);
            }
            let certs = with_login(ctx, client, async || {
                client.cert_chain().key_id(&key_id).send().await
            })
            .await?
            .into_inner();
            ctx.cert_chain(key_id, &certs, &roots)?;
            Ok(())
        }
    }
}

async fn session(
    ctx: &mut impl CommandContext,
    client: &Option<Client>,
    command: SessionCommand,
) -> Result<(), CommandError> {
    match (command, client) {
        (
            SessionCommand::Attach {
                session_id,
                force: _,
            },
            Some(client),
        ) => {
            let view = with_login(ctx, client, async || client.session().send().await)
                .await?
                .into_inner();
            if session_id.is_none()
                && let SessionJob::First(_) = ctx.session_job()
                && let Some(pending) = ctx.session_id()
            {
                let current = match &view {
                    SessionView::Visible(session) => session.session_id(),
                    SessionView::Hidden(session_id) => *session_id,
                };
                if current != pending {
                    ctx.session_pending(current, pending);
                    return Ok(());
                }
            }
            let session = match view {
                SessionView::Visible(session) => *session,
                SessionView::Hidden(session_id) => {
                    return Err(CommandError::SessionHidden(session_id));
                }
            };
            if let Some(session_id) = session_id
                && session.session_id() != session_id
            {
                return Err(CommandError::MissingSession);
            }
            // The server's session state is authoritative.
            ctx.session_joined(session, true);
            Ok(())
        }

        (
            SessionCommand::Attach {
                session_id: Some(session_id),
                force,
            },
            None,
        ) => {
            ctx.session_joined(Session::new(session_id), force);
            Ok(())
        }

        (SessionCommand::StartParams { force }, Some(client)) => {
            session_start_params(ctx, client, force).await
        }

        #[cfg(feature = "permslip")]
        (
            SessionCommand::Start {
                session_id,
                nonce,
                seq,
                permslip_key,
                permslip_url,
                force,
            },
            Some(client),
        ) => {
            // Creation already announces the session; don't echo it
            // when the start succeeds.
            let (session_id, details, show) =
                if let (Some(session_id), Some(signer_nonce), Some(seq)) = (session_id, nonce, seq)
                {
                    let (baseboard, client_nonce) = ctx
                        .pending_ceremony()
                        .ok_or(CommandError::MissingClientNonce)?;
                    (
                        session_id,
                        SessionDetails {
                            baseboard,
                            client_nonce,
                            signer_nonce,
                            seq,
                        },
                        true,
                    )
                } else {
                    let Some(permslip_url) = permslip_url else {
                        return session_start_params(ctx, client, force).await;
                    };
                    let Some(permslip_key) = permslip_key else {
                        return Err(CommandError::MissingKeyName);
                    };
                    really_supersede(ctx, client, force).await?;
                    let (baseboard_id, nonce) = with_login(ctx, client, async || {
                        Ok((
                            client.target().send().await?.into_inner(),
                            client.server_nonce().send().await?.into_inner(),
                        ))
                    })
                    .await?;
                    let client_nonce = SessionClientNonce::random();
                    let sush_nonce = SessionSushNonce::compute(client_nonce, nonce);
                    let (session_id, signer_nonce, seq) =
                        session_create(ctx, permslip_key, permslip_url, &baseboard_id, sush_nonce)
                            .await?;
                    ctx.session_created(Session::new(session_id), signer_nonce, seq);
                    (
                        session_id,
                        SessionDetails {
                            baseboard: baseboard_id,
                            client_nonce,
                            signer_nonce,
                            seq,
                        },
                        false,
                    )
                };
            ctx.session_started(Session::new(session_id), details, show);
            Ok(())
        }

        #[cfg(feature = "permslip")]
        (
            SessionCommand::Create {
                baseboard_id,
                nonce,
                permslip_key,
                permslip_url,
            },
            _,
        ) => {
            let Some(permslip_url) = permslip_url else {
                return Err(CommandError::MissingPermslipUrl);
            };
            let Some(permslip_key) = permslip_key else {
                return Err(CommandError::MissingKeyName);
            };
            let (session_id, nonce, seq) =
                session_create(ctx, permslip_key, permslip_url, &baseboard_id, nonce).await?;
            ctx.session_created(Session::new(session_id), nonce, seq);
            Ok(())
        }

        #[cfg(not(feature = "permslip"))]
        (
            SessionCommand::Start {
                session_id,
                nonce,
                seq,
                force,
            },
            Some(client),
        ) => {
            // A build that cannot sign is always in the relay flow: a
            // bare start means the start parameters.
            let (Some(session_id), Some(signer_nonce), Some(seq)) = (session_id, nonce, seq) else {
                return session_start_params(ctx, client, force).await;
            };
            let (baseboard, client_nonce) = ctx
                .pending_ceremony()
                .ok_or(CommandError::MissingClientNonce)?;
            let details = SessionDetails {
                baseboard,
                client_nonce,
                signer_nonce,
                seq,
            };
            ctx.session_started(Session::new(session_id), details, true);
            Ok(())
        }

        (
            SessionCommand::Allow {
                key_id,
                session,
                write,
            },
            Some(client),
        ) => {
            let Some(session_id) = session.or(ctx.session_id()) else {
                return Err(CommandError::MissingSession);
            };
            let access = if write {
                Access::ReadWrite
            } else {
                Access::ReadOnly
            };
            with_login(ctx, client, async || {
                client
                    .session_allow()
                    .session_id(session_id)
                    .key_id(key_id.clone())
                    .access(access)
                    .send()
                    .await
            })
            .await?;
            ctx.access_allowed(&key_id, access);
            Ok(())
        }

        (SessionCommand::Deny { key_id, session }, Some(client)) => {
            let Some(session_id) = session.or(ctx.session_id()) else {
                return Err(CommandError::MissingSession);
            };
            with_login(ctx, client, async || {
                client
                    .session_deny()
                    .session_id(session_id)
                    .key_id(key_id.clone())
                    .send()
                    .await
            })
            .await?;
            ctx.access_denied(&key_id);
            Ok(())
        }

        (SessionCommand::Stop { session_id }, Some(client)) => {
            let ctx_session_id = ctx.session_id();
            let Some(session_id) = session_id.as_ref().or(ctx_session_id.as_ref()) else {
                return Err(CommandError::MissingSession);
            };
            with_login(ctx, client, async || {
                client.session_stop().session_id(*session_id).send().await
            })
            .await?;
            ctx.session_stopped(session_id);
            Ok(())
        }

        (_, None) => Err(CommandError::Offline),
    }
}

async fn job(
    ctx: &mut impl CommandContext,
    client: &Option<Client>,
    command: JobCommand,
) -> Result<(), CommandError> {
    match (command, client) {
        // Without a signing service, a bare job start takes a job the
        // signer already signed.
        (JobCommand::Start { start_args }, Some(client))
            if start_args.command.is_none() && start_args.signer_url().is_none() =>
        {
            let job = ctx.read_signed_job()?;
            job_start(ctx, client, job, start_args).await?;
            Ok(())
        }

        (
            JobCommand::Start {
                start_args: JobStartArgs { command: None, .. },
                ..
            },
            Some(_),
        ) => Err(CommandError::MissingCommand),

        // Without a signing service, a command's job start prints the
        // request parameters for the user to relay to support.
        #[cfg(feature = "permslip")]
        (
            JobCommand::Start {
                start_args:
                    ref start_args @ JobStartArgs {
                        command: Some(_),
                        permslip_url: None,
                        ..
                    },
            },
            client,
        ) => {
            let request = cancelable(job_start_request(ctx, client.as_ref(), start_args)).await?;
            ctx.job_start_params(&request);
            Ok(())
        }

        // A build that cannot sign prints the request parameters for
        // the user to relay to support.
        #[cfg(not(feature = "permslip"))]
        (
            JobCommand::Start {
                start_args:
                    ref start_args @ JobStartArgs {
                        command: Some(_), ..
                    },
            },
            client,
        ) => {
            let request = cancelable(job_start_request(ctx, client.as_ref(), start_args)).await?;
            ctx.job_start_params(&request);
            Ok(())
        }

        #[cfg(feature = "permslip")]
        (
            JobCommand::Start {
                start_args:
                    JobStartArgs {
                        permslip_key: None, ..
                    },
                ..
            },
            Some(_),
        ) => Err(CommandError::MissingKeyName),

        #[cfg(feature = "permslip")]
        (
            JobCommand::Start {
                start_args:
                    ref start_args @ JobStartArgs {
                        permslip_key: Some(ref key_name),
                        permslip_url: Some(ref permslip_url),
                        ..
                    },
            },
            client,
        ) => {
            let request = cancelable(job_start_request(ctx, client.as_ref(), start_args)).await?;
            let job_id = request.job_id;
            let mut signer = cancelable(permslip_signer(ctx, key_name, permslip_url)).await?;
            let mut interval = interval(SIGNING_UPDATE_INTERVAL);
            interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
            let sign = signer.sign_job_request(request);
            pin!(sign);
            ctx.job_signing_started(&job_id);
            let mut sigint = signal(SignalKind::interrupt())?;
            let job = loop {
                select! {
                    job = &mut sign => {
                        ctx.job_signing_finished(&job_id, job.is_ok());
                        break job?;
                    }
                    _ = interval.tick() => ctx.job_signing_update(&job_id),
                    _ = sigint.recv() => {
                        ctx.job_signing_finished(&job_id, false);
                        return Err(CommandError::Cancelled);
                    }
                }
            };
            if let Some(client) = client {
                ctx.job_signed(&job, false);
                let job_id = *job.job_id();
                match job_start(ctx, client, job, start_args.to_owned()).await {
                    Err(error)
                        if !matches!(error, CommandError::Session(_))
                            && ctx.next_job_id().ok() == Some(job_id) =>
                    {
                        let error = Box::new(error);
                        Err(match ctx.session_job() {
                            SessionJob::First(_) => CommandError::FirstJobNotStarted(job_id, error),
                            SessionJob::Subsequent => CommandError::JobNotStarted(job_id, error),
                        })
                    }
                    result => result,
                }
            } else {
                ctx.job_signed(&job, true);
                ctx.job_started(&job, None, StartedDisplay::None);
                Ok(())
            }
        }

        (JobCommand::Stop { job_id }, Some(client)) => {
            let job_id = job_id_or_last(ctx, job_id)?;
            job_stop(ctx, client, &job_id, None).await?;
            ctx.job_stopped(&job_id);
            Ok(())
        }

        // Offline skips advance only the local session, keeping the
        // signer's chain in step with a rack that skipped.
        (JobCommand::Skip { job_id }, client) => {
            let Some(session_id) = ctx.session_id() else {
                return Err(CommandError::MissingSession);
            };
            if let SessionJob::First(_) = ctx.session_job() {
                return Err(CommandError::FirstJobSkip);
            }
            let job_id = match job_id {
                Some(job_id) => job_id,
                None => ctx.next_job_id()?,
            };
            if let Some(client) = client {
                with_login(ctx, client, async || {
                    client
                        .session_skip_job()
                        .session_id(session_id)
                        .job_id(job_id)
                        .send()
                        .await
                })
                .await?;
            }
            if ctx.job_skipped(&job_id) {
                Ok(())
            } else {
                Err(CommandError::NotNextJob(job_id))
            }
        }

        (JobCommand::Status { job_id, full, wait }, Some(client)) => {
            let job_id = job_id_or_last(ctx, job_id)?;
            let style = if full {
                StatusDisplayStyle::Full
            } else {
                StatusDisplayStyle::Medium
            };
            if wait {
                let status = job_watch(ctx, client, &job_id, None).await?;
                let JobRecord { request, .. } = job_record(ctx, client, &job_id, None).await?;
                ctx.job_status(&job_id, request.as_ref(), &status, style);
                Ok(())
            } else {
                job_status(ctx, client, &job_id, style).await
            }
        }

        (JobCommand::Stdout { target, output }, Some(client)) => {
            job_output(ctx, client, &target, Stdout, output).await
        }

        (JobCommand::Stderr { target, output }, Some(client)) => {
            job_output(ctx, client, &target, Stderr, output).await
        }

        (JobCommand::Attach { job_id, target }, Some(client)) => {
            let job_id = job_id_or_last(ctx, job_id)?;
            let target = match &target {
                TargetArg::Abbreviated(sleds) => match sleds.as_slice() {
                    [SledArg::Serial(serial)] => {
                        resolve_serial(ctx, client, &job_id, serial).await?
                    }
                    _ => {
                        let target = resolve_target_arg(client, &target).await?;
                        resolve_target(client, &target).await?
                    }
                },
                TargetArg::Target(target) => resolve_target(client, target).await?,
            };
            match job_attach(ctx, client, &job_id, &target).await {
                Err(CommandError::NotFound(_)) => {
                    let error = attach_refused(ctx, client, &job_id, &target).await;
                    ctx.command_error(&error);
                    Ok(())
                }
                result => result,
            }
        }

        (JobCommand::History { limit, offset }, Some(client)) => {
            let history = with_login(ctx, client, async || {
                client
                    .job_history()
                    .limit(limit)
                    .offset(offset)
                    .send()
                    .await
            })
            .await?
            .into_inner();
            for JobRecord { request, status } in history {
                if let Some(s) = status.values().next() {
                    ctx.job_status(
                        s.job_id(),
                        request.as_ref(),
                        &status,
                        StatusDisplayStyle::Medium,
                    );
                }
            }
            Ok(())
        }

        (_, None) => Err(CommandError::Offline),
    }
}

async fn job_start(
    ctx: &mut impl CommandContext,
    client: &Client,
    job: SignedJob,
    start_args: JobStartArgs,
) -> Result<(), CommandError> {
    // Resolve the signed request's target to one sled to watch and
    // fetch output from.
    let target = cancelable(resolve_target(client, job.payload().target())).await?;

    // Set up the job request and parameters.
    let job_id = job.job_id().to_owned();
    let JobStartArgs {
        binary,
        limits,
        term,
        no_wait,
        file,
        force,
        ..
    } = start_args;
    let interactive = job.payload().is_interactive();
    let streaming = matches!(job.payload().mode, JobMode::StreamOutput);
    let watch = !no_wait;
    let wait = if interactive || streaming || watch {
        JobWait::Start
    } else {
        JobWait::None
    };
    let JobLimits {
        max_cpu,
        max_mem,
        max_fsize,
    } = limits.as_limits();
    let details = ctx
        .session_job()
        .into_details()
        .filter(|_| ctx.session_id() == Some(job.payload().session_id()));
    let mut start_ctx = ctx.clone();
    let start = async {
        let response = with_login(&mut start_ctx, client, async || {
            let mut start = client
                .job_start()
                .job_id(job.job_id())
                .target(target.to_string())
                .max_cpu(max_cpu)
                .max_mem(max_mem)
                .max_fsize(max_fsize)
                .wait(wait)
                .body(JobStartBody {
                    job: job.clone(),
                    session: details.clone(),
                });
            if let Some(details) = &details {
                start = start.via(details.baseboard.to_string());
            }
            if let Some(term) = term.as_ref() {
                start = start.term(term);
            }
            if let Ok(winsize) = tcgetwinsize(stdin()) {
                start = start.rows(winsize.ws_row);
                start = start.cols(winsize.ws_col);
            }
            start.send().await
        })
        .await;
        if response.is_ok() && details.is_some() {
            start_ctx.first_job_started();
        }
        response
    };
    pin!(start);

    // Start the job.
    if interactive {
        let sleds = cancelable(start).await?.into_inner().sleds;
        ctx.job_started(&job, Some(&sleds), StartedDisplay::Note);
        match job_attach(ctx, client, &job_id, &target).await {
            Ok(()) => (),
            Err(CommandError::NotFound(_)) => {
                let output = JobOutputArgs {
                    job_id: Some(job_id),
                    binary: true,
                    file: None,
                    force: false,
                    chunk_size: DEFAULT_CHUNK_SIZE,
                    parallel: PARALLEL_CHUNKS,
                };
                if let Err(error) = job_output_from(ctx, client, &target, Stdout, output).await
                    && !error.is_unfinished_job()
                {
                    ctx.command_error(&error);
                }
            }
            Err(error) => return Err(error),
        }
        let status = job_status_map(ctx, client, &job_id, Some(&target)).await?;
        ctx.job_status(&job_id, Some(&job), &status, StatusDisplayStyle::Medium);
    } else if streaming {
        let Some(path) = file else {
            return Err(CommandError::StreamingNeedsFile);
        };
        let mut options = OpenOptions::new();
        options.write(true);
        if force {
            options.create(true);
        } else {
            options.create_new(true);
        }
        let file = options
            .open(&path)
            .map_err(|error| CommandError::io(&path, error))?;
        let sleds = cancelable(start).await?.into_inner().sleds;
        ctx.job_started(&job, Some(&sleds), StartedDisplay::Note);
        let hasher = job_stream(ctx, client, &job_id, &target, &path, file).await?;
        let status = job_watch(ctx, client, &job_id, Some(sleds)).await?;
        ctx.job_status(&job_id, Some(&job), &status, StatusDisplayStyle::Short);
        let Some(JobStatus::Stopped {
            result: Ok(0),
            output:
                JobOutputState {
                    stdout_len,
                    stdout_hash,
                    ..
                },
            ..
        }) = status.get(&target)
        else {
            return Err(CommandError::StreamUnverified(job_id));
        };
        if *stdout_len != hasher.count() {
            return Err(CommandError::LengthMismatch {
                expected: *stdout_len,
                received: hasher.count(),
            });
        }
        let received = JobOutputHash::from(hasher.finalize());
        if received != *stdout_hash {
            return Err(CommandError::OutputHashMismatch {
                expected: stdout_hash.to_owned(),
                received,
            });
        }
    } else if watch {
        // Watch the whole rack while the start request runs, and keep
        // watching until the job settles everywhere.
        ctx.job_watch_started(&job_id);
        let mut sleds = None;
        let mut ticker = interval(WATCH_INTERVAL);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut last = JobStatusMap::new();
        let mut settling = Settling::default();
        let mut started = false;
        let mut stalled = false;
        let mut stopping = false;
        let mut stopped = false;
        let mut sigint = signal(SignalKind::interrupt())?;
        let mut stop_ctx = ctx.clone();
        let via = job.payload().target().is_single().then_some(&target);
        let stop = async {
            // A stop can race the start, so retry it a few times.
            for _ in 0..3 {
                match job_stop(&mut stop_ctx, client, &job_id, via).await {
                    Err(CommandError::NotFound(_)) => sleep(JOB_STOP_RETRY_INTERVAL).await,
                    result => return result.map(|()| true),
                }
            }
            Ok(false)
        };
        pin!(stop);
        let poll = Fuse::terminated();
        pin!(poll);
        let status = loop {
            select! {
                // Wait for the start request to finish.
                start_result = &mut start, if !started => {
                    match start_result {
                        Ok(response) => {
                            let started = response.into_inner().sleds;
                            ctx.job_started(&job, Some(&started), StartedDisplay::Note);
                            sleds = Some(started);
                        }
                        Err(CommandError::TimedOut) => {
                            ctx.job_started(&job, None, StartedDisplay::Note)
                        }
                        Err(error) => {
                            ctx.job_watch_finished(&job_id);
                            return Err(error);
                        }
                    }
                    started = true;
                    ticker.reset_immediately();
                }

                _ = ticker.tick(), if poll.is_terminated() => {
                    let mut poll_ctx = ctx.clone();
                    let job_id = &job_id;
                    poll.set(
                        async move { job_status_map(&mut poll_ctx, client, job_id, via).await }
                            .fuse(),
                    );
                }

                status = &mut poll, if !poll.is_terminated() => {
                    last = match status {
                        Ok(status) => status,
                        Err(CommandError::NotFound(_)) => JobStatusMap::new(),
                        Err(error) => {
                            ctx.job_watch_finished(&job_id);
                            return Err(error);
                        }
                    };
                    ctx.job_watch_update(&last);
                    let rack = match sleds {
                        Some(_) => None,
                        None => rack_sleds(client).await,
                    };
                    if settling.done(sleds.as_ref(), rack, &last) && started {
                        break last;
                    }
                    if !stalled && last.is_empty() && settling.polls >= WATCH_STALL_POLLS {
                        ctx.job_watch_stalled(&job_id);
                        stalled = true;
                    }
                }

                // While the job runs, a first interrupt stops it and keeps
                // watching; a second ends the watch.
                _ = sigint.recv() => {
                    let finished = started
                        && !last.is_empty()
                        && last.values().all(JobStatus::is_terminal);
                    if finished || stopping {
                        break last;
                    }
                    stopping = true;
                }

                stop_result = &mut stop, if stopping && !stopped => {
                    match stop_result {
                        Ok(true) => ctx.job_stopped(&job_id),
                        Ok(false) => (),
                        Err(error) => {
                            ctx.job_watch_finished(&job_id);
                            return Err(error);
                        }
                    }
                    stopped = true;
                }
            }
        };
        ctx.job_watch_finished(&job_id);
        ctx.job_status(&job_id, Some(&job), &status, StatusDisplayStyle::Short);

        // Show the job output from every sled it ran on.
        let ran: Vec<(&BaseboardId, &JobStatus)> = status
            .iter()
            .filter(|(_, s)| matches!(s, JobStatus::Stopped { .. } | JobStatus::Error { .. }))
            .collect();
        if ran.is_empty() {
            return Err(if status.values().all(JobStatus::is_terminal) {
                CommandError::JobDidNotRun(job_id)
            } else {
                CommandError::JobStillRunning(job_id)
            });
        }
        let args = JobOutputArgs {
            job_id: Some(job_id),
            binary,
            file: None,
            force: false,
            chunk_size: DEFAULT_CHUNK_SIZE,
            parallel: PARALLEL_CHUNKS,
        };
        let streams = [Stdout, Stderr];
        let mut errors = Vec::new();
        for (baseboard, sled_status) in ran {
            if let JobStatus::Error { error, .. } = sled_status {
                match failed_job_output(ctx, client, job_id, baseboard, error, streams).await {
                    Ok(outputs) => {
                        for (stream, output) in streams.into_iter().zip(outputs) {
                            ctx.job_output(&job_id, baseboard, stream, &output, binary);
                        }
                    }
                    Err(error) => errors.push(error),
                }
            } else {
                for stream in streams {
                    let output = job_output_with_status(
                        ctx,
                        client,
                        job_id,
                        baseboard,
                        Some(sled_status),
                        stream,
                        args.clone(),
                    );
                    if let Err(error) = output.await {
                        errors.push(error);
                    }
                }
            }
        }
        if let Some(last) = errors.pop() {
            for error in &errors {
                ctx.command_error(error);
            }
            return Err(last);
        }
    } else {
        let sleds = cancelable(start).await?.into_inner().sleds;
        ctx.job_started(&job, Some(&sleds), StartedDisplay::Full);
    }
    Ok(())
}

/// Parse a baseboard ID for clap.
#[cfg(feature = "permslip")]
fn parse_baseboard_id(value: &str) -> Result<BaseboardId, String> {
    value.parse::<BaseboardId>().map_err(|e| e.to_string())
}

/// A permslip signer authenticated by a Google session or an SSH key.
#[cfg(feature = "permslip")]
async fn permslip_signer<C: CommandContext>(
    ctx: &mut C,
    key_name: &str,
    permslip_url: &str,
) -> Result<PermslipSigner<C>, CommandError> {
    let globals = ctx.get_globals();
    let authn = if globals.permslip_ssh {
        let Some(sock) = globals.ssh_auth_sock.clone() else {
            return Err(CommandError::MissingSshAuthSock);
        };
        let key_id = globals.ssh_key_id.clone();
        let mut agent = SshAgentConnection::connect(&sock).await?;
        let key = agent.identity(key_id.as_ref()).await?;
        ctx.please_touch(&key)?;
        PermslipAuthn::Ssh {
            agent_sock: sock,
            fingerprint: Some(key.fingerprint()),
        }
    } else {
        PermslipAuthn::Google
    };
    Ok(PermslipSigner::connect(ctx.clone(), key_name, permslip_url, authn).await?)
}

async fn really_supersede(
    ctx: &mut impl CommandContext,
    client: &Client,
    force: bool,
) -> Result<(), CommandError> {
    if force {
        return Ok(());
    }
    match with_login(ctx, client, async || client.session().send().await).await {
        Ok(view) => ctx.really_supersede(view.into_inner().session_id()),
        Err(CommandError::Session(_)) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Fetch the ceremony inputs from the rack and print the parameters
/// to relay to the signer, stashing the client nonce for the
/// eventual start.
async fn session_start_params(
    ctx: &mut impl CommandContext,
    client: &Client,
    force: bool,
) -> Result<(), CommandError> {
    really_supersede(ctx, client, force).await?;
    let (baseboard_id, nonce) = with_login(ctx, client, async || {
        Ok((
            client.target().send().await?.into_inner(),
            client.server_nonce().send().await?.into_inner(),
        ))
    })
    .await?;
    let client_nonce = SessionClientNonce::random();
    let sush_nonce = SessionSushNonce::compute(client_nonce, nonce);
    ctx.save_ceremony(&baseboard_id, client_nonce);
    ctx.session_start_params(baseboard_id, sush_nonce);
    Ok(())
}

/// Perform preflight checks and assemble the job request,
/// ready for signing. Unless the session changes first,
/// the rack should accept the job once it's signed.
async fn job_start_request(
    ctx: &mut impl CommandContext,
    client: Option<&Client>,
    start_args: &JobStartArgs,
) -> Result<JobStartRequest, CommandError> {
    let Some(command) = &start_args.command else {
        return Err(CommandError::MissingCommand);
    };
    let mode = if start_args.interactive {
        JobMode::Interactive
    } else if start_args.streaming {
        let Some(path) = &start_args.file else {
            return Err(CommandError::StreamingNeedsFile);
        };
        if !start_args.force && path.exists() {
            return Err(CommandError::io(path, io::ErrorKind::AlreadyExists.into()));
        }
        JobMode::StreamOutput
    } else {
        JobMode::Batch
    };

    let Some(session_id) = ctx.session_id() else {
        return Err(CommandError::MissingSession);
    };
    let target = match &start_args.target {
        TargetArg::Target(target) => target.clone(),
        abbreviated => {
            let Some(client) = client else {
                return Err(CommandError::Offline);
            };
            resolve_target_arg(client, abbreviated).await?
        }
    };
    let target =
        if (mode.is_interactive() || mode.is_streaming()) && target.single_baseboard().is_none() {
            let Some(client) = client else {
                return Err(CommandError::InteractiveTarget);
            };
            Target::from(resolve_target(client, &target).await?)
        } else {
            target
        };

    if let Some(client) = client {
        let details = ctx.session_job().into_details();
        with_login(ctx, client, async || {
            let mut preflight = client
                .job_preflight()
                .session_id(session_id)
                .target(target.to_string());
            if let Some(details) = &details {
                let baseboard = details.baseboard.to_string();
                preflight = preflight
                    .baseboard(&baseboard)
                    .client_nonce(details.client_nonce)
                    .signer_nonce(details.signer_nonce)
                    .seq(details.seq)
                    .via(baseboard);
            }
            preflight.send().await
        })
        .await?;
    }

    Ok(JobStartRequest::new(
        ctx.next_job_id()?,
        session_id,
        command,
        mode,
        target,
    ))
}

/// Ask the online signing service to create a session.
#[cfg(feature = "permslip")]
async fn session_create(
    ctx: &mut impl CommandContext,
    permslip_key: String,
    permslip_url: String,
    baseboard_id: &BaseboardId,
    nonce: SessionSushNonce,
) -> Result<(SessionId, SessionSignerNonce, SessionSeq), CommandError> {
    let mut signer = permslip_signer(ctx, &permslip_key, &permslip_url).await?;
    let created = signer.create_session(baseboard_id, nonce).await?;
    Ok((created.session_id, created.signer_nonce, created.seq))
}

async fn job_stop(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    via: Option<&BaseboardId>,
) -> Result<(), CommandError> {
    with_login(ctx, client, async || {
        let mut request = client.job_stop().job_id(job_id).wait(JobWait::Stop);
        if let Some(via) = via {
            request = request.via(via.to_string());
        }
        request.send().await
    })
    .await?;
    Ok(())
}

async fn job_status(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    style: StatusDisplayStyle,
) -> Result<(), CommandError> {
    let JobRecord { request, status } = job_record(ctx, client, job_id, None).await?;
    ctx.job_status(job_id, request.as_ref(), &status, style);
    Ok(())
}

/// Fetch a job's rack-wide status map. Routing `via` a single-sled
/// target gets its authoritative status and keeps the login on the
/// sled that already knows it.
async fn job_status_map(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    via: Option<&BaseboardId>,
) -> Result<JobStatusMap, CommandError> {
    Ok(job_record(ctx, client, job_id, via).await?.status)
}

async fn job_record(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    via: Option<&BaseboardId>,
) -> Result<JobRecord, CommandError> {
    Ok(with_login(ctx, client, async || {
        let mut request = client.job_status().job_id(job_id);
        if let Some(via) = via {
            request = request.via(via.to_string());
        }
        request.send().await
    })
    .await?
    .into_inner())
}

/// How often a watched job's status is refreshed.
const WATCH_INTERVAL: Duration = Duration::from_secs(1);

/// Watch a job's status across the rack, one live line per sled, until
/// it settles or the user interrupts. Returns the last status map.
/// `sleds`, if known, are the sleds the job runs on.
async fn job_watch(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    sleds: Option<BTreeSet<BaseboardId>>,
) -> Result<JobStatusMap, CommandError> {
    ctx.job_watch_started(job_id);
    let via = sleds
        .as_ref()
        .filter(|sleds| sleds.len() == 1)
        .and_then(BTreeSet::first);
    let mut settling = Settling::default();
    let mut sigint = signal(SignalKind::interrupt())?;
    let status = loop {
        let status = match job_status_map(ctx, client, job_id, via).await {
            Ok(status) => status,
            Err(error) => {
                ctx.job_watch_finished(job_id);
                return Err(error);
            }
        };
        ctx.job_watch_update(&status);
        let rack = match sleds {
            Some(_) => None,
            None => rack_sleds(client).await,
        };
        if settling.done(sleds.as_ref(), rack, &status) {
            break status;
        }
        select! {
            _ = sleep(WATCH_INTERVAL) => {}
            _ = sigint.recv() => break status,
        }
    };
    ctx.job_watch_finished(job_id);
    Ok(status)
}

/// The fewest polls a watch may run: gossip needs a few seconds to
/// fan a job out across the rack, so a map that looks settled early
/// is likely still missing sleds.
const WATCH_MIN_POLLS: usize = 5;

/// How many polls a watch may go without any sled reporting a status
/// before warning that the job may never run.
const WATCH_STALL_POLLS: usize = 15;

/// Rolling settlement state for a watched job.
#[derive(Default)]
struct Settling {
    polls: usize,
    sleds: usize,
    quiet: usize,
    met: usize,
}

impl Settling {
    /// A watched job has settled once every sled it runs on reports a
    /// terminal status. When those `sleds` are known, the job is settled
    /// as soon as they all report. Against the rack inventory, the count
    /// must match on consecutive polls. Either way, the watch is done
    /// once it is old enough for gossip to have named every sled and
    /// the set of sleds has been stable for a couple of polls.
    fn done(
        &mut self,
        sleds: Option<&BTreeSet<BaseboardId>>,
        rack: Option<usize>,
        status: &JobStatusMap,
    ) -> bool {
        self.polls += 1;
        let terminal = !status.is_empty() && status.values().all(JobStatus::is_terminal);
        if terminal && status.len() == self.sleds {
            self.quiet += 1;
        } else {
            self.quiet = 0;
        }
        self.sleds = status.len();
        if rack.is_some_and(|sleds| terminal && status.len() == sleds) {
            self.met += 1;
        } else {
            self.met = 0;
        }
        if let Some(sleds) = sleds
            && sleds
                .iter()
                .all(|sled| status.get(sled).is_some_and(JobStatus::is_terminal))
        {
            return true;
        }
        self.met >= 2 || (self.polls >= WATCH_MIN_POLLS && self.quiet >= 2)
    }
}

/// The number of sleds in the rack's own inventory, where available.
async fn rack_sleds(client: &Client) -> Option<usize> {
    let sleds = client.versions().send().await.ok()?.into_inner().len();
    (sleds > 0).then_some(sleds)
}

/// Stream some bytes into a vector.
async fn byte_stream_to_vec(mut stream: ByteStream) -> Result<Vec<u8>, CommandError> {
    let mut output = Vec::new();
    while let Some(bytes) = stream.next().await {
        output.extend(bytes?);
    }
    Ok(output)
}

/// Inclusive byte range for requesting job output.
#[derive(Debug)]
struct Range {
    start: u64,
    end: u64,
}

impl Range {
    fn bytes(&self) -> String {
        format!("bytes={}-{}", self.start, self.end)
    }

    fn len(&self) -> u64 {
        self.end - self.start + 1
    }
}

/// Some bytes for a range of job output.
struct Chunk(Range, ByteStream);

/// A promise of some bytes for a range of output.
type FutureChunk<'a> = dyn Future<Output = Result<Chunk, CommandError>> + Send + 'a;

/// Take `job_id`, or else the last job `ctx` knows of.
fn job_id_or_last(ctx: &impl CommandContext, job_id: Option<JobId>) -> Result<JobId, CommandError> {
    job_id
        .or_else(|| ctx.last_job_id())
        .ok_or(CommandError::MissingJobId)
}

/// Download job output.
async fn job_output(
    ctx: &mut impl CommandContext,
    client: &Client,
    target: &TargetArg,
    stream: JobOutputStream,
    args: JobOutputArgs,
) -> Result<(), CommandError> {
    let job_id = job_id_or_last(ctx, args.job_id)?;
    let target = match target {
        TargetArg::Target(target) => target.clone(),
        TargetArg::Abbreviated(sleds) => {
            if let [SledArg::Serial(serial)] = sleds.as_slice() {
                let baseboard = resolve_serial(ctx, client, &job_id, serial).await?;
                return job_output_from(ctx, client, &baseboard, stream, args).await;
            }
            resolve_target_arg(client, target).await?
        }
    };
    if !target.is_all() {
        let baseboard = resolve_target(client, &target).await?;
        return job_output_from(ctx, client, &baseboard, stream, args).await;
    }
    if args.binary || args.file.is_some() {
        return Err(CommandError::OutputNeedsTarget);
    }

    // Fetch output from every sled with a recorded status.
    let status = job_status_map(ctx, client, &job_id, None).await?;
    if status.is_empty() {
        return Err(CommandError::NotFound(format!("Job `{job_id}` not found")));
    }
    for baseboard in status.keys() {
        if let Err(error) = job_output_from(ctx, client, baseboard, stream, args.clone()).await {
            ctx.command_error(&error);
        }
    }
    Ok(())
}

async fn job_output_from(
    ctx: &mut impl CommandContext,
    client: &Client,
    target: &BaseboardId,
    stream: JobOutputStream,
    args: JobOutputArgs,
) -> Result<(), CommandError> {
    let job_id = job_id_or_last(ctx, args.job_id)?;
    let status = job_status_map(ctx, client, &job_id, Some(target)).await?;
    job_output_with_status(
        ctx,
        client,
        job_id,
        target,
        status.get(target),
        stream,
        args,
    )
    .await
}

/// Download one stream of a job's output from `target`, where the job
/// has `status`.
async fn job_output_with_status(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: JobId,
    target: &BaseboardId,
    status: Option<&JobStatus>,
    stream: JobOutputStream,
    JobOutputArgs {
        binary,
        file,
        force,
        chunk_size,
        parallel,
        ..
    }: JobOutputArgs,
) -> Result<(), CommandError> {
    let JobOutputState {
        stdout_len,
        stderr_len,
        stdout_hash,
        stderr_hash,
    } = match status {
        None => {
            return Err(CommandError::NotFound(format!(
                "Job `{job_id}` not found on sled `{target}`"
            )));
        }
        Some(JobStatus::Stopped { output, .. }) => output,
        Some(JobStatus::Started { .. }) => return Err(CommandError::JobStillRunning(job_id)),
        Some(JobStatus::Skipped { reason, .. }) => {
            return Err(CommandError::JobSkipped(job_id, *reason));
        }
        Some(JobStatus::Cancelled { .. }) => return Err(CommandError::JobCancelled(job_id)),
        Some(JobStatus::Queued { .. }) => return Err(CommandError::JobNotYetRunning(job_id)),
        Some(JobStatus::Error { error, .. }) => {
            // A failed job's status has no hash or length, so we can't verify it
            // or download it in chunks. Dump its output with a warning.
            let [bytes] = failed_job_output(ctx, client, job_id, target, error, [stream]).await?;
            match file {
                Some(path) => {
                    let io_error = |error| CommandError::io(&path, error);
                    let mut file = open_output_file(&path, force).map_err(io_error)?;
                    file.write_all(&bytes)
                        .and_then(|()| file.flush())
                        .map_err(io_error)?;
                }
                None => ctx.job_output(&job_id, target, stream, &bytes, binary),
            }
            return Ok(());
        }
    };
    let len = match stream {
        Stdout => stdout_len,
        Stderr => stderr_len,
    };
    let expected_hash = match stream {
        Stdout => stdout_hash,
        Stderr => stderr_hash,
    };

    macro_rules! check_hash {
        ($hash:expr, $stage:expr) => {{
            let expected = expected_hash.to_owned();
            let received = $hash.into();
            if received == expected {
                ctx.job_output_finished(&job_id, stream, $stage);
                Ok(())
            } else {
                let _ = ctx.job_output_finished(&job_id, stream, None);
                Err(CommandError::OutputHashMismatch { expected, received })
            }
        }};
    }

    if let Some(path) = file {
        // Save the output to a file, downloading in chunks.
        let Some(chunk_size) = NonZeroU64::new(chunk_size.as_u64()) else {
            return Err(CommandError::ChunkSizeZero);
        };

        // Open the output file.
        let io_error = |error| CommandError::io(&path, error);
        let mut file = open_output_file(&path, force).map_err(io_error)?;

        // Download and write the output in parallel (unordered) chunks.
        ctx.job_output_started(&job_id, stream, "Downloading", *len);
        let chunks = job_output_chunks(client, &job_id, target, stream, *len, chunk_size);
        let par = parallel.get() as usize;
        let mut chunks_par = stream::iter(chunks).buffer_unordered(par);
        while let Some(chunk) = chunks_par.next().await {
            let Chunk(range, bytes) = chunk?;
            ctx.job_output_update(&job_id, stream, range.len());
            byte_stream_to_file(&mut file, &path, bytes, range).await?;
        }
        file.flush().map_err(io_error)?;
        ctx.job_output_finished(&job_id, stream, Some("✅ Downloaded"));

        // Verify the output hash. Note that even if this verification fails,
        // we will leave the file as written. This provides a way of fetching
        // truncated outputs (with an error).
        let output = unsafe { Mmap::map(&file) }.map_err(io_error)?;
        if *len < chunk_size.get() {
            check_hash!(hash(&output), None)
        } else {
            // Hashing multi-GB outputs takes perceptible time. So if
            // there's more than one chunk, hash in chunks with a
            // progress bar.
            ctx.job_output_started(&job_id, stream, "Verifying", *len);
            let mut hasher = Hasher::new();
            for chunk in output.chunks(chunk_size.get() as usize) {
                hasher.update(chunk);
                ctx.job_output_update(&job_id, stream, chunk.len() as u64);
            }
            check_hash!(hasher.finalize(), Some("✅ Verified"))
        }
    } else {
        // Download and print the output all at once. If hash verification
        // fails here, do not print any output.
        let bytes = fetch_job_output(ctx, client, &job_id, target, stream).await?;
        check_hash!(hash(&bytes), None)?;
        ctx.job_output(&job_id, target, stream, &bytes, binary);
        Ok(())
    }
}

/// Fetch `streams` of a failed job's output from `target`, unverified,
/// warning once that it may be partial. If any stream is missing,
/// report the job's own `error` instead.
async fn failed_job_output<const N: usize>(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: JobId,
    target: &BaseboardId,
    error: &ProcessError,
    streams: [JobOutputStream; N],
) -> Result<[Vec<u8>; N], CommandError> {
    let mut outputs = [const { Vec::new() }; N];
    for (output, stream) in outputs.iter_mut().zip(streams) {
        *output = match fetch_job_output(ctx, client, &job_id, target, stream).await {
            Ok(bytes) => bytes,
            Err(CommandError::NotFound(_)) => return Err(CommandError::Process(error.to_owned())),
            Err(other) => return Err(other),
        };
    }
    ctx.command_error(&CommandError::PartialOutput(job_id, error.to_owned()));
    Ok(outputs)
}

/// Open `path` to save job output in, replacing an existing file only
/// if `force` is set.
fn open_output_file(path: &Path, force: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    options.open(path)
}

/// Download one stream of a job's output in a single request.
async fn fetch_job_output(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    target: &BaseboardId,
    stream: JobOutputStream,
) -> Result<Vec<u8>, CommandError> {
    let byte_stream = with_login(ctx, client, async || {
        client
            .job_output()
            .job_id(job_id)
            .target(target.to_string())
            .stream(stream)
            .send()
            .await
    })
    .await?
    .into_inner();
    byte_stream_to_vec(byte_stream).await
}

/// Prepare a vector of futures that fetch chunks of output.
fn job_output_chunks<'a>(
    client: &'a Client,
    job_id: &'a JobId,
    target: &'a BaseboardId,
    stream: JobOutputStream,
    len: u64,
    chunk_size: NonZeroU64,
) -> Vec<Pin<Box<FutureChunk<'a>>>> {
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < len {
        let end = (start + chunk_size.get() - 1).min(len - 1);
        let range = Range { start, end };
        chunks.push(
            async move {
                let bytes = range.bytes();
                let stream = client
                    .job_output()
                    .job_id(job_id)
                    .target(target.to_string())
                    .stream(stream)
                    .range(&bytes)
                    .send()
                    .await?
                    .into_inner();
                Ok(Chunk(range, stream))
            }
            .boxed(),
        );
        start = end + 1;
    }
    chunks
}

/// Stream a range of bytes into an open file.
async fn byte_stream_to_file(
    file: &mut File,
    path: &Path,
    mut bytes: ByteStream,
    range: Range,
) -> Result<u64, CommandError> {
    let io_error = |error| CommandError::io(path, error);
    let Range { start, end: _ } = range;
    file.seek(SeekFrom::Start(start)).map_err(io_error)?;

    let mut n = 0;
    while let Some(bytes) = bytes.next().await {
        let bytes = bytes?;
        n += bytes.len() as u64;
        file.write_all(&bytes).map_err(io_error)?;
    }

    if n == range.len() {
        Ok(n)
    } else {
        Err(CommandError::LengthMismatch {
            expected: range.len(),
            received: n,
        })
    }
}

/// Explain, from the job's status on `target`, why an attach to
/// `job_id` there found nothing to attach to.
async fn attach_refused(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    target: &BaseboardId,
) -> CommandError {
    let status = match job_status_map(ctx, client, job_id, Some(target)).await {
        Ok(status) => status,
        Err(error) => return error,
    };
    match status.get(target) {
        None => CommandError::JobNotOnSled(*job_id, target.clone()),
        Some(JobStatus::Queued { .. }) => CommandError::JobNotYetRunning(*job_id),
        Some(JobStatus::Started { .. }) => CommandError::JobStartingOrStopping(*job_id),
        Some(JobStatus::Cancelled { .. }) => CommandError::JobCancelled(*job_id),
        Some(JobStatus::Skipped { reason, .. }) => CommandError::JobSkipped(*job_id, *reason),
        Some(JobStatus::Stopped { .. } | JobStatus::Error { .. }) => {
            CommandError::JobFinished(*job_id)
        }
    }
}

/// Connect via WebSockets to a running interactive job.
async fn job_attach(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    target: &BaseboardId,
) -> Result<(), CommandError> {
    match with_login(ctx, client, async || {
        client
            .job_attach()
            .job_id(job_id)
            .target(target.to_string())
            .send()
            .await
    })
    .await
    {
        Err(error) => Err(error),
        Ok(socket) => {
            ctx.job_attached(job_id);
            let socket = socket.into_inner();
            let stream = WebSocketStream::from_raw_socket(socket, Role::Client, None).await;
            if let Err(error) = interactive_job(stream).await {
                return Err(error.into());
            }
            ctx.job_detached(job_id);
            Ok(())
        }
    }
}

/// Receive a streaming job's output into an open file, returning the
/// hasher fed by the received bytes.
async fn job_stream(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    target: &BaseboardId,
    path: &Path,
    mut file: File,
) -> Result<Hasher, CommandError> {
    let io_error = |error| CommandError::io(path, error);
    let socket = with_login(ctx, client, async || {
        client
            .job_attach()
            .job_id(job_id)
            .target(target.to_string())
            .send()
            .await
    })
    .await?
    .into_inner();
    let mut stream = WebSocketStream::from_raw_socket(socket, Role::Client, None).await;
    file.set_len(0).map_err(io_error)?;
    let mut hasher = Hasher::new();
    let mut sigint = signal(SignalKind::interrupt())?;
    ctx.job_output_started(job_id, Stdout, "Streaming", 0);
    let result = loop {
        select! {
            message = stream.next() => {
                let Some(message) = message else { break Ok(()) };
                let message = match message.map_err(InteractiveJobError::from) {
                    Ok(message) => message,
                    Err(error) => break Err(error.into()),
                };
                match InteractiveJobMessage::try_from(message) {
                    Ok(InteractiveJobMessage::Data(bytes)) => {
                        hasher.update(&bytes);
                        if let Err(error) = file.write_all(&bytes).map_err(io_error) {
                            break Err(error);
                        }
                        ctx.job_output_update(job_id, Stdout, bytes.len() as u64);
                    }
                    Ok(InteractiveJobMessage::Close) => break Ok(()),
                    Ok(InteractiveJobMessage::Control(_) | InteractiveJobMessage::Ignore) => (),
                    Err(error) => break Err(error.into()),
                }
            }
            _ = sigint.recv() => break Err(CommandError::Cancelled),
        }
    };
    match result {
        Ok(()) => {
            file.flush().map_err(io_error)?;
            ctx.job_output_finished(job_id, Stdout, Some("✅ Streamed"));
            let _ = stream.close(None).await;
            Ok(hasher)
        }
        Err(error) => {
            ctx.job_output_finished(job_id, Stdout, Some("❌ Received"));
            Err(error)
        }
    }
}

/// Resolve a target to the baseboard of one sled it names. A single
/// baseboard resolves locally. Anything else asks `/target`, routed
/// by the expression, so a proxy resolves cubbies and `*` means the
/// handling sled.
async fn resolve_target(client: &Client, target: &Target) -> Result<BaseboardId, CommandError> {
    if let Target::Sleds(sleds) = target
        && let [SledId::Baseboard(baseboard)] = sleds.as_slice()
    {
        return Ok(baseboard.clone());
    }
    let mut request = client.target();
    if !target.is_all() {
        request = request.via(target.to_string());
    }
    Ok(request.send().await?.into_inner())
}

/// A target expression, with sleds optionally abbreviated to bare
/// serial numbers.
#[derive(Clone, Debug)]
pub enum TargetArg {
    Target(Target),
    Abbreviated(Vec<SledArg>),
}

/// One sled named in a target argument.
#[derive(Clone, Debug)]
pub enum SledArg {
    Sled(SledId),
    Serial(String),
}

impl FromStr for TargetArg {
    type Err = <Target as FromStr>::Err;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let error = match s.parse() {
            Ok(target) => return Ok(Self::Target(target)),
            Err(error) => error,
        };
        let mut sleds = Vec::new();
        for piece in s.split(',') {
            let piece = piece.trim();
            match piece.parse::<Target>() {
                Ok(Target::Sleds(sled)) if sled.len() == 1 => {
                    sleds.push(SledArg::Sled(sled.into_iter().next().expect("one sled")));
                }
                _ if !piece.is_empty() && piece.chars().all(|c| c.is_ascii_alphanumeric()) => {
                    sleds.push(SledArg::Serial(piece.to_owned()));
                }
                _ => return Err(error),
            }
        }
        Ok(Self::Abbreviated(sleds))
    }
}

/// Resolve a target argument to a target, matching bare serial
/// numbers against the rack's sled inventory.
async fn resolve_target_arg(client: &Client, target: &TargetArg) -> Result<Target, CommandError> {
    match target {
        TargetArg::Target(target) => Ok(target.clone()),
        TargetArg::Abbreviated(sleds) => {
            let inventory = client.versions().send().await?.into_inner();
            sleds
                .iter()
                .map(|sled| match sled {
                    SledArg::Sled(sled) => Ok(sled.clone()),
                    SledArg::Serial(serial) => {
                        let mut matches = inventory
                            .iter()
                            .map(|sled| &sled.baseboard)
                            .filter(|b| b.serial_number.eq_ignore_ascii_case(serial));
                        match (matches.next(), matches.next()) {
                            (Some(baseboard), None) => Ok(SledId::Baseboard(baseboard.clone())),
                            (None, _) => Err(CommandError::UnknownRackSerial(serial.to_owned())),
                            (Some(_), Some(_)) => {
                                Err(CommandError::AmbiguousSerial(serial.to_owned()))
                            }
                        }
                    }
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Target::Sleds)
        }
    }
}

/// Resolve a bare serial number against the sleds that have a status
/// for a job.
async fn resolve_serial(
    ctx: &mut impl CommandContext,
    client: &Client,
    job_id: &JobId,
    serial: &str,
) -> Result<BaseboardId, CommandError> {
    let status = job_status_map(ctx, client, job_id, None).await?;
    let mut matches = status
        .keys()
        .filter(|b| b.serial_number.eq_ignore_ascii_case(serial));
    match (matches.next(), matches.next()) {
        (Some(baseboard), None) => Ok(baseboard.clone()),
        (None, _) => Err(CommandError::UnknownSerial {
            serial: serial.to_owned(),
            job_id: job_id.to_owned(),
        }),
        (Some(_), Some(_)) => Err(CommandError::AmbiguousSerial(serial.to_owned())),
    }
}

/// What went wrong parsing, preparing, or executing a client command.
#[derive(Debug, Error)]
pub enum CommandError {
    #[error("Serial `{0}` matches more than one sled, use a full baseboard ID")]
    AmbiguousSerial(String),
    #[error("Authentication error: {0}")]
    Authn(#[from] AuthnError),
    #[error(
        "Authentication failed, client and server are different builds\n   \
         Client: {client}\n   \
         Server: {server}"
    )]
    AuthnBuildMismatch {
        client: VersionInfo,
        server: VersionInfo,
    },
    #[error("Cancelled")]
    Cancelled,
    #[error("Certificate for `{0}` is outside its validity window")]
    CertExpired(String),
    #[error("Chunk size must be positive")]
    ChunkSizeZero,
    #[error("{0}")]
    Clap(#[from] clap::Error),
    #[error("{0}")]
    Client(String),
    #[error("Configuration error: {0}")]
    Config(#[from] ConfigError),
    #[error("{0}")]
    Der(#[from] x509_cert::der::Error),
    #[error("{0}")]
    DurationOutOfRange(#[from] chrono::OutOfRangeError),
    #[error("Empty certificate chain")]
    EmptyCertChain,
    #[error("Identity error: {0}")]
    Identity(#[from] IdentityError),
    #[error(
        "Identity mismatch: tried to start an interactive job\n   \
         for `{interactive}`\n    \
          as `{key_id}`"
    )]
    IdentityMismatch { interactive: KeyId, key_id: KeyId },
    #[error("Interactive job error: {0}")]
    Interactive(#[from] InteractiveJobError),
    #[error("Interactive jobs must target exactly one sled")]
    InteractiveTarget,
    #[error("Local I/O error accessing `{path}`: {error}")]
    Io { path: PathBuf, error: io::Error },
    #[error("Signal handling error: {0}")]
    Signal(#[from] io::Error),
    #[error("Unauthorized, try `iam`")]
    InvalidAuthorization,
    #[error("Leaf certificate does not match key `{0}`")]
    InvalidLeafCert(KeyId),
    #[error("Root certificate is not self-signed")]
    InvalidRootCert,
    #[error("Job `{0}` was cancelled before it started")]
    JobCancelled(JobId),
    #[error("Job `{0}` did not run")]
    JobDidNotRun(JobId),
    #[error("Job `{0}` has finished, try `job status` or `job output`")]
    JobFinished(JobId),
    #[error("Job `{0}` not found on sled `{1}`")]
    JobNotOnSled(JobId, BaseboardId),
    #[error("Job `{0}` was signed but not started, try `job skip`")]
    JobNotStarted(JobId, Box<CommandError>),
    #[error("Job `{0}` was the session's first, but was not started; try `session start`")]
    FirstJobNotStarted(JobId, Box<CommandError>),
    #[error("The session begins on the rack with its first job, which can't be skipped")]
    FirstJobSkip,
    #[error("Job `{0}` is not yet running")]
    JobNotYetRunning(JobId),
    #[error("Job `{0}` was skipped on this sled: {1}")]
    JobSkipped(JobId, SkipReason),
    #[error("Job `{0}` is starting or stopping, try again")]
    JobStartingOrStopping(JobId),
    #[error("Job `{0}` is still running")]
    JobStillRunning(JobId),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Key error: {0}")]
    Key(#[from] KeyError),
    #[error("Length mismatch: expected {expected} bytes, received {received}")]
    LengthMismatch { expected: u64, received: u64 },
    #[error("Missing client nonce: run `session start-params` first")]
    MissingClientNonce,
    #[error("Missing job command, try `--help`")]
    MissingCommand,
    #[error("`{0}` only works in the REPL, try `sush repl`")]
    ReplOnly(&'static str),
    #[error("Unknown option `{0}`, try `set --help`")]
    UnknownOption(String),
    #[error("Option `{0}` was not set in the REPL")]
    OptionNotSet(String),
    #[error("Missing job ID, try passing one or setting `SUSH_JOB_ID`")]
    MissingJobId,
    #[cfg(feature = "permslip")]
    #[error("Missing signing key name, try `--permslip-key`")]
    MissingKeyName,
    #[cfg(feature = "permslip")]
    #[error("Missing permslip URL, try `--permslip-url` or setting `PERMSLIP_URL`")]
    MissingPermslipUrl,
    #[error("Missing rack ID, try `--rack` (IDs from `oxide system hardware rack list`)")]
    MissingRack,
    #[error("Missing Nexus token, try `--nexus-token` or setting `SUSH_NEXUS_TOKEN`")]
    MissingNexusToken,
    #[error("Missing session, try `session start`")]
    MissingSession,
    #[error(
        "Session `{0}` is active, but you have not been granted access to it;\n   \
         please ask whoever started it to try `session allow`"
    )]
    SessionHidden(SessionId),
    #[error("Missing SSH agent socket, try `--ssh-auth-sock`")]
    MissingSshAuthSock,
    #[error("{0}")]
    NotFound(String),
    #[error("Job `{0}` is not the session's next job")]
    NotNextJob(JobId),
    #[error("Command not supported in offline mode, try `--url`")]
    Offline,
    #[error(
        "Hash mismatch, output may be truncated or corrupted\n   \
         Expected: {expected}\n   \
         Received: {received}"
    )]
    OutputHashMismatch {
        expected: JobOutputHash,
        received: JobOutputHash,
    },
    #[error("`--binary` and `--file` need a specific `--target`")]
    OutputNeedsTarget,
    #[cfg(feature = "permslip")]
    #[error("Permission Slip error: {0}")]
    Permslip(#[from] PermslipError),
    #[error("Job process error: {0}")]
    Process(#[from] ProcessError),
    #[error("Job `{0}` did not exit cleanly, output is unverified:\n   {1}")]
    PartialOutput(JobId, ProcessError),
    #[error("Proxy TLS error: {0}")]
    ProxyTls(#[from] tls::ProxyTlsError),
    #[error("Goodbye!")]
    Quit,
    #[error("{0}")]
    Readline(#[from] rustyline::error::ReadlineError),
    #[error(transparent)]
    Recursive(#[from] Box<Self>),
    #[error("Reqwest error: {0}")]
    Reqwest(#[from] reqwest::Error),
    #[error("{0}")]
    Session(String),
    #[error("SSH signature error on key ID `{0}`")]
    Signature(KeyId),
    #[error("Streaming jobs need `--file`")]
    StreamingNeedsFile,
    #[error("Job `{0}` did not exit cleanly, output is unverified")]
    StreamUnverified(JobId),
    #[error("Can't parse target baseboard ID: {0}")]
    BaseboardIdParseError(sled_hardware_types::BaseboardIdParseError),
    #[error("SSH key error: {0}")]
    SshKey(#[from] ssh_key::Error),
    #[error("Timed out waiting for job")]
    TimedOut,
    #[error("Too much output to display on terminal, try `--file`")]
    TooMuchOutput,
    #[error("Tunnel error: {0}")]
    Tunnel(#[from] TunnelError),
    #[error("No sled with serial `{serial}` has a status for job `{job_id}`")]
    UnknownSerial { serial: String, job_id: JobId },
    #[error("Serial `{0}` matches no sled in the rack inventory")]
    UnknownRackSerial(String),
    #[error("Chain root does not match any supplied root certificate")]
    UntrustedRoot,
    #[error("Can't start interactive session: {0}")]
    Upgrade(String),
    #[error("UTF-8 error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("WebSocket error: {0}")]
    WebSocket(#[from] WebSocketError),
}

impl CommandError {
    /// Report I/O errors with the corresponding path or stream name.
    pub fn io(path: impl AsRef<Path>, error: io::Error) -> Self {
        Self::Io {
            path: path.as_ref().to_owned(),
            error,
        }
    }

    /// Whether this error says the job has not yet finished.
    pub fn is_unfinished_job(&self) -> bool {
        matches!(self, Self::JobNotYetRunning(_) | Self::JobStillRunning(_))
    }

    fn icon(&self) -> &'static str {
        match self {
            Self::Clap(_) => "❓",
            Self::JobNotStarted(..) | Self::FirstJobNotStarted(..) | Self::PartialOutput(..) => {
                "❗"
            }
            Self::JobSkipped(..) => "⏩",
            Self::Quit => "👋",
            Self::Recursive(error) => error.icon(),
            _ => "❌",
        }
    }

    /// The icon and message of each error in this one, inner first.
    pub fn errors(&self) -> Vec<(&'static str, String)> {
        match self {
            Self::JobNotStarted(_, error) | Self::FirstJobNotStarted(_, error) => {
                let mut errors = error.errors();
                errors.push((self.icon(), self.to_string()));
                errors
            }
            Self::Recursive(error) => error.errors(),
            _ => vec![(self.icon(), self.to_string())],
        }
    }
}

impl From<ClientError<ApiError>> for CommandError {
    fn from(error: ClientError<ApiError>) -> Self {
        use ClientError::*;
        match error {
            InvalidRequest(e) => CommandError::Client(format!("Invalid request: {e}")),
            CommunicationError(e) if e.is_timeout() => CommandError::TimedOut,
            CommunicationError(e) => CommandError::Client(format!("Communication error: {e}")),
            InvalidUpgrade(e) => CommandError::Client(e.to_string()),
            ErrorResponse(e)
                if matches!(
                    e.error_code.as_deref().map(str::parse),
                    Some(Ok(ErrorCode::NoSession | ErrorCode::SessionNotCurrent))
                ) =>
            {
                CommandError::Session(e.message.to_owned())
            }
            ErrorResponse(e) if e.status() == StatusCode::NOT_FOUND => {
                CommandError::NotFound(e.message.to_owned())
            }
            ErrorResponse(e) if e.status() == StatusCode::REQUEST_TIMEOUT => CommandError::TimedOut,
            ErrorResponse(e) => CommandError::Client(e.message.to_owned()),
            ResponseBodyError(e) => CommandError::Client(e.to_string()),
            InvalidResponsePayload(_b, e) => CommandError::Client(e.to_string()),
            UnexpectedResponse(e) if e.status().is_redirection() => {
                if let Some(l) = e.headers().get("location") {
                    CommandError::Client(format!(
                        "Got {} to {}",
                        e.status(),
                        l.to_str().unwrap_or("?")
                    ))
                } else {
                    CommandError::Client(format!("Got {}", e.status()))
                }
            }
            UnexpectedResponse(e) => CommandError::Client(format!(
                "Unexpected response {} from {}",
                e.status(),
                e.url()
            )),
            Custom(e) => CommandError::Client(e.to_string()),
        }
    }
}

impl From<ClientError<ByteStream>> for CommandError {
    fn from(error: ClientError<ByteStream>) -> Self {
        match error.status() {
            Some(StatusCode::PAYLOAD_TOO_LARGE) => Self::TooMuchOutput,
            Some(StatusCode::NOT_FOUND) => Self::NotFound(String::from("Job output not found")),
            Some(status) => Self::Client(status.to_string()),
            None => Self::Client(error.to_string()),
        }
    }
}

impl From<ClientError<Upgraded>> for CommandError {
    fn from(error: ClientError<Upgraded>) -> Self {
        match error.status() {
            Some(StatusCode::NOT_FOUND) => {
                Self::NotFound(String::from("Interactive job not found"))
            }
            Some(status) => Self::Client(status.to_string()),
            None => Self::Client(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::iter::once;

    use chrono::Utc;

    use super::*;
    use crate::cli::Cli;

    /// A rack-wide target can't combine with `--binary` or `--file`.
    #[tokio::test]
    async fn output_needs_target() {
        let client =
            Client::new_with_client("http://[::1]:1", reqwest::Client::new(), Default::default());
        let output = JobOutputArgs::try_parse_from([
            "job-stdout",
            "--binary",
            "sea-say-sting-palm-tunnel-festival-pull-bid",
        ])
        .unwrap();
        let err = job_output(
            &mut Cli::default(),
            &client,
            &"*".parse::<TargetArg>().unwrap(),
            Stdout,
            output,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, CommandError::OutputNeedsTarget));
    }

    /// The watch settles only after the sled set is stable and every sled
    /// is terminal for consecutive polls.
    #[test]
    fn watch_settling() {
        fn sled(serial: &str) -> BaseboardId {
            BaseboardId {
                part_number: "913-0000019".to_owned(),
                serial_number: serial.to_owned(),
            }
        }
        let job_id: JobId = "sea-say-sting-palm-tunnel-festival-pull-bid"
            .parse()
            .unwrap();
        let terminal = JobStatus::Cancelled {
            job_id,
            time_cancelled: Utc::now(),
            actor: KeyId::random(),
        };
        let running = JobStatus::Started {
            job_id,
            time_started: Utc::now(),
        };

        let mut settling = Settling::default();
        let mut status = JobStatusMap::new();
        assert!(!settling.done(None, None, &status), "empty never settles");

        status.insert(sled("A"), terminal.clone());
        assert!(!settling.done(None, None, &status), "new sled resets");
        assert!(!settling.done(None, None, &status), "first quiet poll");
        assert!(
            !settling.done(None, None, &status),
            "quiet but too young for gossip"
        );
        assert!(settling.done(None, None, &status), "old enough, quiet");

        let mut settling = Settling::default();
        status.insert(sled("B"), running.clone());
        assert!(!settling.done(None, None, &status), "running sled holds");
        status.insert(sled("B"), terminal.clone());
        assert!(
            !settling.done(None, Some(2), &status),
            "the rack count must hold"
        );
        assert!(
            settling.done(None, Some(2), &status),
            "the rack count held twice"
        );

        let known = BTreeSet::from([sled("A"), sled("B")]);
        let mut settling = Settling::default();
        assert!(
            settling.done(Some(&known), None, &status),
            "known sleds settle on the first terminal poll"
        );
        status.insert(sled("B"), running);
        assert!(
            !settling.done(Some(&known), None, &status),
            "a running known sled holds"
        );
        status.insert(sled("B"), terminal);
        let missing = BTreeSet::from([sled("A"), sled("C")]);
        let mut settling = Settling::default();
        assert!(
            !settling.done(Some(&missing), None, &status),
            "a missing known sled holds"
        );
    }

    /// Anything the target grammar accepts stays a target.
    #[test]
    fn target_arg() {
        assert!(matches!("*".parse(), Ok(TargetArg::Target(_))));
        assert!(matches!("14".parse(), Ok(TargetArg::Target(_))));
        assert!(matches!(
            "913-0000019:BRM42220030".parse(),
            Ok(TargetArg::Target(_))
        ));
        assert!(matches!(
            "brm42220030".parse(),
            Ok(TargetArg::Abbreviated(sleds))
                if matches!(sleds.as_slice(), [SledArg::Serial(s)] if s == "brm42220030")
        ));
        assert!(matches!(
            "14,brm42220030".parse(),
            Ok(TargetArg::Abbreviated(sleds))
                if matches!(sleds.as_slice(), [SledArg::Sled(SledId::Cubby(14)), SledArg::Serial(_)])
        ));
        assert!(matches!(
            "913-0000019:BRM42220036,brm42220030".parse(),
            Ok(TargetArg::Abbreviated(sleds))
                if matches!(sleds.as_slice(), [SledArg::Sled(SledId::Baseboard(_)), SledArg::Serial(_)])
        ));
        assert!("n!ot,a:target".parse::<TargetArg>().is_err());
        assert!("*,brm42220030".parse::<TargetArg>().is_err());
    }

    /// [`ClientArgs`] must satisfy Clap's internal consistency asserts
    /// (unique shorts per subcommand, valid references).
    #[test]
    fn client_args() {
        ClientArgs::command().debug_assert();
    }

    /// Only commands that contact the server are online, and only the
    /// REPL, `job start`, and `job attach` handle SIGINT. `sush` with no
    /// command starts the REPL.
    #[test]
    fn command_properties() {
        let command = |words: &str| {
            let words = once("sush").chain(words.split_whitespace());
            let args = ClientArgs::try_parse_from(words).unwrap();
            args.command.unwrap_or_default()
        };
        for words in ["iam", "iam list", "job status"] {
            assert!(command(words).is_online(), "`{words}` is online");
        }
        for words in [
            "",
            "iam -l",
            "iam available",
            "set --rack r",
            "unset rack",
            "version",
            "quit",
        ] {
            assert!(!command(words).is_online(), "`{words}` is offline");
        }
        for words in ["", "job start uptime", "job attach"] {
            assert!(command(words).handles_sigint(), "`{words}` handles SIGINT");
        }
        for words in ["job status", "iam", "session", "version"] {
            assert!(
                !command(words).handles_sigint(),
                "`{words}` leaves SIGINT alone"
            );
        }
    }

    /// URL arguments lose surrounding whitespace and trailing slashes.
    #[test]
    fn url_args() {
        let url = |url: &str| {
            ClientArgs::try_parse_from(["sush", "--url", url])
                .ok()
                .and_then(|args| args.globals.url)
        };
        assert_eq!(
            url("https://[fe80::1%3]:12352"),
            Some("https://[fe80::1%3]:12352".into())
        );
        assert_eq!(
            url(" https://[fe80::1%3]:12352// "),
            Some("https://[fe80::1%3]:12352".into())
        );
        assert_eq!(url("/"), Some("".into()));
        assert_eq!(url(" "), Some("".into()));
    }

    #[test]
    fn login_refused_blames_build_skew() {
        let refused = || CommandError::Client(String::from("Authentication required, try `iam`"));
        let skewed = VersionInfo {
            version: String::from("0.1.0"),
            commit: String::from("not-this-build"),
        };
        assert!(matches!(
            login_refused(Some(skewed), refused()),
            CommandError::AuthnBuildMismatch { .. }
        ));
        assert!(matches!(
            login_refused(Some(VersionInfo::current()), refused()),
            CommandError::Client(_)
        ));
        assert!(matches!(
            login_refused(None, refused()),
            CommandError::Client(_)
        ));
    }
}
