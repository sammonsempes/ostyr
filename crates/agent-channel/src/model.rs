use crate::error::ChannelError;
use crate::proto::{EventBatch, ShellCloseReason, ShellFrame};
use crate::types::{
    AgentOnlyVerifier, AuditSink, BeatSink, ClockFn, CommandSource, DialFn, EventSink, ExecuteFn, FetchCapFn, IncomingConnections, NowFn,
    PackageSource, PackageStream, PauseFn, PendingRegistry, RelayFn, RevocationWatch, SharedDesktop, SharedPackages, SharedServerConfig,
    SharedSettings, SharedShell, SharedShellClaim, SharedState, ShellSink, ShellSource,
};
use agent_command::model::Command;
use axum::Router;
use secrecy::SecretString;
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio_rustls::TlsAcceptor;
use tonic::Status;


/// One word per `agent_command::model::Action` variant (F083A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandKind {
    Ping,
    CollectStatus,
    Isolate,
    Kill,
    RunScript,
    Update,
    Uninstall,
    ChangePolicy,
    InstallUpdates,
    Reboot,
    OpenShell,
    Stop,
    Quarantine,
    RestoreQuarantine,
    Scan,
    OpenDesktop,
    AvScan,
    DeployPackage,
}


pub const SETTINGS_SECTION: &str = "channel_settings";


pub const MAX_TOTAL_CONNECTIONS_LIMIT: usize = 1_000_000;


pub const IDENTITY_URI_PREFIX: &str = "urn:ostyr:agent:";


/// The agent id prefix a certificate issued under the device CA must carry.
pub const DEVICE_AGENT_PREFIX: &str = "android-";


pub const MAX_IDENTITY_COMPONENT_LENGTH: usize = 64;


pub const CONNECT_TIMEOUT_SECONDS: u64 = 10;


/// Relay addresses an agent file may list.
pub const MAX_RELAYS: usize = 4;


/// After the internal endpoint fails it is skipped this long, and a run on a relay is cut at this bound to try it again.
pub const PREFERRED_RETRY_SECONDS: u64 = 300;


pub const ALPN_H2: &[u8] = b"h2";


pub const HEARTBEAT_PATH: &str = "/ostyr.agent.v1.Heartbeat/Beat";


pub const EVENTS_PATH: &str = "/ostyr.agent.v1.Events/Push";


pub const SUBSCRIBE_PATH: &str = "/ostyr.agent.v1.Commands/Subscribe";


pub const REPORT_PATH: &str = "/ostyr.agent.v1.Commands/Report";


pub const SHELL_PATH: &str = "/ostyr.agent.v1.Shell/Attach";


/// Shell streams one agent may hold, apart from the `Stream` and `Inflight` slots.
pub const MAX_SHELL_STREAMS_PER_AGENT: usize = 1;


/// Largest `Data` payload of a shell frame, equal to the remote-shell recording frame bound (pinned by a test).
pub const MAX_SHELL_FRAME_BYTES: usize = 65_536;


/// Room for the tag and the three length bytes of the largest valid shell frame (pinned by a test that encodes it).
pub const MAX_SHELL_FRAME_OVERHEAD: usize = 4;


/// Decoding bound of the shell route: the encoded size of the largest valid frame.
pub const MAX_SHELL_MESSAGE_BYTES: usize = MAX_SHELL_FRAME_BYTES + MAX_SHELL_FRAME_OVERHEAD;


/// Largest terminal width and height in cells.
pub const MAX_TERMINAL_CELLS: u32 = 1_000;


/// From the stream open to the `Open` frame; not above the request timeout, which also cuts the open.
pub const SHELL_OPEN_SECONDS: u64 = 10;


/// Inbound silence after which a shell stream is dead.
pub const SHELL_DEAD_SECONDS: u64 = 60;


/// Period of the keepalive frames the agent sends, well under `SHELL_DEAD_SECONDS`.
pub const SHELL_KEEPALIVE_SECONDS: u64 = 20;


/// The text of every refused shell attach on the agent side.
pub const SHELL_REFUSED_TEXT: &str = "shell attach refused";


/// Longest wait for the injected writer to take one server frame.
pub const SHELL_WRITE_SECONDS: u64 = 10;


/// Longest wait on the injected shell sink.
pub const SHELL_SINK_SECONDS: u64 = 10;


/// Longest wait to hand one item to an agent that does not read.
pub const SHELL_SEND_SECONDS: u64 = 10;


/// Items queued toward the agent.
pub const SHELL_OUTBOUND_CAPACITY: usize = 8;


/// Pending and active shell sessions of the whole server.
pub const MAX_SHELL_SESSIONS: usize = 64;


/// Pending and active shell sessions of one tenant, so one tenant cannot fill the table of the others.
pub const MAX_SHELL_SESSIONS_PER_TENANT: usize = 16;


pub const SHELL_RATE_WINDOW_SECONDS: u64 = 1;


pub const MAX_SHELL_FRAMES_PER_SECOND: u32 = 1_000;


/// Encoded bytes of one session; with the frame overhead it stays under the remote-shell recording bound (pinned by a test).
pub const MAX_SHELL_BYTES_PER_SESSION: u64 = 200_000_000;


/// Frames of one session, keepalives included.
pub const MAX_SHELL_FRAMES_PER_SESSION: u64 = 1_000_000;


pub const DEFAULT_HEARTBEAT_INTERVAL_SECONDS: u64 = 30;


/// Reason reported when the executor cannot take an accepted command; its sequence is consumed, so the signer issues a new one.
pub const EXECUTOR_BUSY_REASON: &str = "executor busy, command not executed";


pub const NO_SHELL_EXECUTOR_REASON: &str = "no shell executor, command not executed";


pub const NO_DESKTOP_EXECUTOR_REASON: &str = "no desktop executor, command not executed";


pub const SHELL_DISABLED_REASON: &str = "shell disabled, command not executed";


pub const UNSUPPORTED_ACTION_REASON: &str = "action not supported by this agent, command not executed";


pub const INVALID_COMMAND_REASON: &str = "command invalid for its executor, command not executed";


/// The executors an agent run routes verified commands to; an absent one refuses its actions as unsupported. `restart` ends the run's streams when notified, so they redial.
#[derive(Clone, Copy, Default)]
pub struct Executors<'a> {
    pub shell: Option<&'a ExecuteFn<'a>>,
    pub desktop: Option<&'a ExecuteFn<'a>>,
    pub ping: Option<&'a ExecuteFn<'a>>,
    pub collect_status: Option<&'a ExecuteFn<'a>>,
    pub isolate: Option<&'a ExecuteFn<'a>>,
    pub kill: Option<&'a ExecuteFn<'a>>,
    pub reboot: Option<&'a ExecuteFn<'a>>,
    pub stop: Option<&'a ExecuteFn<'a>>,
    pub quarantine: Option<&'a ExecuteFn<'a>>,
    pub av_scan: Option<&'a ExecuteFn<'a>>,
    pub update: Option<&'a ExecuteFn<'a>>,
    pub change_policy: Option<&'a ExecuteFn<'a>>,
    pub deploy: Option<&'a ExecuteFn<'a>>,
    pub restart: Option<&'a tokio::sync::Notify>,
    pub healthy: Option<&'a tokio::sync::Notify>,
    pub version: &'a str,
}


/// Why an executor did not take an accepted command; each variant reports one fixed text, never peer text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecuteRefusal {
    Busy,
    NoShellExecutor,
    NoDesktopExecutor,
    ShellDisabled,
    Invalid,
    Unsupported,
}


impl std::fmt::Display for ExecuteRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Busy => EXECUTOR_BUSY_REASON,
            Self::NoShellExecutor => NO_SHELL_EXECUTOR_REASON,
            Self::NoDesktopExecutor => NO_DESKTOP_EXECUTOR_REASON,
            Self::ShellDisabled => SHELL_DISABLED_REASON,
            Self::Invalid => INVALID_COMMAND_REASON,
            Self::Unsupported => UNSUPPORTED_ACTION_REASON,
        })
    }
}


pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 1_048_576;


/// Highest `max_message_bytes` a setting may take: the events file of the example sink bounds its lines from it.
pub const MAX_MESSAGE_BYTES_LIMIT: usize = 4 * DEFAULT_MAX_MESSAGE_BYTES;


pub const DEFAULT_MAX_STREAMS_PER_AGENT: usize = 4;


pub const DEFAULT_MAX_REQUESTS_PER_WINDOW: u32 = 200;


pub const DEFAULT_RATE_WINDOW_SECONDS: u64 = 1;


pub const DEFAULT_MAX_CONNECTIONS_PER_AGENT: usize = 4;


pub const DEFAULT_MAX_STREAMS_PER_CONNECTION: u32 = 8;


pub const DEFAULT_MAX_INFLIGHT_PER_AGENT: usize = 8;


pub const DEFAULT_REQUEST_TIMEOUT_SECONDS: u64 = 30;


/// From TLS completion to the first HTTP/2 request: a peer that sends nothing, or only the preface, is dropped after this long.
pub const DEFAULT_FIRST_REQUEST_TIMEOUT_SECONDS: u64 = 10;


pub const DEFAULT_MAX_TOTAL_CONNECTIONS: usize = 1_024;


/// Connections still in their TLS handshake: beyond this the oldest one is dropped to make room, so stalled peers cannot keep agents out.
pub const DEFAULT_MAX_PENDING_HANDSHAKES: usize = 256;


/// Pending handshakes one source may hold; further connections from it are refused, so one host cannot evict the agents of the others.
pub const DEFAULT_MAX_PENDING_HANDSHAKES_PER_SOURCE: usize = 16;


/// Relayed connections still in their TLS handshake: beyond this the oldest of the busiest relayed source is dropped.
pub const DEFAULT_MAX_PENDING_RELAY_HANDSHAKES: usize = 256;


/// Addresses `relay_sources` may list.
pub const MAX_RELAY_SOURCES: usize = 4;


/// One deadline for the whole PROXY header, under `DEFAULT_HANDSHAKE_TIMEOUT_SECONDS`.
pub const PROXY_HEADER_SECONDS: u64 = 5;


/// Relayed connections in their header phase, all relays together: the size of `DEFAULT_MAX_PENDING_HANDSHAKES`.
pub const MAX_PROXY_HEADER_PENDING: usize = 256;


/// Relayed connections in their header phase for one relay address.
pub const MAX_PROXY_HEADER_PENDING_PER_RELAY: usize = 128;


/// Bytes 0 to 11 of a PROXY protocol v2 header.
pub const PROXY_SIGNATURE: [u8; 12] = [0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A];


/// The fixed prefix: signature, version and command, family and protocol, length.
pub const PROXY_PREFIX_BYTES: usize = 16;


/// Version 2 and the `PROXY` command; `LOCAL` is `0x20`.
pub const PROXY_COMMAND_BYTE: u8 = 0x21;


/// `AF_INET` over `STREAM`.
pub const PROXY_TCP4_BYTE: u8 = 0x11;


/// `AF_INET6` over `STREAM`.
pub const PROXY_TCP6_BYTE: u8 = 0x21;


/// Source address, destination address and the two ports of the IPv4 block.
pub const PROXY_TCP4_LENGTH: usize = 12;


/// Source address, destination address and the two ports of the IPv6 block.
pub const PROXY_TCP6_LENGTH: usize = 36;


/// Bytes of an IPv4 source address.
pub const PROXY_TCP4_SOURCE_BYTES: usize = 4;


/// Bytes of an IPv6 source address.
pub const PROXY_TCP6_SOURCE_BYTES: usize = 16;


/// Destination address and the two ports that follow the source in the IPv4 block.
pub const PROXY_TCP4_TAIL_BYTES: usize = 8;


/// Destination address and the two ports that follow the source in the IPv6 block.
pub const PROXY_TCP6_TAIL_BYTES: usize = 20;


/// An IPv6 source is folded to its /64: the host bits are cleared.
pub const IPV6_HOST_BITS: u32 = 64;


/// Under the five minutes of the specification, so an operator sees a silent agent before the contractual delay.
pub const DEFAULT_SILENCE_THRESHOLD_SECONDS: u64 = 150;


pub const DEFAULT_SILENCE_CHECK_INTERVAL_SECONDS: u64 = 10;


/// Default of `handshake_timeout_seconds`: a peer that has not finished its TLS handshake after this long is dropped.
pub const DEFAULT_HANDSHAKE_TIMEOUT_SECONDS: u64 = 10;


/// Largest accepted `handshake_timeout_seconds`, so a setting cannot let a stalled peer hold a task for long.
pub const MAX_HANDSHAKE_TIMEOUT_SECONDS: u64 = 60;


/// One delivery attempt (dial, stream, acknowledgements) is cut after this long, so a server holding the stream open cannot hang the agent.
pub const ATTEMPT_TIMEOUT_SECONDS: u64 = 60;


/// A unary call (`heartbeat`, `report_command`) is cut after this long, so a live but silent server cannot hang the agent.
pub const UNARY_TIMEOUT_SECONDS: u64 = 30;


/// Acknowledgements for batches not pending that one attempt tolerates before it stops reading.
pub const MAX_IGNORED_ACKS: usize = 8;


/// Refusal verdicts a command run keeps for its caller; later ones are counted and logged only.
pub const MAX_KEPT_REFUSALS: usize = 64;


/// Absolute bound of the acknowledgement read loop, whatever the number of pending batches.
pub const MAX_ACK_READS: usize = 4_096;


/// HTTP/2 keepalive ping interval: a server host that died without a FIN is detected after this plus the timeout.
pub const KEEPALIVE_INTERVAL_SECONDS: u64 = 10;


pub const KEEPALIVE_TIMEOUT_SECONDS: u64 = 10;


/// Server HTTP/2 keepalive ping interval, sent while idle too: an agent that vanished without a FIN is dropped after this plus the timeout.
pub const SERVER_KEEPALIVE_INTERVAL_SECONDS: u64 = 20;


pub const SERVER_KEEPALIVE_TIMEOUT_SECONDS: u64 = 10;


/// TCP keepalive on accepted sockets: idle time before the first probe, probe interval and probes, so a silent peer is dropped after 20 + 5 * 3 = 35 s.
pub const TCP_KEEPALIVE_IDLE_SECONDS: u64 = 20;


pub const TCP_KEEPALIVE_INTERVAL_SECONDS: u64 = 5;


pub const TCP_KEEPALIVE_RETRIES: u32 = 3;


pub const BACKOFF_INITIAL_MILLIS: u64 = 500;


/// The reconnection delay never exceeds this, jitter included.
pub const BACKOFF_MAX_MILLIS: u64 = 30_000;


/// Consecutive failed attempts, without any batch acknowledged, before a delivery gives up.
pub const MAX_RECONNECT_ATTEMPTS: u32 = 10;


/// Each attempt waits this many times longer than the previous one; half of a delay is fixed, the other half is jitter.
pub const BACKOFF_FACTOR: u64 = 2;


/// Largest exponent applied to `BACKOFF_FACTOR`: beyond it the delay is the maximum anyway.
pub const MAX_BACKOFF_SHIFT: u32 = 16;


pub const AUDIT_MODULE: &str = "agent-channel";


pub const AUDIT_ACTOR: &str = "agent-channel";


pub const SILENT_ACTION: &str = "agent.silent";


pub const BACK_ACTION: &str = "agent.back";


/// Agent-supplied text is cut to this many characters before it reaches a log line.
pub const MAX_LOGGED_TEXT_CHARS: usize = 128;


/// Digest bytes shown in a log line, hex-encoded: twice `MAX_LOGGED_TEXT_CHARS` characters.
pub const MAX_LOGGED_DIGEST_BYTES: usize = 64;


pub const TRUNCATION_MARKER: &str = "...[truncated]";


/// Most significant bit of the first serial byte: set means a negative DER integer.
pub const SERIAL_SIGN_BIT: u8 = 0x80;


/// Upper bound between a serial entering the revocation list and the close of that agent connections.
pub const REVOCATION_CLOSE_SECONDS: u64 = 5;


pub const PLACEHOLDER_ENDPOINT: &str = "http://agent-channel.invalid";


/// The agent identity, read from the verified client certificate and from nowhere else.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Identity {
    pub tenant: String,
    pub agent_id: String,
}


/// What a command source is asked for: the agent of the certificate, and whether the stream stays open with nothing to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subscription {
    pub identity: Identity,
    pub wait: bool,
}


/// A private key in PEM form; `Debug` shows no key byte.
#[derive(Debug)]
pub struct PrivateKeyPem {
    pub pem: SecretString,
}


#[derive(Clone, Debug)]
pub struct ServerTlsPaths {
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub agent_ca: PathBuf,
    pub device_ca: Option<PathBuf>,
}


/// The most certificates an agent authority file may hold: the old and the new one of a renewal.
pub const MAX_AGENT_AUTHORITIES: usize = 2;


/// The most `agent seen` lines of one start of the server: a full list says less, never more.
pub const MAX_SEEN_AGENTS: usize = 10_000;


/// One agent authority: the SHA-256 of its certificate in lowercase hexadecimal, and a verifier that trusts it alone.
#[derive(Debug)]
pub struct AgentAuthority {
    pub fingerprint: String,
    pub verifier: AgentOnlyVerifier,
}


/// What was already told: each authority fingerprint and agent once, and whether the full list was told.
#[derive(Debug, Default)]
pub struct SeenAgents {
    pub told: HashSet<(String, Identity)>,
    pub full: bool,
}


/// The agent authorities in force and the agents seen under each of them since the start.
#[derive(Debug)]
pub struct AgentAuthorities {
    pub authorities: Vec<AgentAuthority>,
    pub seen: Mutex<SeenAgents>,
    pub limit: usize,
}


/// Whether an agent is told under its authority: the first time only, and the full list once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sighting {
    New,
    Known,
    Full,
    Untold,
}


/// The server TLS configuration, the agent authorities one by one, and when a device CA is set the verifier of the agent authorities alone.
#[derive(Clone)]
pub struct ServerTls {
    pub config: SharedServerConfig,
    pub agent_only: Option<AgentOnlyVerifier>,
    pub agents: Arc<AgentAuthorities>,
}


#[derive(Clone, Debug)]
pub struct ClientTlsPaths {
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub platform_ca: PathBuf,
}


/// How the agent reads its private key and its trusted files: the platform readers judge the handle, tests inject plain ones.
#[derive(Clone, Copy)]
pub struct FileReaders {
    pub key: crate::types::KeyReader,
    pub certificates: crate::types::CertificatesReader,
    pub keys_loader: crate::types::KeysLoaderFn,
    pub spawn: crate::types::SpawnFn,
}


/// The revocation file as written: certificate serials in hexadecimal.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRevocationFile {
    pub revoked_serials: Vec<String>,
}


/// Revoked certificate serials, lowercase hexadecimal without leading zeros.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawRevocationFile")]
pub struct Revocations {
    pub serials: BTreeSet<String>,
}


/// Bounds and intervals of the server side, loadable from a configuration file; every field defaults to its `DEFAULT_*` const.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ChannelSettings {
    pub heartbeat_interval_seconds: u64,
    pub max_message_bytes: usize,
    pub max_streams_per_agent: usize,
    pub max_requests_per_window: u32,
    pub rate_window_seconds: u64,
    pub max_connections_per_agent: usize,
    pub max_streams_per_connection: u32,
    pub max_inflight_per_agent: usize,
    pub request_timeout_seconds: u64,
    pub handshake_timeout_seconds: u64,
    pub first_request_timeout_seconds: u64,
    pub max_total_connections: usize,
    pub max_pending_handshakes: usize,
    pub max_pending_handshakes_per_source: usize,
    pub max_pending_relay_handshakes: usize,
    pub relay_sources: Vec<IpAddr>,
    pub silence_threshold_seconds: u64,
    pub silence_check_interval_seconds: u64,
}


impl Default for ChannelSettings {
    fn default() -> Self {
        Self {
            heartbeat_interval_seconds: DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_streams_per_agent: DEFAULT_MAX_STREAMS_PER_AGENT,
            max_requests_per_window: DEFAULT_MAX_REQUESTS_PER_WINDOW,
            rate_window_seconds: DEFAULT_RATE_WINDOW_SECONDS,
            max_connections_per_agent: DEFAULT_MAX_CONNECTIONS_PER_AGENT,
            max_streams_per_connection: DEFAULT_MAX_STREAMS_PER_CONNECTION,
            max_inflight_per_agent: DEFAULT_MAX_INFLIGHT_PER_AGENT,
            request_timeout_seconds: DEFAULT_REQUEST_TIMEOUT_SECONDS,
            handshake_timeout_seconds: DEFAULT_HANDSHAKE_TIMEOUT_SECONDS,
            first_request_timeout_seconds: DEFAULT_FIRST_REQUEST_TIMEOUT_SECONDS,
            max_total_connections: DEFAULT_MAX_TOTAL_CONNECTIONS,
            max_pending_handshakes: DEFAULT_MAX_PENDING_HANDSHAKES,
            max_pending_handshakes_per_source: DEFAULT_MAX_PENDING_HANDSHAKES_PER_SOURCE,
            max_pending_relay_handshakes: DEFAULT_MAX_PENDING_RELAY_HANDSHAKES,
            relay_sources: Vec::new(),
            silence_threshold_seconds: DEFAULT_SILENCE_THRESHOLD_SECONDS,
            silence_check_interval_seconds: DEFAULT_SILENCE_CHECK_INTERVAL_SECONDS,
        }
    }
}


/// Refusals and outcomes since the server started.
#[derive(Debug, Default)]
pub struct Counters {
    pub oversized: AtomicU64,
    pub envelopes_oversized: AtomicU64,
    pub rate_limited: AtomicU64,
    pub stream_limited: AtomicU64,
    pub connection_limited: AtomicU64,
    pub inflight_limited: AtomicU64,
    pub timed_out: AtomicU64,
    pub identity_mismatch: AtomicU64,
    pub events_acknowledged: AtomicU64,
    pub commands_accepted: AtomicU64,
    pub commands_refused: AtomicU64,
    pub connections_capped: AtomicU64,
    pub handshake_timeouts: AtomicU64,
    pub first_request_timeouts: AtomicU64,
    pub handshakes_evicted: AtomicU64,
    pub handshakes_refused: AtomicU64,
    pub proxy_bad_signature: AtomicU64,
    pub proxy_bad_command: AtomicU64,
    pub proxy_bad_family: AtomicU64,
    pub proxy_bad_length: AtomicU64,
    pub proxy_bad_source: AtomicU64,
    pub proxy_header_io: AtomicU64,
    pub proxy_header_timeout: AtomicU64,
    pub proxy_header_refused: AtomicU64,
    pub relay_peer_unknown: AtomicU64,
    pub shell_unexpected: AtomicU64,
    pub shell_limited: AtomicU64,
    pub shell_open_timeouts: AtomicU64,
    pub shell_malformed: AtomicU64,
    pub shell_gate_refused: AtomicU64,
    pub shell_opened: AtomicU64,
    pub shell_budget: AtomicU64,
    pub shell_dead: AtomicU64,
    pub shell_sink_timeouts: AtomicU64,
    pub shell_sink_failed: AtomicU64,
    pub shell_send_timeouts: AtomicU64,
    pub shell_lifetime: AtomicU64,
    pub desktop_malformed: AtomicU64,
    pub desktop_relay_busy: AtomicU64,
    pub desktop_relay_capped: AtomicU64,
    pub desktop_relay_failed: AtomicU64,
    pub desktop_reply_oversized: AtomicU64,
    pub desktop_relayed: AtomicU64,
    pub shell_claim_malformed: AtomicU64,
    pub shell_claim_busy: AtomicU64,
    pub shell_claim_capped: AtomicU64,
    pub shell_claim_failed: AtomicU64,
    pub shell_claim_reply_oversized: AtomicU64,
    pub shell_claim_relayed: AtomicU64,
    pub fetch_malformed: AtomicU64,
    pub fetch_agent_limited: AtomicU64,
    pub fetch_capped: AtomicU64,
    pub fetch_not_found: AtomicU64,
    pub fetch_source_failed: AtomicU64,
    pub fetch_oversized: AtomicU64,
    pub fetch_idle_timeouts: AtomicU64,
    pub fetch_deadlines: AtomicU64,
    pub fetch_send_timeouts: AtomicU64,
    pub fetch_served: AtomicU64,
}


/// What one agent currently holds: connections, streams, requests in flight and, in the current rate window, its batches and its other requests.
#[derive(Clone, Debug)]
pub struct AgentLoad {
    pub connections: usize,
    pub streams: usize,
    pub inflight: usize,
    pub shells: usize,
    pub window_started: Instant,
    pub events_count: u32,
    pub control_count: u32,
}


/// The two counts of an agent's rate window: its event batches, and everything else it asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestKind {
    Events,
    Control,
}


/// When an agent last sent a heartbeat and whether its silence was already recorded.
#[derive(Clone, Debug)]
pub struct Presence {
    pub last_beat: Instant,
    pub silent: bool,
}


/// The two injected ends of the server: where batches go and where each agent's orders come from.
pub struct Sources {
    pub events: EventSink,
    pub commands: CommandSource,
    pub packages: Option<SharedPackages>,
    pub desktop: Option<SharedDesktop>,
    pub shell_claim: Option<SharedShellClaim>,
    pub shell: Option<SharedShell>,
    pub beats: Option<BeatSink>,
}


/// At most this many envelopes of one source are read per subscription.
pub const MAX_SUBSCRIBE_ENVELOPES: usize = 64;


/// A subscription stream ends cleanly after this long, whatever its source does.
pub const SUBSCRIBE_STREAM_SECONDS: u64 = 60;


/// Shared by every connection: bounds, counters, per-agent load, heartbeats and the injected ends (event sink, command source, audit).
pub struct ServerState {
    pub settings: SharedSettings,
    pub counters: Counters,
    pub load: Mutex<HashMap<Identity, AgentLoad>>,
    pub events: EventSink,
    pub commands: CommandSource,
    pub presence: Mutex<HashMap<Identity, Presence>>,
    pub audit: AuditSink,
    pub now: Box<NowFn>,
    pub beats: Option<BeatSink>,
}


/// The kinds of per-agent slot: an open connection, an open stream, a request being handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Connection,
    Stream,
    Inflight,
    Shell,
}


/// One slot of an agent; dropping it gives the slot back.
pub struct SlotPermit {
    pub state: Arc<ServerState>,
    pub identity: Identity,
    pub kind: SlotKind,
}


/// Everything a running `Events` stream needs; the permit goes with the stream.
pub struct PushSession {
    pub state: Arc<ServerState>,
    pub identity: Identity,
    pub permit: SlotPermit,
}


/// What the agent decided about one command envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandVerdict {
    pub digest: Vec<u8>,
    pub accepted: bool,
    pub reason: String,
}


/// What `run_connection` receives from `serve`: the cap on authenticated connections and the signal that drops a connection still in its handshake.
#[derive(Debug)]
pub struct Admission {
    pub connections: Arc<Semaphore>,
    pub capacity: usize,
    pub evicted: oneshot::Receiver<()>,
    pub agent_only: Option<AgentOnlyVerifier>,
    pub agents: Arc<AgentAuthorities>,
}


/// The listener a connection came in on: the direct one, or the relay one whose source is named by a PROXY header.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ListenerKind {
    Direct,
    Relay,
}


/// A callback the accept loop runs every `period`, inside the loop itself.
pub struct ServerTick {
    pub period: Duration,
    pub on_tick: crate::types::TickFn,
}


/// What the accept loop wakes for: a connection of one listener, or a tick.
pub enum LoopEvent {
    Accepted(ListenerKind, std::io::Result<tokio::net::TcpStream>),
    Tick,
}


/// Why a relayed connection was refused before its TLS handshake; each variant has its own counter and fixed text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyRefusal {
    Signature,
    Command,
    Family,
    Length,
    Source,
    Io,
    Timeout,
}


/// The address family of an accepted PROXY block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyFamily {
    Tcp4,
    Tcp6,
}


/// Relayed connections in their header phase: all together and per relay address.
#[derive(Debug, Default)]
pub struct HeaderPhase {
    pub total: usize,
    pub per_relay: HashMap<IpAddr, usize>,
}


/// One place in the header phase; dropping it gives the place back.
#[derive(Debug)]
pub struct HeaderPermit {
    pub phase: Arc<Mutex<HeaderPhase>>,
    pub relay: IpAddr,
}


/// The relay listener of the server: its connections and the one deadline of the PROXY header.
pub struct RelayListener {
    pub incoming: IncomingConnections,
    pub header_limit: Duration,
}


/// What every accepted connection needs, cloned into its task.
#[derive(Clone)]
pub struct Serving {
    pub acceptor: TlsAcceptor,
    pub agent_only: Option<AgentOnlyVerifier>,
    pub agents: Arc<AgentAuthorities>,
    pub router: Router,
    pub state: SharedState,
    pub revocations: RevocationWatch,
    pub connections: Arc<Semaphore>,
    pub registry: PendingRegistry,
    pub phase: Arc<Mutex<HeaderPhase>>,
    pub header_limit: Duration,
}


/// A connection still in its TLS handshake: the source it came from and the signal that drops it.
#[derive(Debug)]
pub struct PendingHandshake {
    pub kind: ListenerKind,
    pub source: IpAddr,
    pub stop: oneshot::Sender<()>,
}


/// Event batches of one delivery: what is still unacknowledged, what was acknowledged, and the failures since the last progress.
#[derive(Debug)]
pub struct Delivery {
    pub pending: Vec<EventBatch>,
    pub acknowledged: Vec<u64>,
    pub rejected: Vec<EventBatch>,
    pub failures: u32,
    pub last: Result<(), ChannelError>,
}


/// What a finished delivery settled: the acknowledged sequences and the batches the server refused as too large.
#[derive(Debug)]
pub struct Delivered {
    pub acknowledged: Vec<u64>,
    pub rejected: Vec<EventBatch>,
}


/// The verdict on one envelope and, when it was accepted, the command `verify_command` returned.
#[derive(Debug)]
pub struct Judged {
    pub verdict: CommandVerdict,
    pub command: Option<Command>,
}


/// What a command run keeps: the counts of accepted and refused commands and at most `MAX_KEPT_REFUSALS` refusal verdicts.
#[derive(Debug, Default)]
pub struct CommandRun {
    pub refusals: Vec<CommandVerdict>,
    pub accepted: u64,
    pub refused: u64,
}


/// Why an agent closed its shell: the only reasons an agent may claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentCloseReason {
    Exited,
    AgentError,
}


/// How a shell stream ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellEnd {
    AgentClosed(AgentCloseReason),
    PlatformClosed,
    Dead,
    Lifetime,
    Budget,
    Malformed,
    SinkTimeout,
    SinkFailed,
    SendTimeout,
    Dropped,
    Transport,
    Oversized,
}


/// What the server hands to the injected shell sink: agent output, a keepalive, the end of the stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellSinkEvent {
    Output(Vec<u8>),
    Tick,
    Ended(ShellEnd),
}


/// What the injected shell source gives to the agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellInput {
    Data(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close(ShellCloseReason),
}


/// A validated frame from the agent after `Open`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentFrame {
    Data(Vec<u8>),
    Keepalive,
    Close(AgentCloseReason),
}


/// One merged item of a running shell stream.
#[derive(Debug)]
pub enum ShellIn {
    Frame(ShellFrame, usize),
    Lifetime,
    Silent,
    Transport(Status),
    Eof,
    Input(ShellInput),
}


/// An approved session waiting for its agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingShell {
    pub start_deadline: u64,
    pub max_seconds: u64,
}


/// Pending sessions by identity and session id, and the number of sessions running.
#[derive(Debug, Default)]
pub struct GateTable {
    pub pending: HashMap<(Identity, String), PendingShell>,
    pub active: usize,
    pub active_by_tenant: HashMap<String, usize>,
    pub running: HashSet<(Identity, String)>,
}


/// The sessions the platform approved; entries are added before the command is offered and taken once by the agent.
pub struct ShellGate {
    pub table: Mutex<GateTable>,
    pub clock: Box<ClockFn>,
}


/// One running session of the gate; dropping it gives the place back.
pub struct ActiveShell {
    pub gate: Arc<ShellGate>,
    pub identity: Identity,
    pub session_id: String,
}


/// What `gate_take` returns: the lifetime of the session and its place.
pub struct ShellTake {
    pub max_seconds: u64,
    pub active: ActiveShell,
}


#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GateError {
    #[error("shell gate is full")]
    Full,
    #[error("shell session id is not valid")]
    InvalidSessionId,
    #[error("shell session is already pending")]
    Duplicate,
    #[error("the tenant holds too many shell sessions")]
    TenantFull,
}


/// The gate and the injected ends of the shell stream.
pub struct ShellState {
    pub gate: Arc<ShellGate>,
    pub sink: ShellSink,
    pub source: ShellSource,
}


/// What the budgets of one session have counted.
#[derive(Clone, Copy, Debug)]
pub struct ShellMeter {
    pub frames: u64,
    pub bytes: u64,
    pub window_started: Instant,
    pub window_frames: u32,
}


/// Reads the gRPC message prefixes of the shell request body: the bytes of the prefix seen, the length being read, the bytes left in the message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WireScan {
    pub prefix_seen: u8,
    pub length: u32,
    pub remaining: u32,
}


/// Everything a running shell stream needs.
pub struct ShellRun {
    pub state: Arc<ServerState>,
    pub shell: Arc<ShellState>,
    pub identity: Identity,
    pub session_id: String,
    pub started: Instant,
    pub lifetime: Duration,
    pub sender: mpsc::Sender<Result<ShellFrame, Status>>,
}


/// Bytes of a gRPC message prefix: one flag byte, then the four-byte big-endian length.
pub const GRPC_PREFIX_BYTES: u8 = 5;


/// Bits shifted in per length byte.
pub const BITS_PER_BYTE: u32 = 8;


/// How an attached shell ended on the agent side; the text of a peer never appears in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellClientEnd {
    ServerClosed,
    StreamEnded,
    Dead,
    WriteTimeout,
    WriteFailed,
    Malformed,
    Oversized,
    Transport,
}


/// A validated frame from the server: one sealed frame or the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerFrame {
    Data(Vec<u8>),
    Close,
}


/// Where the agent hands a valid terminal size: a latest-size slot every frame overwrites, a one-slot wake for the thread owning the PTY master, and a count.
#[derive(Clone, Debug)]
pub struct ResizeHook {
    pub latest: Arc<std::sync::Mutex<Option<(u16, u16)>>>,
    pub wake: std::sync::mpsc::SyncSender<()>,
    pub dropped: Arc<AtomicU64>,
}


pub const DESKTOP_PATH: &str = "/ostyr.agent.v1.Desktop/Claim";


/// Encoded size of the largest valid claim message: agent-command `MAX_DESKTOP_CLAIM_BYTES` 4 407 plus a tag and a two byte length (pinned by a test).
pub const MAX_DESKTOP_CLAIM_MESSAGE_BYTES: usize = 4_410;


/// Encoded size of the largest valid reply message: agent-command `MAX_DESKTOP_REPLY_BYTES` 888 plus a tag and a two byte length (pinned by a test).
pub const MAX_DESKTOP_REPLY_MESSAGE_BYTES: usize = 891;


/// Seconds the agent waits for the whole claim call (ready plus reply) before it fails.
pub const DESKTOP_REPLY_SECONDS: u64 = 10;


/// Seconds the claim route waits for the relay function, under the agent's window and above the gateway's own request (about 8).
pub const DESKTOP_RELAY_SECONDS: u64 = 9;


/// Claims being relayed at once across the gateway.
pub const MAX_DESKTOP_RELAYS_IN_FLIGHT: usize = 64;


/// The only scheme the agent signs a claim with: the one RD6G6 verifies (`ECDSA_P256_SHA256`, which agent-enrol issues).
pub const CLAIM_SIGNATURE_SCHEME: rustls::SignatureScheme = rustls::SignatureScheme::ECDSA_NISTP256_SHA256;


/// The fixed text of every refusal of the claim call; the server's own text is never kept.
pub const DESKTOP_CLIENT_REFUSED_TEXT: &str = "the desktop claim was refused";


/// The accepted `OpenDesktop` order: the key id that signed it and its session id, from which the claim and its expectation are both built.
#[derive(Clone, Copy, Debug)]
pub struct DesktopOrder<'order> {
    pub key_id: &'order str,
    pub session_id: &'order str,
}


/// What the claim call reads once: the TLS config the channel was built from, one snapshot of the command keys, the random and the clock.
pub struct DesktopClaimInput<'input> {
    pub config: &'input rustls::ClientConfig,
    pub keys: &'input agent_command::model::TrustedKeys,
    pub fill: agent_command::types::FillFn,
    pub sign: crate::types::SignFn,
    pub clock: &'input ClockFn,
}


/// The credentials of one granted session; both values are secrets and `Debug` redacts them.
#[derive(Debug)]
pub struct DesktopGranted {
    pub device_token: SecretString,
    pub password: SecretString,
}


/// The relay function failed or refused; fixed, no source and no text of the platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    #[error("the desktop relay failed")]
    Failed,
    #[error("the desktop relay refused the claim")]
    Refused,
}


/// Why a claim got no relay slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesktopRefusal {
    AgentBusy,
    GatewayFull,
}


/// The injected relay function and the identities relaying now; one identity holds at most one claim, the table length is the gateway-wide count.
pub struct DesktopState {
    pub relay: RelayFn,
    pub running: Mutex<HashSet<Identity>>,
    pub max_concurrent: usize,
}


/// One relay slot of one identity; dropping it gives the slot back.
pub struct DesktopPermit {
    pub desktop: SharedDesktop,
    pub identity: Identity,
}


pub const SHELL_CLAIM_PATH: &str = "/ostyr.agent.v1.ShellClaim/Claim";


/// Encoded size of the largest valid claim message: agent-command `MAX_SHELL_CLAIM_BYTES` 4 498 plus a tag and a two byte length (pinned by a test).
pub const MAX_SHELL_CLAIM_MESSAGE_BYTES: usize = 4_501;


/// Encoded size of the largest valid reply message: agent-command `MAX_SHELL_REPLY_BYTES` 466 plus a tag and a two byte length (pinned by a test).
pub const MAX_SHELL_REPLY_MESSAGE_BYTES: usize = 469;


/// Seconds the agent waits for the whole shell claim call (ready plus reply) before it fails.
pub const SHELL_CLAIM_SECONDS: u64 = 10;


/// Seconds the claim route waits for the relay function: under the agent's window, above the gateway's own request (`SHELL_CLAIM_REQUEST_MS` 8 000).
pub const SHELL_CLAIM_RELAY_SECONDS: u64 = 9;


/// Shell claims being relayed at once across the gateway.
pub const MAX_SHELL_CLAIMS_IN_FLIGHT: usize = 16;


/// The fixed text of every refusal of the shell claim call; the server's own text is never kept.
pub const SHELL_CLAIM_CLIENT_REFUSED_TEXT: &str = "the shell claim was refused";


/// The accepted `OpenShell` order: the key id that signed it and its session id.
#[derive(Clone, Copy, Debug)]
pub struct ShellOrder<'order> {
    pub key_id: &'order str,
    pub session_id: &'order str,
}


/// A claimed shell session: the secret, and the tenant and agent id of the one certificate read that built the claim (they feed the frame key derivation).
pub struct ClaimedShell {
    pub secret: agent_command::shell_claim::ShellSecret,
    pub tenant: String,
    pub agent_id: String,
}


/// What the shell claim call reads once: the TLS config the channel was built from, one snapshot of the command keys, the random and the clock.
pub struct ShellClaimInput<'input> {
    pub config: &'input rustls::ClientConfig,
    pub keys: &'input agent_command::model::TrustedKeys,
    pub fill: agent_command::types::FillFn,
    pub sign: crate::types::SignFn,
    pub clock: &'input ClockFn,
}


/// The injected relay function and the identities claiming now; one identity holds at most one claim, the table length is the gateway-wide count.
pub struct ShellClaimState {
    pub relay: RelayFn,
    pub running: Mutex<HashSet<Identity>>,
    pub max_concurrent: usize,
}


/// One shell claim slot of one identity; dropping it gives the slot back.
pub struct ShellClaimPermit {
    pub shell_claim: SharedShellClaim,
    pub identity: Identity,
}


pub const FETCH_PATH: &str = "/ostyr.agent.v1.Packages/Fetch";


/// Decoding bound of the fetch route: the encoded size of the largest valid request, a tag, a length and 64 hex characters.
pub const MAX_FETCH_REQUEST_BYTES: usize = 66;


pub const FETCH_DIGEST_CHARS: usize = 64;


/// Hex characters of a package digest that reach a log.
pub const FETCH_LOGGED_DIGEST_CHARS: usize = 8;


/// Largest data field of one `PackageFrame`.
pub const FETCH_FRAME_BYTES: usize = 65_536;


/// The whole stream of one fetch.
pub const FETCH_DEADLINE_SECONDS: u64 = 900;


/// No attempt to open a fetch starts later than this after the first one: 300 s are left for the transfer.
pub const FETCH_LAST_START_SECONDS: u64 = 600;


/// Attempts to open one fetch, the first included.
pub const MAX_FETCH_ATTEMPTS: u32 = 40;


/// The longest wait for the next chunk of the source, or for the client to take a frame.
pub const FETCH_IDLE_SECONDS: u64 = 30;


/// Fetches running at once in the whole gateway.
pub const MAX_CONCURRENT_FETCHES: usize = 8;


/// Frames queued between the source and the connection.
pub const FETCH_QUEUE_FRAMES: usize = 2;


/// Why a package source gave no stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageRefusal {
    NotFound,
    Unavailable,
}


/// Why a fetch got no slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchRefusal {
    AgentBusy,
    GatewayFull,
}


/// The injected source and the identities fetching now; one identity holds at most one fetch, and the table length is the gateway-wide count.
pub struct PackagesState {
    pub source: PackageSource,
    pub running: Mutex<HashSet<Identity>>,
    pub max_concurrent: FetchCapFn,
}


/// One fetch slot of one identity; dropping it gives the slot back.
pub struct FetchPermit {
    pub packages: SharedPackages,
    pub identity: Identity,
}


/// One running fetch: the source, the bytes sent so far and the end of the whole stream.
pub struct FetchRun {
    pub source: PackageStream,
    pub sent: u64,
    pub deadline: tokio::time::Instant,
    pub finished: bool,
    pub state: SharedState,
}


/// Largest frame the client accepts: `FETCH_FRAME_BYTES` plus this much for the protobuf tag and length.
pub const FETCH_FRAME_OVERHEAD_BYTES: usize = 16;


const MIB: u64 = 1_048_576;


/// Free space that must remain beyond the package size before the first byte is fetched.
pub const FREE_SPACE_MARGIN_BYTES: u64 = 64 * MIB;


/// Mode of the staged file.
pub const STAGED_FILE_MODE: u32 = 0o600;


/// Mode bits a staging directory must not carry: any group or other access.
pub const STAGING_DIR_FORBIDDEN_BITS: u32 = 0o077;


/// Why a staging directory is not trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StagingFault {
    #[error("it does not exist")]
    Missing,
    #[error("it is not a directory or is a symbolic link")]
    NotDirectory,
    #[error("it belongs to another user")]
    WrongOwner,
    #[error("it is open to the group or to others")]
    TooOpen,
}


/// The staging directory opened once without following a link; every file operation is relative to this handle.
pub struct StagingDir {
    pub handle: std::fs::File,
    pub path: PathBuf,
}


/// The platform part of a fetch: open and judge the directory, create a new file in it, read its free space, remove a file.
#[derive(Clone, Copy)]
pub struct FetchPlatform {
    pub open_dir: crate::types::OpenDirFn,
    pub create_file: crate::types::CreateFileFn,
    pub free_bytes: crate::types::FreeBytesFn,
    pub remove_file: crate::types::RemoveFileFn,
}


/// How a fetch opens its stream: a connection for each attempt, the wait between two attempts and the random part of that wait.
pub struct FetchOpener<'a> {
    pub dial: &'a DialFn,
    pub pause: &'a PauseFn,
    pub jitter: fn() -> u64,
}


/// The idle bound for each wait and the bound for the whole fetch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetchLimits {
    pub idle: Duration,
    pub total: Duration,
}


/// A package staged in the directory: its digest and size were checked as it arrived and the file and directory were synced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staged {
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
}


/// The file being written, the running digest and the byte count.
pub struct Receiving {
    pub file: std::fs::File,
    pub hasher: ring::digest::Context,
    pub received: u64,
}


/// Removes the staged file when dropped, unless the fetch was committed.
pub struct StagedGuard {
    pub dir: Arc<StagingDir>,
    pub name: String,
    pub remove: crate::types::RemoveFileFn,
    pub keep: bool,
}
