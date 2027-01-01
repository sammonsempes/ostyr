use crate::error::{ChannelError, FetchError};
use crate::model::{
    ChannelSettings, DesktopState, ExecuteRefusal, Identity, PackageRefusal, PackagesState, PendingHandshake, RelayError, Revocations, ServerState,
    ShellClaimState, ShellInput, ShellSinkEvent, ShellState, StagingDir, Subscription,
};
use crate::proto::{CommandEnvelope, EventAck, EventBatch, PackageFrame, ShellFrame};
use agent_command::model::Command;
use arc_swap::ArcSwap;
use core_config::types::SharedAuditFn;
use std::collections::VecDeque;
use std::error::Error;
use std::fs::File;
use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_stream::Stream;
use tonic::transport::Channel;
use tonic::Status;


/// The signing step of a desktop claim, injected so its failure can be tested.
pub type SignFn = fn(&dyn rustls::sign::Signer, &[u8]) -> Result<Vec<u8>, rustls::Error>;


/// Fired once by the server when every start file is open and the signal handlers are registered.
pub type ReadySender = tokio::sync::oneshot::Sender<()>;


pub type EventWriter = Box<dyn Write + Send>;


pub type SyncFn = Box<dyn Fn() -> io::Result<()> + Send>;


/// Called by the accept loop on every tick of the server; it is synchronous and never waits.
pub type TickFn = Box<dyn FnMut() + Send>;


/// The ticks of the accept loop, merged with its connections.
pub type TickStream = Pin<Box<dyn Stream<Item = ()> + Send>>;


/// Connections in their TLS handshake, locked only to register one or to evict one.
pub type PendingRegistry = Arc<Mutex<Vec<PendingHandshake>>>;


pub type SharedServerConfig = Arc<rustls::ServerConfig>;


/// A client certificate verifier trusting the agent authorities alone, or one of them.
pub type AgentOnlyVerifier = Arc<dyn rustls::server::danger::ClientCertVerifier>;


pub type SharedClientConfig = Arc<rustls::ClientConfig>;


pub type IncomingConnections = Pin<Box<dyn Stream<Item = io::Result<TcpStream>> + Send>>;


pub type ShutdownSignal = Pin<Box<dyn Future<Output = ()> + Send>>;


pub type RevocationWatch = watch::Receiver<Revocations>;


pub type SharedSettings = Arc<ArcSwap<ChannelSettings>>;


pub type RevocationSender = Arc<watch::Sender<Revocations>>;


pub type BoxError = Box<dyn Error + Send + Sync>;


pub type SinkFuture = Pin<Box<dyn Future<Output = Result<(), BoxError>> + Send>>;


/// Durably accepts one batch of an agent; the batch is acknowledged only when this succeeds.
pub type EventSink = Box<dyn Fn(Identity, EventBatch) -> SinkFuture + Send + Sync>;


/// Told of each accepted heartbeat: the certificate's identity and the checked version; it runs before the reply, so it must never block.
pub type BeatSink = Arc<dyn Fn(&Identity, &str) + Send + Sync>;


pub type CommandStream = Pin<Box<dyn Stream<Item = Vec<u8>> + Send>>;


/// Opens the stream of `agent-command` envelope bytes destined to one agent; a source may ignore `wait` and end.
pub type CommandSource = Box<dyn Fn(Subscription) -> CommandStream + Send + Sync>;


pub type AckStream = Pin<Box<dyn Stream<Item = Result<EventAck, Status>> + Send>>;


pub type EnvelopeStream = Pin<Box<dyn Stream<Item = Result<CommandEnvelope, Status>> + Send>>;


/// Receives what an agent shell sends; each call is awaited under a deadline.
pub type ShellSink = Box<dyn Fn(Identity, String, ShellSinkEvent) -> SinkFuture + Send + Sync>;


pub type ShellInputStream = Pin<Box<dyn Stream<Item = ShellInput> + Send>>;


/// Opens what the platform sends to the shell of one session.
pub type ShellSource = Box<dyn Fn(Identity, String) -> ShellInputStream + Send + Sync>;


pub type ShellInbound = Pin<Box<dyn Stream<Item = Result<(ShellFrame, usize), Status>> + Send>>;


/// The first inbound item of a shell stream, or the open deadline.
pub type FirstShellItem = Result<Option<Result<(ShellFrame, usize), Status>>, tokio::time::error::Elapsed>;


/// The wire lengths of the shell messages the scanner has seen and the handler has not yet paired with a decoded frame.
pub type WireLengths = Arc<Mutex<VecDeque<usize>>>;


pub type ShellStream = Pin<Box<dyn Stream<Item = Result<ShellFrame, Status>> + Send>>;


pub type SharedShell = Arc<ShellState>;


/// The relay function of the claim route: the identity from the certificate and the opaque claim bytes in, the opaque reply bytes out.
pub type RelayFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, RelayError>> + Send>>;


pub type RelayFn = Box<dyn Fn(Identity, Vec<u8>) -> RelayFuture + Send + Sync>;


pub type SharedDesktop = Arc<DesktopState>;


pub type SharedShellClaim = Arc<ShellClaimState>;


pub type SharedState = Arc<ServerState>;


/// Receives each accepted command as it arrives; it must hand the work off and return quickly, `Ok` when the work was taken over.
pub type ExecuteFn<'a> = dyn Fn(Command) -> Result<(), ExecuteRefusal> + Send + Sync + 'a;


/// Reads the monotonic time for the server limiter; production passes `system_now`.
pub type NowFn = dyn Fn() -> Instant + Send + Sync;


pub type ClockFn = dyn Fn() -> u64 + Send + Sync;


/// The future of a shell claim.
pub type ShellClaimFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<crate::model::ClaimedShell, crate::error::ChannelError>> + Send>>;


/// The shell claim hook: channel, key id, session id.
pub type ShellClaimFn = dyn Fn(tonic::transport::Channel, String, String) -> ShellClaimFuture + Send + Sync;


/// Reads one snapshot of the command keys; called afresh for every claim.
pub type KeysFn = dyn Fn() -> io::Result<agent_command::model::TrustedKeys> + Send + Sync;


pub type GrpcResponse = http::Response<tonic::body::Body>;


/// Writes one audit record; the server example injects the append of the platform audit log.
pub type AuditSink = Box<SharedAuditFn>;


pub type DialFuture = Pin<Box<dyn Future<Output = Result<Channel, ChannelError>> + Send>>;


/// Opens a fresh channel to the server; called again after every failure.
pub type DialFn = dyn Fn() -> DialFuture + Send + Sync;


/// Ends the command stream cleanly between two envelopes when it completes.
pub type StopFuture = Pin<Box<dyn Future<Output = ()> + Send>>;


pub type PauseFuture = Pin<Box<dyn Future<Output = ()> + Send>>;


/// Waits for the given delay; injected so tests do not sleep.
pub type PauseFn = dyn Fn(Duration) -> PauseFuture + Send + Sync;


/// Reads the first lines of a locked claimed file and whether the overflow went back to the spool; injected so tests can fail it.
pub type LoadFn = fn(&File, &Path, u64, usize) -> io::Result<(Vec<String>, bool)>;


/// The function that opens the old quarantine and the lock attempts of one rewrite.
pub type RewriteHooks = (fn(&Path) -> io::Result<Option<File>>, u32);


/// Reads a private key file; the Windows production reader judges the handle it reads.
pub type KeyReader = fn(&Path) -> Result<crate::model::PrivateKeyPem, crate::error::ChannelError>;


/// Reads the certificates of a trusted file (certificate, platform CA).
pub type CertificatesReader = fn(&Path) -> Result<Vec<rustls_pki_types::CertificateDer<'static>>, crate::error::ChannelError>;


/// Builds the loader of the trusted keys file, which notes the digest of the text it parsed; the Windows production one judges the handle it reads.
pub type KeysLoaderFn =
    fn(std::path::PathBuf, agent_command::types::SeenDigest) -> Box<core_config::types::LoaderFn<agent_command::model::TrustedKeys>>;


/// Loads the agent file.
pub type AgentLoader = fn(&Path) -> Result<crate::agent_app::AgentFile, crate::error::AppError>;


pub type AclJudge = fn(&File, &Path) -> Result<(), sys_windows::types::DirAclError>;


/// Judges the fixed-name entries of the spool directories that already exist; injected so tests can refuse or record them.
pub type EntriesJudge = fn(&[PathBuf]) -> Result<(), sys_windows::types::DirAclError>;


/// The sealed frames of the agent, one per item, each at most `MAX_SHELL_FRAME_BYTES`; a failed read ends the session as an agent error.
pub type ShellReader = Pin<Box<dyn Stream<Item = io::Result<Vec<u8>>> + Send>>;


/// Where the sealed frames of the server are delivered, one whole frame per item; a full queue applies backpressure to the stream.
pub type ShellFrameSink = tokio::sync::mpsc::Sender<Vec<u8>>;


/// Starts a named thread running the job; production is `blocking::spawn_named`, tests inject a refusal or a thread that drops the job.
pub type SpawnFn = fn(&'static str, Box<dyn FnOnce() + Send + 'static>) -> io::Result<()>;


/// Fills the buffer with random bytes; production passes `seal::system_random`, a test a fixed or a failing one.
pub type RandomFn = fn(&mut [u8]) -> Result<(), crate::seal::SealError>;


/// Decodes the base64 text of a sealed line; production passes `seal::decode_body`.
pub type BodyDecoder = fn(&str) -> Result<Vec<u8>, data_encoding::DecodeError>;


/// Removes a file; injected so a failing removal can be tested.
pub type RemoveFn = fn(&std::path::Path) -> io::Result<()>;


/// The bytes of one package in chunks of any size; an item that fails ends the fetch.
pub type PackageStream = Pin<Box<dyn Stream<Item = io::Result<Vec<u8>>> + Send>>;


/// Opens the package of a validated lowercase SHA-256 hex digest; called only after the grammar check and a free fetch slot.
pub type PackageSource = Box<dyn Fn(&str) -> Result<PackageStream, PackageRefusal> + Send + Sync>;


/// The gateway-wide fetch cap, a plain read called under the slot lock at each slot open; 0 refuses every fetch.
pub type FetchCapFn = Box<dyn Fn() -> usize + Send + Sync>;


pub type SharedPackages = Arc<PackagesState>;


pub type FrameStream = Pin<Box<dyn Stream<Item = Result<PackageFrame, Status>> + Send>>;


pub type FrameSender = tokio::sync::mpsc::Sender<Result<PackageFrame, Status>>;


pub type FrameReceiver = tokio::sync::mpsc::Receiver<Result<PackageFrame, Status>>;


/// Opens the staging directory without following a link and judges it.
pub type OpenDirFn = fn(&Path) -> Result<StagingDir, FetchError>;


/// Creates a new file of the staging directory, failing when the name exists.
pub type CreateFileFn = fn(&StagingDir, &str) -> Result<File, FetchError>;


/// Bytes available to the agent in the staging directory.
pub type FreeBytesFn = fn(&StagingDir) -> io::Result<u64>;


/// Removes one file of the staging directory.
pub type RemoveFileFn = fn(&StagingDir, &str) -> io::Result<()>;
