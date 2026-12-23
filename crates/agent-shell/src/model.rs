use crate::types::{AttachFn, ClaimFn, CleanupFn, ClockFn, DialFn, EnabledFn, SpawnFn, TypedInput};
use agent_channel::error::ChannelError;
use agent_channel::model::{ResizeHook, ShellClientEnd, MAX_SHELL_BYTES_PER_SESSION};
use agent_channel::types::ShellReader;
use agent_command::shell_frame::{Channel as Frames, Role};
use bytes::BytesMut;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::task::AbortOnDropHandle;


/// Live window of the one-use store: an id is refused when this many unexpired ids are already recorded.
pub const MAX_SHELL_SESSION_IDS: usize = 256;


/// Upper bound of the store file: `MAX_SHELL_SESSION_IDS` lines of an id (128 bytes), a space, a decimal `u64` and a newline, with room to spare.
pub const MAX_STORE_BYTES: u64 = 40_960;


pub const STORE_FILE_NAME: &str = "shell-sessions";


pub const ROOT_UID: u32 = 0;


/// The one local account the remote shell runs as; a constant, never a setting.
pub const SHELL_ACCOUNT: &str = "ostyr-shell";


/// Initial terminal size of the session, kept until the first resize.
pub const SHELL_COLUMNS: u16 = 80;


pub const SHELL_ROWS: u16 = 24;


/// Queue of verified `OpenShell` commands: one, the busy slot refuses the second one by name.
pub const SHELL_QUEUE_CAPACITY: usize = 1;


/// Sealed frames the session may have queued for the attach; a full queue holds the shell output back.
pub const OUTBOUND_FRAMES: usize = 8;


/// Sealed frames of the platform waiting for the session: one, so a frame is read only when the session asks.
pub const INBOUND_FRAMES: usize = 1;


/// Most output bytes in one data frame, and the pending bytes from which the PTY is no longer read.
pub const PACE_FRAME_BYTES: usize = 16_384;


/// Least time between two data frames: 20 a second, so even all the frames of the longest stall a session survives (`TICK_DEAD_SECONDS`) pass the gateway's meter at once.
pub const PACE_INTERVAL_MILLIS: u64 = 50;


/// Bytes kept back from the gateway's session limit: keepalives and ticks of the longest session after its last data frame, the last pending output, the notice and the end.
pub const OUTPUT_TOTAL_RESERVE_BYTES: u64 = 262_144;


/// Bytes on the wire above which the next data frame of a running session is not sent: the session ends as `OutputTotal`.
pub const OUTPUT_TOTAL_BYTES: u64 = MAX_SHELL_BYTES_PER_SESSION - OUTPUT_TOTAL_RESERVE_BYTES;


/// The last output of a session that reached its total; it starts with CAN, so a terminal cut inside an escape sequence still prints it.
pub const OUTPUT_TOTAL_NOTICE: &[u8] = b"\x18\r\n[session ended: output limit reached]\r\n";


/// The agent seals a tick when it has sent nothing for this long.
pub const TICK_SECONDS: u64 = 15;


/// The most waits before the first tick: the dead timer ends the wait long before.
pub const GATE_STEPS: u64 = 64;


/// The session is dead after this long with no valid frame from the platform; also the wait for the first tick.
pub const TICK_DEAD_SECONDS: u64 = 45;


/// Upper bound of the steps of one session's frame loop; a session that reaches it ends as `Exhausted`.
pub const MAX_SESSION_STEPS: u64 = 1 << 34;


/// The reason byte of the agent's sealed end: the shell exited.
pub const END_EXITED: u8 = 1;


pub const END_MAX_SECONDS: u8 = 2;


pub const END_IDLE: u8 = 3;


pub const END_PLATFORM: u8 = 4;


pub const END_SHELL_GONE: u8 = 5;


pub const END_OUTPUT_TOTAL: u8 = 6;


/// The role the agent opens its frame channel with, fixed in the binary.
pub const AGENT_ROLE: Role = Role::Agent;


/// Sizes applied to the PTY per second; the last size of a busier second is applied at the end of its window.
pub const MAX_RESIZES_PER_SECOND: u32 = 10;


/// Milliseconds in one second.
pub const MILLIS_PER_SECOND: u32 = 1_000;


/// After the shell exits, the output is given this long to reach the platform.
pub const SHELL_EXIT_FLUSH_SECONDS: u64 = 5;


pub const BANNER_TITLE: &str = "OSTYR REMOTE SHELL SESSION";


#[doc = "A signed `OpenShell` command that passed every grammar again; only `TryFrom<Command>` builds it and its fields are read through accessors.\n\n```compile_fail,E0451\nlet _forged = agent_shell::model::VerifiedOpenShell {\n    session_id: String::new(),\n    asset: String::new(),\n    ticket: String::new(),\n    requester: String::new(),\n    approvers: Vec::new(),\n    max_seconds: 1,\n    idle_seconds: 1,\n    expires_at: 1,\n};\n```\n\n```compile_fail,E0616\nfn forge(order: &mut agent_shell::model::VerifiedOpenShell) {\n    order.session_id = String::from(\"a\\nb\");\n}\n```\n"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOpenShell {
    key_id: String,
    session_id: String,
    asset: String,
    ticket: String,
    requester: String,
    approvers: Vec<String>,
    max_seconds: u32,
    idle_seconds: u32,
    expires_at: u64,
}


/// One recorded session id and the time after which a replay is refused by expiry alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreEntry {
    pub session_id: String,
    pub expires_at: u64,
}


/// How a session ended; the text of a peer never appears in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    MaxSeconds,
    Idle,
    Attached(ShellClientEnd),
    AttachFailed,
    ShellExited,
    ShellGone,
    ClaimFailed,
    FrameError,
    Dead,
    UnauthenticatedEnd,
    PlatformEnded,
    OutputTotal,
    Exhausted,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellOutcome {
    pub session_id: String,
    pub reason: EndReason,
    pub cleanup_clean: bool,
}


/// What the spawner hands back: the shell output, a bounded input queue, the resize hook of its PTY and the future of its exit.
pub struct PtyHandle {
    pub output: ShellReader,
    pub input: mpsc::Sender<Vec<u8>>,
    pub resize: ResizeHook,
    pub exit: Pin<Box<dyn Future<Output = ()> + Send>>,
}


/// The outside calls every session of the process shares, as the composer takes them.
pub struct SharedHooks<'env> {
    pub clock: &'env ClockFn,
    pub dial: &'env DialFn,
    pub claim: &'env ClaimFn,
    pub attach: &'env AttachFn,
    pub enabled: &'env EnabledFn,
}


/// The spawn and cleanup of one session, both built from the one account resolution of that session, with the uid it resolved to.
pub struct SessionHooks {
    pub uid: u32,
    pub running: Box<CleanupFn>,
    pub spawn: Box<SpawnFn>,
    pub cleanup: Box<CleanupFn>,
}


/// What every session of the process shares: the identity, the store, the lock, the clock, the dial, the attach and the enable switch.
pub struct ShellShared<'env> {
    pub agent_id: String,
    pub store_directory: PathBuf,
    pub store_owner: u32,
    pub store_lock: Mutex<()>,
    pub clock: &'env ClockFn,
    pub dial: &'env DialFn,
    pub claim: &'env ClaimFn,
    pub attach: &'env AttachFn,
    pub enabled: &'env EnabledFn,
}


/// Everything a session needs from the outside; `store_lock` is held across the check and the record of the one-use store.
pub struct ShellEnv<'env> {
    pub agent_id: String,
    pub store_directory: PathBuf,
    pub store_owner: u32,
    pub store_lock: &'env Mutex<()>,
    pub clock: &'env ClockFn,
    pub dial: &'env DialFn,
    pub claim: &'env ClaimFn,
    pub spawn: &'env SpawnFn,
    pub attach: &'env AttachFn,
    pub cleanup: &'env CleanupFn,
    pub bounds: Bounds,
}


pub(crate) fn verified_open_shell(
    fields: (String, String, String, String, Vec<String>),
    limits: (u32, u32),
    expiry: (u64, String),
) -> VerifiedOpenShell {
    let (expires_at, key_id) = expiry;
    let (session_id, asset, ticket, requester, approvers) = fields;
    let (max_seconds, idle_seconds) = limits;
    VerifiedOpenShell {
        key_id,
        session_id,
        asset,
        ticket,
        requester,
        approvers,
        max_seconds,
        idle_seconds,
        expires_at,
    }
}


pub fn key_id_of(order: &VerifiedOpenShell) -> &str {
    &order.key_id
}


pub fn session_id_of(order: &VerifiedOpenShell) -> &str {
    &order.session_id
}


pub fn asset_of(order: &VerifiedOpenShell) -> &str {
    &order.asset
}


pub fn ticket_of(order: &VerifiedOpenShell) -> &str {
    &order.ticket
}


pub fn requester_of(order: &VerifiedOpenShell) -> &str {
    &order.requester
}


pub fn approvers_of(order: &VerifiedOpenShell) -> &[String] {
    &order.approvers
}


pub fn max_seconds_of(order: &VerifiedOpenShell) -> u32 {
    order.max_seconds
}


pub fn idle_seconds_of(order: &VerifiedOpenShell) -> u32 {
    order.idle_seconds
}


pub fn expires_at_of(order: &VerifiedOpenShell) -> u64 {
    order.expires_at
}


/// The reason a send gives up and the instant it does: the end of the first-tick wait, then `max_seconds` from the PTY start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    pub at: Instant,
    pub reason: EndReason,
}


/// The sealed link of one session: both frame directions, the queues to and from the attach, the attach task, the next tick, the output read but not sent with the earliest instant of its next frame, and the wire bytes of every frame sealed so far.
pub struct Wire {
    pub frames: Frames,
    pub outbound: mpsc::Sender<Vec<u8>>,
    pub inbound: mpsc::Receiver<Vec<u8>>,
    pub attach: AbortOnDropHandle<Result<ShellClientEnd, ChannelError>>,
    pub tick_at: Instant,
    pub limit: Limit,
    pub pending: BytesMut,
    pub send_at: Instant,
    pub sent: u64,
}


/// A session whose shell runs: the link, the PTY, the platform input the shell has not taken yet, the idle length, the two timers only valid platform frames move and the most wire bytes its output may reach.
pub struct Live {
    pub wire: Wire,
    pub pty: PtyHandle,
    pub typed: Option<TypedInput>,
    pub idle: Duration,
    pub idle_at: Instant,
    pub dead_at: Instant,
    pub total: u64,
}


/// The bounds of one session that no order names: its most steps, and the most wire bytes its output may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub max_steps: u64,
    pub total: u64,
}


pub const PRODUCTION_BOUNDS: Bounds = Bounds {
    max_steps: MAX_SESSION_STEPS,
    total: OUTPUT_TOTAL_BYTES,
};


/// A session that has ended and still holds its link, so an end can be sealed and flushed.
pub struct Stopped {
    pub reason: EndReason,
    pub wire: Wire,
}
