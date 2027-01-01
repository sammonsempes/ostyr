use crate::types::{SeenSessions, ShellRegistry};
use agent_channel::model::{Identity, ShellGate};
use async_nats::jetstream::Context;
use async_nats::{Client, Message};
use core_config::heartbeat::HeartbeatState;
use core_config::reload::ReloadEngine;
use serde::Deserialize;
use siem_ingest::types::ClockFn;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, watch, Mutex};
use tokio::task::JoinHandle;
use tokio::time::Instant;


pub const MODULE: &str = "event-gateway";


pub const SECTION: &str = "gateway";


pub const RELOAD_REQUEST_ID: &str = "gateway-reload";


pub const DEFAULT_NATS_URL: &str = "tls://127.0.0.1:4222";


pub const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5000;


pub const DEFAULT_PUBLISH_TIMEOUT_MS: u64 = 5000;


pub const DEFAULT_PING_INTERVAL_MS: u64 = 10_000;


pub const DEFAULT_MAX_IN_FLIGHT_BATCHES: usize = 64;


pub const DEFAULT_MAX_EVENTS_PER_BATCH: usize = 1000;


pub const DEFAULT_MAX_ORDERS_FETCHES: usize = 16;


/// Default of the gateway-wide cap of package fetches, the channel's own constant.
pub const DEFAULT_MAX_PACKAGE_FETCHES: usize = agent_channel::model::MAX_CONCURRENT_FETCHES;


pub const DEFAULT_BACKOFF_INITIAL_MS: u64 = 500;


pub const DEFAULT_BACKOFF_MAX_MS: u64 = 30_000;


/// What one certificate may cost the stream in a minute: two stolen ones stay under what the slowest reader stores.
pub const DEFAULT_MAX_AGENT_COST: u64 = 24 * BYTES_PER_MIB;


/// The smallest budget accepted: below it an ordinary agent is refused.
pub const MIN_AGENT_COST: u64 = 8 * BYTES_PER_MIB;


pub const LIMIT_AGENT_COST: u64 = 1024 * BYTES_PER_MIB;


pub const BYTES_PER_MIB: u64 = 1 << 20;


/// Period of the log line summarising the refused batches.
pub const SUMMARY_INTERVAL_MS: u64 = 60_000;


pub const LIMIT_MS: u64 = 600_000;


pub const LIMIT_COUNT: usize = 100_000;


/// Every setting is bounded by `validate_settings`; the defaults pass it. Secrets are files, never values.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GatewaySettings {
    pub nats_url: String,
    pub nats_tls_first: bool,
    pub nats_ca_file: Option<PathBuf>,
    pub nats_credentials_file: Option<PathBuf>,
    pub nats_user: Option<String>,
    pub nats_password_file: Option<PathBuf>,
    pub connect_timeout_ms: u64,
    pub publish_timeout_ms: u64,
    pub ping_interval_ms: u64,
    pub max_in_flight_batches: usize,
    pub max_events_per_batch: usize,
    pub max_agent_cost_per_minute: u64,
    pub max_orders_fetches: usize,
    pub packages_dir: Option<PathBuf>,
    pub max_package_fetches: usize,
    pub backoff_initial_ms: u64,
    pub backoff_max_ms: u64,
}


impl Default for GatewaySettings {
    fn default() -> Self {
        Self {
            nats_url: DEFAULT_NATS_URL.to_owned(),
            nats_tls_first: false,
            nats_ca_file: None,
            nats_credentials_file: None,
            nats_user: None,
            nats_password_file: None,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            publish_timeout_ms: DEFAULT_PUBLISH_TIMEOUT_MS,
            ping_interval_ms: DEFAULT_PING_INTERVAL_MS,
            max_in_flight_batches: DEFAULT_MAX_IN_FLIGHT_BATCHES,
            max_events_per_batch: DEFAULT_MAX_EVENTS_PER_BATCH,
            max_agent_cost_per_minute: DEFAULT_MAX_AGENT_COST,
            max_orders_fetches: DEFAULT_MAX_ORDERS_FETCHES,
            packages_dir: None,
            max_package_fetches: DEFAULT_MAX_PACKAGE_FETCHES,
            backoff_initial_ms: DEFAULT_BACKOFF_INITIAL_MS,
            backoff_max_ms: DEFAULT_BACKOFF_MAX_MS,
        }
    }
}


/// One live NATS connection with the settings snapshot it was built from.
pub struct Session {
    pub client: Client,
    pub jetstream: Context,
    pub dropped: Arc<AtomicBool>,
    pub settings: Arc<GatewaySettings>,
}


/// The lazily opened session and the backoff after failed connects.
#[derive(Default)]
pub struct Link {
    pub session: Option<Session>,
    pub failures: u32,
    pub retry_at: Option<Instant>,
}


/// What each identity has spent in the open window; it holds at most the issued certificates.
#[derive(Default)]
pub struct AgentCosts {
    pub opened: Option<Instant>,
    pub spent: HashMap<Identity, u64>,
}


pub struct Gateway {
    pub settings: Arc<ReloadEngine<GatewaySettings>>,
    pub link: Mutex<Link>,
    pub in_flight: Arc<AtomicUsize>,
    pub costs: std::sync::Mutex<AgentCosts>,
    pub orders_in_flight: Arc<AtomicUsize>,
    pub desktop_in_flight: Arc<AtomicUsize>,
    pub desktop_claim_cap: usize,
    pub shell_claim_in_flight: Arc<AtomicUsize>,
    pub shell_claim_cap: usize,
    pub refusals: Arc<Refusals>,
    pub window_attempted: AtomicU64,
    pub window_confirmed: AtomicU64,
    pub package_cap: Arc<AtomicUsize>,
    pub shell_gate: Arc<ShellGate>,
    pub shell_seen: std::sync::Mutex<SeenSessions>,
    pub shell_link: Mutex<ShellLink>,
    pub shell_registry: std::sync::Mutex<ShellRegistry>,
}


/// Batches refused since the start, one counter per refusal kind.
#[derive(Default)]
pub struct Refusals {
    /// Batches confirmed since the last line that told their number; that line puts it back to 0.
    pub batches_published: AtomicU64,
    pub not_an_object: AtomicU64,
    pub payload_too_large: AtomicU64,
    pub too_many_events: AtomicU64,
    pub invalid_identity: AtomicU64,
    pub busy: AtomicU64,
    pub backing_off: AtomicU64,
    pub over_budget: AtomicU64,
    pub events_not_an_object: AtomicU64,
    pub events_too_large: AtomicU64,
    pub events_too_many_values: AtomicU64,
    pub orders_delivered: AtomicU64,
    pub orders_oversized: AtomicU64,
    pub orders_busy: AtomicU64,
    pub orders_backing_off: AtomicU64,
    pub orders_failed: AtomicU64,
    pub packages_served: AtomicU64,
    pub packages_bytes: AtomicU64,
    pub packages_refused_name: AtomicU64,
    pub packages_refused_unset: AtomicU64,
    pub packages_refused_missing: AtomicU64,
    pub packages_refused_symlink: AtomicU64,
    pub packages_refused_not_regular: AtomicU64,
    pub packages_refused_size: AtomicU64,
    pub packages_refused_link: AtomicU64,
    pub packages_refused_owner: AtomicU64,
    pub packages_refused_mode: AtomicU64,
    pub packages_refused_directory: AtomicU64,
    pub packages_refused_unavailable: AtomicU64,
    pub desktop_relayed: AtomicU64,
    pub desktop_no_responder: AtomicU64,
    pub desktop_timeout: AtomicU64,
    pub desktop_over_cap: AtomicU64,
    pub desktop_bad_identity: AtomicU64,
    pub desktop_reply_oversized: AtomicU64,
    pub desktop_failed: AtomicU64,
    pub shell_gate_added: AtomicU64,
    pub shell_gate_mismatch: AtomicU64,
    pub shell_gate_expired: AtomicU64,
    pub shell_gate_lifetime: AtomicU64,
    pub shell_gate_full: AtomicU64,
    pub shell_gate_duplicate: AtomicU64,
    pub shell_gate_tenant_full: AtomicU64,
    pub shell_gate_invalid: AtomicU64,
    pub shell_claim_relayed: AtomicU64,
    pub shell_claim_no_responder: AtomicU64,
    pub shell_claim_timeout: AtomicU64,
    pub shell_claim_over_cap: AtomicU64,
    pub shell_claim_bad_identity: AtomicU64,
    pub shell_claim_reply_oversized: AtomicU64,
    pub shell_claim_failed: AtomicU64,
    pub shell_claim_no_gate: AtomicU64,
    pub shell_sessions: AtomicU64,
    pub shell_bytes_out: AtomicU64,
    pub shell_bytes_in: AtomicU64,
    pub shell_bad_message: AtomicU64,
    pub shell_nats_failed: AtomicU64,
    pub shell_slow_consumer: AtomicU64,
    pub shell_platform_dead: AtomicU64,
    pub shell_refused: AtomicU64,
    pub beats_published: AtomicU64,
    pub beats_skipped: AtomicU64,
    pub beats_refused: AtomicU64,
    pub beats_table_full: AtomicU64,
    pub beats_queue_full: AtomicU64,
    pub beats_late: AtomicU64,
    pub beats_failed: AtomicU64,
    /// Heartbeats that should have given a line and gave none since the last summary, which puts it back to 0.
    pub beats_lost: AtomicU64,
    pub shell_slow_warned: AtomicBool,
    pub shell_warned: std::sync::Mutex<HashSet<String>>,
    /// The agents over their budget since the last summary, named or not.
    pub budget_warned: std::sync::Mutex<HashSet<Identity>>,
}


/// A read of `Refusals` at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefusalCounts {
    pub not_an_object: u64,
    pub payload_too_large: u64,
    pub too_many_events: u64,
    pub invalid_identity: u64,
    pub busy: u64,
    pub backing_off: u64,
    pub over_budget: u64,
    pub events_not_an_object: u64,
    pub events_too_large: u64,
    pub events_too_many_values: u64,
    pub orders_delivered: u64,
    pub orders_oversized: u64,
    pub orders_busy: u64,
    pub orders_backing_off: u64,
    pub orders_failed: u64,
    pub packages_served: u64,
    pub packages_bytes: u64,
    pub packages_refused_name: u64,
    pub packages_refused_unset: u64,
    pub packages_refused_missing: u64,
    pub packages_refused_symlink: u64,
    pub packages_refused_not_regular: u64,
    pub packages_refused_size: u64,
    pub packages_refused_link: u64,
    pub packages_refused_owner: u64,
    pub packages_refused_mode: u64,
    pub packages_refused_directory: u64,
    pub packages_refused_unavailable: u64,
    pub desktop_relayed: u64,
    pub desktop_no_responder: u64,
    pub desktop_timeout: u64,
    pub desktop_over_cap: u64,
    pub desktop_bad_identity: u64,
    pub desktop_reply_oversized: u64,
    pub desktop_failed: u64,
    pub shell_gate_added: u64,
    pub shell_gate_mismatch: u64,
    pub shell_gate_expired: u64,
    pub shell_gate_lifetime: u64,
    pub shell_gate_full: u64,
    pub shell_gate_duplicate: u64,
    pub shell_gate_tenant_full: u64,
    pub shell_gate_invalid: u64,
    pub shell_claim_relayed: u64,
    pub shell_claim_no_responder: u64,
    pub shell_claim_timeout: u64,
    pub shell_claim_over_cap: u64,
    pub shell_claim_bad_identity: u64,
    pub shell_claim_reply_oversized: u64,
    pub shell_claim_failed: u64,
    pub shell_claim_no_gate: u64,
    pub shell_sessions: u64,
    pub shell_bytes_out: u64,
    pub shell_bytes_in: u64,
    pub shell_bad_message: u64,
    pub shell_nats_failed: u64,
    pub shell_slow_consumer: u64,
    pub shell_platform_dead: u64,
    pub shell_refused: u64,
    pub beats_published: u64,
    pub beats_skipped: u64,
    pub beats_refused: u64,
    pub beats_table_full: u64,
    pub beats_queue_full: u64,
    pub beats_late: u64,
    pub beats_failed: u64,
}


/// The events of one batch that can be published, what every line of it costs, and what was refused alone (the refused event's text is never kept).
#[derive(Default)]
pub struct Planned {
    pub events: Vec<crate::publish::Outgoing>,
    pub cost: u64,
    pub not_an_object: u64,
    pub too_large: u64,
    pub too_many_values: u64,
    pub first_refusal: Option<crate::error::GatewayError>,
}


/// Where the count of an event's values stands: inside a text, just after its `\`, and the values announced so far.
#[derive(Clone, Copy)]
pub struct ValueScan {
    pub in_text: bool,
    pub escaped: bool,
    pub count: usize,
}


/// Where one agent's walk of its orders subject stands: the next stream sequence to ask for, the orders it may still get, and the looks a held stream has left with the wait before the next one.
pub struct OrderCursor {
    pub gateway: Arc<Gateway>,
    pub identity: Identity,
    pub subject: String,
    pub next: u64,
    pub gets_left: usize,
    pub held: bool,
    pub looks_left: u32,
    pub look_wait: Duration,
}


/// What became of a heartbeat that waits in no queue: its line is published, or there is none for this reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BeatEnd {
    Published,
    Skipped,
    Refused,
    TableFull,
    QueueFull,
    Late,
    Failed,
}


/// One heartbeat waiting to be published: `at` and `millis` are its own time on the wall clock, `heard` the same moment on the clock that ages it.
pub struct BeatLine {
    pub identity: Identity,
    pub version: String,
    pub at: String,
    pub millis: u64,
    pub heard: Instant,
}


/// Where the heartbeats arrive: when each machine last gave a line, and the bounded queue of the one task that publishes.
pub struct BeatDesk {
    pub refusals: Arc<Refusals>,
    pub clock: Box<ClockFn>,
    pub told: std::sync::Mutex<HashMap<Identity, Instant>>,
    pub queue: mpsc::Sender<BeatLine>,
}


/// A periodic or endless task of the gateway; `Drop` stops it.
pub struct SummaryTask {
    pub handle: JoinHandle<()>,
}


impl Drop for SummaryTask {
    fn drop(&mut self) {
        self.handle.abort();
    }
}


/// Holds one in-flight place; `Drop` gives it back on every exit path.
pub struct Slot {
    pub counter: Arc<AtomicUsize>,
}


impl Drop for Slot {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::SeqCst);
    }
}


/// Why a package fetch was refused; the word is the counter in the summary line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageReason {
    Name,
    Unset,
    Missing,
    Symlink,
    NotRegular,
    Size,
    Link,
    Owner,
    Mode,
    Directory,
    Unavailable,
}


/// What a settings reload is checked against besides the settings themselves: the heartbeat file, the files a package directory may not hold, and the live fetch cap.
#[derive(Clone, Debug, Default)]
pub struct SettingsGuard {
    pub heartbeat: Option<PathBuf>,
    pub reserved: Vec<PathBuf>,
    pub package_cap: Arc<AtomicUsize>,
}


/// What the gateway needs besides the server file: where its settings and its audit log are.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayFile {
    pub settings_file: PathBuf,
    pub audit_file: PathBuf,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
}


/// What the heartbeat tick carries between two ticks: the last NATS check, the last window verdict and the touch state.
pub struct TickState {
    pub gateway: Arc<Gateway>,
    pub path: PathBuf,
    pub check_result: Arc<AtomicBool>,
    pub check_running: Arc<AtomicBool>,
    pub reached: bool,
    pub healthy: bool,
    pub beat: HeartbeatState,
}


/// Held by the one NATS check in flight; `Drop` lets the next tick start another.
pub struct CheckGuard {
    pub running: Arc<AtomicBool>,
}


impl Drop for CheckGuard {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
    }
}


/// What the sink of a session waits for: the pump has not finished attaching, it failed, or it is attached on this connection.
#[derive(Clone)]
pub enum ShellMark {
    Pending,
    Failed,
    Attached(Client),
}


/// One live shell session of the gateway: its attach mark and the subject its output goes to.
pub struct ShellEntry {
    pub mark: watch::Sender<ShellMark>,
    pub subject_out: String,
}


/// The dedicated NATS connection of the shell sessions, with the settings it was built from; a disconnect bumps `disconnects`.
pub struct ShellConnection {
    pub client: Client,
    pub dropped: Arc<AtomicBool>,
    pub disconnects: Arc<watch::Sender<u64>>,
    pub settings: Arc<GatewaySettings>,
}


/// The lazily opened shell connection and the backoff after failed connects.
#[derive(Default)]
pub struct ShellLink {
    pub connection: Option<Arc<ShellConnection>>,
    pub failures: u32,
    pub retry_at: Option<Instant>,
}


/// Held by the source stream of one session: dropping it stops the pump task and frees the registry place.
pub struct ShellPump {
    pub handle: JoinHandle<()>,
    pub gateway: Arc<Gateway>,
    pub key: (Identity, String),
}


impl Drop for ShellPump {
    fn drop(&mut self) {
        self.handle.abort();
        self.gateway
            .shell_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.key);
    }
}


/// Why the pump of a session stopped; the first three are the gateway's own reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellStop {
    BadMessage,
    NatsFailed,
    PlatformDead,
    Detached,
}


/// What the pump of a session waits for: a message of the platform, the dead timer, the end of the subscription or a disconnect.
pub enum Pulse {
    Message(Message),
    Silent,
    Closed,
    Disconnected,
}
