use crate::retro::RetroSettings;
use crate::types::{
    AlertSinkFn, AlertSyncFn, AlertWriter, ClockFn, EngineMap, InstantFn, KindCounts, LossMap, MicrosFn, RetroCommitFn, RetroWindowFn, RotateFn,
    SharedStopFn, SleepFn, StateDir, Subject, UnopenedTenants,
};
use core_config::reload::ReloadEngine;
use core_pg::settings::PgSettings;
use serde::{Deserialize, Serialize};
use siem_ingest::model::PullCounts;
use siem_ingest::settings::IngestSettings;
use siem_ingest::types::{ProgressFn, SharedRecord};
use sigma_sql::mapping::FieldMapping;
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;
use stream_correlation::level::Level;
use stream_correlation::ruleset::RuleSet;
use stream_correlation::trim::WindowBudget;
use stream_correlation::window::DedupeSpec;
use tokio::runtime::Runtime;
use tokio_postgres::Client;


pub const MODULE: &str = "detection";


pub const INGEST_REQUEST_ID: &str = "detection-ingest-reload";


pub const PG_REQUEST_ID: &str = "detection-postgres-reload";


pub const RULES_REQUEST_ID: &str = "detection-rules-reload";


pub const RETRO_REQUEST_ID: &str = "detection-retro-reload";


pub const DEDUPE_REFUSED_KIND: &str = "dedupe_refused";


/// What one tenant's windows lost or could not use is told at most once in this time, with its sum.
pub const LOSS_REPORT_SECONDS: u64 = 60;


pub const EXCEPTIONS_REPORT_SECONDS: u64 = 60;


/// The share of one agent in a batch; the alerts that name no agent have one share of the same size.
pub const MAX_ALERTS_PER_BATCH: usize = 1000;


/// A batch stores at most this many shares, whatever the number of agents.
pub const SHARES_PER_BATCH: usize = 3;


/// Agents named in the line of a cut batch; the others are counted.
pub const MAX_CUT_NAMES: usize = 10;


/// Stands for the alerts without an agent in that line; no agent id holds a space or a bracket.
pub const NO_AGENT: &str = "(no agent)";


pub const MAX_TENANTS: usize = 1024;


pub const MAX_ALERT_LINE_BYTES: usize = 1_048_576;


pub const MAX_STORED_ALERTS: usize = 10_000_000;


pub const MAX_ROTATED_FILES: usize = 4;


pub const MAX_COMMIT_ATTEMPTS: u32 = 100_000;


pub const ACK_WAIT_DIVISOR: u64 = 2;


pub const MAX_FIELD_CHARS: usize = 1024;


pub const MAX_GROUP_FIELDS: usize = 16;


pub const MAX_STORED_EVENT_IDS: usize = 100;


pub const MICROS_PER_SECOND: u64 = 1_000_000;


pub const MICROS_PER_MILLI: u64 = 1000;


/// An alert whose event is older than this at the commit is late; apart from the engine's `LATENESS_MS`.
pub const LATE_ALERT_MS: i64 = 60_000;


/// Starts a late key's digest: never the length of a text, which starts every engine key's.
pub const LATE_KEY_DOMAIN: [u8; 8] = u64::MAX.to_be_bytes();


/// Starts the digest of an agent's key: neither a text's length nor `LATE_KEY_DOMAIN`.
pub const AGENT_KEY_DOMAIN: [u8; 8] = (u64::MAX - 1).to_be_bytes();


pub const NANOS_PER_MILLI: i128 = 1_000_000;


/// 0000-01-01T00:00:00Z and 9999-12-31T23:59:59.999Z in Unix milliseconds: the range of an RFC 3339 year.
pub const MIN_EVENT_MS: i64 = -62_167_219_200_000;


pub const MAX_EVENT_MS: i64 = 253_402_300_799_999;


pub const HOST_FIELD: &str = "host.name";


pub const USER_FIELD: &str = "user.name";


pub const REPLACEMENT: char = '\u{fffd}';


/// One alert as stored: the id is the idempotence key, the tenant is the subject's, the agent the certificate's, never the payload's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: String,
    pub tenant: String,
    pub rule_id: String,
    pub rule_title: String,
    pub level: Level,
    pub group: BTreeMap<String, String>,
    pub first_ms: i64,
    pub last_ms: i64,
    pub event_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedupe: Option<DedupeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Subject::is_empty")]
    pub subject: Subject,
}


/// What the limits of a batch refused: past an agent's share, past the total of the batch, and both for each agent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchCut {
    pub over_share: usize,
    pub over_total: usize,
    pub agents: BTreeMap<Option<String>, usize>,
}


/// A cut as its line tells it: the agents that lost most, then how many others and their alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutNames {
    pub named: String,
    pub other_agents: usize,
    pub other_alerts: usize,
}


/// Where the alerts go: a local file or the PostgreSQL store.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SinkKind {
    #[default]
    File,
    Postgres,
}


/// The service file: the output paths, the sink and the rule pack directory are read at start, the `ingest` and `postgres` sections and the rules on every reload.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionFile {
    pub audit_file: PathBuf,
    pub checkpoint_dir: PathBuf,
    pub alerts_file: PathBuf,
    #[serde(default)]
    pub mapping_file: Option<PathBuf>,
    #[serde(default)]
    pub rule_files: Option<Vec<PathBuf>>,
    #[serde(default)]
    pub rule_pack: Option<PathBuf>,
    #[serde(default)]
    pub exceptions_file: Option<PathBuf>,
    #[serde(default)]
    pub sink: SinkKind,
    #[serde(default)]
    pub postgres: Option<PgSettings>,
    #[serde(default)]
    pub ingest: IngestSettings,
    #[serde(default)]
    pub retro: Option<RetroSection>,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
}


/// The `retro` section: the tenants are read at start only, the reader on every reload.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetroSection {
    pub tenants: Vec<String>,
    pub reader: RetroSettings,
}


/// What one retro round reads from the live settings: the reader and the parsed mapping (its file and digest as read), one snapshot per round.
#[derive(Debug, Clone)]
pub struct RetroConfig {
    pub reader: RetroSettings,
    pub mapping_file: PathBuf,
    pub mapping_name: Option<String>,
    pub mapping: Arc<FieldMapping>,
    pub mapping_digest: String,
}


/// The retro thread and the flag that ends it besides the service stop.
pub struct RetroHandle {
    pub thread: JoinHandle<()>,
    pub done: Arc<AtomicBool>,
    pub ended: Arc<AtomicBool>,
}


/// Raises its flag when the retro thread's closure ends, by return or by panic.
pub struct EndGuard(pub Arc<AtomicBool>);


/// The alerts file as a writer plus the ids it holds on disk; `damaged` remembers a failed write; `rotate` starts a new file once `max_stored` ids are held.
pub struct FileStore {
    pub writer: AlertWriter,
    pub sync: AlertSyncFn,
    pub rotate: RotateFn,
    pub seen: HashSet<String>,
    pub damaged: bool,
    pub max_stored: usize,
}


/// How a failed commit is retried in place: the ingest settings give the backoff and the ack wait, `progress` keeps the batch from being redelivered.
pub struct CommitPolicy {
    pub ingest: Arc<ReloadEngine<IngestSettings>>,
    pub progress: Arc<ProgressFn>,
    pub stop: Arc<SharedStopFn>,
    pub sleep: SleepFn,
    pub max_attempts: u32,
    pub record: Option<SharedRecord>,
}


/// The settings read at start only: a live change of one of them is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedPaths {
    pub audit_file: PathBuf,
    pub checkpoint_dir: PathBuf,
    pub alerts_file: PathBuf,
    pub sink: SinkKind,
    pub retro_tenants: Option<Vec<String>>,
    pub heartbeat_file: Option<PathBuf>,
    pub rule_pack: Option<PathBuf>,
}


/// Where the rules come from: the mapping file with the rule files, or one rule pack directory read through the corpus gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSource {
    Files { mapping_file: PathBuf, rule_files: Vec<PathBuf> },
    Pack(PathBuf),
}


/// The PostgreSQL sink: its own runtime, the settings read afresh at every connect, the connection kept between batches, the clock of `created`.
pub struct PgStore {
    pub runtime: Runtime,
    pub settings: Arc<ReloadEngine<PgSettings>>,
    pub link: Mutex<Option<Client>>,
    pub clock: MicrosFn,
}


pub enum AlertStore {
    File(Mutex<FileStore>),
    Postgres(PgStore),
}


/// What a tenant's committed batches lost or could not use as sent: to the count caps, to the memory budget, then by the times of the events.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Losses {
    pub dropped_groups: u64,
    pub dropped_events: u64,
    pub trimmed_groups: u64,
    pub trimmed_hits: u64,
    pub late: u64,
    pub ahead: u64,
    pub unstamped: u64,
}


/// When a tenant's losses were last told, and those held back since.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LossReport {
    pub at: Option<Instant>,
    pub held: Losses,
}


/// How long a first loss of events is added up before it is told, and the time between two of its alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LossTiming {
    pub hold_seconds: u64,
    pub interval_seconds: u64,
}


/// The alert of lost events that waits for the store: its number, its id and its times no longer change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLoss {
    pub total: u64,
    pub count: u64,
    pub record: AlertRecord,
}


/// What was told of the events the bus dropped, in memory only; `since` is when the loss not told yet was first seen, on both clocks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LostEvents {
    pub told_total: u64,
    pub told_count: u64,
    pub told_at: Option<Instant>,
    pub tried_at: Option<Instant>,
    pub since: Option<(Instant, i64)>,
    pub pending: Option<PendingLoss>,
    pub last_tenant: Option<String>,
}


/// One engine per tenant over the shared rule set, so windows never mix tenants; `commit` stores the alerts of a batch.
pub struct Detector {
    pub rules: Arc<ReloadEngine<RuleSet>>,
    pub engines: Mutex<EngineMap>,
    pub store: Arc<AlertStore>,
    pub commit: AlertSinkFn,
    pub max_alerts: usize,
    pub max_tenants: usize,
    pub checkpoint_dir: PathBuf,
    pub retry: CommitPolicy,
    pub refused: AtomicU64,
    pub invalid: AtomicU64,
    pub permanent: Mutex<KindCounts>,
    pub late: AtomicU64,
    pub ahead: AtomicU64,
    pub unstamped: AtomicU64,
    pub dirty: AtomicBool,
    pub suppressed_logged: AtomicU64,
    pub exceptions_reported: Mutex<Option<Instant>>,
    pub budget: WindowBudget,
    pub now: Box<InstantFn>,
    pub losses_told: Mutex<LossMap>,
    pub pulls: Arc<PullCounts>,
    pub loss_timing: LossTiming,
    pub wall: ClockFn,
    pub lost_events: Mutex<LostEvents>,
    pub unopened: UnopenedTenants,
}


/// The two calls the retro round makes outside the process, injected so a test needs no server.
#[derive(Clone, Copy)]
pub struct RetroAdapters {
    pub read: RetroWindowFn,
    pub insert: RetroCommitFn,
}


/// What the retro thread owns: the live rule set and reader, its own PostgreSQL connection and the held state directory.
pub struct RetroService {
    pub rules: Arc<ReloadEngine<RuleSet>>,
    pub config: Arc<ReloadEngine<RetroConfig>>,
    pub store: PgStore,
    pub tenants: Vec<String>,
    pub state_dir: StateDir,
}


/// What `run_service` hands the retro thread: the live engines, the tenants read at start and the held state directory.
pub struct RetroParts {
    pub config: Arc<ReloadEngine<RetroConfig>>,
    pub rules: Arc<ReloadEngine<RuleSet>>,
    pub pg: Arc<ReloadEngine<PgSettings>>,
    pub tenants: Vec<String>,
    pub state_dir: StateDir,
}
