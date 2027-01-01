use crate::model::Module;
use core_api::error::StartupError;
use core_api::types::ModuleParts;
use core_pg::migrate::Migration;
use software_catalog::api_model::PlanView;
use software_catalog::read::SoftwareFiles;
use software_catalog::read_error::ReadError;
use status_page::error::StatusPageError;
use status_page::model::PageConfig;
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::Semaphore;


pub type MigrationPlan = Vec<(&'static str, &'static [Migration])>;


pub type Parts = ModuleParts;


/// The read of one software plan, injectable so a test can use small limits.
pub type ReadFn = fn(&SoftwareFiles, &str) -> Result<PlanView, ReadError>;


/// One connection semaphore per selected module.
pub type Permits = Vec<(Module, Arc<Semaphore>)>;


/// Reads and validates the page file: injected so a test counts the reads, production passes `load_config` with the default limits.
pub type PageLoader<'a> = &'a dyn Fn(&Path) -> Result<PageConfig, StatusPageError>;


/// Resolves when the process is asked to stop; production passes `stop_signals()`, a test passes a ready value.
pub type InterruptWait = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;


/// The served platform, from its listener to its last detached write.
pub type ServingFuture<'a> = Pin<Box<dyn Future<Output = Result<(), StartupError>> + 'a>>;


/// The tenant-keyed counters of `agent_limit` refusals of the commands module.
pub type TenantCounters = std::sync::Mutex<std::collections::BTreeMap<String, Arc<std::sync::atomic::AtomicU64>>>;


/// Appends one audit record for the commands module; injected so a test can fail it.
pub type AppendFn = fn(&core_api::types::SharedState, core_audit::model::NewEntry) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;


/// The one ClickHouse read of the metrics route: one settings snapshot and the query; production passes `fetch_series`.
pub type SeriesReadFn = fn(
    &metric_alerts::fetch::FetchSettings,
    &metric_alerts::query::MetricQuery,
) -> Result<metric_alerts::series::SeriesData, metric_alerts::series::SeriesError>;


/// The read of one start-only file of the intel module, injectable so a test counts the reads; production passes `load_file`.
pub type LoadFn<Document> = fn(&Path) -> Result<Document, core_config::error::ConfigError>;


/// The wall clock in seconds.
pub type NowSecondsFn = fn() -> u64;


/// The one ClickHouse read of a command outcome route: one settings snapshot, the tenant and the key; production passes `fetch_command_outcome`.
pub type OutcomeReadFn = fn(
    &hunt_packs::events::FetchSettings,
    &core_pg::scope::TenantScope,
    &hunt_packs::command_outcome::OutcomeKey,
) -> Result<hunt_packs::command_outcome::OutcomeRows, hunt_packs::command_outcome::OutcomeReadError>;


/// The one ClickHouse read of the confirm tick: one settings snapshot, the tenant and the wall clock in seconds; production passes `fetch_answered`.
pub type AnsweredFn = Arc<
    dyn Fn(
            &hunt_packs::events::FetchSettings,
            &core_pg::scope::TenantScope,
            u64,
        ) -> Result<hunt_packs::answered::AnsweredRead, hunt_packs::command_outcome::OutcomeReadError>
        + Send
        + Sync,
>;


#[cfg(unix)]
pub type RaiseFuture = Pin<Box<dyn Future<Output = Result<command_issue::confirm::Raised, crate::command_confirm::RoundFault>> + Send>>;


/// The write of the confirm tick for one tenant; production leases one connection and calls `raise_confirmed`.
#[cfg(unix)]
pub type RaiseFn = Arc<dyn Fn(core_pg::scope::TenantScope, Vec<command_issue::confirm::AnsweredNumber>) -> RaiseFuture + Send + Sync>;


/// What the blocking task of one outcome read gave back.
pub type JoinedRead = Result<Result<hunt_packs::command_outcome::OutcomeRows, hunt_packs::command_outcome::OutcomeReadError>, tokio::task::JoinError>;


/// The last heartbeat of each machine heard in a day: the time as shown, and in milliseconds.
#[cfg(unix)]
pub type HeardTimes = std::collections::BTreeMap<String, (String, i64)>;


/// The one ClickHouse read of the heartbeats: one settings snapshot, the tenant, the machines asked and the longest wait; production passes `fetch_seen`.
#[cfg(unix)]
pub type SeenReadFn = Arc<
    dyn Fn(
            &hunt_packs::events::FetchSettings,
            &core_pg::scope::TenantScope,
            &crate::agents::SeenRequest,
            std::time::Duration,
        ) -> Result<Vec<crate::agents::SeenRow>, hunt_packs::events::EventsError>
        + Send
        + Sync,
>;


/// What the blocking task of one read of the heartbeats gave back.
#[cfg(unix)]
pub type JoinedSeen = Result<Result<Vec<crate::agents::SeenRow>, hunt_packs::events::EventsError>, tokio::task::JoinError>;


/// One statement of the read of the software of a machine: its text, its own parameters and the longest reply; the reply's bytes.
#[cfg(unix)]
pub type AskFn<'call> = dyn Fn(&str, &[(&str, &str)], usize) -> Result<Vec<u8>, hunt_packs::events::EventsError> + 'call;


/// What the blocking task of one read of the software of a machine gave back.
#[cfg(unix)]
pub type JoinedSoftware = Result<Result<crate::software_list::SoftwareView, hunt_packs::events::EventsError>, tokio::task::JoinError>;


pub type HealthProbeFuture = Pin<Box<dyn Future<Output = Result<(), &'static str>> + Send>>;


/// One query of the database health route, a failure in fixed words; injected so a test holds it or makes it fail.
pub type HealthProbeFn = Arc<dyn Fn() -> HealthProbeFuture + Send + Sync>;


/// The last start and the last answer of the database health route, read and changed under one lock.
pub type HealthLedger = Arc<std::sync::Mutex<crate::database_health::Ledger>>;


/// Builds the service runtime with the given number of workers.
pub type RuntimeFn = fn(usize) -> std::io::Result<tokio::runtime::Runtime>;


/// Postcard encoding of the action a request binds; injected so a test can fail it.
#[cfg(unix)]
pub type EncodeFn = fn(&agent_command::model::Action) -> Result<Vec<u8>, postcard::Error>;


#[cfg(unix)]
pub type StoreFuture = Pin<Box<dyn Future<Output = Result<String, remote_shell::error::RequestError>> + Send>>;


/// Registers one command request: the module's engine and permits, the tenant, what to store and the clock; production leases and calls the register.
#[cfg(unix)]
pub type StoreCommandFn = Arc<
    dyn Fn(
            Arc<core_config::reload::ReloadEngine<core_pg::settings::PgSettings>>,
            Arc<Semaphore>,
            String,
            crate::command_requests::StoredCommand,
            i64,
        ) -> StoreFuture
        + Send
        + Sync,
>;


/// The live deployment file, one snapshot per call; none while no valid file is loaded.
#[cfg(unix)]
pub type DeployFileFn = Arc<dyn Fn() -> Arc<patch_rollout::types::LoadedDeployments> + Send + Sync>;


#[cfg(unix)]
pub type ReadStoreFuture = Pin<Box<dyn Future<Output = Result<remote_shell::types::SharedStore, remote_shell::error::StoreError>> + Send>>;


/// Leases the one connection a read of the deployment register works on.
#[cfg(unix)]
pub type ReadStoreFn = Arc<dyn Fn() -> ReadStoreFuture + Send + Sync>;


/// Takes one place of the pool for a whole advance; none when it is full.
#[cfg(unix)]
pub type AdvanceToolsFn = Arc<dyn Fn() -> Option<crate::deployments_advance::AdvanceTools> + Send + Sync>;


#[cfg(unix)]
pub type DeployIssueFuture = Pin<Box<dyn Future<Output = Result<command_issue::issue::Issued, command_issue::error::IssueError>> + Send>>;


/// Signs and publishes one deployment order for the device named.
#[cfg(unix)]
pub type DeployIssueFn = Arc<dyn Fn(crate::commands::Caller, String, command_issue::issue::IssueAction) -> DeployIssueFuture + Send + Sync>;


/// The audit parameters the approval gate adds to the `command.issue` record.
pub type GateNote = Vec<(&'static str, String)>;


#[cfg(unix)]
pub type SessionFuture = Pin<Box<dyn Future<Output = Result<(), siem_ingest::error::NatsError>> + Send>>;


/// One subscription session of the claim responder; injected so a test scripts how each session ends.
#[cfg(unix)]
pub type SessionFn = fn(Arc<remote_desktop::claim_model::ClaimContext>, Arc<crate::commands_nats::NatsSettings>) -> SessionFuture;


/// The wait for the audit log to open; injected so a test holds it.
#[cfg(unix)]
pub type OpenFuture = Pin<Box<dyn Future<Output = ()> + Send>>;


/// Spawns the claim responder; injected so a test sees when it is called.
#[cfg(unix)]
pub type SpawnFn = fn(Arc<remote_desktop::claim_model::ClaimContext>, Arc<crate::commands_nats::Publisher>) -> crate::desktop_claim::ClaimTask;


/// One subscription session of the shell claim responder; injected so a test scripts how each session ends.
#[cfg(unix)]
pub type ShellSessionFn = fn(Arc<remote_shell::claim_model::ClaimContext>, Arc<crate::commands_nats::NatsSettings>) -> SessionFuture;


/// Spawns the shell claim responder; injected so a test sees when it is called.
#[cfg(unix)]
pub type ShellSpawnFn = fn(Arc<remote_shell::claim_model::ClaimContext>, Arc<crate::commands_nats::Publisher>) -> crate::desktop_claim::ClaimTask;


/// The terminal bridge's clock: wall seconds at its start plus the monotonic time since, so it never goes back.
pub type TerminalClock = dyn Fn() -> u64 + Send + Sync;


/// The step that waits until the server has processed the `shell.out` subscription: production probes it, a test with a server double that cannot echo passes a plain subscribe.
#[cfg(unix)]
pub type ConfirmFn = for<'a> fn(
    &'a async_nats::Client,
    String,
    std::time::Duration,
) -> Pin<Box<dyn Future<Output = Result<async_nats::Subscriber, crate::terminal_bridge::BridgeError>> + Send + 'a>>;


/// Makes the recording file and its writer: production passes `open_recording`, a test a recorder it holds.
#[cfg(unix)]
pub type OpenRecordingFn = Arc<
    dyn Fn(
            &remote_shell::recording_files_model::RecordingDir,
            remote_shell::recording_files_model::ReservedRecording,
        ) -> Result<remote_shell::bridge_model::RecordingEnd, remote_shell::recording_files_model::StartFault>
        + Send
        + Sync,
>;


/// What the creation of a recording file answers.
#[cfg(unix)]
pub type OpenAnswer = Result<remote_shell::bridge_model::RecordingEnd, remote_shell::recording_files_model::StartFault>;


/// One try of a register row close.
#[cfg(unix)]
pub type RowFuture<'run> = Pin<Box<dyn Future<Output = Result<(), crate::terminal_bridge::BridgeError>> + Send + 'run>>;


/// Starts one more try of a row close; a trait object, so production and tests share one set of coverage regions.
#[cfg(unix)]
pub type RowAttempt<'run> = dyn FnMut() -> RowFuture<'run> + Send + 'run;


/// Appends one record of the terminal route: production passes `append_terminal`, a test one that fails or that it holds.
#[cfg(unix)]
pub type TerminalAppendFn =
    Arc<dyn Fn(&core_api::types::SharedState, core_audit::model::NewEntry) -> Result<(), Box<dyn std::error::Error + Send + Sync>> + Send + Sync>;


/// An attached terminal until its socket is there: whoever takes it first runs it or gives it up.
#[cfg(unix)]
pub type TerminalSeat = Arc<std::sync::Mutex<Option<crate::terminal_route::Handover>>>;


#[cfg(unix)]
pub type HeldFuture = Pin<Box<dyn Future<Output = core_api::idp_check::Held> + Send>>;


/// One check of the caller of an open terminal: production passes `recheck_held`, a test the answers it scripts.
#[cfg(unix)]
pub type HeldCheckFn = Arc<dyn Fn(core_api::types::SharedState, core_api::idp_check::HeldRequest) -> HeldFuture + Send + Sync>;


/// Fills a buffer with random bytes: the system's in production, a test's own.
#[cfg(unix)]
pub type DrawFn = fn(&mut [u8]) -> Result<(), Box<dyn std::error::Error + Send + Sync>>;


/// The wait before the second check of a terminal, drawn at random in production.
#[cfg(unix)]
pub type DelayFn = fn() -> std::time::Duration;


/// Why a terminal was taken from its user, written once by the pump and read by the close record.
#[cfg(unix)]
pub type EndCause = Arc<std::sync::OnceLock<&'static str>>;


/// Says whether the recordings stand on a mounted volume: production passes `recordings_mounted`, a test its own answer.
#[cfg(unix)]
pub type MountedFn = fn(&remote_shell::recording_files_model::RecordingDir) -> Result<bool, remote_shell::recording_files_model::FilesError>;


/// One turn of the sweeps, by its number, on a blocking thread.
#[cfg(unix)]
pub type TurnFn = Arc<dyn Fn(u64) + Send + Sync>;


/// The fault that ended the database for the rest of a turn.
#[cfg(unix)]
pub type LostStore = Arc<std::sync::Mutex<Option<remote_shell::error::StoreError>>>;
