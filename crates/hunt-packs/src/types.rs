use crate::api_model::{FindingsQuery, FindingsReply};
use crate::clock::Reading;
use crate::error::FindingsError;
use crate::events::{EventView, EventsError, EventsRequest};
use crate::finding_alerts::Publication;
use crate::model::HuntPack;
use crate::publish::{PublishError, Published};
use crate::run::{HuntOutcome, RunError};
use crate::schedule::{RunWindow, ScheduleError};
use crate::store::{FindingRow, Param};
use alerts::error::StoreError;
use alerts::model::Alert;
use cases::error::CaseStoreError;
use cases::model::Case;
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use intel_feeds::config::ClickhouseConfig;
use intel_feeds::read::{Collected, ReadCaps, ReadError};
use intel_feeds::types::ElapsedFn;
use metric_alerts::fetch::FetchSettings;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use ureq::Agent;


/// Runs one pack for one tenant on the window ending at the given unix second.
pub type RunFn<'run> = dyn FnMut(&HuntPack, &str, i64) -> Result<HuntOutcome, RunError> + 'run;


/// True once the service is told to stop; read before every store statement and every run of a tick.
pub type StoppedFn<'stopped> = dyn Fn() -> bool + 'stopped;


/// Same contract as `schedule::due_runs`: pack, last done end, now, grace, maximum runs.
pub type DueFn = fn(&HuntPack, Option<i64>, i64, i64, u32) -> Result<Vec<RunWindow>, ScheduleError>;


/// The wall and monotonic clocks, read together.
pub type ClockFn<'clock> = dyn FnMut() -> Reading + 'clock;


pub type SleepFuture = Pin<Box<dyn Future<Output = ()>>>;


/// Sleeps for the given number of seconds.
pub type SleepFn<'sleep> = dyn FnMut(u64) -> SleepFuture + 'sleep;


/// The answer of the findings list executor, which returns rows rather than one integer column.
pub type ListResult = Result<Vec<FindingRow>, PgError>;


pub type FindingsFuture = Pin<Box<dyn Future<Output = Result<FindingsReply, FindingsError>> + Send>>;


/// Reads one page of the tenant's findings: injected, so a test serves the route from memory and the example from PostgreSQL.
pub type FindingsFn = Arc<dyn Fn(TenantScope, FindingsQuery) -> FindingsFuture + Send + Sync>;


/// Resolves when the process is told to stop (SIGINT and SIGTERM in production).
pub type InterruptWait = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;


/// One reply row: entity and key (rarity) or entity and unix seconds (beaconing).
pub type StatRow = (String, String);


/// A row and the decoded entity kept to `MAX_ENTITY_SOURCE_CHARS` + 1 characters.
pub type WideRow = (StatRow, String);


/// Builds the statement to send from the reader limits that are pinned in it.
pub type StatementFn<'statement> = dyn Fn(&[(&'static str, String)]) -> String + 'statement;


/// One run over a reader: agent, settings, key, window end and the time left.
pub type ReaderRunFn<'run> = dyn Fn(&Agent, &FetchSettings, &str, u64, Duration) -> Result<HuntOutcome, RunError> + 'run;


/// Stands for the reload signal machinery where there is none (no SIGHUP outside unix).
#[cfg(not(unix))]
pub struct NoReload;


/// The SIGHUP stream registered before any read, queued until the engine exists.
#[cfg(unix)]
pub type EarlyReload = core_config::signal::EarlySignals;


#[cfg(not(unix))]
pub type EarlyReload = NoReload;


/// The thread that reloads on SIGHUP.
#[cfg(unix)]
pub type ReloadGuard = core_config::signal::SignalGuard;


#[cfg(not(unix))]
pub type ReloadGuard = NoReload;


/// The spawn of the reload thread, injected so that a refused spawn can be tested.
#[cfg(unix)]
pub type SpawnFn = core_config::types::SpawnFn;


#[cfg(not(unix))]
pub type SpawnFn = fn();


/// The blocking stop of the reload thread: true when it ended cleanly.
pub type StopFn = fn(ReloadGuard) -> bool;


/// The injected start and stop of the reload thread.
pub struct ReloadHooks {
    pub spawn: SpawnFn,
    pub stop: StopFn,
}


pub type ExecFuture<'exec> = Pin<Box<dyn Future<Output = Result<Vec<i64>, PgError>> + 'exec>>;


/// One store statement of the publish transaction, on the one connection that holds it.
pub type ExecFn<'exec> = dyn FnMut(&TenantScope, &'static str, Vec<Param>) -> ExecFuture<'exec> + 'exec;


pub type InsertFuture<'insert> = Pin<Box<dyn Future<Output = Result<usize, StoreError>> + 'insert>>;


/// `alerts::store::insert_alerts` on the transaction's connection: the number of new alerts.
pub type InsertFn<'insert> = dyn FnMut(&TenantScope, Vec<Alert>) -> InsertFuture<'insert> + 'insert;


pub type CaseFuture<'case> = Pin<Box<dyn Future<Output = Result<bool, CaseStoreError>> + 'case>>;


/// `cases::store::open_or_attach` on the transaction's connection: scope, the case to open, its key and the alert to attach; `true` when a case was opened.
pub type CaseFn<'case> = dyn FnMut(&TenantScope, Case, String, String) -> CaseFuture<'case> + 'case;


pub type ControlFuture<'control> = Pin<Box<dyn Future<Output = Result<(), PgError>> + 'control>>;


/// One bare transaction statement (`BEGIN`, `COMMIT`, `ROLLBACK`, `SET LOCAL`).
pub type ControlFn<'control> = dyn FnMut(&'static str) -> ControlFuture<'control> + 'control;


pub type PublishFuture = Pin<Box<dyn Future<Output = Result<Published, PublishError>>>>;


/// Writes one finding, its alerts and the run state in one transaction.
pub type PublishFn<'publish> = dyn FnMut(Publication) -> PublishFuture + 'publish;


pub type EventsFuture = Pin<Box<dyn Future<Output = Result<Vec<EventView>, EventsError>> + Send>>;


/// Reads at most one page plus one event for the tenant of the scope: injected, so a test serves the route from memory or a loopback stand-in.
pub type EventsFn = Arc<dyn Fn(TenantScope, EventsRequest) -> EventsFuture + Send + Sync>;


/// The wall clock in unix milliseconds, injected so a test freezes it.
pub type NowMsFn = Arc<dyn Fn() -> i64 + Send + Sync>;


/// One snapshot of the reader settings per read.
pub type SettingsFn = Arc<dyn Fn() -> FetchSettings + Send + Sync>;


/// The signature of `intel_feeds::read::collect_iocs_timed`, injected so a test needs no ClickHouse.
pub type CollectFn = fn(&ClickhouseConfig, OffsetDateTime, ReadCaps, &ElapsedFn) -> Result<Collected, ReadError>;


/// Builds the service runtime with the given number of workers.
pub type RuntimeFn = fn(usize) -> io::Result<tokio::runtime::Runtime>;
