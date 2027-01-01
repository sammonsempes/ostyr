use crate::error::{CursorError, RetroError, SinkError};
use crate::model::{AlertRecord, AlertStore, LossReport, PgStore};
use crate::retro::{RetroOutcome, RetroQuery, RetroReply, RetroRequest, RetroSettings};
use crate::retro_cursor::RetroCursors;
use core_config::heartbeat::HeartbeatState;
use core_config::types::LoaderFn;
use siem_ingest::error::InsertClass;
use sigma_sql::mapping::FieldMapping;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use stream_correlation::engine::Engine;
use stream_correlation::ruleset::RuleSet;
use stream_correlation::window::Alert;
use time::OffsetDateTime;


/// Commits the alerts of one batch under the subject tenant and returns how many were new; the store is the commit target's context.
pub type AlertSinkFn = fn(&AlertStore, &str, &[AlertRecord]) -> Result<usize, SinkError>;


/// Builds the loader of a rule pack directory.
pub type PackLoaderFn = fn(PathBuf) -> Box<LoaderFn<RuleSet>>;


/// The texts an alert of one event shows of it, by field (`subject::SUBJECT_FIELDS`).
pub type Subject = BTreeMap<String, String>;


/// An alert, the agent it names (`detect::agent_of`) and what it shows of its event (`detect::subject_for`).
pub type SourcedAlert = (Alert, Option<String>, Subject);


pub type AlertWriter = Box<dyn Write + Send>;


pub type AlertSyncFn = Box<dyn Fn() -> io::Result<()> + Send>;


/// Starts a new alerts file after the full one was renamed away, returning the writer and the sync function of the new file.
pub type RotateFn = Box<dyn FnMut() -> io::Result<(AlertWriter, AlertSyncFn)> + Send>;


/// Moves a file; injected so a test can fail one step of a rotation.
pub type RenameFn = fn(&Path, &Path) -> io::Result<()>;


pub type SharedStopFn = dyn Fn() -> bool + Send + Sync;


/// Suppressed events per exception digest.
pub type SuppressedCounts = BTreeMap<String, u64>;


pub type EngineMap = BTreeMap<String, Arc<Engine>>;


/// The tenants whose saved state could not be opened, shared by the detector and its heartbeat.
pub type UnopenedTenants = Arc<Mutex<BTreeSet<String>>>;


pub type ClockFn = fn() -> OffsetDateTime;


/// The monotonic clock of the loss lines, injected so a test holds it.
pub type InstantFn = dyn Fn() -> Instant + Send + Sync;


/// The last loss line of each tenant.
pub type LossMap = BTreeMap<String, LossReport>;


pub type SleepFn = fn(Duration);


/// Microseconds since the Unix epoch, injected so a test fixes the `created` time of an alert.
pub type MicrosFn = fn() -> u64;


/// Flushes the directory holding a file; injected so a test can see the order of a rotation.
pub type SyncDirFn = fn(&Path) -> io::Result<()>;


/// Records refused as permanent errors, per kind of refusal.
pub type KindCounts = BTreeMap<String, u64>;


/// Raised by SIGINT and SIGTERM, read by the loop between two cycles.
pub type StopFlag = Arc<AtomicBool>;


/// One request to the reader; a transport failure is already a fixed class.
pub type RetroSendFn<'a> = dyn Fn(&RetroRequest) -> Result<RetroReply, InsertClass> + 'a;


/// The time spent since the run began, injected so a test freezes it.
pub type ElapsedFn<'a> = dyn Fn() -> Duration + 'a;


/// Reads one window of one rule; the real one is `run_retro` over the settings and the mapping.
pub type RetroReadFn<'a> = dyn Fn(&RetroQuery) -> Result<RetroOutcome, RetroError> + 'a;


/// Stores alerts under the tenant; the real one is `commit_pg_unless_stopped`.
pub type RetroInsertFn<'a> = dyn Fn(&str, &[AlertRecord]) -> Result<usize, SinkError> + 'a;


/// Saves the whole cursor document atomically.
pub type RetroSaveFn<'a> = dyn Fn(&RetroCursors) -> Result<(), CursorError> + 'a;


/// Syncs a file to disk; injected so a test can fail it.
pub type FileSyncFn = fn(&std::fs::File) -> io::Result<()>;


/// The held handle of the state directory (the path where there is no such handle).
#[cfg(unix)]
pub type StateDir = std::os::fd::OwnedFd;


#[cfg(not(unix))]
pub type StateDir = std::path::PathBuf;


/// Renames a file inside the held directory; injected so a test can fail it.
#[cfg(unix)]
pub type RenameAtFn = fn(&StateDir, &str, &str) -> io::Result<()>;


/// Flushes the held directory; injected so a test can fail it.
#[cfg(unix)]
pub type SyncDirAtFn = fn(&StateDir) -> io::Result<()>;


/// Reads one window under the reader settings and the mapping of the round; the real one is `read_window`.
pub type RetroWindowFn = fn(&RetroSettings, &FieldMapping, &RetroQuery) -> Result<RetroOutcome, RetroError>;


/// Stores alerts through the retro thread's own connection; the real one is `commit_pg_unless_stopped`.
pub type RetroCommitFn = fn(&PgStore, bool, &str, &[AlertRecord]) -> Result<usize, SinkError>;


/// The SIGHUP stream registered before any read, queued until its engine exists (nothing on a host without signals).
#[cfg(unix)]
pub type EarlyReload = core_config::signal::EarlySignals;


/// The reload thread of one engine, stopped explicitly (nothing on a host without signals).
#[cfg(unix)]
pub type ReloadGuard = core_config::signal::SignalGuard;


/// The spawn of a reload thread, injected so that a refused spawn can be tested.
#[cfg(unix)]
pub type SpawnFn = core_config::types::SpawnFn;


#[cfg(not(unix))]
pub type SpawnFn = fn();


/// The start of one engine's reload thread, run once its predecessors started.
pub type StartReloadFn = Box<dyn FnOnce(SpawnFn) -> std::io::Result<ReloadGuard>>;


/// Stands in for the signal types on a host without signals.
#[cfg(not(unix))]
pub struct NoReload;


#[cfg(not(unix))]
pub type EarlyReload = NoReload;


#[cfg(not(unix))]
pub type ReloadGuard = NoReload;


/// A (tenant, rule fingerprint) pair of the retro round.
pub type PairKey = (String, String);


/// The monotonic milliseconds and the wall time of one reading, injected so a test fixes the clock.
pub type NowFn = dyn Fn() -> (u64, SystemTime);


/// One touch of the heartbeat file; a failure is folded into the returned state.
pub type TouchFn = fn(&Path, SystemTime, HeartbeatState) -> HeartbeatState;


/// Builds the multi-thread runtime for a worker count.
pub type RuntimeBuildFn = fn(usize) -> io::Result<tokio::runtime::Runtime>;
