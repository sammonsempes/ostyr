//! The liveness file of `ostyr-dhcp`: touched while the last round reached PostgreSQL and the lease file was read, in `HEARTBEAT_PERIOD` steps of the pause.

use crate::error::KeaError;
use crate::follow::compacted_path;
use crate::serve::{setting_error, ServiceSettings, MAX_INTERVAL_SECONDS};
use crate::types::{InterruptWait, WaitFn};
use alerts::types::{Executor, RowFuture};
use core_config::heartbeat::{
    beat, check_heartbeat_path, next_verdict, next_wait, record_call, record_result, remove_stale, round_start, round_verdict, unreached_only,
    HeartbeatState, RoundRecord, StoreName, Verdict, VerdictState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS,
};
use core_pg::error::PgError;
use core_pg::scope::TenantScope;
use core_pg::settings::PgSettings;
use std::error::Error;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};


/// Consecutive lease-file read failures after which the heartbeat stops; two cover Kea's rename window during a file compaction.
pub const MAX_SOURCE_FAILURES: u32 = 2;


pub const SOURCE_NOT_READ: &str = "not_read_yet";


pub const SOURCE_OK: &str = "ok";


pub const SOURCE_ABSENT: &str = "lease_absent";


pub const SOURCE_NOT_REGULAR: &str = "lease_not_regular";


pub const SOURCE_UNREADABLE: &str = "lease_unreadable";


pub const INSIDE_PROTECTED: &str = "must not be a file of the service nor at or below the directory of one";


pub const NO_ABSOLUTE: &str = "a path of the service cannot be made absolute";


/// The cadence of the touches during a pause.
pub const HEARTBEAT_PERIOD: Duration = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);


/// The most pause steps one interval can need.
pub const MAX_WAIT_STEPS: u64 = MAX_INTERVAL_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS);


/// How the last reads of the lease file went: the failures in a row (`MAX_SOURCE_FAILURES` until the first good read) and the class of the last one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceHealth {
    pub failures: u32,
    pub class: &'static str,
}


impl Default for SourceHealth {
    fn default() -> Self {
        SourceHealth {
            failures: MAX_SOURCE_FAILURES,
            class: SOURCE_NOT_READ,
        }
    }
}


/// The heartbeat file of the service and what decides its touches; no path means no file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub verdict: VerdictState,
    pub source: SourceHealth,
    pub logged: &'static str,
}


/// Before the first round the lease file is unread: nothing is touched until a good read.
pub fn initial_beat(path: Option<PathBuf>) -> Beat {
    Beat {
        path,
        state: HeartbeatState::default(),
        verdict: VerdictState::default(),
        source: SourceHealth::default(),
        logged: SOURCE_NOT_READ,
    }
}


/// The class of a lease-file read: a read that failed, a file that was absent, or a good read (bad rows are counted, never a failure).
pub fn source_class(polled: &Result<(), KeaError>, absent_grew: bool) -> &'static str {
    match polled {
        Err(KeaError::NotRegular) => SOURCE_NOT_REGULAR,
        Err(_) => SOURCE_UNREADABLE,
        Ok(()) if absent_grew => SOURCE_ABSENT,
        Ok(()) => SOURCE_OK,
    }
}


/// A good read clears the count; a failure adds one, capped at `MAX_SOURCE_FAILURES`.
pub fn next_source(previous: SourceHealth, class: &'static str) -> SourceHealth {
    if class == SOURCE_OK {
        SourceHealth { failures: 0, class }
    } else {
        SourceHealth {
            failures: (previous.failures + 1).min(MAX_SOURCE_FAILURES),
            class,
        }
    }
}


/// One fixed line per change of class; the answer is the class now logged.
pub fn log_source(previous: &'static str, health: &SourceHealth, bus: bool) -> &'static str {
    let class = health.class;
    if previous != class {
        match (class == SOURCE_OK, bus) {
            (true, false) => info!("dhcp lease file read, heartbeat can resume"),
            (true, true) => info!("dhcp event bus read, heartbeat can resume"),
            (false, false) => warn!(class, "dhcp lease file not read"),
            (false, true) => warn!(class, "dhcp event bus not read"),
        }
    }
    class
}


/// Whether a touch is due: the last round reached PostgreSQL and the lease file has not failed `MAX_SOURCE_FAILURES` times in a row.
pub fn touching(heartbeat: &Beat) -> bool {
    heartbeat.verdict.verdict == Verdict::Reached && heartbeat.source.failures < MAX_SOURCE_FAILURES
}


/// One touch when a path is set and a touch is due; a failure is logged on change and never stops the service.
pub fn touch_heartbeat(heartbeat: &mut Beat) {
    if let (Some(path), true) = (&heartbeat.path, touching(heartbeat)) {
        heartbeat.state = beat(path, SystemTime::now(), heartbeat.state);
    }
}


/// A fresh record for the round about to run.
pub fn reset_round(record: &Mutex<RoundRecord>) {
    *record.lock().unwrap_or_else(PoisonError::into_inner) = round_start();
}


/// A refused connection is a call to PostgreSQL that returned no answer; an accepted one proves nothing and is not recorded.
pub fn note_connect(record: &Mutex<RoundRecord>, refused: bool) {
    if refused {
        record_call(&mut record.lock().unwrap_or_else(PoisonError::into_inner), StoreName::Pg, false);
    }
}


/// The executor with every statement result recorded as a call to PostgreSQL.
pub fn recording<'a, 'b: 'x, 'r: 'x, 'x>(
    inner: Executor<'a, 'b>,
    record: &'r Mutex<RoundRecord>,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'x> + Sync + 'x + use<'a, 'b, 'r, 'x>
where
    'a: 'x,
{
    move |scope, sql, params| -> RowFuture<'x> {
        let pending = inner(scope, sql, params);
        Box::pin(async move {
            let result: Result<_, PgError> = pending.await;
            record_result(&mut record.lock().unwrap_or_else(PoisonError::into_inner), StoreName::Pg, &result);
            result
        })
    }
}


/// Adopts the verdict of the finished round (PostgreSQL unreached when its history failed, whatever else answered) and the state of the lease file, logs the changes once, then touches when due.
pub fn conclude_round(heartbeat: &mut Beat, record: &Mutex<RoundRecord>, source: SourceHealth, (history_failed, bus): (bool, bool)) {
    let snapshot = *record.lock().unwrap_or_else(PoisonError::into_inner);
    let verdict = if history_failed {
        unreached_only(StoreName::Pg)
    } else {
        round_verdict(&snapshot, heartbeat.verdict.verdict)
    };
    heartbeat.verdict = next_verdict(heartbeat.verdict, verdict);
    heartbeat.logged = log_source(heartbeat.logged, &source, bus);
    heartbeat.source = source;
    touch_heartbeat(heartbeat);
}


/// The pause after a round: the interval, at most `UNREACHED_RETRY_SECONDS` after an unreached round or while the lease file fails.
pub fn next_pause(heartbeat: &Beat, interval: Duration) -> Duration {
    let waited = next_wait(heartbeat.verdict.verdict, interval);
    if heartbeat.source.failures > 0 {
        waited.min(Duration::from_secs(UNREACHED_RETRY_SECONDS))
    } else {
        waited
    }
}


/// Waits `interval` in steps of at most one heartbeat period (one step with no file), touching after each step when due; `Some` when the interrupt ended it.
pub async fn pause_beating(wait: WaitFn, interval: Duration, interrupted: &mut InterruptWait, heartbeat: &mut Beat) -> Option<io::Result<()>> {
    let period = if heartbeat.path.is_some() { HEARTBEAT_PERIOD } else { interval };
    let mut elapsed = Duration::ZERO;
    let mut stopped = None;
    for _step in 0..MAX_WAIT_STEPS {
        if stopped.is_none() && elapsed < interval {
            let step = (interval - elapsed).min(period);
            stopped = tokio::select! {
                biased;
                signalled = &mut *interrupted => Some(signalled),
                () = wait(step) => None,
            };
            elapsed += step;
            if stopped.is_none() {
                touch_heartbeat(heartbeat);
            }
        }
    }
    stopped
}


/// A path made absolute with its `..` folded lexically.
pub fn folded(path: &Path) -> Result<PathBuf, &'static str> {
    let absolute = std::path::absolute(path).map_err(|_refused| NO_ABSOLUTE)?;
    Ok(absolute.components().fold(PathBuf::new(), |mut kept, part| {
        if part == Component::ParentDir {
            kept.pop();
        } else {
            kept.push(part);
        }
        kept
    }))
}


/// Every file the service reads or appends to, from one read of its settings and of `pg.yaml`: the directories of these are protected too.
pub fn protected_files(settings_file: &Path, settings: &ServiceSettings, pg: &PgSettings) -> Result<Vec<PathBuf>, &'static str> {
    let lease_files: Vec<PathBuf> = settings
        .lease_file
        .iter()
        .flat_map(|lease| [lease.clone(), compacted_path(lease)])
        .collect();
    let bus_files: Vec<&Path> = settings
        .nats
        .iter()
        .flat_map(|nats| {
            [
                Some(nats.sources_file.as_path()),
                nats.ca_file.as_deref(),
                nats.credentials_file.as_deref(),
                nats.password_file.as_deref(),
            ]
        })
        .flatten()
        .collect();
    [settings_file, &settings.pg_settings, &settings.known_file, &settings.audit_file]
        .into_iter()
        .chain(lease_files.iter().map(PathBuf::as_path))
        .chain([Path::new(&pg.password_file), Path::new(&pg.ca_file)])
        .chain(bus_files)
        .map(folded)
        .collect()
}


/// The heartbeat reached through the real directories: its canonical parent and its own name against every canonical protected file and directory.
pub fn canonical_clash(path: &Path, files: &[PathBuf]) -> bool {
    let own = path
        .parent()
        .and_then(|dir| dir.canonicalize().ok())
        .zip(path.file_name())
        .map(|(dir, leaf)| dir.join(leaf));
    let real_files: Vec<PathBuf> = files.iter().filter_map(|file| file.canonicalize().ok()).collect();
    let real_dirs: Vec<PathBuf> = files
        .iter()
        .filter_map(|file| file.parent())
        .filter_map(|dir| dir.canonicalize().ok())
        .collect();
    own.is_some_and(|found| real_files.contains(&found) || real_dirs.iter().any(|dir| found.starts_with(dir)))
}


/// The path rules: the core rules, then neither a protected file nor at or below a protected directory, by text and through the real directories.
pub fn check_heartbeat(path: &Path, settings_file: &Path, files: &[PathBuf]) -> Result<(), &'static str> {
    let others: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
    check_heartbeat_path(path, settings_file, &others)?;
    let inside = files.iter().filter_map(|file| file.parent()).any(|dir| path.starts_with(dir));
    if inside || canonical_clash(path, files) {
        Err(INSIDE_PROTECTED)
    } else {
        Ok(())
    }
}


/// The protected files after every path rule held for `path`.
pub fn checked_files(path: &Path, settings_file: &Path, settings: &ServiceSettings, pg: &PgSettings) -> Result<Vec<PathBuf>, &'static str> {
    let settings_path = folded(settings_file)?;
    let files = protected_files(settings_file, settings, pg)?;
    check_heartbeat(path, &settings_path, &files)?;
    Ok(files)
}


/// Runs after `pg.yaml` is read and before the migrations: checks the path, then removes a stale heartbeat that is not a file of the service.
pub fn prepare_heartbeat(settings_file: &Path, settings: &ServiceSettings, pg: &PgSettings) -> Result<(), Box<dyn Error>> {
    match &settings.heartbeat_file {
        None => Ok(()),
        Some(path) => {
            let files = checked_files(path, settings_file, settings, pg).map_err(|reason| setting_error("heartbeat_file", reason))?;
            let others: Vec<&Path> = files.iter().map(PathBuf::as_path).collect();
            Ok(remove_stale(path, &others)?)
        }
    }
}
