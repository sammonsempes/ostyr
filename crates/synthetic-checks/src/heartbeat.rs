//! The liveness file of `ostyr-synthetic`: touched once the migrations ran, after every round whose stores were reached and at most once a period between probes.

use crate::model::CheckFile;
use crate::samples::{SampleReport, CATEGORY_SEND, CATEGORY_SENDER, CATEGORY_SETTINGS};
use crate::serve::{setting_error, ServiceSettings};
use alerts::types::RowFuture;
use core_config::error::ConfigError;
use core_config::heartbeat::{
    beat_if_reached, check_heartbeat_path, next_verdict, next_wait, record_call, record_result, remove_stale, round_start, round_verdict,
    HeartbeatState, RoundRecord, StoreName, VerdictState, HEARTBEAT_PERIOD_SECONDS,
};
use core_config::parse::read_file;
use core_pg::scope::TenantScope;
use core_pg::settings::parse_settings;
use metrics_ingest::settings::load_settings as load_clickhouse_settings;
use std::path::{absolute, Component, Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};


/// The heartbeat file of the service, the state of its touches and the verdict of the last round; no path means no heartbeat.
#[derive(Default)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub verdict: VerdictState,
    pub last_touch: Option<Duration>,
}


/// The heartbeat and the record of the stores the current round called, shared by the loop and its store closures.
pub struct Beat<'a> {
    pub heartbeat: &'a Mutex<Heartbeat>,
    pub record: &'a Mutex<RoundRecord>,
}


/// The files the heartbeat must never be, and the directories it must never be inside.
pub struct Guards {
    pub files: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
}


pub const MODULE_NAME: &str = "pg_settings";


pub const NOT_READ: &str = "must be readable to be checked against the secret files it names";


pub const INSIDE: &str = "must not be inside a directory the service keeps its secrets in";


pub const NOT_ABSOLUTE: &str = "cannot be made absolute";


pub fn lock_of<Held>(mutex: &Mutex<Held>) -> MutexGuard<'_, Held> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


/// One touch, only while the verdict is `Reached` and a path is set; the time of the attempt is kept either way.
pub fn touch_now(heartbeat: &mut Heartbeat, at: Duration) {
    if let Some(path) = &heartbeat.path {
        heartbeat.state = beat_if_reached(path, SystemTime::now(), heartbeat.state, heartbeat.verdict.verdict);
    }
    heartbeat.last_touch = Some(at);
}


/// A touch between two probes, at most once every `HEARTBEAT_PERIOD_SECONDS` of the monotonic clock.
pub fn touch_if_due(beat: &Beat, at: Duration) {
    let mut held = lock_of(beat.heartbeat);
    let due = held
        .last_touch
        .is_none_or(|last| at.saturating_sub(last) >= Duration::from_secs(HEARTBEAT_PERIOD_SECONDS));
    if due {
        touch_now(&mut held, at);
    }
}


/// The first touch, after the migrations: a connected and migrated store is a reached one.
pub fn touch_served(beat: &Beat, at: Duration) {
    touch_now(&mut lock_of(beat.heartbeat), at);
}


/// Clears the round record: a round that calls no store keeps the previous flags.
pub fn begin_round(beat: &Beat) {
    *lock_of(beat.record) = round_start();
}


/// Notes the result of one PostgreSQL statement, whatever the answer.
pub fn note_pg<Value, Failure>(record: &Mutex<RoundRecord>, result: &Result<Value, Failure>) {
    record_result(&mut lock_of(record), StoreName::Pg, result);
}


/// Notes a failed connect as a not-Ok PostgreSQL call; a connect that succeeded is not a call.
pub fn note_connect<Value, Failure>(record: &Mutex<RoundRecord>, result: &Result<Value, Failure>) {
    if result.is_err() {
        record_call(&mut lock_of(record), StoreName::Pg, false);
    }
}


/// The executor that notes every PostgreSQL statement result in the round record.
pub fn recording_executor<'a>(
    inner: impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a,
    record: &'a Mutex<RoundRecord>,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    move |scope, sql, params| -> RowFuture<'a> {
        let pending = inner(scope, sql, params);
        Box::pin(async move {
            let result = pending.await;
            note_pg(record, &result);
            result
        })
    }
}


/// What a round's samples say about ClickHouse: `Some(true)` when a batch was accepted, `Some(false)` when a request or its settings or sender were refused, `None` when no request was due.
pub fn clickhouse_call(report: &SampleReport) -> Option<bool> {
    if report.sent > 0 {
        Some(true)
    } else if matches!(report.category, Some(CATEGORY_SETTINGS | CATEGORY_SENDER | CATEGORY_SEND)) {
        Some(false)
    } else {
        None
    }
}


/// Notes the round's ClickHouse answer, when there was one.
pub fn note_clickhouse(record: &Mutex<RoundRecord>, answer: Option<bool>) {
    if let Some(answered) = answer {
        record_call(&mut lock_of(record), StoreName::ClickHouse, answered);
    }
}


/// Adopts the verdict of the finished round (logged once per change in fixed words) and touches the file when it is `Reached`.
pub fn conclude_round(beat: &Beat, at: Duration) {
    let finished = *lock_of(beat.record);
    let mut held = lock_of(beat.heartbeat);
    let previous = held.verdict;
    held.verdict = next_verdict(previous, round_verdict(&finished, previous.verdict));
    touch_now(&mut held, at);
}


/// The pause before the next round: `interval`, at most `UNREACHED_RETRY_SECONDS` after an unreached round.
pub fn pause_for(beat: &Beat, interval: Duration) -> Duration {
    next_wait(lock_of(beat.heartbeat).verdict.verdict, interval)
}


/// The path with each `..` applied, so a spelling cannot hide a directory.
pub fn lexical(path: &Path) -> PathBuf {
    path.components().fold(PathBuf::new(), |mut kept, part| {
        match part {
            Component::ParentDir => {
                kept.pop();
            }
            other => kept.push(other.as_os_str()),
        }
        kept
    })
}


pub fn absolute_of(path: &Path) -> Result<PathBuf, &'static str> {
    absolute(path).map(|full| lexical(&full)).map_err(|_refused| NOT_ABSOLUTE)
}


pub fn parent_of(path: &Path) -> PathBuf {
    path.parent().map_or_else(|| path.to_path_buf(), Path::to_path_buf)
}


/// The secret and CA files the crate reads: the PostgreSQL pair, the ClickHouse pair when declared, and the CA of the checks file.
pub fn secrets_of(settings: &ServiceSettings, checks: &CheckFile) -> Result<Vec<PathBuf>, &'static str> {
    let pg_text = read_file(&settings.pg_settings).map_err(|_refused| NOT_READ)?;
    let pg = parse_settings(&pg_text, MODULE_NAME).map_err(|_refused| NOT_READ)?;
    let clickhouse = settings
        .clickhouse_settings
        .iter()
        .map(|file| load_clickhouse_settings(file).map_err(|_refused| NOT_READ))
        .collect::<Result<Vec<_>, _>>()?;
    let from_clickhouse = clickhouse
        .into_iter()
        .flat_map(|loaded| [Some(loaded.password_file), loaded.ca_file])
        .flatten();
    Ok([
        Some(PathBuf::from(pg.password_file)),
        Some(PathBuf::from(pg.ca_file)),
        checks.ca_file.as_ref().map(PathBuf::from),
    ]
    .into_iter()
    .flatten()
    .chain(from_clickhouse)
    .collect())
}


/// Every file the crate reads or appends to (secrets and CAs included) and every directory that keeps a secret, one read of each settings file.
pub fn guards_of(settings: &ServiceSettings, checks: &CheckFile) -> Result<Guards, &'static str> {
    let raw = secrets_of(settings, checks)?;
    let named: Vec<&Path> = [&settings.checks_file, &settings.pg_settings, &settings.audit_file]
        .into_iter()
        .chain(settings.clickhouse_settings.iter())
        .map(PathBuf::as_path)
        .collect();
    let secrets: Vec<PathBuf> = raw.iter().map(|path| absolute_of(path)).collect::<Result<_, _>>()?;
    let others: Vec<PathBuf> = named.iter().map(|path| absolute_of(path)).collect::<Result<_, _>>()?;
    let directories = secrets.iter().map(|path| parent_of(path)).collect();
    Ok(Guards {
        files: secrets.into_iter().chain(others).collect(),
        directories,
    })
}


/// The heartbeat path rules against one read of the settings files: refused when equal to a guarded file or inside a directory of the guards.
pub fn check_against(path: &Path, settings_full: &Path, guards: &Guards) -> Result<(), &'static str> {
    let others: Vec<&Path> = guards.files.iter().map(PathBuf::as_path).collect();
    check_heartbeat_path(path, settings_full, &others)?;
    if guards.directories.iter().any(|directory| path.starts_with(directory)) {
        Err(INSIDE)
    } else {
        Ok(())
    }
}


/// Runs at start and at every reload (the file is start-only, so a reload whose checks file would clash is refused).
pub fn check_heartbeat(settings: &ServiceSettings, settings_file: &Path, checks: &CheckFile) -> Result<(), ConfigError> {
    match &settings.heartbeat_file {
        None => Ok(()),
        Some(path) => absolute_of(settings_file)
            .and_then(|settings_full| guards_of(settings, checks).and_then(|guards| check_against(path, &settings_full, &guards)))
            .map_err(|reason| setting_error("heartbeat_file", reason)),
    }
}


/// At start, before serving: removes a stale leaf at the heartbeat path, refusing one that is the same file as any guarded file.
pub fn prepare_heartbeat(
    settings: &ServiceSettings,
    settings_file: &Path,
    checks: &CheckFile,
) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    match &settings.heartbeat_file {
        None => Ok(None),
        Some(path) => {
            let settings_full = absolute_of(settings_file).map_err(|reason| setting_error("heartbeat_file", reason))?;
            let guards = guards_of(settings, checks).map_err(|reason| setting_error("heartbeat_file", reason))?;
            check_against(path, &settings_full, &guards).map_err(|reason| setting_error("heartbeat_file", reason))?;
            let others: Vec<&Path> = guards.files.iter().map(PathBuf::as_path).chain([settings_full.as_path()]).collect();
            remove_stale(path, &others)?;
            Ok(Some(path.clone()))
        }
    }
}
