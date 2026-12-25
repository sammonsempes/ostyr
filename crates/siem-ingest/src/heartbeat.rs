//! The liveness file of `ostyr-siem-ingest`: touched from the loop's own cycle boundary while the fetch and the insert are answered, never from a timer thread.

use crate::error::{InsertClass, InsertError, ServeError};
use crate::settings::IngestSettings;
use crate::types::{BeatNowFn, FetchFn, SharedRecord, SinkFn, TouchFn};
use core_config::heartbeat::{
    check_heartbeat_path, record_call, record_result, remove_stale, HeartbeatState, StoreName, Verdict, HEARTBEAT_PERIOD_SECONDS,
};
use core_config::types::BoxError;
use std::path::{Component, Path, PathBuf};
use std::sync::{LazyLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};


pub const MILLIS_PER_SECOND: u64 = 1000;


/// The cadence of a touch while the stores answer, in milliseconds.
pub const HEARTBEAT_PERIOD_MS: u64 = HEARTBEAT_PERIOD_SECONDS * MILLIS_PER_SECOND;


/// How long the file is left untouched after the latest loss, so that the stack watch (600 s unhealthy) has the time to tell the owner.
pub const LOSS_HOLD_MS: u64 = 1800 * MILLIS_PER_SECOND;


/// What the loop carries between two boundaries: the touch state, the last touch, the number of touches and until when a loss holds the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pulse {
    pub state: HeartbeatState,
    pub last_ms: Option<u64>,
    pub touches: u64,
    pub held_until_ms: u64,
}


/// What one boundary needs: the file (none means no heartbeat), the clock, the touch and the round's record.
pub struct Beating<'a> {
    pub path: Option<&'a Path>,
    pub now: &'a BeatNowFn<'a>,
    pub touch: TouchFn,
    pub record: &'a SharedRecord,
}


/// What a loop reports about its heartbeat.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BeatReport {
    pub verdict_changes: u64,
    pub touches: u64,
    pub touch_failures: u64,
}


/// The files a heartbeat file must never be, or sit beside: each as the text the settings give (without `.` and `..`) and as an absolute path.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Protected {
    pub named: Vec<PathBuf>,
    pub real: Vec<PathBuf>,
}


static ORIGIN: LazyLock<Instant> = LazyLock::new(Instant::now);


/// The milliseconds since the first call (monotonic) and the wall clock for the file's time.
pub fn real_now() -> (u64, SystemTime) {
    let elapsed = ORIGIN.elapsed();
    let millis = elapsed
        .as_secs()
        .saturating_mul(MILLIS_PER_SECOND)
        .saturating_add(u64::from(elapsed.subsec_millis()));
    (millis, SystemTime::now())
}


/// Due at the first boundary and then once a period has passed since the last touch.
pub fn pulse_due(last_ms: Option<u64>, now_ms: u64) -> bool {
    last_ms.is_none_or(|last| now_ms.saturating_sub(last) >= HEARTBEAT_PERIOD_MS)
}


/// A cycle that found a loss moves the end of the hold; the service goes on reading, only the file is left to age.
pub fn hold_after_loss(pulse: Pulse, beating: &Beating, lost: u64) -> Pulse {
    if lost > 0 {
        let (now_ms, _wall) = (beating.now)();
        Pulse {
            held_until_ms: now_ms.saturating_add(LOSS_HOLD_MS),
            ..pulse
        }
    } else {
        pulse
    }
}


/// One boundary: a due touch while the verdict is `Reached` and no loss holds the file; an unreached round neither touches nor spends the period.
pub fn pulse_once(pulse: Pulse, beating: &Beating, verdict: Verdict) -> Pulse {
    let (now_ms, wall) = (beating.now)();
    match beating.path {
        Some(path) if verdict == Verdict::Reached && now_ms >= pulse.held_until_ms && pulse_due(pulse.last_ms, now_ms) => Pulse {
            state: (beating.touch)(path, wall, pulse.state, verdict),
            last_ms: Some(now_ms),
            touches: pulse.touches.saturating_add(1),
            ..pulse
        },
        _ => pulse,
    }
}


/// A pause cut into steps of at most one period, so a long wait never goes a whole period without a boundary; the steps add up to the pause.
pub fn pause_steps(total: Duration) -> Vec<Duration> {
    let period = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);
    std::iter::successors(Some(total).filter(|left| !left.is_zero()), |left| {
        left.checked_sub(period).filter(|rest| !rest.is_zero())
    })
    .map(|left| left.min(period))
    .collect()
}


/// The record of the current round, whatever a panicking holder left behind.
pub fn note<Value, Failure>(record: &SharedRecord, store: StoreName, result: &Result<Value, Failure>) {
    record_result(&mut record.lock().unwrap_or_else(PoisonError::into_inner), store, result);
}


/// Whether a sink refusal is ClickHouse's verdict on the rows themselves: it says nothing about the store, either way.
pub fn is_data_refusal(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(error.downcast_ref::<InsertError>(), Some(InsertError::Class(InsertClass::ParseError)))
}


/// Records the outcome of one insert: an answer is reached, a data refusal is nothing, any other failure is unreached.
pub fn note_insert(record: &SharedRecord, result: &Result<(), BoxError>) {
    match result {
        Err(error) if is_data_refusal(error.as_ref()) => {}
        other => record_call(
            &mut record.lock().unwrap_or_else(PoisonError::into_inner),
            StoreName::ClickHouse,
            other.is_ok(),
        ),
    }
}


/// The sink of the batcher, each call noted in the round's record.
pub fn recording_sink(sink: Box<SinkFn>, record: SharedRecord) -> Box<SinkFn> {
    Box::new(move |tenant, documents| {
        let result = sink(tenant, documents);
        note_insert(&record, &result);
        result
    })
}


/// The fetch of the bus, each call noted in the round's record; an empty fetch is an answer.
pub fn recording_fetch(mut fetch: Box<FetchFn>, record: SharedRecord) -> Box<FetchFn> {
    Box::new(move |max| {
        let result = fetch(max);
        note(&record, StoreName::Nats, &result);
        result
    })
}


/// Without `.` and `..`, so a `..` cannot hide a directory.
pub fn lexically_clean(absolute: &Path) -> PathBuf {
    absolute.components().fold(PathBuf::new(), |mut built, part| {
        match part {
            Component::ParentDir => {
                built.pop();
            }
            other => built.push(other.as_os_str()),
        }
        built
    })
}


/// Every file the service opens: the settings file, the ClickHouse password and CA, the NATS CA, credentials and password, the audit file.
pub fn opened_files<'a>(settings_file: &'a Path, settings: &'a IngestSettings) -> Vec<&'a Path> {
    [settings_file, settings.clickhouse_password_file.as_path()]
        .into_iter()
        .chain(
            [
                &settings.clickhouse_ca_file,
                &settings.nats_ca_file,
                &settings.nats_credentials_file,
                &settings.nats_password_file,
                &settings.audit_file,
            ]
            .into_iter()
            .flatten()
            .map(PathBuf::as_path),
        )
        .collect()
}


pub fn protected_of(settings_file: &Path, settings: &IngestSettings) -> Result<Protected, &'static str> {
    let real = opened_files(settings_file, settings)
        .into_iter()
        .map(|file| std::path::absolute(file).map_err(|_failure| "a path of the service cannot be made absolute"))
        .collect::<Result<Vec<_>, _>>()?;
    let named = real.iter().map(|file| lexically_clean(file)).collect();
    Ok(Protected { named, real })
}


pub fn parents_of(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().filter_map(|path| path.parent().map(Path::to_path_buf)).collect()
}


/// Whether the real directory of the heartbeat is, or is below, the real directory of a protected file (a symlinked directory in either path).
pub fn below_canonical(heartbeat: &Path, directories: &[PathBuf]) -> bool {
    heartbeat
        .parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok())
        .is_some_and(|real| {
            directories
                .iter()
                .filter_map(|directory| std::fs::canonicalize(directory).ok())
                .any(|protected| real.starts_with(protected))
        })
}


/// core-config's path rules, plus never inside the directory of a file the service opens, by text and by real directory.
pub fn check_heartbeat(heartbeat: &Path, protected: &Protected) -> Result<(), &'static str> {
    let named: Vec<&Path> = protected.named.iter().map(PathBuf::as_path).collect();
    let settings = protected.named.first().map_or(Path::new(""), PathBuf::as_path);
    check_heartbeat_path(heartbeat, settings, &named)?;
    let text_directories = parents_of(&protected.named);
    let real_directories = parents_of(&protected.real);
    if text_directories.iter().any(|directory| heartbeat.starts_with(directory)) || below_canonical(heartbeat, &real_directories) {
        Err("must not be a file of the service or inside the directory of one")
    } else {
        Ok(())
    }
}


/// The check of the start and of every reload, on the files one snapshot names.
pub fn check_heartbeat_setting(settings_file: &Path, settings: &IngestSettings) -> Result<(), &'static str> {
    settings.heartbeat_file.iter().try_for_each(|heartbeat| {
        let protected = protected_of(settings_file, settings)?;
        check_heartbeat(heartbeat, &protected)
    })
}


/// Start only: removes a stale heartbeat file, refusing a hard link or an alias of a file of the service by identity.
pub fn remove_stale_at_start(settings_file: &Path, settings: &IngestSettings) -> Result<(), ServeError> {
    settings.heartbeat_file.iter().try_for_each(|heartbeat| {
        let protected = protected_of(settings_file, settings).map_err(ServeError::HeartbeatSetting)?;
        let others: Vec<&Path> = protected.real.iter().map(PathBuf::as_path).collect();
        Ok(remove_stale(heartbeat, &others)?)
    })
}
