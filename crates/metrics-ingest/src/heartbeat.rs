//! The liveness file of the service: touched from the consume loop's own cycle boundary while the essential stores answer, never from a timer thread.

use crate::consumer_settings::ConsumerFile;
use crate::types::{BeatNowFn, TouchFn};
use core_config::error::ConfigError;
use core_config::heartbeat::{check_heartbeat_path, HeartbeatState, Verdict, HEARTBEAT_PERIOD_SECONDS};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Instant, SystemTime};


pub const MILLIS_PER_SECOND: u64 = 1000;


/// The optional file settings that a heartbeat file must never be.
pub const OPTIONAL_PATHS: usize = 5;


/// The cadence of a touch while the stores answer, in milliseconds.
pub const HEARTBEAT_PERIOD_MS: u64 = HEARTBEAT_PERIOD_SECONDS * MILLIS_PER_SECOND;


/// What the loop carries between two cycles: the touch state, when it last touched and how many touches were made.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pulse {
    pub state: HeartbeatState,
    pub last_ms: Option<u64>,
    pub touches: u64,
}


/// What one cycle boundary needs: the file (none means no heartbeat), the clock and the touch.
pub struct Beating<'a> {
    pub path: Option<&'a Path>,
    pub now: &'a BeatNowFn<'a>,
    pub touch: TouchFn,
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


/// One cycle boundary: a due touch while the verdict is `Reached`; an unreached round neither touches nor spends the period.
pub fn pulse_once(pulse: Pulse, beating: &Beating, verdict: Verdict) -> Pulse {
    let (now_ms, wall) = (beating.now)();
    match beating.path {
        Some(path) if verdict == Verdict::Reached && pulse_due(pulse.last_ms, now_ms) => Pulse {
            state: (beating.touch)(path, wall, pulse.state, verdict),
            last_ms: Some(now_ms),
            touches: pulse.touches.saturating_add(1),
        },
        _ => pulse,
    }
}


/// The files the service reads or appends to, which a heartbeat file must never be.
pub fn heartbeat_others(file: &ConsumerFile) -> Vec<&Path> {
    let ingest = &file.ingest;
    let optional: [&Option<PathBuf>; OPTIONAL_PATHS] = [
        &ingest.clickhouse_ca_file,
        &ingest.nats_ca_file,
        &ingest.nats_credentials_file,
        &ingest.nats_password_file,
        &ingest.audit_file,
    ];
    let pg_files = file
        .cmdb_postgres
        .iter()
        .flat_map(|pg| [Path::new(pg.password_file.as_str()), Path::new(pg.ca_file.as_str())]);
    [ingest.clickhouse_password_file.as_path(), file.audit_file.as_path()]
        .into_iter()
        .chain(optional.into_iter().flatten().map(PathBuf::as_path))
        .chain(pg_files)
        .collect()
}


/// The `heartbeat_file` rules of core-config: absolute, bounded, and none of the service's own files.
pub fn check_heartbeat_setting(file: &ConsumerFile, settings: &Path) -> Result<(), ConfigError> {
    file.heartbeat_file.iter().try_for_each(|path| {
        check_heartbeat_path(path, settings, &heartbeat_others(file)).map_err(|reason| ConfigError::WatchedFile {
            file: "heartbeat_file".to_owned(),
            reason: reason.to_owned(),
        })
    })
}
