//! The liveness file of `ostyr-vuln`: touched after a healthy round, after an accepted asset and every `HEARTBEAT_PERIOD_SECONDS` of a pause while healthy.

use crate::service::{effective_source, setting_error, InventorySource, RoundReport, ServiceSettings, MAX_ROUND_SECONDS};
use crate::types::{NowFn, WaitFn};
use core_config::error::ConfigError;
use core_config::heartbeat::{
    beat, check_heartbeat_path, remove_stale, HeartbeatError, HeartbeatState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS,
};
use core_config::parse::read_file;
use core_pg::settings::{parse_settings, PgSettings};
use metric_alerts::fetch::load_fetch_settings;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};
use thiserror::Error;
use tokio::sync::watch::Receiver;
use tracing::{info, warn};


pub const STORE_UNREACHABLE: &str = "store_unreachable";


pub const FEEDS_OR_CLOCK: &str = "feeds_or_clock";


pub const INVENTORY_UNREADABLE: &str = "inventory_unreadable";


pub const ALL_ASSETS_FAILED: &str = "all_assets_failed";


pub const MICROS_PER_SECOND: u64 = 1_000_000;


/// The most pause steps one round can need: the longest `round_seconds` cut into heartbeat periods.
pub const MAX_PAUSE_STEPS: u64 = MAX_ROUND_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS);


/// What the last round showed; a service that has not finished a round is `NotRead`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Health {
    #[default]
    NotRead,
    Healthy,
    Unhealthy(&'static str),
}


/// The heartbeat file of the service and the state of its touches; no path means no heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub health: Health,
    pub last_touch_micros: Option<u64>,
}


/// The files the service reads or appends to, and the directories the heartbeat file must not be in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Protected {
    pub files: Vec<PathBuf>,
    pub dirs: Vec<PathBuf>,
}


#[derive(Debug, Error)]
pub enum SetupError {
    #[error("heartbeat_file {0}")]
    Refused(&'static str),
    #[error("the stale heartbeat file cannot be removed: {0}")]
    Stale(#[from] HeartbeatError),
}


/// Healthy when the round reached the store, the feeds and the inventory, and stored at least one asset when it tried any.
pub fn health_of(report: &RoundReport) -> Health {
    match report.unhealthy {
        Some(class) => Health::Unhealthy(class),
        None if report.failed_assets > 0 && report.scanned == 0 => Health::Unhealthy(ALL_ASSETS_FAILED),
        None => Health::Healthy,
    }
}


/// One line per change of health or of class, in fixed words.
pub fn adopt_health(previous: Health, next: Health) -> Health {
    match next {
        Health::Unhealthy(class) if next != previous => warn!(class, "heartbeat paused, the service is unhealthy"),
        Health::Healthy if next != previous => info!("heartbeat resumed, the service is healthy"),
        Health::Healthy | Health::Unhealthy(_) | Health::NotRead => {}
    }
    next
}


pub fn lock_heartbeat(cell: &Mutex<Heartbeat>) -> MutexGuard<'_, Heartbeat> {
    cell.lock().unwrap_or_else(PoisonError::into_inner)
}


/// One touch; a failure is logged on change, counted, and never stops the service.
pub fn touch_now(heartbeat: &mut Heartbeat, now_micros: u64) {
    if let Some(path) = &heartbeat.path {
        heartbeat.state = beat(path, SystemTime::now(), heartbeat.state);
        heartbeat.last_touch_micros = Some(now_micros);
    }
}


/// A touch after an accepted asset, at most once per heartbeat period.
pub fn touch_after_asset(cell: &Mutex<Heartbeat>, now_micros: u64) {
    let mut heartbeat = lock_heartbeat(cell);
    let period = HEARTBEAT_PERIOD_SECONDS * MICROS_PER_SECOND;
    let due = heartbeat.last_touch_micros.is_none_or(|last| now_micros.saturating_sub(last) >= period);
    if due {
        touch_now(&mut heartbeat, now_micros);
    }
}


/// Adopts the health of the finished round and touches the file when it is healthy; a round cut by a stop proved nothing and changes neither.
pub fn conclude_round(cell: &Mutex<Heartbeat>, report: &RoundReport, now_micros: u64) {
    let cut = report.stopped && report.skipped;
    let mut heartbeat = lock_heartbeat(cell);
    if !cut {
        heartbeat.health = adopt_health(heartbeat.health, health_of(report));
        if heartbeat.health == Health::Healthy {
            touch_now(&mut heartbeat, now_micros);
        }
    }
}


/// The pause after a round: `seconds`, at most `UNREACHED_RETRY_SECONDS` while not healthy.
pub fn pause_seconds(cell: &Mutex<Heartbeat>, seconds: u64) -> u64 {
    match lock_heartbeat(cell).health {
        Health::Healthy => seconds,
        Health::Unhealthy(_) | Health::NotRead => seconds.min(UNREACHED_RETRY_SECONDS),
    }
}


/// One sleep, woken early by the stop flag: true when it was.
pub async fn pause_step(wait: &WaitFn<'_>, stop: &mut Receiver<bool>, seconds: u64) -> bool {
    tokio::select! {
        () = wait(Duration::from_secs(seconds)) => false,
        _ = stop.changed() => true,
    }
}


/// Sleeps `seconds` in steps of at most one heartbeat period, touching after each step while healthy; a stop ends it.
pub async fn pause_beating(wait: &WaitFn<'_>, now: &NowFn<'_>, cell: &Mutex<Heartbeat>, stop: &mut Receiver<bool>, seconds: u64) {
    let mut remaining = seconds;
    let mut halted = false;
    for _step in 0..MAX_PAUSE_STEPS {
        if !halted && remaining > 0 {
            let step = remaining.min(HEARTBEAT_PERIOD_SECONDS);
            halted = pause_step(wait, stop, step).await;
            remaining -= step;
            let mut heartbeat = lock_heartbeat(cell);
            if !halted && heartbeat.health == Health::Healthy {
                touch_now(&mut heartbeat, now());
            }
        }
    }
}


/// The directory of a secret or audit path; a relative path or a bare root is refused, since its place depends on the working directory.
pub fn directory_of(path: &Path) -> Result<PathBuf, &'static str> {
    path.parent()
        .filter(|parent| parent.is_absolute())
        .map(Path::to_path_buf)
        .ok_or("needs absolute secret and audit paths with a parent directory")
}


/// The reader settings file and the secrets it names, from one read.
pub fn reader_secrets(file: &Path) -> Result<Vec<PathBuf>, &'static str> {
    let reader = load_fetch_settings(file).map_err(|_unusable| "cannot be checked: the reader settings file is unusable")?;
    Ok([Some(reader.password_file), reader.ca_file].into_iter().flatten().collect())
}


/// Every file the service reads or appends to and every directory a heartbeat file must stay out of, from one read of the settings snapshot.
pub fn protected_of(settings: &ServiceSettings, settings_file: &Path, pg: &PgSettings) -> Result<Protected, &'static str> {
    let source = effective_source(settings);
    let mut secrets: Vec<PathBuf> = [pg.password_file.as_str(), pg.ca_file.as_str()].into_iter().map(PathBuf::from).collect();
    let mut files: Vec<PathBuf> = [&settings.pg_settings, &settings.audit_file, &settings.kev_file, &settings.epss_file]
        .into_iter()
        .cloned()
        .chain(settings.feeds.iter().map(|feed| feed.osv_archive.clone()))
        .chain(settings.eol_file.clone())
        .collect();
    let source_dir = match &source {
        InventorySource::ClickHouse(file) => {
            secrets.extend(reader_secrets(file)?);
            files.push(file.clone());
            None
        }
        InventorySource::Dir(dir) => Some(dir.clone()),
    };
    let mut dirs = secrets
        .iter()
        .chain([&settings.audit_file])
        .map(|path| directory_of(path))
        .collect::<Result<Vec<PathBuf>, &'static str>>()?;
    dirs.push(settings.inventory_dir.clone());
    dirs.extend(source_dir);
    files.extend(secrets);
    files.push(settings_file.to_path_buf());
    Ok(Protected { files, dirs })
}


/// The path rules plus: not a file the service reads, and not inside a directory of its secrets, its audit log or its inventories.
pub fn check_against(path: &Path, settings_file: &Path, protected: &Protected) -> Result<(), &'static str> {
    let others: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
    check_heartbeat_path(path, settings_file, &others)?;
    if protected.dirs.iter().any(|dir| path.starts_with(dir)) {
        Err("must not be inside a directory of the secrets, the audit log or the inventories")
    } else {
        Ok(())
    }
}


/// The reload and start check of `heartbeat_file`, read from the settings and the pg file of this snapshot.
pub fn validate_heartbeat(settings: &ServiceSettings, settings_file: &Path) -> Result<(), ConfigError> {
    match &settings.heartbeat_file {
        None => Ok(()),
        Some(path) => {
            let pg = read_file(&settings.pg_settings)
                .and_then(|text| parse_settings(&text, "pg_settings"))
                .map_err(|_unusable| setting_error("heartbeat_file", "cannot be checked: pg_settings is unusable"))?;
            let protected = protected_of(settings, settings_file, &pg).map_err(|reason| setting_error("heartbeat_file", reason))?;
            check_against(path, settings_file, &protected).map_err(|reason| setting_error("heartbeat_file", reason))
        }
    }
}


/// The heartbeat of this start: the path checked and the stale file removed from one list; no path means no heartbeat.
pub fn prepare_heartbeat(settings: &ServiceSettings, settings_file: &Path, pg: &PgSettings) -> Result<Heartbeat, SetupError> {
    match &settings.heartbeat_file {
        None => Ok(Heartbeat::default()),
        Some(path) => {
            let protected = protected_of(settings, settings_file, pg).map_err(SetupError::Refused)?;
            check_against(path, settings_file, &protected).map_err(SetupError::Refused)?;
            let others: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
            remove_stale(path, &others)?;
            Ok(Heartbeat {
                path: Some(path.clone()),
                ..Heartbeat::default()
            })
        }
    }
}
