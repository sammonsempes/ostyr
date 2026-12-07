//! The liveness file: touched after a healthy round and during the pause while healthy, never before the first healthy round.

use crate::serve::PassReport;
use crate::settings::ServiceSettings;
use crate::types::WaitFn;
use core_config::error::ConfigError;
use core_config::heartbeat::{beat, check_heartbeat_path, remove_stale, HeartbeatState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS};
use core_config::parse::read_file;
use core_pg::settings::parse_settings;
use metric_alerts::fetch::load_fetch_settings;
use metric_alerts::service::setting_error;
use std::path::{absolute, Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};


/// Why the last round was or was not healthy; the first state is `NotReadYet`, which is unhealthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HealthClass {
    #[default]
    NotReadYet,
    Healthy,
    RoundNotRun,
    StoreFailed,
    StateNotSaved,
}


/// The class of the last round and the touch failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Health {
    pub class: HealthClass,
    pub touch: HeartbeatState,
}


/// The files the heartbeat must never be, and the directories it must never be inside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guards {
    pub files: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
}


pub const MODULE_NAME: &str = "pg_settings";


pub const NOT_READ: &str = "must be readable to be checked against the secret files it names";


pub const INSIDE: &str = "must not be inside a directory the service writes or keeps its secrets in";


pub const NOT_ABSOLUTE: &str = "cannot be made absolute";


pub fn class_label(class: HealthClass) -> &'static str {
    match class {
        HealthClass::NotReadYet => "not_read_yet",
        HealthClass::Healthy => "healthy",
        HealthClass::RoundNotRun => "round_not_run",
        HealthClass::StoreFailed => "store_failed",
        HealthClass::StateNotSaved => "state_not_saved",
    }
}


/// A round is healthy when it ran, no period failed on a store, and the state file was saved.
pub fn classify(report: &PassReport) -> HealthClass {
    if report.unavailable > 0 {
        HealthClass::RoundNotRun
    } else if report.unhealthy > 0 {
        HealthClass::StoreFailed
    } else if report.state_failed > 0 {
        HealthClass::StateNotSaved
    } else {
        HealthClass::Healthy
    }
}


pub fn is_healthy(health: Health) -> bool {
    health.class == HealthClass::Healthy
}


/// Adopts a class; a change is logged once with a fixed label.
pub fn adopt_class(health: Health, class: HealthClass) -> Health {
    if class != health.class {
        let label = class_label(class);
        if class == HealthClass::Healthy {
            info!(label, "round health changed");
        } else {
            warn!(label, "round health changed");
        }
    }
    Health { class, ..health }
}


/// One touch, only while healthy and only when a heartbeat file is set.
pub fn touch_if_healthy(health: Health, path: Option<&Path>, now: SystemTime) -> Health {
    match path {
        Some(file) if is_healthy(health) => Health {
            touch: beat(file, now, health.touch),
            ..health
        },
        _ => health,
    }
}


/// An unhealthy round is retried within `UNREACHED_RETRY_SECONDS`.
pub fn wait_for(health: Health, interval: Duration) -> Duration {
    if is_healthy(health) {
        interval
    } else {
        interval.min(Duration::from_secs(UNREACHED_RETRY_SECONDS))
    }
}


/// A pause cut in steps of at most `HEARTBEAT_PERIOD_SECONDS`.
pub fn steps(duration: Duration) -> Vec<Duration> {
    let seconds = duration.as_secs();
    (0..seconds.div_ceil(HEARTBEAT_PERIOD_SECONDS))
        .map(|index| Duration::from_secs(HEARTBEAT_PERIOD_SECONDS.min(seconds - index * HEARTBEAT_PERIOD_SECONDS)))
        .collect()
}


/// Waits step by step, calling `step_done` after each, until the duration is spent or the stop flag is set.
pub fn pause_beating(duration: Duration, stop: &AtomicBool, wait: &WaitFn<'_>, step_done: &dyn Fn()) {
    steps(duration).iter().take_while(|_| !stop.load(Ordering::SeqCst)).for_each(|step| {
        wait(*step, stop);
        step_done();
    });
}


/// The path without `.` and with each `..` applied, so a spelling cannot hide a directory.
pub fn lexical(path: &Path) -> PathBuf {
    path.components().fold(PathBuf::new(), |mut kept, part| {
        match part {
            Component::ParentDir => {
                kept.pop();
            }
            Component::CurDir => {}
            other => kept.push(other.as_os_str()),
        }
        kept
    })
}


pub fn absolute_of(path: &Path) -> Result<PathBuf, &'static str> {
    absolute(path).map(|full| lexical(&full)).map_err(|_| NOT_ABSOLUTE)
}


pub fn parent_of(path: &Path) -> PathBuf {
    path.parent().map_or_else(|| path.to_path_buf(), Path::to_path_buf)
}


/// Every file the crate reads or appends to (secrets and CAs named inside its pg and fetch files included) and every directory it writes.
pub fn guards_of(settings: &ServiceSettings) -> Result<Guards, &'static str> {
    let fetch = load_fetch_settings(&settings.fetch_settings).map_err(|_| NOT_READ)?;
    let pg_text = read_file(&settings.pg_settings).map_err(|_| NOT_READ)?;
    let pg = parse_settings(&pg_text, MODULE_NAME).map_err(|_| NOT_READ)?;
    let raw: Vec<PathBuf> = [
        Some(fetch.password_file),
        fetch.ca_file,
        Some(PathBuf::from(pg.password_file)),
        Some(PathBuf::from(pg.ca_file)),
    ]
    .into_iter()
    .flatten()
    .collect();
    let output = absolute_of(&settings.output_dir)?;
    let state = absolute_of(&settings.state_file)?;
    let named = [
        &settings.fetch_settings,
        &settings.reports_file,
        &settings.audit_file,
        &settings.pg_settings,
    ];
    let absolute: Vec<PathBuf> = raw.iter().chain(named).map(|path| absolute_of(path)).collect::<Result<_, _>>()?;
    let directories = absolute
        .iter()
        .take(raw.len())
        .map(|path| parent_of(path))
        .chain([output.clone(), parent_of(&state)])
        .collect();
    Ok(Guards {
        files: absolute.into_iter().chain([output, state]).collect(),
        directories,
    })
}


/// The heartbeat path rules of S1 against one settings read: refused when equal to a file or inside a directory of the guards.
pub fn check_against(path: &Path, settings_file: &Path, guards: &Guards) -> Result<(), &'static str> {
    let settings_full = absolute_of(settings_file)?;
    let others: Vec<&Path> = guards.files.iter().map(PathBuf::as_path).collect();
    check_heartbeat_path(path, &settings_full, &others)?;
    if guards.directories.iter().any(|directory| path.starts_with(directory)) {
        Err(INSIDE)
    } else {
        Ok(())
    }
}


/// Runs at start and at every reload (the file is start-only, so a reload that would clash is refused).
pub fn check_heartbeat(settings: &ServiceSettings, settings_file: &Path) -> Result<(), ConfigError> {
    match &settings.heartbeat_file {
        None => Ok(()),
        Some(path) => guards_of(settings)
            .and_then(|guards| check_against(path, settings_file, &guards))
            .map_err(|reason| setting_error("heartbeat_file", reason)),
    }
}


/// At start, after the settings read: removes a stale leaf at the heartbeat path, refusing one that is the same file as any guarded file.
pub fn prepare_heartbeat(settings: &ServiceSettings, settings_file: &Path) -> Result<Option<PathBuf>, Box<dyn std::error::Error>> {
    match &settings.heartbeat_file {
        None => Ok(None),
        Some(path) => {
            let guards = guards_of(settings)?;
            check_against(path, settings_file, &guards)?;
            let settings_full = absolute_of(settings_file)?;
            let others: Vec<&Path> = guards.files.iter().map(PathBuf::as_path).chain([settings_full.as_path()]).collect();
            remove_stale(path, &others)?;
            Ok(Some(path.clone()))
        }
    }
}
