//! The liveness file of `ostyr-status-page`: touched after a round whose reads and publish all succeeded, and every heartbeat period of the pause while healthy.

use crate::app::AppFile;
use crate::error::StatusPageError;
use core_config::heartbeat::{beat, check_heartbeat_path, remove_stale, HeartbeatState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS};
use core_pg::settings::load_settings;
use metric_alerts::fetch::load_fetch_settings;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};
use tokio::time::sleep;


/// The class of the state before the first healthy round.
pub const NOT_READ_YET: &str = "not_read_yet";


pub const CLASS_INCIDENT_READ: &str = "incident_read";


pub const CLASS_STATES_READ: &str = "states_read";


pub const CLASS_RENDER: &str = "render";


/// What one round did: whether the incident read, the state read (true without a check feed) and the publish succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoundHealth {
    pub fetched: bool,
    pub states: bool,
    pub published: bool,
}


/// The heartbeat file, the state of its touches and the class that keeps it unhealthy; `None` is healthy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub class: Option<&'static str>,
}


/// A heartbeat that is unhealthy (`not_read_yet`) until its first healthy round; no path means no file.
pub fn new_heartbeat(path: Option<PathBuf>) -> Heartbeat {
    Heartbeat {
        path,
        state: HeartbeatState::default(),
        class: Some(NOT_READ_YET),
    }
}


/// The first failing part of a round, as a fixed label; `None` when the round is healthy.
pub fn round_class(health: RoundHealth) -> Option<&'static str> {
    if !health.fetched {
        Some(CLASS_INCIDENT_READ)
    } else if !health.states {
        Some(CLASS_STATES_READ)
    } else if !health.published {
        Some(CLASS_RENDER)
    } else {
        None
    }
}


/// Adopts the class of a round; a change of health or of class is logged once, by its fixed label.
pub fn adopt_round(heartbeat: &mut Heartbeat, class: Option<&'static str>) {
    if heartbeat.class != class {
        match class {
            Some(label) => tracing::warn!(label, "heartbeat paused"),
            None => tracing::info!("heartbeat resumed"),
        }
    }
    heartbeat.class = class;
}


/// One touch when a path is set and the class is healthy; a failure is logged once per change by core-config and never stops the service.
pub fn touch_if_healthy(heartbeat: &mut Heartbeat) {
    if let (Some(path), None) = (heartbeat.path.as_deref(), heartbeat.class) {
        heartbeat.state = beat(path, SystemTime::now(), heartbeat.state);
    }
}


/// The pause after a round: the interval, at most `UNREACHED_RETRY_SECONDS` while unhealthy.
pub fn pause_seconds(heartbeat: &Heartbeat, interval_seconds: u64) -> u64 {
    match heartbeat.class {
        None => interval_seconds,
        Some(_) => interval_seconds.min(UNREACHED_RETRY_SECONDS),
    }
}


/// The lengths of the sleeps of a pause: whole heartbeat periods and the rest.
pub fn pause_steps(seconds: u64) -> impl Iterator<Item = u64> {
    (0..seconds.div_ceil(HEARTBEAT_PERIOD_SECONDS)).map(move |index| (seconds - index * HEARTBEAT_PERIOD_SECONDS).min(HEARTBEAT_PERIOD_SECONDS))
}


/// Sleeps the pause in steps of at most one heartbeat period, touching after each step while healthy.
pub async fn pause_beating(heartbeat: &mut Heartbeat, interval_seconds: u64) {
    for step in pause_steps(pause_seconds(heartbeat, interval_seconds)) {
        sleep(Duration::from_secs(step)).await;
        touch_if_healthy(heartbeat);
    }
}


/// The files the crate reads or appends to, and the directories of its secrets, CAs and audit log, from one read of the settings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Protected {
    pub files: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
}


/// An absolute path without `..` components, by text only; an empty path cannot be made absolute and stays as it is (it matches no absolute heartbeat path).
pub fn lexical(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_refused| path.to_path_buf());
    absolute.components().fold(PathBuf::new(), |mut built, part| {
        match part {
            Component::ParentDir => {
                built.pop();
            }
            other => built.push(other),
        }
        built
    })
}


/// The secret and CA files named inside the pg and fetch files; both are read once, a file that cannot be read refuses the heartbeat.
pub fn secrets_of(file: &AppFile) -> Result<Vec<PathBuf>, StatusPageError> {
    let pg = file
        .pg_file
        .as_deref()
        .map(load_settings)
        .transpose()
        .map_err(|_refused| StatusPageError::Heartbeat("the pg file cannot be read to list its secret files"))?;
    let fetch = file
        .checks_fetch
        .as_deref()
        .map(load_fetch_settings)
        .transpose()
        .map_err(|_refused| StatusPageError::Heartbeat("the fetch file cannot be read to list its secret files"))?;
    let from_pg = pg
        .into_iter()
        .flat_map(|settings| [PathBuf::from(settings.password_file), PathBuf::from(settings.ca_file)]);
    let from_fetch = fetch
        .into_iter()
        .flat_map(|settings| [Some(settings.password_file), settings.ca_file])
        .flatten();
    Ok(from_pg.chain(from_fetch).collect())
}


/// Every file of the server file and of the pg and fetch files it names, read once.
pub fn protected_of(file: &AppFile) -> Result<Protected, StatusPageError> {
    let secrets = secrets_of(file)?;
    let named = [
        Some(&file.page_file),
        Some(&file.settings_file),
        Some(&file.audit_file),
        file.pg_file.as_ref(),
        file.checks_fetch.as_ref(),
        file.server_file.as_ref(),
    ];
    let files = named.into_iter().flatten().chain(secrets.iter()).map(|path| lexical(path)).collect();
    let directories = secrets
        .iter()
        .chain(std::iter::once(&file.audit_file))
        .map(|path| lexical(path))
        .map(|full| full.parent().unwrap_or(&full).to_path_buf())
        .collect();
    Ok(Protected { files, directories })
}


/// The path rules of `heartbeat_file`: absolute, no `..`, none of the protected files, and not equal to or below the directory of a secret, CA or the audit log.
pub fn check_heartbeat_file(path: &Path, settings_file: &Path, protected: &Protected) -> Result<(), StatusPageError> {
    let others: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
    let settings = lexical(settings_file);
    check_heartbeat_path(path, &settings, &others).map_err(StatusPageError::Heartbeat)?;
    if protected.directories.iter().any(|directory| path.starts_with(directory)) {
        Err(StatusPageError::Heartbeat(
            "must not be inside the directory of a secret, CA or audit file",
        ))?;
    }
    Ok(())
}


/// Checks the heartbeat path, then removes a stale file there before serving; `None` without a `heartbeat_file`.
pub fn prepare_heartbeat(file: &AppFile) -> Result<Option<PathBuf>, StatusPageError> {
    file.heartbeat_file
        .as_deref()
        .map(|path| {
            let protected = protected_of(file)?;
            check_heartbeat_file(path, &file.settings_file, &protected)?;
            let others: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
            remove_stale(path, &others)?;
            Ok(path.to_path_buf())
        })
        .transpose()
}
