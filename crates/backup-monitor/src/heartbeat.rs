//! The liveness file of `ostyr-backup-monitor`: touched after a healthy turn and every `HEARTBEAT_PERIOD_SECONDS` of a pause or a job while healthy (Unix only).

use crate::borg::BorgError;
use crate::check::{CheckError, RoundOutcome};
use crate::restic::ResticError;
use crate::service::{setting_error, RoundError, ServiceSettings, COMMAND_DEADLINE_SECONDS, MAX_INTERVAL_SECONDS, MAX_ROUND_SECONDS};
use core_config::error::ConfigError;
use core_config::heartbeat::{beat, check_heartbeat_path, remove_stale, HeartbeatState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS};
use core_pg::settings::PgSettings;
use std::error::Error;
use std::path::{absolute, Component, Path, PathBuf};
use std::time::SystemTime;
use tracing::{info, warn};


/// The most pause steps one wait can need: the longest interval cut into heartbeat periods.
pub const MAX_PAUSE_STEPS: u64 = MAX_INTERVAL_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS) + 1;


/// The most heartbeat ticks one job may earn: its round bound plus one command deadline, cut into heartbeat periods.
pub const MAX_JOB_TICKS: u64 = (MAX_ROUND_SECONDS + COMMAND_DEADLINE_SECONDS).div_ceil(HEARTBEAT_PERIOD_SECONDS);


/// Why a turn is healthy or not, as fixed labels: never an error text, a repository name or a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    NotReadYet,
    Healthy,
    RoundRefused,
    Spawn,
    Report,
    AllRepositoriesFailed,
    StoreFailed,
}


/// The two schedules, each with its own health.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Turn {
    Check,
    Restore,
}


/// The heartbeat file of the service and what its touches rest on: no path means no file, the class of each turn, the touch state and the touch count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub check: Class,
    pub restore: Class,
    pub touches: u64,
}


/// The paths the heartbeat file must never be or lie below: files the service reads or appends to, and directories of secrets, state and the database files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    pub files: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
}


pub fn new_heartbeat(path: Option<PathBuf>) -> Heartbeat {
    Heartbeat {
        path,
        state: HeartbeatState::default(),
        check: Class::NotReadYet,
        restore: Class::NotReadYet,
        touches: 0,
    }
}


pub fn class_label(class: Class) -> &'static str {
    match class {
        Class::NotReadYet => "not_read_yet",
        Class::Healthy => "healthy",
        Class::RoundRefused => "round_refused",
        Class::Spawn => "spawn",
        Class::Report => "report",
        Class::AllRepositoriesFailed => "all_repositories_failed",
        Class::StoreFailed => "store_failed",
    }
}


pub fn turn_label(turn: Turn) -> &'static str {
    match turn {
        Turn::Check => "check",
        Turn::Restore => "restore",
    }
}


/// Whether both turns last ended healthy.
pub fn is_healthy(heartbeat: &Heartbeat) -> bool {
    heartbeat.check == Class::Healthy && heartbeat.restore == Class::Healthy
}


/// Adopts the class of a turn; one fixed line per change, none when the class is the same as before.
pub fn note_class(heartbeat: &mut Heartbeat, turn: Turn, class: Class) {
    let slot = match turn {
        Turn::Check => &mut heartbeat.check,
        Turn::Restore => &mut heartbeat.restore,
    };
    if *slot != class {
        let (turn_name, class_name) = (turn_label(turn), class_label(class));
        if class == Class::Healthy {
            info!(turn_name, class_name, "backup monitor turn healthy");
        } else {
            warn!(turn_name, class_name, "backup monitor turn unhealthy");
        }
        *slot = class;
    }
}


/// One touch of the file, only while both turns are healthy; a failure is logged on change by core-config and never stops the service.
pub fn touch_heartbeat(heartbeat: &mut Heartbeat) {
    if let Some(path) = heartbeat.path.as_deref().filter(|_| is_healthy(heartbeat)) {
        heartbeat.state = beat(path, SystemTime::now(), heartbeat.state);
        heartbeat.touches += 1;
    }
}


/// The class a failed repository names on its own: a command that could not start, a report or state failure.
pub fn named_failure(failure: &CheckError) -> Option<Class> {
    match failure {
        CheckError::Restic(ResticError::Spawn) | CheckError::Borg(BorgError::Spawn) => Some(Class::Spawn),
        CheckError::Report(_) | CheckError::NoStateDirectory => Some(Class::Report),
        CheckError::Restic(_) | CheckError::Borg(_) => None,
    }
}


/// The class of a check turn: a refused round, a named failure, or every repository failed; a missing or dead repository alone is a finding.
pub fn check_class(result: &Result<RoundOutcome, RoundError>) -> Class {
    match result {
        Err(_) => Class::RoundRefused,
        Ok(round) => {
            let failures: Vec<&CheckError> = round.repositories.iter().filter_map(|(_, one)| one.as_ref().err()).collect();
            match failures.iter().find_map(|failure| named_failure(failure)) {
                Some(class) => class,
                None if !failures.is_empty() && failures.len() == round.repositories.len() => Class::AllRepositoriesFailed,
                None => Class::Healthy,
            }
        }
    }
}


/// The class of a restore turn: only a refused round or a failed store counts.
pub fn restore_class(refused: bool, stored: bool) -> Class {
    if refused {
        Class::RoundRefused
    } else if stored {
        Class::Healthy
    } else {
        Class::StoreFailed
    }
}


/// The next due second of a turn: the planned one when healthy, else at most `UNREACHED_RETRY_SECONDS` after `now`.
pub fn next_due_for(class: Class, planned: u64, now: u64) -> u64 {
    if class == Class::Healthy {
        planned
    } else {
        planned.min(now.saturating_add(UNREACHED_RETRY_SECONDS))
    }
}


/// A file named in the database file made absolute against the working directory, never normalised: a `..` stays and is refused later.
pub fn absolute_path(text: &str) -> PathBuf {
    absolute(text).unwrap_or_else(|failure| {
        let kind = failure.kind();
        warn!(?kind, "a database file path could not be made absolute");
        PathBuf::from(text)
    })
}


/// Whether a path holds a `..` component, which hides the directory it really lies in.
pub fn has_parent_component(path: &Path) -> bool {
    path.components().any(|component| component == Component::ParentDir)
}


/// The files and directories the heartbeat file must avoid, built from one read of the settings and, at start, of the database file.
pub fn protected_paths(settings: &ServiceSettings, pg: Option<&PgSettings>) -> Protected {
    let pg_files: Vec<PathBuf> = pg
        .into_iter()
        .flat_map(|found| [absolute_path(&found.password_file), absolute_path(&found.ca_file)])
        .collect();
    Protected {
        files: [&settings.declarations_file, &settings.pg_settings, &settings.audit_file]
            .into_iter()
            .cloned()
            .chain(pg_files.iter().cloned())
            .collect(),
        directories: [&settings.state_dir, &settings.secrets_dir]
            .into_iter()
            .cloned()
            .chain(pg_files.iter().filter_map(|file| file.parent().map(Path::to_path_buf)))
            .collect(),
    }
}


/// The path rules of `heartbeat_file`: those of `check_heartbeat_path`, and not inside a protected directory.
pub fn check_heartbeat_file(path: &Path, settings_file: &Path, protected: &Protected) -> Result<(), &'static str> {
    let others: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
    check_heartbeat_path(path, settings_file, &others)?;
    if protected
        .files
        .iter()
        .chain(&protected.directories)
        .any(|entry| has_parent_component(entry))
    {
        Err("a protected path must not hold a .. component")
    } else if protected.directories.iter().any(|directory| path.starts_with(directory)) {
        Err("must not be in a secrets, state or database file directory")
    } else {
        Ok(())
    }
}


/// The refusal as a settings error; no file means nothing to check.
pub fn validate_heartbeat(settings: &ServiceSettings, settings_file: &Path, pg: Option<&PgSettings>) -> Result<(), ConfigError> {
    settings.heartbeat_file.as_deref().map_or(Ok(()), |path| {
        check_heartbeat_file(path, settings_file, &protected_paths(settings, pg)).map_err(|reason| setting_error("heartbeat_file", reason))
    })
}


/// At start: checks the path against the full list, removes a stale file before serving, and builds the unhealthy heartbeat.
pub fn prepare_heartbeat(settings: &ServiceSettings, settings_file: &Path, pg: &PgSettings) -> Result<Heartbeat, Box<dyn Error>> {
    validate_heartbeat(settings, settings_file, Some(pg))?;
    let protected = protected_paths(settings, Some(pg));
    let others: Vec<&Path> = std::iter::once(settings_file)
        .chain(protected.files.iter().map(PathBuf::as_path))
        .collect();
    settings.heartbeat_file.as_deref().map_or(Ok(()), |path| remove_stale(path, &others))?;
    Ok(new_heartbeat(settings.heartbeat_file.clone()))
}
