//! The optional heartbeat file: touched at the end of a round that wrote every tenant's snapshot, never anywhere else.

use crate::round::Summary;
use crate::settings::{round_seconds, AdExportSettings};
use core_config::heartbeat::{beat, check_heartbeat_path, remove_stale, HeartbeatError, HeartbeatState};
use core_config::sops::parse_reference;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;
use tracing::{info, warn};


/// The margin the health threshold adds to the interval and the longest round, in seconds.
pub const HEARTBEAT_MARGIN_SECONDS: u64 = 300;


/// `ostyr-healthcheck file-age` refuses a larger maximum age (`healthcheck` `AGE_MAX_SECONDS`); a test pins the equality.
pub const AGE_MAX_SECONDS: u64 = 86_400;


/// What the last round said and what the heartbeat file did: nothing is healthy before a round has run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Pulse {
    pub state: HeartbeatState,
    pub healthy: bool,
}


/// What a verdict change is called in the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Unchanged,
    Recovered,
    Degraded,
}


/// The files of the service the heartbeat must never be, and the directories it must never be inside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    pub service: PathBuf,
    pub files: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
}


/// Why the start refused the heartbeat.
#[derive(Debug, thiserror::Error)]
pub enum PrepareError {
    #[error("settings.heartbeat_file {0}")]
    Setting(&'static str),
    #[error("the stale heartbeat file cannot be removed: {0}")]
    Stale(#[source] HeartbeatError),
}


/// Nothing is healthy until a round has written every tenant.
pub fn start_pulse() -> Pulse {
    Pulse {
        state: HeartbeatState::default(),
        healthy: false,
    }
}


/// Every tenant written, none failed, none skipped by a stop.
pub fn round_healthy(summary: Summary, tenants: usize) -> bool {
    summary.written == tenants && summary.failed == 0 && summary.skipped == 0
}


/// The interval, the longest round and the margin: the age past which the file is stale.
pub fn health_threshold_seconds(interval_seconds: u64, tenants: usize, deadline_seconds: u64) -> u64 {
    interval_seconds
        .saturating_add(round_seconds(tenants, deadline_seconds))
        .saturating_add(HEARTBEAT_MARGIN_SECONDS)
}


/// The threshold fits `ostyr-healthcheck file-age`.
pub fn threshold_fits(settings: &AdExportSettings) -> bool {
    health_threshold_seconds(settings.interval_seconds, settings.tenants.len(), settings.deadline_seconds) <= AGE_MAX_SECONDS
}


pub fn change_of(was: bool, now: bool) -> Change {
    match (was, now) {
        (false, true) => Change::Recovered,
        (true, false) => Change::Degraded,
        (true, true) | (false, false) => Change::Unchanged,
    }
}


pub fn log_change(change: Change, summary: Summary) {
    let failing = summary.failed + summary.skipped;
    match change {
        Change::Recovered => info!(failing, "every tenant snapshot written, heartbeat resumed"),
        Change::Degraded => warn!(failing, "a tenant snapshot was not written, heartbeat paused"),
        Change::Unchanged => {}
    }
}


/// The end of a round: one touch when it was healthy and a path is set, one log line when the verdict changed.
pub fn conclude_round(pulse: Pulse, settings: &AdExportSettings, summary: Summary, now: SystemTime) -> Pulse {
    let healthy = round_healthy(summary, settings.tenants.len());
    let state = match (&settings.heartbeat_file, healthy) {
        (Some(path), true) => beat(Path::new(path), now, pulse.state),
        (Some(_) | None, _) => pulse.state,
    };
    log_change(change_of(pulse.healthy, healthy), summary);
    Pulse { state, healthy }
}


/// Lexically absolute and without `.` or `..`, so a relative path or a `..` cannot hide a directory.
pub fn absolute_clean(path: &Path) -> Result<PathBuf, &'static str> {
    let absolute = std::path::absolute(path).map_err(|_failure| "a path of the service cannot be made absolute")?;
    Ok(absolute.components().fold(PathBuf::new(), |mut built, part| {
        match part {
            Component::ParentDir => {
                built.pop();
            }
            other => built.push(other.as_os_str()),
        }
        built
    }))
}


pub fn parents_of(paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().filter_map(|path| path.parent().map(Path::to_path_buf)).collect()
}


/// The settings file, the audit file, the age key, every snapshot file, every CA file and every SOPS file are protected by name and identity; their directories and `secrets_dir` by place.
pub fn protected_of(settings: &AdExportSettings, settings_file: &Path) -> Result<Protected, &'static str> {
    let service = absolute_clean(settings_file)?;
    let secrets_dir = absolute_clean(Path::new(&settings.secrets_dir))?;
    let tenant_paths = settings
        .tenants
        .iter()
        .flat_map(|tenant| [tenant.snapshot_file.as_str(), tenant.ca_file.as_str()].map(PathBuf::from));
    let sops_paths = settings
        .tenants
        .iter()
        .filter_map(|tenant| parse_reference(&tenant.bind_password).ok())
        .map(|reference| secrets_dir.join(reference.file));
    let named: Vec<PathBuf> = [settings.audit_file.as_str(), settings.age_key_file.as_str()]
        .map(PathBuf::from)
        .into_iter()
        .chain(tenant_paths)
        .chain(sops_paths)
        .collect();
    let files = std::iter::once(service.clone())
        .chain(named.iter().map(|path| absolute_clean(path)).collect::<Result<Vec<_>, _>>()?)
        .collect::<Vec<PathBuf>>();
    let directories = parents_of(&files).into_iter().chain(std::iter::once(secrets_dir)).collect();
    Ok(Protected { service, files, directories })
}


/// Whether the real directory of the heartbeat is, or is below, the real directory of a protected place (a symlinked directory in either path).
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


/// The path rules of `heartbeat_file`: core-config's, then never a file of the service, never below a directory that holds one, by text and by real place.
pub fn check_heartbeat(heartbeat: &Path, protected: &Protected) -> Result<(), &'static str> {
    let named: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
    let lexical = absolute_clean(heartbeat)?;
    check_heartbeat_path(&lexical, &protected.service, &named).map_err(|_refusal| REFUSED_PLACE)?;
    if protected.directories.iter().any(|directory| lexical.starts_with(directory)) || below_canonical(&lexical, &protected.directories) {
        Err(REFUSED_PLACE)
    } else {
        Ok(())
    }
}


pub const REFUSED_PLACE: &str =
    "must not be a file of the service or inside the directory of the settings, audit, age key, snapshot, CA or SOPS files or of secrets_dir";


/// The check of the start and of every reload, on the one settings snapshot.
pub fn check_snapshot(settings: &AdExportSettings, settings_file: &Path) -> Result<(), &'static str> {
    settings.heartbeat_file.iter().try_for_each(|heartbeat| {
        let protected = protected_of(settings, settings_file)?;
        check_heartbeat(Path::new(heartbeat), &protected)
    })
}


/// Start only, before the first round: the checks again, then removal of a stale file, so a file left by a dead run never reads as fresh.
pub fn prepare_heartbeat(settings: &AdExportSettings, settings_file: &Path) -> Result<(), PrepareError> {
    settings.heartbeat_file.iter().try_for_each(|heartbeat| {
        let protected = protected_of(settings, settings_file).map_err(PrepareError::Setting)?;
        check_heartbeat(Path::new(heartbeat), &protected).map_err(PrepareError::Setting)?;
        let others: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
        remove_stale(Path::new(heartbeat), &others).map_err(PrepareError::Stale)
    })
}
