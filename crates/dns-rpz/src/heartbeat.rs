//! The liveness file of `ostyr-dns-rpz`: touched after a published round and every heartbeat period of the wait while the last round was healthy.

use crate::error::ServiceError;
use crate::limits::CLICKHOUSE_PREFIX;
use crate::model::{Heartbeat, Protected, RoundOutcome, ServiceSettings};
use crate::policy::Policy;
use crate::types::WaitFn;
use core_config::heartbeat::{beat, check_heartbeat_path, remove_stale, HEARTBEAT_PERIOD_SECONDS};
use core_config::load::load_file;
use intel_feeds::config::FeedsFile;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};


/// Healthy exactly when Unbound was read to serve the new serial: every other outcome leaves the file to age.
pub fn health_of(outcome: RoundOutcome) -> bool {
    outcome == RoundOutcome::Published
}


/// The directory of a secret or audit path; a relative path or a bare root is refused, since its place depends on the working directory.
pub fn directory_of(path: &Path) -> Result<PathBuf, &'static str> {
    path.parent()
        .filter(|parent| parent.is_absolute())
        .map(Path::to_path_buf)
        .ok_or("needs absolute secret and audit paths with a parent directory")
}


/// The password and CA files the feeds file names, from one read.
pub fn feeds_secrets(feeds_file: &Path) -> Result<Vec<PathBuf>, &'static str> {
    let feeds = load_file::<FeedsFile>(feeds_file).map_err(|_unusable| "cannot be checked: the feeds file is unusable")?;
    Ok(feeds
        .clickhouse
        .into_iter()
        .flat_map(|config| [Some(config.password_file), config.ca_file])
        .flatten()
        .collect())
}


/// The blocklist files and pin files the policy names, from one read; an unusable policy is logged and names none, since the service stops at start on it.
pub fn blocklist_paths(policy_file: &Path) -> Vec<PathBuf> {
    match load_file::<Policy>(policy_file) {
        Ok(policy) => policy
            .blocklists
            .into_iter()
            .flat_map(|list| [Some(list.path), list.sha256_file])
            .flatten()
            .map(PathBuf::from)
            .collect(),
        Err(error) => {
            warn!(%error, "policy unreadable, no blocklist path added to the heartbeat checks");
            Vec::new()
        }
    }
}


/// Every file the service reads or writes and every directory the heartbeat file must stay out of, from one read of the settings.
pub fn protected_of(settings: &ServiceSettings, settings_file: &Path) -> Result<Protected, &'static str> {
    let (source, secrets) = match settings.ioc_source.strip_prefix(CLICKHOUSE_PREFIX) {
        Some(feeds) => (PathBuf::from(feeds), feeds_secrets(Path::new(feeds))?),
        None => (PathBuf::from(&settings.ioc_source), Vec::new()),
    };
    let audit = PathBuf::from(&settings.audit_file);
    let dirs = secrets
        .iter()
        .chain([&audit])
        .map(|path| directory_of(path))
        .collect::<Result<Vec<PathBuf>, &'static str>>()?;
    let mut files: Vec<PathBuf> = [
        settings_file,
        Path::new(&settings.policy_file),
        &audit,
        Path::new(&settings.counter_file),
        Path::new(&settings.zone_file),
        &source,
    ]
    .into_iter()
    .map(Path::to_path_buf)
    .collect();
    files.extend(
        settings
            .split
            .iter()
            .flat_map(|split| [PathBuf::from(&split.source_file), PathBuf::from(&split.zone_file)]),
    );
    files.extend(secrets);
    files.extend(blocklist_paths(Path::new(&settings.policy_file)));
    Ok(Protected { files, dirs })
}


/// The real directory of a path joined to its own file name: the leaf is not followed; no real directory, no answer.
pub fn real_place(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?;
    path.parent()
        .and_then(|parent| std::fs::canonicalize(parent).ok())
        .map(|real| real.join(name))
}


pub fn canonical_below(path: &Path, directories: &[PathBuf]) -> bool {
    real_place(path).is_some_and(|real| {
        directories
            .iter()
            .filter_map(|directory| std::fs::canonicalize(directory).ok())
            .any(|protected| real.starts_with(protected))
    })
}


pub fn canonical_equals(path: &Path, files: &[PathBuf]) -> bool {
    real_place(path).is_some_and(|real| {
        files
            .iter()
            .filter_map(|file| std::fs::canonicalize(file).ok())
            .any(|protected| real == protected)
    })
}


/// The path rules plus: not a file the service uses, and not inside a directory of its secrets or audit log, as text or as real path.
pub fn check_against(path: &Path, settings_file: &Path, protected: &Protected) -> Result<(), &'static str> {
    let others: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
    check_heartbeat_path(path, settings_file, &others)?;
    if protected.dirs.iter().any(|directory| path.starts_with(directory)) {
        Err("must not be inside a directory of the secrets or the audit log")
    } else if canonical_below(path, &protected.dirs) {
        Err("must not resolve inside a directory of the secrets or the audit log")
    } else if canonical_equals(path, &protected.files) {
        Err("must not resolve to a file the service uses")
    } else {
        Ok(())
    }
}


pub fn refused(reason: &str) -> ServiceError {
    ServiceError::Invalid(format!("heartbeat_file {reason}"))
}


/// The heartbeat of this start: the path checked and the stale file removed from one list; no path means no heartbeat.
pub fn prepare_heartbeat(settings: &ServiceSettings, settings_file: &Path) -> Result<Heartbeat, ServiceError> {
    match &settings.heartbeat_file {
        None => Ok(Heartbeat::default()),
        Some(text) => {
            let path = Path::new(text);
            let protected = protected_of(settings, settings_file).map_err(refused)?;
            check_against(path, settings_file, &protected).map_err(refused)?;
            let others: Vec<&Path> = protected.files.iter().map(PathBuf::as_path).collect();
            remove_stale(path, &others)?;
            Ok(Heartbeat {
                path: Some(path.to_path_buf()),
                ..Heartbeat::default()
            })
        }
    }
}


/// One touch, only while the last round was healthy; a failure never stops the service.
pub fn touch(heartbeat: &mut Heartbeat) {
    if let Some(path) = &heartbeat.path {
        if heartbeat.healthy {
            heartbeat.state = beat(path, SystemTime::now(), heartbeat.state);
        }
    }
}


/// Adopts the round's verdict (one line per change), then touches when it is healthy.
pub fn conclude_round(heartbeat: &mut Heartbeat, outcome: RoundOutcome) {
    let healthy = health_of(outcome);
    match (heartbeat.healthy, healthy) {
        (true, false) => warn!(?outcome, "heartbeat paused, the round is unhealthy"),
        (false, true) => info!("heartbeat resumed, the round is healthy"),
        (true, true) | (false, false) => {}
    }
    heartbeat.healthy = healthy;
    touch(heartbeat);
}


/// Waits `seconds` in steps of at most one heartbeat period, touching after each step while healthy; `true` when a step reported a stop.
pub fn wait_beating(wait: &WaitFn, heartbeat: &mut Heartbeat, seconds: u64) -> bool {
    (0..seconds.div_ceil(HEARTBEAT_PERIOD_SECONDS))
        .try_fold(seconds, |remaining, _step| {
            let step = remaining.min(HEARTBEAT_PERIOD_SECONDS);
            if wait(Duration::from_secs(step)) {
                ControlFlow::Break(())
            } else {
                touch(heartbeat);
                ControlFlow::Continue(remaining.saturating_sub(step))
            }
        })
        .is_break()
}
