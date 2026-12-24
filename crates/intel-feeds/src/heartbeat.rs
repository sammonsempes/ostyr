//! The liveness file of `ostyr-intel`: touched only while the last feed round succeeded and the retro thread is neither failed, stuck nor ended.

use crate::config::FeedsFile;
use crate::limits::MAX_INTERVAL_SECONDS;
use crate::retro_thread::{log_retro_change, retro_allows, RetroHealth};
use crate::round::{RoundReport, STORED_UNREADABLE};
use crate::types::{RetroProbeFn, StopWaitFn};
use core_config::heartbeat::{beat, check_heartbeat_path, HeartbeatState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};


/// The most slices a pause can need: the longest interval cut into heartbeat periods, plus the first.
pub const MAX_PAUSE_STEPS: u64 = MAX_INTERVAL_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS) + 1;


/// What the last round said about the service: one class per cause, fixed words only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    NotReadYet,
    Healthy,
    StoredUnreadable,
    LoadFailed,
    FeedFailed,
}


/// The heartbeat file of the service, the state of its touches, the health of the last round and of the retro thread; no path means no heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub touch: HeartbeatState,
    pub health: Health,
    pub retro: RetroHealth,
}


/// The files and directories a heartbeat path must stay out of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guarded {
    pub settings: PathBuf,
    pub files: Vec<PathBuf>,
    pub directories: Vec<PathBuf>,
}


/// A heartbeat that has seen no round yet: unhealthy until the first healthy one.
pub fn heartbeat_for(path: Option<PathBuf>) -> Heartbeat {
    Heartbeat {
        path,
        touch: HeartbeatState::default(),
        health: Health::NotReadYet,
        retro: RetroHealth::Absent,
    }
}


pub fn health_label(health: Health) -> &'static str {
    match health {
        Health::NotReadYet => "not_read_yet",
        Health::Healthy => "healthy",
        Health::StoredUnreadable => "stored_unreadable",
        Health::LoadFailed => "load_failed",
        Health::FeedFailed => "feed_failed",
    }
}


/// Unhealthy when the stored read failed, the load failed (no `clickhouse` section included) or any declared feed failed.
pub fn health_of(report: &RoundReport) -> Health {
    match (&report.load_error, report.failed_feeds.is_empty()) {
        (Some(text), _) if text.starts_with(STORED_UNREADABLE) => Health::StoredUnreadable,
        (Some(_), _) => Health::LoadFailed,
        (None, false) => Health::FeedFailed,
        (None, true) => Health::Healthy,
    }
}


/// One line per change of health, in fixed words.
pub fn log_change(before: Health, after: Health) {
    let (from, to) = (health_label(before), health_label(after));
    if before != after && after == Health::Healthy {
        info!(from, to, "intel health changed");
    } else if before != after {
        warn!(from, to, "intel health changed");
    }
}


/// Adopts the retro health read now and logs its change, whatever the feed health and with or without a path.
pub fn adopt_retro(heartbeat: &mut Heartbeat, next: RetroHealth) {
    log_retro_change(heartbeat.retro, next);
    heartbeat.retro = next;
}


/// One touch of the heartbeat file while the health is `Healthy` and the retro allows it; a failure is logged on change, counted, and never stops the service.
pub fn touch_if_healthy(heartbeat: &mut Heartbeat) {
    if let (Some(path), Health::Healthy, true) = (&heartbeat.path, heartbeat.health, retro_allows(heartbeat.retro)) {
        heartbeat.touch = beat(path, SystemTime::now(), heartbeat.touch);
    }
}


/// Adopts the health of a finished round and touches the file when it is healthy.
pub fn conclude_round(heartbeat: &mut Heartbeat, report: &RoundReport) {
    let next = health_of(report);
    log_change(heartbeat.health, next);
    heartbeat.health = next;
    touch_if_healthy(heartbeat);
}


/// The pause after a round: `left`, at most `UNREACHED_RETRY_SECONDS` after an unhealthy one.
pub fn pause_of(health: Health, left: Duration) -> Duration {
    match health {
        Health::Healthy => left,
        Health::NotReadYet | Health::StoredUnreadable | Health::LoadFailed | Health::FeedFailed => {
            left.min(Duration::from_secs(UNREACHED_RETRY_SECONDS))
        }
    }
}


/// One slice of the pause, the retro health read again after it: `None` once it is spent.
pub fn pause_step(
    wait: &StopWaitFn,
    retro: &RetroProbeFn,
    remaining: Option<Duration>,
    heartbeat: &mut Heartbeat,
) -> ControlFlow<(), Option<Duration>> {
    match remaining {
        Some(rest) => {
            let step = rest.min(Duration::from_secs(HEARTBEAT_PERIOD_SECONDS));
            if wait(step) {
                ControlFlow::Break(())
            } else {
                adopt_retro(heartbeat, retro());
                touch_if_healthy(heartbeat);
                let left = rest.saturating_sub(step);
                ControlFlow::Continue(Some(left).filter(|duration| !duration.is_zero()))
            }
        }
        None => ControlFlow::Continue(None),
    }
}


/// Waits `total` in slices of at most one heartbeat period, touching after each one while healthy; the answer is whether a stop came (a zero pause still asks once).
pub fn pause_beating(wait: &StopWaitFn, retro: &RetroProbeFn, total: Duration, heartbeat: &mut Heartbeat) -> bool {
    (0..MAX_PAUSE_STEPS)
        .try_fold(Some(total), |remaining, _| pause_step(wait, retro, remaining, heartbeat))
        .is_break()
}


/// The files and directories of the service a heartbeat must stay out of: the settings, the audit log, the feeds file, every absolute feed path, and every secret, CA and PostgreSQL settings file; the directories are the feeds file's and those of the audit log and of every secret.
pub fn guarded_of(settings_file: &Path, audit_file: &Path, feeds_file: &Path, config: &FeedsFile) -> Guarded {
    let taxii = config.feeds.iter().filter_map(|feed| feed.taxii.as_ref());
    let clickhouse = config.clickhouse.iter().chain(config.retro.iter().map(|retro| &retro.reader));
    let secrets: Vec<PathBuf> = clickhouse
        .flat_map(|section| [Some(&section.password_file), section.ca_file.as_ref()])
        .chain(taxii.flat_map(|section| [Some(&section.password_file), section.ca_file.as_ref()]))
        .chain(config.retro.iter().map(|retro| Some(&retro.pg_settings)))
        .flatten()
        .cloned()
        .collect();
    let feed_paths = config.feeds.iter().map(|feed| &feed.path).filter(|path| path.is_absolute()).cloned();
    let files: Vec<PathBuf> = [audit_file.to_path_buf(), feeds_file.to_path_buf()]
        .into_iter()
        .chain(feed_paths)
        .chain(secrets.iter().cloned())
        .collect();
    let directories: Vec<PathBuf> = std::iter::once(feeds_file)
        .chain(std::iter::once(audit_file))
        .chain(secrets.iter().map(PathBuf::as_path))
        .filter_map(Path::parent)
        .map(Path::to_path_buf)
        .collect();
    Guarded {
        settings: settings_file.to_path_buf(),
        files,
        directories,
    }
}


/// The path rules of `heartbeat_file`: the shared ones, and not equal to or below the directory of a secret, the audit log or the feeds file.
pub fn check_heartbeat(path: &Path, guarded: &Guarded) -> Result<(), &'static str> {
    let others: Vec<&Path> = guarded.files.iter().map(PathBuf::as_path).collect();
    check_heartbeat_path(path, &guarded.settings, &others)?;
    if guarded.directories.iter().any(|directory| path.starts_with(directory)) {
        Err("must not be inside the directory of the feeds file, the audit log or a secret")
    } else {
        Ok(())
    }
}
