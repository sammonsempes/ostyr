//! The liveness file of `ostyr-virt-inventory`: touched after every round that returned `Ok` and every `HEARTBEAT_PERIOD_SECONDS` of the pause while that stays true.

use crate::error::RoundError;
use crate::model::{Live, RoundReport};
use crate::service::{round_reason, ServiceSettings, MAX_INTERVAL_SECONDS};
use crate::settings::FetchSettings;
use crate::types::{InterruptWait, WaitFn};
use core_config::heartbeat::{
    beat, check_heartbeat_path, remove_stale, HeartbeatError, HeartbeatState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS,
};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};


/// The class of the health before any round has run.
pub const NOT_READ_YET: &str = "not_read_yet";


/// The cadence of the touches during a pause.
pub const HEARTBEAT_PERIOD: Duration = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);


/// The most pause steps one interval can need.
pub const MAX_WAIT_STEPS: u64 = MAX_INTERVAL_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS);


/// What the last round says: `Healthy` only when it returned `Ok`; the class of a failure is the fixed `round_reason`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    Healthy,
    Unhealthy(String),
}


/// The heartbeat file of the service, the state of its touches and the health the last round left; no path means no file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub health: Health,
}


/// The heartbeat before the first round: unhealthy, so nothing is touched until a round returns `Ok`.
pub fn initial_heartbeat(path: Option<PathBuf>) -> Heartbeat {
    Heartbeat {
        path,
        state: HeartbeatState::default(),
        health: Health::Unhealthy(NOT_READ_YET.to_owned()),
    }
}


/// Each round's own result decides; nothing is kept from the round before.
pub fn health_of(result: &Result<RoundReport, RoundError>) -> Health {
    match result {
        Ok(_) => Health::Healthy,
        Err(error) => Health::Unhealthy(round_reason(error)),
    }
}


/// One fixed line per change of health or of failure class.
pub fn log_health(previous: &Health, next: &Health) {
    if previous != next {
        match next {
            Health::Healthy => info!("virt-inventory healthy, heartbeat resumed"),
            Health::Unhealthy(class) => warn!(class = class.as_str(), "virt-inventory unhealthy, heartbeat paused"),
        }
    }
}


/// One touch when a path is configured and the health is `Healthy`; a failure is logged on change and never stops the service.
pub fn touch_heartbeat(heartbeat: &mut Heartbeat) {
    if let (Some(path), Health::Healthy) = (&heartbeat.path, &heartbeat.health) {
        heartbeat.state = beat(path, SystemTime::now(), heartbeat.state);
    }
}


/// Adopts the health of the finished round, logs a change once, then touches when healthy.
pub fn conclude_round(heartbeat: &mut Heartbeat, result: &Result<RoundReport, RoundError>) {
    let next = health_of(result);
    log_health(&heartbeat.health, &next);
    heartbeat.health = next;
    touch_heartbeat(heartbeat);
}


/// The pause after a round: the interval, at most `UNREACHED_RETRY_SECONDS` after an unhealthy one.
pub fn next_pause(health: &Health, interval: Duration) -> Duration {
    match health {
        Health::Healthy => interval,
        Health::Unhealthy(_) => interval.min(Duration::from_secs(UNREACHED_RETRY_SECONDS)),
    }
}


/// Waits `interval` in steps of at most one heartbeat period (one step with no file), touching after each step; the answer is whether the interrupt ended it.
pub async fn pause_beating(wait: WaitFn, interval: Duration, interrupted: &mut InterruptWait, heartbeat: &mut Heartbeat) -> io::Result<bool> {
    let period = if heartbeat.path.is_some() { HEARTBEAT_PERIOD } else { interval };
    let mut elapsed = Duration::ZERO;
    let mut stopped = false;
    for _step in 0..MAX_WAIT_STEPS {
        if !stopped && elapsed < interval {
            let step = (interval - elapsed).min(period);
            let waited = tokio::select! {
                biased;
                waited = &mut *interrupted => Some(waited),
                () = wait(step) => None,
            };
            stopped = waited.transpose()?.is_some();
            elapsed += step;
            if !stopped {
                touch_heartbeat(heartbeat);
            }
        }
    }
    Ok(stopped)
}


/// A secret path made absolute; one holding a `..` component is refused, since its directory could not be compared.
pub fn guarded_path(secret: &Path) -> Result<PathBuf, &'static str> {
    let absolute = std::path::absolute(secret).map_err(|_| "token_file or ca_file cannot be made absolute")?;
    if absolute.components().any(|part| part == Component::ParentDir) {
        Err("token_file and ca_file must not contain a .. component when a heartbeat_file is set")
    } else {
        Ok(absolute)
    }
}


/// Whether the heartbeat is the secret itself or at or below its directory: a projected token is a symlink next to its `..data` links.
pub fn touches_secret(path: &Path, secret: &Path) -> bool {
    path == secret || secret.parent().is_some_and(|dir| path.starts_with(dir))
}


/// The path rules: the core rules against the service file, the fetch file, `pg_settings` and `audit_file`, then neither at nor below the directory of the token or the CA.
pub fn check_path(path: &Path, settings_file: &Path, service: &ServiceSettings, fetch: &FetchSettings) -> Result<(), &'static str> {
    check_heartbeat_path(path, settings_file, &[&service.fetch_settings, &service.pg_settings, &service.audit_file])?;
    let token = guarded_path(&fetch.token_file)?;
    let ca = guarded_path(&fetch.ca_file)?;
    if touches_secret(path, &token) || touches_secret(path, &ca) {
        Err("must not be the token_file or ca_file nor at or below their directory")
    } else {
        Ok(())
    }
}


/// Removes a stale heartbeat file at start; a file that is any file the service reads or appends to is refused and kept.
pub fn remove_stale_heartbeat(live: &Live, settings_file: &Path) -> Result<(), HeartbeatError> {
    let service = &live.service;
    service.heartbeat_file.as_deref().map_or(Ok(()), |path| {
        remove_stale(
            path,
            &[
                settings_file,
                &service.fetch_settings,
                &service.pg_settings,
                &service.audit_file,
                &live.fetch.ca_file,
                &live.fetch.token_file,
            ],
        )
    })
}
