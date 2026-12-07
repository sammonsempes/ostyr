//! The liveness file of `ostyr-k8s-inventory`: touched only after a round that returned `Ok`, and every `HEARTBEAT_PERIOD_SECONDS` of the pause while that round is the last one.

use crate::cmdb_sync::SyncReport;
use crate::round::{fault_class, RoundFault};
use crate::service::{setting_error, LiveSettings, MAX_INTERVAL_SECONDS};
use crate::types::{InterruptWait, WaitFn};
use core_config::error::ConfigError;
use core_config::heartbeat::{
    beat, check_heartbeat_path, remove_stale, HeartbeatError, HeartbeatState, HEARTBEAT_PERIOD_SECONDS, UNREACHED_RETRY_SECONDS,
};
use std::io;
use std::path::{absolute, Component, Path, PathBuf};
use std::time::{Duration, SystemTime};
use tracing::{info, warn};


/// The most pause steps one pause can need: the longest interval cut into heartbeat periods.
pub const MAX_PAUSE_STEPS: u64 = MAX_INTERVAL_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS);


/// The class of the health before the first round ended.
pub const NOT_READ_YET: &str = "not_read_yet";


/// Whether the last round worked end to end; `Unhealthy` carries the fixed class of the fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Healthy,
    Unhealthy(&'static str),
}


/// The heartbeat file of the service, the state of its touches and the health of the last round; no path means no heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub health: Health,
}


/// `Healthy` exactly when the round returned `Ok`; any fault is `Unhealthy` with its class.
pub fn health_of(result: &Result<SyncReport, RoundFault>) -> Health {
    match result {
        Ok(_) => Health::Healthy,
        Err(fault) => Health::Unhealthy(fault_class(fault)),
    }
}


/// Adopts a health; a change of health or of class is logged once, in fixed words.
pub fn adopt_health(heartbeat: &mut Heartbeat, health: Health) {
    if heartbeat.health != health {
        match health {
            Health::Healthy => info!("k8s heartbeat healthy, touching resumed"),
            Health::Unhealthy(class) => warn!(class, "k8s heartbeat unhealthy, touching paused"),
        }
    }
    heartbeat.health = health;
}


/// One touch, only when a path is set and the last round was healthy; a failure is logged on change, counted, and never stops the service.
pub fn touch_heartbeat(heartbeat: &mut Heartbeat) {
    if let (Some(path), Health::Healthy) = (&heartbeat.path, heartbeat.health) {
        heartbeat.state = beat(path, SystemTime::now(), heartbeat.state);
    }
}


/// Adopts the health of the finished round and touches the file when it is healthy.
pub fn conclude_round(heartbeat: &mut Heartbeat, result: &Result<SyncReport, RoundFault>) {
    adopt_health(heartbeat, health_of(result));
    touch_heartbeat(heartbeat);
}


/// The pause after a round: the interval, at most `UNREACHED_RETRY_SECONDS` after an unhealthy round.
pub fn pause_seconds(health: Health, interval_seconds: u64) -> u64 {
    match health {
        Health::Healthy => interval_seconds,
        Health::Unhealthy(_) => interval_seconds.min(UNREACHED_RETRY_SECONDS),
    }
}


/// Sleeps `seconds` in steps of at most one heartbeat period, touching after each step; an interrupt ends it and the answer is whether one came.
pub async fn pause_beating(wait: WaitFn, interrupt: &mut InterruptWait, seconds: u64, heartbeat: &mut Heartbeat) -> io::Result<bool> {
    let mut remaining = seconds;
    let mut stopped = false;
    for _step in 0..MAX_PAUSE_STEPS {
        if !stopped && remaining > 0 {
            let step = remaining.min(HEARTBEAT_PERIOD_SECONDS);
            stopped = tokio::select! {
                biased;
                waited = &mut *interrupt => waited.map(|()| true),
                () = wait(Duration::from_secs(step)) => Ok(false),
            }?;
            remaining -= step;
            if !stopped {
                touch_heartbeat(heartbeat);
            }
        }
    }
    Ok(stopped)
}


pub fn resolved_credential(name: &str, path: &Path) -> Result<PathBuf, ConfigError> {
    if path.components().any(|part| part == Component::ParentDir) {
        Err(setting_error("heartbeat_file", &format!("{name} must not contain \"..\"")))
    } else {
        resolved(path)
    }
}


pub fn resolved(path: &Path) -> Result<PathBuf, ConfigError> {
    absolute(path).map_err(|source| setting_error("heartbeat_file", &format!("cannot resolve a configured path: {}", source.kind())))
}


/// The files and the credential directories the heartbeat must not be: the service file, the fetch file, `pg_settings`, `audit_file`, `ca_file`, `token_file`, and anything in the directory of the last two.
pub fn check_heartbeat_files(path: &Path, live: &LiveSettings, service_file: &Path, fetch_file: &Path) -> Result<(), ConfigError> {
    let pg_settings = resolved(&live.service.pg_settings)?;
    let audit_file = resolved(&live.service.audit_file)?;
    let ca_file = resolved_credential("ca_file", &live.fetch.ca_file)?;
    let token_file = resolved_credential("token_file", &live.fetch.token_file)?;
    let named = [("ca_file", &ca_file), ("token_file", &token_file)];
    check_heartbeat_path(path, service_file, &[fetch_file, &pg_settings, &audit_file]).map_err(|reason| setting_error("heartbeat_file", reason))?;
    named.iter().try_for_each(|(name, file)| {
        let inside = file.parent().is_some_and(|directory| path.starts_with(directory));
        if path == file.as_path() {
            Err(setting_error("heartbeat_file", &format!("must differ from {name}")))
        } else if inside {
            Err(setting_error("heartbeat_file", &format!("must not be in the directory of {name}")))
        } else {
            Ok(())
        }
    })
}


/// The path rules of `heartbeat_file`; no path is fine.
pub fn validate_heartbeat(live: &LiveSettings, service_file: &Path, fetch_file: &Path) -> Result<(), ConfigError> {
    live.service
        .heartbeat_file
        .as_ref()
        .map_or(Ok(()), |path| check_heartbeat_files(path, live, service_file, fetch_file))
}


/// Removes a stale heartbeat file at start: an old file would make a service that never reads its source look alive.
pub fn remove_stale_heartbeat(live: &LiveSettings, service_file: &Path, fetch_file: &Path) -> Result<(), HeartbeatError> {
    live.service.heartbeat_file.as_ref().map_or(Ok(()), |path| {
        remove_stale(
            path,
            &[
                service_file,
                fetch_file,
                &live.service.pg_settings,
                &live.service.audit_file,
                &live.fetch.ca_file,
                &live.fetch.token_file,
            ],
        )
    })
}
