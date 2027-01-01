use crate::error::{ForwardError, ListenError, ServeError};
use crate::forward_model::ForwardReport;
use crate::listen_model::ServicePaths;
use crate::serve_model::{Health, HeartbeatTrack, MILLIS_PER_SECOND};
use crate::types::Millis;
use agent_channel::spool::{suffixed, SENDING_SUFFIX};
use core_config::heartbeat::{beat, check_heartbeat_path, io_error, remove_stale, HeartbeatError, HEARTBEAT_PERIOD_SECONDS};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tracing::{info, warn};


/// The touch cadence on the loop clock.
pub const HEARTBEAT_PERIOD_MS: Millis = HEARTBEAT_PERIOD_SECONDS * MILLIS_PER_SECOND;


pub fn absolute_path(path: &Path) -> Result<PathBuf, HeartbeatError> {
    std::path::absolute(path).map_err(io_error)
}


/// The fixed word for a health class, the only text a health change logs.
pub fn health_class(health: Health) -> &'static str {
    match health {
        Health::Healthy => "healthy",
        Health::AgentSpoolFull => "agent_spool_full",
        Health::ForwardFailed => "forward_failed",
        Health::ReceiveFailed => "receive_failed",
    }
}


/// Healthy exactly when the pass succeeded, the agent spool took every batch and no receive error was counted since the previous tick; skipped records never count.
pub fn classify(outcome: &Result<ForwardReport, ForwardError>, receive_errors: u64, previous_receive_errors: u64) -> Health {
    match outcome {
        Err(_) => Health::ForwardFailed,
        Ok(report) if report.refused_full > 0 => Health::AgentSpoolFull,
        Ok(_) if receive_errors > previous_receive_errors => Health::ReceiveFailed,
        Ok(_) => Health::Healthy,
    }
}


pub fn heartbeat_due(last_touch: Option<Millis>, now: Millis) -> bool {
    last_touch.is_none_or(|at| now.saturating_sub(at) >= HEARTBEAT_PERIOD_MS)
}


/// One line per change of health, fixed words and the class only.
pub fn log_health_change(previous: Health, current: Health) {
    let class = health_class(current);
    if previous != current {
        if current == Health::Healthy {
            info!(class, "site collector healthy again: heartbeat resumed");
        } else {
            warn!(class, "site collector unhealthy: heartbeat paused");
        }
    }
}


/// Touches the file on a healthy tick, at most once per period of the loop clock; an unhealthy tick touches nothing.
pub fn heartbeat_tick(track: &mut HeartbeatTrack, path: &Path, health: Health, clock: (Millis, SystemTime)) {
    let (now, wall) = clock;
    log_health_change(track.health, health);
    track.health = health;
    if health == Health::Healthy && heartbeat_due(track.last_touch, now) {
        track.state = beat(path, wall, track.state);
        track.last_touch = Some(now);
    }
}


/// The path rules over absolute forms, no place inside the spool directories, then the stale file removed.
pub fn prepare_one(settings_file: &Path, paths: &ServicePaths, heartbeat: &Path, agent_spool: &Path) -> Result<PathBuf, ServeError> {
    let beat_path = absolute_path(heartbeat)?;
    let settings = absolute_path(settings_file)?;
    let audit = absolute_path(&paths.audit_file)?;
    let agent = absolute_path(agent_spool)?;
    let spool_dir = absolute_path(&paths.spool_dir)?;
    let sending = suffixed(&agent, SENDING_SUFFIX);
    check_heartbeat_path(&beat_path, &settings, &[&audit, &agent, &sending]).map_err(ListenError::BadHeartbeat)?;
    let inside_agent_dir = agent.parent().is_some_and(|dir| beat_path.starts_with(dir));
    if beat_path.starts_with(&spool_dir) || inside_agent_dir {
        Err(ListenError::BadHeartbeat("must not be inside the spool or agent spool directory"))?;
    }
    remove_stale(&beat_path, &[&settings, &audit, &agent, &sending])?;
    Ok(beat_path)
}


/// The start checks of a `heartbeat_file`; no setting means no heartbeat, and a heartbeat needs the agent spool.
pub fn prepare_heartbeat(settings_file: &Path, paths: &ServicePaths) -> Result<Option<PathBuf>, ServeError> {
    match (&paths.heartbeat_file, &paths.agent_spool_file) {
        (Some(heartbeat), Some(agent_spool)) => prepare_one(settings_file, paths, heartbeat, agent_spool).map(Some),
        (Some(_), None) => Err(ListenError::HeartbeatWithoutAgentSpool.into()),
        (None, _) => Ok(None),
    }
}
