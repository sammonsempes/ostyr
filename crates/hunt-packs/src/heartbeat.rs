//! The liveness file of `ostyr-hunt`: touched once serving, after every completed round and every `HEARTBEAT_PERIOD_SECONDS` of the pause.

use crate::settings::MAX_TICK_SECONDS;
use crate::types::SleepFn;
use core_config::heartbeat::{beat, remove_stale, HeartbeatError, HeartbeatState, HEARTBEAT_PERIOD_SECONDS};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use tokio::sync::watch::Receiver;


/// The most pause steps one round can need: the longest `tick_seconds` cut into heartbeat periods.
pub const MAX_PAUSE_STEPS: u64 = MAX_TICK_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS);


/// The heartbeat file of the service and the state of its touches; no path means no heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
}


/// One touch of the heartbeat file, if one is configured; a failure is logged on change, counted, and never stops the service.
pub fn touch_heartbeat(heartbeat: &mut Heartbeat) {
    if let Some(path) = &heartbeat.path {
        heartbeat.state = beat(path, SystemTime::now(), heartbeat.state);
    }
}


/// Removes a stale heartbeat file at start: an old file would make a service that never connects look alive.
pub fn remove_stale_heartbeat(path: Option<&Path>, settings_file: &Path, pg_settings: &Path, audit_file: &Path) -> Result<(), HeartbeatError> {
    path.map_or(Ok(()), |file| remove_stale(file, &[settings_file, pg_settings, audit_file]))
}


/// Sleeps `seconds` in steps of at most one heartbeat period, touching after each step; a stop or a dropped sender ends it, the answer is whether the sender dropped.
pub async fn pause_beating(sleep: &mut SleepFn<'_>, stop: &mut Receiver<bool>, seconds: u64, heartbeat: &mut Heartbeat) -> bool {
    let mut remaining = seconds;
    let mut closed = false;
    let mut halted = false;
    for _step in 0..MAX_PAUSE_STEPS {
        if !halted && remaining > 0 {
            let step = remaining.min(HEARTBEAT_PERIOD_SECONDS);
            closed = pause_step(sleep, stop, step).await;
            remaining -= step;
            halted = closed || *stop.borrow();
            if !halted {
                touch_heartbeat(heartbeat);
            }
        }
    }
    closed
}


/// One sleep, woken early by `stop`; a dropped sender counts as a stop.
pub async fn pause_step(sleep: &mut SleepFn<'_>, stop: &mut Receiver<bool>, seconds: u64) -> bool {
    tokio::select! {
        () = sleep(seconds) => false,
        changed = stop.changed() => changed.is_err(),
    }
}
