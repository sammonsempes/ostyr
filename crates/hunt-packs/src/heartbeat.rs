//! The liveness file of `ostyr-hunt`: touched once serving, after every round that reached its stores and every `HEARTBEAT_PERIOD_SECONDS` of the pause while the verdict is `Reached`.

use crate::run::{HuntOutcome, RunError};
use crate::settings::MAX_TICK_SECONDS;
use crate::types::SleepFn;
use core_config::heartbeat::{
    beat_if_reached, next_verdict, next_wait, record_call, record_result, remove_stale, round_start, round_verdict, HeartbeatError, HeartbeatState,
    RoundRecord, StoreName, VerdictState, HEARTBEAT_PERIOD_SECONDS,
};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::sync::watch::Receiver;


/// The most pause steps one round can need: the longest `tick_seconds` cut into heartbeat periods.
pub const MAX_PAUSE_STEPS: u64 = MAX_TICK_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS);


/// The heartbeat file of the service and the state of its touches; no path means no heartbeat.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub verdict: VerdictState,
}


/// One touch of the heartbeat file, if one is configured and the last round reached its stores; a failure is logged on change, counted, and never stops the service.
pub fn touch_heartbeat(heartbeat: &mut Heartbeat) {
    if let Some(path) = &heartbeat.path {
        heartbeat.state = beat_if_reached(path, SystemTime::now(), heartbeat.state, heartbeat.verdict.verdict);
    }
}


/// Clears the round record: a round that makes no store call keeps the previous verdict.
pub fn begin_round(record: &Mutex<RoundRecord>) {
    *record.lock().unwrap_or_else(PoisonError::into_inner) = round_start();
}


/// Notes the result of one PostgreSQL statement or publish transaction, whatever the answer.
pub fn note_pg<Value, Failure>(record: &Mutex<RoundRecord>, result: &Result<Value, Failure>) {
    record_result(&mut record.lock().unwrap_or_else(PoisonError::into_inner), StoreName::Pg, result);
}


/// Whether a pack run reached ClickHouse: `None` when nothing was sent, `Some(true)` when the server answered (a pack it refused or a reply of the wrong shape included), `Some(false)` when it did not.
pub fn clickhouse_answer(result: &Result<HuntOutcome, RunError>) -> Option<bool> {
    match result {
        Ok(_) => Some(true),
        Err(
            RunError::UnsupportedSource
            | RunError::Tenant(_)
            | RunError::NoByteLimit
            | RunError::PackSettings
            | RunError::Window
            | RunError::PackOutlivesDeadline { .. },
        ) => None,
        Err(RunError::Answered(_) | RunError::PackRefused(_) | RunError::Malformed | RunError::BadRows | RunError::Stats(_)) => Some(true),
        Err(RunError::Failed(_) | RunError::ReaderProfileChanged(_) | RunError::Body(_)) => Some(false),
    }
}


/// Notes one pack run in the round record when it sent a request.
pub fn note_clickhouse(record: &Mutex<RoundRecord>, result: &Result<HuntOutcome, RunError>) {
    if let Some(answered) = clickhouse_answer(result) {
        record_call(
            &mut record.lock().unwrap_or_else(PoisonError::into_inner),
            StoreName::ClickHouse,
            answered,
        );
    }
}


/// Adopts the verdict of the finished round (logged once per change) and touches the file when it is `Reached`.
pub fn conclude_round(heartbeat: &mut Heartbeat, record: &Mutex<RoundRecord>) {
    let finished = *record.lock().unwrap_or_else(PoisonError::into_inner);
    heartbeat.verdict = next_verdict(heartbeat.verdict, round_verdict(&finished, heartbeat.verdict.verdict));
    touch_heartbeat(heartbeat);
}


/// The pause after a round: `seconds`, at most `UNREACHED_RETRY_SECONDS` after an unreached round.
pub fn pause_seconds(heartbeat: &Heartbeat, seconds: u64) -> u64 {
    next_wait(heartbeat.verdict.verdict, Duration::from_secs(seconds)).as_secs()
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
