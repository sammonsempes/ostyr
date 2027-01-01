//! The thread of `ostyr-intel` that runs the retro match on its schedule: its wiring, its pulse, its health and its stop (Unix only).

use crate::config::FeedsFile;
use crate::limits::{MAX_INTERVAL_SECONDS, MAX_ROUNDS, MAX_TIMEOUT_MS, RETRO_STORE_SECONDS};
use crate::retro::run_retro;
use crate::retro_schedule::{run_schedule, Hooks, RoundOutcome, ScheduleState, WAIT_SLICE_SECONDS};
use crate::retro_state::{read_end, start_of, write_end, RESUMED};
use crate::retro_store::{new_runtime, production_store, store_alerts, RetroStore};
use crate::types::{RuntimeFn, SharedClockFn, SharedUptimeFn, SharedWaitFn};
use core_config::reload::{current_config, ReloadEngine};
use core_config::thread::spawn_job_named;
use core_config::types::JobSpawnFn;
use core_pg::settings::PgSettings;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tracing::{error, info, warn};


pub const THREAD_NAME: &str = "intel-retro";


/// A pass lasts at most `WAIT_SLICE_SECONDS`, so this many outlast the feed loop at its longest interval.
pub const MAX_RETRO_PASSES: u64 = MAX_ROUNDS * MAX_INTERVAL_SECONDS / WAIT_SLICE_SECONDS;


pub const STALL_MARGIN_SECONDS: u64 = 60;


/// The longest a pass can last: the ClickHouse deadline at its maximum, the PostgreSQL deadline and a margin.
pub const RETRO_STALL_SECONDS: u64 = Duration::from_millis(MAX_TIMEOUT_MS).as_secs() + RETRO_STORE_SECONDS + STALL_MARGIN_SECONDS;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetroHealth {
    Absent,
    NoRoundYet,
    Good,
    Failed,
    Stuck,
    Ended,
}


/// What the thread leaves for the feed loop: the uptime at its last pass and the health its last round gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pulse {
    pub stamped: Duration,
    pub last: RetroHealth,
}


/// The injected edges of the thread: the clock of the rounds, the uptime (the pulse and the deadline of a run), the interruptible wait, the runtime builder of the PostgreSQL step and the spawn.
#[derive(Clone)]
pub struct RetroEdges {
    pub clock: SharedClockFn,
    pub uptime: SharedUptimeFn,
    pub park: SharedWaitFn,
    pub runtime: RuntimeFn,
    pub spawn: JobSpawnFn,
}


/// What the thread runs on; `stopped` is the flag the feed loop records its stop in.
pub struct RetroInputs {
    pub engine: Arc<ReloadEngine<FeedsFile>>,
    pub pg: PgSettings,
    pub state_file: PathBuf,
    pub tenant: String,
    pub stopped: Arc<Mutex<bool>>,
    pub edges: RetroEdges,
}


pub struct RetroThread {
    pub handle: JoinHandle<()>,
    pub pulse: Arc<Mutex<Pulse>>,
}


pub fn production_retro_edges() -> RetroEdges {
    let origin = Instant::now();
    RetroEdges {
        clock: Arc::new(OffsetDateTime::now_utc),
        uptime: Arc::new(move || origin.elapsed()),
        park: Arc::new(thread::park_timeout),
        runtime: new_runtime,
        spawn: spawn_job_named,
    }
}


pub fn retro_label(health: RetroHealth) -> &'static str {
    match health {
        RetroHealth::Absent => "absent",
        RetroHealth::NoRoundYet => "no_round_yet",
        RetroHealth::Good => "good",
        RetroHealth::Failed => "retro_failed",
        RetroHealth::Stuck => "retro_stuck",
        RetroHealth::Ended => "retro_ended",
    }
}


/// Whether the heartbeat may be touched: a service without `retro`, or whose first round is still due, is not held back.
pub fn retro_allows(health: RetroHealth) -> bool {
    match health {
        RetroHealth::Absent | RetroHealth::NoRoundYet | RetroHealth::Good => true,
        RetroHealth::Failed | RetroHealth::Stuck | RetroHealth::Ended => false,
    }
}


/// One line per change of the retro health, in fixed words.
pub fn log_retro_change(before: RetroHealth, after: RetroHealth) {
    let (from, to) = (retro_label(before), retro_label(after));
    if before != after && retro_allows(after) {
        info!(from, to, "intel retro health changed");
    } else if before != after {
        warn!(from, to, "intel retro health changed");
    }
}


/// The health at `now`: an ended thread first, then a pass older than `RETRO_STALL_SECONDS`, then the last round.
pub fn retro_health(retro: Option<&RetroThread>, now: Duration) -> RetroHealth {
    match retro {
        None => RetroHealth::Absent,
        Some(running) => {
            let pulse = *running.pulse.lock().unwrap_or_else(PoisonError::into_inner);
            if running.handle.is_finished() {
                RetroHealth::Ended
            } else if now.saturating_sub(pulse.stamped) > Duration::from_secs(RETRO_STALL_SECONDS) {
                RetroHealth::Stuck
            } else {
                pulse.last
            }
        }
    }
}


pub fn stamp(pulse: &Mutex<Pulse>, now: Duration) {
    pulse.lock().unwrap_or_else(PoisonError::into_inner).stamped = now;
}


/// Records the outcome only: the round has already logged its cause.
pub fn record_outcome(pulse: &Mutex<Pulse>, outcome: &RoundOutcome) {
    let last = match outcome {
        RoundOutcome::Done { .. } => RetroHealth::Good,
        RoundOutcome::Failed(_) => RetroHealth::Failed,
    };
    pulse.lock().unwrap_or_else(PoisonError::into_inner).last = last;
}


/// The end of the last good window, read from the state file; every other start than `resumed` is warned by `start_of`.
pub fn first_state(inputs: &RetroInputs) -> ScheduleState {
    let (previous_end, how) = start_of(read_end(&inputs.state_file, &inputs.tenant, (inputs.edges.clock)()));
    if how == RESUMED {
        info!("{RESUMED}");
    }
    ScheduleState {
        tenant: Some(inputs.tenant.clone()),
        previous_end,
        ..ScheduleState::default()
    }
}


/// The body of the thread: the schedule over the production run, store and state file, until `stopped` is set.
pub fn run_inputs(inputs: &RetroInputs, initial: ScheduleState, pulse: &Mutex<Pulse>) {
    let store = RetroStore {
        runtime: inputs.edges.runtime,
        ..production_store(inputs.pg.clone())
    };
    let hooks = Hooks {
        snapshot: &|| Some(current_config(&inputs.engine)),
        clock: &*inputs.edges.clock,
        wait: &*inputs.edges.park,
        stop: &|| {
            stamp(pulse, (inputs.edges.uptime)());
            *inputs.stopped.lock().unwrap_or_else(PoisonError::into_inner)
        },
        run: &|settings, ignored, start, end, previous| {
            let started = (inputs.edges.uptime)();
            run_retro(settings, ignored, start, end, previous, &|| {
                (inputs.edges.uptime)().saturating_sub(started)
            })
        },
        insert: &|scope, alerts| store_alerts(&store, scope, alerts),
        save: &|tenant, end| write_end(&inputs.state_file, tenant, end),
    };
    run_schedule(&hooks, initial, MAX_RETRO_PASSES, &mut |outcome| record_outcome(pulse, outcome));
}


pub fn start_retro(inputs: RetroInputs) -> io::Result<RetroThread> {
    let initial = first_state(&inputs);
    let pulse = Arc::new(Mutex::new(Pulse {
        stamped: (inputs.edges.uptime)(),
        last: RetroHealth::NoRoundYet,
    }));
    let shared = Arc::clone(&pulse);
    let handle = (inputs.edges.spawn)(THREAD_NAME, Box::new(move || run_inputs(&inputs, initial, &shared)))?;
    Ok(RetroThread { handle, pulse })
}


/// The only stop path, called once the stop is recorded: wakes the wait, then waits for the round in flight; a thread that panicked is named.
pub fn stop_retro(retro: RetroThread) {
    info!("retro stopping");
    retro.handle.thread().unpark();
    if retro.handle.join().is_ok() {
        info!("retro stopped");
    } else {
        error!("retro_ended");
    }
}
