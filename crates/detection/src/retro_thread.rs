//! The retro thread: its own PostgreSQL connection, rounds of a few steps, the interrupt read before each step, one step never cut.

use crate::error::{CursorError, DetectionError};
use crate::model::{RetroAdapters, RetroParts, RetroService};
use crate::pg::{open_pg_store, system_micros};
use crate::retro::{RetroQuery, RetroSettings};
use crate::retro_cursor::{prune_tenants, RetroCursors};
use crate::retro_cursor_file::{load_cursors_at, save_cursors_at, CURSOR_FILE};
use crate::retro_round::{retro_round, RetroState, RoundInput, RoundIo, RoundReport, MAX_RETRO_RULES};
use crate::retro_rules::{select_retro_rules, RetroRule};
use crate::retro_step::MIN_STEP_SECONDS;
use crate::types::{ClockFn, SharedStopFn, StateDir};
use alerts::store::MAX_ALERTS_PER_INSERT;
use core_config::parse::read_file;
use core_config::reload::current_config;
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::settings::PgSettings;
use siem_ingest::batcher::{real_sleep, system_clock};
use sigma_sql::mapping::{parse_mapping, FieldMapping};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use time::OffsetDateTime;
use tracing::{info, warn};


pub const RETRO_PAUSE_SLICES: u32 = 10;


pub const RETRO_PAUSE_SLICE: Duration = Duration::from_secs(1);


pub const RETRO_BACKLOG_SECONDS: i64 = MIN_STEP_SECONDS;


pub const MAX_RETRO_ROUNDS: u64 = 1_000_000_000;


pub const FSYNC_ALLOWANCE_SECONDS: u64 = 5;


pub const MILLIS_PER_SECOND: u64 = 1_000;


/// Most alerts one step stores beyond the rows found: the stale-cursor loss and the window loss.
pub const LOSS_RECORDS_PER_STEP: usize = 2;


pub const THREAD_NAME: &str = "retro";


/// What one round reads from the live settings, taken once.
pub struct Snapshot {
    pub rules: Vec<RetroRule>,
    pub reader: RetroSettings,
    pub mapping: FieldMapping,
}


/// The longest an interrupt waits for the retro thread: one read, one connect with its migration, every insert chunk of one step, the fsyncs, and the start phase of the service.
pub fn retro_stop_bound_seconds(reader: &RetroSettings, pg: &PgSettings, start_phase_seconds: u64) -> u64 {
    let window = u64::from(QUERY_WINDOWS) * pg.statement_timeout_secs + CLIENT_DEADLINE_MARGIN.as_secs();
    let read = reader.timeout_ms.div_ceil(MILLIS_PER_SECOND);
    let connect = pg.connect_timeout_secs + window;
    let chunks = (reader.max_rows + LOSS_RECORDS_PER_STEP).div_ceil(MAX_ALERTS_PER_INSERT) as u64;
    start_phase_seconds + read + connect + chunks * window + FSYNC_ALLOWANCE_SECONDS
}


/// The saved cursors, refused when corrupt or too many; those of tenants no longer configured are dropped and the file rewritten at once.
pub fn initial_state(dir: &StateDir, tenants: &[String]) -> Result<RetroState, CursorError> {
    let max_entries = tenants.len().saturating_mul(MAX_RETRO_RULES);
    let loaded = load_cursors_at(dir, CURSOR_FILE, max_entries)?;
    let kept = prune_tenants(&loaded, tenants);
    let dropped = loaded.entries.len() - kept.entries.len();
    if dropped > 0 {
        warn!(dropped, "retro cursors of unknown tenants dropped");
        save_cursors_at(dir, CURSOR_FILE, &kept)?;
    }
    Ok(RetroState {
        cursors: kept,
        ..RetroState::default()
    })
}


pub fn snapshot(service: &RetroService) -> Result<Snapshot, DetectionError> {
    let rules = select_retro_rules(&current_config(&service.rules)).rules;
    let config = current_config(&service.config);
    let mapping = parse_mapping(&read_file(&config.mapping_file)?).map_err(DetectionError::Mapping)?;
    Ok(Snapshot {
        rules,
        reader: config.reader.clone(),
        mapping,
    })
}


/// One round over one snapshot of the live rules and reader; an unusable mapping skips the round and changes nothing.
pub fn run_one_round(
    service: &RetroService,
    adapters: &RetroAdapters,
    state: RetroState,
    stop: &dyn Fn() -> bool,
    now: OffsetDateTime,
) -> (RetroState, RoundReport) {
    match snapshot(service) {
        Err(_) => {
            warn!("retro round skipped, the mapping or the settings are unusable");
            (state, RoundReport::default())
        }
        Ok(taken) => {
            let read = |query: &RetroQuery| (adapters.read)(&taken.reader, &taken.mapping, query);
            let insert = |tenant: &str, records: &[crate::model::AlertRecord]| (adapters.insert)(&service.store, tenant, records);
            let save = |cursors: &RetroCursors| save_cursors_at(&service.state_dir, CURSOR_FILE, cursors);
            let io = RoundIo {
                read: &read,
                insert: &insert,
                save: &save,
                stop,
            };
            let input = RoundInput {
                rules: &taken.rules,
                tenants: &service.tenants,
                now,
            };
            retro_round(&input, &io, state)
        }
    }
}


/// Sleeps one second at a time while no stop is asked.
pub fn pause(stop: &dyn Fn() -> bool, sleep: &dyn Fn(Duration)) {
    (0..RETRO_PAUSE_SLICES).take_while(|_| !stop()).for_each(|_| sleep(RETRO_PAUSE_SLICE));
}


/// Rounds until a stop or `max_rounds`; a round that read long windows is a backlog and runs again at once, any other waits.
pub fn retro_loop(
    service: &RetroService,
    adapters: &RetroAdapters,
    initial: RetroState,
    stop: &dyn Fn() -> bool,
    (clock, sleep, max_rounds): (ClockFn, &dyn Fn(Duration), u64),
) -> u64 {
    let (rounds, _) = (0..max_rounds).take_while(|_| !stop()).fold((u64::MIN, initial), |(done, state), _| {
        let (next, report) = run_one_round(service, adapters, state, stop, clock());
        if report.longest_window < RETRO_BACKLOG_SECONDS {
            pause(stop, sleep);
        }
        (done + 1, next)
    });
    info!(rounds, "retro loop ended");
    rounds
}


/// Opens the thread's own connection store, loads the cursors, then runs the loop on a named thread that also ends when `done` is set.
pub fn spawn_retro(parts: RetroParts, stop: Arc<SharedStopFn>, adapters: RetroAdapters) -> Result<crate::model::RetroHandle, DetectionError> {
    let state = initial_state(&parts.state_dir, &parts.tenants)?;
    let service = RetroService {
        rules: parts.rules,
        config: parts.config,
        store: open_pg_store(parts.pg, system_micros)?,
        tenants: parts.tenants,
        state_dir: parts.state_dir,
    };
    let done = Arc::new(AtomicBool::new(false));
    let seen_by_thread = Arc::clone(&done);
    let thread = thread::Builder::new()
        .name(THREAD_NAME.to_owned())
        .spawn(move || {
            let halted = move || stop() || seen_by_thread.load(Ordering::SeqCst);
            retro_loop(&service, &adapters, state, &halted, (system_clock, &real_sleep, MAX_RETRO_ROUNDS));
        })
        .map_err(DetectionError::RetroThread)?;
    Ok(crate::model::RetroHandle { thread, done })
}
