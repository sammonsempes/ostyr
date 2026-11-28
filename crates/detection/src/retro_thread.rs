//! The retro thread: its own PostgreSQL connection, rounds of a few steps, the interrupt read before each step, one step never cut.

use crate::error::{CursorError, DetectionError, SinkError};
use crate::model::{AlertRecord, RetroAdapters, RetroParts, RetroService};
use crate::pg::{has_open_link, open_pg_store, system_micros};
use crate::retro::{RetroQuery, RetroSettings};
use crate::retro_cursor::{prune_tenants, RetroCursors};
use crate::retro_cursor_file::{load_cursors_at, save_cursors_at, CURSOR_FILE};
use crate::retro_round::{retro_round, RetroState, RoundInput, RoundIo, RoundReport, MAX_RETRO_RULES};
use crate::retro_rules::{select_retro_rules, RetroRule};
use crate::retro_step::MIN_STEP_SECONDS;
use crate::types::{ClockFn, SharedStopFn, StateDir};
use alerts::store::{MAX_ALERTS_PER_INSERT, MIGRATIONS};
use core_config::reload::current_config;
use core_pg::migrate::{migration_deadline, MIGRATION_CLIENT_MARGIN};
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::settings::PgSettings;
use siem_ingest::batcher::{real_sleep, system_clock};
use sigma_sql::mapping::FieldMapping;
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
    pub mapping: Arc<FieldMapping>,
}


/// Fixed reads of core-pg `migrate` outside the pending migrations: isolation, record shape, applied records, search paths.
pub const MIGRATE_READS: u32 = 4;


/// The service start before the thread runs: the state directory check and the cursor file read, each a local file with an fsync.
pub const START_PHASE_FILES: u64 = 2;


/// One `run_query` of core-pg: `QUERY_WINDOWS` statement windows plus the client margin.
pub fn query_bound_seconds(pg: &PgSettings) -> u64 {
    u64::from(QUERY_WINDOWS) * pg.statement_timeout_secs + CLIENT_DEADLINE_MARGIN.as_secs()
}


/// One connect: the connection, `MIGRATE_READS` reads, the bootstrap under the lock, every migration pending, and one retry (a read and a migration) per migration.
pub fn connect_bound_seconds(pg: &PgSettings) -> u64 {
    let deadline = migration_deadline(Duration::from_secs(pg.statement_timeout_secs)).as_secs();
    let one_migration = deadline + MIGRATION_CLIENT_MARGIN.as_secs();
    let bootstrap = deadline + CLIENT_DEADLINE_MARGIN.as_secs();
    let migrations = MIGRATIONS.len() as u64;
    let query = query_bound_seconds(pg);
    let retries = (query + one_migration) * migrations;
    pg.connect_timeout_secs + query * u64::from(MIGRATE_READS) + bootstrap + one_migration * migrations + retries
}


/// The longest an interrupt waits for the retro thread: the start, one read, one connect (the insert wrapper refuses a reconnect once the stop is asked, so at most one is in flight), every insert chunk of one step, the fsyncs.
pub fn retro_stop_bound_seconds(reader: &RetroSettings, pg: &PgSettings) -> u64 {
    let read = reader.timeout_ms.div_ceil(MILLIS_PER_SECOND);
    let chunks = (reader.max_rows + LOSS_RECORDS_PER_STEP).div_ceil(MAX_ALERTS_PER_INSERT) as u64;
    START_PHASE_FILES * FSYNC_ALLOWANCE_SECONDS + read + connect_bound_seconds(pg) + chunks * query_bound_seconds(pg) + FSYNC_ALLOWANCE_SECONDS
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


pub fn snapshot(service: &RetroService) -> Snapshot {
    let config = current_config(&service.config);
    Snapshot {
        rules: select_retro_rules(&current_config(&service.rules)).rules,
        reader: config.reader.clone(),
        mapping: Arc::clone(&config.mapping),
    }
}


/// A reconnect (which migrates) is refused once the stop is asked, so at most one connect is ever in flight at a stop.
pub fn refuse_reconnect(stop_asked: bool, link_open: bool) -> bool {
    stop_asked && !link_open
}


/// The insert of a round, refused when `refuse_reconnect` says so.
pub fn guarded_insert(
    service: &RetroService,
    adapters: &RetroAdapters,
    stop: &dyn Fn() -> bool,
    tenant: &str,
    records: &[AlertRecord],
) -> Result<usize, SinkError> {
    if refuse_reconnect(stop(), has_open_link(&service.store)) {
        Err(SinkError::RetroStopped)
    } else {
        (adapters.insert)(&service.store, tenant, records)
    }
}


/// One round over one snapshot of the live rules, reader and mapping.
pub fn run_one_round(
    service: &RetroService,
    adapters: &RetroAdapters,
    state: RetroState,
    stop: &dyn Fn() -> bool,
    now: OffsetDateTime,
) -> (RetroState, RoundReport) {
    let taken = snapshot(service);
    let read = |query: &RetroQuery| (adapters.read)(&taken.reader, &taken.mapping, query);
    let insert = |tenant: &str, records: &[AlertRecord]| guarded_insert(service, adapters, stop, tenant, records);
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


/// Sleeps one second at a time while no stop is asked.
pub fn pause(stop: &dyn Fn() -> bool, sleep: &dyn Fn(Duration)) {
    (0..RETRO_PAUSE_SLICES).take_while(|_| !stop()).for_each(|_| sleep(RETRO_PAUSE_SLICE));
}


/// A loop that ends without a stop is named at once, not only when the service joins it.
pub fn log_end(rounds: u64, stopped: bool) {
    if stopped {
        info!(rounds, "retro loop ended");
    } else {
        warn!(rounds, "retro thread ended before any stop, retro stays off until a restart");
    }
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
    log_end(rounds, stop());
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
