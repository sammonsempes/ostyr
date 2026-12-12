//! The retro thread: its own PostgreSQL connection, rounds of a few steps, the interrupt read before each step, one step never cut.

use crate::error::{CursorError, DetectionError, SinkError};
use crate::model::{AlertRecord, EndGuard, RetroAdapters, RetroConfig, RetroParts, RetroService};
use crate::pg::{open_pg_store, system_micros};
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
use stream_correlation::ruleset::RuleSet;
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
    pub mapping_accepted: bool,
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


/// A pack deployment retros only with the mapping the corpus gate accepted: the rules' evidence of the pack's mapping file equals the digest of the text retro read.
pub fn mapping_accepted(rules: &RuleSet, config: &RetroConfig) -> bool {
    config
        .mapping_name
        .as_ref()
        .is_none_or(|name| rules.evidence.get(&format!("pack.{name}")) == Some(&config.mapping_digest))
}


pub fn snapshot(service: &RetroService) -> Snapshot {
    let config = current_config(&service.config);
    let rules = current_config(&service.rules);
    Snapshot {
        mapping_accepted: mapping_accepted(&rules, &config),
        rules: select_retro_rules(&rules).rules,
        reader: config.reader.clone(),
        mapping: Arc::clone(&config.mapping),
    }
}


/// A round that runs no step: the count of rounds in a row is logged at the powers of two, and the report holds no window so the loop waits its full interval.
pub fn skip_round(state: RetroState) -> (RetroState, RoundReport) {
    let count = state.mapping_unaccepted + 1;
    if count.is_power_of_two() {
        warn!(count, "retro_mapping_unaccepted: mapping not accepted by the gate");
    }
    (
        RetroState {
            mapping_unaccepted: count,
            ..state
        },
        RoundReport::default(),
    )
}


/// The insert of a round: the stop is read once and the commit decides under the connection lock (`refuse_reconnect`).
pub fn guarded_insert(
    service: &RetroService,
    adapters: &RetroAdapters,
    stop: &dyn Fn() -> bool,
    tenant: &str,
    records: &[AlertRecord],
) -> Result<usize, SinkError> {
    (adapters.insert)(&service.store, stop(), tenant, records)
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
    if taken.mapping_accepted {
        run_accepted_round(service, adapters, (state, taken), stop, now)
    } else {
        skip_round(state)
    }
}


pub fn run_accepted_round(
    service: &RetroService,
    adapters: &RetroAdapters,
    (state, taken): (RetroState, Snapshot),
    stop: &dyn Fn() -> bool,
    now: OffsetDateTime,
) -> (RetroState, RoundReport) {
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
    retro_round(
        &input,
        &io,
        RetroState {
            mapping_unaccepted: u64::MIN,
            ..state
        },
    )
}


/// Sleeps one second at a time while no stop is asked.
pub fn pause(stop: &dyn Fn() -> bool, sleep: &dyn Fn(Duration)) {
    (0..RETRO_PAUSE_SLICES).take_while(|_| !stop()).for_each(|_| sleep(RETRO_PAUSE_SLICE));
}


impl Drop for EndGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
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
    let ended = Arc::new(AtomicBool::new(false));
    let guard = EndGuard(Arc::clone(&ended));
    let thread = thread::Builder::new()
        .name(THREAD_NAME.to_owned())
        .spawn(move || {
            let _ends_with_the_thread = &guard;
            let halted = move || stop() || seen_by_thread.load(Ordering::SeqCst);
            retro_loop(&service, &adapters, state, &halted, (system_clock, &real_sleep, MAX_RETRO_ROUNDS));
        })
        .map_err(DetectionError::RetroThread)?;
    Ok(crate::model::RetroHandle { thread, done, ended })
}
