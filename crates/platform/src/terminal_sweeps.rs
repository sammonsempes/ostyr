//! The two regular sweeps of the terminals: every 5 minutes the rows nobody closed, every hour the recordings past their retention.
#![cfg(unix)]


use crate::desktop_claim::{wait_open, ClaimTask};
use crate::error::PlatformError;
use crate::merge::ACTOR;
use crate::model::Module;
use crate::permits::permits_of;
use crate::shell_open::ShellOpenRuntime;
use crate::terminal_caps::{is_stopping, live_sessions, CapTable};
use crate::terminal_route::{append_terminal, AUDIT_CLOSE, ROW_CLOSED};
use crate::types::{LostStore, MountedFn, Permits, TerminalAppendFn, TurnFn};
use alerts::error::StoreError as LeaseError;
use core_api::types::{SharedListener, SharedState};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::reload::ReloadEngine;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use core_pg::settings::PgSettings;
use remote_shell::backend::pg_store_fn;
use remote_shell::bridge::{close_stale, is_stale};
use remote_shell::bridge_model::{StaleParts, StaleSweep};
use remote_shell::error::StoreError;
use remote_shell::open_store::open_rows;
use remote_shell::recording_files_model::RecordingDir;
use remote_shell::retention::sweep_recordings;
use remote_shell::retention_model::{SweepParts, RETENTION_SWEEP_SECONDS};
use remote_shell::session::CloseReason;
use remote_shell::store::reason_token;
use remote_shell::store_model::Statement;
use remote_shell::types::{Seconds, SharedStore, StoreExec, StoreFuture, SweepGate};
use std::future::ready;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::Duration;
use time::OffsetDateTime;
use tokio::runtime::Handle;
use tokio::task::{spawn_blocking, JoinHandle};
use tokio::time::{interval, timeout, MissedTickBehavior};


/// The period of the turns, and the longest one that is not said to be stuck.
pub const SWEEP_SECONDS: u64 = 300;


/// The retention runs at turn 0 and at every multiple of this.
pub const RETENTION_TURNS: u64 = RETENTION_SWEEP_SECONDS / SWEEP_SECONDS;


/// The classes of server errors that speak of the connection or of the server, never of the row: connection, resources, operator.
pub const LOST_CLASSES: [&str; 3] = ["08", "53", "57"];


/// More turns than a process lives: the cap of a loop that ends with the platform.
pub const MAX_TURNS: u64 = 1_000_000_000;


/// Everything one turn works on; a test replaces the store, the mount question, the clock and the append.
pub struct SweepWork {
    pub dir: Arc<RecordingDir>,
    pub mounted: MountedFn,
    pub unmounted: AtomicU64,
    pub table: Arc<CapTable>,
    pub gate: SweepGate,
    pub store: SharedStore,
    pub scope: TenantScope,
    pub clock: fn() -> Seconds,
    pub listener: SharedListener,
    pub append: TerminalAppendFn,
}


fn lost_of(store: &LostStore) -> MutexGuard<'_, Option<StoreError>> {
    store.lock().unwrap_or_else(PoisonError::into_inner)
}


/// The answer of a statement that was not tried: the turn was cut by the stop, or by a fault that cannot be copied.
pub fn not_tried() -> StoreError {
    StoreError::Lease(LeaseError::TaskFailed)
}


pub fn is_lost(error: &PgError) -> bool {
    match error {
        PgError::Server { code, .. } => LOST_CLASSES.iter().any(|class| code.starts_with(class)),
        _other => true,
    }
}


/// The same fault for the next statements, or none when it was the fault of one row.
pub fn lasting_fault(error: &StoreError) -> Option<StoreError> {
    match error {
        StoreError::Lease(LeaseError::Busy) => Some(StoreError::Lease(LeaseError::Busy)),
        StoreError::Lease(_) => Some(not_tried()),
        StoreError::Pg(fault) => is_lost(fault).then(not_tried),
        _row => None,
    }
}


/// The one store of a turn: each statement on its own connection; none any more once the platform stops or the database was lost.
pub fn turn_store(work: &SweepWork) -> impl FnMut(&TenantScope, Statement) -> StoreFuture + Send {
    let (store, table, lost) = (Arc::clone(&work.store), Arc::clone(&work.table), LostStore::default());
    move |scope, statement| {
        let kept = if is_stopping(&table) {
            Some(not_tried())
        } else {
            lost_of(&lost).as_ref().and_then(lasting_fault)
        };
        match kept {
            Some(error) => Box::pin(ready(Err(error))),
            None => {
                let (asked, noted) = (store(scope.clone(), statement), Arc::clone(&lost));
                Box::pin(async move {
                    let answer = asked.await;
                    if let Some(fault) = answer.as_ref().err().and_then(lasting_fault) {
                        *lost_of(&noted) = Some(fault);
                    }
                    answer
                })
            }
        }
    }
}


/// The volume must be there: in an empty folder every row would read as "no file", and every recording as already gone.
pub fn volume_ready(work: &SweepWork) -> bool {
    let refused = match (work.mounted)(&work.dir) {
        Ok(true) => None,
        Ok(false) => Some("not a mounted volume".to_owned()),
        Err(error) => Some(error.to_string()),
    };
    if let Some(cause) = &refused {
        let turns = work.unmounted.fetch_add(1, Ordering::SeqCst) + 1;
        if turns.is_power_of_two() {
            tracing::error!(turns, terminal_recordings_not_mounted = cause.as_str());
        }
    }
    refused.is_none()
}


/// The end of a session nobody else will write: the platform is its actor.
pub fn abandoned_entry(app: &SharedState, session: &str) -> NewEntry {
    let identity = app.identity.load_full();
    let parameters = [
        ("shell_id", session),
        ("reason", reason_token(CloseReason::Abandoned)),
        ("row", ROW_CLOSED),
    ];
    NewEntry {
        timestamp: (app.clock)(),
        actor: Actor {
            kind: ActorKind::System,
            id: ACTOR.to_owned(),
        },
        tenant: identity.tenant.clone(),
        module: identity.module.clone(),
        action: AUDIT_CLOSE.to_owned(),
        target: session.to_owned(),
        outcome: Outcome::Success,
        request_id: session.to_owned(),
        justification: None,
        parameters: parameters.into_iter().map(|(key, value)| (key.to_owned(), value.to_owned())).collect(),
    }
}


pub fn audit_abandoned(work: &SweepWork, app: &SharedState, session: &str) {
    if let Err(error) = (work.append)(app, abandoned_entry(app, session)) {
        let cause = error.to_string();
        tracing::error!(session, terminal_close_unaudited = cause);
    }
}


pub fn add_sweep(total: &mut StaleSweep, one: &StaleSweep) {
    total.closed += one.closed;
    total.abandoned_no_file += one.abandoned_no_file;
    total.no_header += one.no_header;
    total.not_regular += one.not_regular;
    total.foreign += one.foreign;
    total.already_closed += one.already_closed;
    total.bad_id += one.bad_id;
    total.failed += one.failed;
}


/// Closes the rows past their deadline. The rows are read BEFORE the sessions of this process: a session never leaves the second list before its row is closed.
pub async fn sweep_stale(work: &SweepWork, app: &SharedState, exec: &mut StoreExec<'_>) -> Result<StaleSweep, StoreError> {
    let read = open_rows(exec, &work.scope).await?;
    let living = live_sessions(&work.table, tenant_of(&work.scope));
    let now = (work.clock)();
    let mut total = StaleSweep::default();
    let forgotten = read.rows.iter().filter(|open| !living.contains(&open.row.session_id));
    for open in forgotten.filter(|open| is_stale(open, now)) {
        let parts = StaleParts { dir: &work.dir, exec };
        let swept = close_stale(parts, &work.scope, std::slice::from_ref(open), now).await;
        if swept.closed > 0 {
            audit_abandoned(work, app, &open.row.session_id);
        }
        add_sweep(&mut total, &swept);
    }
    Ok(total)
}


pub fn report_stale(swept: Result<StaleSweep, StoreError>) {
    match swept {
        Ok(total) => {
            let counts = format!("{total:?}");
            if total != StaleSweep::default() {
                tracing::info!(terminal_stale_sweep = counts);
            }
        }
        Err(error) => {
            let cause = error.to_string();
            tracing::error!(terminal_stale_sweep_failed = cause);
        }
    }
}


/// The library says what it deleted and what it kept; only a sweep that did not run is said here.
pub async fn sweep_retention(work: &SweepWork, app: &SharedState, exec: &mut StoreExec<'_>) {
    let parts = SweepParts {
        gate: &work.gate,
        dir: &work.dir,
        exec,
        audit: &app.audit,
    };
    if let Err(error) = sweep_recordings(parts, std::slice::from_ref(&work.scope), (work.clock)()).await {
        let cause = error.to_string();
        tracing::warn!(terminal_retention_skipped = cause);
    }
}


pub async fn run_sweeps(work: &SweepWork, app: &SharedState, turn: u64) {
    let mut exec = turn_store(work);
    report_stale(sweep_stale(work, app, &mut exec).await);
    if turn.is_multiple_of(RETENTION_TURNS) && !is_stopping(&work.table) {
        sweep_retention(work, app, &mut exec).await;
    }
}


/// One turn, on a blocking thread: the sweeps read and write a disk.
pub fn sweep_turn(work: &SweepWork, turn: u64) {
    match work.listener.state.get() {
        Some(app) => {
            if volume_ready(work) {
                Handle::current().block_on(run_sweeps(work, app, turn));
            }
        }
        None => tracing::error!(turn, "terminal sweep refused: the audit log is not open"),
    }
}


/// Waits for a turn to its end, however long: a stuck one is said once, and no other starts beside it.
pub async fn watch_turn(turn: u64, mut task: JoinHandle<()>) {
    let in_time = timeout(Duration::from_secs(SWEEP_SECONDS), &mut task).await;
    let ended = match in_time {
        Ok(ended) => ended,
        Err(_elapsed) => {
            tracing::error!(turn, "terminal_sweep_stuck");
            task.await
        }
    };
    if let Err(failure) = ended {
        let panicked = failure.is_panic();
        tracing::error!(turn, panicked, "terminal_sweep_lost");
    }
}


/// A turn at once, then one every `SWEEP_SECONDS`, one at a time, none once the platform stops.
pub async fn sweep_loop(run: TurnFn, table: Arc<CapTable>, max_turns: u64) {
    let mut ticks = interval(Duration::from_secs(SWEEP_SECONDS));
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut turn = 0;
    while turn < max_turns.min(MAX_TURNS) && !is_stopping(&table) {
        ticks.tick().await;
        if !is_stopping(&table) {
            let work = Arc::clone(&run);
            watch_turn(turn, spawn_blocking(move || work(turn))).await;
        }
        turn += 1;
    }
}


pub fn wall_seconds() -> Seconds {
    OffsetDateTime::now_utc().unix_timestamp()
}


/// The production parts: the statements take the places of the terminal's own module.
pub fn sweep_work(
    runtime: &ShellOpenRuntime,
    engine: &Arc<ReloadEngine<PgSettings>>,
    semaphores: &Permits,
    scope: TenantScope,
    listener: SharedListener,
) -> Result<SweepWork, PlatformError> {
    Ok(SweepWork {
        dir: Arc::clone(&runtime.recordings),
        mounted: runtime.mounted,
        unmounted: AtomicU64::new(0),
        table: Arc::clone(&runtime.terminal),
        gate: SweepGate::default(),
        store: pg_store_fn(engine, permits_of(semaphores, Module::RemoteShell)?),
        scope,
        clock: wall_seconds,
        listener,
        append: Arc::new(append_terminal),
    })
}


/// The production entry of `serve::run_on`: the turns start once the audit log is open, and the drop of the guard ends them.
pub fn start_sweeps_when_open(
    runtime: &ShellOpenRuntime,
    engine: &Arc<ReloadEngine<PgSettings>>,
    semaphores: &Permits,
    scope: TenantScope,
    listener: SharedListener,
) -> Result<ClaimTask, PlatformError> {
    let work = sweep_work(runtime, engine, semaphores, scope, listener.clone())?;
    let table = Arc::clone(&work.table);
    Ok(ClaimTask {
        handle: tokio::spawn(async move {
            wait_open(listener).await;
            sweep_loop(Arc::new(move |turn| sweep_turn(&work, turn)), table, MAX_TURNS).await;
        }),
    })
}
