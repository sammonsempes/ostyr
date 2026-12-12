//! The `ostyr-hunt` service: the scheduler rounds until the interrupt wait resolves; logs on stderr, the `log` crate bridge is not installed.


use crate::backend::execute;
use crate::clock::Reading;
use crate::error::{shown_text, RuntimeError};
use crate::finding_alerts::Publication;
use crate::heartbeat::{note_clickhouse, note_pg, remove_stale_heartbeat, touch_heartbeat, Heartbeat};
use crate::model::HuntPack;
use crate::publish::{check_alerts_current, publish_pg};
use crate::reconnect::{live_client, Link};
use crate::reload_signal::{early_reload, spawn_reload, stop_reload, stop_reload_thread, RELOAD_SPAWN};
use crate::run::{run_pack, HuntOutcome, RunError};
use crate::schedule::due_runs;
use crate::service::{run_service, Liveness, ServiceReport, SettingsSource};
use crate::settings::{open_hunt_from, HuntSettings, HuntSettingsError};
use crate::stat_model::{stat_pack, StatHunt};
use crate::stat_run::run_stat;
use crate::store::{Param, MIGRATIONS, MIGRATION_DEADLINE, MIGRATION_NAMESPACE, STATEMENT_DEADLINE};
use crate::tick::Hooks;
use crate::types::{EarlyReload, InterruptWait, PublishFuture, ReaderRunFn, ReloadHooks, RuntimeFn, SleepFuture};
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_audit::tenant::AUDIT_TENANT;
use core_config::heartbeat::{round_start, HeartbeatState, VerdictState};
use core_config::load::load_file;
use core_config::reload::{current_config, ReloadContext, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::types::SharedAuditFn;
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::migrate::{migrate, migration_deadline, MIGRATION_CLIENT_MARGIN};
use core_pg::query::{CLIENT_DEADLINE_MARGIN, QUERY_WINDOWS};
use core_pg::scope::TenantScope;
use core_pg::settings::{load_settings, PgSettings};
use metric_alerts::fetch::{agent_for, load_fetch_settings, read_key, FetchError};
use std::error::Error;
use std::fs::File;
use std::io::stderr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::runtime::Runtime;
use tokio::sync::watch::{self, Receiver, Sender};
use tokio::time::Instant as TokioInstant;
use tokio_postgres::Client;
use tracing::{error, info, warn};


const USAGE: &str = "usage: ostyr-hunt <hunt.yaml>";


const WORKER_THREADS: usize = 2;


const UNBOUNDED_ROUNDS: u64 = u64::MAX;


/// Two workers: the blocking pack run holds one thread while the other still sees the signal; a refused worker is a named error.
pub fn runtime_with(build: RuntimeFn) -> Result<Runtime, RuntimeError> {
    build(WORKER_THREADS).map_err(RuntimeError::Refused)
}


/// The whole service on a runtime built by `build`.
pub fn run_hunt(arguments: &[String], build: RuntimeFn) -> Result<(), Box<dyn Error>> {
    runtime_with(build)?.block_on(serve_hunt(arguments))
}


/// Completes on `SIGTERM` or `SIGINT`; both handlers are installed when this returns, so call it first inside the runtime.
#[cfg(unix)]
pub fn stop_signals() -> std::io::Result<InterruptWait> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = terminate.recv() => (),
            _ = interrupt.recv() => (),
        }
        Ok(())
    }))
}


#[cfg(not(unix))]
pub fn stop_signals() -> std::io::Result<InterruptWait> {
    Ok(Box::pin(tokio::signal::ctrl_c()))
}


pub fn setup_failed(failure: FetchError) -> RunError {
    let text = shown_text(&failure.to_string());
    warn!("hunt run setup failed: {text}");
    RunError::Window
}


/// One run: the ClickHouse settings and the key are read again, so a changed path applies live; `run` gets the agent, settings, key, window end and time left.
pub fn run_with_reader(clickhouse_settings: &Path, end: i64, run: &ReaderRunFn<'_>) -> Result<HuntOutcome, RunError> {
    let fetch_settings = load_fetch_settings(clickhouse_settings).map_err(setup_failed)?;
    let agent = agent_for(&fetch_settings).map_err(setup_failed)?;
    let password = read_key(&fetch_settings).map_err(setup_failed)?;
    let seconds = u64::try_from(end).map_err(|_| RunError::Window)?;
    run(
        &agent,
        &fetch_settings,
        &password,
        seconds,
        Duration::from_millis(fetch_settings.timeout_ms),
    )
}


/// One pack run.
pub fn run_one(clickhouse_settings: &Path, pack: &HuntPack, tenant: &str, end: i64) -> Result<HuntOutcome, RunError> {
    run_with_reader(clickhouse_settings, end, &|agent, settings, password, seconds, remaining| {
        run_pack(agent, settings, password, pack, tenant, seconds, remaining)
    })
}


/// The statistical hunt the pack stands for, if any: the pack must equal the hunt's own scheduling view.
pub fn stat_hunt_of<'hunts>(hunts: &'hunts [StatHunt], pack: &HuntPack) -> Option<&'hunts StatHunt> {
    hunts.iter().find(|hunt| stat_pack(hunt) == *pack)
}


/// A statistical hunt runs through `run_stat`, any other pack through `run_pack`.
pub fn run_either(settings: &HuntSettings, pack: &HuntPack, tenant: &str, end: i64) -> Result<HuntOutcome, RunError> {
    match stat_hunt_of(&settings.stat_hunts, pack) {
        Some(hunt) => run_with_reader(&settings.clickhouse_settings, end, &|agent, fetch, password, seconds, remaining| {
            run_stat(agent, fetch, password, hunt, tenant, seconds, remaining)
        }),
        None => run_one(&settings.clickhouse_settings, pack, tenant, end),
    }
}


pub fn read_clock(origin: Instant) -> Reading {
    Reading {
        wall: OffsetDateTime::now_utc().unix_timestamp(),
        mono: i64::try_from(origin.elapsed().as_secs()).unwrap_or(i64::MAX),
    }
}


pub async fn forward_interrupt(wait: InterruptWait, stop: Sender<bool>) {
    if let Err(failure) = wait.await {
        error!("signal handler failed: {failure}");
    }
    if stop.send(true).is_err() {
        error!("service already stopped");
    }
}


pub fn boxed_reload_audit(log: AuditLog<File>) -> Box<SharedAuditFn> {
    Box::new(move |entry| append_declared(&log, entry, &RELOAD_DECLARED_KEYS))
}


/// Stop signals and SIGHUP are armed first, before any read, audit open, connect or migration.
pub async fn serve_hunt(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    let interrupt = stop_signals()?;
    let reload = early_reload()?;
    let settings_file = match arguments {
        [file] => Ok(file),
        _ => Err(USAGE),
    }?;
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(stderr).with_ansi(false).finish())?;
    let report = start(Path::new(settings_file), UNBOUNDED_ROUNDS, interrupt, reload).await?;
    info!("{report:?}");
    Ok(())
}


/// The audit identity of a reload: the tenant is the non-customer `all`, the diff lists every tenant of the service.
pub fn reload_context(hunt_file: &Path) -> ReloadContext {
    ReloadContext {
        actor_id: "ostyr-hunt".to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: "hunt-packs".to_owned(),
        target: hunt_file.display().to_string(),
        origin: "hunt-reload".to_owned(),
    }
}


pub async fn start(hunt_file: &Path, rounds: u64, interrupt: InterruptWait, reload: EarlyReload) -> Result<ServiceReport, Box<dyn Error>> {
    let first = load_file::<HuntSettings>(hunt_file)?;
    start_from(hunt_file, first, rounds, interrupt, reload).await
}


/// Fixed reads of `migrate` outside the pending migrations: isolation, record shape, applied records, search paths.
pub const MIGRATE_READS: u32 = 4;


/// One `run_query` of core-pg at the store's statement deadline: `QUERY_WINDOWS` windows plus the client margin.
pub fn statement_bound() -> Duration {
    STATEMENT_DEADLINE * QUERY_WINDOWS + CLIENT_DEADLINE_MARGIN
}


/// A rollback ends the publish transaction after a stop: core-pg `control` gives up at its deadline plus the client margin.
pub fn rollback_bound() -> Duration {
    STATEMENT_DEADLINE + CLIENT_DEADLINE_MARGIN
}


/// Largest wait for the stop: one blocking run, or one store statement after at most one reconnect (the connect, then `statement_bound`) and, inside a publish transaction, the rollback that follows it.
pub fn stop_bound(run_timeout: Duration, connect_timeout: Duration) -> Duration {
    run_timeout.max(connect_timeout + statement_bound() + rollback_bound())
}


/// One read of `migrate` under the migration deadline: `QUERY_WINDOWS` windows plus the client margin.
pub fn migration_read_bound() -> Duration {
    MIGRATION_DEADLINE * QUERY_WINDOWS + CLIENT_DEADLINE_MARGIN
}


/// One migration under the lock: the server limit (`migration_deadline`) plus `MIGRATION_CLIENT_MARGIN`.
pub fn one_migration_bound() -> Duration {
    migration_deadline(MIGRATION_DEADLINE) + MIGRATION_CLIENT_MARGIN
}


/// Largest start with the stop unread: connect, `MIGRATE_READS` reads, bootstrap, every migration, and one retry per migration.
pub fn start_bound(connect_timeout: Duration) -> Duration {
    let migrations = MIGRATIONS.len() as u32;
    let bootstrap = migration_deadline(MIGRATION_DEADLINE) + CLIENT_DEADLINE_MARGIN;
    let retries = (migration_read_bound() + one_migration_bound()) * migrations;
    connect_timeout + migration_read_bound() * MIGRATE_READS + bootstrap + one_migration_bound() * migrations + retries
}


/// The service from the one read of the settings file: that value is the audit path and the engine baseline.
pub async fn start_from(
    hunt_file: &Path,
    first: HuntSettings,
    rounds: u64,
    interrupt: InterruptWait,
    reload: EarlyReload,
) -> Result<ServiceReport, Box<dyn Error>> {
    start_with(
        hunt_file,
        first,
        rounds,
        interrupt,
        reload,
        ReloadHooks {
            spawn: RELOAD_SPAWN,
            stop: stop_reload_thread,
        },
    )
    .await
}


/// `start_from` with the blocking stop of the reload thread injected.
pub async fn start_with(
    hunt_file: &Path,
    first: HuntSettings,
    rounds: u64,
    interrupt: InterruptWait,
    reload: EarlyReload,
    hooks: ReloadHooks,
) -> Result<ServiceReport, Box<dyn Error>> {
    first.audit_file.is_absolute().then_some(()).ok_or(HuntSettingsError::AuditFile)?;
    let audit_log = open_file_log(&first.audit_file)?;
    start_audited(hunt_file, first, rounds, interrupt, reload, hooks, boxed_reload_audit(audit_log)).await
}


/// `start_with` over an injected reload audit: the engine, the reload thread, the rounds, then the explicit stop of the reload thread.
pub async fn start_audited(
    hunt_file: &Path,
    first: HuntSettings,
    rounds: u64,
    interrupt: InterruptWait,
    reload: EarlyReload,
    hooks: ReloadHooks,
    audit: Box<SharedAuditFn>,
) -> Result<ServiceReport, Box<dyn Error>> {
    let context = reload_context(hunt_file);
    let engine = Arc::new(open_hunt_from(hunt_file.to_path_buf(), first, audit, context)?);
    let opened = current_config(&engine);
    remove_stale_heartbeat(opened.heartbeat_file.as_deref(), hunt_file, &opened.pg_settings, &opened.audit_file)?;
    let guard = spawn_reload(reload, &engine, hooks.spawn)?;
    let served = serve_engine(hunt_file, &engine, rounds, interrupt).await;
    stop_reload(guard, hooks.stop).await;
    served
}


/// Connects and migrates (a stop during that ends the start with an empty report), then runs the rounds.
pub async fn serve_engine(
    hunt_file: &Path,
    engine: &Arc<ReloadEngine<HuntSettings>>,
    rounds: u64,
    mut interrupt: InterruptWait,
) -> Result<ServiceReport, Box<dyn Error>> {
    let started = current_config(engine);
    let pg = load_settings(&started.pg_settings)?;
    let opened = tokio::select! {
        biased;
        waited = &mut interrupt => Err(waited),
        client = open_client(&pg) => Ok(client),
    };
    match opened {
        Err(waited) => {
            info!("stop signal during the start, no round runs");
            waited.map(|()| ServiceReport::default()).map_err(Box::from)
        }
        Ok(client) => serve_rounds(hunt_file, engine, rounds, interrupt, pg, client?).await,
    }
}


pub async fn open_client(pg: &PgSettings) -> Result<Client, Box<dyn Error>> {
    let client = connect(pg).await?;
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, MIGRATION_DEADLINE).await?;
    check_alerts_current(&client).await?;
    Ok(client)
}


/// One store statement on the live client, reconnecting first when the connection is gone.
pub async fn store_execute(
    link: &Mutex<Link>,
    pg: &PgSettings,
    scope: TenantScope,
    sql: &'static str,
    params: Vec<Param>,
) -> Result<Vec<i64>, PgError> {
    let live = live_client(link, pg, TokioInstant::now()).await?;
    execute(&live, scope, sql, params).await
}


pub async fn serve_rounds(
    hunt_file: &Path,
    engine: &Arc<ReloadEngine<HuntSettings>>,
    rounds: u64,
    interrupt: InterruptWait,
    pg: PgSettings,
    client: Client,
) -> Result<ServiceReport, Box<dyn Error>> {
    let shared_pg = Arc::new(pg);
    let link = Arc::new(Mutex::new(Link {
        client: Some(Arc::new(client)),
        failures: 0,
        retry_at: None,
    }));
    let record = Arc::new(Mutex::new(round_start()));
    let mut exec = |scope: &TenantScope, sql: &'static str, params: Vec<Param>| {
        let noted = Arc::clone(&record);
        let pending = store_execute(&link, &shared_pg, scope.clone(), sql, params);
        async move {
            let result = pending.await;
            note_pg(&noted, &result);
            result
        }
    };
    let mut runner = |pack: &HuntPack, tenant: &str, end: i64| {
        let result = run_either(&current_config(engine), pack, tenant, end);
        note_clickhouse(&record, &result);
        result
    };
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let flag = stop_rx.clone();
    let stopped = move || *flag.borrow();
    let publish_flag = stop_rx.clone();
    let mut publisher = |publication: Publication| -> PublishFuture {
        let noted = Arc::clone(&record);
        let pending = publish_owned(Arc::clone(&link), Arc::clone(&shared_pg), publish_flag.clone(), publication);
        Box::pin(async move {
            let result = pending.await;
            note_pg(&noted, &result);
            result
        })
    };
    let mut hooks = Hooks {
        run: &mut runner,
        due: due_runs,
        stopped: &stopped,
        publish: &mut publisher,
    };
    let origin = Instant::now();
    let mut clock = || read_clock(origin);
    let mut sleep = |seconds: u64| -> SleepFuture { Box::pin(tokio::time::sleep(Duration::from_secs(seconds))) };
    tokio::spawn(forward_interrupt(interrupt, stop_tx));
    let source = SettingsSource { engine, path: hunt_file };
    let mut heartbeat = Heartbeat {
        path: current_config(engine).heartbeat_file.clone(),
        state: HeartbeatState::default(),
        verdict: VerdictState::default(),
    };
    touch_heartbeat(&mut heartbeat);
    let mut live = Liveness {
        record: &record,
        stop: &mut stop_rx,
        heartbeat: &mut heartbeat,
    };
    info!("serving");
    Ok(run_service(&source, &mut clock, &mut sleep, &mut live, rounds, &mut exec, &mut hooks).await)
}


/// The publish hook's future owns its link, settings and stop receiver, so it does not borrow the service loop.
pub fn publish_owned(link: Arc<Mutex<Link>>, pg: Arc<PgSettings>, stop: Receiver<bool>, publication: Publication) -> PublishFuture {
    Box::pin(async move {
        let stopped = move || *stop.borrow();
        publish_pg(&link, &pg, &stopped, publication).await
    })
}
