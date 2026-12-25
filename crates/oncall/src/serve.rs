//! The `ostyr-oncall` service: alert source rounds until the interrupt wait resolves; logs on stderr, the purge audit in a core-audit file.

use crate::alert::Statement;
use crate::alert_source::{purge_statements, run_rounds, validate_source_settings, Round, RoundHooks, SourceSettings, PURGE_SQL};
use crate::backend::execute;
use crate::dispatch::{dispatch_round, validate_notify, DispatchContext, NotifySettings, NOTIFY_KEYS};
use crate::error::StoreError;
use crate::holder::{process_holder, validate_holder};
use crate::limits::{MAX_PUBLIC_URL_CHARS, PURGE_CLIENT_DEADLINE_MILLIS};
use crate::link::os_random;
use crate::meanings::{follow_table, next_table, LoadedMeanings, MeaningsWatch};
use crate::model::Wording;
use crate::store::{MIGRATIONS, MIGRATION_NAMESPACE};
use crate::transport::send_one;
use crate::types::{AppendFn, DispatchMemory, InterruptWait, PurgedCounts, Row, StartRead};
use alert_meanings::model::Language;
use alerts::pg::pg_executor;
use alerts::store::{MIGRATIONS as ALERT_MIGRATIONS, MIGRATION_NAMESPACE as ALERT_NAMESPACE};
use alerts::types::RowFuture;
use chrono::Utc;
use core_api::zitadel_login::bare_https_origin;
use core_audit::error::AuditError;
use core_audit::log::{append_declared, open_file_log, AuditLog};
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_audit::tenant::AUDIT_TENANT;
use core_audit::types::ParameterMap;
use core_config::error::ConfigError;
use core_config::heartbeat::{
    beat_if_reached, check_heartbeat_path, record_result, remove_stale, round_start, HeartbeatState, RoundRecord, StoreName, VerdictState,
};
use core_config::load::load_file;
use core_config::reload::{bounded_value, current_config, open_engine, ReloadContext, ReloadEngine, RELOAD_DECLARED_KEYS};
use core_config::types::{ConfigState, LoaderFn, SharedAuditFn};
use core_config::watch::watch_files;
use core_pg::connect::connect_with_driver;
use core_pg::error::{reduce, PgError};
use core_pg::migrate::migrate;
use core_pg::scope::{tenant_of, TenantScope};
use core_pg::settings::{load_settings as load_pg_settings, PgSettings};
use serde::Deserialize;
use std::cell::{Cell, RefCell};
use std::error::Error;
use std::fs::File;
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio_postgres::types::ToSql;
use tokio_postgres::Client;
use tracing::level_filters::LevelFilter;
use tracing::{error, info, warn};


pub const USAGE: &str = "usage: ostyr-oncall <settings.yaml>";


pub const MODULE: &str = "oncall";


pub const PURGE_ACTION: &str = "oncall.outbox.purge";


pub const PURGE_TARGET: &str = "alert_outbox";


pub const PURGE_REQUEST: &str = "purge";


pub const SETTINGS_REQUEST: &str = "settings";


pub const PURGE_KEYS: [&str; 3] = ["rows", "tenants", "detail"];


pub const DEBOUNCE: Duration = Duration::from_millis(300);


pub const MAX_ROUNDS: usize = 100_000;


pub const ROUND_CAP_EXIT_CODE: u8 = 75;


pub const FAILURE_EXIT_CODE: u8 = 1;


pub const MILLIS_PER_SECOND: u64 = 1_000;


/// `pg_settings`, `label`, `audit_file` and the optional `heartbeat_file` are read at start only (absolute paths); the rest is live. `meanings` is the table that `meanings_file` names, never a key of the file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceSettings {
    pub pg_settings: PathBuf,
    pub label: String,
    pub audit_file: PathBuf,
    #[serde(default)]
    pub heartbeat_file: Option<PathBuf>,
    pub source: SourceSettings,
    #[serde(default)]
    pub notify: Option<NotifySettings>,
    #[serde(default)]
    pub language: Language,
    #[serde(default)]
    pub meanings_file: Option<PathBuf>,
    #[serde(default)]
    pub public_url: Option<String>,
    #[serde(skip)]
    pub meanings: LoadedMeanings,
}


/// The heartbeat file of the service and the state of its touches; no path means no heartbeat.
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: Cell<HeartbeatState>,
    pub verdict: Cell<VerdictState>,
    pub dispatched: Cell<usize>,
    pub memory: RefCell<DispatchMemory>,
}


/// The purge audit and the give-up audit sinks of the service.
pub struct Audits<'audit> {
    pub purge: &'audit dyn Fn(&PurgedCounts),
    pub notify: AppendFn<'audit>,
}


/// The client deadline of the purge transaction and the one of the rollback that follows a purge deadline (a hung peer never blocks the round).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PurgeDeadlines {
    pub purge: Duration,
    pub rollback: Duration,
}


/// How `start` ended: the interrupt, or the round cap (the supervisor restarts the process).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finish {
    Interrupted,
    RoundCap,
}


pub fn setting_error(field: &str, reason: &str) -> ConfigError {
    ConfigError::WatchedFile {
        file: format!("settings.{field}"),
        reason: reason.to_owned(),
    }
}


pub fn validate_service(settings: &ServiceSettings, now: chrono::DateTime<Utc>) -> Result<(), ConfigError> {
    validate_holder(&settings.label).map_err(|_refused| setting_error("label", "must be 1 to 64 letters, digits, -, _ or ."))?;
    if !settings.audit_file.is_absolute() {
        Err(setting_error("audit_file", "must be an absolute path"))
    } else if !settings.pg_settings.is_absolute() {
        Err(setting_error("pg_settings", "must be an absolute path"))
    } else {
        validate_words(settings)?;
        validate_source_settings(&settings.source, now).map_err(|refused| setting_error("source", &refused.to_string()))?;
        settings
            .notify
            .iter()
            .try_for_each(|notify| validate_notify(notify, &settings.source).map_err(|refused| setting_error("notify", &refused.to_string())))
    }
}


/// An address that `bare_https_origin` takes in another form than it is written (a line break, another alphabet) is refused too.
pub fn is_public_url(text: &str) -> bool {
    let written = text.bytes().all(|byte| byte.is_ascii_graphic()) && text.len() <= MAX_PUBLIC_URL_CHARS;
    written && bare_https_origin(text).is_some()
}


pub fn validate_words(settings: &ServiceSettings) -> Result<(), ConfigError> {
    if settings.meanings_file.as_ref().is_some_and(|path| !path.is_absolute()) {
        Err(setting_error("meanings_file", "must be an absolute path"))
    } else if settings.public_url.as_ref().is_some_and(|text| !is_public_url(text)) {
        Err(setting_error(
            "public_url",
            "must be https://<host>, with a port or not, without a path, at most 120 characters",
        ))
    } else {
        Ok(())
    }
}


pub fn load_service(file: &Path) -> Result<ServiceSettings, ConfigError> {
    let settings: ServiceSettings = load_file(file)?;
    validate_service(&settings, Utc::now())?;
    settings.heartbeat_file.iter().try_for_each(|path| {
        check_heartbeat_path(path, file, &[&settings.pg_settings, &settings.audit_file]).map_err(|reason| setting_error("heartbeat_file", reason))
    })?;
    Ok(settings)
}


pub fn service_state(settings: &ServiceSettings) -> ConfigState {
    [
        ("pg_settings", settings.pg_settings.display().to_string()),
        ("label", settings.label.clone()),
        ("audit_file", settings.audit_file.display().to_string()),
        ("heartbeat_file", format!("{:?}", settings.heartbeat_file)),
        ("tenants", format!("{:?}", settings.source.tenants)),
        ("max_per_poll", settings.source.max_per_poll.to_string()),
        ("interval_seconds", settings.source.interval_seconds.to_string()),
        ("severity_map", format!("{:?}", settings.source.severity_map)),
        ("added_at", format!("{:?}", settings.source.added_at)),
        ("notify", bounded_value(&format!("{:?}", settings.notify))),
        ("language", format!("{:?}", settings.language)),
        ("meanings_file", format!("{:?}", settings.meanings_file)),
        ("meanings_sha256", settings.meanings.sha256.clone()),
        ("public_url", format!("{:?}", settings.public_url)),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// The keys read at start only must equal the start-up snapshot.
pub fn start_only_changed(baseline: &ServiceSettings, current: &ServiceSettings) -> bool {
    let same_live = ServiceSettings {
        source: baseline.source.clone(),
        notify: baseline.notify.clone(),
        language: baseline.language,
        meanings_file: baseline.meanings_file.clone(),
        public_url: baseline.public_url.clone(),
        meanings: baseline.meanings.clone(),
        ..current.clone()
    };
    same_live != *baseline
}


/// The settings and the table of one load, together; `kept` is the last table that loaded.
pub fn service_loader(file: PathBuf, baseline: ServiceSettings, audit: Arc<SharedAuditFn>, context: ReloadContext) -> Box<LoaderFn<ServiceSettings>> {
    let kept = Mutex::new(LoadedMeanings::default());
    Box::new(move || {
        let current = load_service(&file)?;
        if start_only_changed(&baseline, &current) {
            Err(setting_error(
                "start-only",
                "pg_settings, label, audit_file and heartbeat_file are read at start only, restart the service to change them",
            ))
        } else {
            let mut before = kept.lock().unwrap_or_else(PoisonError::into_inner);
            let meanings = next_table(current.meanings_file.as_deref(), &before, audit.as_ref(), &context);
            before.clone_from(&meanings);
            Ok(ServiceSettings { meanings, ..current })
        }
    })
}


/// `baseline` is the one start read: the engine's own first load must equal it on every start-only field or the start is refused.
pub fn open_service_settings(
    file: &Path,
    baseline: ServiceSettings,
    audit: Box<SharedAuditFn>,
) -> Result<ReloadEngine<ServiceSettings>, ConfigError> {
    let context = ReloadContext {
        actor_id: MODULE.to_owned(),
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        target: file.display().to_string(),
        origin: SETTINGS_REQUEST.to_owned(),
    };
    let shared: Arc<SharedAuditFn> = Arc::from(audit);
    let loader = service_loader(file.to_path_buf(), baseline, Arc::clone(&shared), context.clone());
    open_engine(loader, service_state, Vec::new(), Box::new(move |entry| shared(entry)), context)
}


pub fn boxed_reload_audit(log: &Arc<AuditLog<File>>) -> Box<SharedAuditFn> {
    let owned = Arc::clone(log);
    Box::new(move |entry| append_declared(&owned, entry, &RELOAD_DECLARED_KEYS))
}


pub fn purge_entry(counts: &PurgedCounts) -> NewEntry {
    let rows: usize = counts.values().sum();
    let detail: Vec<String> = counts.iter().map(|(name, dropped)| format!("{name}={dropped}")).collect();
    let parameters: ParameterMap = [
        ("rows", rows.to_string()),
        ("tenants", counts.len().to_string()),
        ("detail", bounded_value(&detail.join(","))),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect();
    NewEntry {
        timestamp: OffsetDateTime::now_utc(),
        actor: Actor {
            kind: ActorKind::System,
            id: MODULE.to_owned(),
        },
        tenant: AUDIT_TENANT.to_owned(),
        module: MODULE.to_owned(),
        action: PURGE_ACTION.to_owned(),
        target: PURGE_TARGET.to_owned(),
        outcome: Outcome::Success,
        request_id: PURGE_REQUEST.to_owned(),
        justification: None,
        parameters,
    }
}


/// A failing append is named in the log and never stops the rounds.
pub fn audit_purge(append: AppendFn<'_>, counts: &PurgedCounts) {
    if let Err(failure) = append(purge_entry(counts)) {
        error!(%failure, "the outbox purge audit could not be written");
    }
}


pub fn append_notify(log: &AuditLog<File>, entry: NewEntry) -> Result<(), AuditError> {
    append_declared(log, entry, &NOTIFY_KEYS).map(|_record| ())
}


pub fn append_to(log: &AuditLog<File>, entry: NewEntry) -> Result<(), AuditError> {
    append_declared(log, entry, &PURGE_KEYS).map(|_record| ())
}


pub fn round_summary(round: &Round) -> String {
    let purged = round
        .purged
        .as_ref()
        .map_or_else(|failure| failure.to_string(), |counts| format!("{counts:?}"));
    let tenants: Vec<String> = round
        .outcomes
        .iter()
        .map(|(tenant, outcome)| {
            let text = outcome.as_ref().map_or_else(
                |failure| failure.to_string(),
                |counts| {
                    format!(
                        "opened:{} already:{} conflict:{} skipped_backlog:{} unreadable:{}",
                        counts.opened, counts.already, counts.conflict, counts.skipped_backlog, counts.unreadable
                    )
                },
            );
            format!("{tenant}={text}")
        })
        .collect();
    let leased = round.leased.as_ref().map_or_else(|failure| failure.to_string(), ToString::to_string);
    format!("leased={leased} purged={purged} {}", tenants.join(" "))
}


/// One touch of the heartbeat file, if one is configured and the verdict is `Reached`; a failure is logged on change and never stops the service.
pub fn touch_heartbeat(heartbeat: &Heartbeat) {
    if let Some(path) = &heartbeat.path {
        heartbeat.state.set(beat_if_reached(
            path,
            SystemTime::now(),
            heartbeat.state.get(),
            heartbeat.verdict.get().verdict,
        ));
    }
}


pub fn report(round: &Round) {
    let line = round_summary(round);
    info!("round: {line}");
}


pub fn pause(duration: Duration) -> Pin<Box<dyn Future<Output = ()>>> {
    Box::pin(tokio::time::sleep(duration))
}


/// The purge runs as one transaction (`purge_statements`) under a client deadline above the server's own; a deadline rolls it back.
pub async fn purge_rows(client: &Client, deadlines: PurgeDeadlines, scope: TenantScope, params: Vec<String>) -> Result<Vec<Vec<String>>, PgError> {
    let tenant = tenant_of(&scope).to_owned();
    let bound: Vec<&(dyn ToSql + Sync)> = std::iter::once(&tenant as &(dyn ToSql + Sync))
        .chain(params.iter().map(|param| param as &(dyn ToSql + Sync)))
        .collect();
    let (set_timeout, set_idle, purge) = purge_statements();
    let work = async {
        client.batch_execute(&format!("BEGIN; {set_timeout}; {set_idle}")).await.map_err(reduce)?;
        let outcome = client.query(&purge, &bound).await.map_err(reduce);
        let end = if outcome.is_ok() { "COMMIT" } else { "ROLLBACK" };
        client.batch_execute(end).await.map_err(reduce)?;
        outcome
    };
    let finished = tokio::time::timeout(deadlines.purge, work).await;
    if finished.is_err() {
        match tokio::time::timeout(deadlines.rollback, client.batch_execute("ROLLBACK")).await {
            Ok(Ok(())) => {}
            Ok(Err(failure)) => warn!("rollback after a purge deadline failed: {failure}"),
            Err(_elapsed) => warn!("rollback after a purge deadline timed out"),
        }
    }
    let rows = finished.map_err(|_elapsed| PgError::StatementTimeout {
        seconds: deadlines.purge.as_secs(),
    })??;
    rows.iter()
        .map(|row| (0..row.len()).map(|index| row.try_get::<_, String>(index).map_err(reduce)).collect())
        .collect()
}


pub fn is_deadline(failure: &PgError) -> bool {
    matches!(failure, PgError::ClientDeadline { .. } | PgError::StatementTimeout { .. })
}


pub fn store_deadline(failure: &StoreError) -> bool {
    matches!(failure, StoreError::Pg(inner) if is_deadline(inner))
}


/// A deadline of any statement marks the session as suspect: the round ends and the session is replaced.
pub fn note_deadline(stuck: &AtomicBool, deadline_hit: bool) {
    if deadline_hit {
        stuck.store(true, Ordering::Relaxed);
    }
}


/// Notes the result of one PostgreSQL statement in the round record; a connect and BEGIN, COMMIT or ROLLBACK are not statements.
pub fn note_statement<Value, Failure>(record: &Mutex<RoundRecord>, result: &Result<Value, Failure>) {
    record_result(&mut record.lock().unwrap_or_else(PoisonError::into_inner), StoreName::Pg, result);
}


pub async fn watched_rows(pending: RowFuture<'_>, stuck: &AtomicBool, record: &Mutex<RoundRecord>) -> Result<Vec<Vec<String>>, PgError> {
    let result = pending.await;
    note_statement(record, &result);
    note_deadline(stuck, result.as_ref().err().is_some_and(is_deadline));
    result
}


pub async fn watched_execute(
    client: &Client,
    deadline: Duration,
    scope: TenantScope,
    statement: Statement,
    stuck: &AtomicBool,
    record: &Mutex<RoundRecord>,
) -> Result<Vec<Row>, StoreError> {
    let result = execute(client, deadline, scope, statement).await;
    note_statement(record, &result);
    note_deadline(stuck, result.as_ref().err().is_some_and(store_deadline));
    result
}


pub fn alerts_executor<'a>(
    client: &'a Client,
    deadline: Duration,
    purge_deadlines: PurgeDeadlines,
    stuck: &'a AtomicBool,
    record: &'a Mutex<RoundRecord>,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    let plain = pg_executor(client, deadline);
    move |scope, sql, params| -> RowFuture<'a> {
        if sql == PURGE_SQL {
            Box::pin(watched_rows(Box::pin(purge_rows(client, purge_deadlines, scope, params)), stuck, record))
        } else {
            Box::pin(watched_rows(plain(scope, sql, params), stuck, record))
        }
    }
}


/// The poller's session: the client and its connection task, which is aborted on drop so a stuck peer's socket is closed.
pub struct Session {
    pub client: Client,
    pub driver: JoinHandle<()>,
}


impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}


pub async fn open_session(pg: &PgSettings) -> Result<Session, PgError> {
    connect_with_driver(pg).await.map(|(client, driver)| Session { client, driver })
}


/// One reconnect attempt; the old session is dropped (task aborted, socket closed) only when the new one is up.
pub async fn replace_session(session: &mut Session, pg: &PgSettings) {
    match open_session(pg).await {
        Ok(fresh) => *session = fresh,
        Err(failure) => warn!("reconnect failed, retrying next round: {failure}"),
    }
}


/// A closed session (idle-in-transaction timeout, server restart) is replaced once per round; a failed attempt is retried next round.
pub async fn refresh(session: &mut Session, pg: &PgSettings) {
    if session.client.is_closed() {
        replace_session(session, pg).await;
    }
}


/// One round on `client`; true when a statement hit a deadline.
pub async fn one_round(
    client: &Client,
    pg: &PgSettings,
    engine: &ReloadEngine<ServiceSettings>,
    holder: &str,
    purge_deadlines: PurgeDeadlines,
    audits: &Audits<'_>,
    heartbeat: &Heartbeat,
) -> bool {
    let deadline = Duration::from_secs(pg.statement_timeout_secs);
    let record = Mutex::new(round_start());
    let stuck = AtomicBool::new(false);
    let alerts_exec = alerts_executor(client, deadline, purge_deadlines, &stuck, &record);
    let dispatch = || -> Pin<Box<dyn Future<Output = ()> + '_>> {
        Box::pin(async {
            let snapshot = current_config(engine);
            if let Some(notify) = snapshot.notify.as_ref().filter(|notify| notify.enabled) {
                let mut dispatch_exec =
                    |scope: &TenantScope, statement: Statement| watched_execute(client, deadline, scope.clone(), statement, &stuck, &record);
                let still_enabled = || current_config(engine).notify.as_ref().is_some_and(|live| live.enabled);
                let context = DispatchContext {
                    notify,
                    source: &snapshot.source,
                    wording: Wording {
                        language: snapshot.language,
                        meanings: &snapshot.meanings.table,
                        public_url: snapshot.public_url.as_deref(),
                    },
                    holder,
                    send: send_one,
                    now: &Utc::now,
                    rounds: &heartbeat.dispatched,
                    memory: &heartbeat.memory,
                    still_enabled: &still_enabled,
                    explain: LevelFilter::current() >= LevelFilter::DEBUG,
                    audit: audits.notify,
                };
                dispatch_round(&mut dispatch_exec, &context).await;
            }
        })
    };
    let hooks = RoundHooks {
        now: Utc::now,
        wait: pause,
        report,
        audit_purge: audits.purge,
        beat: &|| touch_heartbeat(heartbeat),
        dispatch: &dispatch,
        record: &record,
        verdict: &heartbeat.verdict,
    };
    let mut exec = |scope: &TenantScope, statement: Statement| watched_execute(client, deadline, scope.clone(), statement, &stuck, &record);
    let live = || current_config(engine).source.clone();
    run_rounds(1, &alerts_exec, &mut exec, holder, &hooks, &live).await;
    stuck.load(Ordering::Relaxed)
}


/// A session that hit a deadline is replaced after its round (a hung but open session would otherwise cost the full cut every round).
pub async fn poll_round(
    session: &mut Session,
    pg: &PgSettings,
    engine: &ReloadEngine<ServiceSettings>,
    holder: &str,
    purge_deadlines: PurgeDeadlines,
    audits: &Audits<'_>,
    heartbeat: &Heartbeat,
) {
    refresh(session, pg).await;
    if one_round(&session.client, pg, engine, holder, purge_deadlines, audits, heartbeat).await {
        warn!("a statement hit its deadline, replacing the session");
        replace_session(session, pg).await;
    }
}


/// Each round re-reads the live snapshot and follows the path of its table; the wait between rounds is the interval, so a dead database never gives a busy loop.
pub async fn poll_rounds(
    session: &mut Session,
    pg: &PgSettings,
    engine: &Arc<ReloadEngine<ServiceSettings>>,
    holder: &str,
    rounds: usize,
    audits: &Audits<'_>,
    heartbeat: &Heartbeat,
) -> Finish {
    let purge_deadline = Duration::from_millis(PURGE_CLIENT_DEADLINE_MILLIS);
    let purge_deadlines = PurgeDeadlines {
        purge: purge_deadline,
        rollback: purge_deadline,
    };
    let mut watch = MeaningsWatch::default();
    for _round in 0..rounds {
        follow_table(engine, current_config(engine).meanings_file.as_deref(), &mut watch, DEBOUNCE);
        poll_round(session, pg, engine, holder, purge_deadlines, audits, heartbeat).await;
    }
    warn!("the round cap was reached, exiting so the supervisor restarts the poller");
    Finish::RoundCap
}


#[cfg(unix)]
fn keep_signals<Config: Send + Sync + 'static>(engine: &Arc<ReloadEngine<Config>>) -> std::io::Result<impl Sized> {
    core_config::signal::reload_on_signals(Arc::clone(engine), &[signal_hook::consts::SIGHUP])
}


#[cfg(not(unix))]
pub struct NoSignals;


#[cfg(not(unix))]
fn keep_signals<Config>(_engine: &Arc<ReloadEngine<Config>>) -> std::io::Result<NoSignals> {
    Ok(NoSignals)
}


/// SIGINT and SIGTERM, both registered before this returns, so a signal sent once the service logs `serving` is never lost.
#[cfg(unix)]
pub fn interrupt_wait() -> InterruptWait {
    use tokio::signal::unix::{signal, SignalKind};
    let registered = signal(SignalKind::interrupt()).and_then(|interrupt| signal(SignalKind::terminate()).map(|terminate| (interrupt, terminate)));
    wait_for_signals(registered)
}


/// A registration that failed is the error of the wait itself.
#[cfg(unix)]
pub fn wait_for_signals(registered: std::io::Result<(tokio::signal::unix::Signal, tokio::signal::unix::Signal)>) -> InterruptWait {
    Box::pin(async move {
        let (mut interrupt, mut terminate) = registered?;
        tokio::select! {
            _ = interrupt.recv() => Ok(()),
            _ = terminate.recv() => Ok(()),
        }
    })
}


#[cfg(not(unix))]
pub fn interrupt_wait() -> InterruptWait {
    Box::pin(tokio::signal::ctrl_c())
}


pub async fn run_service(arguments: &[String], interrupt: InterruptWait) -> Result<Finish, Box<dyn Error>> {
    let settings_file = match arguments {
        [file] => Ok(file),
        _ => Err(USAGE),
    }?;
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(std::io::stderr).with_ansi(false).finish())?;
    start(Path::new(settings_file), MAX_ROUNDS, interrupt).await
}


pub async fn start(settings_file: &Path, rounds: usize, interrupt: InterruptWait) -> Result<Finish, Box<dyn Error>> {
    start_with(load_service, settings_file, rounds, interrupt).await
}


/// `first_read` is the one start read; a test swaps the file inside it to show where the audit path comes from.
pub async fn start_with(first_read: StartRead, settings_file: &Path, rounds: usize, interrupt: InterruptWait) -> Result<Finish, Box<dyn Error>> {
    let baseline = first_read(settings_file)?;
    let log = Arc::new(open_file_log(&baseline.audit_file)?);
    remove_heartbeat(&baseline)?;
    let heartbeat = Heartbeat {
        path: baseline.heartbeat_file.clone(),
        state: Cell::new(HeartbeatState::default()),
        verdict: Cell::new(VerdictState::default()),
        dispatched: Cell::new(0),
        memory: RefCell::default(),
    };
    let engine = Arc::new(open_service_settings(settings_file, baseline, boxed_reload_audit(&log))?);
    let _watch = watch_files(Arc::clone(&engine), &[settings_file.to_path_buf()], DEBOUNCE)?;
    let _signals = keep_signals(&engine)?;
    let begin = current_config(&engine);
    let pg = load_pg_settings(&begin.pg_settings)?;
    let mut session = open_session(&pg).await?;
    let deadline = Duration::from_secs(pg.statement_timeout_secs);
    migrate(&session.client, ALERT_NAMESPACE, &ALERT_MIGRATIONS, deadline).await?;
    migrate(&session.client, MIGRATION_NAMESPACE, &MIGRATIONS, deadline).await?;
    let holder = process_holder(Some(&begin.label), "", std::process::id(), os_random)?;
    let audit = |counts: &PurgedCounts| audit_purge(&|entry| append_to(&log, entry), counts);
    let notify_audit = |entry: NewEntry| append_notify(&log, entry);
    let audits = Audits {
        purge: &audit,
        notify: &notify_audit,
    };
    touch_heartbeat(&heartbeat);
    info!(holder, "serving");
    tokio::select! {
        biased;
        waited = interrupt => {
            waited?;
            Ok(Finish::Interrupted)
        },
        finish = poll_rounds(&mut session, &pg, &engine, &holder, rounds, &audits, &heartbeat) => Ok(finish),
    }
}


/// Removes a stale heartbeat file before the settings watch starts; a refusal stops the start.
pub fn remove_heartbeat(settings: &ServiceSettings) -> Result<(), core_config::heartbeat::HeartbeatError> {
    settings
        .heartbeat_file
        .iter()
        .try_for_each(|path| remove_stale(path, &[&settings.pg_settings, &settings.audit_file]))
}


/// The exit code of a finished run: 0 after an interrupt, `ROUND_CAP_EXIT_CODE` at the round cap, `FAILURE_EXIT_CODE` and one line on `out` for an error.
pub fn finish_code<Output: Write>(result: Result<Finish, Box<dyn Error>>, out: &mut Output) -> std::io::Result<u8> {
    match result {
        Ok(Finish::Interrupted) => Ok(0),
        Ok(Finish::RoundCap) => Ok(ROUND_CAP_EXIT_CODE),
        Err(failure) => writeln!(out, "{failure}").map(|()| FAILURE_EXIT_CODE),
    }
}
