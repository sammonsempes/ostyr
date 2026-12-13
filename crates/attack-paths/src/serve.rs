//! The `ostyr-attack-paths` service: one stored report per tenant on a schedule, until the interrupt wait resolves; logs on stderr.


use crate::ad::{apply_ad_tags, graph_from_snapshot};
use crate::error::{StoreError, TagsError, TenantError};
use crate::input::untouched;
use crate::model::{Graph, Limits, NodeKind, PathSet};
use crate::paths::paths_to_critical;
use crate::seal::{seal_tags, SEAL_COMMAND};
use crate::settings::{boxed_reload_audit, load_settings, open_attack_settings, pg_digest, AttackSettings, TenantEntry, MAX_INTERVAL_SECONDS};
use crate::snapshot::{read_snapshot_stable, SnapshotPolicy, SnapshotRead};
use crate::store::{store_report, StoreOutcome, MIGRATIONS, MIGRATION_NAMESPACE};
use crate::tags::load_tags_with;
use crate::types::{
    ComputeSpawn, Executor, HangupFn, Hangups, InterruptFn, InterruptWait, MidRead, RoundHooks, RoundResult, ServiceFuture, StopWatchFn, WaitFn,
};
use alerts::pg::pg_executor;
use alerts::types::RowFuture;
use core_audit::log::open_file_log;
use core_config::heartbeat::{
    beat_if_reached, next_verdict, next_wait, record_result, remove_stale, round_start, round_verdict, HeartbeatState, RoundRecord, StoreName,
    VerdictState, HEARTBEAT_PERIOD_SECONDS,
};
use core_config::parse::read_file;
use core_config::reload::{current_config, ReloadEngine};
use core_config::thread::{spawn_job_named, thread_refused};
use core_config::types::JobSpawnFn;
use core_config::watch::{stop_watcher, watch_files};
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::migrate::migrate;
use core_pg::scope::TenantScope;
use core_pg::settings::{parse_settings as parse_pg_settings, PgSettings};
use std::error::Error;
use std::fmt::Display;
use std::future::pending;
use std::io::{self, stderr, stdout};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use time::OffsetDateTime;
use tokio::sync::oneshot::{self, error::RecvError};
use tracing::{error, info, warn};


const USAGE: &str = "usage: ostyr-attack-paths <settings.yaml> | seal-tags [--reseal] <absolute file>";


const DEBOUNCE: Duration = Duration::from_millis(300);


const ROUNDS: u64 = 1_000_000_000;


const HEARTBEAT_PERIOD: Duration = Duration::from_secs(HEARTBEAT_PERIOD_SECONDS);


const MAX_WAIT_STEPS: u64 = MAX_INTERVAL_SECONDS.div_ceil(HEARTBEAT_PERIOD_SECONDS);


pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);


/// Characters of an error text that reach a log line; the rest is cut.
pub const MAX_LOG_CHARS: usize = 256;


pub const CUT_MARKER: &str = "...[cut]";


pub const CLASS_OUTCOME_UNKNOWN: &str = "store_outcome_unknown";


pub const CLASS_FAILED: &str = "tenant_failed";


pub const CLASS_COMPUTE_REFUSED: &str = "compute_refused";


pub const CLASS_COMPUTE_LOST: &str = "compute_lost";


pub const COMPUTE_THREAD: &str = "attack-compute";


pub const RELOAD_THREAD: &str = "attack-reload";


pub const CLASS_INPUT_CHANGED: &str = "input_changed";


pub const CLASS_INPUT_INCOMPLETE: &str = "input_incomplete";


pub const CLASS_INPUT_UNSEALED: &str = "input_unsealed";


pub const CLASS_INPUT_SEAL_MISMATCH: &str = "input_seal_mismatch";


pub const CLASS_INPUT_COUNT_MISMATCH: &str = "input_count_mismatch";


pub const CLASS_INPUT_BAD_CAPTURED: &str = "input_bad_captured";


pub const CLASS_INPUT_STALE: &str = "input_stale";


pub const CLASS_INPUT_FROM_FUTURE: &str = "input_from_future";


/// What the graph build and the tag file left out of one tenant's report, as counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphGaps {
    pub nodes: usize,
    pub edges: usize,
    pub graph_truncated: bool,
    pub incomplete_nodes: usize,
    pub skipped_tags: usize,
    pub seal_absent: bool,
    pub captured_absent: bool,
}


/// A tenant's computed graph and result, before it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Computed {
    pub graph: Graph,
    pub found: PathSet,
    pub gaps: GraphGaps,
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantReport {
    pub outcome: StoreOutcome,
    pub paths: usize,
    pub gaps: GraphGaps,
}


/// The text of an error with control characters escaped and at most `MAX_LOG_CHARS` characters, so no file name or peer text forges a log line.
pub fn safe_text(error: &dyn Display) -> String {
    let text = error.to_string();
    let escaped: String = text.escape_debug().collect();
    let cut = escaped.chars().count() > MAX_LOG_CHARS;
    let shown: String = escaped.chars().take(MAX_LOG_CHARS).collect();
    if cut {
        format!("{shown}{CUT_MARKER}")
    } else {
        shown
    }
}


pub fn pause(duration: Duration) -> Pin<Box<dyn std::future::Future<Output = ()>>> {
    Box::pin(tokio::time::sleep(duration))
}


#[cfg(unix)]
pub fn listen_for_signals() -> io::Result<InterruptWait> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    Ok(Box::pin(async move {
        tokio::select! {
            _ = terminate.recv() => Ok(()),
            _ = interrupt.recv() => Ok(()),
        }
    }))
}


#[cfg(not(unix))]
pub fn listen_for_signals() -> io::Result<InterruptWait> {
    Ok(Box::pin(tokio::signal::ctrl_c()))
}


#[cfg(unix)]
pub fn listen_for_hangups() -> io::Result<Hangups> {
    signal_hook::iterator::Signals::new([signal_hook::consts::SIGHUP])
}


#[cfg(not(unix))]
pub fn listen_for_hangups() -> io::Result<Hangups> {
    Ok(Hangups)
}


/// The SIGHUP reload thread: dropping the guard closes the stream and joins the thread, so a reload in flight ends before the service returns.
#[cfg(unix)]
pub struct ReloadThread {
    pub handle: signal_hook::iterator::Handle,
    pub worker: Option<std::thread::JoinHandle<()>>,
}


#[cfg(unix)]
impl Drop for ReloadThread {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(worker) = self.worker.take() {
            if worker.join().is_err() {
                error!("the reload thread panicked");
            }
        }
    }
}


/// Starts reading the SIGHUP stream registered at the very start of `start`: a hangup that arrived before the engine existed is reloaded now.
#[cfg(unix)]
pub fn keep_hangups(mut stream: Hangups, engine: &Arc<ReloadEngine<AttackSettings>>, spawn: JobSpawnFn) -> io::Result<ReloadThread> {
    let handle = stream.handle();
    let shared = Arc::clone(engine);
    let job: Box<dyn FnOnce() + Send + 'static> = Box::new(move || {
        stream.forever().for_each(|received| {
            let outcome = core_config::reload::reload(&shared);
            tracing::debug!(received, ?outcome, "reload after signal");
        });
    });
    spawn(RELOAD_THREAD, job).map(|worker| ReloadThread {
        handle,
        worker: Some(worker),
    })
}


#[cfg(not(unix))]
pub struct NoSignals;


#[cfg(not(unix))]
pub fn keep_hangups(_stream: Hangups, _engine: &Arc<ReloadEngine<AttackSettings>>, _spawn: JobSpawnFn) -> io::Result<NoSignals> {
    Ok(NoSignals)
}


pub async fn run(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    match arguments.split_first() {
        Some((command, rest)) if command == SEAL_COMMAND => Ok(seal_tags(rest, &mut stdout())?),
        _ => serve_settings(arguments).await,
    }
}


pub async fn serve_settings(arguments: &[String]) -> Result<(), Box<dyn Error>> {
    let settings_file = match arguments {
        [file] => Ok(file),
        _ => Err(USAGE),
    }?;
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_writer(stderr).with_ansi(false).finish())?;
    start(Path::new(settings_file), ROUNDS, listen_for_signals, listen_for_hangups, pause).await
}


/// The interrupt and the SIGHUP stream are armed before the first file is read; the migration and every round run to their end once begun.
pub async fn start(settings_file: &Path, rounds: u64, interrupt: InterruptFn, hangup: HangupFn, wait: WaitFn) -> Result<(), Box<dyn Error>> {
    start_spawning(settings_file, rounds, interrupt, hangup, wait, spawn_job_named).await
}


/// `start` with the reload thread spawn injected; a refusal stops the file watch and fails the start, never a run without SIGHUP.
pub async fn start_spawning(
    settings_file: &Path,
    rounds: u64,
    interrupt: InterruptFn,
    hangup: HangupFn,
    wait: WaitFn,
    spawn: JobSpawnFn,
) -> Result<(), Box<dyn Error>> {
    let mut interrupted = interrupt()?;
    let hangups = hangup()?;
    let baseline = load_settings(settings_file)?;
    baseline
        .heartbeat_file
        .iter()
        .try_for_each(|path| remove_stale(path, &[settings_file, &baseline.pg_settings, &baseline.audit_file]))?;
    let pg_file = baseline.pg_settings.clone();
    let pg_text = read_file(&pg_file)?;
    let pg = parse_pg_settings(&pg_text, &pg_file.display().to_string())?;
    let audit_log = open_file_log(&baseline.audit_file)?;
    let engine = Arc::new(open_attack_settings(
        settings_file,
        baseline,
        pg_digest(&pg_text),
        boxed_reload_audit(audit_log),
    )?);
    let settings_watch = watch_files(Arc::clone(&engine), &[settings_file.to_path_buf(), pg_file], DEBOUNCE)?;
    match keep_hangups(hangups, &engine, spawn) {
        Ok(_reloads) => {
            let stop_watch: StopWatchFn = Box::new(move || stop_watcher(settings_watch));
            serve_then_quiesce(stop_watch, rounds, &engine, &pg, wait, interrupt, &mut interrupted).await
        }
        Err(refused) => {
            stop_watcher(settings_watch);
            Err(thread_refused(RELOAD_THREAD, refused).into())
        }
    }
}


/// Serves, then stops the file watch (its thread is joined) and takes the reload gate, so a reload in flight ends and is audited before the return.
pub async fn serve_then_quiesce(
    stop_watch: StopWatchFn,
    rounds: u64,
    engine: &ReloadEngine<AttackSettings>,
    pg: &PgSettings,
    wait: WaitFn,
    interrupt: InterruptFn,
    interrupted: &mut InterruptWait,
) -> Result<(), Box<dyn Error>> {
    let served = serve(rounds, engine, pg, wait, interrupt, interrupted).await;
    stop_watch();
    drop(engine.gate.lock().unwrap_or_else(PoisonError::into_inner));
    served
}


pub async fn serve(
    rounds: u64,
    engine: &ReloadEngine<AttackSettings>,
    pg: &PgSettings,
    wait: WaitFn,
    interrupt: InterruptFn,
    interrupted: &mut InterruptWait,
) -> Result<(), Box<dyn Error>> {
    let migration: ServiceFuture<'_> = Box::pin(async {
        migrate_store(pg).await?;
        Ok(())
    });
    let stopped = run_until_interrupt("migration", migration, interrupt, interrupted).await?;
    if stopped {
        Ok(())
    } else {
        let tenants = current_config(engine).tenants.len();
        info!(tenants, "serving");
        let mut heartbeat = Heartbeat {
            path: current_config(engine).heartbeat_file.clone(),
            state: HeartbeatState::default(),
            verdict: VerdictState::default(),
        };
        touch_heartbeat(&mut heartbeat);
        run_rounds(rounds, engine, pg, wait, interrupt, interrupted, &mut heartbeat).await
    }
}


pub async fn migrate_store(pg: &PgSettings) -> Result<Vec<String>, PgError> {
    let client = connect(pg).await?;
    migrate(&client, MIGRATION_NAMESPACE, &MIGRATIONS, Duration::from_secs(pg.statement_timeout_secs)).await
}


/// Runs the future on its own runtime, then gives a blocking task `grace` to finish before it is abandoned.
pub fn block_on_with_grace(future: ServiceFuture<'_>, grace: Duration) -> Result<(), Box<dyn Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let result = runtime.block_on(future);
    runtime.shutdown_timeout(grace);
    result
}


/// How work in flight ended when raced against the first interrupt.
pub enum End {
    Finished(Result<(), Box<dyn Error>>),
    Interrupted(io::Result<()>),
}


/// After the first interrupt the work runs to its end; a later interrupt is logged and ignored, nothing cuts it.
pub async fn finish(what: &str, work: &mut ServiceFuture<'_>, interrupt: InterruptFn) -> Result<(), Box<dyn Error>> {
    let mut second = interrupt().unwrap_or_else(|failure| {
        warn!(%failure, "no second interrupt can be armed");
        Box::pin(pending())
    });
    info!(what, "interrupt received, finishing the work in flight");
    tokio::select! {
        biased;
        finished = &mut *work => finished,
        _ = &mut second => {
            warn!(what, "stop already in progress, the work in flight runs to its end");
            work.await
        }
    }
}


/// The work raced against the interrupt; the answer is whether the interrupt ended the service.
pub async fn run_until_interrupt(
    what: &str,
    mut work: ServiceFuture<'_>,
    interrupt: InterruptFn,
    interrupted: &mut InterruptWait,
) -> Result<bool, Box<dyn Error>> {
    let ended = tokio::select! {
        biased;
        result = &mut work => End::Finished(result),
        waited = &mut *interrupted => End::Interrupted(waited),
    };
    match ended {
        End::Finished(result) => result.map(|()| false),
        End::Interrupted(waited) => {
            let result = finish(what, &mut work, interrupt).await;
            result?;
            waited?;
            Ok(true)
        }
    }
}


/// The heartbeat file of the service and the state of its touches; no path means no heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub path: Option<PathBuf>,
    pub state: HeartbeatState,
    pub verdict: VerdictState,
}


/// One touch of the heartbeat file, if one is configured and the last round reached PostgreSQL; a failure is logged on change and never stops the service.
pub fn touch_heartbeat(heartbeat: &mut Heartbeat) {
    if let Some(path) = &heartbeat.path {
        heartbeat.state = beat_if_reached(path, SystemTime::now(), heartbeat.state, heartbeat.verdict.verdict);
    }
}


/// Waits the interval in steps of at most `HEARTBEAT_PERIOD`, touching after each step whatever the live interval; the answer is whether the interrupt ended it.
pub async fn wait_beating(wait: WaitFn, interval: Duration, interrupted: &mut InterruptWait, heartbeat: &mut Heartbeat) -> io::Result<bool> {
    let mut elapsed = Duration::ZERO;
    let mut stopped = false;
    for _step in 0..MAX_WAIT_STEPS {
        if !stopped && elapsed < interval {
            let step = (interval - elapsed).min(HEARTBEAT_PERIOD);
            let waited = tokio::select! {
                biased;
                waited = &mut *interrupted => Some(waited),
                () = wait(step) => None,
            };
            stopped = waited.transpose()?.is_some();
            elapsed += step;
            if !stopped {
                touch_heartbeat(heartbeat);
            }
        }
    }
    Ok(stopped)
}


/// A failed round is logged and the next one waits for the interval, so a broken database never makes a hot loop; a round that reached PostgreSQL touches the heartbeat, one that did not pauses it and retries within `UNREACHED_RETRY_SECONDS`.
pub async fn run_rounds(
    rounds: u64,
    engine: &ReloadEngine<AttackSettings>,
    pg: &PgSettings,
    wait: WaitFn,
    interrupt: InterruptFn,
    interrupted: &mut InterruptWait,
    heartbeat: &mut Heartbeat,
) -> Result<(), Box<dyn Error>> {
    run_rounds_with(
        &RoundHooks {
            spawn: &spawn_job_named,
            wait,
            interrupt,
        },
        rounds,
        engine,
        pg,
        interrupted,
        heartbeat,
    )
    .await
}


/// `run_rounds` with the compute thread spawn injected.
pub async fn run_rounds_with(
    hooks: &RoundHooks<'_>,
    rounds: u64,
    engine: &ReloadEngine<AttackSettings>,
    pg: &PgSettings,
    interrupted: &mut InterruptWait,
    heartbeat: &mut Heartbeat,
) -> Result<(), Box<dyn Error>> {
    let mut stopped = false;
    let mut done = 0;
    while !stopped && done < rounds.min(ROUNDS) {
        let live = current_config(engine);
        let record = Mutex::new(round_start());
        let round: ServiceFuture<'_> = Box::pin(async {
            report(&one_round_recorded_with(hooks.spawn, pg, &live, &record).await);
            Ok(())
        });
        stopped = run_until_interrupt("round", round, hooks.interrupt, interrupted).await?;
        done += 1;
        if !stopped {
            let finished = *record.lock().unwrap_or_else(PoisonError::into_inner);
            heartbeat.verdict = next_verdict(heartbeat.verdict, round_verdict(&finished, heartbeat.verdict.verdict));
            touch_heartbeat(heartbeat);
            let next = current_config(engine);
            let interval = next_wait(heartbeat.verdict.verdict, Duration::from_secs(next.interval_seconds));
            stopped = wait_beating(hooks.wait, interval, interrupted, heartbeat).await?;
        }
    }
    Ok(())
}


/// Reads the snapshot and the tag file through handles checked as regular files, builds the graph and searches it; the users and workstations are the entry points.
pub fn compute(entry: &TenantEntry, limits: Limits, now: OffsetDateTime) -> Result<Computed, TenantError> {
    compute_with(entry, limits, untouched, now)
}


/// `compute` with a hook run after each file was read, so a test changes a file at that exact point.
pub fn compute_with(entry: &TenantEntry, limits: Limits, mid_read: MidRead, now: OffsetDateTime) -> Result<Computed, TenantError> {
    let policy = SnapshotPolicy {
        require_seal: entry.require_seal,
        max_age_seconds: entry.max_snapshot_age_seconds,
        now,
    };
    let SnapshotRead {
        snapshot,
        seal_absent,
        captured_absent,
    } = read_snapshot_stable(&entry.snapshot_file, mid_read, &policy)?;
    snapshot.bounds.first().map_or(Ok(()), |hit| {
        Err(TenantError::SnapshotBound {
            bound: hit.bound,
            observed: hit.observed,
            limit: hit.limit,
        })
    })?;
    let mut built = graph_from_snapshot(&snapshot);
    built
        .graph
        .nodes
        .iter_mut()
        .for_each(|node| node.entry_point = matches!(node.kind, NodeKind::User | NodeKind::Workstation));
    let tags = load_tags_with(&entry.tags_file, mid_read)?;
    let skipped_tags = apply_ad_tags(&mut built, &tags)?.len();
    let mut found = paths_to_critical(&built.graph, limits)?;
    found.truncated |= built.truncated;
    let gaps = GraphGaps {
        nodes: built.graph.nodes.len(),
        edges: built.graph.edges.len(),
        graph_truncated: built.truncated,
        incomplete_nodes: built.incomplete.len(),
        skipped_tags,
        seal_absent,
        captured_absent,
    };
    Ok(Computed {
        graph: built.graph,
        found,
        gaps,
    })
}


/// One tenant: the read and search on a named compute thread, then one stored report.
pub async fn tenant_round(exec: Executor<'_, '_>, entry: &TenantEntry, limits: Limits) -> Result<TenantReport, TenantError> {
    tenant_round_with(&spawn_job_named, exec, entry, limits).await
}


/// `tenant_round` with the compute thread spawn injected; a refused or lost thread is this tenant's named failure.
pub async fn tenant_round_with(
    spawn: ComputeSpawn<'_>,
    exec: Executor<'_, '_>,
    entry: &TenantEntry,
    limits: Limits,
) -> Result<TenantReport, TenantError> {
    let owned = entry.clone();
    let now = OffsetDateTime::now_utc();
    let (sender, receiver) = oneshot::channel::<Result<Computed, TenantError>>();
    let job = Box::new(move || note_delivery(sender.send(compute(&owned, limits, now)).is_ok()));
    spawn(COMPUTE_THREAD, job).map_err(|error| {
        let refused = thread_refused(COMPUTE_THREAD, error);
        TenantError::ComputeRefused {
            thread: refused.thread,
            kind: refused.kind,
        }
    })?;
    let computed = receiver.await.map_err(compute_lost)??;
    let outcome = store_report(exec, &entry.tenant, &computed.graph, &computed.found, now).await?;
    Ok(TenantReport {
        outcome,
        paths: computed.found.paths.len(),
        gaps: computed.gaps,
    })
}


/// A result nobody reads (the waiting future was dropped) is logged, never discarded silently.
pub fn note_delivery(delivered: bool) {
    if !delivered {
        warn!("a compute result was dropped, nobody waits for it");
    }
}


/// The compute thread ended without sending: it panicked; no panic text reaches `tracing`, the default panic hook still prints it to stderr.
pub fn compute_lost(_closed: RecvError) -> TenantError {
    warn!("the compute thread ended without a result");
    TenantError::ComputeLost
}


/// One connection, then every tenant in turn; a tenant that fails is recorded and the others still run.
pub async fn one_round(pg: &PgSettings, live: &AttackSettings) -> RoundResult {
    one_round_recorded(pg, live, &Mutex::new(round_start())).await
}


/// Notes the result of one PostgreSQL statement in the round record.
pub fn note_statement<Value, Failure>(record: &Mutex<RoundRecord>, result: &Result<Value, Failure>) {
    record_result(&mut record.lock().unwrap_or_else(PoisonError::into_inner), StoreName::Pg, result);
}


/// The executor that notes every statement result in the round record, whatever the answer.
pub fn recording_executor<'a>(
    inner: impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a,
    record: &'a Mutex<RoundRecord>,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    move |scope, sql, params| -> RowFuture<'a> {
        let pending = inner(scope, sql, params);
        Box::pin(async move {
            let result = pending.await;
            note_statement(record, &result);
            result
        })
    }
}


/// `one_round` that records a refused connect and every statement result; a tenant refused before any store call records nothing.
pub async fn one_round_recorded(pg: &PgSettings, live: &AttackSettings, record: &Mutex<RoundRecord>) -> RoundResult {
    one_round_recorded_with(&spawn_job_named, pg, live, record).await
}


/// `one_round_recorded` with the compute thread spawn injected.
pub async fn one_round_recorded_with(spawn: ComputeSpawn<'_>, pg: &PgSettings, live: &AttackSettings, record: &Mutex<RoundRecord>) -> RoundResult {
    let client = connect(pg).await.inspect_err(|_| note_statement::<(), ()>(record, &Err(())))?;
    let exec = recording_executor(pg_executor(&client, Duration::from_secs(live.deadline_seconds)), record);
    let limits = Limits {
        max_depth: live.max_depth,
        max_paths: live.max_paths,
    };
    let mut runs = Vec::new();
    for entry in &live.tenants {
        runs.push((entry.tenant.clone(), tenant_round_with(spawn, &exec, entry, limits).await));
    }
    Ok(runs)
}


/// A store call whose answer was lost or unreadable may have committed: only a server error or a timeout before the commit is a plain failure.
pub fn failure_class(failure: &TenantError) -> &'static str {
    match failure {
        TenantError::SnapshotChanged | TenantError::Tags(TagsError::Changed) => CLASS_INPUT_CHANGED,
        TenantError::Tags(TagsError::Incomplete | TagsError::Altered | TagsError::CarriageReturn) => CLASS_INPUT_INCOMPLETE,
        TenantError::InputUnsealed => CLASS_INPUT_UNSEALED,
        TenantError::InputSealMismatch => CLASS_INPUT_SEAL_MISMATCH,
        TenantError::InputCountMismatch => CLASS_INPUT_COUNT_MISMATCH,
        TenantError::InputBadCaptured => CLASS_INPUT_BAD_CAPTURED,
        TenantError::InputStale => CLASS_INPUT_STALE,
        TenantError::InputFromFuture => CLASS_INPUT_FROM_FUTURE,
        TenantError::ComputeRefused { .. } => CLASS_COMPUTE_REFUSED,
        TenantError::ComputeLost => CLASS_COMPUTE_LOST,
        TenantError::Store(StoreError::Store(PgError::Server { .. } | PgError::StatementTimeout { .. } | PgError::ConnectTimeout { .. })) => {
            CLASS_FAILED
        }
        TenantError::Store(StoreError::Store(_) | StoreError::BadRow) => CLASS_OUTCOME_UNKNOWN,
        _ => CLASS_FAILED,
    }
}


/// A fixed category of a store failure for the log line; empty for a failure that never reached the store.
pub fn store_cause(failure: &TenantError) -> &'static str {
    match failure {
        TenantError::Store(StoreError::Store(PgError::ClientDeadline { .. })) => "client_deadline",
        TenantError::Store(StoreError::Store(PgError::StatementTimeout { .. })) => "statement_timeout",
        TenantError::Store(StoreError::Store(PgError::Server { .. })) => "server_error",
        TenantError::Store(StoreError::Store(PgError::ConnectTimeout { .. })) => "connect_timeout",
        TenantError::Store(StoreError::Store(_)) => "database",
        TenantError::Store(StoreError::BadRow) => "bad_answer",
        _ => "none",
    }
}


pub fn report(result: &RoundResult) {
    match result {
        Ok(runs) => runs.iter().for_each(|(tenant, run)| report_tenant(tenant, run)),
        Err(failure) => {
            let text = safe_text(failure);
            error!(failure = text.as_str(), "round failed before any tenant ran");
        }
    }
}


pub fn report_tenant(tenant: &str, run: &Result<TenantReport, TenantError>) {
    match run {
        Ok(done) => {
            let status = match done.outcome {
                StoreOutcome::Stored { id } => format!("stored id={id}"),
                StoreOutcome::AlreadyStored { id } => format!("unchanged id={id}"),
            };
            let (paths, gaps) = (done.paths, &done.gaps);
            let (nodes, edges) = (gaps.nodes, gaps.edges);
            info!(tenant, status = status.as_str(), paths, nodes, edges, "attack path report");
            report_gaps(tenant, gaps);
        }
        Err(failure) => {
            let text = safe_text(failure);
            let class = failure_class(failure);
            let cause = store_cause(failure);
            error!(tenant, class, cause, failure = text.as_str(), "attack path report failed");
        }
    }
}


/// One `warn!` when the graph was cut or incomplete, or a tag named an entry that was cut: the stored report is marked truncated too.
pub fn report_gaps(tenant: &str, gaps: &GraphGaps) {
    let (truncated, incomplete, skipped) = (gaps.graph_truncated, gaps.incomplete_nodes, gaps.skipped_tags);
    if truncated || incomplete > 0 || skipped > 0 {
        warn!(tenant, truncated, incomplete, skipped, "incomplete graph, report marked truncated");
    }
    if gaps.seal_absent || gaps.captured_absent {
        let (seal, captured) = (absence(gaps.seal_absent), absence(gaps.captured_absent));
        warn!(tenant, seal, captured, "snapshot accepted without a seal or capture time");
    }
}


/// The log word of a check the tenant went without: `absent`, or `ok`.
pub fn absence(missing: bool) -> &'static str {
    if missing {
        "absent"
    } else {
        "ok"
    }
}
