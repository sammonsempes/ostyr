use crate::agent_asset::{
    admit_write, agent_observation, descriptive_of, rate_standing, release_slot, shorten_slot, Admission, FieldRefusal, RateState,
    CMDB_WRITE_INTERVAL_SECONDS, MAX_TRACKED_AGENTS,
};
use crate::types::{ClockFn, CmdbEngine, Tally, WriteFn};
use cmdb::alerting::{reconcile_with_alerts, AlertCounts};
use cmdb::error::{CmdbError, StoreError};
use cmdb::model::{Event, Limits, Observation, Stored};
use cmdb::pg::pg_executor;
use cmdb::types::TruthMap;
use core_config::reload::current_config;
use core_pg::connect::connect;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use core_pg::settings::PgSettings;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::thread::{Builder as ThreadBuilder, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio_postgres::Client;
use tracing::{info, warn};


pub const CMDB_QUEUE_CAPACITY: usize = 256;


pub const CMDB_CONNECT_BACKOFF_SECONDS: u64 = 30;


pub const CMDB_CONNECT_CEILING_SECONDS: u64 = 5;


pub const CMDB_LOG_INTERVAL_SECONDS: u64 = 60;


pub const MAX_WARN_ENTRIES: usize = 4_096;


pub const WORKER_NAME: &str = "cmdb-agent-writer";


pub const DISABLED: &str = "cmdb writer disabled";


pub const ENABLED: &str = "cmdb writer enabled";


static CLOCK_START: LazyLock<Instant> = LazyLock::new(Instant::now);


pub struct CmdbJob {
    pub scope: TenantScope,
    pub agent: String,
    pub observation: Observation,
    pub taken_secs: u64,
}


#[derive(Default)]
pub struct Held {
    pub live: Option<(PgSettings, Client)>,
}


#[derive(Debug, Default, PartialEq, Eq)]
pub struct WriteReport {
    pub created: bool,
    pub alerts: usize,
}


#[derive(Debug)]
pub enum WriteFailure {
    Connect(PgError),
    Store(StoreError),
}


#[derive(Default)]
pub struct CmdbShared {
    pub queued: Mutex<BTreeMap<String, usize>>,
    pub counters: Mutex<Tally>,
    pub warned: Mutex<BTreeMap<(String, &'static str), u64>>,
    pub rate: Mutex<RateState>,
}


pub struct CmdbFront {
    pub sender: SyncSender<CmdbJob>,
    pub shared: Arc<CmdbShared>,
    pub clock: Arc<ClockFn>,
    pub enabled: bool,
}


pub struct WorkerEnv {
    pub shared: Arc<CmdbShared>,
    pub engine: Arc<CmdbEngine>,
    pub write: Box<WriteFn>,
    pub clock: Arc<ClockFn>,
}


#[derive(Default)]
pub struct WorkerState {
    pub held: Held,
    pub backoff_until: u64,
    pub last_logged: u64,
}


pub struct Offer<'a> {
    pub tenant: &'a str,
    pub agent: &'a str,
    pub event: &'a [u8],
    pub stored_nanos: u64,
}


/// Seconds on a monotonic clock that starts one write interval in, so a shortened slot never underflows.
pub fn monotonic_seconds() -> u64 {
    CLOCK_START.elapsed().as_secs().saturating_add(CMDB_WRITE_INTERVAL_SECONDS)
}


pub fn rate_lock(shared: &CmdbShared) -> MutexGuard<'_, RateState> {
    shared.rate.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn micros_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX))
}


pub fn bump(counters: &Mutex<Tally>, name: &str, amount: u64) {
    *counters
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(name.to_owned())
        .or_insert(0) += amount;
}


pub fn counter_value(shared: &CmdbShared, name: &str) -> u64 {
    shared
        .counters
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(name)
        .copied()
        .unwrap_or(0)
}


pub fn counters_text(shared: &CmdbShared) -> String {
    shared
        .counters
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .map(|(name, amount)| format!("{name}={amount}"))
        .collect::<Vec<_>>()
        .join(" ")
}


pub fn queued_for(shared: &CmdbShared, tenant: &str) -> usize {
    shared
        .queued
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(tenant)
        .copied()
        .unwrap_or(0)
}


pub fn queue_up(shared: &CmdbShared, tenant: &str) {
    *shared
        .queued
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(tenant.to_owned())
        .or_insert(0) += 1;
}


pub fn queue_down(shared: &CmdbShared, tenant: &str) {
    let mut queued = shared.queued.lock().unwrap_or_else(PoisonError::into_inner);
    let left = queued.get(tenant).copied().unwrap_or(0).saturating_sub(1);
    if left == 0 {
        queued.remove(tenant);
    } else {
        queued.insert(tenant.to_owned(), left);
    }
}


/// True once per tenant and reason per interval; a table at its cap is cleared first, so memory stays bounded.
pub fn warn_due(shared: &CmdbShared, tenant: &str, reason: &'static str, now_secs: u64) -> bool {
    let mut warned = shared.warned.lock().unwrap_or_else(PoisonError::into_inner);
    if warned.len() >= MAX_WARN_ENTRIES {
        warned.clear();
    }
    let key = (tenant.to_owned(), reason);
    let due = warned
        .get(&key)
        .is_none_or(|last| now_secs.saturating_sub(*last) >= CMDB_WRITE_INTERVAL_SECONDS);
    if due {
        warned.insert(key, now_secs);
    }
    due
}


pub fn warn_refusal(shared: &CmdbShared, tenant: &str, reason: &'static str, now_secs: u64) {
    if warn_due(shared, tenant, reason, now_secs) {
        warn!(tenant, reason, "cmdb agent write refused");
    }
}


/// Names the victim tenant with its count, its share and the tenant count; never an agent id.
pub fn warn_rate_refusal(shared: &CmdbShared, rate: &RateState, tenant: &str, reason: &'static str, now_secs: u64) {
    if warn_due(shared, tenant, reason, now_secs) {
        let standing = rate_standing(rate, tenant);
        let (count, share, tenants) = (standing.count, standing.share, standing.tenants);
        warn!(tenant, reason, count, share, tenants, "cmdb agent rate refused");
    }
}


pub fn failure_name(failure: &WriteFailure) -> &'static str {
    match failure {
        WriteFailure::Connect(_) | WriteFailure::Store(StoreError::Pg(_)) => "cmdb_database",
        WriteFailure::Store(StoreError::CapReached { .. }) => "cmdb_cap_reached",
        WriteFailure::Store(StoreError::TooManyRows { .. }) => "cmdb_full",
        WriteFailure::Store(StoreError::Cmdb(CmdbError::IdCollision { .. })) => "cmdb_id_collision",
        WriteFailure::Store(_) => "cmdb_refused",
    }
}


/// The connect deadline never exceeds `CMDB_CONNECT_CEILING_SECONDS`.
pub fn bounded_settings(settings: &PgSettings) -> PgSettings {
    PgSettings {
        connect_timeout_secs: settings.connect_timeout_secs.min(CMDB_CONNECT_CEILING_SECONDS),
        ..settings.clone()
    }
}


pub fn created_in(events: &[Event]) -> bool {
    events.iter().any(|event| matches!(event, Event::Created { .. }))
}


pub async fn reconcile_on(client: &Client, statement_secs: u64, job: &CmdbJob) -> Result<(Stored, AlertCounts), StoreError> {
    let executor = pg_executor(client, Duration::from_secs(statement_secs));
    reconcile_with_alerts(
        &executor,
        &job.scope,
        &job.observation,
        &TruthMap::default(),
        &Limits::default(),
        micros_now(),
    )
    .await
}


/// One connection at a time, kept while the settings are equal, dropped after a database failure, and replaced once if a held one is closed.
pub async fn write_async(held: &mut Held, pg: &PgSettings, job: &CmdbJob) -> Result<WriteReport, WriteFailure> {
    let bounded = bounded_settings(pg);
    let reusable = held.live.take().filter(|(settings, _)| *settings == bounded);
    let reused = reusable.is_some();
    let (settings, client) = match reusable {
        Some(pair) => pair,
        None => (bounded.clone(), connect(&bounded).await.map_err(WriteFailure::Connect)?),
    };
    let first = reconcile_on(&client, bounded.statement_timeout_secs, job).await;
    let retry = reused && matches!(first, Err(StoreError::Pg(_))) && client.is_closed();
    let (result, kept) = if retry {
        let fresh = connect(&bounded).await.map_err(WriteFailure::Connect)?;
        let second = reconcile_on(&fresh, bounded.statement_timeout_secs, job).await;
        (second, fresh)
    } else {
        (first, client)
    };
    if !matches!(result, Err(StoreError::Pg(_))) {
        held.live = Some((settings, kept));
    }
    result
        .map(|(stored, counts)| WriteReport {
            created: created_in(&stored.outcome.events),
            alerts: counts.inserted,
        })
        .map_err(WriteFailure::Store)
}


pub fn pg_write(runtime: &Runtime, held: &mut Held, pg: &PgSettings, job: &CmdbJob) -> Result<WriteReport, WriteFailure> {
    runtime.block_on(write_async(held, pg, job))
}


pub fn log_counters(env: &WorkerEnv, state: &mut WorkerState, now_secs: u64) {
    if now_secs.saturating_sub(state.last_logged) >= CMDB_LOG_INTERVAL_SECONDS {
        state.last_logged = now_secs;
        let counters = counters_text(&env.shared);
        info!(%counters, "cmdb agent writer counters");
    }
}


pub fn record_failure(env: &WorkerEnv, state: &mut WorkerState, tenant: &str, failure: &WriteFailure) {
    let now_secs = (env.clock)();
    let name = failure_name(failure);
    bump(&env.shared.counters, name, 1);
    warn_refusal(&env.shared, tenant, name, now_secs);
    if matches!(failure, WriteFailure::Connect(_)) {
        state.backoff_until = now_secs.saturating_add(CMDB_CONNECT_BACKOFF_SECONDS);
    }
}


/// True when the failure was a database or connect failure, so the slot is shortened.
pub fn run_write(env: &WorkerEnv, runtime: &Runtime, state: &mut WorkerState, (pg, job): (&PgSettings, &CmdbJob)) -> bool {
    match (env.write)(runtime, &mut state.held, pg, job) {
        Ok(report) => {
            let name = if report.created { "cmdb_written" } else { "cmdb_updated" };
            bump(&env.shared.counters, name, 1);
            bump(&env.shared.counters, "cmdb_alerts", u64::try_from(report.alerts).unwrap_or(u64::MAX));
            false
        }
        Err(failure) => {
            record_failure(env, state, tenant_of(&job.scope), &failure);
            failure_name(&failure) == "cmdb_database"
        }
    }
}


/// A job the database could not take keeps its slot only until the connect backoff ends; never a removal.
pub fn give_back(shared: &CmdbShared, job: &CmdbJob) -> bool {
    shorten_slot(
        &mut rate_lock(shared),
        (tenant_of(&job.scope), &job.agent),
        job.taken_secs,
        CMDB_CONNECT_BACKOFF_SECONDS,
    )
}


/// One job: dropped when the section is gone or the last connect failed a moment ago, written otherwise.
pub fn handle_job(env: &WorkerEnv, runtime: &Runtime, state: &mut WorkerState, job: &CmdbJob) {
    let now_secs = (env.clock)();
    let settings = current_config(&env.engine);
    let transient = match settings.as_ref() {
        None => {
            bump(&env.shared.counters, "cmdb_dropped_disabled", 1);
            true
        }
        Some(_) if now_secs < state.backoff_until => {
            bump(&env.shared.counters, "cmdb_database_backoff", 1);
            true
        }
        Some(pg) => run_write(env, runtime, state, (pg, job)),
    };
    if transient {
        give_back(&env.shared, job);
    }
    queue_down(&env.shared, tenant_of(&job.scope));
    log_counters(env, state, now_secs);
}


pub fn worker_main(env: &WorkerEnv, runtime: &Runtime, receiver: &Receiver<CmdbJob>) {
    let mut state = WorkerState::default();
    receiver.iter().for_each(|job| handle_job(env, runtime, &mut state, &job));
}


pub fn build_runtime() -> io::Result<Runtime> {
    RuntimeBuilder::new_current_thread().enable_all().build()
}


pub fn spawn_worker(env: WorkerEnv, runtime: Runtime, receiver: Receiver<CmdbJob>) -> io::Result<JoinHandle<()>> {
    ThreadBuilder::new()
        .name(WORKER_NAME.to_owned())
        .spawn(move || worker_main(&env, &runtime, &receiver))
}


/// The front stays on the consume thread; the worker thread ends when the front is dropped.
pub fn start_writer(engine: Arc<CmdbEngine>, write: Box<WriteFn>, clock: Arc<ClockFn>, capacity: usize) -> io::Result<(CmdbFront, JoinHandle<()>)> {
    let (sender, receiver) = sync_channel(capacity);
    let shared = Arc::new(CmdbShared::default());
    let env = WorkerEnv {
        shared: Arc::clone(&shared),
        engine,
        write,
        clock: Arc::clone(&clock),
    };
    let front = CmdbFront {
        sender,
        shared,
        clock,
        enabled: false,
    };
    build_runtime()
        .and_then(|runtime| spawn_worker(env, runtime, receiver))
        .map(|handle| (front, handle))
}


/// A front with no worker: every offer is ignored.
pub fn idle_front() -> CmdbFront {
    let (sender, _receiver) = sync_channel(1);
    CmdbFront {
        sender,
        shared: Arc::new(CmdbShared::default()),
        clock: Arc::new(monotonic_seconds),
        enabled: false,
    }
}


pub fn notice_text(settings: &Option<PgSettings>) -> &'static str {
    match settings {
        Some(_) => ENABLED,
        None => DISABLED,
    }
}


pub fn log_notice(settings: &Option<PgSettings>) {
    let notice = notice_text(settings);
    info!(notice, "cmdb agent writer");
}


/// The apply hook: one notice per enabled/disabled change, none when a reload only edits the section.
pub fn log_notice_on_change(known: &AtomicBool, settings: &Option<PgSettings>) -> bool {
    let changed = known.swap(settings.is_some(), Ordering::SeqCst) != settings.is_some();
    if changed {
        log_notice(settings);
    }
    changed
}


/// Follows the reloaded section: a writer turned off forgets its rate state.
pub fn sync_front(front: &mut CmdbFront, settings: &Option<PgSettings>) {
    front.enabled = settings.is_some();
    if !front.enabled {
        *rate_lock(&front.shared) = RateState::default();
        front.shared.warned.lock().unwrap_or_else(PoisonError::into_inner).clear();
    }
}


pub fn count(tally: &mut Tally, name: &str, amount: u64) {
    *tally.entry(name.to_owned()).or_insert(0) += amount;
}


pub fn count_refused_fields(tally: &mut Tally, refused: &BTreeMap<&'static str, FieldRefusal>) {
    refused.keys().for_each(|name| count(tally, &format!("cmdb_field_refused_{name}"), 1));
}


/// Takes the job to the worker without ever waiting: a full queue gives the slot back.
pub fn queue_job(front: &CmdbFront, (tally, rate): (&mut Tally, &mut RateState), job: CmdbJob) {
    let tenant = tenant_of(&job.scope).to_owned();
    let agent = job.agent.clone();
    queue_up(&front.shared, &tenant);
    match front.sender.try_send(job) {
        Ok(()) => count(tally, "cmdb_queued", 1),
        Err(_) => {
            queue_down(&front.shared, &tenant);
            release_slot(rate, &tenant, &agent);
            count(tally, "cmdb_queue_full", 1);
            warn_refusal(&front.shared, &tenant, "cmdb_queue_full", (front.clock)());
        }
    }
}


pub fn build_job(tally: &mut Tally, scope: TenantScope, (offer, taken_secs): (&Offer, u64)) -> Option<CmdbJob> {
    let descriptive = descriptive_of(offer.event);
    count_refused_fields(tally, &descriptive.refused);
    match agent_observation(offer.agent, &descriptive, i128::from(offer.stored_nanos)) {
        Ok(observation) => Some(CmdbJob {
            scope,
            agent: offer.agent.to_owned(),
            observation,
            taken_secs,
        }),
        Err(_) => {
            count(tally, "cmdb_refused", 1);
            None
        }
    }
}


pub fn admit_and_queue(front: &mut CmdbFront, tally: &mut Tally, scope: TenantScope, offer: &Offer) {
    let queued = queued_for(&front.shared, offer.tenant);
    let now_secs = (front.clock)();
    let mut rate = rate_lock(&front.shared);
    match admit_write(&mut rate, offer.tenant, offer.agent, now_secs, queued) {
        Admission::TooSoon => {}
        Admission::TenantQueueFull => {
            count(tally, "cmdb_tenant_queue_full", 1);
            warn_refusal(&front.shared, offer.tenant, "cmdb_tenant_queue_full", now_secs);
        }
        Admission::RateShareFull => {
            count(tally, "cmdb_rate_share_full", 1);
            warn_rate_refusal(&front.shared, &rate, offer.tenant, "cmdb_rate_share_full", now_secs);
        }
        Admission::RateTableFull => {
            count(tally, "cmdb_rate_table_full", 1);
            warn_rate_refusal(&front.shared, &rate, offer.tenant, "cmdb_rate_table_full", now_secs);
        }
        Admission::Admit => {
            if let Some(job) = build_job(tally, scope, (offer, now_secs)) {
                queue_job(front, (tally, &mut rate), job);
            }
        }
    }
}


/// Called after the identity passed: nothing here touches the metric rows or the acknowledgement.
pub fn offer_agent(front: &mut CmdbFront, tally: &mut Tally, offer: &Offer) {
    if front.enabled {
        match tenant_scope(offer.tenant) {
            Ok(scope) => admit_and_queue(front, tally, scope, offer),
            Err(_) => count(tally, "cmdb_tenant_refused", 1),
        }
    }
}


/// One warning per cycle when the rate table refused an agent.
pub fn log_cycle(tally: &Tally) {
    let refused = tally.get("cmdb_rate_table_full").copied().unwrap_or(0);
    if refused > 0 {
        let max = MAX_TRACKED_AGENTS;
        warn!(refused, max, "cmdb agent rate table full");
    }
    let share_refused = tally.get("cmdb_rate_share_full").copied().unwrap_or(0);
    if share_refused > 0 {
        warn!(share_refused, "cmdb agent rate share full");
    }
}
