#[path = "calls_support/types.rs"]
mod agent_types;
mod common;


use agent_types::Calls;
use cmdb::error::{CmdbError, StoreError};
use common::types::TestResult;
use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use core_config::reload::{open_engine, reload, ReloadOutcome};
use core_pg::error::PgError;
use core_pg::scope::tenant_of;
use core_pg::settings::{parse_settings, settings_state, PgSettings};
use metrics_ingest::agent_asset::{
    admit_write, take_slot, Admission, RateState, CMDB_WRITE_INTERVAL_SECONDS, MAX_QUEUED_PER_TENANT, MAX_TRACKED_AGENTS,
};
use metrics_ingest::agent_writer::{
    bump, counter_value, failure_name, log_counters, log_cycle, log_notice, notice_text, offer_agent, queued_for, start_writer, sync_front, warn_due,
    warn_refusal, CmdbFront, CmdbJob, CmdbShared, Offer, WorkerEnv, WorkerState, WriteFailure, WriteReport, CMDB_CONNECT_BACKOFF_SECONDS,
    CMDB_LOG_INTERVAL_SECONDS, DISABLED, ENABLED, MAX_WARN_ENTRIES,
};
use metrics_ingest::consumer_settings::cmdb_state;
use metrics_ingest::types::{CmdbEngine, WriteFn};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{sleep, JoinHandle};
use std::time::Duration;


const STORED: u64 = 1_790_230_470_084_404_000;


const STORED_TEXT: &str = "2026-09-24T06:14:30.084404Z";


const WAIT_ATTEMPTS: usize = 20_000;


const WAIT_STEP: Duration = Duration::from_millis(1);


const GATE_GUARD: Duration = Duration::from_secs(30);


const PG_TEXT: &str = "host: db\ndatabase: ostyr\nuser: u\npassword_file: /p\nca_file: /c\n";


const EVENT: &str = r#"{"@timestamp":"2001-01-01T00:00:00Z","host":{"name":"web-1.lab","os":{"type":"linux","platform":"ubuntu","name":"Ubuntu 24.04 LTS","version":"24.04"}}}"#;


const START: u64 = 10_000;


const SMALL: usize = 3;


const SHARE_DIVISOR: usize = 3;


const LATER: u64 = 2;


const FLOOD: usize = 40;


const LONG_AGENT: usize = 300;


const CAPACITY: usize = 8;


const BIG_CAPACITY: usize = 256;


const PAIR: usize = 2;


const ONE_FULL: u64 = 1;


enum Script {
    Created,
    Updated,
    Connect,
    Store(StoreError),
}


struct Rig {
    front: Option<CmdbFront>,
    handle: Option<JoinHandle<()>>,
    release: Option<Sender<()>>,
    calls: Calls,
    started: Receiver<()>,
    shared: Arc<CmdbShared>,
    clock: Arc<AtomicU64>,
    settings: Arc<Mutex<Option<PgSettings>>>,
    engine: Arc<CmdbEngine>,
    script: Arc<Mutex<VecDeque<Script>>>,
    stalled: Arc<AtomicBool>,
}


impl Drop for Rig {
    fn drop(&mut self) {
        self.release.take();
        self.front.take();
        if let Some(handle) = self.handle.take() {
            if handle.join().is_err() {
                tracing::error!("the writer thread panicked");
            }
        }
    }
}


fn held<Item>(mutex: &Mutex<Item>) -> MutexGuard<'_, Item> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn pg() -> Result<PgSettings, Box<dyn std::error::Error>> {
    Ok(parse_settings(PG_TEXT, "pg.yaml")?)
}


fn engine_of(settings: &Arc<Mutex<Option<PgSettings>>>) -> Result<Arc<CmdbEngine>, Box<dyn std::error::Error>> {
    let source = Arc::clone(settings);
    let log = genesis_log(io::sink());
    let audit = Box::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) });
    let context = core_config::reload::ReloadContext {
        actor_id: "t".to_owned(),
        tenant: "all".to_owned(),
        module: "m".to_owned(),
        target: "t".to_owned(),
        request_id: "r".to_owned(),
    };
    let engine = open_engine(Box::new(move || Ok(held(&source).clone())), cmdb_state, Vec::new(), audit, context)?;
    Ok(Arc::new(engine))
}


fn write_fn(
    calls: &Calls,
    started: Sender<()>,
    script: &Arc<Mutex<VecDeque<Script>>>,
    gate: (Arc<Mutex<Receiver<()>>>, Arc<AtomicBool>),
) -> Box<WriteFn> {
    let log = Arc::clone(calls);
    let queue = Arc::clone(script);
    let (receiver, stalled) = gate;
    let signal = Mutex::new(started);
    Box::new(move |_runtime, _held, _pg, job: &CmdbJob| {
        let key = job.observation.keys.values().next().cloned().unwrap_or_else(|| "no-key".to_owned());
        held(&log).push((format!("{}/{key}", tenant_of(&job.scope)), job.observation.attributes.clone()));
        let waiting = signal.lock().is_ok_and(|sender| sender.send(()).is_ok()) && stalled.load(Ordering::SeqCst);
        if waiting && held(&receiver).recv_timeout(GATE_GUARD).is_err() {
            tracing::info!("the stalled write was released");
        }
        match held(&queue).pop_front().unwrap_or(Script::Created) {
            Script::Created => Ok(WriteReport { created: true, alerts: 1 }),
            Script::Updated => Ok(WriteReport::default()),
            Script::Connect => Err(WriteFailure::Connect(PgError::InvalidTenant)),
            Script::Store(error) => Err(WriteFailure::Store(error)),
        }
    })
}


fn rig(initial: Option<PgSettings>, capacity: usize, stalled: bool) -> Result<Rig, Box<dyn std::error::Error>> {
    let settings = Arc::new(Mutex::new(initial.clone()));
    let engine = engine_of(&settings)?;
    let calls: Calls = Arc::default();
    let script: Arc<Mutex<VecDeque<Script>>> = Arc::default();
    let (started_sender, started) = channel();
    let (release, gate) = channel();
    let flag = Arc::new(AtomicBool::new(stalled));
    let clock = Arc::new(AtomicU64::new(START));
    let ticking = Arc::clone(&clock);
    let write = write_fn(&calls, started_sender, &script, (Arc::new(Mutex::new(gate)), Arc::clone(&flag)));
    let (mut front, handle) = start_writer(Arc::clone(&engine), write, Arc::new(move || ticking.load(Ordering::SeqCst)), capacity)?;
    sync_front(&mut front, &initial);
    let shared = Arc::clone(&front.shared);
    Ok(Rig {
        front: Some(front),
        handle: Some(handle),
        release: Some(release),
        calls,
        started,
        shared,
        clock,
        settings,
        engine,
        script,
        stalled: flag,
    })
}


fn offer(rig: &mut Rig, tenant: &str, agent: &str, event: &str) -> Result<BTreeMap<String, u64>, Box<dyn std::error::Error>> {
    let mut tally = BTreeMap::new();
    let front = rig.front.as_mut().ok_or("no front")?;
    offer_agent(
        front,
        &mut tally,
        &Offer {
            tenant,
            agent,
            event: event.as_bytes(),
            stored_nanos: STORED,
        },
    );
    Ok(tally)
}


fn wait_idle(rig: &Rig, tenant: &str) -> TestResult {
    let settled = (0..WAIT_ATTEMPTS).any(|_| {
        let idle = queued_for(&rig.shared, tenant) == 0;
        if !idle {
            sleep(WAIT_STEP);
        }
        idle
    });
    assert!(settled, "the writer never went idle");
    Ok(())
}


fn calls_of(rig: &Rig) -> Vec<(String, BTreeMap<String, String>)> {
    held(&rig.calls).clone()
}


fn at(tally: &BTreeMap<String, u64>, name: &str) -> u64 {
    tally.get(name).copied().unwrap_or(0)
}


fn advance(rig: &Rig, seconds: u64) {
    rig.clock.fetch_add(seconds, Ordering::SeqCst);
}


#[test]
fn an_event_becomes_one_job_keyed_by_the_message_agent_with_the_stored_time() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    let hostile = r#"{"@timestamp":"1999-01-01T00:00:00Z","tenant":"evil","host":{"id":"EVIL","name":"web-1.lab"},"agent":{"id":"EVIL"}}"#;
    let tally = offer(&mut rig, "a", "agent-7", hostile)?;
    assert_eq!(at(&tally, "cmdb_queued"), 1);
    wait_idle(&rig, "a")?;
    let calls = calls_of(&rig);
    let (agent, attributes) = calls.first().ok_or("no call")?;
    assert_eq!(agent, "a/agent:agent-7");
    assert_eq!(attributes.get("agent.id").map(String::as_str), Some("agent-7"));
    assert_eq!(attributes.get("agent.last_seen").map(String::as_str), Some(STORED_TEXT));
    assert_eq!(attributes.get("host.name").map(String::as_str), Some("web-1.lab"));
    assert!(
        attributes.values().all(|value| !value.contains("EVIL") && !value.contains("1999")),
        "{attributes:?}"
    );
    assert_eq!(counter_value(&rig.shared, "cmdb_written"), 1);
    assert_eq!(counter_value(&rig.shared, "cmdb_alerts"), 1);
    Ok(())
}


#[test]
fn a_refused_field_is_counted_by_name_and_listed_never_written() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    let tally = offer(
        &mut rig,
        "a",
        "agent-7",
        r#"{"host":{"name":"<script>","os":{"type":"linux","platform":"x","name":"X","version":"1"}}}"#,
    )?;
    assert_eq!(at(&tally, "cmdb_field_refused_host.name"), 1);
    wait_idle(&rig, "a")?;
    let calls = calls_of(&rig);
    let (_, attributes) = calls.first().ok_or("no call")?;
    assert_eq!(attributes.get("agent.identity_refused").map(String::as_str), Some("host.name"));
    assert!(!attributes.contains_key("host.name"));
    assert!(attributes.values().all(|value| !value.contains("script")));
    Ok(())
}


#[test]
fn an_event_without_a_host_still_writes_the_asset_with_everything_refused() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    offer(&mut rig, "a", "agent-7", "not json")?;
    wait_idle(&rig, "a")?;
    let calls = calls_of(&rig);
    let (_, attributes) = calls.first().ok_or("no call")?;
    assert_eq!(attributes.get("agent.id").map(String::as_str), Some("agent-7"));
    assert!(!attributes.contains_key("host.name"));
    Ok(())
}


#[test]
fn many_events_in_an_interval_give_one_job_and_one_past_it_a_second() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    let queued: u64 = (0..FLOOD)
        .map(|_| offer(&mut rig, "a", "agent-7", EVENT).map(|tally| at(&tally, "cmdb_queued")))
        .sum::<Result<u64, _>>()?;
    assert_eq!(queued, 1);
    wait_idle(&rig, "a")?;
    advance(&rig, CMDB_WRITE_INTERVAL_SECONDS - 1);
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(calls_of(&rig).len(), 1);
    advance(&rig, 1);
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(calls_of(&rig).len(), PAIR);
    Ok(())
}


#[test]
fn a_failed_write_waits_for_the_next_interval_and_is_never_retried() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    held(&rig.script).push_back(Script::Store(StoreError::BadId));
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(calls_of(&rig).len(), 1);
    assert_eq!(counter_value(&rig.shared, "cmdb_refused"), 1);
    Ok(())
}


#[test]
fn a_second_agent_with_the_same_host_name_is_its_own_job() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    offer(&mut rig, "a", "agent-a", EVENT)?;
    wait_idle(&rig, "a")?;
    offer(&mut rig, "a", "agent-b", EVENT)?;
    wait_idle(&rig, "a")?;
    let agents: Vec<String> = calls_of(&rig).into_iter().map(|(agent, _)| agent).collect();
    assert_eq!(agents, ["a/agent:agent-a".to_owned(), "a/agent:agent-b".to_owned()]);
    Ok(())
}


#[test]
fn the_same_agent_in_another_tenant_is_a_separate_slot() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    offer(&mut rig, "a", "agent-7", EVENT)?;
    offer(&mut rig, "b", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    wait_idle(&rig, "b")?;
    let mut keys: Vec<String> = calls_of(&rig).into_iter().map(|(key, _)| key).collect();
    keys.sort();
    assert_eq!(keys, ["a/agent:agent-7".to_owned(), "b/agent:agent-7".to_owned()]);
    Ok(())
}


#[test]
fn a_tenant_the_database_grammar_refuses_queues_nothing() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    let tally = offer(&mut rig, "-x", "agent-7", EVENT)?;
    assert_eq!(at(&tally, "cmdb_tenant_refused"), 1);
    assert!(!tally.contains_key("cmdb_queued"));
    assert!(rig
        .front
        .as_ref()
        .ok_or("no front")?
        .shared
        .rate
        .lock()
        .map_err(|_| "poisoned")?
        .last
        .is_empty());
    Ok(())
}


#[test]
fn an_asset_id_over_the_cap_is_refused_and_counted() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    let long = "a".repeat(LONG_AGENT);
    let tally = offer(&mut rig, "a", &long, EVENT)?;
    assert_eq!(at(&tally, "cmdb_refused"), 1);
    assert!(!tally.contains_key("cmdb_queued"));
    Ok(())
}


#[test]
fn an_absent_section_queues_nothing_and_keeps_no_rate_state() -> TestResult {
    let mut rig = rig(None, CAPACITY, false)?;
    let tally = offer(&mut rig, "a", "agent-7", EVENT)?;
    assert!(tally.is_empty());
    assert!(rig
        .front
        .as_ref()
        .ok_or("no front")?
        .shared
        .rate
        .lock()
        .map_err(|_| "poisoned")?
        .last
        .is_empty());
    assert!(calls_of(&rig).is_empty());
    Ok(())
}


#[test]
fn a_disable_forgets_the_whole_rate_state_and_a_full_tenant_is_admitted_at_once_after_re_enable() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    let share = MAX_TRACKED_AGENTS / SHARE_DIVISOR;
    let front = rig.front.as_mut().ok_or("no front")?;
    take_slot(&mut held(&front.shared.rate), ("b".to_owned(), "only".to_owned()), START);
    (0..share).for_each(|index| take_slot(&mut held(&front.shared.rate), ("a".to_owned(), index.to_string()), START));
    assert_eq!(
        admit_write(&mut held(&front.shared.rate), "a", "fresh", START + 1, 0),
        Admission::RateShareFull
    );
    assert!(warn_due(&front.shared, "a", "cmdb_rate_share_full", START));
    sync_front(front, &None);
    assert!(held(&front.shared.warned).is_empty());
    assert!(warn_due(&front.shared, "a", "cmdb_rate_share_full", START + 1));
    assert!(held(&front.shared.rate).last.is_empty());
    assert!(held(&front.shared.rate).per_tenant.is_empty());
    assert_eq!(held(&front.shared.rate).next_expiry, 0);
    sync_front(front, &Some(pg()?));
    assert_eq!(
        admit_write(&mut held(&front.shared.rate), "a", "fresh", START + LATER, 0),
        Admission::Admit
    );
    Ok(())
}


#[test]
fn a_reload_turns_the_writer_on_and_off_and_off_forgets_the_rate_state() -> TestResult {
    let mut rig = rig(None, CAPACITY, false)?;
    *held(&rig.settings) = Some(pg()?);
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Applied { .. }));
    let current = core_config::reload::current_config(&rig.engine);
    sync_front(rig.front.as_mut().ok_or("no front")?, &current);
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(calls_of(&rig).len(), 1);
    *held(&rig.settings) = None;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Applied { .. }));
    let off = core_config::reload::current_config(&rig.engine);
    sync_front(rig.front.as_mut().ok_or("no front")?, &off);
    assert!(rig
        .front
        .as_ref()
        .ok_or("no front")?
        .shared
        .rate
        .lock()
        .map_err(|_| "poisoned")?
        .last
        .is_empty());
    assert_eq!(cmdb_state(&off).get("cmdb_postgres").map(String::as_str), Some("absent"));
    assert!(cmdb_state(&current).contains_key("host"));
    assert_eq!(cmdb_state(&current), settings_state(&pg()?));
    Ok(())
}


#[test]
fn a_job_queued_before_the_section_went_away_is_dropped_by_the_worker() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, true)?;
    offer(&mut rig, "a", "agent-1", EVENT)?;
    rig.started.recv_timeout(GATE_GUARD)?;
    offer(&mut rig, "a", "agent-2", EVENT)?;
    *held(&rig.settings) = None;
    assert!(matches!(reload(&rig.engine), ReloadOutcome::Applied { .. }));
    rig.stalled.store(false, Ordering::SeqCst);
    rig.release.take();
    wait_idle(&rig, "a")?;
    assert_eq!(counter_value(&rig.shared, "cmdb_dropped_disabled"), 1);
    assert_eq!(calls_of(&rig).len(), 1);
    Ok(())
}


#[test]
fn a_failed_connect_drops_jobs_for_the_backoff_then_connects_again() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    held(&rig.script).push_back(Script::Connect);
    offer(&mut rig, "a", "agent-1", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(counter_value(&rig.shared, "cmdb_database"), 1);
    advance(&rig, 1);
    offer(&mut rig, "a", "agent-2", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(counter_value(&rig.shared, "cmdb_database_backoff"), 1);
    assert_eq!(calls_of(&rig).len(), 1);
    advance(&rig, CMDB_CONNECT_BACKOFF_SECONDS);
    offer(&mut rig, "a", "agent-3", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(calls_of(&rig).len(), PAIR);
    assert_eq!(counter_value(&rig.shared, "cmdb_written"), 1);
    Ok(())
}


#[test]
fn an_update_without_a_creation_is_counted_apart() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    held(&rig.script).push_back(Script::Updated);
    offer(&mut rig, "a", "agent-1", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(counter_value(&rig.shared, "cmdb_updated"), 1);
    assert_eq!(counter_value(&rig.shared, "cmdb_written"), 0);
    Ok(())
}


#[test]
fn a_stalled_worker_is_never_waited_for_and_a_seventeenth_job_of_a_tenant_is_refused() -> TestResult {
    let mut rig = rig(Some(pg()?), BIG_CAPACITY, true)?;
    let results: Vec<BTreeMap<String, u64>> = (0..=MAX_QUEUED_PER_TENANT)
        .map(|index| offer(&mut rig, "a", &format!("agent-{index}"), EVENT))
        .collect::<Result<_, _>>()?;
    let queued: u64 = results.iter().map(|tally| at(tally, "cmdb_queued")).sum();
    let refused: u64 = results.iter().map(|tally| at(tally, "cmdb_tenant_queue_full")).sum();
    assert_eq!((queued, refused), (u64::try_from(MAX_QUEUED_PER_TENANT)?, 1));
    let other = offer(&mut rig, "b", "agent-0", EVENT)?;
    assert_eq!(at(&other, "cmdb_queued"), 1);
    let front = rig.front.as_ref().ok_or("no front")?;
    assert!(!held(&front.shared.rate)
        .last
        .contains_key(&("a".to_owned(), format!("agent-{MAX_QUEUED_PER_TENANT}"))));
    rig.stalled.store(false, Ordering::SeqCst);
    rig.release.take();
    wait_idle(&rig, "a")?;
    wait_idle(&rig, "b")?;
    Ok(())
}


#[test]
fn a_full_channel_gives_the_slot_back_without_waiting() -> TestResult {
    let mut rig = rig(Some(pg()?), 1, true)?;
    offer(&mut rig, "a", "agent-1", EVENT)?;
    rig.started.recv_timeout(GATE_GUARD)?;
    let second = offer(&mut rig, "a", "agent-2", EVENT)?;
    let third = offer(&mut rig, "a", "agent-3", EVENT)?;
    assert_eq!((at(&second, "cmdb_queued"), at(&third, "cmdb_queue_full")), (1, 1));
    let front = rig.front.as_ref().ok_or("no front")?;
    assert!(!held(&front.shared.rate).last.contains_key(&("a".to_owned(), "agent-3".to_owned())));
    assert_eq!(queued_for(&rig.shared, "a"), SMALL - 1);
    rig.stalled.store(false, Ordering::SeqCst);
    rig.release.take();
    wait_idle(&rig, "a")?;
    Ok(())
}


#[test]
fn a_full_rate_table_refuses_a_new_agent_loudly_and_one_expired_entry_makes_room() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    {
        let front = rig.front.as_mut().ok_or("no front")?;
        *held(&front.shared.rate) = RateState::default();
        (0..MAX_TRACKED_AGENTS).for_each(|index| take_slot(&mut held(&front.shared.rate), ("z".to_owned(), index.to_string()), START));
    }
    let tally = offer(&mut rig, "a", "agent-7", EVENT)?;
    assert_eq!(at(&tally, "cmdb_rate_table_full"), 1);
    log_cycle(&tally);
    log_cycle(&BTreeMap::new());
    advance(&rig, CMDB_WRITE_INTERVAL_SECONDS);
    let after = offer(&mut rig, "a", "agent-7", EVENT)?;
    assert_eq!(at(&after, "cmdb_queued"), 1);
    wait_idle(&rig, "a")?;
    Ok(())
}


#[test]
fn every_store_failure_has_a_fixed_counter_name() -> TestResult {
    let cases = [
        (WriteFailure::Connect(PgError::InvalidTenant), "cmdb_database"),
        (WriteFailure::Store(StoreError::Pg(PgError::InvalidTenant)), "cmdb_database"),
        (WriteFailure::Store(StoreError::CapReached { table: "cmdb_assets" }), "cmdb_cap_reached"),
        (
            WriteFailure::Store(StoreError::TooManyRows {
                table: "cmdb_assets",
                limit: 1,
            }),
            "cmdb_full",
        ),
        (
            WriteFailure::Store(StoreError::Cmdb(CmdbError::IdCollision { id: "x".to_owned() })),
            "cmdb_id_collision",
        ),
        (
            WriteFailure::Store(StoreError::Cmdb(CmdbError::NoIdentity { source_name: "x".to_owned() })),
            "cmdb_refused",
        ),
        (WriteFailure::Store(StoreError::BadId), "cmdb_refused"),
    ];
    cases.iter().for_each(|(failure, name)| assert_eq!(failure_name(failure), *name));
    Ok(())
}


#[test]
fn a_store_failure_counts_under_its_name_and_warns_once_per_interval() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    held(&rig.script).push_back(Script::Store(StoreError::CapReached { table: "cmdb_assets" }));
    offer(&mut rig, "a", "agent-1", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(counter_value(&rig.shared, "cmdb_cap_reached"), 1);
    assert!(!warn_due(&rig.shared, "a", "cmdb_cap_reached", START));
    assert!(warn_due(&rig.shared, "a", "cmdb_cap_reached", START + CMDB_WRITE_INTERVAL_SECONDS));
    assert!(warn_due(&rig.shared, "b", "cmdb_cap_reached", START));
    Ok(())
}


#[test]
fn the_warning_table_is_cleared_at_its_cap() -> TestResult {
    let shared = CmdbShared::default();
    (0..MAX_WARN_ENTRIES).for_each(|index| {
        warn_due(&shared, &index.to_string(), "r", START);
    });
    assert_eq!(held(&shared.warned).len(), MAX_WARN_ENTRIES);
    assert!(warn_due(&shared, "new", "r", START + 1));
    assert_eq!(held(&shared.warned).len(), 1);
    Ok(())
}


#[test]
fn the_counters_are_logged_once_per_log_interval() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    offer(&mut rig, "a", "agent-1", EVENT)?;
    wait_idle(&rig, "a")?;
    advance(&rig, CMDB_LOG_INTERVAL_SECONDS);
    offer(&mut rig, "a", "agent-2", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(counter_value(&rig.shared, "cmdb_written"), PAIR as u64);
    Ok(())
}


#[test]
fn database_failure_readmits_after_backoff() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    held(&rig.script).push_back(Script::Connect);
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    advance(&rig, CMDB_CONNECT_BACKOFF_SECONDS - 1);
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(calls_of(&rig).len(), 1);
    advance(&rig, 1);
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(calls_of(&rig).len(), PAIR);
    Ok(())
}


#[test]
fn deterministic_refusal_keeps_hour() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    held(&rig.script).push_back(Script::Store(StoreError::CapReached { table: "cmdb_assets" }));
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    advance(&rig, CMDB_CONNECT_BACKOFF_SECONDS);
    offer(&mut rig, "a", "agent-7", EVENT)?;
    wait_idle(&rig, "a")?;
    assert_eq!(counter_value(&rig.shared, "cmdb_cap_reached"), 1);
    assert_eq!(calls_of(&rig).len(), 1);
    Ok(())
}


#[test]
fn stale_failure_after_reenable_keeps_new_slot() -> TestResult {
    let mut rig = rig(Some(pg()?), CAPACITY, true)?;
    held(&rig.script).push_back(Script::Connect);
    offer(&mut rig, "a", "agent-7", EVENT)?;
    rig.started.recv_timeout(GATE_GUARD)?;
    let front = rig.front.as_mut().ok_or("no front")?;
    sync_front(front, &None);
    sync_front(front, &Some(pg()?));
    advance(&rig, 1);
    let tally = offer(&mut rig, "a", "agent-7", EVENT)?;
    assert_eq!(at(&tally, "cmdb_queued"), 1);
    rig.stalled.store(false, Ordering::SeqCst);
    rig.release.take();
    wait_idle(&rig, "a")?;
    let slot = held(&rig.shared.rate).last.get(&("a".to_owned(), "agent-7".to_owned())).copied();
    assert_eq!(slot, Some(START + 1 + CMDB_CONNECT_BACKOFF_SECONDS - CMDB_WRITE_INTERVAL_SECONDS));
    Ok(())
}


#[test]
fn the_notice_names_the_state() -> TestResult {
    let on = Some(pg()?);
    assert_eq!((notice_text(&on), notice_text(&None)), (ENABLED, DISABLED));
    log_notice(&on);
    log_notice(&None);
    Ok(())
}


#[test]
fn the_idle_front_ignores_every_offer() -> TestResult {
    let mut front = metrics_ingest::agent_writer::idle_front();
    let mut tally = BTreeMap::new();
    offer_agent(
        &mut front,
        &mut tally,
        &Offer {
            tenant: "a",
            agent: "x",
            event: EVENT.as_bytes(),
            stored_nanos: STORED,
        },
    );
    assert!(tally.is_empty());
    assert!(metrics_ingest::agent_writer::monotonic_seconds() < u64::MAX);
    Ok(())
}


#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);


impl io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        held(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


static ANCHOR: std::sync::LazyLock<tracing::Dispatch> =
    std::sync::LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[test]
fn the_log_lines_carry_fixed_names_and_counts_only() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let rig = rig(Some(pg()?), CAPACITY, false)?;
    bump(&rig.shared.counters, "cmdb_written", 1);
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&bytes));
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let env = WorkerEnv {
        shared: Arc::clone(&rig.shared),
        engine: Arc::clone(&rig.engine),
        write: Box::new(|_, _, _, _| Ok(WriteReport::default())),
        clock: Arc::new(|| START),
    };
    let mut state = WorkerState::default();
    let full = BTreeMap::from([("cmdb_rate_table_full".to_owned(), ONE_FULL)]);
    tracing::subscriber::with_default(subscriber, || {
        warn_refusal(&rig.shared, "acme", "cmdb_cap_reached", START);
        warn_refusal(&rig.shared, "acme", "cmdb_cap_reached", START);
        log_notice(&None);
        log_cycle(&full);
        log_counters(&env, &mut state, START);
        log_counters(&env, &mut state, START);
    });
    let logs = String::from_utf8(held(&bytes).clone())?;
    assert_eq!(logs.matches("cmdb agent write refused").count(), 1, "{logs}");
    assert!(
        logs.contains(r#"tenant="acme""#) && logs.contains(r#"reason="cmdb_cap_reached""#),
        "{logs}"
    );
    assert!(logs.contains("cmdb writer disabled"), "{logs}");
    assert!(logs.contains("cmdb agent rate table full"), "{logs}");
    assert_eq!(logs.matches("cmdb agent writer counters").count(), 1, "{logs}");
    assert!(logs.contains("cmdb_written=1"), "{logs}");
    Ok(())
}


#[test]
fn rate_refusal_warn_names_victim_tenant() -> TestResult {
    std::sync::LazyLock::force(&ANCHOR);
    let mut rig = rig(Some(pg()?), CAPACITY, false)?;
    {
        let front = rig.front.as_mut().ok_or("no front")?;
        (0..MAX_TRACKED_AGENTS).for_each(|index| take_slot(&mut held(&front.shared.rate), ("z".to_owned(), index.to_string()), START));
    }
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let writer = Capture(Arc::clone(&bytes));
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    let (full, share) = tracing::subscriber::with_default(subscriber, || -> Result<_, Box<dyn std::error::Error>> {
        let full = offer(&mut rig, "victim", "secret-agent-id", EVENT)?;
        offer(&mut rig, "victim", "secret-agent-id-2", EVENT)?;
        let share = offer(&mut rig, "z", "secret-agent-id-3", EVENT)?;
        log_cycle(&share);
        Ok((full, share))
    })?;
    assert_eq!(at(&full, "cmdb_rate_table_full"), 1);
    assert_eq!(at(&share, "cmdb_rate_share_full"), 1);
    let logs = String::from_utf8(held(&bytes).clone())?;
    assert_eq!(logs.matches("cmdb agent rate refused").count(), PAIR, "{logs}");
    assert!(
        logs.contains(r#"tenant="victim""#) && logs.contains(r#"reason="cmdb_rate_table_full""#),
        "{logs}"
    );
    assert!(
        logs.contains(r#"tenant="z""#) && logs.contains(r#"reason="cmdb_rate_share_full""#),
        "{logs}"
    );
    assert!(logs.contains("cmdb agent rate share full"), "{logs}");
    assert!(!logs.contains("secret-agent-id"), "{logs}");
    Ok(())
}
