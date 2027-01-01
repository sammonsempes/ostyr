use crate::bus::{delivery, delivery_of, event, put, remove, set, AGENT, OTHER_AGENT, TENANT};
use crate::types::TestResult;
use alerts::error::StoreError;
use alerts::store::INSERT_SQL;
use alerts::types::RowFuture;
use core_audit::log::open_file_log;
use core_config::reload::{current_config, reload};
use core_config::types::BoxError;
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use dhcp_kea::cursor::{READ_SQL as CURSOR_READ_SQL, WRITE_SQL as CURSOR_WRITE_SQL};
use dhcp_kea::error::RoundError;
use dhcp_kea::events::Refusal;
use dhcp_kea::heartbeat::{SourceHealth, SOURCE_OK};
use dhcp_kea::history::STORE_SQL;
use dhcp_kea::ingest::{
    check_batch, check_nats, close_run, commit_batch, data_class, ingest_settings, ingest_state, log_tally, nats_round, open_ingest_engine, open_run,
    production_link, session_target, tally_summary, NatsRun, NatsSettings, Tally, DEFAULT_ACK_WAIT_MS, DEFAULT_FETCH_DEADLINE_MS,
    DEFAULT_MAX_MESSAGES, DEFAULT_PING_INTERVAL_MS, DEFAULT_REQUEST_TIMEOUT_MS, MAX_FETCHES_PER_ROUND, SOURCE_NATS_DOWN,
};
use dhcp_kea::serve::{
    log_round, reload_audit, start_failure, start_only_changed, validate_settings, Follower, KnownDevices, RoundReport, ServiceSettings,
};
use dhcp_kea::sources::open_allowlist;
use serde_json::{json, Value};
use siem_ingest::model::{Delivery, PullCounts, Wiring};
use siem_ingest::settings::IngestSettings;
use std::collections::{BTreeSet, VecDeque};
use std::future::ready;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use tempfile::tempdir;
use tracing::Dispatch;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


const SECOND: u64 = 2;


const THIRD: u64 = 3;


const FOURTH: u64 = 4;


const FIFTH: u64 = 5;


const SIXTH: u64 = 6;


const SEVENTH: u64 = 7;


const EIGHTH: u64 = 8;


const NINTH: u64 = 9;


const TENTH: u64 = 10;


const ELEVENTH: u64 = 11;


const FORGED_TOKEN: u64 = 26;


const BYTE_RANGE: u64 = 256;


const LONG_TENANT: usize = 64;


const NOW: i64 = 1_796_983_230;


const POISONED_ADDRESS: &str = "10.9.9.9";


const POISONED_MAC: &str = "aa:bb:cc:dd:ee:99";


const NINE: usize = 9;


const TEN: usize = 10;


const RETENTION: u32 = 30;


const OUTSIDE_DAYS: i64 = 31;


const INSIDE_DAYS: i64 = 29;


const DAY: i64 = 86_400;


const THREE: usize = 3;


const FIVE: usize = 5;


const TWO: usize = 2;


const SEVEN: usize = 7;


const BIG_BATCH: usize = 1_000;


const MARKER: &str = "SECRET-MARKER";


const CLOSED_PORT: u16 = 1;


const DEADLINE: u64 = 30;


const SOURCES_TEXT: &str = "site1 10.0.0.0/8\nsite2 192.168.0.0/16\n";


const DATA_CODE: &str = "22P02";


const CONNECTION_CODE: &str = "08006";


#[derive(Default)]
struct Bus {
    batches: Mutex<VecDeque<Vec<Delivery>>>,
    acked: Mutex<Vec<u64>>,
    log: Mutex<Vec<String>>,
    progress: AtomicUsize,
    fetches: AtomicUsize,
    fail_ack: AtomicBool,
    fail_progress: AtomicBool,
    fail_fetch: AtomicBool,
    panic_fetch: AtomicBool,
}


#[derive(Default)]
struct Store {
    bus: Arc<Bus>,
    code: Option<&'static str>,
    poison_store: bool,
    poison_alert: bool,
    mixed: bool,
    mixed_alerts: bool,
    alert_down: bool,
    renewing: bool,
    seen: Mutex<BTreeSet<String>>,
}


fn pushed(bus: &Bus, line: String) {
    if let Ok(mut held) = bus.log.lock() {
        held.push(line);
    }
}


fn queue(bus: &Bus, batch: Vec<Delivery>) -> TestResult {
    bus.batches.lock().map_err(|_poisoned| "poisoned")?.push_back(batch);
    Ok(())
}


fn failure(code: &'static str) -> PgError {
    PgError::Server {
        code: code.to_owned(),
        class: "test",
    }
}


fn store_rows(params: &[String], seen: &Mutex<BTreeSet<String>>) -> Result<Vec<Vec<String>>, PgError> {
    let docs: Vec<Value> = params
        .get(1)
        .and_then(|text| serde_json::from_str(text).ok())
        .ok_or(PgError::InvalidTenant)?;
    let fresh = docs
        .iter()
        .filter_map(|doc| doc.get("identity").and_then(Value::as_str))
        .filter(|identity| {
            seen.lock()
                .is_ok_and(|mut held| held.insert(format!("{}{identity}", params.first().map_or("", String::as_str))))
        })
        .count();
    let duplicate = docs.len() - fresh;
    let cells = ["0".to_owned(), fresh.to_string(), duplicate.to_string()];
    Ok(vec![cells.into_iter().chain((0..NINE).map(|_column| "0".to_owned())).collect()])
}


/// The same answer with the inserted leases counted as extensions.
fn renewed(rows: Vec<Vec<String>>) -> Vec<Vec<String>> {
    rows.into_iter()
        .map(|mut cells| {
            let last = cells.len() - 1;
            cells.swap(1, last);
            cells
        })
        .collect()
}


fn executor(store: &Store) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'_> + Sync + '_ {
    move |_scope, sql, params| -> RowFuture<'_> {
        let text = params.join(" ");
        if sql == STORE_SQL {
            pushed(&store.bus, format!("store:{}", params.first().map_or("", String::as_str)));
        }
        let documents = params
            .iter()
            .find_map(|candidate| serde_json::from_str::<Vec<Value>>(candidate).ok())
            .map_or(0, |docs| docs.len());
        let mixed = (store.mixed && sql == STORE_SQL) || (store.mixed_alerts && sql == INSERT_SQL);
        let broken = store.code.filter(|_code| sql == STORE_SQL && !store.poison_store);
        let poisoned = sql == STORE_SQL && store.poison_store && text.contains(POISONED_ADDRESS);
        let alert_poisoned = sql == INSERT_SQL && store.poison_alert && text.contains("AA-BB-CC-DD-EE-99");
        if store.alert_down && sql == INSERT_SQL {
            Box::pin(ready(Err(failure(CONNECTION_CODE))))
        } else if mixed {
            Box::pin(ready(Err(failure(if documents > 1 { DATA_CODE } else { CONNECTION_CODE }))))
        } else if let Some(code) = broken {
            Box::pin(ready(Err(failure(code))))
        } else if poisoned || alert_poisoned {
            Box::pin(ready(Err(failure(store.code.unwrap_or(DATA_CODE)))))
        } else if sql == STORE_SQL {
            Box::pin(ready(store_rows(&params, &store.seen).map(|rows| {
                if store.renewing {
                    renewed(rows)
                } else {
                    rows
                }
            })))
        } else if sql == CURSOR_READ_SQL || sql == CURSOR_WRITE_SQL || sql == INSERT_SQL {
            Box::pin(ready(Ok(vec![vec!["1".to_owned()]])))
        } else {
            Box::pin(ready(Ok(Vec::new())))
        }
    }
}


fn wiring(bus: &Arc<Bus>) -> Wiring {
    let fetch_bus = Arc::clone(bus);
    let ack_bus = Arc::clone(bus);
    let progress_bus = Arc::clone(bus);
    Wiring {
        fetch: Box::new(move |_max| -> Result<Vec<Delivery>, BoxError> {
            fetch_bus.fetches.fetch_add(1, Ordering::SeqCst);
            if fetch_bus.panic_fetch.load(Ordering::SeqCst) {
                drop(Vec::<u64>::with_capacity(std::hint::black_box(usize::MAX)));
            }
            if fetch_bus.fail_fetch.load(Ordering::SeqCst) {
                Err("no consumer".into())
            } else {
                {
                    let next = fetch_bus.batches.lock().map_err(|_poisoned| "poisoned")?.pop_front();
                    match next {
                        Some(batch) => Ok(batch),
                        None => Ok(Vec::new()),
                    }
                }
            }
        }),
        ack: Box::new(move |token, _action| -> Result<(), BoxError> {
            pushed(&ack_bus, format!("ack:{token}"));
            ack_bus.acked.lock().map_err(|_poisoned| "poisoned")?.push(token);
            if ack_bus.fail_ack.load(Ordering::SeqCst) {
                Err("ack refused".into())
            } else {
                Ok(())
            }
        }),
        dead_letter: Box::new(|_tenant, _payload, _reason| Err("no dead letters".into())),
        progress: Arc::new(move || -> Result<(), BoxError> {
            progress_bus.progress.fetch_add(1, Ordering::SeqCst);
            if progress_bus.fail_progress.load(Ordering::SeqCst) {
                Err("progress refused".into())
            } else {
                Ok(())
            }
        }),
        pulls: Arc::new(PullCounts::default()),
    }
}


fn nats_settings(dir: &Path, max_messages: usize) -> NatsSettings {
    NatsSettings {
        url: "nats://127.0.0.1:4222".to_owned(),
        tls_first: false,
        ca_file: None,
        credentials_file: None,
        user: None,
        password_file: None,
        sources_file: dir.join("sources"),
        max_messages,
        ack_wait_ms: DEFAULT_ACK_WAIT_MS,
        fetch_deadline_ms: DEFAULT_FETCH_DEADLINE_MS,
        request_timeout_ms: DEFAULT_REQUEST_TIMEOUT_MS,
        ping_interval_ms: DEFAULT_PING_INTERVAL_MS,
    }
}


fn service(dir: &Path, nats: NatsSettings) -> ServiceSettings {
    ServiceSettings {
        tenant: TENANT.to_owned(),
        pg_settings: dir.join("pg.yaml"),
        lease_file: None,
        nats: Some(nats),
        known_file: dir.join("known"),
        audit_file: dir.join("audit.log"),
        heartbeat_file: None,
        interval_seconds: TEN as u64,
        statement_deadline_seconds: DEADLINE,
        retention_days: RETENTION,
    }
}


struct Rig {
    dir: tempfile::TempDir,
    bus: Arc<Bus>,
    run: NatsRun,
    settings: ServiceSettings,
    nats: NatsSettings,
    scope: TenantScope,
}


fn rig(max_messages: usize) -> Result<Rig, Box<dyn std::error::Error>> {
    let dir = tempdir()?;
    std::fs::write(dir.path().join("sources"), SOURCES_TEXT)?;
    let bus = Arc::new(Bus::default());
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let stopping = Arc::new(AtomicBool::new(false));
    let nats = nats_settings(dir.path(), max_messages);
    let settings = service(dir.path(), nats.clone());
    let ingest = Arc::new(open_ingest_engine(ingest_settings(TENANT, &nats), reload_audit(&log, &stopping))?);
    let list = Arc::new(open_allowlist(&nats.sources_file, reload_audit(&log, &stopping))?);
    let run = NatsRun {
        wiring: wiring(&bus),
        ingest,
        list,
        sources: Default::default(),
        ready: false,
        started_micros: 1,
        last: Tally::default(),
        history: Default::default(),
    };
    Ok(Rig {
        dir,
        bus,
        run,
        settings,
        nats,
        scope: tenant_scope(TENANT)?,
    })
}


async fn round(rig: &mut Rig, store: &Store, follower: &mut Follower) -> Result<RoundReport, RoundError> {
    let exec = executor(store);
    let known = KnownDevices::default();
    nats_round(&exec, (&rig.scope, &known), &mut rig.run, follower, (&rig.settings, &rig.nats, NOW)).await
}


fn store_for(rig: &Rig) -> Store {
    Store {
        bus: Arc::clone(&rig.bus),
        ..Store::default()
    }
}


fn acked(bus: &Bus) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    Ok(bus.acked.lock().map_err(|_poisoned| "poisoned")?.clone())
}


fn lines_of(bus: &Bus) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(bus.log.lock().map_err(|_poisoned| "poisoned")?.clone())
}


fn lease(token: u64, agent: &str) -> Delivery {
    let address = if agent == AGENT {
        format!("10.0.0.{token}")
    } else {
        format!("192.168.0.{token}")
    };
    let mac = format!("aa:bb:cc:dd:{:02x}:{:02x}", token / BYTE_RANGE, token % BYTE_RANGE);
    delivery(token, agent, &event(&address, &mac))
}


#[tokio::test]
async fn a_batch_is_stored_per_source_and_acknowledged_after_its_commit() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    queue(&rig.bus, vec![lease(1, AGENT), lease(SECOND, OTHER_AGENT), lease(THIRD, AGENT)])?;
    let store = store_for(&rig);
    let mut follower = Follower::default();
    let report = round(&mut rig, &store, &mut follower).await?;
    assert_eq!((report.leases, report.history.inserted), (THREE, THREE as u64));
    assert!(rig.run.ready);
    assert_eq!(
        follower.source,
        SourceHealth {
            failures: 0,
            class: SOURCE_OK
        }
    );
    let log = lines_of(&rig.bus)?;
    let position = |needle: &str| log.iter().position(|line| line == needle);
    assert!(position("store:site1") < position("ack:1"), "{log:?}");
    assert!(position("store:site1") < position("ack:3"), "{log:?}");
    assert!(position("store:site2") < position("ack:2"), "{log:?}");
    assert_eq!(
        acked(&rig.bus)?.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([1, SECOND, THREE as u64])
    );
    assert!(rig.bus.progress.load(Ordering::SeqCst) > 0);
    assert_eq!(rig.run.sources.keys().map(String::as_str).collect::<Vec<_>>(), vec!["site1", "site2"]);
    assert!(rig.run.sources.values().all(|state| state.round == 1));
    Ok(())
}


#[tokio::test]
async fn a_round_of_renewals_says_they_are_stored_as_a_group_and_one_by_one() -> TestResult {
    for poison_store in [false, true] {
        let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
        let poison = poison_store.then(|| delivery(TENTH, AGENT, &event(POISONED_ADDRESS, "aa:bb:cc:dd:00:10")));
        queue(&rig.bus, (1..=THIRD).map(|token| lease(token, AGENT)).chain(poison).collect())?;
        let store = Store {
            bus: Arc::clone(&rig.bus),
            poison_store,
            renewing: true,
            ..Store::default()
        };
        let mut follower = Follower::default();
        let report = round(&mut rig, &store, &mut follower).await?;
        let (buffer, guard) = capture();
        log_round(&Ok(report));
        drop(guard);
        let text = written(&buffer)?;
        assert_eq!((report.history.inserted, report.history.extended), (0, THIRD));
        assert!(text.contains("stored=3 ") && text.contains("dhcp round done"), "{text}");
    }
    Ok(())
}


#[tokio::test]
async fn each_hostile_event_is_refused_alone_and_acknowledged_with_the_rest_stored() -> TestResult {
    let mut rig = rig(BIG_BATCH)?;
    let mut tenant_field = event("10.0.0.20", "aa:bb:cc:dd:00:20");
    set(&mut tenant_field, "/tenant", json!("globex"))?;
    let mut future = event("10.0.0.21", "aa:bb:cc:dd:00:21");
    set(&mut future, "/event/start", json!("2027-12-11T09:00:00Z"))?;
    set(&mut future, "/event/end", json!("2027-12-11T10:00:00Z"))?;
    let mut extra = event("10.0.0.22", "aa:bb:cc:dd:00:22");
    put(&mut extra, "/labels", "extra", json!("x"))?;
    let mut no_action = event("10.0.0.23", "aa:bb:cc:dd:00:23");
    remove(&mut no_action, "/event", "action")?;
    let mut hostile = event("10.0.0.24", "aa:bb:cc:dd:00:24");
    set(&mut hostile, "/host/hostname", json!(format!("{MARKER} bad host")))?;
    let mut other_producer = event("10.0.0.25", "aa:bb:cc:dd:00:25");
    set(&mut other_producer, "/labels/ostyr_producer", json!("agent/other"))?;
    let mut other_id = lease(FORGED_TOKEN, AGENT);
    other_id.message_ids = vec!["globex:site1:26:0".to_owned()];
    let batch = vec![
        lease(1, AGENT),
        delivery(SECOND, "site9", &event("10.0.0.2", "aa:bb:cc:dd:00:02")),
        delivery(THREE as u64, AGENT, &event("192.168.0.3", "aa:bb:cc:dd:00:03")),
        delivery(FOURTH, AGENT, &tenant_field),
        delivery(FIFTH, AGENT, &future),
        delivery(SIXTH, AGENT, &extra),
        delivery(SEVENTH, AGENT, &no_action),
        delivery(EIGHTH, AGENT, &hostile),
        delivery_of(NINTH, AGENT, vec![b'x'; BIG_BATCH * BIG_BATCH]),
        delivery(TENTH, AGENT, &other_producer),
        other_id,
        lease(ELEVENTH, OTHER_AGENT),
    ];
    queue(&rig.bus, batch)?;
    let store = store_for(&rig);
    let mut follower = Follower::default();
    let report = round(&mut rig, &store, &mut follower).await?;
    assert_eq!(report.history.inserted, TWO as u64);
    assert_eq!(
        acked(&rig.bus)?.iter().copied().collect::<BTreeSet<_>>(),
        (1..=ELEVENTH).chain([FORGED_TOKEN]).collect::<BTreeSet<_>>()
    );
    let tally = &rig.run.last;
    let count = |refusal: Refusal| tally.reasons.get(&refusal).copied().unwrap_or(0);
    assert_eq!(count(Refusal::Unlisted), 1);
    assert_eq!(count(Refusal::OutsidePrefix), 1);
    assert_eq!(count(Refusal::TenantField), 1);
    assert_eq!(count(Refusal::FutureStart), 1);
    assert_eq!(count(Refusal::Labels), 1);
    assert_eq!(count(Refusal::Missing), 1);
    assert_eq!(count(Refusal::BadHostname), 1);
    assert_eq!(count(Refusal::PayloadSize), 1);
    assert_eq!(count(Refusal::OtherProducer), 1);
    assert_eq!(count(Refusal::Identity), 1);
    assert_eq!(tally.unlisted_agents, BTreeSet::from(["site9".to_owned()]));
    let summary = tally_summary(tally);
    assert!(
        summary.contains("site1:outside_prefix=1") && summary.contains("unlisted_agents=1"),
        "{summary}"
    );
    assert!(
        !summary.contains(MARKER) && !summary.contains("site9") && !summary.contains("other_producer"),
        "{summary}"
    );
    Ok(())
}


#[tokio::test]
async fn a_store_failure_leaves_the_message_unacknowledged_and_the_next_round_stores_it() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    queue(&rig.bus, vec![lease(1, AGENT)])?;
    let failing = Store {
        bus: Arc::clone(&rig.bus),
        code: Some(CONNECTION_CODE),
        ..Store::default()
    };
    let mut follower = Follower::default();
    let failed = round(&mut rig, &failing, &mut follower).await;
    assert!(matches!(failed, Err(RoundError::History(_))), "{failed:?}");
    assert!(acked(&rig.bus)?.is_empty());
    assert!(rig.run.ready);
    assert_eq!(follower.source.class, SOURCE_OK);
    queue(&rig.bus, vec![lease(1, AGENT)])?;
    let working = store_for(&rig);
    let retried = round(&mut rig, &working, &mut follower).await?;
    assert_eq!(retried.history.inserted, 1);
    assert_eq!(acked(&rig.bus)?, vec![1]);
    Ok(())
}


#[tokio::test]
async fn a_redelivery_collapses_on_its_lease_key() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    let store = store_for(&rig);
    let mut follower = Follower::default();
    queue(&rig.bus, vec![lease(1, AGENT)])?;
    assert_eq!(round(&mut rig, &store, &mut follower).await?.history.inserted, 1);
    queue(&rig.bus, vec![lease(1, AGENT), lease(SECOND, AGENT)])?;
    assert_eq!(round(&mut rig, &store, &mut follower).await?.history.inserted, 1);
    assert_eq!(acked(&rig.bus)?, vec![1, 1, SECOND]);
    Ok(())
}


#[tokio::test]
async fn one_event_the_store_refuses_every_time_is_isolated_and_the_nine_others_are_stored() -> TestResult {
    let (buffer, guard) = capture();
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    let mut batch: Vec<Delivery> = (1..=NINE as u64).map(|token| lease(token, AGENT)).collect();
    batch.push(delivery(TEN as u64, AGENT, &event(POISONED_ADDRESS, "aa:bb:cc:dd:00:10")));
    queue(&rig.bus, batch)?;
    let store = Store {
        bus: Arc::clone(&rig.bus),
        poison_store: true,
        ..Store::default()
    };
    let mut follower = Follower::default();
    let report = round(&mut rig, &store, &mut follower).await?;
    assert_eq!(report.history.inserted, NINE as u64);
    assert_eq!(
        acked(&rig.bus)?.iter().copied().collect::<BTreeSet<_>>(),
        (1..=TEN as u64).collect::<BTreeSet<_>>()
    );
    assert_eq!(rig.run.last.store_refused, 1);
    assert_eq!(rig.run.last.reasons.get(&Refusal::StoreRefused), Some(&1));
    drop(guard);
    let text = written(&buffer)?;
    assert_eq!(text.matches("refused by the store").count(), 1, "{text}");
    assert!(!text.contains(POISONED_ADDRESS), "{text}");
    Ok(())
}


#[tokio::test]
async fn a_poison_event_with_a_connection_class_failure_is_never_isolated() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    queue(
        &rig.bus,
        vec![lease(1, AGENT), delivery(SECOND, AGENT, &event(POISONED_ADDRESS, "aa:bb:cc:dd:00:10"))],
    )?;
    let store = Store {
        bus: Arc::clone(&rig.bus),
        poison_store: true,
        code: Some(CONNECTION_CODE),
        ..Store::default()
    };
    let mut follower = Follower::default();
    let failed = round(&mut rig, &store, &mut follower).await;
    assert!(matches!(failed, Err(RoundError::History(_))), "{failed:?}");
    assert!(acked(&rig.bus)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_alert_the_store_refuses_is_isolated_and_a_connection_failure_is_not() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    queue(
        &rig.bus,
        vec![
            lease(1, AGENT),
            delivery(SECOND, AGENT, &event("10.0.0.2", POISONED_MAC)),
            lease(THREE as u64, AGENT),
        ],
    )?;
    let store = Store {
        bus: Arc::clone(&rig.bus),
        poison_alert: true,
        ..Store::default()
    };
    let mut follower = Follower::default();
    let report = round(&mut rig, &store, &mut follower).await?;
    assert_eq!(report.history.inserted, THREE as u64);
    assert_eq!(
        acked(&rig.bus)?.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([1, SECOND, THREE as u64])
    );
    assert_eq!(rig.run.last.store_refused, 1);
    queue(
        &rig.bus,
        vec![lease(FOURTH, AGENT), delivery(FIFTH, AGENT, &event("10.0.0.5", POISONED_MAC))],
    )?;
    let broken = Store {
        bus: Arc::clone(&rig.bus),
        poison_alert: true,
        code: Some(CONNECTION_CODE),
        ..Store::default()
    };
    let before = acked(&rig.bus)?.len();
    let failed = round(&mut rig, &broken, &mut follower).await;
    assert!(failed.is_err(), "{failed:?}");
    assert_eq!(acked(&rig.bus)?.len(), before);
    Ok(())
}


#[tokio::test]
async fn an_agent_removed_between_the_check_and_the_store_has_its_events_refused_and_nothing_stored() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    let deliveries = vec![lease(1, AGENT), lease(SECOND, OTHER_AGENT)];
    let snapshot = current_config(&rig.run.list);
    let checked = check_batch(TENANT, &snapshot, &deliveries, &mut rig.run.last);
    assert_eq!(checked.accepted.len(), TWO);
    std::fs::write(rig.dir.path().join("sources"), "site2 192.168.0.0/16\n")?;
    reload(&rig.run.list);
    let store = store_for(&rig);
    let exec = executor(&store);
    let known = KnownDevices::default();
    let mut report = RoundReport::default();
    commit_batch(&exec, (&rig.scope, &known, NOW), &mut rig.run, (snapshot, checked.accepted), &mut report).await?;
    let log = lines_of(&rig.bus)?;
    assert!(!log.contains(&"store:site1".to_owned()), "{log:?}");
    assert!(log.contains(&"store:site2".to_owned()), "{log:?}");
    assert_eq!(acked(&rig.bus)?.iter().copied().collect::<BTreeSet<_>>(), BTreeSet::from([1, SECOND]));
    assert_eq!(rig.run.last.reasons.get(&Refusal::Unlisted), Some(&1));
    assert_eq!(report.leases, 1);
    Ok(())
}


#[tokio::test]
async fn a_round_fetches_until_a_short_batch_and_a_backlog_skips_the_pause() -> TestResult {
    let (buffer, guard) = capture();
    let mut rig = rig(TWO)?;
    queue(&rig.bus, vec![lease(1, AGENT), lease(SECOND, AGENT)])?;
    queue(&rig.bus, vec![lease(THREE as u64, AGENT), lease(FOURTH, AGENT)])?;
    queue(&rig.bus, vec![lease(FIVE as u64, AGENT)])?;
    let store = store_for(&rig);
    let mut follower = Follower::default();
    let report = round(&mut rig, &store, &mut follower).await?;
    assert_eq!(report.leases, FIVE);
    assert_eq!(rig.bus.fetches.load(Ordering::SeqCst), THREE);
    assert!(!follower.behind);
    let mut behind = self::rig(1)?;
    (1..=MAX_FETCHES_PER_ROUND as u64 + 1).try_for_each(|token| queue(&behind.bus, vec![lease(token, AGENT)]))?;
    let behind_store = store_for(&behind);
    let capped = round(&mut behind, &behind_store, &mut follower).await?;
    assert_eq!(capped.leases, MAX_FETCHES_PER_ROUND);
    assert_eq!(behind.bus.fetches.load(Ordering::SeqCst), MAX_FETCHES_PER_ROUND);
    assert!(follower.behind);
    let next = round(&mut behind, &behind_store, &mut follower).await?;
    assert_eq!(next.leases, 1);
    assert!(!follower.behind);
    drop(guard);
    assert_eq!(written(&buffer)?.matches("dhcp consumer behind").count(), 1);
    Ok(())
}


#[tokio::test]
async fn a_bus_that_fails_or_panics_is_a_named_round_error_and_a_start_failure_until_a_fetch_worked() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    let store = store_for(&rig);
    let mut follower = Follower::default();
    rig.bus.fail_fetch.store(true, Ordering::SeqCst);
    let failed = round(&mut rig, &store, &mut follower).await;
    assert!(matches!(failed, Err(RoundError::Nats(_))), "{failed:?}");
    assert_eq!(follower.source.class, SOURCE_NATS_DOWN);
    assert!(!rig.run.ready);
    let unavailable = start_failure(&failed, rig.run.ready, TENANT).ok_or("a start failure")?;
    assert!(unavailable.to_string().contains("dhcp-acme"), "{unavailable}");
    assert!(start_failure(&failed, true, TENANT).is_none());
    assert!(start_failure(&Ok(RoundReport::default()), false, TENANT).is_none());
    assert!(start_failure(&Err(RoundError::LookupFailed), false, TENANT).is_none());
    rig.bus.fail_fetch.store(false, Ordering::SeqCst);
    rig.bus.panic_fetch.store(true, Ordering::SeqCst);
    let panicked = round(&mut rig, &store, &mut follower).await;
    assert!(matches!(panicked, Err(RoundError::NatsPanic)), "{panicked:?}");
    assert!(start_failure(&panicked, false, TENANT).is_some());
    Ok(())
}


#[tokio::test]
async fn a_failed_acknowledgement_or_progress_is_counted_and_never_fatal() -> TestResult {
    let (buffer, guard) = capture();
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    rig.bus.fail_ack.store(true, Ordering::SeqCst);
    rig.bus.fail_progress.store(true, Ordering::SeqCst);
    queue(
        &rig.bus,
        vec![lease(1, AGENT), delivery(SECOND, "site9", &event("10.0.0.2", "aa:bb:cc:dd:00:02"))],
    )?;
    let store = store_for(&rig);
    let mut follower = Follower::default();
    let report = round(&mut rig, &store, &mut follower).await?;
    assert_eq!(report.history.inserted, 1);
    assert_eq!(rig.run.last.ack_failed, TWO);
    drop(guard);
    assert!(written(&buffer)?.contains("dhcp progress acknowledgement failed"));
    Ok(())
}


struct Shared(Arc<Mutex<Vec<u8>>>);


impl Write for Shared {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .map_err(|_poisoned| std::io::Error::other("poisoned"))?
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn capture() -> (Arc<Mutex<Vec<u8>>>, tracing::dispatcher::DefaultGuard) {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&buffer);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Shared(Arc::clone(&writer)))
            .finish(),
    );
    (buffer, tracing::dispatcher::set_default(&dispatch))
}


fn written(buffer: &Arc<Mutex<Vec<u8>>>) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = buffer.lock().map_err(|_poisoned| "poisoned")?.clone();
    Ok(String::from_utf8(bytes)?)
}


fn captured(tally: &Tally) -> Result<String, Box<dyn std::error::Error>> {
    let (buffer, guard) = capture();
    log_tally(tally);
    drop(guard);
    written(&buffer)
}


#[tokio::test]
async fn a_flood_of_refusals_is_one_warning_per_round_with_counts_only() -> TestResult {
    let mut rig = rig(BIG_BATCH)?;
    let mut hostile = event("10.0.0.2", "aa:bb:cc:dd:00:02");
    set(&mut hostile, "/host/hostname", json!(format!("{MARKER} bad host")))?;
    let batch: Vec<Delivery> = (1..=BIG_BATCH as u64).map(|token| delivery(token, AGENT, &hostile)).collect();
    queue(&rig.bus, batch)?;
    let store = store_for(&rig);
    let mut follower = Follower::default();
    round(&mut rig, &store, &mut follower).await?;
    let text = captured(&rig.run.last)?;
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("bad_hostname=1000") && text.contains("site1:bad_hostname=1000"), "{text}");
    assert!(!text.contains(MARKER));
    assert!(captured(&Tally::default())?.is_empty());
    let mut quiet = Tally::default();
    quiet.reasons.insert(Refusal::OtherProducer, 1);
    assert!(captured(&quiet)?.is_empty());
    quiet.ack_failed = 1;
    assert!(captured(&quiet)?.contains("ack_failed=1"));
    Ok(())
}


#[test]
fn only_the_data_classes_of_a_server_refusal_isolate_one_event() -> TestResult {
    assert!(data_class(&failure("22P02")));
    assert!(data_class(&failure("23505")));
    assert!(data_class(&failure("42601")));
    assert!(data_class(&failure("P0001")));
    assert!(!data_class(&failure("08006")));
    assert!(!data_class(&failure("53300")));
    assert!(!data_class(&failure("57014")));
    assert!(!data_class(&PgError::ClientDeadline { seconds: 1 }));
    assert!(!data_class(&PgError::InvalidTenant));
    let wrapped = RoundError::Alerts(StoreError::Pg(failure("22P02")));
    assert!(dhcp_kea::ingest::round_data_class(&wrapped));
    assert!(dhcp_kea::ingest::round_data_class(&RoundError::Pg(failure("23505"))));
    assert!(!dhcp_kea::ingest::round_data_class(&RoundError::LookupFailed));
    Ok(())
}


#[test]
fn the_settings_name_exactly_one_source_and_the_bus_settings_are_bounded() -> TestResult {
    let dir = tempdir()?;
    let good = service(dir.path(), nats_settings(dir.path(), DEFAULT_MAX_MESSAGES));
    validate_settings(&good)?;
    let both = ServiceSettings {
        lease_file: Some(dir.path().join("leases")),
        ..good.clone()
    };
    let neither = ServiceSettings { nats: None, ..good.clone() };
    assert!(validate_settings(&both).is_err());
    assert!(validate_settings(&neither).is_err());
    let with = |change: fn(&mut NatsSettings)| {
        let mut nats = nats_settings(dir.path(), DEFAULT_MAX_MESSAGES);
        change(&mut nats);
        check_nats(&good, &nats).is_err()
    };
    assert!(with(|nats| nats.max_messages = 0));
    assert!(with(|nats| nats.max_messages = BIG_BATCH + 1));
    assert!(with(|nats| nats.url = "http://example.org".to_owned()));
    assert!(with(|nats| nats.url = "nats://example.org:4222".to_owned()));
    assert!(with(|nats| nats.ack_wait_ms = DEADLINE * BIG_BATCH as u64));
    assert!(with(|nats| nats.user = Some("x".to_owned())));
    assert!(!with(|nats| nats.url = "tls://example.org:4222".to_owned()));
    Ok(())
}


#[test]
fn only_the_fetch_deadline_of_the_bus_settings_is_live() -> TestResult {
    let dir = tempdir()?;
    let baseline = service(dir.path(), nats_settings(dir.path(), DEFAULT_MAX_MESSAGES));
    let live = |change: fn(&mut NatsSettings)| {
        let mut nats = nats_settings(dir.path(), DEFAULT_MAX_MESSAGES);
        change(&mut nats);
        start_only_changed(
            &baseline,
            &ServiceSettings {
                nats: Some(nats),
                ..baseline.clone()
            },
        )
    };
    assert!(!live(|nats| nats.fetch_deadline_ms += 1));
    assert!(live(|nats| nats.url = "tls://other:4222".to_owned()));
    assert!(live(|nats| nats.max_messages += 1));
    assert!(live(|nats| nats.ack_wait_ms += 1));
    assert!(start_only_changed(
        &baseline,
        &ServiceSettings {
            nats: None,
            lease_file: Some(PathBuf::from("/x")),
            ..baseline.clone()
        }
    ));
    assert!(start_only_changed(
        &ServiceSettings {
            nats: None,
            lease_file: Some(PathBuf::from("/x")),
            ..baseline.clone()
        },
        &baseline
    ));
    assert_ne!(
        dhcp_kea::serve::settings_state(&baseline),
        dhcp_kea::serve::settings_state(&ServiceSettings {
            nats: None,
            ..baseline.clone()
        })
    );
    Ok(())
}


#[test]
fn the_consumer_is_the_tenants_durable_on_the_events_stream() -> TestResult {
    let nats = nats_settings(Path::new("/x"), DEFAULT_MAX_MESSAGES);
    let ingest = ingest_settings(TENANT, &nats);
    assert_eq!((ingest.nats_consumer.as_str(), ingest.nats_stream.as_str()), ("dhcp-acme", "events"));
    assert_eq!(ingest.max_batch_messages, DEFAULT_MAX_MESSAGES);
    assert_eq!(session_target(TENANT).filter_subject, "events.acme");
    assert!(ingest_state(&IngestSettings::default()).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_production_link_opens_no_connection_until_the_first_fetch_and_a_missing_server_is_an_error() -> TestResult {
    let dir = tempdir()?;
    std::fs::write(dir.path().join("sources"), SOURCES_TEXT)?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let stopping = Arc::new(AtomicBool::new(false));
    let mut nats = nats_settings(dir.path(), DEFAULT_MAX_MESSAGES);
    nats.url = format!("nats://127.0.0.1:{CLOSED_PORT}");
    let settings = service(dir.path(), nats.clone());
    let mut run = open_run(
        &settings,
        &nats,
        production_link,
        (reload_audit(&log, &stopping), reload_audit(&log, &stopping)),
    )?;
    let store = Store::default();
    let mut follower = Follower::default();
    let exec = executor(&store);
    let known = KnownDevices::default();
    let scope = tenant_scope(TENANT)?;
    let failed = nats_round(&exec, (&scope, &known), &mut run, &mut follower, (&settings, &nats, NOW)).await;
    assert!(matches!(failed, Err(RoundError::Nats(_))), "{failed:?}");
    assert!(!run.ready);
    let missing = ServiceSettings {
        nats: Some(NatsSettings {
            sources_file: dir.path().join("absent"),
            ..nats.clone()
        }),
        ..settings.clone()
    };
    close_run(run);
    assert!(open_run(
        &missing,
        missing.nats.as_ref().ok_or("nats")?,
        production_link,
        (reload_audit(&log, &stopping), reload_audit(&log, &stopping))
    )
    .is_err());
    Ok(())
}


#[test]
fn the_protected_files_of_the_bus_mode_hold_the_allowlist_and_no_lease_file() -> TestResult {
    let root = Path::new("/srv/dhcp");
    let pg = core_pg::settings::PgSettings {
        host: "127.0.0.1".to_owned(),
        port: CLOSED_PORT,
        database: "ostyr".to_owned(),
        user: "ostyr".to_owned(),
        password_file: "/srv/dhcp/pw".to_owned(),
        ca_file: "/srv/dhcp/ca".to_owned(),
        connect_timeout_secs: TEN as u64,
        statement_timeout_secs: TEN as u64,
    };
    let settings = service(root, nats_settings(root, DEFAULT_MAX_MESSAGES));
    let files = dhcp_kea::heartbeat::protected_files(&root.join("dhcp.yaml"), &settings, &pg)?;
    assert_eq!(files.len(), SEVEN);
    assert_eq!(files.last(), Some(&root.join("sources")));
    assert!(files.iter().all(|file| !file.ends_with("leases.csv")));
    Ok(())
}


#[test]
fn the_protected_files_of_the_bus_mode_hold_the_secret_files_when_set() -> TestResult {
    let root = Path::new("/srv/dhcp");
    let pg = core_pg::settings::PgSettings {
        host: "127.0.0.1".to_owned(),
        port: CLOSED_PORT,
        database: "ostyr".to_owned(),
        user: "ostyr".to_owned(),
        password_file: "/srv/dhcp/pw".to_owned(),
        ca_file: "/srv/dhcp/ca".to_owned(),
        connect_timeout_secs: TEN as u64,
        statement_timeout_secs: TEN as u64,
    };
    let mut nats = nats_settings(root, DEFAULT_MAX_MESSAGES);
    nats.ca_file = Some(root.join("nats-ca"));
    nats.credentials_file = Some(root.join("nats-creds"));
    nats.password_file = Some(root.join("nats-pw"));
    let files = dhcp_kea::heartbeat::protected_files(&root.join("dhcp.yaml"), &service(root, nats), &pg)?;
    for name in ["nats-ca", "nats-creds", "nats-pw", "sources"] {
        assert!(files.contains(&root.join(name)), "{name}");
    }
    Ok(())
}


#[tokio::test]
async fn a_failure_that_changes_class_while_one_event_is_isolated_keeps_every_message_unacknowledged() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    queue(&rig.bus, vec![lease(1, AGENT), lease(SECOND, AGENT)])?;
    let store = Store {
        bus: Arc::clone(&rig.bus),
        mixed: true,
        ..Store::default()
    };
    let mut follower = Follower::default();
    let failed = round(&mut rig, &store, &mut follower).await;
    assert!(matches!(failed, Err(RoundError::History(_))), "{failed:?}");
    assert!(acked(&rig.bus)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_alert_failure_that_changes_class_while_one_event_is_isolated_keeps_the_messages_unacknowledged() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    queue(&rig.bus, vec![lease(1, AGENT), lease(SECOND, AGENT)])?;
    let store = Store {
        bus: Arc::clone(&rig.bus),
        mixed_alerts: true,
        ..Store::default()
    };
    let mut follower = Follower::default();
    let failed = round(&mut rig, &store, &mut follower).await;
    assert!(matches!(failed, Err(RoundError::Alerts(_))), "{failed:?}");
    assert!(acked(&rig.bus)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_round_that_cannot_reach_postgresql_is_an_error_before_any_fetch() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    let pg = core_pg::settings::PgSettings {
        host: "127.0.0.1".to_owned(),
        port: CLOSED_PORT,
        database: "ostyr".to_owned(),
        user: "ostyr".to_owned(),
        password_file: rig.dir.path().join("absent-password").display().to_string(),
        ca_file: rig.dir.path().join("absent-ca").display().to_string(),
        connect_timeout_secs: TEN as u64,
        statement_timeout_secs: TEN as u64,
    };
    let record = Mutex::new(core_config::heartbeat::round_start());
    let mut follower = Follower::default();
    let outcome = dhcp_kea::serve::nats_one_round(
        &pg,
        &rig.scope,
        (&rig.settings, &rig.nats, &KnownDevices::default()),
        (&mut follower, &record, &mut rig.run),
    )
    .await;
    assert!(outcome.is_err());
    assert_eq!(rig.bus.fetches.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn an_alert_insert_that_fails_with_a_connection_class_leaves_the_batch_unacknowledged() -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    queue(&rig.bus, vec![lease(1, AGENT)])?;
    let store = Store {
        bus: Arc::clone(&rig.bus),
        alert_down: true,
        ..Store::default()
    };
    let mut follower = Follower::default();
    let failed = round(&mut rig, &store, &mut follower).await;
    assert!(matches!(failed, Err(RoundError::Alerts(_))), "{failed:?}");
    assert!(acked(&rig.bus)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_refused_allowlist_edit_is_logged_at_the_next_round_and_the_old_list_serves() -> TestResult {
    let (buffer, guard) = capture();
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    std::fs::write(rig.dir.path().join("sources"), "site1 !tag\n")?;
    queue(&rig.bus, vec![lease(1, AGENT)])?;
    let store = store_for(&rig);
    let mut follower = Follower::default();
    let report = round(&mut rig, &store, &mut follower).await?;
    assert_eq!(report.history.inserted, 1);
    drop(guard);
    assert!(written(&buffer)?.contains("allowlist edit refused"));
    Ok(())
}


#[test]
fn the_bus_settings_default_every_number_and_a_refused_engine_or_link_is_a_start_error() -> TestResult {
    let dir = tempdir()?;
    let file = dir.path().join("dhcp.yaml");
    std::fs::write(
        &file,
        "tenant: acme\npg_settings: /p\nnats:\n  url: nats://127.0.0.1:4222\n  sources_file: /s\nknown_file: /k\naudit_file: /a\n\
             interval_seconds: 10\nstatement_deadline_seconds: 30\n",
    )?;
    let loaded = dhcp_kea::serve::load_settings(&file)?;
    let nats = loaded.nats.ok_or("nats")?;
    assert_eq!(
        (
            nats.max_messages,
            nats.ack_wait_ms,
            nats.fetch_deadline_ms,
            nats.request_timeout_ms,
            nats.ping_interval_ms
        ),
        (
            DEFAULT_MAX_MESSAGES,
            DEFAULT_ACK_WAIT_MS,
            DEFAULT_FETCH_DEADLINE_MS,
            DEFAULT_REQUEST_TIMEOUT_MS,
            DEFAULT_PING_INTERVAL_MS
        )
    );
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let stopping = Arc::new(AtomicBool::new(false));
    let long = ServiceSettings {
        tenant: "t".repeat(LONG_TENANT),
        ..service(dir.path(), nats_settings(dir.path(), DEFAULT_MAX_MESSAGES))
    };
    std::fs::write(dir.path().join("sources"), SOURCES_TEXT)?;
    let invalid = open_run(
        &long,
        long.nats.as_ref().ok_or("nats")?,
        production_link,
        (reload_audit(&log, &stopping), reload_audit(&log, &stopping)),
    );
    assert!(invalid.is_err());
    let refusing = open_run(
        &service(dir.path(), nats_settings(dir.path(), DEFAULT_MAX_MESSAGES)),
        &nats_settings(dir.path(), DEFAULT_MAX_MESSAGES),
        refused_link,
        (reload_audit(&log, &stopping), reload_audit(&log, &stopping)),
    );
    assert!(refusing.is_err());
    Ok(())
}


fn refused_link(
    _settings: Arc<core_config::reload::ReloadEngine<IngestSettings>>,
    _target: siem_ingest::model::SessionTarget,
) -> Result<Wiring, siem_ingest::error::NatsError> {
    Err(siem_ingest::error::NatsError::NotConnected)
}


/// The history model for the store, no alerts; `whole_group_refused` refuses every statement of more than one lease as a data error.
fn model_only<'a>(
    model: &'a crate::history::Store,
    whole_group_refused: bool,
) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + Sync + 'a {
    let inner = crate::history::executor(model);
    move |scope, sql, params| -> RowFuture<'a> {
        let grouped = params
            .get(1)
            .and_then(|docs| serde_json::from_str::<Vec<serde_json::Value>>(docs).ok())
            .is_some_and(|docs| docs.len() > 1);
        if sql == STORE_SQL && grouped && whole_group_refused {
            Box::pin(ready(Err(failure("22001"))))
        } else if sql == STORE_SQL {
            inner(scope, sql, params)
        } else {
            Box::pin(ready(Ok(vec![vec!["0".to_owned()]])))
        }
    }
}


async fn bus_round_expires_the_row_past_the_setting(whole_group_refused: bool) -> TestResult {
    let mut rig = rig(DEFAULT_MAX_MESSAGES)?;
    queue(&rig.bus, vec![lease(1, AGENT), lease(SECOND, AGENT)])?;
    let model = crate::history::Store::default();
    let exec = model_only(&model, whole_group_refused);
    let ages = [OUTSIDE_DAYS * DAY, INSIDE_DAYS * DAY];
    crate::retention::seed(&model_only(&model, false), &rig.scope, AGENT, NOW, &ages).await?;
    let known = KnownDevices::default();
    let mut follower = Follower::default();
    nats_round(&exec, (&rig.scope, &known), &mut rig.run, &mut follower, (&rig.settings, &rig.nats, NOW)).await?;
    assert_eq!(crate::retention::seeded(&model, &ages, NOW)?, vec![false, true]);
    Ok(())
}


#[tokio::test]
async fn a_bus_group_is_stored_with_the_retention_of_the_settings() -> TestResult {
    bus_round_expires_the_row_past_the_setting(false).await
}


#[tokio::test]
async fn a_bus_lease_stored_alone_takes_the_retention_of_the_settings() -> TestResult {
    bus_round_expires_the_row_past_the_setting(true).await
}
