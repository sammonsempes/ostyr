mod types;


use alerts::error::StoreError;
use alerts::model::Alert;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use core_pg::transaction::{BEGIN_SQL, ROLLBACK_SQL};
use hunt_packs::finding_alerts::Publication;
use hunt_packs::finding_alerts::{Target, MICROS_PER_SECOND};
use hunt_packs::model::EntityKind;
use hunt_packs::model::{Baseline, Cost, HuntPack, Source};
use hunt_packs::publish::{publish_window, ADD_SQL, CASE_ADD_SQL, CASE_LOCK_SQL, CASE_PRUNE_SQL, CASE_USED_SQL, LOCK_SQL, PRUNE_SQL, USED_SQL};
use hunt_packs::run::{Entities, HuntOutcome, RunError, WideText};
use hunt_packs::schedule::{due_runs, RunWindow, ScheduleError};
use hunt_packs::store::{last_done, record_done, Param, FINDING_CONFLICT, FINDING_INSERTED, FINDING_REPLAY, FINDING_SQL, GET_SQL, SET_SQL};
use hunt_packs::tick::{
    check_limits, never_stopped, publication_of, tick, Hooks, PackStatus, RunRecord, TickError, TickLimits, DEFAULT_MAX_RUNS_PER_TICK,
    MAX_CLOCK_SKEW, MAX_RUNS_PER_TICK_CEILING, MAX_TENANTS_CEILING,
};
use hunt_packs::types::{ControlFuture, ExecFuture, InsertFuture, PublishFn, PublishFuture, RunFn, StoppedFn};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::future::{ready, Ready};
use std::io::Write;
use std::rc::Rc;
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;
use types::{Calls, Log, Snapshot, Store, TestResult};


const HOUR: i64 = 3_600;


const BOUND_MATCHES: u64 = 11;


const MIDNIGHT: i64 = 1_641_600_000;


const H2: i64 = MIDNIGHT + 2 * HOUR;


const H3: i64 = MIDNIGHT + 3 * HOUR;


const H4: i64 = MIDNIGHT + 4 * HOUR;


const H5: i64 = MIDNIGHT + 5 * HOUR;


const SLACK: i64 = 10;


const YEAR_9999: i64 = 253_402_300_799;


const TWO: usize = 2;


const EVEN: i64 = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


fn pack(id: &str, source: Source) -> HuntPack {
    HuntPack {
        id: id.to_owned(),
        title: "T".to_owned(),
        hypothesis: "H".to_owned(),
        technique: "T1059".to_owned(),
        source,
        query: "SELECT 1".to_owned(),
        schedule_seconds: HOUR as u64,
        window_seconds: HOUR as u64,
        cost: Cost {
            max_rows: 1,
            max_seconds: 1,
            max_bytes_read: Some(1),
        },
        baseline: Baseline { max_matches: 0 },
        tests: Vec::new(),
    }
}


fn never(_end: i64) -> bool {
    false
}


fn at_four(end: i64) -> bool {
    end == H4
}


fn always(_end: i64) -> bool {
    true
}


fn recorder(log: &Log, fails: fn(i64) -> bool) -> impl FnMut(&HuntPack, &str, i64) -> Result<HuntOutcome, RunError> {
    let shared = Rc::clone(log);
    move |pack, tenant, end| {
        shared.borrow_mut().push((tenant.to_owned(), pack.id.clone(), end));
        if fails(end) {
            Err(RunError::Malformed)
        } else {
            Ok(HuntOutcome {
                matches: 1,
                finding: (end / HOUR) % EVEN == 0,
                bound: None,
                entities: None,
            })
        }
    }
}


fn future_due(_pack: &HuntPack, _last: Option<i64>, now: i64, _grace: i64, _max: u32) -> Result<Vec<RunWindow>, ScheduleError> {
    Ok(vec![RunWindow { start: now, end: now + 1 }])
}


fn broken_due(_pack: &HuntPack, _last: Option<i64>, _now: i64, _grace: i64, _max: u32) -> Result<Vec<RunWindow>, ScheduleError> {
    Err(ScheduleError::OutOfRange)
}


fn hooks<'a>(run: &'a mut RunFn<'a>, publish: &'a mut PublishFn<'a>) -> Hooks<'a> {
    Hooks {
        run,
        due: due_runs,
        stopped: &never_stopped,
        publish,
    }
}


/// What a publisher fakes: the failing statement, a flag raised on a statement, a stop flag, a failing alert insert and a failing control statement.
#[derive(Default)]
struct Wiring {
    failing: &'static str,
    raise: Option<(Rc<Cell<bool>>, &'static str)>,
    stop: Option<Rc<Cell<bool>>>,
    insert_error: Option<fn() -> StoreError>,
    case_error: Option<fn() -> cases::error::CaseStoreError>,
    control_failing: &'static str,
}


fn publisher(store: &Store, calls: &Calls) -> impl FnMut(Publication) -> PublishFuture {
    wired(store, calls, Wiring::default())
}


fn pg_failure() -> StoreError {
    StoreError::Pg(PgError::LegacyRecords)
}


fn refusal() -> StoreError {
    StoreError::BadSummary
}


/// The one publish closure of the tick tests: the same `publish_window` as production over the in-memory store, with a snapshot restored on ROLLBACK.
fn wired(store: &Store, calls: &Calls, wiring: Wiring) -> impl FnMut(Publication) -> PublishFuture {
    let shared = Rc::clone(store);
    let counter = Rc::clone(calls);
    let Wiring {
        failing,
        raise,
        stop,
        insert_error,
        case_error,
        control_failing,
    } = wiring;
    move |publication| -> PublishFuture {
        let mut inner = fake_full(&shared, &counter, failing, raise.clone());
        let writes = Rc::clone(&shared);
        let writes_cases = Rc::clone(&shared);
        let boundaries = Rc::clone(&shared);
        let saved: Snapshot = Rc::new(RefCell::new(None));
        let stop_flag = stop.clone();
        Box::pin(async move {
            let mut exec =
                move |scope: &TenantScope, sql: &'static str, params: Vec<Param>| -> ExecFuture<'static> { Box::pin(inner(scope, sql, params)) };
            let mut insert = move |scope: &TenantScope, found: Vec<Alert>| -> InsertFuture<'static> {
                let tenant = tenant_of(scope).to_owned();
                let fresh = found
                    .iter()
                    .filter(|alert| writes.borrow_mut().insert((tenant.clone(), format!("alert#{}", alert.id)), 1).is_none())
                    .count();
                Box::pin(ready(insert_error.map_or(Ok(fresh), |make| Err(make()))))
            };
            let case_store = Rc::clone(&writes_cases);
            let mut cases =
                move |scope: &TenantScope, _case: cases::model::Case, key: String, _alert: String| -> hunt_packs::types::CaseFuture<'static> {
                    let tenant = tenant_of(scope).to_owned();
                    let opened = case_store.borrow_mut().insert((tenant, format!("case#{key}")), 1).is_none();
                    Box::pin(ready(case_error.map_or(Ok(opened), |make| Err(make()))))
                };
            let mut control = move |sql: &'static str| -> ControlFuture<'static> {
                let seen = boundaries.borrow().get(&("ctl".to_owned(), sql.to_owned())).copied().unwrap_or(0);
                boundaries.borrow_mut().insert(("ctl".to_owned(), sql.to_owned()), seen + 1);
                if sql == BEGIN_SQL {
                    *saved.borrow_mut() = Some(boundaries.borrow().clone());
                }
                if sql == ROLLBACK_SQL {
                    if let Some(before) = saved.borrow_mut().take() {
                        let rollbacks = before.get(&("ctl".to_owned(), ROLLBACK_SQL.to_owned())).copied().unwrap_or(0);
                        *boundaries.borrow_mut() = before;
                        boundaries.borrow_mut().insert(("ctl".to_owned(), ROLLBACK_SQL.to_owned()), rollbacks + 1);
                    }
                }
                Box::pin(ready(if sql == control_failing { Err(PgError::LegacyRecords) } else { Ok(()) }))
            };
            let stopped = move || stop_flag.as_ref().is_some_and(|flag| flag.get());
            publish_window(&mut exec, &mut insert, &mut cases, &mut control, &stopped, &publication).await
        })
    }
}


fn answer(store: &Store, scope: &TenantScope, sql: &'static str, params: &[Param]) -> Result<Vec<i64>, PgError> {
    let tenant = tenant_of(scope).to_owned();
    let mut map = store.borrow_mut();
    match (sql, params) {
        (GET_SQL, [Param::Text(pack)]) => Ok(map.get(&(tenant, pack.clone())).copied().into_iter().collect()),
        (SET_SQL, [Param::Text(pack), Param::Int(end)]) => {
            let stored = map.entry((tenant, pack.clone())).or_insert(*end);
            *stored = (*stored).max(*end);
            Ok(vec![*stored])
        }
        (FINDING_SQL, [Param::Text(pack), _, Param::Int(end), Param::Int(matches), _]) => {
            let key = (tenant, format!("{pack}@{end}"));
            let fresh = !map.contains_key(&key);
            let held = *map.entry(key).or_insert(*matches);
            Ok(match (fresh, held == *matches) {
                (true, _) => vec![FINDING_INSERTED],
                (false, true) => vec![FINDING_REPLAY],
                (false, false) => vec![FINDING_CONFLICT],
            })
        }
        (LOCK_SQL, [Param::Text(_)]) => Ok(vec![1]),
        (USED_SQL, [Param::Text(finding), Param::Int(day)]) => {
            Ok(map.get(&(tenant, format!("budget#{finding}#{day}"))).copied().into_iter().collect())
        }
        (ADD_SQL, [Param::Text(finding), Param::Int(day), Param::Int(added)]) => {
            let total = map.entry((tenant, format!("budget#{finding}#{day}"))).or_insert(0);
            *total += *added;
            Ok(vec![*total])
        }
        (PRUNE_SQL, [Param::Int(_)]) => Ok(vec![0]),
        (CASE_LOCK_SQL, []) => Ok(vec![1]),
        (CASE_USED_SQL, [Param::Int(day)]) => Ok(map.get(&(tenant, format!("case_budget#{day}"))).copied().into_iter().collect()),
        (CASE_ADD_SQL, [Param::Int(day), Param::Int(added)]) => {
            let total = map.entry((tenant, format!("case_budget#{day}"))).or_insert(0);
            *total += *added;
            Ok(vec![*total])
        }
        (CASE_PRUNE_SQL, [Param::Int(_)]) => Ok(vec![0]),
        _ => Err(PgError::InvalidTenant),
    }
}


fn fake(store: &Store, calls: &Calls) -> impl FnMut(&TenantScope, &'static str, Vec<Param>) -> Ready<Result<Vec<i64>, PgError>> {
    fake_failing(store, calls, "")
}


fn fake_failing(
    store: &Store,
    calls: &Calls,
    failing: &'static str,
) -> impl FnMut(&TenantScope, &'static str, Vec<Param>) -> Ready<Result<Vec<i64>, PgError>> {
    fake_full(store, calls, failing, None)
}


/// The one executor closure of the tick tests: every test shares its instantiation of the generic tick code, so each line is run by it.
fn fake_full(
    store: &Store,
    calls: &Calls,
    failing: &'static str,
    raise: Option<(Rc<Cell<bool>>, &'static str)>,
) -> impl FnMut(&TenantScope, &'static str, Vec<Param>) -> Ready<Result<Vec<i64>, PgError>> {
    let shared = Rc::clone(store);
    let counter = Rc::clone(calls);
    move |scope, sql, params| {
        *counter.borrow_mut() += 1;
        if let Some((flag, needle)) = &raise {
            if sql.contains(needle) {
                flag.set(true);
            }
        }
        ready(if sql == failing {
            Err(PgError::LegacyRecords)
        } else {
            answer(&shared, scope, sql, &params)
        })
    }
}


fn fresh() -> (Store, Calls, Log) {
    (
        Rc::new(RefCell::new(HashMap::new())),
        Rc::new(RefCell::new(0)),
        Rc::new(RefCell::new(Vec::new())),
    )
}


fn tenants(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}


fn stored(store: &Store, tenant: &str, pack_id: &str) -> Option<i64> {
    store.borrow().get(&(tenant.to_owned(), pack_id.to_owned())).copied()
}


fn call(tenant: &str, pack_id: &str, end: i64) -> (String, String, i64) {
    (tenant.to_owned(), pack_id.to_owned(), end)
}


#[tokio::test]
async fn first_tick_runs_and_records_only_the_latest_window() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let first = report.packs.first().ok_or("no entry")?;
    assert_eq!(first.status, PackStatus::Done);
    assert_eq!(first.runs, vec![RunRecord { end: H5, finding: false }]);
    assert_eq!(first.last_end, Some(H5));
    assert_eq!(stored(&store, "a", "p"), Some(H5));
    assert_eq!(*log.borrow(), vec![call("a", "p", H5)]);
    Ok(())
}


#[tokio::test]
async fn a_catch_up_runs_every_window_oldest_first() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    record_done(&mut exec, "a", "p", H2).await?;
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let ends: Vec<i64> = report.packs.iter().flat_map(|entry| entry.runs.iter().map(|item| item.end)).collect();
    assert_eq!(ends, vec![H3, H4, H5]);
    assert_eq!(*log.borrow(), vec![call("a", "p", H3), call("a", "p", H4), call("a", "p", H5)]);
    assert_eq!(last_done(&mut exec, "a", "p").await?, Some(H5));
    Ok(())
}


#[tokio::test]
async fn a_failed_window_is_not_recorded_and_is_retried() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut failing = recorder(&log, at_four);
    record_done(&mut exec, "a", "p", H2).await?;
    let packs = [pack("p", Source::Clickhouse)];
    let limits = TickLimits::default();
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &limits,
        &mut exec,
        &mut hooks(&mut failing, &mut publish),
    )
    .await?;
    let first = report.packs.first().ok_or("no entry")?;
    assert!(matches!(first.status, PackStatus::RunFailed(_)));
    assert_eq!(first.runs.len(), 1);
    assert_eq!(first.attempted, TWO);
    assert_eq!(*log.borrow(), vec![call("a", "p", H3), call("a", "p", H4)]);
    assert_eq!(stored(&store, "a", "p"), Some(H3));
    log.borrow_mut().clear();
    let mut healthy = recorder(&log, never);
    let again = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &limits,
        &mut exec,
        &mut hooks(&mut healthy, &mut publish),
    )
    .await?;
    let ends: Vec<i64> = again.packs.iter().flat_map(|entry| entry.runs.iter().map(|item| item.end)).collect();
    assert_eq!(ends, vec![H4, H5]);
    assert_eq!(*log.borrow(), vec![call("a", "p", H4), call("a", "p", H5)]);
    Ok(())
}


#[tokio::test]
async fn a_runner_that_always_fails_moves_no_state() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, always);
    record_done(&mut exec, "a", "p", H2).await?;
    let packs = [pack("p", Source::Clickhouse)];
    tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(*log.borrow(), vec![call("a", "p", H3)]);
    assert_eq!(stored(&store, "a", "p"), Some(H2));
    Ok(())
}


#[tokio::test]
async fn a_poisoned_state_runs_nothing_for_that_pack_only() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    record_done(&mut exec, "a", "p", YEAR_9999).await?;
    let packs = [pack("p", Source::Clickhouse), pack("q", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a", "b"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let poisoned = report.packs.first().ok_or("no entry")?;
    assert_eq!(poisoned.status, PackStatus::StateInFuture);
    assert!(poisoned.runs.is_empty());
    assert_eq!(*log.borrow(), vec![call("a", "q", H5), call("b", "p", H5), call("b", "q", H5)]);
    assert_eq!(stored(&store, "a", "p"), Some(YEAR_9999));
    assert_eq!(stored(&store, "a", "q"), Some(H5));
    assert_eq!(stored(&store, "b", "p"), Some(H5));
    Ok(())
}


#[tokio::test]
async fn a_state_inside_the_clock_skew_is_accepted() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    record_done(&mut exec, "a", "p", H5).await?;
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 - MAX_CLOCK_SKEW,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(report.packs.first().ok_or("no entry")?.status, PackStatus::Done);
    assert!(log.borrow().is_empty());
    Ok(())
}


#[tokio::test]
async fn a_state_one_second_past_the_clock_skew_is_in_the_future() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    record_done(&mut exec, "a", "p", H5).await?;
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 - MAX_CLOCK_SKEW - 1,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(report.packs.first().ok_or("no entry")?.status, PackStatus::StateInFuture);
    assert!(log.borrow().is_empty());
    assert_eq!(stored(&store, "a", "p"), Some(H5));
    Ok(())
}


#[tokio::test]
async fn a_clock_going_backwards_records_nothing_backwards() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let limits = TickLimits::default();
    tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &limits,
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    log.borrow_mut().clear();
    let back = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &limits,
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert!(back.packs.iter().all(|entry| entry.runs.is_empty()));
    assert!(log.borrow().is_empty());
    assert_eq!(stored(&store, "a", "p"), Some(H5));
    Ok(())
}


#[tokio::test]
async fn an_end_after_now_is_refused_and_nothing_is_recorded() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let mut future = Hooks {
        run: &mut run,
        due: future_due,
        stopped: &never_stopped,
        publish: &mut publish,
    };
    let report = tick(&tenants(&["a"]), &packs, H5, &TickLimits::default(), &mut exec, &mut future).await?;
    let first = report.packs.first().ok_or("no entry")?;
    assert_eq!(first.status, PackStatus::FutureEnd);
    assert_eq!(first.attempted, 0);
    assert!(log.borrow().is_empty());
    assert_eq!(stored(&store, "a", "p"), None);
    Ok(())
}


#[tokio::test]
async fn a_schedule_error_stops_the_pack() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let mut broken = Hooks {
        run: &mut run,
        due: broken_due,
        stopped: &never_stopped,
        publish: &mut publish,
    };
    let report = tick(&tenants(&["a"]), &packs, H5, &TickLimits::default(), &mut exec, &mut broken).await?;
    assert!(matches!(report.packs.first().ok_or("no entry")?.status, PackStatus::ScheduleFailed(_)));
    assert!(log.borrow().is_empty());
    Ok(())
}


#[tokio::test]
async fn the_per_tick_cap_defers_the_rest() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    record_done(&mut exec, "a", "p", H2).await?;
    let packs = [pack("p", Source::Clickhouse), pack("q", Source::Clickhouse)];
    let limits = TickLimits {
        max_runs_per_tick: TWO,
        ..TickLimits::default()
    };
    let before = *calls.borrow();
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &limits,
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let first = report.packs.first().ok_or("no entry")?;
    let second = report.packs.get(1).ok_or("no second entry")?;
    assert_eq!(first.status, PackStatus::Deferred);
    assert_eq!(first.runs.len(), TWO);
    assert_eq!(second.status, PackStatus::Deferred);
    assert_eq!(second.attempted, 0);
    assert_eq!(report.deferred, TWO);
    assert_eq!(*log.borrow(), vec![call("a", "p", H3), call("a", "p", H4)]);
    assert_eq!(stored(&store, "a", "p"), Some(H4));
    assert_eq!(stored(&store, "a", "q"), None);
    assert_eq!(*calls.borrow() - before, 1 + TWO + 1 + FOUR);
    Ok(())
}


#[tokio::test]
async fn packs_run_in_id_order_and_osquery_is_skipped() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("b", Source::Clickhouse), pack("o", Source::Osquery), pack("a", Source::Clickhouse)];
    let report = tick(
        &tenants(&["t"]),
        &packs,
        H5,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let ids: Vec<&str> = report.packs.iter().map(|entry| entry.pack_id.as_str()).collect();
    assert_eq!(ids, vec!["a", "b"]);
    assert_eq!(report.skipped_osquery, 1);
    assert_eq!(*log.borrow(), vec![call("t", "a", H5), call("t", "b", H5)]);
    assert_eq!(stored(&store, "t", "o"), None);
    Ok(())
}


#[tokio::test]
async fn two_tenants_are_isolated() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    record_done(&mut exec, "a", "p", H4).await?;
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a", "b"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let for_b = report.packs.get(1).ok_or("no entry for b")?;
    assert_eq!(for_b.tenant, "b");
    assert_eq!(for_b.runs.len(), 1);
    assert_eq!(report.packs.first().ok_or("no entry for a")?.runs.len(), 1);
    assert_eq!(*log.borrow(), vec![call("a", "p", H5), call("b", "p", H5)]);
    assert_eq!(stored(&store, "a", "p"), Some(H5));
    assert_eq!(stored(&store, "b", "p"), Some(H5));
    Ok(())
}


#[tokio::test]
async fn tenant_floods_and_limits_are_refused_before_any_statement() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let limits = TickLimits {
        max_tenants: TWO,
        ..TickLimits::default()
    };
    let flood = tick(
        &tenants(&["a", "b", "c"]),
        &packs,
        H5,
        &limits,
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await;
    let refused = flood.err().ok_or("accepted")?;
    assert!(matches!(refused, TickError::TooManyTenants { count: THREE, max: TWO }));
    assert_eq!(refused.to_string(), "3 tenants, at most 2 per tick");
    let wild_limits = [
        TickLimits {
            max_tenants: 0,
            ..TickLimits::default()
        },
        TickLimits {
            max_tenants: MAX_TENANTS_CEILING + 1,
            ..TickLimits::default()
        },
        TickLimits {
            max_runs_per_tick: MAX_RUNS_PER_TICK_CEILING + 1,
            ..TickLimits::default()
        },
    ];
    for wild in &wild_limits {
        let invalid = check_limits(wild, 1).err().ok_or("accepted")?;
        assert!(matches!(invalid, TickError::InvalidLimits));
        assert_eq!(invalid.to_string(), "max_tenants must be 1 to 10000 and max_runs_per_tick at most 10000");
    }
    assert!(log.borrow().is_empty());
    assert_eq!(*calls.borrow(), 0);
    assert_eq!(TickLimits::default().max_runs_per_tick, DEFAULT_MAX_RUNS_PER_TICK);
    Ok(())
}


#[tokio::test]
async fn bad_tenants_are_refused_once_before_any_statement_and_the_others_run() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a", "-x", "b"]),
        &packs,
        H5,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(report.refused_tenants, 1);
    assert_eq!(report.packs.len(), TWO);
    assert_eq!(*log.borrow(), vec![call("a", "p", H5), call("b", "p", H5)]);
    assert_eq!(*calls.borrow(), FOUR);
    let only_bad = tick(
        &tenants(&["-x"]),
        &packs,
        H5,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!((only_bad.refused_tenants, only_bad.packs.len()), (1, 0));
    assert_eq!(*calls.borrow(), FOUR);
    Ok(())
}


#[tokio::test]
async fn store_errors_stop_the_pack() -> TestResult {
    let packs = [pack("p", Source::Clickhouse)];
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut run = recorder(&log, never);
    let mut broken_read = fake_failing(&store, &calls, GET_SQL);
    let read = tick(
        &tenants(&["a"]),
        &packs,
        H5,
        &TickLimits::default(),
        &mut broken_read,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert!(matches!(read.packs.first().ok_or("no entry")?.status, PackStatus::StoreFailed(_)));
    assert!(log.borrow().is_empty());
    let mut broken_write = fake_failing(&store, &calls, SET_SQL);
    let write = tick(
        &tenants(&["a"]),
        &packs,
        H5,
        &TickLimits::default(),
        &mut broken_write,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let first = write.packs.first().ok_or("no entry")?;
    assert!(matches!(first.status, PackStatus::StoreFailed(_)));
    assert!(first.runs.is_empty());
    assert_eq!(*log.borrow(), vec![call("a", "p", H5)]);
    assert_eq!(stored(&store, "a", "p"), None);
    Ok(())
}


fn findings_in(store: &Store) -> usize {
    store.borrow().keys().filter(|(_, key)| key.contains('@')).count()
}


#[tokio::test]
async fn a_finding_is_stored_and_the_state_advances() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(report.findings_failed, 0);
    assert_eq!(stored(&store, "a", &format!("p@{H4}")), Some(1));
    assert_eq!(stored(&store, "a", "p"), Some(H4));
    let quiet = tick(
        &tenants(&["b"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(quiet.packs.first().ok_or("no entry")?.status, PackStatus::Done);
    assert_eq!(findings_in(&store), 1);
    Ok(())
}


#[tokio::test]
async fn a_failed_finding_store_keeps_the_state_and_the_window_runs_again() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = wired(
        &store,
        &calls,
        Wiring {
            failing: FINDING_SQL,
            ..Wiring::default()
        },
    );
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let mut broken = fake_failing(&store, &calls, FINDING_SQL);
    let failed = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut broken,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let first = failed.packs.first().ok_or("no entry")?;
    assert!(matches!(first.status, PackStatus::FindingStoreFailed(_)));
    assert!(first.runs.is_empty());
    assert_eq!(failed.findings_failed, 1);
    assert_eq!(stored(&store, "a", "p"), None);
    assert_eq!(findings_in(&store), 0);
    let mut exec = fake(&store, &calls);
    let mut healthy = publisher(&store, &calls);
    let again = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut healthy),
    )
    .await?;
    assert_eq!(again.packs.first().ok_or("no entry")?.status, PackStatus::Done);
    assert_eq!(*log.borrow(), vec![call("a", "p", H4), call("a", "p", H4)]);
    assert_eq!(findings_in(&store), 1);
    assert_eq!(stored(&store, "a", "p"), Some(H4));
    Ok(())
}


#[tokio::test]
async fn a_replayed_window_inserts_its_finding_once() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    store.borrow_mut().remove(&("a".to_owned(), "p".to_owned()));
    tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(log.borrow().len(), TWO);
    assert_eq!(findings_in(&store), 1);
    Ok(())
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().map_err(|_| std::io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn huge_baseline() -> Result<HuntPack, std::num::TryFromIntError> {
    let mut big = pack("p", Source::Clickhouse);
    big.baseline.max_matches = u64::try_from(i64::MAX)? + 1;
    Ok(big)
}


#[tokio::test]
async fn a_finding_refused_for_good_records_the_window_once_and_never_reruns_it() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&captured);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Sink(Arc::clone(&writer)))
            .finish(),
    );
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [huge_baseline()?];
    let first = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let entry = first.packs.first().ok_or("no entry")?;
    assert_eq!(entry.status, PackStatus::Done);
    assert_eq!((entry.findings_refused, first.findings_refused, first.findings_failed), (1, 1, 0));
    assert_eq!(stored(&store, "a", "p"), Some(H4));
    assert_eq!(findings_in(&store), 0);
    let again = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(again.findings_refused, 0);
    assert_eq!(log.borrow().len(), 1);
    let text = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    let refusals = text.lines().filter(|line| line.contains("hunt finding refused for good")).count();
    assert_eq!(refusals, 1);
    assert!(text.contains("tenant a finding p: count out of range"), "{text}");
    let summaries: Vec<&str> = text.lines().filter(|line| line.contains("hunt tick:")).collect();
    assert!(
        summaries.first().is_some_and(|line| line.contains("0 store failed, 1 refused")),
        "{summaries:?}"
    );
    assert!(
        summaries.get(1).is_some_and(|line| line.contains("0 store failed, 0 refused")),
        "{summaries:?}"
    );
    Ok(())
}


#[tokio::test]
async fn a_bound_outcome_is_stored_under_the_bound_id_and_the_window_advances() -> TestResult {
    let (store, calls, _log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = |_pack: &HuntPack, _tenant: &str, _end: i64| -> Result<HuntOutcome, RunError> {
        Ok(HuntOutcome {
            matches: BOUND_MATCHES,
            finding: true,
            bound: Some(BOUND_MATCHES - 1),
            entities: None,
        })
    };
    let packs = [pack("rarity.p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(report.findings_failed, 0);
    assert_eq!(stored(&store, "a", &format!("rarity.p.bound@{H4}")), Some(BOUND_MATCHES as i64));
    assert_eq!(stored(&store, "a", &format!("rarity.p@{H4}")), None);
    assert_eq!(stored(&store, "a", "rarity.p"), Some(H4));
    Ok(())
}


#[tokio::test]
async fn a_finding_that_collides_with_another_hunts_is_refused_counted_and_named_never_stored() -> TestResult {
    let (store, calls, _log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = |pack: &HuntPack, _tenant: &str, _end: i64| -> Result<HuntOutcome, RunError> {
        Ok(HuntOutcome {
            matches: if pack.id == "rarity.x" { BOUND_MATCHES } else { 1 },
            finding: true,
            bound: (pack.id == "rarity.x").then_some(BOUND_MATCHES - 1),
            entities: None,
        })
    };
    let packs = [pack("rarity.x", Source::Clickhouse), pack("rarity.x.bound", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!((report.findings_refused, report.findings_failed), (1, 0));
    let second = report.packs.get(1).ok_or("no second entry")?;
    assert_eq!(
        (second.pack_id.as_str(), second.findings_refused, &second.status),
        ("rarity.x.bound", 1, &PackStatus::Done)
    );
    assert_eq!(stored(&store, "a", &format!("rarity.x.bound@{H4}")), Some(BOUND_MATCHES as i64));
    assert_eq!(stored(&store, "a", "rarity.x.bound"), Some(H4));
    Ok(())
}


#[tokio::test]
async fn a_conflict_refusal_line_names_the_finding_id_not_the_scheduler_id() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&captured);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Sink(Arc::clone(&writer)))
            .finish(),
    );
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let (store, calls, _log) = fresh();
    let mut publish = publisher(&store, &calls);
    store.borrow_mut().insert(("a".to_owned(), format!("rarity.x.bound@{H4}")), 1);
    let mut exec = fake(&store, &calls);
    let mut run = |pack: &HuntPack, _tenant: &str, _end: i64| -> Result<HuntOutcome, RunError> {
        Ok(HuntOutcome {
            matches: if pack.id == "rarity.x" { BOUND_MATCHES } else { 1 },
            finding: true,
            bound: (pack.id == "rarity.x").then_some(BOUND_MATCHES - 1),
            entities: None,
        })
    };
    let packs = [pack("rarity.x", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(report.findings_refused, 1);
    let text = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(text.contains("finding rarity.x.bound: conflict"), "{text}");
    assert!(!text.contains("finding rarity.x: conflict"), "{text}");
    Ok(())
}


fn hooks_with<'a>(run: &'a mut RunFn<'a>, stopped: &'a StoppedFn<'a>, publish: &'a mut PublishFn<'a>) -> Hooks<'a> {
    Hooks {
        run,
        due: due_runs,
        stopped,
        publish,
    }
}


fn flag_reader(flag: &Rc<Cell<bool>>) -> impl Fn() -> bool {
    let seen = Rc::clone(flag);
    move || seen.get()
}


fn outcome_raising(flag: &Rc<Cell<bool>>, finding: bool) -> impl FnMut(&HuntPack, &str, i64) -> Result<HuntOutcome, RunError> {
    let raise = Rc::clone(flag);
    move |_pack, _tenant, _end| {
        raise.set(true);
        Ok(HuntOutcome {
            matches: 1,
            finding,
            bound: None,
            entities: None,
        })
    }
}


const MANY_TENANTS: [&str; 10] = ["t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9"];


#[tokio::test]
async fn a_stop_during_the_first_lookup_sends_no_further_statement_over_many_pairs() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let flag = Rc::new(Cell::new(false));
    let mut exec = fake_full(&store, &calls, "", Some((Rc::clone(&flag), "")));
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse), pack("q", Source::Clickhouse)];
    let reader = flag_reader(&flag);
    let report = tick(
        &tenants(&MANY_TENANTS),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks_with(&mut run, &reader, &mut publish),
    )
    .await?;
    assert_eq!(*calls.borrow(), 1);
    assert!(log.borrow().is_empty());
    assert_eq!(report.stopped, MANY_TENANTS.len() * TWO);
    assert!(report.packs.iter().all(|entry| entry.status == PackStatus::Stopped));
    Ok(())
}


#[tokio::test]
async fn a_stop_during_a_run_skips_its_finding_and_its_record() -> TestResult {
    let (store, calls, _log) = fresh();
    let mut publish = publisher(&store, &calls);
    let flag = Rc::new(Cell::new(false));
    let mut exec = fake(&store, &calls);
    let mut run = outcome_raising(&flag, true);
    let packs = [pack("p", Source::Clickhouse)];
    let reader = flag_reader(&flag);
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks_with(&mut run, &reader, &mut publish),
    )
    .await?;
    assert_eq!(*calls.borrow(), 1);
    assert_eq!(report.packs.first().ok_or("no entry")?.status, PackStatus::Stopped);
    assert_eq!(stored(&store, "a", "p"), None);
    Ok(())
}


#[tokio::test]
async fn a_stop_during_a_run_without_a_finding_skips_the_record() -> TestResult {
    let (store, calls, _log) = fresh();
    let mut publish = publisher(&store, &calls);
    let flag = Rc::new(Cell::new(false));
    let mut exec = fake(&store, &calls);
    let mut run = outcome_raising(&flag, false);
    let packs = [pack("p", Source::Clickhouse)];
    let reader = flag_reader(&flag);
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks_with(&mut run, &reader, &mut publish),
    )
    .await?;
    assert_eq!(*calls.borrow(), 1);
    assert_eq!(report.packs.first().ok_or("no entry")?.status, PackStatus::Stopped);
    assert_eq!(stored(&store, "a", "p"), None);
    Ok(())
}


#[tokio::test]
async fn a_stop_during_the_finding_statement_skips_the_record() -> TestResult {
    let (store, calls, _log) = fresh();
    let flag = Rc::new(Cell::new(false));
    let mut publish = wired(
        &store,
        &calls,
        Wiring {
            raise: Some((Rc::clone(&flag), "INSERT INTO hunt_pack_findings")),
            stop: Some(Rc::clone(&flag)),
            ..Wiring::default()
        },
    );
    let mut exec = fake(&store, &calls);
    let mut run = |_pack: &HuntPack, _tenant: &str, _end: i64| -> Result<HuntOutcome, RunError> {
        Ok(HuntOutcome {
            matches: 1,
            finding: true,
            bound: None,
            entities: None,
        })
    };
    let packs = [pack("p", Source::Clickhouse)];
    let reader = flag_reader(&flag);
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks_with(&mut run, &reader, &mut publish),
    )
    .await?;
    assert_eq!(*calls.borrow(), TWO);
    assert_eq!(report.packs.first().ok_or("no entry")?.status, PackStatus::Stopped);
    assert_eq!(stored(&store, "a", "p"), None);
    Ok(())
}


#[tokio::test]
async fn a_stop_between_two_windows_runs_no_further_window() -> TestResult {
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let flag = Rc::new(Cell::new(false));
    let mut seed = fake(&store, &calls);
    record_done(&mut seed, "a", "p", H2).await?;
    let mut exec = fake_full(&store, &calls, "", Some((Rc::clone(&flag), "INSERT INTO hunt_pack_runs")));
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let reader = flag_reader(&flag);
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks_with(&mut run, &reader, &mut publish),
    )
    .await?;
    assert_eq!(*log.borrow(), vec![call("a", "p", H3)]);
    assert_eq!(stored(&store, "a", "p"), Some(H3));
    assert_eq!(report.packs.first().ok_or("no entry")?.status, PackStatus::Stopped);
    Ok(())
}


#[tokio::test]
async fn the_summary_counts_every_store_failure_and_the_stopped_packs() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&captured);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Sink(Arc::clone(&writer)))
            .finish(),
    );
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let (store, calls, log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake_failing(&store, &calls, GET_SQL);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!((report.stores_failed, report.findings_failed, report.stopped), (1, 0, 0));
    let text = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(text.contains("1 store failed, 0 refused, 0 stopped"), "{text}");
    assert!(
        text.contains("hunt alerts: 0 written, 0 refused, 0 store failed, 0 skipped (alerts_store_down)"),
        "{text}"
    );
    Ok(())
}


fn entity_run(names: &'static [&'static str]) -> impl FnMut(&HuntPack, &str, i64) -> Result<HuntOutcome, RunError> {
    move |_pack, _tenant, _end| {
        Ok(HuntOutcome {
            matches: 1,
            finding: true,
            bound: None,
            entities: Some(Entities {
                kind: EntityKind::Host,
                names: names.iter().map(|name| (*name).to_owned()).collect(),
                wide: BTreeMap::new(),
            }),
        })
    }
}


#[tokio::test]
async fn a_finding_writes_its_alerts_in_the_same_transaction_and_the_tick_counts_them() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&captured);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Sink(Arc::clone(&writer)))
            .finish(),
    );
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let (store, calls, _log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = entity_run(&["h1", "", "h2"]);
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(
        (report.alerts_inserted, report.alerts_refused, report.alerts_failed, report.alerts_skipped),
        (TWO, 1, 0, 0)
    );
    let entry = report.packs.first().ok_or("no entry")?;
    assert_eq!(
        (entry.alerts_inserted, entry.alerts_refused, entry.status == PackStatus::Done),
        (TWO, 1, true)
    );
    assert_eq!(alerts_in(&store), TWO);
    assert_eq!(stored(&store, "a", "p"), Some(H4));
    let text = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(
        text.contains("hunt alerts: 2 written, 1 refused, 0 store failed, 0 skipped (alerts_store_down)"),
        "{text}"
    );
    Ok(())
}


fn alerts_in(store: &Store) -> usize {
    store.borrow().keys().filter(|(_, key)| key.starts_with("alert#")).count()
}


#[tokio::test]
async fn a_replayed_window_writes_no_second_alert() -> TestResult {
    let (store, calls, _log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    let mut run = entity_run(&["h1"]);
    let packs = [pack("p", Source::Clickhouse)];
    tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    store.borrow_mut().remove(&("a".to_owned(), "p".to_owned()));
    let again = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!(again.alerts_inserted, 0);
    assert_eq!(alerts_in(&store), 1);
    assert_eq!(stored(&store, "a", "p"), Some(H4));
    Ok(())
}


#[tokio::test]
async fn a_failed_alert_store_rolls_the_finding_back_and_skips_every_later_window_of_the_tick() -> TestResult {
    LazyLock::force(&ANCHOR);
    let captured = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&captured);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Sink(Arc::clone(&writer)))
            .finish(),
    );
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let (store, calls, _log) = fresh();
    let mut broken = wired(
        &store,
        &calls,
        Wiring {
            insert_error: Some(pg_failure),
            ..Wiring::default()
        },
    );
    let mut exec = fake(&store, &calls);
    let mut run = entity_run(&["h1"]);
    let packs = [pack("p", Source::Clickhouse), pack("q", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a", "b"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut broken),
    )
    .await?;
    let statuses: Vec<&PackStatus> = report.packs.iter().map(|entry| &entry.status).collect();
    assert!(matches!(statuses.first(), Some(PackStatus::AlertStoreFailed(_))));
    assert!(statuses.iter().skip(1).all(|status| **status == PackStatus::AlertsStoreDown));
    assert_eq!((report.alerts_failed, report.alerts_skipped, report.stores_failed), (1, THREE, 1));
    assert_eq!(statuses.len(), FOUR);
    assert_eq!(findings_in(&store), 0);
    assert_eq!(stored(&store, "a", "p"), None);
    assert_eq!(alerts_in(&store), 0);
    let text = String::from_utf8(captured.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(text.matches("hunt alert store failed").count(), 1, "{text}");
    assert!(
        text.contains("hunt alerts: 0 written, 0 refused, 1 store failed, 3 skipped (alerts_store_down)"),
        "{text}"
    );
    let mut healthy = publisher(&store, &calls);
    let next = tick(
        &tenants(&["a", "b"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut healthy),
    )
    .await?;
    assert!(next.packs.iter().all(|entry| entry.status == PackStatus::Done));
    assert_eq!(alerts_in(&store), FOUR);
    Ok(())
}


#[tokio::test]
async fn a_window_without_a_finding_still_records_while_alerts_are_down() -> TestResult {
    let (store, calls, log) = fresh();
    let mut broken = wired(
        &store,
        &calls,
        Wiring {
            insert_error: Some(pg_failure),
            ..Wiring::default()
        },
    );
    let mut exec = fake(&store, &calls);
    let mut run = recorder(&log, never);
    let packs = [pack("p", Source::Clickhouse), pack("q", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut broken),
    )
    .await?;
    assert!(report.packs.iter().all(|entry| entry.status == PackStatus::Done));
    assert_eq!(report.alerts_skipped, 0);
    Ok(())
}


#[tokio::test]
async fn a_permanent_alert_refusal_is_counted_as_a_finding_refusal_and_the_window_is_recorded() -> TestResult {
    let (store, calls, _log) = fresh();
    let mut publish = wired(
        &store,
        &calls,
        Wiring {
            insert_error: Some(refusal),
            ..Wiring::default()
        },
    );
    let mut exec = fake(&store, &calls);
    let mut run = entity_run(&["h1"]);
    let packs = [pack("p", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    assert_eq!((report.findings_refused, report.alerts_failed), (1, 0));
    assert_eq!(stored(&store, "a", "p"), Some(H4));
    Ok(())
}


#[tokio::test]
async fn a_begin_or_state_failure_of_the_transaction_is_a_store_failure_and_alerts_stay_up() -> TestResult {
    let (store, calls, _log) = fresh();
    let mut begin = wired(
        &store,
        &calls,
        Wiring {
            control_failing: BEGIN_SQL,
            ..Wiring::default()
        },
    );
    let mut exec = fake(&store, &calls);
    let mut run = entity_run(&["h1"]);
    let packs = [pack("p", Source::Clickhouse)];
    let first = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut begin),
    )
    .await?;
    assert!(matches!(first.packs.first().ok_or("no entry")?.status, PackStatus::StoreFailed(_)));
    assert_eq!((first.alerts_failed, first.stores_failed), (0, 1));
    let mut done = wired(
        &store,
        &calls,
        Wiring {
            failing: SET_SQL,
            ..Wiring::default()
        },
    );
    let second = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut done),
    )
    .await?;
    assert!(matches!(second.packs.first().ok_or("no entry")?.status, PackStatus::StoreFailed(_)));
    assert_eq!(alerts_in(&store), 0);
    assert_eq!(findings_in(&store), 0);
    Ok(())
}


#[test]
fn the_publication_names_its_target_and_needs_a_clock_that_fits_microseconds() -> TestResult {
    let window = RunWindow { start: H3, end: H4 };
    let stat = pack("rarity.x", Source::Clickhouse);
    let named = HuntOutcome {
        matches: 1,
        finding: true,
        bound: None,
        entities: Some(Entities {
            kind: EntityKind::User,
            names: vec!["alice".to_owned()],
            wide: [("alice".to_owned(), WideText::Text("alice".to_owned()))].into_iter().collect(),
        }),
    };
    let publication = publication_of("a", &stat, &window, &named, H5).map_err(|status| format!("{status:?}"))?;
    assert_eq!(publication.target, Target::Entities(EntityKind::User));
    assert_eq!(publication.wide.get("alice"), Some(&WideText::Text("alice".to_owned())));
    assert_eq!(
        (publication.names.clone(), publication.finding_id.as_str()),
        (vec!["alice".to_owned()], "rarity.x")
    );
    assert_eq!(publication.now_micros, H5 as u64 * MICROS_PER_SECOND);
    let plain = HuntOutcome {
        entities: None,
        ..named.clone()
    };
    assert_eq!(
        publication_of("a", &stat, &window, &plain, H5)
            .map_err(|status| format!("{status:?}"))?
            .target,
        Target::Plain
    );
    let bound = HuntOutcome {
        bound: Some(BOUND_MATCHES),
        ..named
    };
    let over = publication_of("a", &stat, &window, &bound, H5).map_err(|status| format!("{status:?}"))?;
    assert_eq!((over.target, over.finding_id.as_str()), (Target::Bound, "rarity.x.bound"));
    assert!(over.names.len() == 1);
    assert!(matches!(publication_of("a", &stat, &window, &plain, -1), Err(PackStatus::StoreFailed(_))));
    assert!(matches!(
        publication_of("a", &stat, &window, &plain, i64::MAX),
        Err(PackStatus::StoreFailed(_))
    ));
    Ok(())
}


fn case_pg_failure() -> cases::error::CaseStoreError {
    cases::error::CaseStoreError::Pg(PgError::LegacyRecords)
}


#[tokio::test]
async fn a_failed_case_store_rolls_back_counts_once_and_skips_the_later_windows() -> TestResult {
    let (store, calls, _log) = fresh();
    let mut broken = wired(
        &store,
        &calls,
        Wiring {
            case_error: Some(case_pg_failure),
            ..Wiring::default()
        },
    );
    let mut exec = fake(&store, &calls);
    let mut run = entity_run(&["h1"]);
    let packs = [pack("p", Source::Clickhouse), pack("q", Source::Clickhouse)];
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut broken),
    )
    .await?;
    let statuses: Vec<&PackStatus> = report.packs.iter().map(|entry| &entry.status).collect();
    assert!(matches!(statuses.first(), Some(PackStatus::CaseStoreFailed(_))));
    assert!(statuses.iter().skip(1).all(|status| **status == PackStatus::AlertsStoreDown));
    assert_eq!((report.cases_failed, report.stores_failed, report.alerts_skipped), (1, 1, 1));
    assert_eq!(stored(&store, "a", "p"), None);
    let mut healthy = publisher(&store, &calls);
    let next = tick(
        &tenants(&["a"]),
        &packs,
        H4 + SLACK,
        &TickLimits::default(),
        &mut exec,
        &mut hooks(&mut run, &mut healthy),
    )
    .await?;
    assert!(next.packs.iter().all(|entry| entry.status == PackStatus::Done));
    assert_eq!(next.cases.opened, 1);
    Ok(())
}


const SLOW_SECONDS: u64 = 60;


const SHORT_DEADLINE_MS: u64 = 30_000;


fn outliving_first(candidate: &HuntPack, _tenant: &str, _end: i64) -> Result<HuntOutcome, RunError> {
    if candidate.id == "a-slow" {
        Err(RunError::PackOutlivesDeadline {
            max_seconds: SLOW_SECONDS,
            timeout_ms: SHORT_DEADLINE_MS,
        })
    } else {
        Ok(HuntOutcome {
            matches: 0,
            finding: false,
            bound: None,
            entities: None,
        })
    }
}


#[tokio::test]
async fn a_pack_that_outlives_the_deadline_uses_no_run_of_the_tick_and_ends_for_this_tick() -> TestResult {
    let (store, calls, _log) = fresh();
    let mut publish = publisher(&store, &calls);
    let mut exec = fake(&store, &calls);
    record_done(&mut exec, "a", "a-slow", H2).await?;
    record_done(&mut exec, "a", "b-fast", H4).await?;
    let packs = [pack("b-fast", Source::Clickhouse), pack("a-slow", Source::Clickhouse)];
    let limits = TickLimits {
        max_runs_per_tick: 1,
        ..TickLimits::default()
    };
    let mut run = outliving_first;
    let report = tick(
        &tenants(&["a"]),
        &packs,
        H5 + SLACK,
        &limits,
        &mut exec,
        &mut hooks(&mut run, &mut publish),
    )
    .await?;
    let slow = report.packs.first().ok_or("no slow entry")?;
    assert_eq!((slow.pack_id.as_str(), slow.attempted, slow.runs.len()), ("a-slow", 0, 0));
    assert_eq!(slow.status, PackStatus::OutlivesDeadline);
    let fast = report.packs.get(1).ok_or("no fast entry")?;
    assert_eq!((fast.pack_id.as_str(), fast.attempted, fast.runs.len()), ("b-fast", 1, 1));
    assert_eq!(fast.status, PackStatus::Done);
    assert_eq!((report.outlived, report.deferred), (1, 0));
    Ok(())
}
