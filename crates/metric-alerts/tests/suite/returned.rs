use crate::common::types::TestResult;
use crate::fleet;
use crate::sets::{clickhouse, sample, Row};
use crate::types::{Closing, Written};
use alerts::store::{INSERT_SQL, TRIAGE_INSERT_SQL, TRIAGE_UPDATE_SQL};
use alerts::types::RowFuture;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use metric_alerts::close::{
    close_one, close_returned, note_of, open_of, Returned, CLOSER, ENDED, EVENTS_COLUMN, MAX_OPEN, OPEN_SQL, RULE_COLUMN, TOUCHED,
};
use metric_alerts::fetch::FetchError;
use metric_alerts::fingerprint::fingerprint;
use metric_alerts::model::{Capacity, Condition, Direction, Rule, RuleFile, Severity};
use metric_alerts::query::{MetricQuery, SetQuery};
use metric_alerts::quiet::Quiet;
use metric_alerts::recover::RECOVER_SQL;
use metric_alerts::round::{Fetches, RoundStates};
use metric_alerts::service::{run_pass, Live, ServiceSettings};
use metric_alerts::types::{AskedSeries, FetchResult, TenantStates};
use serde_json::{json, Value};
use siem_ingest::error::InsertClass;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::error::Error;
use std::future::ready;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;


/// Two hours before the end of its UTC day.
pub const START: u64 = 1_700_085_600;


const MINUTE: u64 = 60;


const HOUR: u64 = 3_600;


const DAY: u64 = 86_400;


const PAUSE: u64 = 30;


/// The `close_after` of every rule here.
const CLOSE: u64 = 300;


const STOP: u64 = 1_200;


const BACK: u64 = 6_000;


const SILENCE: u64 = 180;


const RETURN: u64 = 1_800;


const EIGHT_MINUTES: u64 = 480;


const TWO_MINUTES: u64 = 120;


/// From the first return of `srv` to its second one.
const LONG: u64 = 900;


const LEVEL: f64 = 90.0;


const FULL: f64 = 95.0;


const SURE: f64 = 0.0;


const LOW: f64 = 10.0;


const TWO: usize = 2;


const FIVE: usize = 5;


const TEN: u64 = 10;


const MICROS: u64 = 1_000_000;


const MOUNTS_OVER: usize = 33;


const ONE_MORE: usize = MAX_OPEN + 1;


const NOTE_COLUMN: usize = 3;


const STATUS_COLUMN: usize = 1;


const ACTOR_COLUMN: usize = 2;


/// PostgreSQL as the crate sees it: alerts and triage by tenant and id, what was asked, and what fails.
#[derive(Default)]
pub struct Db {
    pub alerts: Mutex<BTreeMap<(String, String), Value>>,
    pub triage: Mutex<BTreeMap<(String, String), Written>>,
    asked: Mutex<Vec<(&'static str, Vec<String>)>>,
    failing: Mutex<Option<&'static str>>,
    /// The read gives every alert of the tenant, a triaged one included.
    lax: AtomicBool,
}


pub fn poisoned<Guard>(_lock: Guard) -> PgError {
    PgError::InvalidTenant
}


fn texts(params: &[String], at: usize) -> Result<Vec<String>, PgError> {
    serde_json::from_str(params.get(at).ok_or(PgError::InvalidTenant)?).map_err(|_bad| PgError::InvalidTenant)
}


pub fn field(doc: &Value, key: &str) -> String {
    doc.get(key).and_then(Value::as_str).map_or_else(String::new, str::to_owned)
}


fn insert_alerts_of(db: &Db, tenant: &str, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    let docs: Vec<Value> = serde_json::from_str(params.first().ok_or(PgError::InvalidTenant)?).map_err(|_bad| PgError::InvalidTenant)?;
    let mut alerts = db.alerts.lock().map_err(poisoned)?;
    let before = alerts.len();
    for doc in docs {
        alerts.entry((tenant.to_owned(), field(&doc, "id"))).or_insert(doc);
    }
    Ok(vec![vec![(alerts.len() - before).to_string()]])
}


/// `OPEN_SQL` as PostgreSQL answers it.
fn open_alerts_of(db: &Db, tenant: &str, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    let (rules, series, left_out) = (texts(params, 0)?, texts(params, 1)?, texts(params, TWO)?);
    let (alerts, triage) = (db.alerts.lock().map_err(poisoned)?, db.triage.lock().map_err(poisoned)?);
    let lax = db.lax.load(Ordering::SeqCst);
    let mut rows: Vec<(u64, String, &Value)> = alerts
        .iter()
        .filter(|((owner, id), doc)| {
            let named = series
                .iter()
                .any(|name| doc.get("event_ids").is_some_and(|ids| ids.to_string().contains(name)));
            let out = triage
                .get(&(owner.clone(), id.clone()))
                .is_some_and(|written| left_out.contains(&written.0));
            owner == tenant && (lax || (rules.contains(&field(doc, "rule_id")) && named && !out))
        })
        .map(|((_, id), doc)| (doc.get("created").and_then(Value::as_u64).unwrap_or(0), id.clone(), doc))
        .collect();
    rows.sort_by(|left, right| (left.0, &left.1).cmp(&(right.0, &right.1)));
    let limit = OPEN_SQL
        .rsplit(' ')
        .next()
        .and_then(|text| text.parse().ok())
        .ok_or(PgError::InvalidTenant)?;
    Ok(rows
        .into_iter()
        .take(limit)
        .map(|(_, id, doc)| {
            vec![
                id,
                field(doc, "rule_id"),
                doc.get("event_ids").map_or_else(String::new, ToString::to_string),
            ]
        })
        .collect())
}


/// `TRIAGE_INSERT_SQL` as PostgreSQL answers it, or an update, which this crate never sends.
fn triage_of(db: &Db, tenant: &str, params: &[String], update: bool) -> Result<Vec<Vec<String>>, PgError> {
    let text = |at: usize| params.get(at).cloned().ok_or(PgError::InvalidTenant);
    let key = (tenant.to_owned(), text(0)?);
    let (alerts, mut rows) = (db.alerts.lock().map_err(poisoned)?, db.triage.lock().map_err(poisoned)?);
    let found = alerts.get(&key).map(|doc| field(doc, "rule_id"));
    let new = found.is_some() && (update || !rows.contains_key(&key));
    if new {
        rows.insert(key, (text(STATUS_COLUMN)?, text(ACTOR_COLUMN)?, text(NOTE_COLUMN)?));
    }
    let version = if new { "1" } else { "" };
    Ok(vec![vec![
        usize::from(found.is_some()).to_string(),
        version.to_owned(),
        found.unwrap_or_else(String::new),
    ]])
}


fn store_answer(db: &Db, scope: &TenantScope, sql: &'static str, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    db.asked.lock().map_err(poisoned)?.push((sql, params.to_vec()));
    let failing = *db.failing.lock().map_err(poisoned)?;
    let tenant = tenant_of(scope);
    match sql {
        _ if failing == Some(sql) => Err(PgError::StatementTimeout { seconds: 1 }),
        INSERT_SQL => insert_alerts_of(db, tenant, params),
        OPEN_SQL => open_alerts_of(db, tenant, params),
        TRIAGE_INSERT_SQL | TRIAGE_UPDATE_SQL => triage_of(db, tenant, params, sql == TRIAGE_UPDATE_SQL),
        RECOVER_SQL => Ok(Vec::new()),
        _ => Err(PgError::InvalidTenant),
    }
}


fn store_double<'a>(db: &'a Db) -> impl Fn(TenantScope, &'static str, Vec<String>) -> RowFuture<'a> + 'a {
    move |scope, sql, params| -> RowFuture<'a> { Box::pin(ready(store_answer(db, &scope, sql, &params))) }
}


/// The start of each alert after `START`, its title and who closed it.
fn told_alerts(db: &Db) -> Result<Vec<Closing>, Box<dyn Error>> {
    let (alerts, triage) = (db.alerts.lock().map_err(poisoned)?, db.triage.lock().map_err(poisoned)?);
    let mut found = alerts
        .iter()
        .map(|(key, doc)| {
            let since: u64 = field(doc, "event_time").parse::<u64>()? / MICROS;
            let actor = triage.get(key).map_or_else(String::new, |written| format!("{} {}", written.1, written.0));
            Ok((
                since.saturating_sub(START),
                field(doc, "rule_title").replace("Metric alert level", "").trim().to_owned(),
                actor,
            ))
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    found.sort();
    Ok(found)
}


/// Who closed each alert, in the order of `told`.
fn actors(db: &Db) -> Result<Vec<String>, Box<dyn Error>> {
    Ok(told_alerts(db)?.into_iter().map(|(_, _, actor)| actor).collect())
}


pub fn closed_by_us() -> String {
    format!("{CLOSER} closed")
}


/// A person writes a triage on every alert that has none.
fn by_a_person(db: &Db, status: &str) -> TestResult {
    let alerts = db.alerts.lock().map_err(poisoned)?;
    let mut rows = db.triage.lock().map_err(poisoned)?;
    for key in alerts.keys() {
        rows.entry(key.clone())
            .or_insert_with(|| (status.to_owned(), "ana".to_owned(), "mine".to_owned()));
    }
    Ok(())
}


fn asked_of(db: &Db, sql: &str, left_out: usize) -> Result<usize, Box<dyn Error>> {
    let asked = db.asked.lock().map_err(poisoned)?;
    let of_list = |params: &[String]| texts(params, TWO).map_or(0, |list| list.len());
    Ok(asked.iter().filter(|(text, params)| *text == sql && of_list(params) == left_out).count())
}


fn closing_reads(db: &Db) -> Result<usize, Box<dyn Error>> {
    asked_of(db, OPEN_SQL, TOUCHED.len())
}


fn known_reads(db: &Db) -> Result<usize, Box<dyn Error>> {
    asked_of(db, OPEN_SQL, ENDED.len())
}


fn fail_on(db: &Db, sql: Option<&'static str>) -> TestResult {
    *db.failing.lock().map_err(poisoned)? = sql;
    Ok(())
}


fn rule_on(condition: Condition, names: Option<&[&str]>) -> Rule {
    Rule {
        id: "level".to_owned(),
        metric: "disk.used".to_owned(),
        selector: BTreeMap::new(),
        for_each: names.map(|list| list.iter().map(|name| (*name).to_owned()).collect()),
        except: BTreeMap::new(),
        share_of: None,
        condition,
        hold_for: 0,
        close_after: CLOSE,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: "https://r.example.org".to_owned(),
    }
}


fn above_level() -> Condition {
    Condition::Threshold {
        direction: Direction::Above,
        threshold: LEVEL,
        clear: None,
    }
}


fn by_mount() -> Rule {
    rule_on(above_level(), Some(&["host.id", "mountpoint"]))
}


fn down_rule() -> Rule {
    rule_on(Condition::Absence { interval: MINUTE }, Some(&["host.id"]))
}


fn excepting(watched: Rule, host: &str) -> Rule {
    Rule {
        except: BTreeMap::from([("host.id".to_owned(), vec![host.to_owned()])]),
        ..watched
    }
}


pub fn live_with(tenants: &[&str], rules: Vec<Rule>) -> Live {
    Live {
        settings: Arc::new(ServiceSettings {
            fetch_settings: PathBuf::from("/f.yaml"),
            rules_file: PathBuf::from("/r.yaml"),
            pg_settings: PathBuf::from("/p.yaml"),
            tenants: tenants.iter().map(|name| (*name).to_owned()).collect(),
            round_seconds: PAUSE,
            max_tenants: FIVE,
            audit_file: PathBuf::from("/a.log"),
            heartbeat_file: None,
        }),
        rules: Arc::new(RuleFile { rules }),
        stop: Arc::new(AtomicBool::new(false)),
    }
}


/// The points ClickHouse holds, whether it answers, and PostgreSQL.
#[derive(Default)]
pub struct Bench {
    pub rows: RefCell<Vec<Row>>,
    away: Cell<bool>,
    pub db: Db,
}


fn unless_away<Reply>(bench: &Bench, reply: Result<Reply, FetchError>) -> Result<Reply, FetchError> {
    if bench.away.get() {
        Err(FetchError::Failed(InsertClass::Unavailable))
    } else {
        reply
    }
}


/// The rows of the metric a query names, as the double of a fleet reads them.
fn heard_rows(rows: &[Row], query: &MetricQuery) -> Vec<fleet::Row> {
    rows.iter()
        .filter(|row| query.params.iter().any(|(name, value)| name == "metric" && *value == row.metric))
        .map(|row| fleet::Row {
            tenant: row.tenant.clone(),
            host: row.labels.get("host.id").cloned().unwrap_or_else(String::new),
            ts: row.ts,
        })
        .collect()
}


fn number_of(query: &MetricQuery, name: &str) -> Option<u64> {
    query.params.iter().find(|(key, _)| key == name).and_then(|(_, value)| value.parse().ok())
}


/// The gaps of a fleet, or one series over every row in the window of the query.
fn series_double(rows: &[Row], query: &MetricQuery) -> FetchResult {
    if query.sql.contains("arrayMax") {
        fleet::gaps(&heard_rows(rows, query), query)
    } else {
        let (from, to) = (number_of(query, "from").unwrap_or(0), number_of(query, "to").unwrap_or(0));
        let points: Vec<(u64, f64)> = rows
            .iter()
            .filter(|row| (from..=to).contains(&row.ts))
            .map(|row| (row.ts, row.value))
            .collect();
        Ok(points.into())
    }
}


fn sets_double(rows: &[Row], query: &SetQuery) -> metric_alerts::types::SetResult {
    if query.query.sql.contains("0 AS `value`\nFROM `metric_samples`") {
        fleet::list(&heard_rows(rows, &query.query), query)
    } else {
        clickhouse(rows, query)
    }
}


/// One pass at second `at`, on the rows sent until then.
async fn pass_at(bench: &Bench, live: &Live, at: u64, states: &mut TenantStates) {
    let sent: Vec<Row> = bench.rows.borrow().iter().filter(|row| row.ts <= START + at).cloned().collect();
    let fetch = Fetches {
        series: &|query| unless_away(bench, series_double(&sent, query)),
        sets: &|query| unless_away(bench, sets_double(&sent, query)),
    };
    run_pass(&store_double(&bench.db), fetch, live, START + at, states).await;
}


/// A pass every 30 seconds from `first`, `last` left out.
pub async fn passes_from(bench: &Bench, live: &Live, states: &mut TenantStates, (first, last): (u64, u64)) {
    for at in (first..last).step_by(PAUSE as usize) {
        pass_at(bench, live, at, states).await;
    }
}


/// One point a minute from `first`, `last` left out.
fn send_points(bench: &Bench, (host, mount): (&str, &str), (first, last): (u64, u64), value: f64) {
    let points = (first..last).step_by(MINUTE as usize).map(|at| sample(host, mount, START + at, value));
    bench.rows.borrow_mut().extend(points);
}


/// `srv` stops at `STOP` beside `pc01`, which never does, and sends again from `BACK`.
fn a_stop_and_a_return() -> Bench {
    let bench = Bench::default();
    send_points(&bench, ("pc01", ""), (0, BACK + DAY), LOW);
    send_points(&bench, ("srv", ""), (0, STOP), LOW);
    send_points(&bench, ("srv", ""), (BACK, BACK + DAY), LOW);
    bench
}


#[tokio::test]
async fn a_machine_that_returns_closes_its_alert_after_the_whole_time() -> TestResult {
    let bench = a_stop_and_a_return();
    let live = live_with(&["a"], vec![down_rule()]);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, BACK + CLOSE)).await;
    pass_at(&bench, &live, BACK + CLOSE - 1, &mut states).await;
    assert_eq!(actors(&bench.db)?, vec![""]);
    pass_at(&bench, &live, BACK + CLOSE + 1, &mut states).await;
    let title = "host.id=srv".to_owned();
    assert_eq!(told_alerts(&bench.db)?, vec![(STOP - MINUTE + SILENCE, title, closed_by_us())]);
    let written = bench.db.triage.lock().map_err(poisoned)?.values().cloned().collect::<Vec<_>>();
    let note = "the measure is back to normal since 2023-11-15T23:40:00Z".to_owned();
    assert_eq!(written, vec![("closed".to_owned(), "metric-alerts".to_owned(), note)]);
    Ok(())
}


#[tokio::test]
async fn a_restart_between_the_stop_and_the_return_or_after_it_closes_all_the_same() -> TestResult {
    for restart in [BACK - MINUTE, BACK + MINUTE] {
        let bench = a_stop_and_a_return();
        let live = live_with(&["a"], vec![down_rule()]);
        passes_from(&bench, &live, &mut TenantStates::new(), (0, restart)).await;
        assert_eq!(actors(&bench.db)?, vec![""]);
        passes_from(&bench, &live, &mut TenantStates::new(), (restart, BACK + HOUR)).await;
        assert_eq!(actors(&bench.db)?, vec![closed_by_us()]);
    }
    Ok(())
}


#[tokio::test]
async fn one_failed_round_starts_the_time_of_a_machine_again() -> TestResult {
    let bench = a_stop_and_a_return();
    let live = live_with(&["a"], vec![down_rule()]);
    let mut states = TenantStates::new();
    let due = BACK + CLOSE;
    passes_from(&bench, &live, &mut states, (0, due)).await;
    bench.away.set(true);
    pass_at(&bench, &live, due, &mut states).await;
    assert_eq!(actors(&bench.db)?, vec![""]);
    bench.away.set(false);
    passes_from(&bench, &live, &mut states, (due + PAUSE, due + PAUSE + CLOSE)).await;
    assert_eq!(actors(&bench.db)?, vec![""]);
    pass_at(&bench, &live, due + PAUSE + CLOSE, &mut states).await;
    assert_eq!(actors(&bench.db)?, vec![closed_by_us()]);
    Ok(())
}


/// `/` of `srv` full from `STOP` to `BACK`, one point a minute.
fn a_full_disk(bench: &Bench, mount: &str) {
    send_points(bench, ("srv", mount), (0, STOP), LOW);
    send_points(bench, ("srv", mount), (STOP, BACK), FULL);
}


#[tokio::test]
async fn a_level_is_not_closed_in_a_round_whose_query_failed() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "/");
    send_points(&bench, ("srv", "/"), (BACK, BACK + HOUR), LOW);
    let live = live_with(&["a"], vec![by_mount()]);
    let mut states = TenantStates::new();
    let due = BACK + CLOSE;
    passes_from(&bench, &live, &mut states, (0, due)).await;
    fail_on(&bench.db, Some(OPEN_SQL))?;
    pass_at(&bench, &live, due, &mut states).await;
    fail_on(&bench.db, None)?;
    bench.away.set(true);
    pass_at(&bench, &live, due + PAUSE, &mut states).await;
    assert_eq!(actors(&bench.db)?, vec![""]);
    bench.away.set(false);
    pass_at(&bench, &live, due + MINUTE, &mut states).await;
    assert_eq!(actors(&bench.db)?, vec![closed_by_us()]);
    Ok(())
}


#[tokio::test]
async fn an_alert_a_person_touched_stays_his() -> TestResult {
    for status in ["acknowledged", "closed", "false_positive"] {
        for lax in [false, true] {
            let bench = a_stop_and_a_return();
            bench.db.lax.store(lax, Ordering::SeqCst);
            let live = live_with(&["a"], vec![down_rule()]);
            let mut states = TenantStates::new();
            passes_from(&bench, &live, &mut states, (0, BACK)).await;
            by_a_person(&bench.db, status)?;
            passes_from(&bench, &live, &mut states, (BACK, BACK + HOUR)).await;
            assert_eq!(actors(&bench.db)?, vec![format!("ana {status}")]);
            assert_eq!(closing_reads(&bench.db)?, TWO + 1, "a start, the return, and the bounds after midnight");
        }
    }
    Ok(())
}


#[tokio::test]
async fn an_unknown_series_keeps_its_alert_until_it_is_watched_again() -> TestResult {
    let other = Rule {
        id: "other".to_owned(),
        ..down_rule()
    };
    for unknown in [vec![other], vec![excepting(down_rule(), "srv")]] {
        let bench = a_stop_and_a_return();
        let mut states = TenantStates::new();
        passes_from(&bench, &live_with(&["a"], vec![down_rule()]), &mut states, (0, BACK)).await;
        passes_from(&bench, &live_with(&["a"], unknown), &mut states, (BACK, BACK + HOUR)).await;
        assert_eq!(actors(&bench.db)?, vec![""]);
        passes_from(
            &bench,
            &live_with(&["a"], vec![down_rule()]),
            &mut states,
            (BACK + HOUR, BACK + HOUR + CLOSE + PAUSE),
        )
        .await;
        assert_eq!(actors(&bench.db)?, vec![closed_by_us()]);
    }
    Ok(())
}


#[tokio::test]
async fn a_second_stop_is_a_second_alert_and_only_the_first_is_closed() -> TestResult {
    let bench = Bench::default();
    let again = BACK + HOUR;
    send_points(&bench, ("pc01", ""), (0, BACK + DAY), LOW);
    send_points(&bench, ("srv", ""), (0, STOP), LOW);
    send_points(&bench, ("srv", ""), (BACK, again), LOW);
    let live = live_with(&["a"], vec![down_rule()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, again + HOUR)).await;
    assert_eq!(actors(&bench.db)?, vec![closed_by_us(), String::new()]);
    Ok(())
}


/// `srv` stops, returns for 8 minutes, stops, returns for 2, stops; `pc02` stops, returns for 2 minutes and stops; `pc01` never does.
fn stops_and_returns(bench: &Bench) {
    send_points(bench, ("pc01", ""), (0, DAY), LOW);
    for (host, runs) in [
        (
            "srv",
            vec![(0, STOP), (RETURN, RETURN + EIGHT_MINUTES), (RETURN + LONG, RETURN + LONG + TWO_MINUTES)],
        ),
        ("pc02", vec![(0, STOP), (RETURN, RETURN + TWO_MINUTES)]),
    ] {
        runs.into_iter().for_each(|run| send_points(bench, (host, ""), run, LOW));
    }
}


fn starts_of(db: &Db, host: &str) -> Result<Vec<u64>, Box<dyn Error>> {
    let of_host = told_alerts(db)?.into_iter().filter(|(_, title, _)| title == &format!("host.id={host}"));
    Ok(of_host.map(|(since, _, _)| since).collect())
}


/// The probe P1 of R01LG5BS: the second stop was told at the end of the hour only.
#[tokio::test]
async fn a_stop_after_a_close_of_the_service_is_told_at_once_and_only_once() -> TestResult {
    let (first, second) = (STOP - MINUTE + SILENCE, RETURN + EIGHT_MINUTES - MINUTE + SILENCE);
    let live = live_with(&["a"], vec![down_rule()]);
    let bench = Bench::default();
    stops_and_returns(&bench);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, second)).await;
    assert_eq!((starts_of(&bench.db, "srv")?, starts_of(&bench.db, "pc02")?), (vec![first], vec![first]));
    pass_at(&bench, &live, second, &mut states).await;
    assert_eq!(starts_of(&bench.db, "srv")?, vec![first, second]);
    passes_from(&bench, &live, &mut states, (second + PAUSE, first + HOUR)).await;
    assert_eq!(
        (starts_of(&bench.db, "srv")?, starts_of(&bench.db, "pc02")?),
        (vec![first, second], vec![first])
    );
    Ok(())
}


/// A machine is present for 3 intervals after its last point, so 4 minutes of points in 8 are a return of `close_after`.
#[tokio::test]
async fn a_machine_heard_four_minutes_in_eight_is_told_at_each_stop() -> TestResult {
    let bench = Bench::default();
    send_points(&bench, ("pc01", ""), (0, DAY), LOW);
    let turns = (0..HOUR).step_by(EIGHT_MINUTES as usize);
    turns
        .clone()
        .for_each(|from| send_points(&bench, ("srv", ""), (from, from + EIGHT_MINUTES / TWO as u64), LOW));
    let live = live_with(&["a"], vec![down_rule()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, HOUR + EIGHT_MINUTES)).await;
    let wanted: Vec<u64> = turns.map(|from| from + EIGHT_MINUTES / TWO as u64 - MINUTE + SILENCE).collect();
    assert_eq!(starts_of(&bench.db, "srv")?, wanted);
    Ok(())
}


#[tokio::test]
async fn a_stop_after_an_alert_the_service_did_not_close_waits_for_its_hour() -> TestResult {
    let first = STOP - MINUTE + SILENCE;
    let live = live_with(&["a"], vec![down_rule()]);
    for by_hand in [false, true] {
        let bench = Bench::default();
        stops_and_returns(&bench);
        let mut states = TenantStates::new();
        passes_from(&bench, &live, &mut states, (0, RETURN)).await;
        if by_hand {
            by_a_person(&bench.db, "acknowledged")?;
            bench.db.lax.store(true, Ordering::SeqCst);
        } else {
            fail_on(&bench.db, Some(TRIAGE_INSERT_SQL))?;
        }
        passes_from(&bench, &live, &mut states, (RETURN, first + HOUR)).await;
        assert_eq!(starts_of(&bench.db, "srv")?, vec![first], "by hand: {by_hand}");
    }
    Ok(())
}


#[tokio::test]
async fn a_disk_with_room_closes_its_alert_and_the_full_one_beside_it_does_not() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "/");
    send_points(&bench, ("srv", "/"), (BACK, BACK + HOUR), LOW);
    a_full_disk(&bench, "/home");
    send_points(&bench, ("srv", "/home"), (BACK, BACK + HOUR), FULL);
    let live = live_with(&["a"], vec![by_mount()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK + HOUR)).await;
    assert_eq!(
        told_alerts(&bench.db)?,
        vec![
            (STOP, "host.id=srv mountpoint=/".to_owned(), closed_by_us()),
            (STOP, "host.id=srv mountpoint=/home".to_owned(), String::new()),
        ]
    );
    Ok(())
}


/// `count` alerts of the rule on one series, one a second from `START` minus `count` seconds, in the store of tenant `a`.
fn stock_alerts(db: &Db, watched: &Rule, labels: &[(&str, &str)], count: usize) -> TestResult {
    let pairs: Vec<(String, String)> = labels.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
    let key = fingerprint(&watched.id, &pairs);
    let mut alerts = db.alerts.lock().map_err(poisoned)?;
    for since in (START - count as u64)..START {
        let id = fingerprint(&key, &[(since.to_string(), String::new())]);
        let doc = json!({
            "id": id,
            "rule_id": format!("metric.{}", watched.id),
            "rule_title": "old",
            "event_time": (since * MICROS).to_string(),
            "created": since * MICROS,
            "event_ids": [format!("rule:{}", watched.id), format!("series:{key}"), format!("since:{since}")],
        });
        alerts.insert(("a".to_owned(), id), doc);
    }
    Ok(())
}


fn open_count(db: &Db) -> Result<usize, Box<dyn Error>> {
    Ok(actors(db)?.iter().filter(|actor| actor.is_empty()).count())
}


/// The log of one future, read back as text.
#[derive(Clone, Default)]
struct Sink {
    text: Arc<Mutex<Vec<u8>>>,
}


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.text.lock().map_err(|_poisoned| io::Error::other("poisoned"))?.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


fn capture_log(sink: &Sink) -> tracing::subscriber::DefaultGuard {
    LazyLock::force(&ANCHOR);
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    tracing::subscriber::set_default(subscriber)
}


fn logged_text(sink: &Sink) -> Result<String, Box<dyn Error>> {
    Ok(String::from_utf8(sink.text.lock().map_err(|_poisoned| "poisoned")?.clone())?)
}


#[tokio::test]
async fn the_oldest_1000_alerts_are_closed_first_with_a_warning_and_the_last_one_next_round() -> TestResult {
    let bench = Bench::default();
    stock_alerts(&bench.db, &down_rule(), &[("host.id", "srv")], ONE_MORE)?;
    send_points(&bench, ("srv", ""), (0, HOUR), LOW);
    let live = live_with(&["a"], vec![down_rule()]);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, CLOSE)).await;
    assert_eq!(open_count(&bench.db)?, ONE_MORE);
    let sink = Sink::default();
    let guard = capture_log(&sink);
    pass_at(&bench, &live, CLOSE, &mut states).await;
    assert_eq!(told_alerts(&bench.db)?.iter().filter(|alert| alert.2.is_empty()).count(), 1);
    assert_eq!(bench.db.alerts.lock().map_err(poisoned)?.len(), ONE_MORE);
    let text = logged_text(&sink)?;
    assert!(
        text.contains("open metric alerts to close, the rest in later rounds count=1000"),
        "{text}"
    );
    assert!(text.contains("closed=1000"), "{text}");
    pass_at(&bench, &live, CLOSE + PAUSE, &mut states).await;
    drop(guard);
    assert_eq!(open_count(&bench.db)?, 0);
    assert!(!logged_text(&sink)?.contains("refused for closing"));
    passes_from(&bench, &live, &mut states, (CLOSE + MINUTE, HOUR)).await;
    assert_eq!(closing_reads(&bench.db)?, TWO, "the full page, then the last one");
    Ok(())
}


#[tokio::test]
async fn alerts_that_cannot_close_never_hold_back_one_that_can() -> TestResult {
    let bench = a_stop_and_a_return();
    let gone = Rule {
        id: "gone".to_owned(),
        ..down_rule()
    };
    stock_alerts(&bench.db, &gone, &[("host.id", "srv")], ONE_MORE)?;
    stock_alerts(&bench.db, &down_rule(), &[("host.id", "never.seen")], ONE_MORE)?;
    let live = live_with(&["a"], vec![down_rule()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK + CLOSE + MINUTE)).await;
    assert_eq!(open_count(&bench.db)?, ONE_MORE + ONE_MORE);
    let by_us = told_alerts(&bench.db)?
        .into_iter()
        .filter(|alert| !alert.2.is_empty())
        .collect::<Vec<_>>();
    assert_eq!(by_us, vec![(STOP - MINUTE + SILENCE, "host.id=srv".to_owned(), closed_by_us())]);
    Ok(())
}


#[tokio::test]
async fn the_same_machine_of_another_tenant_keeps_its_alert() -> TestResult {
    let bench = a_stop_and_a_return();
    let still_down = bench
        .rows
        .borrow()
        .iter()
        .filter(|row| row.ts < START + BACK || row.labels.values().all(|host| host == "pc01"))
        .map(|row| Row {
            tenant: "b".to_owned(),
            ..row.clone()
        })
        .collect::<Vec<_>>();
    bench.rows.borrow_mut().extend(still_down);
    let live = live_with(&["a", "b"], vec![down_rule()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK + HOUR)).await;
    let triage = bench.db.triage.lock().map_err(poisoned)?;
    let owners: Vec<&String> = triage.keys().map(|(tenant, _)| tenant).collect();
    assert_eq!(owners, vec!["a"]);
    assert_eq!(bench.db.alerts.lock().map_err(poisoned)?.len(), TWO);
    Ok(())
}


#[tokio::test]
async fn one_good_point_or_a_point_now_and_then_never_closes() -> TestResult {
    let bench = a_stop_and_a_return();
    bench
        .rows
        .borrow_mut()
        .retain(|row| row.ts < START + BACK || row.labels.values().any(|host| host == "pc01"));
    bench.rows.borrow_mut().push(sample("srv", "", START + BACK, LOW));
    let live = live_with(&["a"], vec![down_rule()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK + HOUR)).await;
    assert_eq!(actors(&bench.db)?, vec!["", ""]);
    let disk = Bench::default();
    a_full_disk(&disk, "/");
    let slow = (BACK..BACK + HOUR).step_by(MINUTE as usize * TWO);
    disk.rows.borrow_mut().extend(slow.map(|at| sample("srv", "/", START + at, LOW)));
    passes_from(&disk, &live_with(&["a"], vec![by_mount()]), &mut TenantStates::new(), (0, BACK + HOUR)).await;
    assert_eq!(actors(&disk.db)?, vec![""]);
    Ok(())
}


#[tokio::test]
async fn a_level_that_only_leaves_the_threshold_is_not_back() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "/");
    send_points(&bench, ("srv", "/"), (BACK, BACK + HOUR), LEVEL);
    let live = live_with(&["a"], vec![by_mount()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK + HOUR)).await;
    assert_eq!(actors(&bench.db)?, vec![""]);
    Ok(())
}


#[tokio::test]
async fn a_disk_still_full_after_a_restart_is_one_alert_acknowledged_or_not() -> TestResult {
    for touched in [None, Some("acknowledged")] {
        let bench = Bench::default();
        a_full_disk(&bench, "/");
        let live = live_with(&["a"], vec![by_mount()]);
        passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK - HOUR)).await;
        touched.map_or(Ok(()), |status| by_a_person(&bench.db, status))?;
        let mut states = TenantStates::new();
        passes_from(&bench, &live, &mut states, (BACK - HOUR, BACK)).await;
        assert_eq!(told_alerts(&bench.db)?.len(), 1);
        assert_eq!(
            known_reads(&bench.db)?,
            1,
            "the first start has seen the disk with room, the second asks once"
        );
        send_points(&bench, ("srv", "/"), (BACK, BACK + HOUR), LOW);
        passes_from(&bench, &live, &mut states, (BACK, BACK + HOUR)).await;
        let actor = touched.map_or_else(closed_by_us, |status| format!("ana {status}"));
        assert_eq!(actors(&bench.db)?, vec![actor]);
    }
    Ok(())
}


#[tokio::test]
async fn an_ended_alert_does_not_tell_a_disk_that_is_full_after_a_restart() -> TestResult {
    for status in ["closed", "false_positive"] {
        let bench = Bench::default();
        a_full_disk(&bench, "/");
        let live = live_with(&["a"], vec![by_mount()]);
        passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK - HOUR)).await;
        by_a_person(&bench.db, status)?;
        passes_from(&bench, &live, &mut TenantStates::new(), (BACK - HOUR, BACK)).await;
        assert_eq!(actors(&bench.db)?, vec![format!("ana {status}"), String::new()]);
    }
    Ok(())
}


#[tokio::test]
async fn a_disk_seen_with_room_then_full_again_is_a_new_alert_beside_the_acknowledged_one() -> TestResult {
    let again = BACK + HOUR;
    for restart in [None, Some(BACK - MINUTE), Some(BACK + CLOSE)] {
        let bench = Bench::default();
        a_full_disk(&bench, "/");
        send_points(&bench, ("srv", "/"), (BACK, again), LOW);
        send_points(&bench, ("srv", "/"), (again, again + HOUR), FULL);
        let live = live_with(&["a"], vec![by_mount()]);
        let mut states = TenantStates::new();
        passes_from(&bench, &live, &mut states, (0, BACK - MINUTE)).await;
        by_a_person(&bench.db, "acknowledged")?;
        let from = restart.unwrap_or(BACK - MINUTE);
        passes_from(&bench, &live, &mut states, (BACK - MINUTE, from)).await;
        if restart.is_some() {
            states.clear();
        }
        passes_from(&bench, &live, &mut states, (from, again + TEN * MINUTE)).await;
        let starts: Vec<u64> = told_alerts(&bench.db)?.into_iter().map(|(since, _, _)| since).collect();
        assert_eq!(starts, vec![STOP, again], "{restart:?}");
    }
    Ok(())
}


#[tokio::test]
async fn a_disk_that_emptied_and_filled_within_the_first_window_is_a_new_alert() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "/");
    let live = live_with(
        &["a"],
        vec![Rule {
            hold_for: CLOSE,
            ..by_mount()
        }],
    );
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK - MINUTE)).await;
    by_a_person(&bench.db, "acknowledged")?;
    send_points(&bench, ("srv", "/"), (BACK, BACK + MINUTE), LOW);
    send_points(&bench, ("srv", "/"), (BACK + MINUTE, BACK + HOUR), FULL);
    passes_from(&bench, &live, &mut TenantStates::new(), (BACK + CLOSE, BACK + HOUR)).await;
    assert_eq!(told_alerts(&bench.db)?.len(), TWO);
    Ok(())
}


#[tokio::test]
async fn a_disk_is_told_again_when_the_open_alerts_cannot_be_read() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "/");
    let live = live_with(&["a"], vec![by_mount()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK - HOUR)).await;
    fail_on(&bench.db, Some(OPEN_SQL))?;
    let sink = Sink::default();
    let guard = capture_log(&sink);
    let mut states = TenantStates::new();
    pass_at(&bench, &live, BACK - HOUR, &mut states).await;
    drop(guard);
    assert_eq!(told_alerts(&bench.db)?.len(), TWO);
    let text = logged_text(&sink)?;
    assert!(
        text.contains("open alerts not read, the levels are told again class=\"timeout\""),
        "{text}"
    );
    fail_on(&bench.db, None)?;
    passes_from(&bench, &live, &mut states, (BACK - HOUR + PAUSE, BACK)).await;
    assert_eq!((told_alerts(&bench.db)?.len(), known_reads(&bench.db)?), (TWO, 1));
    Ok(())
}


#[tokio::test]
async fn a_restart_whose_first_insert_fails_still_finds_the_alert_that_is_open() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "/");
    let live = live_with(&["a"], vec![by_mount()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK - HOUR)).await;
    send_points(&bench, ("srv", "/new"), (BACK - HOUR, BACK), FULL);
    let mut states = TenantStates::new();
    fail_on(&bench.db, Some(INSERT_SQL))?;
    pass_at(&bench, &live, BACK - HOUR, &mut states).await;
    fail_on(&bench.db, None)?;
    passes_from(&bench, &live, &mut states, (BACK - HOUR + PAUSE, BACK)).await;
    let titles: Vec<String> = told_alerts(&bench.db)?.into_iter().map(|(_, title, _)| title).collect();
    assert_eq!(titles, vec!["host.id=srv mountpoint=/", "host.id=srv mountpoint=/new"]);
    assert_eq!(known_reads(&bench.db)?, TWO);
    Ok(())
}


#[tokio::test]
async fn a_failed_first_round_keeps_what_the_process_does_not_know() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "/");
    let live = live_with(&["a"], vec![by_mount()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK - HOUR)).await;
    let mut states = TenantStates::new();
    bench.away.set(true);
    pass_at(&bench, &live, BACK - HOUR, &mut states).await;
    bench.away.set(false);
    pass_at(&bench, &live, BACK - HOUR + PAUSE, &mut states).await;
    bench.away.set(true);
    pass_at(&bench, &live, BACK - HOUR + MINUTE, &mut states).await;
    bench.away.set(false);
    passes_from(&bench, &live, &mut states, (BACK - HOUR + MINUTE + PAUSE, BACK)).await;
    assert_eq!((told_alerts(&bench.db)?.len(), known_reads(&bench.db)?), (1, 1));
    Ok(())
}


#[tokio::test]
async fn a_disk_seen_with_room_then_full_after_failed_rounds_is_a_new_alert() -> TestResult {
    let (bench, again) = (Bench::default(), BACK + HOUR);
    a_full_disk(&bench, "/");
    send_points(&bench, ("srv", "/"), (BACK, again), LOW);
    send_points(&bench, ("srv", "/"), (again, again + HOUR), FULL);
    let live = live_with(&["a"], vec![by_mount()]);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, BACK - MINUTE)).await;
    by_a_person(&bench.db, "acknowledged")?;
    passes_from(&bench, &live, &mut states, (BACK - MINUTE, again)).await;
    bench.away.set(true);
    passes_from(&bench, &live, &mut states, (again, again + CLOSE + CLOSE)).await;
    bench.away.set(false);
    pass_at(&bench, &live, again + CLOSE + CLOSE, &mut states).await;
    assert_eq!((told_alerts(&bench.db)?.len(), known_reads(&bench.db)?), (TWO, 0));
    Ok(())
}


#[tokio::test]
async fn a_silent_machine_whose_disk_was_full_is_looked_up_when_it_speaks() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "/");
    let live = live_with(&["a"], vec![by_mount()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK)).await;
    send_points(&bench, ("srv", "/"), (BACK + HOUR, BACK + HOUR + HOUR), FULL);
    passes_from(&bench, &live, &mut TenantStates::new(), (BACK + TEN * MINUTE, BACK + HOUR + HOUR)).await;
    assert_eq!((told_alerts(&bench.db)?.len(), known_reads(&bench.db)?), (1, 1));
    Ok(())
}


#[tokio::test]
async fn a_disk_first_seen_after_the_first_answer_is_told_without_a_look() -> TestResult {
    let bench = Bench::default();
    send_points(&bench, ("pc01", "/"), (0, BACK), LOW);
    a_full_disk(&bench, "/");
    let live = live_with(&["a"], vec![by_mount()]);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, HOUR)).await;
    by_a_person(&bench.db, "acknowledged")?;
    passes_from(
        &bench,
        &live_with(&["a"], vec![excepting(by_mount(), "srv")]),
        &mut states,
        (HOUR, HOUR + MINUTE),
    )
    .await;
    passes_from(&bench, &live, &mut states, (HOUR + MINUTE, BACK)).await;
    assert_eq!((told_alerts(&bench.db)?.len(), known_reads(&bench.db)?), (TWO, 0));
    Ok(())
}


#[tokio::test]
async fn a_plain_level_or_rate_is_looked_up_and_closed_like_the_others() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "");
    send_points(&bench, ("srv", ""), (BACK, BACK + HOUR), LOW);
    let live = live_with(&["a"], vec![rule_on(above_level(), None)]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK - HOUR)).await;
    passes_from(&bench, &live, &mut TenantStates::new(), (BACK - HOUR, BACK + CLOSE)).await;
    assert_eq!(actors(&bench.db)?, vec![""]);
    passes_from(&bench, &live, &mut TenantStates::new(), (BACK, BACK + HOUR)).await;
    assert_eq!(actors(&bench.db)?, vec![closed_by_us()]);
    Ok(())
}


#[tokio::test]
async fn a_plain_absence_closes_and_never_looks_up_a_level() -> TestResult {
    let bench = Bench::default();
    send_points(&bench, ("srv", ""), (0, STOP), LOW);
    send_points(&bench, ("srv", ""), (BACK, BACK + HOUR), LOW);
    let live = live_with(&["a"], vec![rule_on(Condition::Absence { interval: MINUTE }, None)]);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, BACK + CLOSE)).await;
    assert_eq!(actors(&bench.db)?, vec![""]);
    pass_at(&bench, &live, BACK + CLOSE, &mut states).await;
    assert_eq!((actors(&bench.db)?, known_reads(&bench.db)?), (vec![closed_by_us()], 0));
    Ok(())
}


#[tokio::test]
async fn a_forecast_and_a_rule_that_failed_are_left_to_a_person() -> TestResult {
    let bench = Bench::default();
    let forecast = Condition::Forecast {
        window: HOUR,
        capacity: Capacity::Fixed { value: LEVEL },
        horizon: HOUR,
        min_confidence: SURE,
        min_points: TWO,
    };
    a_full_disk(&bench, "");
    send_points(&bench, ("srv", ""), (BACK, BACK + DAY), LOW);
    let live = live_with(&["a"], vec![rule_on(forecast, None)]);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, BACK)).await;
    bench.away.set(true);
    passes_from(&bench, &live, &mut states, (BACK, BACK + HOUR)).await;
    bench.away.set(false);
    passes_from(&bench, &live, &mut states, (BACK + HOUR, BACK + HOUR + HOUR)).await;
    assert_eq!(actors(&bench.db)?, vec!["", ""]);
    assert_eq!((closing_reads(&bench.db)?, known_reads(&bench.db)?), (0, 0));
    Ok(())
}


#[tokio::test]
async fn the_alert_of_the_whole_fleet_closes_after_five_steady_intervals() -> TestResult {
    let bench = Bench::default();
    for host in ["pc01", "srv"] {
        send_points(&bench, (host, ""), (0, STOP), LOW);
        send_points(&bench, (host, ""), (BACK, BACK + HOUR), LOW);
    }
    let live = live_with(&["a"], vec![down_rule()]);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, BACK + CLOSE)).await;
    assert_eq!(
        told_alerts(&bench.db)?,
        vec![(STOP - MINUTE + SILENCE, "hosts=all".to_owned(), String::new())]
    );
    pass_at(&bench, &live, BACK + CLOSE, &mut states).await;
    assert_eq!(actors(&bench.db)?, vec![closed_by_us()]);
    Ok(())
}


#[tokio::test]
async fn a_passed_bound_closes_the_day_after_and_never_the_day_it_could_be_told_again() -> TestResult {
    let bench = Bench::default();
    let mounts: Vec<String> = (0..MOUNTS_OVER).map(|index| format!("/m{index:02}")).collect();
    let midnight = DAY - START % DAY;
    let listed_again = Rule {
        except: BTreeMap::from([("mountpoint".to_owned(), vec!["/m32".to_owned()])]),
        ..by_mount()
    };
    let every = |first: u64, last: u64| (first..last).step_by(MINUTE as usize);
    for mount in &mounts {
        bench
            .rows
            .borrow_mut()
            .extend(every(0, midnight + HOUR).map(|at| sample("srv", mount, START + at, LOW)));
    }
    let mut states = TenantStates::new();
    passes_from(&bench, &live_with(&["a"], vec![by_mount()]), &mut states, (0, MINUTE)).await;
    let live = live_with(&["a"], vec![listed_again]);
    passes_from(&bench, &live, &mut states, (MINUTE, midnight)).await;
    assert_eq!(actors(&bench.db)?, vec![""], "the same day would raise the same id");
    pass_at(&bench, &live, midnight, &mut states).await;
    assert_eq!(
        told_alerts(&bench.db)?,
        vec![(0, "host.id=srv not_watched=some".to_owned(), closed_by_us())]
    );
    pass_at(&bench, &live_with(&["a"], vec![by_mount()]), midnight + PAUSE, &mut states).await;
    assert_eq!(actors(&bench.db)?, vec![closed_by_us(), String::new()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (midnight + MINUTE, midnight + HOUR)).await;
    assert_eq!(
        actors(&bench.db)?,
        vec![closed_by_us(), String::new()],
        "a day that began before the first round is unknown"
    );
    Ok(())
}


/// 32 disks of one machine full one minute and with room the next, from `first`, `last` left out.
fn flap_disks(bench: &Bench, (first, last): (u64, u64)) {
    let value_at = |at: u64| if (at / MINUTE).is_multiple_of(TWO as u64) { FULL } else { LOW };
    for index in 1..MOUNTS_OVER {
        let mount = format!("/m{index:02}");
        let rows = (first..last)
            .step_by(MINUTE as usize)
            .map(|at| sample("srv", &mount, START + at, value_at(at)));
        bench.rows.borrow_mut().extend(rows);
    }
}


fn limited_alerts(db: &Db) -> Result<Vec<String>, Box<dyn Error>> {
    let of_bound = told_alerts(db)?.into_iter().filter(|(_, title, _)| title.contains("not_watched"));
    Ok(of_bound.map(|(_, _, actor)| actor).collect())
}


#[tokio::test]
async fn a_machine_at_its_limit_of_the_hour_is_back_the_next_day_once_it_is_under() -> TestResult {
    let midnight = DAY - START % DAY;
    let live = live_with(&["a"], vec![by_mount()]);
    let bench = Bench::default();
    flap_disks(&bench, (0, STOP));
    send_points(&bench, ("srv", "/m01"), (STOP, midnight + HOUR), LOW);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, midnight)).await;
    assert_eq!(limited_alerts(&bench.db)?, vec![""]);
    passes_from(&bench, &live, &mut states, (midnight, midnight + MINUTE)).await;
    assert_eq!(limited_alerts(&bench.db)?, vec![closed_by_us()]);
    let late = Bench::default();
    send_points(&late, ("srv", "/m01"), (0, midnight - STOP), LOW);
    flap_disks(&late, (midnight - STOP, midnight + STOP));
    passes_from(&late, &live, &mut TenantStates::new(), (0, midnight + STOP)).await;
    assert_eq!(limited_alerts(&late.db)?, vec!["", ""], "one alert for each day, the machine still over");
    Ok(())
}


#[tokio::test]
async fn the_store_is_asked_for_a_series_once_until_it_fires_again_or_the_store_fails() -> TestResult {
    let bench = a_stop_and_a_return();
    let live = live_with(&["a"], vec![down_rule()]);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, STOP)).await;
    assert_eq!(closing_reads(&bench.db)?, 1, "every series of a process that starts, in one read");
    bench.away.set(true);
    pass_at(&bench, &live, STOP, &mut states).await;
    bench.away.set(false);
    passes_from(&bench, &live, &mut states, (STOP + PAUSE, BACK + CLOSE)).await;
    assert_eq!(closing_reads(&bench.db)?, 1, "a round that failed is no reason to ask again");
    let sink = Sink::default();
    let guard = capture_log(&sink);
    fail_on(&bench.db, Some(OPEN_SQL))?;
    pass_at(&bench, &live, BACK + CLOSE, &mut states).await;
    fail_on(&bench.db, Some(TRIAGE_INSERT_SQL))?;
    pass_at(&bench, &live, BACK + CLOSE + PAUSE, &mut states).await;
    drop(guard);
    let failures = logged_text(&sink)?
        .matches("closing failed, retrying next round class=\"timeout\"")
        .count();
    assert_eq!((failures, actors(&bench.db)?), (TWO, vec![String::new()]));
    fail_on(&bench.db, None)?;
    passes_from(&bench, &live, &mut states, (BACK + CLOSE + MINUTE, BACK + HOUR)).await;
    assert_eq!(actors(&bench.db)?, vec![closed_by_us()]);
    assert_eq!(closing_reads(&bench.db)?, FIVE);
    Ok(())
}


#[tokio::test]
async fn a_forged_or_foreign_row_is_never_closed() -> TestResult {
    let bench = a_stop_and_a_return();
    bench.db.lax.store(true, Ordering::SeqCst);
    let other = Rule {
        id: "gone".to_owned(),
        ..down_rule()
    };
    stock_alerts(&bench.db, &other, &[("host.id", "srv")], 1)?;
    let live = live_with(&["a"], vec![down_rule()]);
    let mut states = TenantStates::new();
    passes_from(&bench, &live, &mut states, (0, BACK + CLOSE)).await;
    let sink = Sink::default();
    let guard = capture_log(&sink);
    pass_at(&bench, &live, BACK + CLOSE, &mut states).await;
    drop(guard);
    assert_eq!(actors(&bench.db)?, vec![String::new(), closed_by_us()]);
    assert!(logged_text(&sink)?.contains("stored metric alerts refused for closing refused=1"));
    Ok(())
}


#[test]
fn a_row_is_taken_only_with_its_rule_its_series_and_a_start_in_time() -> TestResult {
    let asked = AskedSeries::from([("k".to_owned(), ("disk".to_owned(), START))]);
    let row = |rule_id: &str, events: Value| vec!["id".to_owned(), rule_id.to_owned(), events.to_string()];
    let events = |rule_id: &str, key: &str, since: u64| json!([format!("rule:{rule_id}"), format!("series:{key}"), format!("since:{since}")]);
    let good = row("metric.disk", events("disk", "k", START));
    assert_eq!(open_of(&asked, &good), Some(("id".to_owned(), "k", START)));
    let bad = [
        row("metric.other", events("disk", "k", START)),
        row("metric.disk", events("other", "k", START)),
        row("metric.disk", events("disk", "z", START)),
        row("metric.disk", events("disk", "k", START + 1)),
        row("metric.disk", json!(["rule:disk", "series:k"])),
        row("metric.disk", json!("text")),
        good.iter().take(EVENTS_COLUMN).cloned().collect(),
        good.iter().take(RULE_COLUMN).cloned().collect(),
        Vec::new(),
    ];
    bad.iter().for_each(|refused| assert_eq!(open_of(&asked, refused), None, "{refused:?}"));
    Ok(())
}


#[test]
fn a_note_is_fixed_words_and_a_time() -> TestResult {
    assert_eq!(note_of(0).as_deref(), Some("the measure is back to normal since 1970-01-01T00:00:00Z"));
    assert_eq!(note_of(u64::MAX), None);
    assert_eq!(note_of(i64::MAX as u64), None);
    Ok(())
}


/// `count` series that are back, by numbered keys.
fn many_returned(count: usize) -> Vec<Returned> {
    (0..count)
        .map(|index| Returned {
            key: format!("k{index:04}"),
            rule_id: "disk".to_owned(),
            since: START,
        })
        .collect()
}


#[tokio::test]
async fn at_most_1000_series_are_asked_in_a_round_and_the_others_in_the_next_one() -> TestResult {
    let db = Db::default();
    let scope = tenant_scope("a")?;
    let quiet = many_returned(ONE_MORE).into_iter().map(|series| (series.key, Quiet::default())).collect();
    let mut states = RoundStates {
        quiet,
        ..RoundStates::default()
    };
    let go = AtomicBool::new(false);
    assert_eq!(
        close_returned(&store_double(&db), &go, &scope, many_returned(ONE_MORE), START, &mut states).await,
        0
    );
    let waiting: Vec<String> = states
        .quiet
        .iter()
        .filter(|(_, series)| !series.asked)
        .map(|(key, _)| key.clone())
        .collect();
    assert_eq!(waiting, vec!["k1000"]);
    let asked = db.asked.lock().map_err(poisoned)?;
    let (_, params) = asked.first().ok_or("nothing asked")?;
    assert_eq!(texts(params, 0)?, vec!["metric.disk"]);
    assert_eq!(texts(params, 1)?.len(), MAX_OPEN);
    assert_eq!(texts(params, TWO)?, vec!["acknowledged", "closed", "false_positive"]);
    Ok(())
}


#[tokio::test]
async fn a_stop_ends_the_closing_before_the_read_and_between_two_closes() -> TestResult {
    let scope = tenant_scope("a")?;
    let watched = down_rule();
    let labels = [("host.id".to_owned(), "srv".to_owned())];
    let back = || {
        vec![Returned {
            key: fingerprint(&watched.id, &labels),
            rule_id: watched.id.clone(),
            since: START,
        }]
    };
    let db = Db::default();
    stock_alerts(&db, &watched, &[("host.id", "srv")], FIVE)?;
    let stop = AtomicBool::new(true);
    assert_eq!(
        close_returned(&store_double(&db), &stop, &scope, back(), START, &mut RoundStates::default()).await,
        0
    );
    assert!(db.asked.lock().map_err(poisoned)?.is_empty());
    let running = AtomicBool::new(false);
    let stopping = |held: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        running.store(sql == TRIAGE_INSERT_SQL, Ordering::SeqCst);
        Box::pin(ready(store_answer(&db, &held, sql, &params)))
    };
    assert_eq!(
        close_returned(&stopping, &running, &scope, back(), START, &mut RoundStates::default()).await,
        1
    );
    assert_eq!(open_count(&db)?, FIVE - 1);
    Ok(())
}


#[tokio::test]
async fn a_close_that_the_store_answers_badly_or_for_a_lost_alert_is_no_close() -> TestResult {
    let scope = tenant_scope("a")?;
    let id = fingerprint("lost", &[]);
    let db = Db::default();
    let lost = close_one(&store_double(&db), &scope, &id, "note".to_owned(), START).await;
    assert_eq!(lost, Ok(false));
    let empty = |_scope: TenantScope, _sql: &'static str, _params: Vec<String>| -> RowFuture<'_> { Box::pin(ready(Ok(Vec::new()))) };
    assert_eq!(close_one(&empty, &scope, &id, "note".to_owned(), START).await, Err("other"));
    Ok(())
}


#[test]
fn the_text_of_the_read_is_pinned_and_its_limit_is_the_constant() -> TestResult {
    let wanted = "SELECT alerts.id, alerts.rule_id, alerts.event_ids::text FROM alerts WHERE alerts.tenant = $1 AND CASE WHEN alerts.rule_id = ANY (ARRAY(SELECT jsonb_array_elements_text($2::text::jsonb))) THEN alerts.event_ids ?| ARRAY(SELECT jsonb_array_elements_text($3::text::jsonb)) ELSE false END AND NOT EXISTS (SELECT 1 FROM alert_triage WHERE alert_triage.tenant = $1 AND alert_triage.alert_id = alerts.id AND alert_triage.status = ANY (ARRAY(SELECT jsonb_array_elements_text($4::text::jsonb))) OFFSET 0) ORDER BY alerts.created, alerts.id LIMIT 1000";
    assert_eq!(OPEN_SQL, wanted);
    assert!(OPEN_SQL.ends_with(&format!("LIMIT {MAX_OPEN}")));
    Ok(())
}


#[tokio::test]
async fn a_tenant_round_says_what_it_knew_and_what_it_closed() -> TestResult {
    let bench = Bench::default();
    a_full_disk(&bench, "/");
    let live = live_with(&["a"], vec![by_mount()]);
    passes_from(&bench, &live, &mut TenantStates::new(), (0, BACK - HOUR)).await;
    let sink = Sink::default();
    let guard = capture_log(&sink);
    pass_at(&bench, &live, BACK - HOUR, &mut TenantStates::new()).await;
    drop(guard);
    let text = logged_text(&sink)?;
    assert!(text.contains("firings=0 known=1 stored=0 closed=0"), "{text}");
    Ok(())
}


#[tokio::test]
async fn the_first_failed_close_ends_the_closing_of_the_round() -> TestResult {
    let (scope, watched, db) = (tenant_scope("a")?, down_rule(), Db::default());
    stock_alerts(&db, &watched, &[("host.id", "srv")], FIVE)?;
    fail_on(&db, Some(TRIAGE_INSERT_SQL))?;
    let back = Returned {
        key: fingerprint(&watched.id, &[("host.id".to_owned(), "srv".to_owned())]),
        rule_id: watched.id,
        since: START,
    };
    let go = AtomicBool::new(false);
    assert_eq!(
        close_returned(&store_double(&db), &go, &scope, vec![back], START, &mut RoundStates::default()).await,
        0
    );
    let asked = db.asked.lock().map_err(poisoned)?;
    assert_eq!(asked.iter().filter(|(sql, _)| *sql == TRIAGE_INSERT_SQL).count(), 1);
    Ok(())
}
