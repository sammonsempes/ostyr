use crate::common::types::TestResult;
use crate::types::{Table, Told};
use alerts::types::RowFuture;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use metric_alerts::error::RuleError;
use metric_alerts::fetch::{parse_points, parse_sets, FetchError};
use metric_alerts::fleet::{answers_with, gaps_sql, heard, last_points_sql, signs_of, FleetRead, Gaps, Machine, MAX_FLEET_INTERVAL_SECONDS};
use metric_alerts::model::{Condition, Rule, RuleFile, Severity};
use metric_alerts::query::{MetricQuery, SetQuery};
use metric_alerts::recover::{needs_recovery, recoverable, RECOVER_SQL};
use metric_alerts::round::{evaluate_round, series_key, Fetches, RoundStates, MAX_ROUND_STATES};
use metric_alerts::rules::parse_rules;
use metric_alerts::service::{run_pass, Live, ServiceSettings};
use metric_alerts::sets::MAX_SETS_PER_RULE;
use metric_alerts::state::AlertState;
use metric_alerts::types::{FetchResult, QueryParams, SetResult, TenantStates};
use serde::Deserialize;
use serde_json::Value;
use siem_ingest::error::InsertClass;
use siem_schema::metrics::{MetricsRetention, MetricsTable};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::future::ready;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};


/// Second 0 of every table of points.
const START: u64 = 1_700_000_000;


const INTERVAL: u64 = 60;


const PAUSE: u64 = 30;


const LONG_PAUSE: u64 = 600;


/// The silence after which a machine is not present.
const SILENCE: u64 = 180;


const FIVE_INTERVALS: u64 = 300;


const SEVEN_DAYS: u64 = 604_800;


const DAY: u64 = 86_400;


const HOUR: u64 = 3_600;


const STOP: u64 = 1_800;


const END: u64 = 7_200;


const THREE: usize = 3;


const FIVE: usize = 5;


const TEN: u64 = 10;


const TWENTY: u64 = 20;


const FORTY_FIVE: u64 = 45;


const TABLES: &str = include_str!("../fixtures/fleet_tables.json");


const TABLE_COUNT: usize = 95;


const HUNDRED: u64 = 100;


const UNDER_ONE_AND_A_HALF: u64 = 149;


const ONE_AND_A_HALF: u64 = 150;


const UNDER_FOUR: f64 = 399.0;


const FOUR: f64 = 400.0;


const NO_GAP: f64 = 0.0;


const FOURTEEN_INTERVALS: u64 = 840;


const WITHIN: u64 = 290;


const BEFORE: u64 = 390;


#[derive(Clone)]
pub struct Row {
    pub tenant: String,
    pub host: String,
    pub ts: u64,
}


#[derive(Clone, Copy, PartialEq, Eq)]
enum Failing {
    List,
    Gaps,
}


/// The points the store holds, what fails, and the store of alerts.
#[derive(Default)]
struct Bench {
    rows: RefCell<Vec<Row>>,
    failing: Cell<Option<Failing>>,
    alerts: Alerts,
}


/// The statements asked with their tenants, and the alerts kept by id.
#[derive(Default)]
struct Alerts {
    asked: Mutex<Vec<(String, String)>>,
    stored: Mutex<BTreeMap<String, Value>>,
}


fn param(params: &QueryParams, name: &str) -> Option<String> {
    params.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone())
}


fn number(params: &QueryParams, name: &str) -> Result<u64, FetchError> {
    param(params, name).and_then(|text| text.parse().ok()).ok_or(FetchError::Database)
}


/// The rows a query reads: its tenant, its machines with a name, its bounds on time.
fn rows_of(rows: &[Row], params: &QueryParams) -> Result<Vec<Row>, FetchError> {
    let (tenant, from) = (param(params, "tenant"), number(params, "from")?);
    let to = number(params, "to").unwrap_or(u64::MAX);
    let read = rows
        .iter()
        .filter(|row| Some(&row.tenant) == tenant.as_ref() && !row.host.is_empty() && (from..=to).contains(&row.ts));
    Ok(read.cloned().collect())
}


/// The list as ClickHouse answers it: the last point of each machine, by name, cut at the `LIMIT` of the text.
pub fn list(rows: &[Row], asked: &SetQuery) -> SetResult {
    let last = rows_of(rows, &asked.query.params)?
        .into_iter()
        .fold(BTreeMap::new(), |mut seen: BTreeMap<String, u64>, row| {
            let newest = seen.entry(row.host).or_insert(row.ts);
            *newest = row.ts.max(*newest);
            seen
        });
    let limit: usize = asked
        .query
        .sql
        .lines()
        .find_map(|line| line.strip_prefix("LIMIT ").and_then(|text| text.parse().ok()))
        .ok_or(FetchError::Database)?;
    let text: String = last.iter().take(limit).map(|(host, ts)| format!("{host}\t{ts}\t0\n")).collect();
    parse_sets(&text, asked.label_columns)
}


/// The row of gaps as ClickHouse answers it.
pub fn gaps(rows: &[Row], asked: &MetricQuery) -> FetchResult {
    let to = number(&asked.params, "to")?;
    let (near, far) = (number(&asked.params, "near")?, number(&asked.params, "far")?);
    let points: BTreeSet<u64> = rows_of(rows, &asked.params)?.iter().map(|row| row.ts).chain([to]).collect();
    let before = [0].into_iter().chain(points.iter().copied());
    let pairs: Vec<(u64, u64)> = points.iter().copied().zip(before).collect();
    let widest = |bound: u64| pairs.iter().filter(|(at, _)| *at > bound).map(|(at, earlier)| at - earlier).max();
    let (short, long) = (
        widest(near).unwrap_or_else(|| to.saturating_sub(near)),
        widest(far).unwrap_or_else(|| to.saturating_sub(far)),
    );
    parse_points(&format!("{short}\t{long}\n"))
}


fn unless<Reply>(bench: &Bench, fault: Failing, answer: Result<Reply, FetchError>) -> Result<Reply, FetchError> {
    if bench.failing.get() == Some(fault) {
        Err(FetchError::Failed(InsertClass::Unavailable))
    } else {
        answer
    }
}


fn store(alerts: &Alerts, (tenant, sql): (&str, &str), params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    alerts
        .asked
        .lock()
        .map_err(|_poisoned| PgError::InvalidTenant)?
        .push((tenant.to_owned(), sql.to_owned()));
    let docs: Vec<Value> = params
        .first()
        .ok_or(PgError::InvalidTenant)
        .and_then(|text| serde_json::from_str(text).map_err(|_bad| PgError::InvalidTenant))?;
    let mut stored = alerts.stored.lock().map_err(|_poisoned| PgError::InvalidTenant)?;
    let new = docs
        .into_iter()
        .filter_map(|doc| doc.get("id").and_then(Value::as_str).map(str::to_owned).map(|id| (id, doc)))
        .filter(|(id, doc)| stored.insert(id.clone(), doc.clone()).is_none())
        .count();
    Ok(vec![vec![new.to_string()]])
}


async fn pass(bench: &Bench, live: &Live, now: u64, states: &mut TenantStates) {
    let alerts = &bench.alerts;
    let exec = |scope: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        Box::pin(ready(store(alerts, (tenant_of(&scope), sql), &params)))
    };
    let fetch = Fetches {
        series: &|query| unless(bench, Failing::Gaps, gaps(&bench.rows.borrow(), query)),
        sets: &|query| unless(bench, Failing::List, list(&bench.rows.borrow(), query)),
    };
    run_pass(&exec, fetch, live, START + now, states).await;
}


fn text_of(doc: &Value, key: &str) -> String {
    doc.get(key).and_then(Value::as_str).map_or_else(String::new, str::to_owned)
}


/// Who an alert names: its title without the rule and the name of the label of a machine.
fn who(doc: &Value) -> String {
    let title = text_of(doc, "rule_title").replace("Metric alert down ", "");
    title.replace("host.id=", "").replace("hosts=all", "hosts: all")
}


fn stored(bench: &Bench) -> Result<BTreeMap<String, Value>, Box<dyn Error>> {
    Ok(bench.alerts.stored.lock().map_err(|_poisoned| "poisoned")?.clone())
}


/// The start each alert gives, in seconds of the table.
fn starts(bench: &Bench) -> Result<Vec<(String, u64)>, Box<dyn Error>> {
    let docs = stored(bench)?;
    let mut found = docs
        .values()
        .map(|doc| Ok((who(doc), text_of(doc, "event_time").replace("000000", "").parse::<u64>()? - START)))
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    found.sort();
    Ok(found)
}


fn down() -> Rule {
    Rule {
        id: "down".to_owned(),
        metric: "system.uptime".to_owned(),
        selector: BTreeMap::new(),
        for_each: Some(vec!["host.id".to_owned()]),
        except: BTreeMap::new(),
        share_of: None,
        condition: Condition::Absence { interval: INTERVAL },
        hold_for: 0,
        close_after: INTERVAL,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: "https://r.example.org".to_owned(),
    }
}


fn excepting(hosts: &[&str]) -> Rule {
    let names = hosts.iter().map(|name| (*name).to_owned()).collect();
    Rule {
        except: BTreeMap::from([("host.id".to_owned(), names)]),
        ..down()
    }
}


fn live_of(tenants: &[&str], rules: Vec<Rule>, pause: u64) -> Live {
    Live {
        settings: Arc::new(ServiceSettings {
            fetch_settings: PathBuf::from("/f.yaml"),
            rules_file: PathBuf::from("/r.yaml"),
            pg_settings: PathBuf::from("/p.yaml"),
            tenants: tenants.iter().map(|name| (*name).to_owned()).collect(),
            round_seconds: pause,
            max_tenants: FIVE,
            audit_file: PathBuf::from("/a.log"),
            heartbeat_file: None,
        }),
        rules: Arc::new(RuleFile { rules }),
        stop: Arc::new(AtomicBool::new(false)),
    }
}


/// A machine that sends once an interval from `first`, `last` included.
fn every(first: u64, last: u64) -> Vec<u64> {
    (first..=last).step_by(INTERVAL as usize).collect()
}


fn table(machines: &[(&str, Vec<u64>)]) -> Table {
    machines.iter().map(|(host, points)| ((*host).to_owned(), points.clone())).collect()
}


/// Tenant `a` at second `now`: every point sent so far.
fn feed(bench: &Bench, points: &Table, now: u64) {
    let sent = points
        .iter()
        .flat_map(|(host, times)| times.iter().filter(|ts| **ts <= now).map(move |ts| (host, *ts)));
    *bench.rows.borrow_mut() = sent
        .map(|(host, ts)| Row {
            tenant: "a".to_owned(),
            host: host.clone(),
            ts: START + ts,
        })
        .collect();
}


/// What each pass told that was not stored before, over the rounds from `first` to `last`.
async fn play_on(bench: &Bench, live: &Live, states: &mut TenantStates, points: &Table, (first, last): (u64, u64)) -> Result<Told, Box<dyn Error>> {
    let mut told = Told::new();
    for now in (first..last).step_by(live.settings.round_seconds as usize) {
        let before = stored(bench)?;
        feed(bench, points, now);
        pass(bench, live, now, states).await;
        let mut new: Vec<String> = stored(bench)?
            .iter()
            .filter(|(id, _)| !before.contains_key(*id))
            .map(|(_, doc)| who(doc))
            .collect();
        new.sort();
        told.extend(new.into_iter().map(|name| (now, name)));
    }
    Ok(told)
}


async fn play(points: &Table, rule: Rule, last: u64) -> Result<Told, Box<dyn Error>> {
    let live = live_of(&["a"], vec![rule], PAUSE);
    play_on(&Bench::default(), &live, &mut TenantStates::new(), points, (0, last)).await
}


fn names(told: &Told) -> Vec<&str> {
    told.iter().map(|(_, name)| name.as_str()).collect()
}


#[derive(Deserialize)]
struct ModelTable {
    name: String,
    pause: u64,
    starts: Vec<u64>,
    end: u64,
    excepted: Vec<String>,
    points: BTreeMap<String, Vec<(u64, u64, u64)>>,
    told: Vec<Told>,
}


#[tokio::test]
async fn the_verdicts_are_those_of_the_model_on_every_table() -> TestResult {
    let tables: Vec<ModelTable> = serde_json::from_str(TABLES)?;
    assert_eq!(tables.len(), TABLE_COUNT);
    let mut differences = Vec::new();
    for case in &tables {
        let points: Table = case
            .points
            .iter()
            .map(|(host, runs)| {
                let times = runs.iter().flat_map(|(first, step, count)| (0..*count).map(move |i| first + step * i));
                (host.clone(), times.collect())
            })
            .collect();
        let hosts: Vec<&str> = case.excepted.iter().map(String::as_str).collect();
        let live = live_of(&["a"], vec![excepting(&hosts)], case.pause);
        for (first, wanted) in case.starts.iter().zip(&case.told) {
            let told = play_on(&Bench::default(), &live, &mut TenantStates::new(), &points, (*first, case.end)).await?;
            if &told != wanted {
                differences.push(format!("{} from {first}: {told:?}, the model {wanted:?}", case.name));
            }
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
    Ok(())
}


#[tokio::test]
async fn one_machine_that_stops_is_told_once_by_its_name() -> TestResult {
    let points = table(&[("pc01", every(0, END)), ("pc02", every(TWENTY, STOP)), ("pc03", every(FORTY_FIVE, END))]);
    let bench = Bench::default();
    let live = live_of(&["a"], vec![down()], PAUSE);
    let told = play_on(&bench, &live, &mut TenantStates::new(), &points, (0, END)).await?;
    let last = STOP - INTERVAL + TWENTY;
    assert_eq!(told, vec![(STOP + SILENCE, "pc02".to_owned())]);
    let docs = stored(&bench)?;
    let alert = docs.values().next().ok_or("no alert")?;
    assert_eq!(text_of(alert, "rule_title"), "Metric alert down host.id=pc02");
    assert_eq!(text_of(alert, "host_name"), "pc02");
    assert_eq!(starts(&bench)?, vec![("pc02".to_owned(), last + SILENCE)]);
    Ok(())
}


#[tokio::test]
async fn a_dead_machine_of_three_is_told_within_five_intervals_and_a_round() -> TestResult {
    for shift in 0..INTERVAL {
        let points = table(&[("pc01", every(0, END)), ("pc02", every(shift, STOP)), ("pc03", every(FORTY_FIVE, END))]);
        let told = play(&points, down(), END).await?;
        assert_eq!(names(&told), vec!["pc02"], "shift {shift}");
        let last = points.get("pc02").and_then(|times| times.last()).ok_or("no point")?;
        let at = told.first().ok_or("not told")?.0;
        assert!((last + SILENCE..=last + FIVE_INTERVALS + PAUSE).contains(&at), "shift {shift}: {at}");
    }
    Ok(())
}


#[tokio::test]
async fn a_fleet_that_stops_together_is_one_alert_and_nobody_is_named() -> TestResult {
    let points = table(&[
        ("pc01", every(0, STOP)),
        ("pc02", every(TWENTY, STOP + TWENTY)),
        ("pc03", every(FORTY_FIVE, STOP + FORTY_FIVE)),
    ]);
    let bench = Bench::default();
    let live = live_of(&["a"], vec![down()], PAUSE);
    let told = play_on(&bench, &live, &mut TenantStates::new(), &points, (0, END)).await?;
    assert_eq!(told, vec![(STOP + FORTY_FIVE + SILENCE + FORTY_FIVE - PAUSE, "hosts: all".to_owned())]);
    assert_eq!(starts(&bench)?, vec![("hosts: all".to_owned(), STOP + FORTY_FIVE + SILENCE)]);
    let docs = stored(&bench)?;
    let alert = docs.values().next().ok_or("no alert")?;
    assert_eq!(alert.get("host_name").and_then(Value::as_str), None);
    Ok(())
}


/// Three machines stop at `STOP` for ten minutes; the first two are back at once, the last one `late` seconds after them.
fn staggered(late: u64) -> Table {
    let back = STOP + LONG_PAUSE;
    let with = |later: u64| [every(0, STOP), every(back + later, END)].concat();
    table(&[("pc01", with(0)), ("pc02", with(TWENTY)), ("pc03", with(late))])
}


#[tokio::test]
async fn a_return_over_four_minutes_names_nobody_and_over_six_the_last_one() -> TestResult {
    let four = play(&staggered(FIVE_INTERVALS - INTERVAL), down(), END).await?;
    assert_eq!(names(&four), vec!["hosts: all"]);
    let six = play(&staggered(FIVE_INTERVALS + INTERVAL), down(), END).await?;
    assert_eq!(names(&six), vec!["hosts: all", "pc03"]);
    assert_eq!(six.last().map(|(at, _)| *at), Some(STOP + LONG_PAUSE + FIVE_INTERVALS));
    Ok(())
}


#[tokio::test]
async fn the_two_that_do_not_return_are_named_once_the_third_is_steady() -> TestResult {
    let back = STOP + LONG_PAUSE;
    let points = table(&[
        ("pc01", [every(0, STOP), every(back, END)].concat()),
        ("pc02", every(0, STOP)),
        ("pc03", every(0, STOP)),
    ]);
    let told = play(&points, down(), END).await?;
    assert_eq!(names(&told), vec!["hosts: all", "pc02", "pc03"]);
    assert_eq!(told.last().map(|(at, _)| *at), Some(back + FIVE_INTERVALS));
    Ok(())
}


#[tokio::test]
async fn a_machine_down_before_and_after_a_stop_of_all_has_one_alert() -> TestResult {
    let back = STOP + LONG_PAUSE;
    let with = |shift: u64| [every(shift, STOP), every(back + shift, END)].concat();
    let points = table(&[("dead", every(0, FIVE_INTERVALS)), ("pc01", with(0)), ("pc02", with(TWENTY))]);
    let bench = Bench::default();
    let live = live_of(&["a"], vec![down()], PAUSE);
    let mut states = TenantStates::new();
    let since = START + FIVE_INTERVALS + SILENCE;
    let mut told = Told::new();
    for part in [(0, back), (back, END)] {
        told.extend(play_on(&bench, &live, &mut states, &points, part).await?);
        let round = states.get("a").ok_or("no states")?;
        assert!(round.states.values().any(|state| *state == AlertState::Firing { since }));
    }
    assert_eq!(names(&told), vec!["dead", "hosts: all"]);
    Ok(())
}


#[tokio::test]
async fn the_alert_of_the_fleet_has_one_id_whatever_the_number_of_machines() -> TestResult {
    let points = table(&[
        ("pc01", every(0, STOP)),
        ("pc02", every(0, STOP - INTERVAL)),
        ("pc03", every(0, STOP - INTERVAL)),
    ]);
    let bench = Bench::default();
    for rule in [down(), excepting(&["pc03"])] {
        let live = live_of(&["a"], vec![rule], PAUSE);
        let mut states = TenantStates::new();
        play_on(&bench, &live, &mut states, &points, (0, END)).await?;
        let fleet = states.get("a").and_then(|round| round.fleets.get("down")).ok_or("no fleet")?;
        let since = START + STOP + SILENCE;
        assert_eq!(fleet.state, AlertState::Firing { since });
    }
    assert_eq!(stored(&bench)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_machine_alone_is_told_by_its_name() -> TestResult {
    let one = play(&table(&[("srv", every(0, STOP))]), down(), END).await?;
    assert_eq!(one, vec![(STOP + SILENCE, "srv".to_owned())]);
    let old = STOP + DAY;
    let points = table(&[("laptop", every(0, STOP)), ("srv", every(0, old))]);
    let bench = Bench::default();
    let live = live_of(&["a"], vec![down()], PAUSE);
    let told = play_on(&bench, &live, &mut TenantStates::new(), &points, (old - HOUR, old + HOUR)).await?;
    assert_eq!(names(&told), vec!["laptop", "srv"]);
    assert_eq!(told.last().map(|(at, _)| *at), Some(old + SILENCE));
    Ok(())
}


#[tokio::test]
async fn two_machines_ten_intervals_apart_did_not_stop_together() -> TestResult {
    for (apart, wanted) in [(LONG_PAUSE, "srv"), (LONG_PAUSE - INTERVAL, "hosts: all")] {
        let points = table(&[("laptop", every(0, STOP - apart)), ("srv", every(0, STOP))]);
        let live = live_of(&["a"], vec![down()], PAUSE);
        let first = STOP + SILENCE;
        let told = play_on(&Bench::default(), &live, &mut TenantStates::new(), &points, (first, END)).await?;
        assert_eq!(names(&told), vec![wanted]);
    }
    Ok(())
}


#[tokio::test]
async fn an_excepted_machine_is_a_witness_and_is_never_told() -> TestResult {
    let witness = table(&[("laptop", every(0, END)), ("srv", every(TWENTY, STOP))]);
    let told = play(&witness, excepting(&["laptop"]), END).await?;
    assert_eq!(names(&told), vec!["srv"]);
    let stopped = || every(TWENTY, STOP);
    let two = table(&[("laptop", every(0, END)), ("nas", stopped()), ("srv", stopped())]);
    assert_eq!(names(&play(&two, excepting(&["laptop"]), END).await?), vec!["nas", "srv"]);
    let alone = table(&[("laptop", every(0, STOP)), ("srv", every(TWENTY, END))]);
    assert!(play(&alone, excepting(&["laptop"]), END).await?.is_empty());
    let last = table(&[("laptop", every(0, STOP)), ("srv", every(0, FIVE_INTERVALS))]);
    assert_eq!(names(&play(&last, excepting(&["laptop"]), END).await?), vec!["srv"]);
    Ok(())
}


#[tokio::test]
async fn an_except_added_live_ends_the_watch_of_its_machine() -> TestResult {
    let points = table(&[("laptop", every(0, STOP)), ("srv", every(TWENTY, END))]);
    let bench = Bench::default();
    let mut states = TenantStates::new();
    let before = live_of(&["a"], vec![down()], PAUSE);
    assert!(play_on(&bench, &before, &mut states, &points, (0, STOP)).await?.is_empty());
    let after = live_of(&["a"], vec![excepting(&["laptop"])], PAUSE);
    assert!(play_on(&bench, &after, &mut states, &points, (STOP, END)).await?.is_empty());
    let round = states.get("a").ok_or("no states")?;
    assert_eq!(round.states.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_start_on_old_points_waits_five_intervals() -> TestResult {
    let resumed = STOP + DAY / THREE as u64;
    let live = live_of(&["a"], vec![down()], PAUSE);
    let old = |back: u64| [every(0, STOP), every(back, back + HOUR)].concat();
    let returned = table(&[("pc01", old(resumed + INTERVAL)), ("pc02", old(resumed + FIVE_INTERVALS - TEN))]);
    let quiet = play_on(&Bench::default(), &live, &mut TenantStates::new(), &returned, (resumed, resumed + HOUR)).await?;
    assert!(quiet.is_empty(), "{quiet:?}");
    let gone = table(&[("pc01", every(0, STOP)), ("pc02", every(0, STOP))]);
    let told = play_on(&Bench::default(), &live, &mut TenantStates::new(), &gone, (resumed, resumed + HOUR)).await?;
    assert_eq!(told, vec![(resumed + FIVE_INTERVALS, "hosts: all".to_owned())]);
    let one = table(&[("srv", every(0, STOP))]);
    let alone = play_on(&Bench::default(), &live, &mut TenantStates::new(), &one, (resumed, resumed + HOUR)).await?;
    assert_eq!(alone, vec![(resumed + FIVE_INTERVALS, "srv".to_owned())]);
    Ok(())
}


#[tokio::test]
async fn a_server_resumed_after_a_suspension_names_nobody() -> TestResult {
    let resumed = STOP + DAY / THREE as u64;
    let with = |back: u64| [every(0, STOP), every(back, back + HOUR)].concat();
    let points = table(&[
        ("pc01", with(resumed + TEN)),
        ("pc02", with(resumed + SILENCE)),
        ("pc03", with(resumed + FIVE_INTERVALS - INTERVAL)),
    ]);
    let live = live_of(&["a"], vec![down()], PAUSE);
    let bench = Bench::default();
    let mut states = TenantStates::new();
    let before = play_on(&bench, &live, &mut states, &points, (0, STOP)).await?;
    let after = play_on(&bench, &live, &mut states, &points, (resumed, resumed + HOUR)).await?;
    assert!(before.is_empty() && after.is_empty(), "{after:?}");
    Ok(())
}


/// When a stop of the whole fleet at `STOP` is told, the queries failing from `from` for `length` seconds.
async fn told_with_faults(fault: Failing, from: u64, length: u64) -> Result<u64, Box<dyn Error>> {
    let points = table(&[("pc01", every(0, STOP)), ("pc02", every(0, STOP))]);
    let live = live_of(&["a"], vec![down()], PAUSE);
    let bench = Bench::default();
    let mut states = TenantStates::new();
    play_on(&bench, &live, &mut states, &points, (0, from)).await?;
    bench.failing.set(Some(fault));
    let held = play_on(&bench, &live, &mut states, &points, (from, from + length)).await?;
    assert!(held.is_empty());
    bench.failing.set(None);
    let told = play_on(&bench, &live, &mut states, &points, (from + length, END)).await?;
    assert_eq!(names(&told), vec!["hosts: all"]);
    Ok(told.first().ok_or("not told")?.0)
}


#[tokio::test]
async fn a_failed_query_does_not_delay_the_alert_and_a_long_fault_starts_the_wait_again() -> TestResult {
    for fault in [Failing::List, Failing::Gaps] {
        assert_eq!(told_with_faults(fault, STOP + INTERVAL, PAUSE).await?, STOP + SILENCE);
        let short = SILENCE;
        assert_eq!(told_with_faults(fault, STOP + INTERVAL, short).await?, STOP + INTERVAL + short);
        let long = SILENCE + PAUSE;
        let back = STOP + INTERVAL + long;
        assert_eq!(told_with_faults(fault, STOP + INTERVAL, long).await?, back + FIVE_INTERVALS);
    }
    Ok(())
}


#[tokio::test]
async fn a_failed_round_keeps_the_states_and_is_counted_once() -> TestResult {
    let points = table(&[("pc01", every(0, END)), ("pc02", every(0, STOP)), ("pc03", every(TWENTY, END))]);
    for fault in [Failing::List, Failing::Gaps] {
        let live = live_of(&["a"], vec![down()], PAUSE);
        let bench = Bench::default();
        let mut states = TenantStates::new();
        play_on(&bench, &live, &mut states, &points, (0, STOP + LONG_PAUSE)).await?;
        let mut before = states.clone();
        assert!(before.values().all(|round| round.quiet.values().any(|quiet| quiet.run.is_some())));
        bench.failing.set(Some(fault));
        let told = play_on(&bench, &live, &mut states, &points, (STOP + LONG_PAUSE, STOP + HOUR)).await?;
        let since = START + STOP + LONG_PAUSE;
        let failing = states
            .get("a")
            .and_then(|round| round.failing.get("down"))
            .copied()
            .ok_or("not failing")?;
        assert_eq!((failing.since, failing.reason), (since, "unavailable"));
        states.values_mut().for_each(|round| {
            round.failing.clear();
            round.told.retain(|_, entry| entry.place.is_some());
            assert!(round.quiet.values().all(|quiet| quiet.run.is_none()));
            round.quiet.clear();
        });
        before.values_mut().for_each(|round| round.quiet.clear());
        assert_eq!(states, before);
        let title = "Metric alert metric-alerts.rule_failing reason=unavailable rule=down".to_owned();
        assert_eq!(told, vec![(STOP + LONG_PAUSE + LONG_PAUSE, title)]);
    }
    Ok(())
}


#[tokio::test]
async fn a_long_pause_between_rounds_still_tells_a_stop() -> TestResult {
    let points = table(&[("pc01", every(0, STOP)), ("pc02", every(0, STOP))]);
    let live = live_of(&["a"], vec![down()], LONG_PAUSE);
    let told = play_on(&Bench::default(), &live, &mut TenantStates::new(), &points, (0, END)).await?;
    assert_eq!(told, vec![(STOP + LONG_PAUSE, "hosts: all".to_owned())]);
    Ok(())
}


#[tokio::test]
async fn a_point_ahead_of_now_names_nobody() -> TestResult {
    let now = STOP + SILENCE + FORTY_FIVE + FORTY_FIVE + INTERVAL;
    let ahead = now + FIVE_INTERVALS - 1;
    let beats = [every(0, STOP), vec![STOP + SILENCE - TEN, STOP + FIVE_INTERVALS + TEN]].concat();
    let bench = Bench::default();
    feed(&bench, &table(&[("pc01", every(0, STOP)), ("pc02", beats)]), now);
    bench.rows.borrow_mut().push(Row {
        tenant: "a".to_owned(),
        host: "otlp".to_owned(),
        ts: START + ahead,
    });
    let mut states = TenantStates::new();
    pass(&bench, &live_of(&["a"], vec![down()], PAUSE), now, &mut states).await;
    assert!(stored(&bench)?.is_empty());
    assert_eq!(states.get("a").map(|round| round.states.len()), Some(THREE));
    Ok(())
}


#[tokio::test]
async fn a_restart_gives_the_same_alerts_and_reads_none_back() -> TestResult {
    let one = table(&[("pc01", every(0, END)), ("pc02", every(TWENTY, STOP))]);
    let both = table(&[("pc01", every(0, STOP)), ("pc02", every(TWENTY, STOP))]);
    for points in [one, both] {
        let live = live_of(&["a"], vec![down()], PAUSE);
        let bench = Bench::default();
        let first = play_on(&bench, &live, &mut TenantStates::new(), &points, (0, STOP + HOUR)).await?;
        assert_eq!(first.len(), 1);
        let again = play_on(&bench, &live, &mut TenantStates::new(), &points, (STOP + HOUR, END)).await?;
        assert!(again.is_empty());
        let asked = bench.alerts.asked.lock().map_err(|_poisoned| "poisoned")?;
        assert!(!asked.is_empty() && asked.iter().all(|(_, sql)| sql != RECOVER_SQL));
    }
    Ok(())
}


#[tokio::test]
async fn an_active_alert_keeps_its_start() -> TestResult {
    let blip = STOP + LONG_PAUSE - SILENCE - TEN;
    let points = table(&[("pc01", every(0, END)), ("pc02", [every(0, FIVE_INTERVALS), vec![blip]].concat())]);
    let live = live_of(&["a"], vec![down()], LONG_PAUSE);
    let bench = Bench::default();
    play_on(&bench, &live, &mut TenantStates::new(), &points, (0, END)).await?;
    assert_eq!(starts(&bench)?, vec![("pc02".to_owned(), FIVE_INTERVALS + SILENCE)]);
    Ok(())
}


#[tokio::test]
async fn an_empty_list_changes_nothing() -> TestResult {
    let live = live_of(&["a"], vec![down()], PAUSE);
    let bench = Bench::default();
    let mut states = TenantStates::new();
    let empty = Table::new();
    assert!(play_on(&bench, &live, &mut states, &empty, (0, HOUR)).await?.is_empty());
    let fleet = states.get("a").and_then(|round| round.fleets.get("down")).copied().ok_or("no fleet")?;
    assert_eq!(fleet.state, AlertState::Inactive);
    let points = table(&[("pc01", every(0, STOP)), ("pc02", every(0, STOP))]);
    play_on(&bench, &live, &mut states, &points, (HOUR, HOUR + HOUR)).await?;
    let open = AlertState::Firing {
        since: START + STOP + SILENCE,
    };
    let state_of = |all: &TenantStates| all.get("a").and_then(|round| round.fleets.get("down")).map(|found| found.state);
    assert_eq!(state_of(&states), Some(open));
    play_on(&bench, &live, &mut states, &empty, (END, END + HOUR)).await?;
    assert_eq!(state_of(&states), Some(open));
    assert_eq!(stored(&bench)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_alert_of_the_fleet_closes_once_it_is_steady() -> TestResult {
    let points = staggered(TWENTY);
    let live = live_of(&["a"], vec![down()], PAUSE);
    let bench = Bench::default();
    let mut states = TenantStates::new();
    let back = STOP + LONG_PAUSE;
    play_on(&bench, &live, &mut states, &points, (0, back + FIVE_INTERVALS)).await?;
    let state_of = |all: &TenantStates| all.get("a").and_then(|round| round.fleets.get("down")).map(|found| found.state);
    let since = START + STOP + SILENCE;
    assert_eq!(state_of(&states), Some(AlertState::Firing { since }));
    let steady = back + FIVE_INTERVALS;
    play_on(&bench, &live, &mut states, &points, (steady, steady + PAUSE)).await?;
    assert_eq!(state_of(&states), Some(AlertState::Resolved { at: START + steady }));
    play_on(&bench, &live, &mut states, &points, (steady + PAUSE, steady + HOUR)).await?;
    assert_eq!(state_of(&states), Some(AlertState::Closed));
    Ok(())
}


#[tokio::test]
async fn two_tenants_never_share_a_fleet() -> TestResult {
    let live = live_of(&["a", "b"], vec![down()], PAUSE);
    let bench = Bench::default();
    let mut states = TenantStates::new();
    let heard_in_a = table(&[("pc01", every(0, END)), ("pc02", every(TWENTY, END))]);
    for now in (0..END).step_by(PAUSE as usize) {
        feed(&bench, &heard_in_a, now);
        let of_b = every(0, STOP).into_iter().filter(|ts| *ts <= now);
        bench.rows.borrow_mut().extend(of_b.map(|ts| Row {
            tenant: "b".to_owned(),
            host: "pc01".to_owned(),
            ts: START + ts,
        }));
        pass(&bench, &live, now, &mut states).await;
    }
    let names: Vec<String> = stored(&bench)?.values().map(who).collect();
    assert_eq!(names, vec!["pc01".to_owned()]);
    let asked = bench.alerts.asked.lock().map_err(|_poisoned| "poisoned")?;
    let mut inserts = asked.iter().filter(|(_, sql)| sql.contains("INSERT INTO alerts")).peekable();
    assert!(inserts.peek().is_some() && inserts.all(|(tenant, _)| tenant == "b"));
    Ok(())
}


#[tokio::test]
async fn the_201st_machine_is_not_watched_and_an_excepted_one_takes_no_room() -> TestResult {
    let hosts: Vec<String> = (0..MAX_SETS_PER_RULE).map(|index| format!("m{index:03}")).collect();
    let points: Vec<(&str, Vec<u64>)> = hosts.iter().map(|host| (host.as_str(), vec![STOP])).collect();
    let told_of = |extra: &[&str], rule: Rule| {
        let mut all = points.clone();
        all.extend(extra.iter().map(|host| (*host, vec![STOP])));
        let fleet = table(&all);
        async move {
            let bench = Bench::default();
            let live = live_of(&["a"], vec![rule], PAUSE);
            let mut states = TenantStates::new();
            play_on(&bench, &live, &mut states, &fleet, (STOP, STOP + PAUSE)).await?;
            let watched = states.get("a").map_or(0, |round| round.states.len());
            let titles: Vec<String> = stored(&bench)?.values().map(who).collect();
            Ok::<_, Box<dyn Error>>((watched, titles))
        }
    };
    let full = MAX_SETS_PER_RULE;
    assert_eq!(told_of(&[], down()).await?, (full, vec![]));
    assert_eq!(told_of(&["z"], down()).await?, (full, vec!["not_watched=some".to_owned()]));
    assert_eq!(told_of(&["a", "b"], excepting(&["a", "b"])).await?, (full, vec![]));
    let both = told_of(&["a", "b", "z"], excepting(&["a", "b"])).await?;
    assert_eq!(both, (full, vec!["not_watched=some".to_owned()]));
    Ok(())
}


#[test]
fn a_round_counts_the_rule_and_the_machines_it_leaves() -> TestResult {
    let hosts: Vec<String> = (0..MAX_SETS_PER_RULE + THREE).map(|index| format!("m{index:03}")).collect();
    let points: Vec<(&str, Vec<u64>)> = hosts.iter().map(|host| (host.as_str(), vec![STOP])).collect();
    let bench = Bench::default();
    feed(&bench, &table(&points), STOP);
    let counts = evaluate_round(
        &RuleFile { rules: vec![down()] },
        &tenant_scope("a")?,
        START + STOP,
        &MetricsRetention::default(),
        Fetches {
            series: &|query| gaps(&bench.rows.borrow(), query),
            sets: &|query| list(&bench.rows.borrow(), query),
        },
        &mut RoundStates::default(),
    )?
    .counts;
    assert_eq!((counts.evaluated, counts.sets_not_watched), (1, 1));
    Ok(())
}


#[tokio::test]
async fn the_alert_of_the_fleet_takes_no_room_among_the_states() -> TestResult {
    let hosts: Vec<String> = (0..MAX_SETS_PER_RULE).map(|index| format!("m{index:03}")).collect();
    let points: Vec<(&str, Vec<u64>)> = hosts.iter().map(|host| (host.as_str(), vec![0])).collect();
    let rules: Vec<Rule> = (0..FIVE)
        .map(|index| Rule {
            id: format!("r{index}"),
            ..down()
        })
        .collect();
    let live = live_of(&["a"], rules.clone(), PAUSE);
    let bench = Bench::default();
    let mut states = TenantStates::new();
    play_on(&bench, &live, &mut states, &table(&points), (0, LONG_PAUSE)).await?;
    let round = states.get("a").ok_or("no states")?;
    assert_eq!((round.states.len(), round.fleets.len()), (MAX_ROUND_STATES, FIVE));
    for rule in &rules {
        let watched = &round.sets.get(&rule.id).ok_or("no list")?.watched;
        assert_eq!(watched.len(), MAX_SETS_PER_RULE);
        assert!(watched.iter().all(|labels| round.states.contains_key(&series_key(rule, labels))));
    }
    let since = START + SILENCE;
    assert!(round.fleets.values().all(|fleet| fleet.state == AlertState::Firing { since }));
    assert_eq!(stored(&bench)?.len(), FIVE);
    Ok(())
}


fn read_with(near: u64, far: f64) -> FleetRead {
    FleetRead {
        machines: vec![Machine {
            host: "pc01".to_owned(),
            last: START,
            excepted: false,
        }],
        gaps: Some(Gaps { near, far }),
    }
}


#[test]
fn a_gap_of_one_and_a_half_intervals_ends_a_steady_fleet() -> TestResult {
    let steady = |near: u64| signs_of(&read_with(near, NO_GAP), (START, START), HUNDRED).map(|signs| signs.steady);
    assert_eq!((steady(UNDER_ONE_AND_A_HALF), steady(ONE_AND_A_HALF)), (Some(true), Some(false)));
    let loosely = |far: f64| signs_of(&read_with(0, far), (START, START), HUNDRED).map(|signs| signs.loosely_steady);
    assert_eq!((loosely(UNDER_FOUR), loosely(FOUR)), (Some(true), Some(false)));
    let without = FleetRead {
        gaps: None,
        ..read_with(0, NO_GAP)
    };
    let signs = signs_of(&without, (START, START), HUNDRED).ok_or("no signs")?;
    assert!(!signs.steady && !signs.loosely_steady);
    assert_eq!(signs_of(&FleetRead::default(), (START, START), HUNDRED), None);
    Ok(())
}


#[test]
fn the_newest_point_is_never_after_now_and_heard_ends_at_three_intervals() -> TestResult {
    let at = |now: u64| signs_of(&read_with(0, NO_GAP), (now, now), INTERVAL).ok_or("no signs");
    assert_eq!(at(START - TEN)?.newest, START - TEN);
    assert_eq!(at(START + TEN)?.newest, START);
    assert!(heard(&at(START + SILENCE - 1)?) && !heard(&at(START + SILENCE)?));
    Ok(())
}


#[test]
fn answers_run_on_until_a_gap_longer_than_three_intervals_and_the_pause() -> TestResult {
    let longest = SILENCE + PAUSE;
    let run = |last: u64| answers_with(Some((START, START + INTERVAL)), START + INTERVAL + last, INTERVAL, PAUSE);
    assert_eq!(run(longest), (START, START + INTERVAL + longest));
    let restarted = START + INTERVAL + longest + 1;
    assert_eq!(run(longest + 1), (restarted, restarted));
    assert_eq!(answers_with(None, START, INTERVAL, PAUSE), (START, START));
    Ok(())
}


/// The gaps of the double for points at these seconds before `now`.
fn gaps_at(ages: &[u64]) -> Result<(u64, f64), Box<dyn Error>> {
    let bench = Bench::default();
    let points = ages.iter().map(|age| STOP - age).collect();
    feed(&bench, &table(&[("pc01", points)]), STOP);
    let rule = down();
    let asked = gaps_sql(&rule, &["host.id".to_owned()], INTERVAL, &tenant_scope("a")?, START + STOP)?;
    let rows = bench.rows.borrow();
    gaps(&rows, &asked)?.points.first().copied().ok_or_else(|| "no row".into())
}


#[test]
fn a_gap_is_seen_when_it_began_before_the_window_or_lasts_until_now() -> TestResult {
    assert_eq!(gaps_at(&[TEN, INTERVAL + TEN])?.0, START + STOP - INTERVAL - TEN);
    let began_before = [WITHIN, BEFORE]
        .into_iter()
        .chain((0..FIVE as u64).map(|i| i * INTERVAL))
        .collect::<Vec<_>>();
    assert_eq!(gaps_at(&began_before)?.0, BEFORE - WITHIN);
    let until_now = (0..TWENTY).map(|i| INTERVAL + FORTY_FIVE + i * INTERVAL).collect::<Vec<_>>();
    assert_eq!(gaps_at(&until_now)?.0, INTERVAL + FORTY_FIVE);
    let whole = [FOURTEEN_INTERVALS, LONG_PAUSE - TEN]
        .into_iter()
        .chain((0..TEN).map(|i| i * INTERVAL))
        .collect::<Vec<_>>();
    assert_eq!(gaps_at(&whole)?.1, (FOURTEEN_INTERVALS + TEN - LONG_PAUSE) as f64);
    Ok(())
}


#[test]
fn the_text_of_the_list_is_pinned_and_has_no_upper_bound_on_time() -> TestResult {
    let rule = Rule {
        selector: BTreeMap::from([("os".to_owned(), "linux".to_owned())]),
        ..excepting(&["lap", "tab"])
    };
    let asked = last_points_sql(&rule, &["host.id".to_owned()], &tenant_scope("a")?, START)?;
    let expected = "SELECT encodeURLComponent(`labels`[{set_name_0:String}]) AS `set_0`, toUnixTimestamp(max(`@timestamp`)) AS `ts`, 0 AS `value`\nFROM `metric_samples`\nWHERE `tenant` = {tenant:String}\n    AND `metric` = {metric:String}\n    AND `@timestamp` >= toDateTime64({from:UInt64}, 3, 'UTC')\n    AND `labels`[{label_name_0:String}] = {label_value_0:String}\n    AND `labels`[{set_name_0:String}] != ''\nGROUP BY `labels`[{set_name_0:String}]\nORDER BY `labels`[{set_name_0:String}]\nLIMIT 203\n";
    assert_eq!(asked.query.sql, expected);
    assert!(!asked.query.sql.contains("<="));
    assert_eq!((asked.query.table, asked.label_columns), (MetricsTable::Raw, 1));
    let from = (START - SEVEN_DAYS).to_string();
    let wanted = [
        ("tenant", "a"),
        ("metric", "system.uptime"),
        ("from", from.as_str()),
        ("label_name_0", "os"),
        ("label_value_0", "linux"),
        ("set_name_0", "host.id"),
    ];
    assert_eq!(asked.query.params, wanted.map(|(name, value)| (name.to_owned(), value.to_owned())));
    Ok(())
}


#[test]
fn the_text_of_the_gaps_is_pinned() -> TestResult {
    let asked = gaps_sql(&down(), &["host.id".to_owned()], INTERVAL, &tenant_scope("a")?, START)?;
    let expected = "SELECT arrayMax((`at`, `before`) -> if(`at` > {near:UInt64}, `at` - `before`, 0), `seen`, `earlier`) AS `ts`, toFloat64(arrayMax((`at`, `before`) -> if(`at` > {far:UInt64}, `at` - `before`, 0), `seen`, `earlier`)) AS `value`\nFROM (\nSELECT arraySort(arrayPushBack(groupUniqArray(toUInt64(toUnixTimestamp(`@timestamp`))), {to:UInt64})) AS `seen`, arrayPopBack(arrayPushFront(`seen`, toUInt64(0))) AS `earlier`\nFROM `metric_samples`\nWHERE `tenant` = {tenant:String}\n    AND `metric` = {metric:String}\n    AND `@timestamp` >= toDateTime64({from:UInt64}, 3, 'UTC')\n    AND `@timestamp` <= toDateTime64({to:UInt64}, 3, 'UTC')\n    AND `labels`[{set_name_0:String}] != ''\n)\n";
    assert_eq!(asked.sql, expected);
    assert_eq!(asked.table, MetricsTable::Raw);
    let (from, near, far) = (START - FOURTEEN_INTERVALS, START - FIVE_INTERVALS, START - LONG_PAUSE);
    let wanted = [
        ("tenant", "a".to_owned()),
        ("metric", "system.uptime".to_owned()),
        ("from", from.to_string()),
        ("to", START.to_string()),
        ("set_name_0", "host.id".to_owned()),
        ("near", near.to_string()),
        ("far", far.to_string()),
    ];
    assert_eq!(asked.params, wanted.map(|(name, value)| (name.to_owned(), value)));
    Ok(())
}


fn parsed(body: &str) -> Result<RuleFile, RuleError> {
    let text = format!("rules:\n  - id: r\n    metric: m\n    close_after: 129603\n    severity: low\n    runbook: r\n{body}");
    parse_rules(&mut text.as_bytes(), "rules.yaml")
}


#[test]
fn an_absence_for_each_machine_loads_alone_and_at_once_only() -> TestResult {
    let absence = |interval: u64| format!("    condition: {{kind: absence, interval: {interval}}}\n");
    let refused = [
        (
            format!("{}    for_each: [host.id, mountpoint]\n", absence(INTERVAL)),
            "an absence condition only with host.id alone",
        ),
        (
            format!("{}    for: 60\n    for_each: [host.id]\n", absence(INTERVAL)),
            "an absence condition only with a for of 0",
        ),
        (
            format!("{}    for_each: [host.id]\n", absence(MAX_FLEET_INTERVAL_SECONDS + 1)),
            "an absence condition only with an interval of at most 43200 seconds",
        ),
    ];
    for (body, wanted) in &refused {
        let error = parsed(body).err().ok_or_else(|| format!("accepted: {body}"))?.to_string();
        assert_eq!(error, format!("rules.yaml: rule `r`: invalid `for_each: {wanted}`"));
    }
    let longest = parsed(&format!(
        "{}    for_each: [host.id]\n    except: {{host.id: [pc01]}}\n",
        absence(MAX_FLEET_INTERVAL_SECONDS)
    ))?;
    assert_eq!(longest.rules.first().map(needs_recovery), Some(false));
    assert!(recoverable(&longest).is_empty());
    let plain = parsed(&format!("{}    for: 60\n", absence(MAX_FLEET_INTERVAL_SECONDS + 1)))?;
    assert_eq!(recoverable(&plain).len(), 1);
    let level = "    condition: {kind: threshold, direction: above, threshold: 1}\n    for: 60\n    for_each: [host.id, mountpoint]\n";
    assert_eq!(parsed(level)?.rules.len(), 1);
    Ok(())
}


/// `srv` heard and silent in turn, `on` seconds each time then `off`, from `from`, beside a machine that never stops.
fn turns(from: u64, (on, off): (u64, u64), count: u64) -> Vec<u64> {
    let sent = (0..count).flat_map(|turn| {
        let first = from + turn * (on + off);
        every(first, first + on)
    });
    sent.collect()
}


const FOUR_MINUTES: u64 = 240;


const TURNS_IN_THREE_HOURS: u64 = 22;


/// On a store that closes nothing; a close ends the wait of the next stop, see `returned.rs`.
#[tokio::test]
async fn a_machine_that_stops_every_four_minutes_is_told_once_an_hour() -> TestResult {
    let end = THREE as u64 * HOUR;
    let points = table(&[
        ("pc01", every(0, end)),
        ("srv", turns(0, (FOUR_MINUTES, FOUR_MINUTES), TURNS_IN_THREE_HOURS)),
    ]);
    let told = play(&points, down(), end).await?;
    assert_eq!(names(&told), vec!["srv"; THREE]);
    let times: Vec<u64> = told.iter().map(|(at, _)| *at).collect();
    assert!(
        times.windows(TWO).all(|pair| matches!(pair, [one, next] if next - one >= HOUR)),
        "{times:?}"
    );
    Ok(())
}


const TWO: usize = 2;


#[tokio::test]
async fn a_stop_held_by_the_hour_is_told_at_its_end_if_it_lasts() -> TestResult {
    let back = STOP + LONG_PAUSE;
    let again = back + LONG_PAUSE;
    let lasting = table(&[("pc01", every(0, END)), ("srv", [every(0, STOP), every(back, again)].concat())]);
    let bench = Bench::default();
    let live = live_of(&["a"], vec![down()], PAUSE);
    let told = play_on(&bench, &live, &mut TenantStates::new(), &lasting, (0, END)).await?;
    let first = STOP + SILENCE;
    assert_eq!(told, vec![(first, "srv".to_owned()), (first + HOUR, "srv".to_owned())]);
    let wanted = vec![("srv".to_owned(), first), ("srv".to_owned(), again + SILENCE)];
    assert_eq!(starts(&bench)?, wanted);
    let returned = table(&[
        ("pc01", every(0, END)),
        ("srv", [every(0, STOP), every(back, again), every(again + LONG_PAUSE, END)].concat()),
    ]);
    assert_eq!(names(&play(&returned, down(), END).await?), vec!["srv"]);
    Ok(())
}


#[tokio::test]
async fn the_whole_fleet_stopped_twice_in_an_hour_is_told_once_then_at_the_end_of_the_hour() -> TestResult {
    let back = STOP + LONG_PAUSE;
    let again = back + LONG_PAUSE;
    let with = |shift: u64| [every(shift, STOP), every(back + shift, again)].concat();
    let told = play(&table(&[("pc01", with(0)), ("pc02", with(TWENTY))]), down(), END).await?;
    assert_eq!(names(&told), vec!["hosts: all"; TWO]);
    let times: Vec<u64> = told.iter().map(|(at, _)| *at).collect();
    assert!(matches!(times.as_slice(), [one, next] if next - one == HOUR), "{times:?}");
    Ok(())
}


#[tokio::test]
async fn a_machine_down_for_hours_that_returns_and_stops_again_is_told_at_once() -> TestResult {
    let back = STOP + FIVE as u64 * HOUR;
    let again = back + LONG_PAUSE;
    let end = again + HOUR;
    let points = table(&[("pc01", every(0, end)), ("srv", [every(0, STOP), every(back, again)].concat())]);
    let told = play(&points, down(), end).await?;
    let srv = "srv".to_owned();
    assert_eq!(told, vec![(STOP + SILENCE, srv.clone()), (again + SILENCE, srv)]);
    Ok(())
}
