use crate::common::types::TestResult;
use crate::types::Merge;
use alerts::types::RowFuture;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use metric_alerts::error::RuleError;
use metric_alerts::fetch::{parse_sets, FetchError, MAX_FETCH_BYTES, MAX_FETCH_POINTS};
use metric_alerts::model::{Condition, Direction, Rule, RuleFile, Severity};
use metric_alerts::query::{MetricQuery, SetQuery};
use metric_alerts::round::{evaluate_round, Fetches, RoundOutcome, RoundStates, MAX_ROUND_FIRINGS, MAX_ROUND_STATES};
use metric_alerts::rules::{parse_rules, states_of, MAX_LABEL_LEN};
use metric_alerts::service::{run_pass, Live, ServiceSettings};
use metric_alerts::sets::{
    data_sql, list_sql, minutes_of, LISTED_PER_RULE, MAX_EXCEPTED_VALUES, MAX_NOT_WATCHED_PER_RULE, MAX_SETS_PER_HOST, MAX_SETS_PER_RULE,
};
use metric_alerts::state::AlertState;
use metric_alerts::types::{FetchResult, Labels, SetResult, TenantStates};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::Value;
use siem_ingest::error::InsertClass;
use siem_schema::metrics::{MetricsRetention, MetricsTable};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::future::ready;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;


/// 20 seconds past a whole minute.
pub const NOW: u64 = 1_700_000_000;


const NOW_MINUTE: u64 = 1_699_999_980;


const MINUTE: u64 = 60;


const HALF_MINUTE: u64 = 30;


const HOUR: u64 = 3_600;


const SEVEN_DAYS: u64 = 604_800;


const HOLD: u64 = 600;


const OVER_HOLD: u64 = 601;


const LEVEL: f64 = 90.0;


const HOT: f64 = 95.0;


const COLD: f64 = 10.0;


const RISE_PER_MINUTE: f64 = 6_000.0;


const RATE_LEVEL: f64 = 50.0;


const ROUND_SECONDS: u64 = 60;


const TWO: usize = 2;


const THREE: usize = 3;


const FIVE: usize = 5;


const SIX: usize = 6;


const ELEVEN: u64 = 11;


const TWELVE: u64 = 12;


const THIRTEEN: usize = 13;


const FIFTEEN: u64 = 15;


const TWENTY: u64 = 20;


const SILENT: u64 = 180;


const ALL_MACHINES: usize = 201;


const MANY_MOUNTS: usize = 500;


const FULL_HOSTS: usize = 7;


const PLAIN_BESIDE_FOUR: usize = 200;


const FOUR: usize = 4;


const DAY: u64 = 86_400;


/// The start of the UTC day of `NOW`, 22 h 13 min before it.
const TODAY: u64 = 1_699_920_000;


/// Two hours after `NOW`, on the next UTC day.
const TOMORROW: u64 = 1_700_007_200;


const LISTED_ROWS: usize = 207;


const OVER_EXCEPTED: usize = 201;


const HALF_EXCEPTED: usize = 100;


const EIGHT: usize = 8;


const NINE: usize = 9;


const MOST_FIRINGS: usize = 1_035;


const MAX_LABEL_VALUE_BYTES: usize = 256;


const ENCODED_BYTES_PER_BYTE: usize = 3;


const LONGEST_TIMESTAMP: usize = 10;


const LONGEST_FLOAT: usize = 24;


const DOUBLED: usize = 2;


/// The characters `encodeURLComponent` leaves as they are.
const KEPT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');


#[derive(Clone)]
pub struct Row {
    pub tenant: String,
    pub metric: String,
    pub labels: Labels,
    pub ts: u64,
    pub value: f64,
}


/// Rows as ClickHouse would hold them, what fails, and the alerts the store keeps by id.
#[derive(Default)]
pub struct Bench {
    pub rows: RefCell<Vec<Row>>,
    pub asked: RefCell<Vec<SetQuery>>,
    pub failing: Cell<Option<MetricsTable>>,
    refusing: Cell<bool>,
    stored: Mutex<BTreeMap<String, Value>>,
}


pub fn sample(host: &str, mount: &str, ts: u64, value: f64) -> Row {
    Row {
        tenant: "a".to_owned(),
        metric: "disk.used".to_owned(),
        labels: [("host.id", host), ("mountpoint", mount)]
            .iter()
            .filter(|(_, text)| !text.is_empty())
            .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
            .collect(),
        ts,
        value,
    }
}


pub fn param(asked: &SetQuery, name: &str) -> String {
    asked
        .query
        .params
        .iter()
        .find(|(key, _)| key == name)
        .map_or_else(String::new, |(_, value)| value.clone())
}


pub fn seconds(query: &SetQuery, name: &str) -> Result<u64, FetchError> {
    param(query, name).parse().map_err(|_bad| FetchError::Database)
}


fn aggregate(sql: &str) -> Merge {
    if sql.contains("max(`value`)") {
        f64::max
    } else if sql.contains("min(`value`)") {
        f64::min
    } else {
        |_earlier, later| later
    }
}


/// One `LIMIT` line of the query applied to rows already in order.
fn cut(rows: Vec<(Vec<String>, u64, f64)>, line: &str) -> Result<Vec<(Vec<String>, u64, f64)>, FetchError> {
    let mut words = line.split(' ').skip(1);
    let limit: usize = words.next().and_then(|word| word.parse().ok()).ok_or(FetchError::Database)?;
    let by_host = words.next() == Some("BY");
    let mut taken: BTreeMap<String, usize> = BTreeMap::new();
    Ok(rows
        .into_iter()
        .filter(|(labels, _, _)| {
            let group = labels.first().filter(|_| by_host).cloned().unwrap_or_else(String::new);
            let count = taken.entry(group).or_default();
            *count += 1;
            *count <= limit
        })
        .collect())
}


/// The sets the query leaves out: each `!=` clause that names a parameter, as the index of its label and the value.
fn left_out(query: &SetQuery) -> Vec<(usize, String)> {
    let clauses = query.query.sql.lines().filter_map(|line| line.split_once("!= {"));
    clauses
        .filter_map(|(column, value)| {
            let index = column.split_once("{set_name_")?.1.split(':').next()?.parse().ok()?;
            Some((index, param(query, value.split(':').next()?)))
        })
        .collect()
}


/// The metrics the query reads: each one that its clause on `metric` names.
fn metrics_of(query: &SetQuery) -> Vec<String> {
    let clause = query.query.sql.lines().find(|line| line.contains("AND `metric` ")).unwrap_or("");
    let named = clause.split('{').skip(1).filter_map(|text| text.split(':').next());
    named.map(|name| param(query, name)).collect()
}


/// The merge of a value and of a total: the last `if` on the part gives them apart.
fn merges(sql: &str) -> (Merge, Merge) {
    let select = sql.lines().next().unwrap_or("");
    let apart = select.rsplit_once("{share_of:String}, ").and_then(|(_, both)| both.split_once(", "));
    apart.map_or_else(|| (aggregate(sql), aggregate(sql)), |(total, value)| (aggregate(value), aggregate(total)))
}


/// Answers as ClickHouse answers the two queries: grouped, ordered, cut in the order of the `LIMIT` lines, then written and read as text.
pub fn clickhouse(rows: &[Row], query: &SetQuery) -> SetResult {
    let by_part = query.query.sql.contains(" AS `part`");
    let columns = query.label_columns - usize::from(by_part);
    let names: Vec<String> = (0..columns).map(|index| param(query, &format!("set_name_{index}"))).collect();
    let (metrics, total_name) = (metrics_of(query), param(query, "share_of"));
    let (tenant, from, to) = (param(query, "tenant"), seconds(query, "from")?, seconds(query, "to")?);
    let step = if query.query.table == MetricsTable::Hour { HOUR } else { MINUTE };
    let (of_value, of_total) = merges(&query.query.sql);
    let excepted = left_out(query);
    let grouped = rows.iter().fold(BTreeMap::new(), |mut groups: BTreeMap<(Vec<String>, u64), f64>, row| {
        let is_total = by_part && row.metric == total_name;
        let part = by_part.then(|| if is_total { "1" } else { "0" }.to_owned());
        let labels: Vec<String> = names
            .iter()
            .map(|name| row.labels.get(name).cloned().unwrap_or_else(String::new))
            .chain(part)
            .collect();
        let merge = if is_total { of_total } else { of_value };
        let bucket = row.ts - row.ts % step;
        let time = if query.query.table == MetricsTable::Hour { bucket } else { row.ts };
        let kept = excepted.iter().all(|(index, value)| labels.get(*index) != Some(value));
        let asked = row.tenant == tenant && metrics.contains(&row.metric);
        if kept && asked && (from..=to).contains(&time) && labels.iter().all(|label| !label.is_empty()) {
            let stamp = if query.query.table == MetricsTable::Hour { 0 } else { bucket };
            groups
                .entry((labels, stamp))
                .and_modify(|value| *value = merge(*value, row.value))
                .or_insert(row.value);
        }
        groups
    });
    let ordered: Vec<(Vec<String>, u64, f64)> = grouped.into_iter().map(|((labels, ts), value)| (labels, ts, value)).collect();
    let kept = query.query.sql.lines().filter(|line| line.starts_with("LIMIT ")).try_fold(ordered, cut)?;
    let text: String = kept
        .iter()
        .map(|(labels, ts, value)| {
            let shown: String = labels.iter().map(|label| format!("{}\t", utf8_percent_encode(label, KEPT))).collect();
            format!("{shown}{ts}\t{}\n", value.to_string().to_lowercase())
        })
        .collect();
    parse_sets(&text, query.label_columns)
}


/// Every rule of these tests has `for_each`: the read of one series is refused.
fn no_series(_query: &MetricQuery) -> FetchResult {
    Err(FetchError::User)
}


pub fn ask(bench: &Bench, query: &SetQuery) -> SetResult {
    bench.asked.borrow_mut().push(query.clone());
    if bench.failing.get() == Some(query.query.table) {
        Err(FetchError::Failed(InsertClass::Unavailable))
    } else {
        clickhouse(&bench.rows.borrow(), query)
    }
}


fn insert(alerts: &Mutex<BTreeMap<String, Value>>, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    let docs: Vec<Value> = params
        .first()
        .ok_or(PgError::InvalidTenant)
        .and_then(|text| serde_json::from_str(text).map_err(|_bad| PgError::InvalidTenant))?;
    let mut stored = alerts.lock().map_err(|_poisoned| PgError::InvalidTenant)?;
    let before = stored.len();
    docs.into_iter()
        .filter_map(|doc| doc.get("id").and_then(Value::as_str).map(str::to_owned).map(|id| (id, doc)))
        .for_each(|(id, doc)| {
            stored.entry(id).or_insert(doc);
        });
    Ok(vec![vec![(stored.len() - before).to_string()]])
}


pub async fn pass(bench: &Bench, live: &Live, now: u64, states: &mut TenantStates) {
    let (alerts, refusing) = (&bench.stored, bench.refusing.get());
    let exec = |_scope: TenantScope, _sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        let answer = if refusing {
            Err(PgError::StatementTimeout { seconds: 1 })
        } else {
            insert(alerts, &params)
        };
        Box::pin(ready(answer))
    };
    let fetch = Fetches {
        series: &no_series,
        sets: &|query| ask(bench, query),
    };
    run_pass(&exec, fetch, live, now, states).await;
}


/// One pass a minute from minute `first` to minute `last`, with the rows `feed` adds at each.
pub async fn minutes(bench: &Bench, live: &Live, states: &mut TenantStates, (first, last): (u64, u64), feed: &dyn Fn(u64) -> Vec<Row>) {
    for minute in first..=last {
        let now = NOW + minute * MINUTE;
        bench.rows.borrow_mut().extend(feed(now));
        pass(bench, live, now, states).await;
    }
}


pub fn stored(bench: &Bench) -> Result<Vec<Value>, Box<dyn Error>> {
    Ok(bench.stored.lock().map_err(|_poisoned| "poisoned")?.values().cloned().collect())
}


pub fn text_of(doc: &Value, key: &str) -> String {
    doc.get(key).and_then(Value::as_str).map_or_else(String::new, str::to_owned)
}


fn rule(condition: Condition, names: &[&str], hold_for: u64) -> Rule {
    Rule {
        id: "level".to_owned(),
        metric: "disk.used".to_owned(),
        selector: BTreeMap::new(),
        for_each: Some(names.iter().map(|name| (*name).to_owned()).collect()),
        except: BTreeMap::new(),
        share_of: None,
        condition,
        hold_for,
        close_after: MINUTE,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: "https://r.example.org".to_owned(),
    }
}


fn above() -> Condition {
    Condition::Threshold {
        direction: Direction::Above,
        threshold: LEVEL,
        clear: None,
    }
}


fn rate() -> Condition {
    Condition::Rate {
        direction: Direction::Above,
        threshold: RATE_LEVEL,
        clear: None,
    }
}


fn by_mount(hold_for: u64) -> Rule {
    rule(above(), &["host.id", "mountpoint"], hold_for)
}


fn by_host(hold_for: u64) -> Rule {
    rule(above(), &["host.id"], hold_for)
}


pub fn live_of(tenants: &[&str], rules: Vec<Rule>) -> Live {
    Live {
        settings: Arc::new(ServiceSettings {
            fetch_settings: PathBuf::from("/f.yaml"),
            rules_file: PathBuf::from("/r.yaml"),
            pg_settings: PathBuf::from("/p.yaml"),
            tenants: tenants.iter().map(|name| (*name).to_owned()).collect(),
            round_seconds: ROUND_SECONDS,
            max_tenants: FIVE,
            audit_file: PathBuf::from("/a.log"),
            heartbeat_file: None,
        }),
        rules: Arc::new(RuleFile { rules }),
        stop: Arc::new(AtomicBool::new(false)),
    }
}


pub fn names_of(rule: &Rule) -> Result<&[String], Box<dyn Error>> {
    Ok(rule.for_each.as_deref().ok_or("no for_each")?)
}


pub fn round_of(bench: &Bench, rules: Vec<Rule>, now: u64, states: &mut RoundStates) -> Result<RoundOutcome, Box<dyn Error>> {
    let scope = tenant_scope("a")?;
    let settings = MetricsRetention::default();
    Ok(evaluate_round(
        &RuleFile { rules },
        &scope,
        now,
        &settings,
        Fetches {
            series: &no_series,
            sets: &|query| ask(bench, query),
        },
        states,
    )?)
}


fn hosts_of(states: &RoundStates) -> Vec<String> {
    let sets = states.sets.values().flat_map(|last| &last.watched);
    sets.map(|labels| labels.get("host.id").cloned().unwrap_or_else(String::new)).collect()
}


#[tokio::test]
async fn one_machine_over_the_level_gives_one_alert_that_names_it() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_mount(HOLD)]);
    let mut states = TenantStates::new();
    let feed = |now: u64| vec![sample("pc01", "data", now, HOT), sample("srv", "data", now, COLD)];
    minutes(&bench, &live, &mut states, (0, TWENTY), &feed).await;
    let alerts = stored(&bench)?;
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let alert = alerts.first().ok_or("no alert")?;
    assert_eq!(text_of(alert, "rule_title"), "Metric alert level host.id=pc01 mountpoint=data");
    assert_eq!(text_of(alert, "host_name"), "pc01");
    assert_eq!(text_of(alert, "rule_id"), "metric.level");
    let summary = alert.get("summary").ok_or("no summary")?.to_string();
    assert!(summary.contains("mountpoint") && summary.contains("data"), "{summary}");
    Ok(())
}


#[tokio::test]
async fn eleven_minutes_over_the_level_fire_and_ten_do_not() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_host(HOLD)]);
    let mut states = TenantStates::new();
    let feed = |now: u64| vec![sample("pc01", "", now, HOT)];
    minutes(&bench, &live, &mut states, (0, ELEVEN - TWO as u64), &feed).await;
    assert!(stored(&bench)?.is_empty());
    minutes(&bench, &live, &mut states, (ELEVEN - 1, ELEVEN - 1), &feed).await;
    assert_eq!(stored(&bench)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn one_hot_sample_then_silence_never_fires() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_host(HOLD)]);
    let mut states = TenantStates::new();
    bench.rows.borrow_mut().push(sample("pc01", "", NOW, HOT));
    minutes(&bench, &live, &mut states, (0, FIFTEEN), &|_now| Vec::new()).await;
    assert!(stored(&bench)?.is_empty());
    let round = states.get("a").ok_or("no states")?;
    assert_eq!(round.states.values().collect::<Vec<_>>(), vec![&AlertState::Inactive]);
    Ok(())
}


#[tokio::test]
async fn three_pending_machines_that_stop_raise_nothing_then_or_when_they_return() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_host(HOLD)]);
    let mut states = TenantStates::new();
    let hot = |now: u64| ["a1", "b2", "c3"].iter().map(|host| sample(host, "", now, HOT)).collect::<Vec<Row>>();
    minutes(&bench, &live, &mut states, (0, FIVE as u64), &hot).await;
    let pending = states.get("a").ok_or("no states")?.states.values().copied().collect::<Vec<_>>();
    assert_eq!(pending, vec![AlertState::Pending { since: NOW_MINUTE }; THREE]);
    minutes(&bench, &live, &mut states, (SIX as u64, SIX as u64 + TWELVE), &|_now| Vec::new()).await;
    let next = SIX as u64 + TWELVE + 1;
    minutes(&bench, &live, &mut states, (next, next), &hot).await;
    assert!(stored(&bench)?.is_empty());
    let again = states.get("a").ok_or("no states")?.states.values().copied().collect::<Vec<_>>();
    let restarted = AlertState::Pending {
        since: NOW_MINUTE + next * MINUTE,
    };
    assert_eq!(again, vec![restarted; THREE]);
    Ok(())
}


#[tokio::test]
async fn a_firing_machine_that_goes_silent_keeps_its_alert_and_its_start() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_host(HOLD)]);
    let mut states = TenantStates::new();
    let hot = |now: u64| vec![sample("pc01", "", now, HOT)];
    minutes(&bench, &live, &mut states, (0, TWELVE), &hot).await;
    minutes(&bench, &live, &mut states, (TWELVE + 1, TWELVE + TWENTY), &|_now| Vec::new()).await;
    let round = states.get("a").ok_or("no states")?;
    assert_eq!(round.states.values().collect::<Vec<_>>(), vec![&AlertState::Firing { since: NOW_MINUTE }]);
    minutes(&bench, &live, &mut states, (TWELVE + TWENTY + 1, TWELVE + TWENTY + TWELVE), &hot).await;
    assert_eq!(stored(&bench)?.len(), 1);
    Ok(())
}


#[test]
fn a_set_is_silent_past_180_seconds_and_no_sooner() -> TestResult {
    let state_at = |now: u64| -> Result<Vec<AlertState>, Box<dyn Error>> {
        let bench = Bench::default();
        bench.rows.borrow_mut().push(sample("pc01", "", NOW_MINUTE, HOT));
        let mut states = RoundStates::default();
        round_of(&bench, vec![by_host(HOLD)], now, &mut states)?;
        Ok(states.states.values().copied().collect())
    };
    assert_eq!(state_at(NOW_MINUTE + SILENT)?, vec![AlertState::Pending { since: NOW_MINUTE }]);
    assert_eq!(state_at(NOW_MINUTE + SILENT + 1)?, vec![AlertState::Inactive]);
    Ok(())
}


#[tokio::test]
async fn a_silent_set_keeps_a_resolved_alert_resolved() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_host(0)]);
    let mut states = TenantStates::new();
    minutes(&bench, &live, &mut states, (0, 0), &|now| vec![sample("pc01", "", now, HOT)]).await;
    minutes(&bench, &live, &mut states, (1, 1), &|now| vec![sample("pc01", "", now, COLD)]).await;
    minutes(&bench, &live, &mut states, (FIFTEEN, FIFTEEN), &|_now| Vec::new()).await;
    let round = states.get("a").ok_or("no states")?;
    let resolved = AlertState::Resolved { at: NOW + MINUTE };
    assert_eq!(round.states.values().collect::<Vec<_>>(), vec![&resolved]);
    Ok(())
}


#[test]
fn no_machine_seen_asks_for_no_data_and_raises_nothing() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().push(sample("", "", NOW, HOT));
    let mut states = RoundStates::default();
    let outcome = round_of(&bench, vec![by_host(0)], NOW, &mut states)?;
    assert!(outcome.firings.is_empty() && states.states.is_empty());
    assert_eq!(outcome.counts.evaluated, 1);
    assert_eq!(bench.asked.borrow().len(), 1);
    Ok(())
}


#[test]
fn a_machine_is_watched_for_seven_days_after_it_was_last_seen() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().extend([
        sample("inside", "", NOW - SEVEN_DAYS + HOUR, COLD),
        sample("outside", "", NOW - SEVEN_DAYS - HOUR, COLD),
    ]);
    let mut states = RoundStates::default();
    round_of(&bench, vec![by_host(HOLD)], NOW, &mut states)?;
    assert_eq!(hosts_of(&states), vec!["inside"]);
    Ok(())
}


#[test]
fn a_rule_watches_200_sets_and_the_same_ones_each_round() -> TestResult {
    let bench = Bench::default();
    let hosts: Vec<String> = (0..ALL_MACHINES).map(|index| format!("m{index:03}")).collect();
    bench.rows.borrow_mut().extend(hosts.iter().rev().map(|host| sample(host, "", NOW, HOT)));
    let mut states = RoundStates::default();
    let outcome = round_of(&bench, vec![by_host(0)], NOW, &mut states)?;
    assert_eq!(hosts_of(&states), hosts.iter().take(MAX_SETS_PER_RULE).cloned().collect::<Vec<_>>());
    assert_eq!(outcome.firings.len(), MAX_SETS_PER_RULE + 1);
    let kept = states.sets.clone();
    round_of(&bench, vec![by_host(0)], NOW + MINUTE, &mut states)?;
    assert_eq!(states.sets, kept);
    Ok(())
}


fn machines(count: usize, value: f64) -> impl Fn(u64) -> Vec<Row> {
    move |now| (0..count).map(|index| sample(&format!("m{index:03}"), "", now, value)).collect()
}


/// The rows of `hosts` machines with `mounts` mounts each, then of one more with `last`.
fn crowd(hosts: usize, mounts: usize, last: usize) -> Vec<Row> {
    let full = (0..hosts).flat_map(|host| (0..mounts).map(move |mount| (host, mount)));
    full.chain((0..last).map(|mount| (hosts, mount)))
        .map(|(host, mount)| sample(&format!("h{host}"), &format!("m{mount:03}"), NOW, COLD))
        .collect()
}


/// The host and the start of each firing of a passed bound.
fn told(outcome: &RoundOutcome) -> Vec<(Option<&str>, u64)> {
    let firings = outcome
        .firings
        .iter()
        .filter(|firing| firing.labels.get("not_watched").is_some_and(|value| value == "some"));
    firings
        .map(|firing| (firing.labels.get("host.id").map(String::as_str), firing.since))
        .collect()
}


#[tokio::test]
async fn the_201st_machine_is_told_once_a_day() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_host(0)]);
    let mut states = TenantStates::new();
    minutes(&bench, &live, &mut states, (0, 0), &machines(MAX_SETS_PER_RULE, COLD)).await;
    assert!(stored(&bench)?.is_empty());
    minutes(&bench, &live, &mut states, (1, 1), &machines(ALL_MACHINES, COLD)).await;
    let first = stored(&bench)?;
    assert_eq!(first.len(), 1, "{first:?}");
    let alert = first.first().ok_or("no alert")?;
    assert_eq!(text_of(alert, "rule_title"), "Metric alert level not_watched=some");
    assert_eq!(text_of(alert, "event_time"), format!("{TODAY}000000"));
    assert_eq!(text_of(alert, "severity"), "high");
    assert_eq!(alert.get("host_name").and_then(Value::as_str), None);
    minutes(&bench, &live, &mut states, (TWO as u64, FOUR as u64), &machines(ALL_MACHINES + 1, COLD)).await;
    pass(&bench, &live, NOW + FIVE as u64 * MINUTE, &mut TenantStates::new()).await;
    let ids = |docs: &[Value]| docs.iter().map(|doc| text_of(doc, "id")).collect::<Vec<_>>();
    assert_eq!(ids(&stored(&bench)?), ids(&first));
    pass(&bench, &live, TOMORROW, &mut states).await;
    pass(&bench, &live, TOMORROW + MINUTE, &mut states).await;
    let days: BTreeSet<String> = stored(&bench)?.iter().map(|doc| text_of(doc, "event_time")).collect();
    assert_eq!(days, BTreeSet::from([format!("{TODAY}000000"), format!("{}000000", TODAY + DAY)]));
    assert_eq!(stored(&bench)?.len(), TWO);
    Ok(())
}


#[test]
fn each_passed_bound_is_told_and_a_reached_one_is_not() -> TestResult {
    let told_of = |rows: Vec<Row>| -> Result<(usize, usize, String), Box<dyn Error>> {
        let bench = Bench::default();
        bench.rows.borrow_mut().extend(rows);
        let mut states = RoundStates::default();
        let outcome = round_of(&bench, vec![by_mount(HOLD)], NOW, &mut states)?;
        let hosts: Vec<&str> = told(&outcome).into_iter().map(|(host, _)| host.unwrap_or("rule")).collect();
        Ok((states.states.len(), outcome.counts.sets_not_watched, hosts.join(" ")))
    };
    let (none, one, rule) = (String::new(), "h0".to_owned(), "rule".to_owned());
    let (six, both) = ("h0 h1 h2 h3 h4 h5".to_owned(), "h0 h1 h2 h3 h4 h5 rule".to_owned());
    let over = MAX_SETS_PER_HOST + 1;
    assert_eq!(told_of(crowd(SIX, MAX_SETS_PER_HOST, EIGHT))?, (MAX_SETS_PER_RULE, 0, none));
    assert_eq!(told_of(crowd(SIX, MAX_SETS_PER_HOST, NINE))?, (MAX_SETS_PER_RULE, 1, rule));
    assert_eq!(told_of(crowd(1, over, EIGHT))?, (MAX_SETS_PER_HOST + EIGHT, 1, one));
    assert_eq!(told_of(crowd(SIX, over, EIGHT))?, (MAX_SETS_PER_RULE, SIX, six.clone()));
    let before = (0..EIGHT).map(|mount| sample("a", &format!("m{mount}"), NOW, COLD));
    assert_eq!(told_of(before.chain(crowd(SIX, over, 0)).collect())?, (MAX_SETS_PER_RULE, SIX, six));
    assert_eq!(told_of(crowd(SIX, over, NINE))?, (MAX_SETS_PER_RULE, SIX + 1, both.clone()));
    assert_eq!(told_of(crowd(SIX, MANY_MOUNTS, MANY_MOUNTS))?, (MAX_SETS_PER_RULE, SIX + 1, both.clone()));
    assert_eq!(both.split(' ').count(), MAX_NOT_WATCHED_PER_RULE);
    assert_eq!(LISTED_PER_RULE, LISTED_ROWS);
    Ok(())
}


#[test]
fn a_round_at_every_bound_has_the_most_firings() -> TestResult {
    let bench = Bench::default();
    let rows = crowd(SIX, MAX_SETS_PER_HOST + 1, NINE);
    bench.rows.borrow_mut().extend(rows.into_iter().map(|row| Row { value: HOT, ..row }));
    let rules = (0..FIVE)
        .map(|index| Rule {
            id: format!("r{index}"),
            ..by_mount(0)
        })
        .collect();
    let outcome = round_of(&bench, rules, NOW, &mut RoundStates::default())?;
    assert_eq!(outcome.firings.len(), MOST_FIRINGS);
    assert_eq!(outcome.counts.skipped_by_cap, 0);
    const { assert!(MOST_FIRINGS + FIVE <= MAX_ROUND_FIRINGS) };
    Ok(())
}


#[test]
fn a_failed_query_keeps_the_alerts_of_the_passed_bounds() -> TestResult {
    for failing in [MetricsTable::Hour, MetricsTable::Raw] {
        let bench = Bench::default();
        bench.rows.borrow_mut().extend(crowd(1, MAX_SETS_PER_HOST + 1, 0));
        let mut states = RoundStates::default();
        let first = round_of(&bench, vec![by_mount(HOLD)], NOW, &mut states)?;
        assert_eq!(told(&first), vec![(Some("h0"), TODAY)]);
        let before = states.sets.clone();
        bench.failing.set(Some(failing));
        for round in 1..=TWO as u64 {
            let later = round_of(&bench, vec![by_mount(HOLD)], NOW + round * MINUTE, &mut states)?;
            assert_eq!(later.firings, first.firings);
            assert_eq!(later.counts.sets_not_watched, 0);
        }
        assert_eq!(states.sets, before);
        bench.failing.set(None);
        bench.rows.borrow_mut().truncate(MAX_SETS_PER_HOST);
        let healed = round_of(&bench, vec![by_mount(HOLD)], NOW + THREE as u64 * MINUTE, &mut states)?;
        assert!(healed.firings.is_empty());
    }
    Ok(())
}


pub static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Default)]
pub struct Capture(pub Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn the_count_goes_to_one_warning_that_names_no_machine() -> TestResult {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    let second = Rule {
        id: "second".to_owned(),
        ..by_mount(HOLD)
    };
    let bench = Bench::default();
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        bench.rows.borrow_mut().extend(crowd(SIX, MAX_SETS_PER_HOST, EIGHT));
        round_of(&bench, vec![by_mount(HOLD)], NOW, &mut RoundStates::default())?;
        bench.rows.borrow_mut().extend(crowd(SIX, MAX_SETS_PER_HOST + 1, NINE));
        round_of(&bench, vec![by_mount(HOLD), second], NOW, &mut RoundStates::default())?;
        Ok(())
    })?;
    let logged = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    let lines: Vec<&str> = logged.lines().filter(|line| line.contains("not watched")).collect();
    assert_eq!(lines.len(), 1, "{logged}");
    assert!(lines.iter().all(|line| line.contains("WARN") && line.contains("at_least=14")), "{logged}");
    assert!(!logged.contains("h0") && !logged.contains("m000"), "{logged}");
    Ok(())
}


#[test]
fn one_set_past_the_bounds_is_warned() -> TestResult {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    let bench = Bench::default();
    bench.rows.borrow_mut().extend(crowd(SIX, MAX_SETS_PER_HOST, NINE));
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        round_of(&bench, vec![by_mount(HOLD)], NOW, &mut RoundStates::default())?;
        Ok(())
    })?;
    let logged = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    let lines: Vec<&str> = logged.lines().filter(|line| line.contains("not watched")).collect();
    assert_eq!(lines.len(), 1, "{logged}");
    assert!(
        lines.iter().all(|line| line.split_whitespace().any(|word| word == "at_least=1")),
        "{logged}"
    );
    Ok(())
}


fn excepting(rule: Rule, except: &[(&str, &[&str])]) -> Rule {
    let listed = except
        .iter()
        .map(|(name, values)| ((*name).to_owned(), values.iter().map(|value| (*value).to_owned()).collect()));
    Rule {
        except: listed.collect(),
        ..rule
    }
}


#[tokio::test]
async fn a_machine_or_a_mount_is_left_out_and_comes_back_live() -> TestResult {
    let bench = Bench::default();
    let mut states = TenantStates::new();
    let feed = |now: u64| {
        let sets = [
            ("laptop1", "/"),
            ("pc01", "/"),
            ("pc01", "/mnt/usb"),
            ("srv", "/mnt/usb"),
            ("srv", "/data"),
        ];
        sets.iter().map(|(host, mount)| sample(host, mount, now, HOT)).collect::<Vec<Row>>()
    };
    let except: &[(&str, &[&str])] = &[("host.id", &["gone", "laptop1"]), ("mountpoint", &["/mnt/usb"])];
    let titles = || -> Result<BTreeSet<String>, Box<dyn Error>> { Ok(stored(&bench)?.iter().map(|doc| text_of(doc, "rule_title")).collect()) };
    let title = |(host, mount): &(&str, &str)| format!("Metric alert level host.id={host} mountpoint={mount}");
    minutes(&bench, &live_of(&["a"], vec![excepting(by_mount(0), except)]), &mut states, (0, 1), &feed).await;
    assert_eq!(titles()?, [("pc01", "/"), ("srv", "/data")].iter().map(title).collect());
    let shorter = live_of(&["a"], vec![excepting(by_mount(0), &[("host.id", &["laptop1"]), ("mountpoint", &[])])]);
    minutes(&bench, &shorter, &mut states, (TWO as u64, TWO as u64), &feed).await;
    let back = [("pc01", "/"), ("srv", "/data"), ("pc01", "/mnt/usb"), ("srv", "/mnt/usb")];
    assert_eq!(titles()?, back.iter().map(title).collect());
    minutes(
        &bench,
        &live_of(&["a"], vec![by_mount(0)]),
        &mut states,
        (THREE as u64, THREE as u64),
        &feed,
    )
    .await;
    assert_eq!(stored(&bench)?.len(), FIVE);
    Ok(())
}


#[test]
fn an_excepted_set_takes_no_room_under_the_bounds() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().extend(machines(ALL_MACHINES, HOT)(NOW));
    let rule = excepting(by_host(0), &[("host.id", &["m000"])]);
    let mut states = RoundStates::default();
    let outcome = round_of(&bench, vec![rule], NOW, &mut states)?;
    assert_eq!((outcome.firings.len(), told(&outcome)), (MAX_SETS_PER_RULE, Vec::new()));
    assert_eq!(hosts_of(&states).last().map(String::as_str), Some("m200"));
    let crowded = Bench::default();
    crowded
        .rows
        .borrow_mut()
        .extend(crowd(1, MAX_SETS_PER_HOST + 1, 0).into_iter().map(|row| Row { value: HOT, ..row }));
    let mounts = excepting(by_mount(0), &[("mountpoint", &["m000"])]);
    let kept = round_of(&crowded, vec![mounts], NOW, &mut RoundStates::default())?;
    assert_eq!((kept.firings.len(), told(&kept)), (MAX_SETS_PER_HOST, Vec::new()));
    Ok(())
}


#[test]
fn an_except_is_one_clause_and_one_parameter_for_each_value_in_both_queries() -> TestResult {
    let hostile = "x' OR 1=1 --";
    let spaced = " pc 02 ";
    let rule = excepting(
        by_mount(HOLD),
        &[("mountpoint", &["/mnt/usb"]), ("host.id", &["laptop1", hostile, spaced])],
    );
    let (scope, settings) = (tenant_scope("a")?, MetricsRetention::default());
    let names = names_of(&rule)?;
    let clauses = "    AND `labels`[{set_name_1:String}] != ''\n    AND `labels`[{set_name_0:String}] != {except_value_0:String}\n    AND `labels`[{set_name_0:String}] != {except_value_1:String}\n    AND `labels`[{set_name_0:String}] != {except_value_2:String}\n    AND `labels`[{set_name_1:String}] != {except_value_3:String}\nGROUP BY ";
    for query in [
        list_sql(&rule, names, &scope, NOW, &settings)?,
        data_sql(&rule, names, &scope, NOW, &settings)?,
    ] {
        assert!(query.query.sql.contains(clauses), "{}", query.query.sql);
        assert!(!query.query.sql.contains("OR 1=1"));
        let values: Vec<String> = (0..FOUR).map(|index| param(&query, &format!("except_value_{index}"))).collect();
        assert_eq!(values, vec!["laptop1", hostile, spaced, "/mnt/usb"]);
    }
    Ok(())
}


#[tokio::test]
async fn a_machine_with_500_mounts_takes_nothing_from_the_next_one() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_mount(HOLD)]);
    let mut states = TenantStates::new();
    let feed = |now: u64| {
        let noisy = (0..MANY_MOUNTS).map(|index| sample("a-nas", &format!("m{index:03}"), now, COLD));
        noisy
            .chain(["data", "home"].iter().map(|mount| sample("srv", mount, now, HOT)))
            .collect::<Vec<Row>>()
    };
    minutes(&bench, &live, &mut states, (0, TWELVE), &feed).await;
    let titles: BTreeSet<String> = stored(&bench)?.iter().map(|doc| text_of(doc, "rule_title")).collect();
    let wanted = [
        "host.id=srv mountpoint=data",
        "host.id=srv mountpoint=home",
        "host.id=a-nas not_watched=some",
    ];
    assert_eq!(titles, wanted.iter().map(|labels| format!("Metric alert level {labels}")).collect());
    let hosts_told: BTreeSet<String> = stored(&bench)?.iter().map(|doc| text_of(doc, "host_name")).collect();
    assert_eq!(hosts_told, BTreeSet::from(["a-nas".to_owned(), "srv".to_owned()]));
    let hosts = hosts_of(states.get("a").ok_or("no states")?);
    assert_eq!(hosts.iter().filter(|host| *host == "a-nas").count(), MAX_SETS_PER_HOST);
    Ok(())
}


#[test]
fn the_last_set_at_both_bounds_has_every_minute_of_a_rate() -> TestResult {
    let bench = Bench::default();
    let mut rule = rule(rate(), &["host.id", "mountpoint"], HOLD);
    (0..FULL_HOSTS).for_each(|host| {
        (0..MAX_SETS_PER_HOST).for_each(|mount| {
            let rows = (0..=FIFTEEN).map(|back| {
                let minute = FIFTEEN - back;
                sample(
                    &format!("h{host}"),
                    &format!("m{mount:02}"),
                    NOW - back * MINUTE,
                    RISE_PER_MINUTE * minute as f64,
                )
            });
            bench.rows.borrow_mut().extend(rows);
        });
    });
    let scope = tenant_scope("a")?;
    let settings = MetricsRetention::default();
    let data = ask(&bench, &data_sql(&rule, names_of(&rule)?, &scope, NOW, &settings)?)?;
    assert_eq!(data.len(), MAX_SETS_PER_RULE);
    assert!(data.values().all(|series| series.points.len() == THIRTEEN));
    let outcome = round_of(&bench, vec![rule.clone()], NOW, &mut RoundStates::default())?;
    assert_eq!(outcome.firings.len(), MAX_SETS_PER_RULE + 1);
    assert_eq!(minutes_of(&rule), THIRTEEN as u64);
    rule.hold_for = MINUTE + 1;
    assert_eq!(minutes_of(&rule), FIVE as u64);
    Ok(())
}


#[test]
fn the_first_minute_of_the_data_is_whole() -> TestResult {
    let bench = Bench::default();
    let rule = by_host(MINUTE);
    let first = NOW_MINUTE - TWO as u64 * MINUTE;
    bench
        .rows
        .borrow_mut()
        .extend([sample("pc01", "", first, HOT), sample("pc01", "", first + HALF_MINUTE, COLD)]);
    let data = ask(
        &bench,
        &data_sql(&rule, names_of(&rule)?, &tenant_scope("a")?, NOW, &MetricsRetention::default())?,
    )?;
    let points: Vec<Vec<(u64, f64)>> = data.values().map(|series| series.points.clone()).collect();
    assert_eq!(points, vec![vec![(first, HOT)]]);
    Ok(())
}


#[test]
fn a_reply_at_the_bounds_fits_the_fetch_even_doubled() -> TestResult {
    let rows = MAX_SETS_PER_RULE * minutes_of(&rule(rate(), &["host.id", "mountpoint"], HOLD)) as usize;
    let row = TWO * (MAX_LABEL_VALUE_BYTES * ENCODED_BYTES_PER_BYTE + 1) + LONGEST_TIMESTAMP + 1 + LONGEST_FLOAT + 1;
    assert_eq!(rows, MAX_SETS_PER_RULE * THIRTEEN);
    assert!(rows * DOUBLED <= MAX_FETCH_POINTS);
    assert!((rows * row * DOUBLED) as u64 <= MAX_FETCH_BYTES, "{}", rows * row * DOUBLED);
    Ok(())
}


#[tokio::test]
async fn a_failed_list_or_data_query_keeps_the_states_and_the_alerts_and_counts_once() -> TestResult {
    for failing in [MetricsTable::Hour, MetricsTable::Raw] {
        let bench = Bench::default();
        let mut states = RoundStates::default();
        bench
            .rows
            .borrow_mut()
            .extend([sample("pc01", "", NOW, HOT), sample("pc02", "", NOW, HOT), sample("pc03", "", NOW, COLD)]);
        let first = round_of(&bench, vec![by_host(0)], NOW, &mut states)?;
        assert_eq!(first.firings.len(), TWO);
        let before = (states.states.clone(), states.sets.clone());
        bench.failing.set(Some(failing));
        bench.rows.borrow_mut().push(sample("pc04", "", NOW, HOT));
        for round in 1..=TWO as u64 {
            let later = round_of(&bench, vec![by_host(0)], NOW + round * MINUTE, &mut states)?;
            assert_eq!(later.firings, first.firings);
            assert_eq!(later.counts.fetch_failures, BTreeMap::from([("unavailable", 1)]));
            assert_eq!(later.counts.evaluated, 0);
            assert_eq!((&states.states, &states.sets), (&before.0, &before.1));
        }
        bench.failing.set(None);
        let at = NOW + THREE as u64 * MINUTE;
        bench.rows.borrow_mut().push(sample("pc04", "", at, HOT));
        let healed = round_of(&bench, vec![by_host(0)], at, &mut states)?;
        assert_eq!(healed.firings.len(), THREE);
    }
    Ok(())
}


#[tokio::test]
async fn a_stop_between_the_list_and_the_data_sends_no_second_query() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().push(sample("pc01", "", NOW, HOT));
    let live = live_of(&["a"], vec![by_host(0)]);
    let alerts = &bench.stored;
    let exec = |_scope: TenantScope, _sql: &'static str, params: Vec<String>| -> RowFuture<'_> { Box::pin(ready(insert(alerts, &params))) };
    let stopping = |query: &SetQuery| {
        let answer = ask(&bench, query);
        live.stop.store(true, Ordering::SeqCst);
        answer
    };
    let report = run_pass(
        &exec,
        Fetches {
            series: &no_series,
            sets: &stopping,
        },
        &live,
        NOW,
        &mut TenantStates::new(),
    )
    .await;
    assert_eq!(report.failed, 1);
    let tables: Vec<MetricsTable> = bench.asked.borrow().iter().map(|query| query.query.table).collect();
    assert_eq!(tables, vec![MetricsTable::Hour]);
    assert!(stored(&bench)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn two_tenants_with_the_same_machine_names_never_mix() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a", "b"], vec![by_host(0)]);
    let foreign = |host: &str, value: f64| Row {
        tenant: "b".to_owned(),
        ..sample(host, "", NOW, value)
    };
    bench
        .rows
        .borrow_mut()
        .extend([sample("pc01", "", NOW, COLD), foreign("pc01", HOT), foreign("only-b", COLD)]);
    let mut states = TenantStates::new();
    pass(&bench, &live, NOW, &mut states).await;
    let alerts = stored(&bench)?;
    let tenants: Vec<String> = bench.asked.borrow().iter().map(|query| param(query, "tenant")).collect();
    assert_eq!(tenants, vec!["a", "a", "b", "b"]);
    assert_eq!(alerts.len(), 1);
    assert_eq!(hosts_of(states.get("a").ok_or("no states")?), vec!["pc01"]);
    assert_eq!(hosts_of(states.get("b").ok_or("no states")?), vec!["only-b", "pc01"]);
    Ok(())
}


#[test]
fn data_of_a_set_outside_the_list_is_ignored() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().push(sample("pc01", "", NOW, COLD));
    let scripted = |query: &SetQuery| {
        if query.query.table == MetricsTable::Raw {
            bench.rows.borrow_mut().push(sample("late", "", NOW, HOT));
        }
        ask(&bench, query)
    };
    let mut states = RoundStates::default();
    let rules = RuleFile { rules: vec![by_host(0)] };
    let outcome = evaluate_round(
        &rules,
        &tenant_scope("a")?,
        NOW,
        &MetricsRetention::default(),
        Fetches {
            series: &no_series,
            sets: &scripted,
        },
        &mut states,
    )?;
    assert!(outcome.firings.is_empty());
    assert_eq!(hosts_of(&states), vec!["pc01"]);
    Ok(())
}


#[test]
fn a_set_carries_the_selector_and_its_labels_and_both_queries_filter_on_it() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().push(sample("pc01", "data", NOW, HOT));
    let mut selected = by_mount(0);
    selected.selector = BTreeMap::from([("fstype".to_owned(), "ext4".to_owned())]);
    let outcome = round_of(&bench, vec![selected], NOW, &mut RoundStates::default())?;
    let labels = &outcome.firings.first().ok_or("no firing")?.labels;
    let pairs: Vec<(&str, &str)> = labels.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    assert_eq!(pairs, vec![("fstype", "ext4"), ("host.id", "pc01"), ("mountpoint", "data")]);
    let asked = bench.asked.borrow();
    assert_eq!(asked.len(), TWO);
    assert!(
        asked
            .iter()
            .all(|query| param(query, "label_value_0") == "ext4"
                && query.query.sql.contains("`labels`[{label_name_0:String}] = {label_value_0:String}"))
    );
    Ok(())
}


#[test]
fn a_rule_that_left_the_file_or_its_for_each_leaves_its_sets() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().push(sample("pc01", "data", NOW, COLD));
    let second = Rule {
        id: "second".to_owned(),
        ..by_mount(0)
    };
    let mut states = RoundStates::default();
    round_of(&bench, vec![by_host(0), second], NOW, &mut states)?;
    assert_eq!(states.sets.keys().collect::<Vec<_>>(), vec!["level", "second"]);
    assert_eq!(states.states.len(), TWO);
    round_of(&bench, vec![by_host(0)], NOW + MINUTE, &mut states)?;
    assert_eq!(states.sets.keys().collect::<Vec<_>>(), vec!["level"]);
    assert_eq!(states.states.len(), 1);
    Ok(())
}


#[test]
fn non_finite_buckets_of_a_set_are_counted_and_start_nothing() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().extend([
        sample("pc01", "", NOW, f64::NAN),
        sample("pc01", "", NOW - MINUTE, f64::INFINITY),
        sample("pc02", "", NOW, HOT),
    ]);
    let mut states = RoundStates::default();
    let outcome = round_of(&bench, vec![by_host(0)], NOW, &mut states)?;
    assert_eq!((outcome.counts.non_finite_buckets, outcome.counts.non_finite_rules), (TWO, 1));
    assert_eq!(outcome.firings.len(), 1);
    bench.rows.borrow_mut().retain(|row| row.value.is_finite());
    let clean = round_of(&bench, vec![by_host(0)], NOW, &mut states)?;
    assert_eq!((clean.counts.non_finite_buckets, clean.counts.non_finite_rules), (0, 0));
    Ok(())
}


#[test]
fn states_past_the_round_cap_are_counted_and_not_kept() -> TestResult {
    let bench = Bench::default();
    let hosts = (0..MAX_SETS_PER_RULE).map(|index| sample(&format!("m{index}"), "", NOW, HOT));
    bench.rows.borrow_mut().extend(hosts);
    let rules = (0..SIX)
        .map(|index| Rule {
            id: format!("r{index}"),
            ..by_host(0)
        })
        .collect();
    let mut states = RoundStates::default();
    let outcome = round_of(&bench, rules, NOW, &mut states)?;
    assert_eq!(states.states.len(), MAX_ROUND_STATES);
    assert_eq!(outcome.counts.skipped_by_cap, MAX_SETS_PER_RULE);
    assert_eq!(outcome.firings.len(), MAX_ROUND_STATES + MAX_SETS_PER_RULE);
    Ok(())
}


#[test]
fn the_text_of_the_list_query_is_pinned() -> TestResult {
    let rule = by_mount(HOLD);
    let query = list_sql(&rule, names_of(&rule)?, &tenant_scope("a")?, NOW, &MetricsRetention::default())?;
    let expected = "SELECT encodeURLComponent(`labels`[{set_name_0:String}]) AS `set_0`, encodeURLComponent(`labels`[{set_name_1:String}]) AS `set_1`, toUnixTimestamp(max(`bucket`)) AS `ts`, 0 AS `value`\nFROM `metric_rollup_1h`\nWHERE `tenant` = {tenant:String}\n    AND `metric` = {metric:String}\n    AND `bucket` >= toDateTime64({from:UInt64}, 3, 'UTC')\n    AND `bucket` <= toDateTime64({to:UInt64}, 3, 'UTC')\n    AND `labels`[{set_name_0:String}] != ''\n    AND `labels`[{set_name_1:String}] != ''\nGROUP BY `labels`[{set_name_0:String}], `labels`[{set_name_1:String}]\nORDER BY `labels`[{set_name_0:String}], `labels`[{set_name_1:String}]\nLIMIT 33 BY `labels`[{set_name_0:String}]\nLIMIT 207\n";
    assert_eq!(query.query.sql, expected);
    assert_eq!((query.query.table, query.label_columns), (MetricsTable::Hour, TWO));
    let params: Vec<(&str, &str)> = query.query.params.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
    let from = (NOW - SEVEN_DAYS).to_string();
    let to = NOW.to_string();
    let wanted = vec![
        ("tenant", "a"),
        ("metric", "disk.used"),
        ("from", from.as_str()),
        ("to", to.as_str()),
        ("set_name_0", "host.id"),
        ("set_name_1", "mountpoint"),
    ];
    assert_eq!(params, wanted);
    Ok(())
}


#[test]
fn the_text_of_the_data_query_is_pinned() -> TestResult {
    let rule = by_host(HOLD);
    let query = data_sql(&rule, names_of(&rule)?, &tenant_scope("a")?, NOW, &MetricsRetention::default())?;
    let expected = "SELECT encodeURLComponent(`labels`[{set_name_0:String}]) AS `set_0`, toUnixTimestamp(toStartOfMinute(`@timestamp`)) AS `ts`, max(`value`) AS `value`\nFROM `metric_samples`\nWHERE `tenant` = {tenant:String}\n    AND `metric` = {metric:String}\n    AND `@timestamp` >= toDateTime64({from:UInt64}, 3, 'UTC')\n    AND `@timestamp` <= toDateTime64({to:UInt64}, 3, 'UTC')\n    AND `labels`[{set_name_0:String}] != ''\nGROUP BY `labels`[{set_name_0:String}], `ts`\nORDER BY `labels`[{set_name_0:String}], `ts`\nLIMIT 384 BY `labels`[{set_name_0:String}]\nLIMIT 2400\n";
    assert_eq!(query.query.sql, expected);
    assert_eq!((query.query.table, query.label_columns), (MetricsTable::Raw, 1));
    assert_eq!(seconds(&query, "from")?, NOW_MINUTE - HOLD - MINUTE);
    assert_eq!(seconds(&query, "to")?, NOW);
    let mut below = by_host(0);
    below.condition = Condition::Threshold {
        direction: Direction::Below,
        threshold: LEVEL,
        clear: None,
    };
    let low = data_sql(&below, names_of(&below)?, &tenant_scope("a")?, NOW, &MetricsRetention::default())?;
    assert!(low.query.sql.contains("min(`value`)"));
    Ok(())
}


#[test]
fn a_retention_that_does_not_cover_seven_days_is_a_named_failure() -> TestResult {
    let rule = by_host(0);
    let mut short = MetricsRetention::default();
    short.raw.days = 1;
    short.minute.days = 1;
    short.hour.days = SIX as u32;
    let refused = list_sql(&rule, names_of(&rule)?, &tenant_scope("a")?, NOW, &short);
    assert!(matches!(refused, Err(RuleError::Schema(_))));
    short.hour.days = FIVE as u32 + TWO as u32;
    assert!(list_sql(&rule, names_of(&rule)?, &tenant_scope("a")?, NOW, &short).is_ok());
    Ok(())
}


#[test]
fn every_label_text_comes_back_as_it_was_stored() -> TestResult {
    let texts = [
        "/srv/100%".to_owned(),
        "C:\\data".to_owned(),
        "a\tb\nc".to_owned(),
        "it's \"quoted\"".to_owned(),
        "%41".to_owned(),
        "host.id=x <script>".to_owned(),
        "\u{1F4BE}".repeat(MAX_LABEL_VALUE_BYTES / FOUR),
    ];
    let bench = Bench::default();
    bench.rows.borrow_mut().extend(texts.iter().map(|text| sample("pc01", text, NOW, HOT)));
    let outcome = round_of(&bench, vec![by_mount(0)], NOW, &mut RoundStates::default())?;
    let seen: BTreeSet<String> = outcome
        .firings
        .iter()
        .filter_map(|firing| firing.labels.get("mountpoint").cloned())
        .collect();
    assert_eq!(seen, texts.iter().cloned().collect());
    Ok(())
}


#[test]
fn a_row_that_does_not_parse_fails_the_whole_fetch() -> TestResult {
    let fault_of = |text: &str| match parse_sets(text, TWO) {
        Err(FetchError::Malformed(faults)) => Ok(faults),
        other => Err(format!("expected a malformed reply: {other:?}")),
    };
    assert_eq!(fault_of("a\tb\t1\t2\na\t%FF\t1\t2\n")?.label, 1);
    assert_eq!(fault_of("a\tb\n")?.columns, 1);
    assert_eq!(fault_of("a\tb\t1\n")?.columns, 1);
    assert_eq!(fault_of("a\tb\tc\t1\t2\n")?.columns, 1);
    assert_eq!(fault_of("a\tb\tx\t2\n")?.timestamp, 1);
    let text = FetchError::Malformed(fault_of("%FF\tb\t1\t2\n")?).to_string();
    assert!(text.contains("1 bad label") && !text.contains("%FF"), "{text}");
    let good = parse_sets("a\tb%20c\t60\t10\na\tb%20c\t120\tnan\n", TWO)?;
    let series = good.get(&vec!["a".to_owned(), "b c".to_owned()]).ok_or("no set")?;
    assert_eq!((series.points.as_slice(), series.non_finite.len()), (&[(MINUTE, COLD)][..], 1));
    assert!(parse_sets("", TWO)?.is_empty());
    Ok(())
}


const RULE_HEAD: &str = "    metric: disk.used\n    close_after: 60\n    severity: high\n    runbook: https://r.example.org\n";


const YAML_ABOVE: &str = "condition: {kind: threshold, direction: above, threshold: 90}";


fn parsed(body: &str) -> Result<RuleFile, RuleError> {
    parse_rules(&mut format!("rules:\n  - id: r\n{RULE_HEAD}{body}").as_bytes(), "rules.yaml")
}


#[test]
fn each_wrong_for_each_is_refused_by_name() -> TestResult {
    let long = "a".repeat(MAX_LABEL_LEN + 1);
    let refused = [
        (format!("    {YAML_ABOVE}\n    for_each: [mountpoint]\n"), "the first label must be host.id"),
        (format!("    {YAML_ABOVE}\n    for_each: []\n"), "the first label must be host.id"),
        (format!("    {YAML_ABOVE}\n    for_each:\n"), "the first label must be host.id"),
        (format!("    {YAML_ABOVE}\n    for_each: [host.id, a, b]\n"), "at most two labels"),
        (format!("    {YAML_ABOVE}\n    for_each: [host.id, host.id]\n"), "the same label twice"),
        (
            format!("    {YAML_ABOVE}\n    selector: {{host.id: pc01}}\n    for_each: [host.id]\n"),
            "a label of the selector",
        ),
        (
            format!("    {YAML_ABOVE}\n    selector: {{mountpoint: /}}\n    for_each: [host.id, mountpoint]\n"),
            "a label of the selector",
        ),
        (format!("    {YAML_ABOVE}\n    for_each: [host.id, \"Bad Name\"]\n"), "a bad label name"),
        (format!("    {YAML_ABOVE}\n    for_each: [host.id, {long}]\n"), "a bad label name"),
        (
            "    condition: {kind: forecast, window: 600, capacity: {source: fixed, value: 1}, horizon: 600, min_confidence: 0.5, min_points: 2}\n    for_each: [host.id]\n"
                .to_owned(),
            "only with a threshold, rate or absence condition",
        ),
        (
            "    condition: {kind: baseline, season: day, direction: above, history: 172800, deviations: 3, min_samples: 2, min_scale: 0.5}\n    for_each: [host.id]\n"
                .to_owned(),
            "only with a threshold, rate or absence condition",
        ),
        (
            format!("    {YAML_ABOVE}\n    for: {OVER_HOLD}\n    for_each: [host.id]\n"),
            "only with a for of at most 600 seconds",
        ),
    ];
    for (body, wanted) in &refused {
        let error = parsed(body).err().ok_or_else(|| format!("accepted: {body}"))?.to_string();
        assert!(error.contains("rule `r`") && error.contains(&format!("for_each: {wanted}")), "{error}");
    }
    assert!(parsed(&format!("    {YAML_ABOVE}\n    for_each: host.id\n")).is_err());
    Ok(())
}


fn values(count: usize) -> String {
    (0..count).map(|index| format!("v{index}")).collect::<Vec<_>>().join(", ")
}


#[test]
fn each_wrong_except_is_refused_by_name() -> TestResult {
    let long = "a".repeat(MAX_LABEL_LEN + 1);
    let each = format!("    {YAML_ABOVE}\n    for_each: [host.id, mountpoint]\n    except: ");
    let plain = format!("    {YAML_ABOVE}\n    except: ");
    let refused = [
        (format!("{each}{{fstype: [vfat]}}\n"), "a label that is not in for_each"),
        (format!("{plain}{{host.id: [pc01]}}\n"), "a label that is not in for_each"),
        (format!("{plain}{{host.id: []}}\n"), "a label that is not in for_each"),
        (format!("{each}{{host.id: [{}]}}\n", values(OVER_EXCEPTED)), "at most 200 values"),
        (
            format!(
                "{each}{{host.id: [{}], mountpoint: [{}]}}\n",
                values(HALF_EXCEPTED),
                values(HALF_EXCEPTED + 1)
            ),
            "at most 200 values",
        ),
        (format!("{each}{{host.id: [pc01, \"\"]}}\n"), "a value of 1 to 128 bytes"),
        (format!("{each}{{mountpoint: [{long}]}}\n"), "a value of 1 to 128 bytes"),
    ];
    for (body, wanted) in &refused {
        let error = parsed(body).err().ok_or_else(|| format!("accepted: {body}"))?.to_string();
        assert!(error.contains("rule `r`") && error.contains(&format!("except: {wanted}")), "{error}");
    }
    assert!(parsed(&format!("{each}{{host.id: pc01}}\n")).is_err());
    assert!(parsed(&format!("{each}[pc01]\n")).is_err());
    Ok(())
}


#[test]
fn an_except_at_its_bounds_or_empty_loads() -> TestResult {
    let longest = "a".repeat(MAX_LABEL_LEN);
    let each = format!("    {YAML_ABOVE}\n    for_each: [host.id, mountpoint]\n    except: ");
    let accepted = [
        (format!("{each}{{host.id: []}}\n"), 0),
        (format!("{each}{{}}\n"), 0),
        (format!("{each}{{host.id: [{}]}}\n", values(MAX_EXCEPTED_VALUES)), MAX_EXCEPTED_VALUES),
        (
            format!(
                "{each}{{host.id: [{}], mountpoint: [{}]}}\n",
                values(HALF_EXCEPTED),
                values(HALF_EXCEPTED)
            ),
            MAX_EXCEPTED_VALUES,
        ),
        (format!("{each}{{mountpoint: [{longest}]}}\n"), 1),
    ];
    for (body, count) in &accepted {
        let file = parsed(body)?;
        let listed: usize = file.rules.iter().flat_map(|rule| rule.except.values()).map(Vec::len).sum();
        assert_eq!(listed, *count);
    }
    Ok(())
}


#[test]
fn a_for_each_at_its_bounds_loads_and_a_file_without_one_is_unchanged() -> TestResult {
    let longest = "a".repeat(MAX_LABEL_LEN);
    let accepted = [
        format!("    {YAML_ABOVE}\n    for: {HOLD}\n    for_each: [host.id, {longest}]\n"),
        "    condition: {kind: rate, direction: above, threshold: 1}\n    selector: {fstype: ext4}\n    for_each: [host.id]\n".to_owned(),
    ];
    for body in &accepted {
        let file = parsed(body)?;
        assert_eq!(file.rules.iter().filter(|rule| rule.for_each.is_some()).count(), 1);
    }
    let plain = parsed(&format!("    {YAML_ABOVE}\n    for: {OVER_HOLD}\n"))?;
    assert_eq!(plain.rules.first().map(|rule| rule.for_each.is_none()), Some(true));
    Ok(())
}


fn file_text(each: usize, plain: usize) -> String {
    let rule = |id: String, extra: &str| format!("  - id: {id}\n{RULE_HEAD}    {YAML_ABOVE}\n{extra}");
    let watching: String = (0..each).map(|index| rule(format!("e{index}"), "    for_each: [host.id]\n")).collect();
    let others: String = (0..plain).map(|index| rule(format!("p{index}"), "")).collect();
    format!("rules:\n{watching}{others}")
}


#[test]
fn a_file_that_could_pass_the_state_cap_is_refused() -> TestResult {
    for (each, plain) in [(FIVE, 0), (FOUR, PLAIN_BESIDE_FOUR), (0, MAX_ROUND_STATES)] {
        let file = parse_rules(&mut file_text(each, plain).as_bytes(), "rules.yaml")?;
        assert_eq!(states_of(&file), MAX_ROUND_STATES);
    }
    for (each, plain) in [(SIX, 0), (FIVE, 1), (FOUR, PLAIN_BESIDE_FOUR + 1)] {
        let error = parse_rules(&mut file_text(each, plain).as_bytes(), "rules.yaml")
            .err()
            .ok_or("accepted")?
            .to_string();
        let states = each * MAX_SETS_PER_RULE + plain;
        assert_eq!(
            error,
            format!("rules.yaml: {states} alert states (200 for a rule with for_each, 1 for any other), at most 1000 allowed")
        );
    }
    Ok(())
}


#[test]
fn the_firings_of_a_set_keep_the_tenant_of_the_round() -> TestResult {
    let bench = Bench::default();
    bench.rows.borrow_mut().push(sample("pc01", "", NOW, HOT));
    let outcome = round_of(&bench, vec![by_host(0)], NOW, &mut RoundStates::default())?;
    let firing = outcome.firings.first().ok_or("no firing")?;
    assert_eq!((tenant_of(&firing.tenant), firing.since), ("a", NOW_MINUTE));
    Ok(())
}


const HOUR_OF_MINUTES: u64 = 60;


const TEN: u64 = 10;


/// The start of each alert of one machine, in minutes after `NOW_MINUTE`, with the alert of its limit apart.
pub fn told_of(bench: &Bench, host: &str) -> Result<(Vec<u64>, usize), Box<dyn Error>> {
    let docs = stored(bench)?;
    let of_host: Vec<&Value> = docs.iter().filter(|doc| text_of(doc, "host_name") == host).collect();
    let (limits, levels): (Vec<&Value>, Vec<&Value>) = of_host
        .into_iter()
        .partition(|doc| text_of(doc, "rule_title").contains("not_watched=some"));
    let mut starts = levels
        .iter()
        .map(|doc| {
            let micros = text_of(doc, "event_time");
            let second: u64 = micros.strip_suffix("000000").ok_or("no micros")?.parse()?;
            Ok((second - NOW_MINUTE) / MINUTE)
        })
        .collect::<Result<Vec<_>, Box<dyn Error>>>()?;
    starts.sort_unstable();
    Ok((starts, limits.len()))
}


/// `mounts` disks of `a-flap` full at each even minute and empty at each odd one, and one disk of `srv` full from minute 20.
fn flapping(mounts: usize) -> impl Fn(u64) -> Vec<Row> {
    move |now| {
        let minute = (now - NOW) / MINUTE;
        let value = if minute.is_multiple_of(TWO as u64) { HOT } else { COLD };
        let disks = (0..mounts).map(|mount| sample("a-flap", &format!("m{mount:02}"), now, value));
        let level = if minute >= TWENTY { HOT } else { COLD };
        disks.chain([sample("srv", "data", now, level)]).collect()
    }
}


#[tokio::test]
async fn a_machine_whose_32_disks_flap_is_told_as_limited_and_the_next_one_in_time() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_mount(0)]);
    let mut states = TenantStates::new();
    let feed = flapping(MAX_SETS_PER_HOST);
    minutes(&bench, &live, &mut states, (0, 1), &feed).await;
    assert_eq!(told_of(&bench, "a-flap")?, (vec![0; MAX_SETS_PER_HOST], 0));
    minutes(&bench, &live, &mut states, (TWO as u64, TWENTY - 1), &feed).await;
    assert_eq!(told_of(&bench, "a-flap")?, (vec![0; MAX_SETS_PER_HOST], 1));
    assert_eq!(told_of(&bench, "srv")?, (Vec::new(), 0));
    minutes(&bench, &live, &mut states, (TWENTY, TWENTY), &feed).await;
    assert_eq!(told_of(&bench, "srv")?, (vec![TWENTY], 0));
    minutes(&bench, &live, &mut states, (TWENTY + 1, HOUR_OF_MINUTES - 1), &feed).await;
    assert_eq!(told_of(&bench, "a-flap")?, (vec![0; MAX_SETS_PER_HOST], 1));
    minutes(&bench, &live, &mut states, (HOUR_OF_MINUTES, HOUR_OF_MINUTES + TEN), &feed).await;
    let both = [vec![0; MAX_SETS_PER_HOST], vec![HOUR_OF_MINUTES; MAX_SETS_PER_HOST]].concat();
    assert_eq!(told_of(&bench, "a-flap")?, (both, 1));
    assert_eq!(told_of(&bench, "srv")?, (vec![TWENTY], 0));
    Ok(())
}


#[tokio::test]
async fn one_disk_that_flaps_is_told_once_an_hour_and_not_as_limited() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_mount(0)]);
    minutes(&bench, &live, &mut TenantStates::new(), (0, HOUR_OF_MINUTES + 1), &flapping(1)).await;
    assert_eq!(told_of(&bench, "a-flap")?, (vec![0, HOUR_OF_MINUTES], 0));
    Ok(())
}


#[tokio::test]
async fn new_names_in_the_same_hour_use_the_32_alerts_of_their_machine_only() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_mount(0)]);
    let mut states = TenantStates::new();
    let lot = |letter: &'static str| {
        move |now: u64| {
            let names = (0..MAX_SETS_PER_HOST).map(|mount| sample("a-new", &format!("{letter}{mount:02}"), now, HOT));
            names.chain([sample("srv", letter, now, HOT)]).collect::<Vec<Row>>()
        }
    };
    minutes(&bench, &live, &mut states, (0, TEN - 1), &lot("n")).await;
    assert_eq!(told_of(&bench, "a-new")?, (vec![0; MAX_SETS_PER_HOST], 0));
    minutes(&bench, &live, &mut states, (TEN, HOUR_OF_MINUTES - 1), &lot("b")).await;
    assert_eq!(told_of(&bench, "a-new")?, (vec![0; MAX_SETS_PER_HOST], 1));
    assert_eq!(told_of(&bench, "srv")?, (vec![0, TEN], 0));
    minutes(&bench, &live, &mut states, (HOUR_OF_MINUTES, HOUR_OF_MINUTES), &lot("b")).await;
    let both = [vec![0; MAX_SETS_PER_HOST], vec![TEN; MAX_SETS_PER_HOST]].concat();
    assert_eq!(told_of(&bench, "a-new")?, (both, 1));
    Ok(())
}


#[tokio::test]
async fn an_alert_that_was_not_stored_is_tried_again_and_does_not_count_as_told() -> TestResult {
    for returns in [false, true] {
        let bench = Bench::default();
        let live = live_of(&["a"], vec![by_host(0)]);
        let mut states = TenantStates::new();
        let feed = |now: u64| {
            let value = if returns && now == NOW + MINUTE { COLD } else { HOT };
            vec![sample("srv", "", now, value)]
        };
        bench.refusing.set(true);
        minutes(&bench, &live, &mut states, (0, 0), &feed).await;
        bench.refusing.set(false);
        minutes(&bench, &live, &mut states, (1, TWO as u64), &feed).await;
        let start = if returns { TWO as u64 } else { 0 };
        assert_eq!(told_of(&bench, "srv")?, (vec![start], 0));
    }
    Ok(())
}


#[tokio::test]
async fn a_failed_query_does_not_open_the_limits_again() -> TestResult {
    let bench = Bench::default();
    let live = live_of(&["a"], vec![by_host(0)]);
    let mut states = TenantStates::new();
    let feed = |now: u64| vec![sample("srv", "", now, if now == NOW + MINUTE { COLD } else { HOT })];
    minutes(&bench, &live, &mut states, (0, TWO as u64), &feed).await;
    bench.failing.set(Some(MetricsTable::Raw));
    minutes(&bench, &live, &mut states, (THREE as u64, FIVE as u64), &feed).await;
    bench.failing.set(None);
    minutes(&bench, &live, &mut states, (SIX as u64, TEN), &feed).await;
    assert_eq!(told_of(&bench, "srv")?, (vec![0], 0));
    minutes(&bench, &live, &mut states, (HOUR_OF_MINUTES, HOUR_OF_MINUTES), &feed).await;
    assert_eq!(told_of(&bench, "srv")?, (vec![0, TWO as u64], 0));
    Ok(())
}


#[test]
fn the_round_counts_and_logs_the_alerts_it_holds_and_the_machines_at_their_limit() -> TestResult {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    let bench = Bench::default();
    let mut states = RoundStates::default();
    let mut counts = Vec::new();
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        for minute in 0..=TWO as u64 {
            let now = NOW + minute * MINUTE;
            bench.rows.borrow_mut().extend(flapping(MAX_SETS_PER_HOST)(now));
            let round = round_of(&bench, vec![by_mount(0)], now, &mut states)?.counts;
            counts.push((round.held, round.limited));
        }
        Ok(())
    })?;
    assert_eq!(counts, vec![(0, 0), (0, 0), (MAX_SETS_PER_HOST, 1)]);
    let logged = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    let lines: Vec<&str> = logged.lines().filter(|line| line.contains("hourly limits")).collect();
    assert_eq!(lines.len(), 1, "{logged}");
    assert!(lines.iter().all(|line| line.ends_with("held=32 limited=1")), "{logged}");
    Ok(())
}
