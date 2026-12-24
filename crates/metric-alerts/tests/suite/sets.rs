use crate::common::types::TestResult;
use alerts::types::RowFuture;
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use metric_alerts::error::RuleError;
use metric_alerts::fetch::{parse_sets, FetchError, MAX_FETCH_BYTES, MAX_FETCH_POINTS};
use metric_alerts::model::{Condition, Direction, Rule, RuleFile, Severity};
use metric_alerts::query::{MetricQuery, SetQuery};
use metric_alerts::round::{evaluate_round, Fetches, RoundOutcome, RoundStates, MAX_ROUND_STATES};
use metric_alerts::rules::{parse_rules, states_of, MAX_LABEL_LEN};
use metric_alerts::service::{run_pass, Live, ServiceSettings};
use metric_alerts::sets::{data_sql, list_sql, minutes_of, MAX_SETS_PER_HOST, MAX_SETS_PER_RULE};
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
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};


/// 20 seconds past a whole minute.
const NOW: u64 = 1_700_000_000;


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


const MAX_LABEL_VALUE_BYTES: usize = 256;


const ENCODED_BYTES_PER_BYTE: usize = 3;


const LONGEST_TIMESTAMP: usize = 10;


const LONGEST_FLOAT: usize = 24;


const DOUBLED: usize = 2;


/// The characters `encodeURLComponent` leaves as they are.
const KEPT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');


#[derive(Clone)]
struct Row {
    tenant: String,
    labels: Labels,
    ts: u64,
    value: f64,
}


/// Rows as ClickHouse would hold them, what fails, and the alerts the store keeps by id.
#[derive(Default)]
struct Bench {
    rows: RefCell<Vec<Row>>,
    asked: RefCell<Vec<SetQuery>>,
    failing: Cell<Option<MetricsTable>>,
    stored: Mutex<BTreeMap<String, Value>>,
}


fn sample(host: &str, mount: &str, ts: u64, value: f64) -> Row {
    Row {
        tenant: "a".to_owned(),
        labels: [("host.id", host), ("mountpoint", mount)]
            .iter()
            .filter(|(_, text)| !text.is_empty())
            .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
            .collect(),
        ts,
        value,
    }
}


fn param(asked: &SetQuery, name: &str) -> String {
    asked
        .query
        .params
        .iter()
        .find(|(key, _)| key == name)
        .map_or_else(String::new, |(_, value)| value.clone())
}


fn seconds(query: &SetQuery, name: &str) -> Result<u64, FetchError> {
    param(query, name).parse().map_err(|_bad| FetchError::Database)
}


fn aggregate(sql: &str) -> fn(f64, f64) -> f64 {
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


/// Answers as ClickHouse answers the two queries: grouped, ordered, cut in the order of the `LIMIT` lines, then written and read as text.
fn clickhouse(rows: &[Row], query: &SetQuery) -> SetResult {
    let names: Vec<String> = (0..query.label_columns).map(|index| param(query, &format!("set_name_{index}"))).collect();
    let (tenant, from, to) = (param(query, "tenant"), seconds(query, "from")?, seconds(query, "to")?);
    let step = if query.query.table == MetricsTable::Hour { HOUR } else { MINUTE };
    let merge = aggregate(&query.query.sql);
    let grouped = rows.iter().fold(BTreeMap::new(), |mut groups: BTreeMap<(Vec<String>, u64), f64>, row| {
        let labels: Vec<String> = names
            .iter()
            .map(|name| row.labels.get(name).cloned().unwrap_or_else(String::new))
            .collect();
        let bucket = row.ts - row.ts % step;
        let time = if query.query.table == MetricsTable::Hour { bucket } else { row.ts };
        if row.tenant == tenant && (from..=to).contains(&time) && labels.iter().all(|label| !label.is_empty()) {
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


fn ask(bench: &Bench, query: &SetQuery) -> SetResult {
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
    let new = docs
        .into_iter()
        .filter_map(|doc| doc.get("id").and_then(Value::as_str).map(str::to_owned).map(|id| (id, doc)))
        .filter(|(id, doc)| stored.insert(id.clone(), doc.clone()).is_none())
        .count();
    Ok(vec![vec![new.to_string()]])
}


async fn pass(bench: &Bench, live: &Live, now: u64, states: &mut TenantStates) {
    let alerts = &bench.stored;
    let exec = |_scope: TenantScope, _sql: &'static str, params: Vec<String>| -> RowFuture<'_> { Box::pin(ready(insert(alerts, &params))) };
    let fetch = Fetches {
        series: &no_series,
        sets: &|query| ask(bench, query),
    };
    run_pass(&exec, fetch, live, now, states).await;
}


/// One pass a minute from minute `first` to minute `last`, with the rows `feed` adds at each.
async fn minutes(bench: &Bench, live: &Live, states: &mut TenantStates, (first, last): (u64, u64), feed: &dyn Fn(u64) -> Vec<Row>) {
    for minute in first..=last {
        let now = NOW + minute * MINUTE;
        bench.rows.borrow_mut().extend(feed(now));
        pass(bench, live, now, states).await;
    }
}


fn stored(bench: &Bench) -> Result<Vec<Value>, Box<dyn Error>> {
    Ok(bench.stored.lock().map_err(|_poisoned| "poisoned")?.values().cloned().collect())
}


fn text_of(doc: &Value, key: &str) -> String {
    doc.get(key).and_then(Value::as_str).map_or_else(String::new, str::to_owned)
}


fn rule(condition: Condition, names: &[&str], hold_for: u64) -> Rule {
    Rule {
        id: "level".to_owned(),
        metric: "disk.used".to_owned(),
        selector: BTreeMap::new(),
        for_each: Some(names.iter().map(|name| (*name).to_owned()).collect()),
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


fn live_of(tenants: &[&str], rules: Vec<Rule>) -> Live {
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


fn names_of(rule: &Rule) -> Result<&[String], Box<dyn Error>> {
    Ok(rule.for_each.as_deref().ok_or("no for_each")?)
}


fn round_of(bench: &Bench, rules: Vec<Rule>, now: u64, states: &mut RoundStates) -> Result<RoundOutcome, Box<dyn Error>> {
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
    let sets = states.sets.values().flatten();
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
    assert_eq!(outcome.firings.len(), MAX_SETS_PER_RULE);
    let kept = states.sets.clone();
    round_of(&bench, vec![by_host(0)], NOW + MINUTE, &mut states)?;
    assert_eq!(states.sets, kept);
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
    let wanted = ["data", "home"]
        .iter()
        .map(|mount| format!("Metric alert level host.id=srv mountpoint={mount}"));
    assert_eq!(titles, wanted.collect());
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
    assert_eq!(outcome.firings.len(), MAX_SETS_PER_RULE);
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
    let expected = "SELECT encodeURLComponent(`labels`[{set_name_0:String}]) AS `set_0`, encodeURLComponent(`labels`[{set_name_1:String}]) AS `set_1`, toUnixTimestamp(max(`bucket`)) AS `ts`, 0 AS `value`\nFROM `metric_rollup_1h`\nWHERE `tenant` = {tenant:String}\n    AND `metric` = {metric:String}\n    AND `bucket` >= toDateTime64({from:UInt64}, 3, 'UTC')\n    AND `bucket` <= toDateTime64({to:UInt64}, 3, 'UTC')\n    AND `labels`[{set_name_0:String}] != ''\n    AND `labels`[{set_name_1:String}] != ''\nGROUP BY `labels`[{set_name_0:String}], `labels`[{set_name_1:String}]\nORDER BY `labels`[{set_name_0:String}], `labels`[{set_name_1:String}]\nLIMIT 32 BY `labels`[{set_name_0:String}]\nLIMIT 200\n";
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
            "    condition: {kind: absence, interval: 60}\n    for_each: [host.id]\n".to_owned(),
            "only with a threshold or rate condition",
        ),
        (
            "    condition: {kind: forecast, window: 600, capacity: {source: fixed, value: 1}, horizon: 600, min_confidence: 0.5, min_points: 2}\n    for_each: [host.id]\n"
                .to_owned(),
            "only with a threshold or rate condition",
        ),
        (
            "    condition: {kind: baseline, season: day, direction: above, history: 172800, deviations: 3, min_samples: 2, min_scale: 0.5}\n    for_each: [host.id]\n"
                .to_owned(),
            "only with a threshold or rate condition",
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
