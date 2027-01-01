use crate::common::types::TestResult;
use crate::types::Alerted;
use alerts::types::RowFuture;
use core_config::heartbeat::{round_start, round_verdict, unreached_only, RoundRecord, StoreName, Verdict};
use core_pg::error::PgError;
use core_pg::scope::{tenant_of, TenantScope};
use metric_alerts::error::RuleError;
use metric_alerts::fetch::{FetchError, SeriesData};
use metric_alerts::model::{Capacity, Condition, Direction, Rule, RuleFile, Season, Severity};
use metric_alerts::query::MetricQuery;
use metric_alerts::round::{evaluate_round, Fetches, RoundStates, MAX_ROUND_FIRINGS, MAX_ROUND_STATES};
use metric_alerts::rules::{validate_rule, MAX_RULES};
use metric_alerts::service::{note_fetch, run_pass, Live, ServiceSettings};
use metric_alerts::types::{SetSeries, TenantStates};
use serde_json::Value;
use siem_ingest::error::InsertClass;
use siem_schema::metrics::MetricsRetention;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::error::Error;
use std::future::ready;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};


const START: u64 = 1_700_000_000;


const MINUTE: u64 = 60;


const HOUR: u64 = 3_600;


const TEN_MINUTES: u64 = 600;


const PAUSE: u64 = 30;


const DAY: u64 = 86_400;


const FIVE: usize = 5;


const TWO: usize = 2;


const LEVEL: f64 = 90.0;


const FULL: f64 = 95.0;


const EMPTY: f64 = 0.0;


/// The queries that fail, as `<tenant>/<metric>`, with the class of the failure; the alerts by id with their tenant; what the pass called.
struct Bench {
    failing: RefCell<BTreeMap<String, InsertClass>>,
    stored: Mutex<BTreeMap<String, (String, Value)>>,
    record: Mutex<RoundRecord>,
}


fn bench() -> Bench {
    Bench {
        failing: RefCell::new(BTreeMap::new()),
        stored: Mutex::new(BTreeMap::new()),
        record: Mutex::new(round_start()),
    }
}


fn insert(bench: &Mutex<BTreeMap<String, (String, Value)>>, tenant: &str, params: &[String]) -> Result<Vec<Vec<String>>, PgError> {
    let docs: Vec<Value> = params
        .first()
        .and_then(|text| serde_json::from_str(text).ok())
        .ok_or(PgError::InvalidTenant)?;
    let mut stored = bench.lock().map_err(|_poisoned| PgError::InvalidTenant)?;
    let new = docs
        .into_iter()
        .filter_map(|doc| text_of(&doc, "id").map(|id| (id, doc)))
        .filter(|(id, doc)| stored.insert(id.clone(), (tenant.to_owned(), doc.clone())).is_none())
        .count();
    Ok(vec![vec![new.to_string()]])
}


fn text_of(doc: &Value, key: &str) -> Option<String> {
    doc.get(key).and_then(Value::as_str).map(str::to_owned)
}


fn answer<Reply>(bench: &Bench, query: &MetricQuery, good: Reply) -> Result<Reply, FetchError> {
    let param = |name: &str| query.params.iter().find(|(key, _)| key == name).map_or("", |(_, value)| value.as_str());
    let asked = format!("{}/{}", param("tenant"), param("metric"));
    let fault = bench.failing.borrow().get(&asked).copied();
    note_fetch(&bench.record, fault.map_or(Ok(good), |class| Err(FetchError::Failed(class))))
}


async fn pass(bench: &Bench, live: &Live, second: u64, states: &mut TenantStates) {
    let (now, alerts) = (START + second, &bench.stored);
    let exec = |scope: TenantScope, sql: &'static str, params: Vec<String>| -> RowFuture<'_> {
        let found = if sql.contains("INSERT INTO alerts") {
            insert(alerts, tenant_of(&scope), &params)
        } else {
            Ok(Vec::new())
        };
        Box::pin(ready(found))
    };
    let fetch = Fetches {
        series: &|query| answer(bench, query, vec![(now, EMPTY)].into()),
        sets: &|query| answer(bench, &query.query, SetSeries::new()),
    };
    run_pass(&exec, fetch, live, now, states).await;
}


/// A round each `PAUSE` from `first` to `last`, both included.
async fn rounds(bench: &Bench, live: &Live, states: &mut TenantStates, (first, last): (u64, u64)) {
    for second in (first..=last).step_by(PAUSE as usize) {
        pass(bench, live, second, states).await;
    }
}


fn fail(bench: &Bench, asked: &[&str], class: InsertClass) {
    *bench.failing.borrow_mut() = asked.iter().map(|name| ((*name).to_owned(), class)).collect();
}


/// The tenant, the title and the start in seconds after `START` of every alert.
fn told(bench: &Bench) -> Result<Alerted, Box<dyn Error>> {
    let stored = bench.stored.lock().map_err(|_poisoned| "poisoned")?;
    stored
        .values()
        .map(|(tenant, doc)| {
            let title = text_of(doc, "rule_title").ok_or("no title")?;
            let micros = text_of(doc, "event_time").ok_or("no time")?;
            Ok((
                tenant.clone(),
                title,
                micros.strip_suffix("000000").ok_or("no micros")?.parse::<u64>()? - START,
            ))
        })
        .collect()
}


fn failing(tenant: &str, rule: &str, reason: &str, since: u64) -> (String, String, u64) {
    let title = format!("Metric alert metric-alerts.rule_failing reason={reason} rule={rule}");
    (tenant.to_owned(), title, since)
}


fn threshold() -> Condition {
    Condition::Threshold {
        direction: Direction::Above,
        threshold: LEVEL,
        clear: None,
    }
}


/// A rule on the metric of its own name.
fn rule(id: &str, condition: Condition, each: &[&str]) -> Rule {
    Rule {
        id: id.to_owned(),
        metric: id.to_owned(),
        selector: BTreeMap::new(),
        for_each: (!each.is_empty()).then(|| each.iter().map(|name| (*name).to_owned()).collect()),
        except: BTreeMap::new(),
        share_of: None,
        condition,
        hold_for: 0,
        close_after: MINUTE,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: "r".to_owned(),
    }
}


fn level(id: &str) -> Rule {
    rule(id, threshold(), &[])
}


fn every_kind() -> Vec<Rule> {
    vec![
        level("threshold"),
        rule(
            "rate",
            Condition::Rate {
                direction: Direction::Above,
                threshold: LEVEL,
                clear: None,
            },
            &[],
        ),
        rule("absence", Condition::Absence { interval: MINUTE }, &[]),
        rule(
            "baseline",
            Condition::Baseline {
                season: Season::Day,
                direction: Direction::Above,
                history: FIVE as u64 * DAY,
                deviations: LEVEL,
                clear: None,
                min_samples: TWO,
                min_scale: LEVEL,
            },
            &[],
        ),
        rule(
            "forecast",
            Condition::Forecast {
                window: HOUR,
                capacity: Capacity::Fixed { value: LEVEL },
                horizon: HOUR,
                min_confidence: EMPTY,
                min_points: TWO,
            },
            &[],
        ),
        rule("sets", threshold(), &["host.id"]),
        rule("fleet", Condition::Absence { interval: MINUTE }, &["host.id"]),
    ]
}


fn live_of(tenants: &[&str], rules: Vec<Rule>) -> Live {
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


#[tokio::test]
async fn a_rule_that_fails_for_ten_minutes_is_told_and_no_sooner() -> TestResult {
    let bench = bench();
    let live = live_of(&["a"], vec![level("one"), level("two")]);
    let mut states = TenantStates::new();
    fail(&bench, &["a/one"], InsertClass::Timeout);
    rounds(&bench, &live, &mut states, (0, TEN_MINUTES - PAUSE)).await;
    pass(&bench, &live, TEN_MINUTES - 1, &mut states).await;
    fail(&bench, &[], InsertClass::Timeout);
    pass(&bench, &live, TEN_MINUTES, &mut states).await;
    fail(&bench, &["a/one"], InsertClass::Timeout);
    let again = TEN_MINUTES + PAUSE;
    rounds(&bench, &live, &mut states, (again, again + TEN_MINUTES - PAUSE)).await;
    pass(&bench, &live, again + TEN_MINUTES - 1, &mut states).await;
    assert_eq!(told(&bench)?, Alerted::new());
    pass(&bench, &live, again + TEN_MINUTES, &mut states).await;
    let wanted = Alerted::from([failing("a", "one", "timeout", again)]);
    assert_eq!(told(&bench)?, wanted);
    rounds(&bench, &live, &mut states, (again + TEN_MINUTES + PAUSE, again + HOUR)).await;
    assert_eq!(told(&bench)?, wanted);
    let stored = bench.stored.lock().map_err(|_poisoned| "poisoned")?;
    let (_, doc) = stored.values().next().ok_or("no alert")?;
    assert_eq!(text_of(doc, "rule_id").as_deref(), Some("metric-alerts.rule_failing"));
    assert_eq!(text_of(doc, "severity").as_deref(), Some("high"));
    Ok(())
}


#[tokio::test]
async fn every_kind_of_rule_is_told_and_only_the_one_that_fails() -> TestResult {
    for target in every_kind() {
        let bench = bench();
        let live = live_of(&["a"], every_kind());
        fail(&bench, &[&format!("a/{}", target.id)], InsertClass::Rejected);
        rounds(&bench, &live, &mut TenantStates::new(), (0, TEN_MINUTES)).await;
        assert_eq!(told(&bench)?, Alerted::from([failing("a", &target.id, "rejected", 0)]));
    }
    Ok(())
}


#[tokio::test]
async fn the_reason_is_the_first_one_and_a_new_one_is_no_new_alert() -> TestResult {
    let bench = bench();
    let live = live_of(&["a"], vec![level("one")]);
    let mut states = TenantStates::new();
    fail(&bench, &["a/one"], InsertClass::Unavailable);
    rounds(&bench, &live, &mut states, (0, TEN_MINUTES)).await;
    fail(&bench, &["a/one"], InsertClass::Timeout);
    rounds(&bench, &live, &mut states, (TEN_MINUTES + PAUSE, HOUR)).await;
    assert_eq!(told(&bench)?, Alerted::from([failing("a", "one", "unavailable", 0)]));
    Ok(())
}


#[tokio::test]
async fn a_rule_that_fails_on_and_off_is_told_once_an_hour() -> TestResult {
    let bench = bench();
    let live = live_of(&["a"], vec![level("one")]);
    let mut states = TenantStates::new();
    let turn = TEN_MINUTES + PAUSE;
    let mut last = 0;
    for first in (0..HOUR).step_by(turn as usize) {
        fail(&bench, &["a/one"], InsertClass::Timeout);
        rounds(&bench, &live, &mut states, (first, first + TEN_MINUTES - PAUSE)).await;
        pass(&bench, &live, first + TEN_MINUTES, &mut states).await;
        last = first;
        if first + turn < HOUR {
            fail(&bench, &[], InsertClass::Timeout);
            pass(&bench, &live, first + TEN_MINUTES + 1, &mut states).await;
        }
    }
    assert_eq!(told(&bench)?, Alerted::from([failing("a", "one", "timeout", 0)]));
    let end = TEN_MINUTES + HOUR;
    pass(&bench, &live, end - 1, &mut states).await;
    assert_eq!(told(&bench)?.len(), 1);
    pass(&bench, &live, end, &mut states).await;
    let both = Alerted::from([failing("a", "one", "timeout", 0), failing("a", "one", "timeout", last)]);
    assert_eq!(told(&bench)?, both);
    Ok(())
}


#[tokio::test]
async fn a_failure_in_one_tenant_or_of_a_rule_that_left_is_not_told_elsewhere() -> TestResult {
    let bench = bench();
    let mut states = TenantStates::new();
    fail(&bench, &["a/one", "a/gone"], InsertClass::Timeout);
    let before = live_of(&["a", "b"], vec![level("one"), level("gone")]);
    rounds(&bench, &before, &mut states, (0, TEN_MINUTES - PAUSE)).await;
    let after = live_of(&["a", "b"], vec![level("one")]);
    rounds(&bench, &after, &mut states, (TEN_MINUTES, TEN_MINUTES)).await;
    assert_eq!(told(&bench)?, Alerted::from([failing("a", "one", "timeout", 0)]));
    let kept = states.get("a").map(|round| round.failing.len());
    assert_eq!(kept, Some(1));
    Ok(())
}


#[tokio::test]
async fn the_heartbeat_tells_a_store_down_for_all_rules_and_never_one_rule_that_fails() -> TestResult {
    let verdict_of = |asked: &'static [&'static str]| async move {
        let bench = bench();
        let live = live_of(&["a"], vec![level("one"), level("two")]);
        fail(&bench, asked, InsertClass::Unavailable);
        rounds(&bench, &live, &mut TenantStates::new(), (0, TEN_MINUTES)).await;
        let record = *bench.record.lock().map_err(|_poisoned| "poisoned")?;
        Ok::<_, Box<dyn Error>>((round_verdict(&record, Verdict::Reached), told(&bench)?.len()))
    };
    assert_eq!(verdict_of(&["a/one"]).await?, (Verdict::Reached, 1));
    let down = unreached_only(StoreName::ClickHouse);
    assert_eq!(verdict_of(&["a/one", "a/two"]).await?, (down, TWO));
    Ok(())
}


#[test]
fn a_round_where_every_rule_fires_and_fails_has_the_most_firings() -> TestResult {
    let rules = RuleFile {
        rules: (0..MAX_RULES).map(|index| level(&format!("r{index}"))).collect(),
    };
    let scope = core_pg::scope::tenant_scope("a")?;
    let mut states = RoundStates::default();
    let mut firings = Vec::new();
    for second in [0, 1, TEN_MINUTES + 1] {
        let good: SeriesData = vec![(START, FULL)].into();
        let fetch = Fetches {
            series: &|_query| {
                if second == 0 {
                    Ok(good.clone())
                } else {
                    Err(FetchError::Failed(InsertClass::Timeout))
                }
            },
            sets: &|_query| Ok(SetSeries::new()),
        };
        let outcome = evaluate_round(&rules, &scope, START + second, &MetricsRetention::default(), fetch, &mut states)?;
        firings.push(outcome.firings.len());
    }
    assert_eq!(firings, vec![MAX_ROUND_STATES, MAX_ROUND_STATES, MAX_ROUND_STATES + MAX_RULES]);
    const { assert!(MAX_ROUND_STATES + MAX_RULES <= MAX_ROUND_FIRINGS) };
    Ok(())
}


#[test]
fn no_rule_takes_the_id_of_the_alert_of_a_failing_rule() -> TestResult {
    let refused = validate_rule("rules.yaml", &level("metric-alerts.rule_failing"));
    assert!(matches!(refused, Err(RuleError::Invalid { field: "id", .. })), "{refused:?}");
    validate_rule("rules.yaml", &level("metric-alerts.rule_failing2"))?;
    Ok(())
}


#[test]
fn a_rule_without_for_each_is_told_at_each_new_start() -> TestResult {
    let rules = RuleFile { rules: vec![level("one")] };
    let scope = core_pg::scope::tenant_scope("a")?;
    let mut states = RoundStates::default();
    let mut starts = Vec::new();
    for minute in 0..FIVE as u64 {
        let now = START + minute * MINUTE;
        let value = if minute.is_multiple_of(TWO as u64) { FULL } else { EMPTY };
        let fetch = Fetches {
            series: &|_query| Ok(vec![(now, value)].into()),
            sets: &|_query| Ok(SetSeries::new()),
        };
        let outcome = evaluate_round(&rules, &scope, now, &MetricsRetention::default(), fetch, &mut states)?;
        starts.push(outcome.firings.first().map(|firing| firing.since - START));
        assert_eq!(outcome.counts.held, 0);
    }
    assert_eq!(
        starts,
        vec![Some(0), None, Some(TWO as u64 * MINUTE), None, Some(TWO as u64 * TWO as u64 * MINUTE)]
    );
    Ok(())
}
