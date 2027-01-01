use crate::common::types::TestResult;
use crate::fetches::only;
use core_pg::scope::tenant_scope;
use metric_alerts::fetch::{FetchError, NonFiniteBucket, NonFiniteKind, SeriesData};
use metric_alerts::model::{Capacity, Condition, Direction, Rule, RuleFile, Severity};
use metric_alerts::query::MetricQuery;
use metric_alerts::round::{
    evaluate_round, latest_capacity, presence_of, state_key, RoundOutcome, RoundStates, MAX_ROUND_STATES, NON_FINITE_PRESENCE,
};
use metric_alerts::types::{FetchResult, Point};
use siem_schema::metrics::MetricsRetention;
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;


const NOW: u64 = 1_700_000_000;


const STEP: u64 = 60;


const THRESHOLD: f64 = 90.0;


const BREACH: f64 = 95.0;


const CAPACITY_VALUE: f64 = 1000.0;


const FORECAST_WINDOW: u64 = 600;


const FORECAST_POINTS: u64 = 10;


const FORECAST_GROWTH: f64 = 10.0;


const HORIZON: u64 = 6000;


const MIN_CONFIDENCE: f64 = 0.9;


const MIN_POINTS: usize = 5;


const TS_TWO: u64 = 2;


const THREE: usize = 3;


const TWO_RULES: usize = 2;


const SAMPLE: f64 = 5.0;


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


fn bucket(ts: u64, kind: NonFiniteKind) -> NonFiniteBucket {
    NonFiniteBucket { ts, kind }
}


fn data(points: Vec<Point>, non_finite: Vec<NonFiniteBucket>) -> SeriesData {
    SeriesData { points, non_finite }
}


fn rule(id: &str, condition: Condition) -> Rule {
    Rule {
        id: id.to_owned(),
        metric: "disk.used".to_owned(),
        selector: BTreeMap::new(),
        for_each: None,
        except: BTreeMap::new(),
        share_of: None,
        condition,
        hold_for: 0,
        close_after: STEP,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: "https://r.example.org".to_owned(),
    }
}


fn threshold(id: &str, direction: Direction) -> Rule {
    rule(
        id,
        Condition::Threshold {
            direction,
            threshold: THRESHOLD,
            clear: None,
        },
    )
}


fn absence() -> Rule {
    rule("quiet", Condition::Absence { interval: STEP })
}


fn forecast() -> Rule {
    rule(
        "full",
        Condition::Forecast {
            window: FORECAST_WINDOW,
            capacity: Capacity::Metric {
                name: "disk.total".to_owned(),
            },
            horizon: HORIZON,
            min_confidence: MIN_CONFIDENCE,
            min_points: MIN_POINTS,
        },
    )
}


fn param(query: &MetricQuery, name: &str) -> String {
    query
        .params
        .iter()
        .find(|(key, _)| key == name)
        .map_or_else(String::new, |(_, value)| value.clone())
}


fn round(
    rules: Vec<Rule>,
    now: u64,
    states: &mut RoundStates,
    fetch: &dyn Fn(&MetricQuery) -> FetchResult,
) -> Result<RoundOutcome, Box<dyn std::error::Error>> {
    let scope = tenant_scope("a")?;
    Ok(evaluate_round(
        &RuleFile { rules },
        &scope,
        now,
        &MetricsRetention::default(),
        only(fetch),
        states,
    )?)
}


fn recovered() -> RoundStates {
    RoundStates {
        recovered: true,
        ..RoundStates::default()
    }
}


#[test]
fn a_non_finite_bucket_is_never_a_sample() -> TestResult {
    let nan = |_query: &MetricQuery| Ok(data(Vec::new(), vec![bucket(NOW, NonFiniteKind::Undefined)]));
    let below = round(vec![threshold("low", Direction::Below)], NOW, &mut recovered(), &nan)?;
    assert!(below.firings.is_empty(), "NaN read as zero would breach a Below rule");
    let overflow = |_query: &MetricQuery| Ok(data(Vec::new(), vec![bucket(NOW, NonFiniteKind::PositiveOverflow)]));
    let above = round(vec![threshold("high", Direction::Above)], NOW, &mut recovered(), &overflow)?;
    assert!(above.firings.is_empty(), "inf kept as a sample would breach an Above rule");
    let negative = |_query: &MetricQuery| Ok(data(Vec::new(), vec![bucket(NOW, NonFiniteKind::NegativeOverflow)]));
    let low = round(vec![threshold("low", Direction::Below)], NOW, &mut recovered(), &negative)?;
    assert!(low.firings.is_empty());
    assert_eq!(low.counts.evaluated, 1);
    Ok(())
}


#[test]
fn the_finite_points_still_evaluate_beside_a_non_finite_bucket() -> TestResult {
    let mixed = |_query: &MetricQuery| Ok(data(vec![(NOW, BREACH)], vec![bucket(NOW - STEP, NonFiniteKind::Undefined)]));
    let outcome = round(vec![threshold("high", Direction::Above)], NOW, &mut recovered(), &mixed)?;
    assert_eq!(outcome.firings.len(), 1);
    Ok(())
}


#[test]
fn a_non_finite_row_is_presence_for_absence() -> TestResult {
    let only_bad = |_query: &MetricQuery| Ok(data(Vec::new(), vec![bucket(NOW, NonFiniteKind::Undefined)]));
    let outcome = round(vec![absence()], NOW + STEP, &mut recovered(), &only_bad)?;
    assert!(outcome.firings.is_empty(), "a row of any value is presence");
    let nothing = |_query: &MetricQuery| Ok(SeriesData::default());
    let absent = round(vec![absence()], NOW + STEP, &mut recovered(), &nothing)?;
    assert_eq!(absent.firings.len(), 1);
    let rows = presence_of(&absence(), &data(vec![(1, SAMPLE)], vec![bucket(TS_TWO, NonFiniteKind::Undefined)]));
    assert_eq!(rows, vec![(1, SAMPLE), (TS_TWO, NON_FINITE_PRESENCE)]);
    let threshold_rows = presence_of(
        &threshold("t", Direction::Above),
        &data(vec![(1, SAMPLE)], vec![bucket(TS_TWO, NonFiniteKind::Undefined)]),
    );
    assert_eq!(threshold_rows, vec![(1, SAMPLE)]);
    Ok(())
}


#[test]
fn held_since_counts_non_finite_rows() -> TestResult {
    let rule_key = state_key(&absence());
    let mut states = recovered();
    states.candidates.insert(rule_key, NOW);
    let after = |_query: &MetricQuery| Ok(data(Vec::new(), vec![bucket(NOW + 1, NonFiniteKind::Undefined)]));
    let outcome = round(vec![absence()], NOW + STEP, &mut states, &after)?;
    assert!(outcome.firings.is_empty(), "a row after since means the outage did not hold");
    Ok(())
}


fn growing_with(capacity: SeriesData) -> impl Fn(&MetricQuery) -> FetchResult {
    move |query| {
        Ok(if param(query, "metric") == "disk.total" {
            capacity.clone()
        } else {
            (0..=FORECAST_POINTS)
                .map(|step| (NOW - FORECAST_WINDOW + step * STEP, FORECAST_GROWTH * step as f64))
                .collect::<Vec<Point>>()
                .into()
        })
    }
}


#[test]
fn a_non_finite_latest_capacity_is_missing() -> TestResult {
    let finite = growing_with(data(vec![(NOW, CAPACITY_VALUE)], Vec::new()));
    let control = round(vec![forecast()], NOW, &mut recovered(), &finite)?;
    assert_eq!((control.firings.len(), control.counts.capacity_missing), (1, 0));
    let latest_bad = growing_with(data(vec![(NOW - STEP, CAPACITY_VALUE)], vec![bucket(NOW, NonFiniteKind::Undefined)]));
    let missing = round(vec![forecast()], NOW, &mut recovered(), &latest_bad)?;
    assert_eq!((missing.firings.len(), missing.counts.capacity_missing), (0, 1));
    let older_bad = growing_with(data(vec![(NOW, CAPACITY_VALUE)], vec![bucket(NOW - STEP, NonFiniteKind::Undefined)]));
    let used = round(vec![forecast()], NOW, &mut recovered(), &older_bad)?;
    assert_eq!((used.firings.len(), used.counts.capacity_missing), (1, 0));
    assert_eq!(latest_capacity(&data(vec![(1, SAMPLE)], vec![bucket(1, NonFiniteKind::Undefined)])), None);
    assert_eq!(latest_capacity(&data(Vec::new(), vec![bucket(1, NonFiniteKind::Undefined)])), None);
    assert_eq!(
        latest_capacity(&data(vec![(TS_TWO, SAMPLE)], vec![bucket(1, NonFiniteKind::Undefined)])),
        Some(SAMPLE)
    );
    Ok(())
}


#[test]
fn non_finite_buckets_are_counted_per_round() -> TestResult {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    let fetch = |query: &MetricQuery| {
        let bad = match param(query, "metric").as_str() {
            "m.two" => vec![bucket(NOW, NonFiniteKind::Undefined), bucket(NOW - STEP, NonFiniteKind::PositiveOverflow)],
            "m.one" => vec![bucket(NOW, NonFiniteKind::NegativeOverflow)],
            _ => Vec::new(),
        };
        Ok(data(Vec::new(), bad))
    };
    let named = |id: &str, metric: &str| Rule {
        metric: metric.to_owned(),
        ..threshold(id, Direction::Above)
    };
    let rules = vec![named("a", "m.two"), named("b", "m.one"), named("c", "m.none")];
    let outcome = tracing::dispatcher::with_default(&dispatch, || round(rules, NOW, &mut recovered(), &fetch))?;
    assert_eq!(
        (
            outcome.counts.non_finite_buckets,
            outcome.counts.non_finite_rules,
            outcome.counts.evaluated
        ),
        (THREE, TWO_RULES, THREE)
    );
    let logged = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    let lines: Vec<&str> = logged.lines().filter(|line| line.contains("round faults")).collect();
    assert_eq!(lines.len(), 1, "{logged}");
    assert!(
        lines
            .iter()
            .all(|line| line.contains("non_finite_buckets=3") && line.contains("non_finite_rules=2")),
        "{logged}"
    );
    let quiet = tracing::dispatcher::with_default(&dispatch, || {
        round(vec![threshold("d", Direction::Above)], NOW, &mut recovered(), &|_query| {
            Ok(SeriesData::default())
        })
    })?;
    assert_eq!((quiet.counts.non_finite_buckets, quiet.counts.non_finite_rules), (0, 0));
    let after = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    assert_eq!(after.lines().filter(|line| line.contains("round faults")).count(), 1, "{after}");
    Ok(())
}


/// Each fault alone, a failed read or a rule past the cap, is in the log of its round.
#[test]
fn a_failed_read_alone_and_a_skipped_rule_alone_are_logged() -> TestResult {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    let one = vec![threshold("a", Direction::Above)];
    let past_cap: Vec<Rule> = (0..=MAX_ROUND_STATES)
        .map(|index| threshold(&format!("r{index}"), Direction::Above))
        .collect();
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        round(one, NOW, &mut recovered(), &|_query| Err(FetchError::User))?;
        round(past_cap, NOW, &mut recovered(), &|_query| Ok(SeriesData::default()))?;
        Ok(())
    })?;
    let logged = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    let lines: Vec<&str> = logged
        .lines()
        .filter_map(|line| line.split_once("round faults "))
        .map(|(_, counts)| counts)
        .collect();
    let nothing_else = "non_finite_buckets=0 non_finite_rules=0 capacity_missing=0";
    assert_eq!(
        lines,
        [format!("failed=1 skipped=0 {nothing_else}"), format!("failed=0 skipped=1 {nothing_else}")]
    );
    Ok(())
}
