use crate::common::types::TestResult;
use crate::fetches::only;
use core_audit::log::open_file_log;
use core_config::error::ConfigError;
use core_config::parse::parse_document;
use core_config::reload::{current_config, reload, ReloadOutcome};
use core_pg::scope::tenant_scope;
use metric_alerts::baseline::{
    bucket_of, bucket_stats, clean, median, score_baseline, scored_of, scores, season_seconds, stat_of, BucketStat, Shape, EPOCH_HOURS_AFTER_MONDAY,
    HISTORY_STEP_SECONDS, HOURS_PER_DAY, HOURS_PER_WEEK,
};
use metric_alerts::error::RuleError;
use metric_alerts::evaluate::{evaluate_with_capacity, Inputs};
use metric_alerts::fetch::{FetchError, SeriesData, MAX_FETCH_POINTS};
use metric_alerts::model::{Condition, Direction, Rule, RuleFile, Season, Severity};
use metric_alerts::query::{baseline_sql, parse_tenant_id, rule_sql, window_and_step, MetricQuery};
use metric_alerts::recover::needs_recovery;
use metric_alerts::round::{evaluate_round, RoundStates};
use metric_alerts::rules::{parse_rules, validate_rule, MAX_FIT_POINTS};
use metric_alerts::serve::boxed_reload_audit;
use metric_alerts::service::{guarded_fetch, open_rules, MIN_ROUND_SECONDS};
use metric_alerts::state::AlertState;
use metric_alerts::types::{BucketStats, FetchResult, Point};
use metric_alerts::windows::{evaluate_in_windows_with, since_breach, TenantWindows, WindowScope};
use siem_ingest::error::InsertClass;
use siem_schema::error::SchemaError;
use siem_schema::metrics::{MetricsRetention, MetricsTable};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;


const DAY0: u64 = 1_699_920_000;


const DAY: u64 = 86_400;


const HOUR: u64 = 3_600;


const MINUTE: u64 = 60;


const TWO_MINUTES: u64 = 120;


const TWO_HOURS: u64 = 7_200;


const HISTORY_DAYS: u64 = 5;


const TWO_DAYS_COUNT: u64 = 2;


const FIVE_DAYS: u64 = 432_000;


const TWO_DAYS_SECONDS: u64 = 172_800;


const HOLD: u64 = 120;


const LOW_HOUR_OFFSET: u64 = 10_800;


const HIGH_HOUR_OFFSET: u64 = 54_000;


const NOISE: [f64; 5] = [0.0, 1.0, 2.0, 0.0, 1.0];


const SPIKE: f64 = 50.0;


const MIN_SAMPLES: usize = 3;


const MIN_SCALE: f64 = 0.5;


const DEVIATIONS: f64 = 3.0;


const MONDAY: u64 = 1_699_833_600;


const WEEK: u64 = 604_800;


const TWO_WEEKS: u64 = 1_209_600;


const THREE_WEEKS: u64 = 1_814_400;


const MAX_DAYS_HISTORY: u64 = 2_592_000;


const TOO_LONG: u64 = 2_678_400;


const OVER_MAX_SAMPLES: usize = MAX_FIT_POINTS + 1;


const RULE_COUNT: usize = 1000;


const TWO_FETCHES_PER_RULE: usize = 2;


const FILE: &str = "rules.yaml";


const NOW_LOW: u64 = DAY0 + HISTORY_DAYS * DAY + LOW_HOUR_OFFSET + HOLD;


const NOW_HIGH: u64 = DAY0 + HISTORY_DAYS * DAY + HIGH_HOUR_OFFSET + HOLD;


const TENANT_A: &str = "a";


const TENANT_B: &str = "b";


const THREE: usize = 3;


const TWO: usize = 2;


const LOW_BASE: f64 = 10.0;


const HIGH_BASE: f64 = 50.0;


const HUGE: f64 = 1.0e308;


const ZERO_F: f64 = 0.0;


const ONE_F: f64 = 1.0;


const TWO_F: f64 = 2.0;


const THREE_F: f64 = 3.0;


const FOUR_F: f64 = 4.0;


const NINE_F: f64 = 9.0;


const TWELVE_F: f64 = 12.0;


const NINETY_NINE_F: f64 = 99.0;


const MAD_SCALE: f64 = 1.4826;


const TOLERANCE: f64 = 1.0e-9;


const ALL_FIVE: [f64; 5] = [0.0, 1.0, 1.0, 2.0, 0.0];


const FLAT_THREE: [f64; 3] = [10.0, 10.0, 10.0];


const TOO_LONG_TENANT: usize = 65;


const WINDOW_STEPS: u64 = 3;


const MIDDLE_HOUR_BUCKET: u64 = 15;


const FIRST_LOW_BUCKET: u64 = 3;


const TS_FIRST: u64 = 10;


const TS_SECOND: u64 = 30;


const MESSY_TS: [u64; 6] = [30, 10, 10, 20, 40, 50];


const MESSY_VALUES: [f64; 6] = [3.0, 1.0, 2.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY];


pub fn day_history(days: u64) -> Vec<Point> {
    (0..days)
        .flat_map(|day| {
            (0..HOURS_PER_DAY).map(move |hour| {
                let base = if hour < HOURS_PER_DAY / TWO as u64 { LOW_BASE } else { HIGH_BASE };
                let noise = NOISE.get(day as usize % NOISE.len()).copied().unwrap_or(ZERO_F);
                (DAY0 + day * DAY + hour * HOUR, base + noise)
            })
        })
        .collect()
}


pub fn rule_with(condition: Condition) -> Rule {
    Rule {
        id: "cpu-baseline".to_owned(),
        metric: "host.cpu".to_owned(),
        selector: BTreeMap::from([("host".to_owned(), "web'`\n{x:String}".to_owned())]),
        for_each: None,
        except: BTreeMap::new(),
        share_of: None,
        condition,
        hold_for: HOLD,
        close_after: HOUR,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: "https://r.example.org".to_owned(),
    }
}


pub fn baseline(season: Season, direction: Direction, history: u64) -> Condition {
    Condition::Baseline {
        season,
        direction,
        history,
        deviations: DEVIATIONS,
        clear: None,
        min_samples: MIN_SAMPLES,
        min_scale: MIN_SCALE,
    }
}


pub fn day_rule() -> Rule {
    rule_with(baseline(Season::Day, Direction::Above, FIVE_DAYS))
}


pub fn condition_text(season: &str, history: u64, deviations: &str, clear: &str, samples: usize, scale: &str) -> String {
    format!(
        "{{kind: baseline, season: {season}, direction: above, history: {history}, deviations: {deviations}{clear}, min_samples: {samples}, min_scale: {scale}}}"
    )
}


pub fn file_text(condition: &str) -> String {
    format!("rules:\n  - id: a\n    metric: cpu\n    condition: {condition}\n    close_after: 60\n    severity: high\n    runbook: https://r.example.org\n")
}


pub fn invalid_field(condition: &str) -> Option<&'static str> {
    match parse_rules(&mut file_text(condition).as_bytes(), FILE) {
        Err(RuleError::Invalid { field, .. }) => Some(field),
        _ => None,
    }
}


#[test]
fn bounds_accept_the_edges() -> TestResult {
    let edges = [
        condition_text("day", TWO_DAYS_SECONDS, "3", "", TWO, "0.5"),
        condition_text("week", TWO_WEEKS, "3", ", clear: -2", THREE, "0.5"),
        condition_text("week", MAX_DAYS_HISTORY, "1000", ", clear: 1000", MAX_FIT_POINTS, "0.001"),
    ];
    edges.iter().try_for_each(|text| {
        parse_rules(&mut file_text(text).as_bytes(), FILE)
            .map(|_| ())
            .map_err(|error| format!("{text}: {error}"))
    })?;
    Ok(())
}


#[test]
fn bounds_refuse_each_violation_by_field_name() -> TestResult {
    let refused = [
        condition_text("day", TWO_DAYS_SECONDS - 1, "3", "", THREE, "0.5"),
        condition_text("week", TWO_WEEKS - 1, "3", "", THREE, "0.5"),
        condition_text("week", TOO_LONG, "3", "", THREE, "0.5"),
        condition_text("day", FIVE_DAYS, "0", "", THREE, "0.5"),
        condition_text("day", FIVE_DAYS, "-1", "", THREE, "0.5"),
        condition_text("day", FIVE_DAYS, "1000.5", "", THREE, "0.5"),
        condition_text("day", FIVE_DAYS, "3", ", clear: 3.5", THREE, "0.5"),
        condition_text("day", FIVE_DAYS, "3", "", 0, "0.5"),
        condition_text("day", FIVE_DAYS, "3", "", 1, "0.5"),
        condition_text("day", FIVE_DAYS, "3", "", OVER_MAX_SAMPLES, "0.5"),
        condition_text("day", FIVE_DAYS, "3", "", THREE, "0"),
        condition_text("day", FIVE_DAYS, "3", "", THREE, "-1"),
    ];
    refused.iter().try_for_each(|text| {
        (invalid_field(text) == Some("condition"))
            .then_some(())
            .ok_or_else(|| format!("accepted: {text}"))
    })?;
    Ok(())
}


#[test]
fn a_refusal_names_the_rule_and_field_never_the_value() -> TestResult {
    let text = condition_text("week", TOO_LONG, "3", "", THREE, "0.5");
    let message = parse_rules(&mut file_text(&text).as_bytes(), FILE)
        .err()
        .map(|error| error.to_string())
        .ok_or("accepted")?;
    assert_eq!(message, "rules.yaml: rule `a`: invalid `condition`");
    assert!(!message.contains(&TOO_LONG.to_string()));
    Ok(())
}


#[test]
fn non_finite_numbers_in_code_are_refused() -> TestResult {
    let nan = f64::NAN;
    let infinite = f64::INFINITY;
    let make = |deviations: f64, clear: Option<f64>, min_scale: f64| Condition::Baseline {
        season: Season::Day,
        direction: Direction::Above,
        history: FIVE_DAYS,
        deviations,
        clear,
        min_samples: MIN_SAMPLES,
        min_scale,
    };
    let refused = [
        make(nan, None, MIN_SCALE),
        make(infinite, None, MIN_SCALE),
        make(DEVIATIONS, Some(nan), MIN_SCALE),
        make(DEVIATIONS, Some(f64::NEG_INFINITY), MIN_SCALE),
        make(DEVIATIONS, None, nan),
        make(DEVIATIONS, None, infinite),
    ];
    refused
        .into_iter()
        .try_for_each(|condition| validate_rule(FILE, &rule_with(condition)).err().map(|_| ()).ok_or("accepted"))?;
    assert!(validate_rule(FILE, &day_rule()).is_ok());
    Ok(())
}


#[test]
fn an_unknown_key_or_season_is_a_parse_error() -> TestResult {
    let extra = condition_text("day", FIVE_DAYS, "3", "", THREE, "0.5").replace("min_scale", "extra: 1, min_scale");
    let season = condition_text("month", FIVE_DAYS, "3", "", THREE, "0.5");
    [extra, season].iter().try_for_each(|text| {
        matches!(parse_rules(&mut file_text(text).as_bytes(), FILE), Err(RuleError::Config(_)))
            .then_some(())
            .ok_or("accepted")
    })?;
    Ok(())
}


#[test]
fn buckets_are_utc_hours_from_monday() -> TestResult {
    assert_eq!(bucket_of(Season::Week, MONDAY), 0);
    assert_eq!(bucket_of(Season::Week, MONDAY + HOUR), 1);
    assert_eq!(bucket_of(Season::Week, MONDAY + WEEK - 1), HOURS_PER_WEEK - 1);
    assert_eq!(bucket_of(Season::Week, MONDAY + WEEK), 0);
    assert_eq!(bucket_of(Season::Week, 0), EPOCH_HOURS_AFTER_MONDAY);
    assert_eq!(bucket_of(Season::Day, DAY0), 0);
    assert_eq!(bucket_of(Season::Day, DAY0 + HIGH_HOUR_OFFSET + HOUR - 1), MIDDLE_HOUR_BUCKET);
    assert_eq!(season_seconds(Season::Day), DAY);
    assert_eq!(season_seconds(Season::Week), WEEK);
    Ok(())
}


#[test]
fn the_median_of_each_parity() -> TestResult {
    assert_eq!(median(&[]), None);
    assert_eq!(median(&[FOUR_F]), Some(FOUR_F));
    assert_eq!(median(&[ONE_F, THREE_F]), Some(TWO_F));
    assert_eq!(median(&[ONE_F, TWO_F, NINE_F]), Some(TWO_F));
    Ok(())
}


#[test]
fn stats_use_the_mad_and_the_floor() -> TestResult {
    let spread = stat_of(&ALL_FIVE, MIN_SCALE).ok_or("no stat")?;
    assert_eq!(spread.median, ONE_F);
    assert!((spread.scale - MAD_SCALE).abs() < TOLERANCE);
    let flat = stat_of(&FLAT_THREE, TWO_F).ok_or("no stat")?;
    assert_eq!((flat.median, flat.scale), (LOW_BASE, TWO_F));
    assert_eq!(stat_of(&[], TWO_F), None);
    Ok(())
}


#[test]
fn clean_drops_non_finite_and_duplicate_timestamps_and_sorts() -> TestResult {
    let points: Vec<Point> = MESSY_TS.iter().copied().zip(MESSY_VALUES).collect();
    let (kept, dropped) = clean(&points);
    assert_eq!(kept, vec![(TS_FIRST, TWO_F), (TS_SECOND, THREE_F)]);
    assert_eq!(dropped, THREE + 1);
    Ok(())
}


#[test]
fn a_duplicated_history_hour_counts_once_toward_min_samples() -> TestResult {
    let (history, _) = clean(&[(DAY0, LOW_BASE), (DAY0, LOW_BASE), (DAY0 + DAY, LOW_BASE)]);
    assert!(bucket_stats(Season::Day, &history, THREE, MIN_SCALE).is_empty());
    assert_eq!(bucket_stats(Season::Day, &history, TWO, MIN_SCALE).len(), 1);
    Ok(())
}


#[test]
fn learning_samples_are_counted_and_not_scored() -> TestResult {
    let stats: BucketStats = BTreeMap::from([(
        0,
        BucketStat {
            median: LOW_BASE,
            scale: ONE_F,
        },
    )]);
    let recent = [(DAY0, TWELVE_F), (DAY0 + HOUR, NINETY_NINE_F), (DAY0 + TWO_HOURS, NINETY_NINE_F)];
    let scored = scores(Season::Day, &recent, &stats, Direction::Above);
    assert_eq!(scored.scores, vec![(DAY0, TWO_F)]);
    assert_eq!((scored.learning, scored.dropped), (TWO, 0));
    let below = scores(Season::Day, &recent, &stats, Direction::Below);
    assert_eq!(below.scores, vec![(DAY0, -TWO_F)]);
    Ok(())
}


#[test]
fn an_overflowing_score_is_dropped_and_counted() -> TestResult {
    let stats: BucketStats = BTreeMap::from([(0, BucketStat { median: -HUGE, scale: ONE_F })]);
    let scored = scores(Season::Day, &[(DAY0, HUGE)], &stats, Direction::Above);
    assert_eq!((scored.scores.len(), scored.dropped, scored.learning), (0, 1, 0));
    Ok(())
}


#[test]
fn a_hostile_history_and_series_are_cleaned_counted_and_bounded() -> TestResult {
    let shape = Shape {
        season: Season::Day,
        direction: Direction::Above,
        min_samples: MIN_SAMPLES,
        min_scale: MIN_SCALE,
    };
    let history: Vec<Point> = (0..MAX_FETCH_POINTS as u64)
        .map(|index| (DAY0 + (index % DAY) * HOUR, f64::NAN))
        .collect();
    let recent: Vec<Point> = (0..MAX_FETCH_POINTS as u64).map(|index| (DAY0 + index, SPIKE)).collect();
    let scored = score_baseline(&shape, &recent, &history);
    assert_eq!(scored.scores.len(), 0);
    assert_eq!(scored.learning, recent.len());
    assert_eq!(scored.dropped, history.len());
    let other = rule_with(Condition::Absence { interval: MINUTE }).condition;
    assert_eq!(scored_of(&other, &recent, &history), Default::default());
    Ok(())
}


#[test]
fn a_learning_sample_never_resets_a_breach() -> TestResult {
    let history: Vec<Point> = day_history(HISTORY_DAYS)
        .into_iter()
        .filter(|point| bucket_of(Season::Day, point.0) == FIRST_LOW_BUCKET)
        .collect();
    let start = DAY0 + HISTORY_DAYS * DAY + LOW_HOUR_OFFSET + HOUR - MINUTE;
    let series = [(start, SPIKE), (start + MINUTE, SPIKE), (start + TWO_MINUTES, SPIKE)];
    let inputs = Inputs {
        capacity: None,
        history: &history,
    };
    let state = evaluate_with_capacity(&day_rule(), &series, &inputs, &AlertState::Inactive, start + TWO_MINUTES);
    assert_eq!(state, AlertState::Firing { since: start });
    Ok(())
}


#[test]
fn a_baseline_without_history_never_fires() -> TestResult {
    let series = [(NOW_LOW - HOLD, SPIKE), (NOW_LOW, SPIKE)];
    let state = evaluate_with_capacity(&day_rule(), &series, &Inputs::default(), &AlertState::Inactive, NOW_LOW);
    assert_eq!(state, AlertState::Inactive);
    Ok(())
}


#[test]
fn the_recent_window_is_threshold_like() -> TestResult {
    assert_eq!(window_and_step(&day_rule()), (HOLD + MINUTE, MINUTE));
    Ok(())
}


pub fn param(query: &MetricQuery, name: &str) -> String {
    query
        .params
        .iter()
        .find(|(key, _)| key == name)
        .map_or_else(String::new, |(_, value)| value.clone())
}


pub fn history_query(tenant: &str, now: u64, settings: &MetricsRetention) -> Result<MetricQuery, Box<dyn std::error::Error>> {
    baseline_sql(&day_rule(), &parse_tenant_id(tenant)?, now, settings)?.ok_or_else(|| "no history query".into())
}


#[test]
fn the_history_query_ends_before_the_recent_window_and_reads_hours() -> TestResult {
    let query = history_query(TENANT_A, NOW_LOW, &MetricsRetention::default())?;
    let recent = rule_sql(&day_rule(), &parse_tenant_id(TENANT_A)?, NOW_LOW, &MetricsRetention::default())?;
    let to: u64 = param(&query, "to").parse()?;
    let from: u64 = param(&query, "from").parse()?;
    let recent_from: u64 = param(&recent, "from").parse()?;
    assert_eq!(query.table, MetricsTable::Hour);
    assert_eq!(recent.table, MetricsTable::Raw);
    assert_eq!(to + HISTORY_STEP_SECONDS, recent_from);
    assert_eq!(to - from, FIVE_DAYS);
    assert!(query.sql.contains("anyLast(`value_last`)"));
    assert_eq!(param(&recent, "to"), NOW_LOW.to_string());
    Ok(())
}


#[test]
fn only_a_baseline_rule_has_a_history_query() -> TestResult {
    let mut other = day_rule();
    other.condition = Condition::Absence { interval: MINUTE };
    assert_eq!(
        baseline_sql(&other, &parse_tenant_id(TENANT_A)?, NOW_LOW, &MetricsRetention::default())?,
        None
    );
    Ok(())
}


#[test]
fn both_queries_filter_the_tenant_as_a_parameter_and_hold_no_selector_text() -> TestResult {
    let settings = MetricsRetention::default();
    let rule = day_rule();
    let mut queries = Vec::new();
    for tenant in [TENANT_A, TENANT_B] {
        queries.push((history_query(tenant, NOW_LOW, &settings)?, tenant));
        queries.push((rule_sql(&rule, &parse_tenant_id(tenant)?, NOW_LOW, &settings)?, tenant));
    }
    queries.iter().try_for_each(|(query, tenant)| {
        let tenant_ok =
            param(query, "tenant") == *tenant && query.sql.contains("`tenant` = {tenant:String}") && !query.sql.contains(&format!("'{tenant}'"));
        let selector_ok = ["web", "{x:String}"].iter().all(|text| !query.sql.contains(text)) && param(query, "label_value_0") == "web'`\n{x:String}";
        (tenant_ok && selector_ok).then_some(()).ok_or("tenant or selector in the text")
    })?;
    let owners: Vec<String> = queries.iter().map(|(query, _)| param(query, "tenant")).collect();
    assert_eq!(owners, vec!["a", "a", "b", "b"]);
    Ok(())
}


#[test]
fn a_tenant_outside_core_pgs_grammar_is_refused() -> TestResult {
    assert!(parse_tenant_id("-x").is_err());
    assert!(parse_tenant_id(&"a".repeat(TOO_LONG_TENANT)).is_err());
    Ok(())
}


#[test]
fn a_retention_that_does_not_cover_the_history_is_a_named_fault_never_a_coarser_tier() -> TestResult {
    let mut settings = MetricsRetention::default();
    settings.raw.days = 1;
    settings.minute.days = 1;
    settings.hour.days = TWO_DAYS_COUNT as u32;
    settings.day.days = TWO_DAYS_COUNT as u32;
    let refused = baseline_sql(&day_rule(), &parse_tenant_id(TENANT_A)?, NOW_LOW, &settings);
    assert!(matches!(refused, Err(RuleError::Schema(SchemaError::NoMetricsTable(..)))));
    Ok(())
}


pub fn answer(history: Vec<Point>, recent: Vec<Point>) -> impl Fn(&MetricQuery) -> FetchResult {
    move |query| {
        Ok(if query.table == MetricsTable::Hour {
            history.clone().into()
        } else {
            recent.clone().into()
        })
    }
}


pub fn recent_at(now: u64, value: f64) -> Vec<Point> {
    vec![(now - HOLD, value), (now - MINUTE, value), (now, value)]
}


pub fn round_of(
    rules: &RuleFile,
    now: u64,
    fetch: &dyn Fn(&MetricQuery) -> FetchResult,
    states: &mut RoundStates,
) -> Result<metric_alerts::round::RoundOutcome, Box<dyn std::error::Error>> {
    Ok(evaluate_round(
        rules,
        &tenant_scope(TENANT_A)?,
        now,
        &MetricsRetention::default(),
        only(fetch),
        states,
    )?)
}


#[test]
fn a_round_fires_a_spike_and_not_the_same_value_at_its_normal_hour() -> TestResult {
    let rules = RuleFile { rules: vec![day_rule()] };
    let low = answer(day_history(HISTORY_DAYS), recent_at(NOW_LOW, SPIKE));
    let high = answer(day_history(HISTORY_DAYS), recent_at(NOW_HIGH, SPIKE));
    let fired = round_of(&rules, NOW_LOW, &low, &mut RoundStates::default())?;
    let quiet = round_of(&rules, NOW_HIGH, &high, &mut RoundStates::default())?;
    assert_eq!(fired.firings.len(), 1);
    assert_eq!(fired.firings.first().map(|firing| firing.since), Some(NOW_LOW - HOLD));
    assert!(quiet.firings.is_empty());
    assert_eq!((fired.counts.baseline_learning, fired.counts.baseline_dropped), (0, 0));
    Ok(())
}


#[test]
fn a_round_issues_the_recent_query_then_the_history_query() -> TestResult {
    let seen = RefCell::new(Vec::new());
    let fetch = |query: &MetricQuery| -> FetchResult {
        seen.borrow_mut().push(query.table);
        Ok(SeriesData::default())
    };
    round_of(&RuleFile { rules: vec![day_rule()] }, NOW_LOW, &fetch, &mut RoundStates::default())?;
    assert_eq!(*seen.borrow(), vec![MetricsTable::Raw, MetricsTable::Hour]);
    Ok(())
}


#[test]
fn too_few_history_samples_are_counted_as_learning_and_never_fire() -> TestResult {
    let rules = RuleFile { rules: vec![day_rule()] };
    let fetch = answer(day_history(TWO_DAYS_COUNT), recent_at(NOW_LOW, SPIKE));
    let outcome = round_of(&rules, NOW_LOW, &fetch, &mut RoundStates::default())?;
    assert!(outcome.firings.is_empty());
    assert_eq!(outcome.counts.baseline_learning, THREE);
    assert_eq!(outcome.counts.evaluated, 1);
    Ok(())
}


#[test]
fn a_hostile_series_is_dropped_counted_and_the_round_goes_on() -> TestResult {
    let mut recent = recent_at(NOW_LOW, SPIKE);
    recent.push((NOW_LOW + 1, f64::NAN));
    recent.reverse();
    let mut history = day_history(HISTORY_DAYS);
    history.push((DAY0, f64::INFINITY));
    history.push((DAY0, f64::NAN));
    let outcome = round_of(
        &RuleFile { rules: vec![day_rule()] },
        NOW_LOW,
        &answer(history, recent),
        &mut RoundStates::default(),
    )?;
    assert_eq!(outcome.firings.len(), 1);
    assert_eq!(outcome.counts.baseline_dropped, THREE);
    Ok(())
}


#[test]
fn a_failed_history_fetch_keeps_the_state_and_is_counted_by_class() -> TestResult {
    let rules = RuleFile { rules: vec![day_rule()] };
    let mut states = RoundStates::default();
    let working = answer(day_history(HISTORY_DAYS), recent_at(NOW_LOW, SPIKE));
    round_of(&rules, NOW_LOW, &working, &mut states)?;
    let before = states.states.clone();
    let failing = |query: &MetricQuery| -> FetchResult {
        if query.table == MetricsTable::Hour {
            Err(FetchError::Failed(InsertClass::Unavailable))
        } else {
            Ok(recent_at(NOW_LOW, SPIKE).into())
        }
    };
    let outcome = round_of(&rules, NOW_LOW, &failing, &mut states)?;
    assert_eq!(outcome.counts.fetch_failures.get("unavailable"), Some(&1));
    assert_eq!(outcome.counts.evaluated, 0);
    assert_eq!(states.states, before);
    assert_eq!(outcome.firings.len(), 1);
    Ok(())
}


#[test]
fn a_restart_mid_breach_resumes_as_for_a_threshold_rule() -> TestResult {
    let rule = day_rule();
    assert!(!needs_recovery(&rule));
    let rules = RuleFile { rules: vec![rule] };
    let fetch = answer(day_history(HISTORY_DAYS), recent_at(NOW_LOW, SPIKE));
    let outcome = round_of(&rules, NOW_LOW, &fetch, &mut RoundStates::default())?;
    assert_eq!(outcome.counts.evaluated, 1);
    assert_eq!(outcome.firings.first().map(|firing| firing.since), Some(NOW_LOW - HOLD));
    Ok(())
}


#[test]
fn a_thousand_baseline_rules_make_two_thousand_fetches_each_behind_the_stop_flag() -> TestResult {
    let rules = RuleFile {
        rules: (0..RULE_COUNT)
            .map(|index| Rule {
                id: format!("r{index}"),
                ..day_rule()
            })
            .collect(),
    };
    let calls = Cell::new(0);
    let stop = AtomicBool::new(false);
    let fetch = |_query: &MetricQuery| -> FetchResult {
        calls.set(calls.get() + 1);
        Ok(SeriesData::default())
    };
    let guarded = |query: &MetricQuery| guarded_fetch(&stop, &fetch, query);
    round_of(&rules, NOW_LOW, &guarded, &mut RoundStates::default())?;
    assert_eq!(calls.get(), RULE_COUNT * TWO_FETCHES_PER_RULE);
    Ok(())
}


#[test]
fn a_stop_set_between_the_recent_and_the_history_fetch_sends_no_history_query() -> TestResult {
    let stop = Arc::new(AtomicBool::new(false));
    let calls = Cell::new(0);
    let fetch = |_query: &MetricQuery| -> FetchResult {
        calls.set(calls.get() + 1);
        stop.store(true, Ordering::SeqCst);
        Ok(recent_at(NOW_LOW, SPIKE).into())
    };
    let guarded = |query: &MetricQuery| guarded_fetch(&stop, &fetch, query);
    let mut states = RoundStates::default();
    let outcome = round_of(&RuleFile { rules: vec![day_rule()] }, NOW_LOW, &guarded, &mut states)?;
    assert_eq!(calls.get(), 1);
    assert_eq!(outcome.counts.fetch_failures.get("stopped"), Some(&1));
    assert!(outcome.firings.is_empty());
    assert_eq!(outcome.counts.evaluated, 0);
    Ok(())
}


pub fn window_set(start: u64, end: u64) -> Result<Vec<TenantWindows>, Box<dyn std::error::Error>> {
    let stamp = |seconds: u64| -> Result<String, Box<dyn std::error::Error>> {
        Ok(chrono::DateTime::from_timestamp(i64::try_from(seconds)?, 0).ok_or("time")?.to_rfc3339())
    };
    let text = format!(
        "- tenant: {TENANT_A}\n  windows:\n    - {{name: m, assets: [host1], author: a, reason: r, starts_at: \"{}\", ends_at: \"{}\"}}\n",
        stamp(start)?,
        stamp(end)?
    );
    Ok(parse_document(&text, "windows")?)
}


#[test]
fn a_maintenance_window_holds_a_baseline_breach_like_a_threshold_one() -> TestResult {
    let history = day_history(HISTORY_DAYS);
    let inputs = Inputs {
        capacity: None,
        history: &history,
    };
    let labels = BTreeMap::from([("asset".to_owned(), "host1".to_owned())]);
    let start = NOW_LOW - HOLD;
    let end = start + TWO_MINUTES;
    let sets = window_set(start, end)?;
    let scope = WindowScope {
        tenant: TENANT_A,
        labels: &labels,
        sets: &sets,
    };
    let series: Vec<Point> = (0..=WINDOW_STEPS).map(|step| (start + step * MINUTE, SPIKE)).collect();
    let rule = day_rule();
    let inside = evaluate_in_windows_with(&rule, &series, &inputs, &AlertState::Inactive, start + MINUTE, &scope)?;
    assert!(inside.suppressed);
    assert_eq!(inside.state, AlertState::Pending { since: end });
    let after_scope = WindowScope {
        tenant: TENANT_A,
        labels: &labels,
        sets: &[],
    };
    let pending = AlertState::Pending { since: end };
    let fired = evaluate_in_windows_with(&rule, &series, &inputs, &pending, end + HOLD, &after_scope)?;
    assert_eq!(fired.state, AlertState::Firing { since: end });
    Ok(())
}


#[test]
fn a_pending_baseline_drops_series_samples_before_its_start() -> TestResult {
    let series = [(1, SPIKE), (TS_FIRST, SPIKE), (TS_SECOND, SPIKE)];
    let kept = since_breach(&day_rule(), &series, &AlertState::Pending { since: TS_FIRST });
    assert_eq!(kept, vec![(TS_FIRST, SPIKE), (TS_SECOND, SPIKE)]);
    Ok(())
}


#[test]
fn a_reload_adds_a_baseline_rule_and_an_invalid_one_keeps_the_old_rules() -> TestResult {
    let dir = tempfile::tempdir()?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let path = dir.path().join("rules.yaml");
    fs::write(&path, file_text("{kind: absence, interval: 20}"))?;
    let engine = open_rules(&path, Box::new(|| MIN_ROUND_SECONDS), boxed_reload_audit(&log))?;
    let good = condition_text("day", FIVE_DAYS, "3", "", THREE, "0.5");
    fs::write(&path, file_text(&good))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
    let loaded = current_config(&engine);
    assert!(matches!(
        loaded.rules.first().map(|rule| &rule.condition),
        Some(Condition::Baseline { .. })
    ));
    let fetch = answer(day_history(HISTORY_DAYS), recent_at(NOW_LOW, SPIKE));
    let outcome = round_of(&loaded, NOW_LOW, &fetch, &mut RoundStates::default())?;
    assert_eq!(outcome.firings.len(), 1);
    fs::write(&path, file_text(&condition_text("day", FIVE_DAYS, "0", "", THREE, "0.5")))?;
    assert!(matches!(reload(&engine), ReloadOutcome::Refused { .. }));
    assert!(matches!(
        current_config(&engine).rules.first().map(|rule| &rule.condition),
        Some(Condition::Baseline { deviations, .. }) if *deviations == DEVIATIONS
    ));
    let missing = open_rules(&dir.path().join("absent.yaml"), Box::new(|| MIN_ROUND_SECONDS), boxed_reload_audit(&log));
    assert!(matches!(missing, Err(ConfigError::Io { .. })));
    Ok(())
}


#[test]
fn a_thirty_day_history_is_the_longest_accepted() -> TestResult {
    let long = rule_with(baseline(Season::Week, Direction::Above, THREE_WEEKS));
    assert!(validate_rule(FILE, &long).is_ok());
    let too_long = rule_with(baseline(Season::Week, Direction::Above, TOO_LONG));
    assert!(validate_rule(FILE, &too_long).is_err());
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
fn the_learning_and_dropped_counts_are_logged_once_per_round() -> TestResult {
    LazyLock::force(&ANCHOR);
    let capture = Capture::default();
    let writer = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish());
    let rules = RuleFile { rules: vec![day_rule()] };
    let learning = answer(day_history(TWO_DAYS_COUNT), recent_at(NOW_LOW, SPIKE));
    let healthy = answer(day_history(HISTORY_DAYS), recent_at(NOW_LOW, SPIKE));
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        round_of(&rules, NOW_LOW, &learning, &mut RoundStates::default())?;
        round_of(&rules, NOW_LOW, &learning, &mut RoundStates::default())?;
        round_of(&rules, NOW_LOW, &healthy, &mut RoundStates::default())?;
        Ok(())
    })?;
    let logged = String::from_utf8(capture.0.lock().map_err(|_| "poisoned")?.clone())?;
    let lines: Vec<&str> = logged.lines().filter(|line| line.contains("baseline samples unscored")).collect();
    assert_eq!(lines.len(), TWO_DAYS_COUNT as usize, "{logged}");
    assert!(
        lines
            .iter()
            .all(|line| line.contains("baseline_learning=3") && line.contains("baseline_dropped=0")),
        "{logged}"
    );
    Ok(())
}


#[test]
fn a_reload_between_the_recent_and_the_history_fetch_never_reaches_the_round_in_flight() -> TestResult {
    let dir = tempfile::tempdir()?;
    let log = Arc::new(open_file_log(&dir.path().join("audit.log"))?);
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("snapshot-rules.yaml");
    let condition = condition_text("day", FIVE_DAYS, "3", "", THREE, "0.5");
    fs::write(&path, file_text(&condition))?;
    let engine = open_rules(&path, Box::new(|| MIN_ROUND_SECONDS), boxed_reload_audit(&log))?;
    let snapshot = current_config(&engine);
    let replaced = file_text(&condition)
        .replace("id: a", "id: renamed")
        .replace("metric: cpu", "metric: memory");
    let metrics = RefCell::new(Vec::new());
    let live_metric = RefCell::new(String::new());
    let working = answer(day_history(HISTORY_DAYS), recent_at(NOW_LOW, SPIKE));
    let fetch = |query: &MetricQuery| -> FetchResult {
        metrics.borrow_mut().push(param(query, "metric"));
        if query.table == MetricsTable::Raw {
            fs::write(&path, &replaced).map_err(|_| FetchError::TooLarge)?;
            assert!(matches!(reload(&engine), ReloadOutcome::Applied { .. }));
            *live_metric.borrow_mut() = current_config(&engine).rules.first().map_or_else(String::new, |rule| rule.metric.clone());
        }
        working(query)
    };
    let outcome = round_of(&snapshot, NOW_LOW, &fetch, &mut RoundStates::default())?;
    assert_eq!(*live_metric.borrow(), "memory");
    assert_eq!(*metrics.borrow(), vec!["cpu".to_owned(), "cpu".to_owned()]);
    assert_eq!(
        outcome.firings.iter().map(|firing| firing.rule_id.as_str()).collect::<Vec<_>>(),
        vec!["a"]
    );
    Ok(())
}
