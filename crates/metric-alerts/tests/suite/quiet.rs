use crate::common::types::TestResult;
use metric_alerts::evaluate::{level_of, Inputs, Level};
use metric_alerts::model::{Capacity, Condition, Direction, Rule, Season, Severity};
use metric_alerts::quiet::{back_since, judged, level_run, longest_pause, round_run, was_calm, Judged, Run};
use metric_alerts::rules::validate_rule;
use metric_alerts::state::AlertState;
use metric_alerts::types::Point;
use std::collections::BTreeMap;


/// A whole minute.
const START: u64 = 1_699_999_980;


const MINUTE: u64 = 60;


const HOUR: u64 = 3_600;


const LEVEL: f64 = 90.0;


const CLEAR: f64 = 80.0;


const FULL: f64 = 95.0;


const ONE: f64 = 1.0;


const SURE: f64 = 0.0;


const BETWEEN: f64 = 85.0;


const LOW: f64 = 10.0;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const OLD: u64 = 180;


const PAUSE: u64 = 30;


const WEEK: u64 = 604_800;


const MANY_SECONDS: u64 = 172_800;


const HIGH_RISE: f64 = 6_000.0;


const TWO: usize = 2;


fn the_level() -> Level {
    level_of(Direction::Above, LEVEL, Some(CLEAR))
}


/// One point a minute, minute after minute from `START`; `None` is a minute without a point.
fn by_minute(values: &[Option<f64>]) -> Vec<Point> {
    (0..)
        .zip(values)
        .filter_map(|(minute, value)| value.map(|found| (START + minute * MINUTE, found)))
        .collect()
}


fn run_of(since: u64, until: u64, seen: u64) -> Option<Run> {
    Some(Run {
        since: START + since,
        until: START + until,
        seen: START + seen,
    })
}


fn rule_on(condition: Condition, close_after: u64) -> Rule {
    Rule {
        id: "level".to_owned(),
        metric: "disk.used".to_owned(),
        selector: BTreeMap::new(),
        for_each: None,
        except: BTreeMap::new(),
        share_of: None,
        condition,
        hold_for: THREE * MINUTE,
        close_after,
        severity: Severity::High,
        labels: BTreeMap::new(),
        runbook: "https://r.example.org".to_owned(),
    }
}


#[test]
fn a_run_of_a_level_ends_at_a_bad_point_and_at_a_minute_without_one() -> TestResult {
    let now = START + FIVE * MINUTE;
    let of = |values: &[Option<f64>]| level_run(None, &by_minute(values), &the_level(), (START, now));
    assert_eq!(of(&[Some(LOW), Some(LOW), Some(LOW)]), run_of(0, MINUTE + MINUTE, FIVE * MINUTE));
    assert_eq!(of(&[Some(FULL), Some(LOW), Some(LOW)]), run_of(MINUTE, MINUTE + MINUTE, FIVE * MINUTE));
    assert_eq!(
        of(&[Some(LOW), Some(BETWEEN), Some(LOW)]),
        run_of(MINUTE + MINUTE, MINUTE + MINUTE, FIVE * MINUTE)
    );
    assert_eq!(of(&[Some(LOW), Some(CLEAR)]), None);
    assert_eq!(of(&[Some(LOW), None, Some(LOW)]), run_of(MINUTE + MINUTE, MINUTE + MINUTE, FIVE * MINUTE));
    assert_eq!(of(&[]), None);
    let edges = [(START + 1, LOW), (START + MINUTE + MINUTE - 1, LOW)];
    assert_eq!(
        level_run(None, &edges, &the_level(), (START, now)),
        run_of(1, MINUTE + MINUTE - 1, FIVE * MINUTE)
    );
    Ok(())
}


#[test]
fn a_run_goes_on_only_over_windows_that_touch() -> TestResult {
    let before = run_of(0, THREE * MINUTE, THREE * MINUTE);
    let next = [(START + THREE * MINUTE, LOW), (START + FOUR * MINUTE, LOW)];
    let now = START + FOUR * MINUTE;
    let touching = level_run(before, &next, &the_level(), (START + THREE * MINUTE, now));
    assert_eq!(touching, run_of(0, FOUR * MINUTE, FOUR * MINUTE));
    let apart = level_run(before, &next, &the_level(), (START + THREE * MINUTE + 1, now));
    assert_eq!(apart, run_of(THREE * MINUTE, FOUR * MINUTE, FOUR * MINUTE));
    let hole = [(START + FIVE * MINUTE, LOW)];
    assert_eq!(
        level_run(before, &hole, &the_level(), (START, now)),
        run_of(FIVE * MINUTE, FIVE * MINUTE, FOUR * MINUTE)
    );
    let silent = level_run(before, &[], &the_level(), (START, now));
    assert_eq!(silent, run_of(0, THREE * MINUTE, FOUR * MINUTE));
    Ok(())
}


#[test]
fn a_run_ignores_what_came_before_it_and_not_what_came_late_inside_it() -> TestResult {
    let before = run_of(MINUTE, FOUR * MINUTE, FOUR * MINUTE);
    let now = START + FIVE * MINUTE;
    let older = [(START, FULL), (START + FIVE * MINUTE, LOW)];
    assert_eq!(
        level_run(before, &older, &the_level(), (START, now)),
        run_of(MINUTE, FIVE * MINUTE, FIVE * MINUTE)
    );
    let late = [(START + THREE * MINUTE, FULL), (START + FOUR * MINUTE, LOW), (START + FIVE * MINUTE, LOW)];
    assert_eq!(
        level_run(before, &late, &the_level(), (START, now)),
        run_of(FOUR * MINUTE, FIVE * MINUTE, FIVE * MINUTE)
    );
    let again = [(START + THREE * MINUTE, LOW)];
    assert_eq!(
        level_run(before, &again, &the_level(), (START, now)),
        run_of(MINUTE, FOUR * MINUTE, FIVE * MINUTE)
    );
    Ok(())
}


#[test]
fn a_run_of_rounds_starts_again_after_a_long_pause() -> TestResult {
    let before = run_of(0, MINUTE, MINUTE);
    let longest = longest_pause(MINUTE, PAUSE);
    assert_eq!(longest, OLD + PAUSE);
    let at = |after: u64| round_run(before, START + after, START + after, longest);
    assert_eq!(Some(at(MINUTE + longest)), run_of(0, MINUTE + longest, MINUTE + longest));
    let late = MINUTE + longest + 1;
    assert_eq!(Some(at(late)), run_of(late, late, late));
    assert_eq!(Some(round_run(None, START, START + MINUTE, longest)), run_of(0, MINUTE, MINUTE));
    Ok(())
}


#[test]
fn a_series_is_back_after_the_whole_time_in_a_round_that_answered_on_a_fresh_point() -> TestResult {
    let close = FIVE * MINUTE;
    let back = |found: Option<Run>, after: u64, now: u64| back_since(found, after, START + now);
    assert_eq!(back(run_of(0, close, close), close, close), Some(START));
    assert_eq!(back(run_of(1, close, close), close, close), None);
    assert_eq!(back(run_of(0, close, close), close, close + 1), None);
    assert_eq!(back(run_of(0, close, close + OLD), close, close + OLD), Some(START));
    assert_eq!(back(run_of(0, close, close + OLD + 1), close, close + OLD + 1), None);
    assert_eq!(back(run_of(0, 0, 0), 0, 0), None);
    assert_eq!(back(run_of(0, 1, 1), 0, 1), Some(START));
    assert_eq!(back(None, 0, 0), None);
    Ok(())
}


#[test]
fn a_point_out_of_the_breach_is_calm_and_one_between_the_two_levels_is_not_while_it_fires() -> TestResult {
    let firing = AlertState::Firing { since: START };
    let of = |values: &[Option<f64>], previous: &AlertState| was_calm(&by_minute(values), &the_level(), previous);
    assert!(!of(&[Some(FULL), Some(BETWEEN), Some(FULL)], &AlertState::Inactive));
    assert!(!of(&[Some(BETWEEN), Some(FULL)], &firing));
    assert!(of(&[Some(BETWEEN), Some(FULL)], &AlertState::Inactive));
    assert!(of(&[Some(FULL), Some(LOW), Some(FULL)], &firing));
    assert!(!of(&[], &AlertState::Inactive));
    Ok(())
}


fn judged_on(condition: Condition, points: &[Point], inputs: &Inputs<'_>, state: AlertState, now: u64) -> Judged {
    let watched = rule_on(condition, THREE * MINUTE);
    judged(&watched, (points, inputs), (&AlertState::Inactive, None), state, (now, PAUSE))
}


#[test]
fn each_kind_of_rule_has_its_own_way_back_and_a_forecast_has_none() -> TestResult {
    let now = START + THREE * MINUTE;
    let calm = by_minute(&[Some(LOW), Some(LOW), Some(LOW), Some(LOW)]);
    let none = Inputs::default();
    let quiet = AlertState::Inactive;
    let absence = Condition::Absence { interval: MINUTE };
    let here = judged_on(absence.clone(), &calm, &none, quiet, now);
    assert_eq!((here.run, here.calm, here.answered), (run_of(OLD, OLD, OLD), false, true));
    let gone = judged_on(absence, &[], &none, AlertState::Pending { since: START }, now);
    assert_eq!((gone.run, gone.calm), (None, false));
    let above = Condition::Threshold {
        direction: Direction::Above,
        threshold: LEVEL,
        clear: None,
    };
    let low = judged_on(above, &calm, &none, quiet, now);
    assert_eq!((low.run, low.calm), (run_of(0, OLD, OLD), true));
    let rate = Condition::Rate {
        direction: Direction::Above,
        threshold: LEVEL,
        clear: None,
    };
    let rising: Vec<Point> = [LOW, HIGH_RISE, HIGH_RISE, HIGH_RISE]
        .into_iter()
        .zip(&calm)
        .map(|(value, point)| (point.0, value))
        .collect();
    let slowed = judged_on(rate, &rising, &none, quiet, now);
    assert_eq!((slowed.run, slowed.calm), (run_of(MINUTE + MINUTE, OLD, OLD), true));
    let forecast = Condition::Forecast {
        window: HOUR,
        capacity: Capacity::Fixed { value: LEVEL },
        horizon: HOUR,
        min_confidence: SURE,
        min_points: TWO,
    };
    let growing = judged_on(forecast, &calm, &none, quiet, now);
    assert_eq!((growing.run, growing.calm), (None, false));
    Ok(())
}


#[test]
fn a_baseline_is_back_only_on_minutes_it_can_score() -> TestResult {
    let now = START + THREE * MINUTE;
    let calm = by_minute(&[Some(LOW), Some(LOW), Some(LOW), Some(LOW)]);
    let baseline = Condition::Baseline {
        season: Season::Day,
        direction: Direction::Above,
        history: MANY_SECONDS,
        deviations: ONE,
        clear: None,
        min_samples: TWO,
        min_scale: ONE,
    };
    let bucket = START - START % HOUR;
    let history: Vec<Point> = (1..=FOUR).map(|day| (bucket - day * WEEK, LOW)).collect();
    let learned = Inputs {
        capacity: None,
        history: &history,
    };
    let scored = judged_on(baseline.clone(), &calm, &learned, AlertState::Inactive, now);
    assert_eq!((scored.run, scored.calm), (run_of(0, OLD, OLD), true));
    let learning = judged_on(baseline, &calm, &Inputs::default(), AlertState::Inactive, now);
    assert_eq!((learning.run, learning.calm), (None, false));
    Ok(())
}


#[test]
fn an_absence_that_closes_before_three_intervals_is_refused_by_name() -> TestResult {
    let absence = |close_after: u64| Rule {
        hold_for: 0,
        ..rule_on(Condition::Absence { interval: MINUTE }, close_after)
    };
    let each = |close_after: u64| Rule {
        for_each: Some(vec!["host.id".to_owned()]),
        ..absence(close_after)
    };
    let shapes: [&dyn Fn(u64) -> Rule; TWO] = [&absence, &each];
    for shape in shapes {
        let error = validate_rule("rules.yaml", &shape(OLD - 1)).err().ok_or("accepted")?.to_string();
        assert_eq!(
            error,
            "rules.yaml: rule `level`: invalid `close_after: at least 3 intervals with an absence condition`"
        );
        validate_rule("rules.yaml", &shape(OLD))?;
    }
    let above = Condition::Threshold {
        direction: Direction::Above,
        threshold: LEVEL,
        clear: None,
    };
    validate_rule("rules.yaml", &rule_on(above, 0))?;
    Ok(())
}
