use crate::baseline::scored_of;
use crate::forecast::{forecast_holds, window_points};
use crate::model::{Capacity, Condition, Direction, Rule};
use crate::state::{active_since, next_state, AlertState};
use crate::types::{Point, Timestamp};


pub const ABSENCE_INTERVALS: u64 = 3;


pub struct Level {
    pub direction: Direction,
    pub threshold: f64,
    pub clear: f64,
}


/// The extra inputs of an evaluation: the latest value of a metric capacity, and the history series of a baseline rule.
#[derive(Debug, Clone, Copy, Default)]
pub struct Inputs<'a> {
    pub capacity: Option<f64>,
    pub history: &'a [Point],
}


/// New alert state for `rule` over `series` at time `now`; a forecast against a metric capacity never holds here, see `evaluate_with_capacity`.
pub fn evaluate(rule: &Rule, series: &[Point], previous: &AlertState, now: Timestamp) -> AlertState {
    evaluate_with_capacity(rule, series, &Inputs::default(), previous, now)
}


/// Like `evaluate`, with the latest value of the capacity metric for a forecast rule whose capacity is a metric; the series may be unsorted.
pub fn evaluate_with_capacity(rule: &Rule, series: &[Point], inputs: &Inputs<'_>, previous: &AlertState, now: Timestamp) -> AlertState {
    let held = match &rule.condition {
        Condition::Absence { interval } => absence_start(series, *interval, previous, now),
        Condition::Threshold { .. } | Condition::Rate { .. } | Condition::Baseline { .. } => {
            leveled(rule, series, inputs).and_then(|(samples, level)| level_start(&samples, &level, previous))
        }
        Condition::Forecast {
            window,
            capacity,
            horizon,
            min_confidence,
            min_points,
        } => forecast_start(
            &window_points(series, *window, now),
            capacity_of(capacity, inputs.capacity),
            (*horizon, *min_confidence, *min_points),
            previous,
            now,
        ),
    };
    next_state(previous, held, rule, now)
}


/// The samples of a level rule in time order and the level they are held against; `None` for a rule with no level.
pub fn leveled(rule: &Rule, series: &[Point], inputs: &Inputs<'_>) -> Option<(Vec<Point>, Level)> {
    match &rule.condition {
        Condition::Threshold { direction, threshold, clear } => Some((sorted(series), level_of(*direction, *threshold, *clear))),
        Condition::Rate { direction, threshold, clear } => Some((rates(&sorted(series)), level_of(*direction, *threshold, *clear))),
        Condition::Baseline { deviations, clear, .. } => Some((
            scored_of(&rule.condition, series, inputs.history).scores,
            level_of(Direction::Above, *deviations, *clear),
        )),
        Condition::Absence { .. } | Condition::Forecast { .. } => None,
    }
}


pub fn level_of(direction: Direction, threshold: f64, clear: Option<f64>) -> Level {
    Level {
        direction,
        threshold,
        clear: clear.unwrap_or(threshold),
    }
}


pub fn sorted(series: &[Point]) -> Vec<Point> {
    let mut points = series.to_vec();
    points.sort_by_key(|point| point.0);
    points
}


/// Per-second change between consecutive points, stamped with the later point; pairs sharing a timestamp are skipped.
pub fn rates(points: &[Point]) -> Vec<Point> {
    points
        .iter()
        .zip(points.iter().skip(1))
        .filter(|(earlier, later)| later.0 > earlier.0)
        .map(|(earlier, later)| (later.0, (later.1 - earlier.1) / (later.0 - earlier.0) as f64))
        .collect()
}


pub fn enters(level: &Level, value: f64) -> bool {
    match level.direction {
        Direction::Above => value > level.threshold,
        Direction::Below => value < level.threshold,
    }
}


pub fn stays(level: &Level, value: f64) -> bool {
    match level.direction {
        Direction::Above => value >= level.clear,
        Direction::Below => value <= level.clear,
    }
}


/// One sample into the breach tracker: a breach starts past the threshold and lasts until the value crosses the clear level.
pub fn step(run: Option<Timestamp>, sample: &Point, level: &Level) -> Option<Timestamp> {
    let breaching = if run.is_some() {
        stays(level, sample.1)
    } else {
        enters(level, sample.1)
    };
    breaching.then_some(run.unwrap_or(sample.0))
}


pub fn level_start(samples: &[Point], level: &Level, previous: &AlertState) -> Option<Timestamp> {
    samples.iter().fold(active_since(previous), |run, sample| step(run, sample, level))
}


/// The series is absent once `ABSENCE_INTERVALS` sampling intervals have passed after its last point.
pub fn absence_start(series: &[Point], interval: u64, previous: &AlertState, now: Timestamp) -> Option<Timestamp> {
    match series.iter().map(|point| point.0).max() {
        Some(last) => Some(last.saturating_add(ABSENCE_INTERVALS.saturating_mul(interval))).filter(|start| *start <= now),
        None => Some(active_since(previous).unwrap_or(now)),
    }
}


pub fn capacity_of(capacity: &Capacity, latest: Option<f64>) -> Option<f64> {
    match capacity {
        Capacity::Fixed { value } => Some(*value),
        Capacity::Metric { .. } => latest,
    }
}


/// A forecast has no breach in the series: it holds from the previous breach start, or from `now`, while the projection is inside the horizon.
pub fn forecast_start(
    points: &[Point],
    capacity: Option<f64>,
    limits: (u64, f64, usize),
    previous: &AlertState,
    now: Timestamp,
) -> Option<Timestamp> {
    capacity
        .filter(|value| forecast_holds(points, *value, limits, now))
        .map(|_| active_since(previous).unwrap_or(now))
}
