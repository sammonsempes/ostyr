//! A baseline condition: the recent value against the median of the tenant's own history in the same hour bucket, in robust deviations.

use crate::model::{Condition, Direction, Season};
use crate::types::{BucketStats, Point, Timestamp};
use siem_schema::metrics::SECONDS_PER_HOUR;
use std::collections::BTreeMap;


pub const MEDIAN_PARTS: usize = 2;


pub const HALF: f64 = 0.5;


pub const HOURS_PER_DAY: u64 = 24;


pub const HOURS_PER_WEEK: u64 = 168;


/// The epoch (1970-01-01) is a Thursday: 3 days after Monday 00:00 UTC.
pub const EPOCH_HOURS_AFTER_MONDAY: u64 = 72;


/// The factor that turns a median absolute deviation into a standard deviation for a normal distribution.
pub const MAD_TO_SIGMA: f64 = 1.4826;


/// Resolution of the history query: one point per hour.
pub const HISTORY_STEP_SECONDS: u64 = SECONDS_PER_HOUR;


/// The median and the scale (never below `min_scale`) of one bucket.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BucketStat {
    pub median: f64,
    pub scale: f64,
}


/// What scoring a recent series produced: the scores in time order, the samples with no baseline yet, and the samples refused.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Scored {
    pub scores: Vec<Point>,
    pub learning: usize,
    pub dropped: usize,
}


/// The rule fields that shape the scores.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Shape {
    pub season: Season,
    pub direction: Direction,
    pub min_samples: usize,
    pub min_scale: f64,
}


pub fn season_hours(season: Season) -> u64 {
    match season {
        Season::Day => HOURS_PER_DAY,
        Season::Week => HOURS_PER_WEEK,
    }
}


pub fn season_seconds(season: Season) -> u64 {
    season_hours(season).saturating_mul(SECONDS_PER_HOUR)
}


/// The UTC hour bucket: hour of day, or hour of week counted from Monday 00:00 UTC.
pub fn bucket_of(season: Season, timestamp: Timestamp) -> u64 {
    let hours = timestamp / SECONDS_PER_HOUR;
    match season {
        Season::Day => hours % HOURS_PER_DAY,
        Season::Week => hours.saturating_add(EPOCH_HOURS_AFTER_MONDAY) % HOURS_PER_WEEK,
    }
}


/// Median of an ascending slice; `None` when empty.
pub fn median(sorted: &[f64]) -> Option<f64> {
    let upper = sorted.get(sorted.len() / MEDIAN_PARTS);
    let lower = sorted.get(sorted.len().saturating_sub(1) / MEDIAN_PARTS);
    lower.zip(upper).map(|(low, high)| low * HALF + high * HALF)
}


pub fn sorted_values(values: &[f64]) -> Vec<f64> {
    let mut ordered = values.to_vec();
    ordered.sort_by(f64::total_cmp);
    ordered
}


/// Finite points only, ascending by time, one value (the last given) per timestamp; the second value is how many points were refused.
pub fn clean(points: &[Point]) -> (Vec<Point>, usize) {
    let kept: BTreeMap<Timestamp, f64> = points.iter().filter(|point| point.1.is_finite()).copied().collect();
    let dropped = points.len() - kept.len();
    (kept.into_iter().collect(), dropped)
}


/// The statistic of one bucket's values: median and `max(MAD_TO_SIGMA x MAD, min_scale)`.
pub fn stat_of(values: &[f64], min_scale: f64) -> Option<BucketStat> {
    let ordered = sorted_values(values);
    median(&ordered).and_then(|centre| {
        let distances: Vec<f64> = ordered.iter().map(|value| (value - centre).abs()).collect();
        median(&sorted_values(&distances)).map(|mad| BucketStat {
            median: centre,
            scale: (mad * MAD_TO_SIGMA).max(min_scale),
        })
    })
}


/// One statistic per bucket holding at least `min_samples` history points; the others are absent (still learning). `history` must be clean.
pub fn bucket_stats(season: Season, history: &[Point], min_samples: usize, min_scale: f64) -> BucketStats {
    let mut buckets: BTreeMap<u64, Vec<f64>> = BTreeMap::new();
    history
        .iter()
        .for_each(|(timestamp, value)| buckets.entry(bucket_of(season, *timestamp)).or_default().push(*value));
    buckets
        .iter()
        .filter(|(_, values)| values.len() >= min_samples)
        .filter_map(|(bucket, values)| stat_of(values, min_scale).map(|stat| (*bucket, stat)))
        .collect()
}


/// The score of one value against its bucket, in the direction the rule watches; positive means past the baseline.
pub fn score_of(stat: &BucketStat, direction: Direction, value: f64) -> f64 {
    match direction {
        Direction::Above => (value - stat.median) / stat.scale,
        Direction::Below => (stat.median - value) / stat.scale,
    }
}


/// Scores each recent sample against its bucket; a sample whose bucket has no statistic is counted as learning, a non-finite score as dropped. `recent` must be clean.
pub fn scores(season: Season, recent: &[Point], stats: &BucketStats, direction: Direction) -> Scored {
    let learning = recent
        .iter()
        .filter(|(timestamp, _)| !stats.contains_key(&bucket_of(season, *timestamp)))
        .count();
    let all: Vec<Point> = recent
        .iter()
        .filter_map(|(timestamp, value)| {
            stats
                .get(&bucket_of(season, *timestamp))
                .map(|stat| (*timestamp, score_of(stat, direction, *value)))
        })
        .collect();
    let finite: Vec<Point> = all.iter().filter(|score| score.1.is_finite()).copied().collect();
    Scored {
        dropped: all.len() - finite.len(),
        scores: finite,
        learning,
    }
}


/// The whole pipeline: clean both series, learn the buckets from `history`, score `recent`; every refused sample is counted.
pub fn score_baseline(shape: &Shape, recent: &[Point], history: &[Point]) -> Scored {
    let (recent_clean, recent_dropped) = clean(recent);
    let (history_clean, history_dropped) = clean(history);
    let stats = bucket_stats(shape.season, &history_clean, shape.min_samples, shape.min_scale);
    let scored = scores(shape.season, &recent_clean, &stats, shape.direction);
    Scored {
        dropped: scored.dropped + recent_dropped + history_dropped,
        ..scored
    }
}


/// The scores of a baseline condition; any other condition has none.
pub fn scored_of(condition: &Condition, recent: &[Point], history: &[Point]) -> Scored {
    match condition {
        Condition::Baseline {
            season,
            direction,
            min_samples,
            min_scale,
            ..
        } => score_baseline(
            &Shape {
                season: *season,
                direction: *direction,
                min_samples: *min_samples,
                min_scale: *min_scale,
            },
            recent,
            history,
        ),
        _ => Scored::default(),
    }
}
