//! A rule with `share_of` judges each value as a share of another metric of the same set, the space left of a disk over its size.

use crate::fetch::SeriesData;
use crate::model::{Condition, Rule};
use crate::query::{value_expression, Aggregate};
use crate::rules::{bounded, EXCLUSIVE_FLOOR, MAX_METRIC_LEN};
use crate::types::{Point, Timestamp};
use serde::{Deserialize, Deserializer};
use siem_schema::metrics::MetricsTable;


/// The column of the data query that tells the two metrics apart: the text of a value.
pub const PART_VALUE: &str = "0";


/// The text of a total in the same column.
pub const PART_TOTAL: &str = "1";


/// The metrics the data query of a rule with `share_of` reads.
pub const SHARE_PARTS: u64 = 2;


/// A share of the whole: the threshold and the clear level stay under it.
pub const WHOLE: f64 = 1.0;


/// A value, the total it is judged against and its share.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Figures {
    pub value: f64,
    pub total: f64,
    pub share: f64,
}


/// The shares of one set over the window, the figures of the newest one, whether a minute had no usable total, and whether the whole window had none.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Shared {
    pub points: Vec<Point>,
    pub newest: Option<Figures>,
    pub missing: bool,
    pub unwatched: bool,
}


/// A `share_of` that is written is a name; a key with no value is an empty one and is refused, never a rule that reads its threshold as bytes.
pub fn written_name<'de, Source: Deserializer<'de>>(source: Source) -> Result<Option<String>, Source::Error> {
    Option::<String>::deserialize(source).map(|name| Some(name.unwrap_or_else(String::new)))
}


pub fn is_share(level: f64) -> bool {
    level > EXCLUSIVE_FLOOR && level < WHOLE
}


/// The first thing wrong in the `share_of` of the rule, by name.
pub fn share_fault(rule: &Rule) -> Option<&'static str> {
    let level = match rule.condition {
        Condition::Threshold { threshold, clear, .. } => Some((threshold, clear.unwrap_or(threshold))),
        _ => None,
    };
    rule.share_of.as_deref().and_then(|name| {
        let checks = [
            ("share_of: a metric name of 1 to 256 bytes", bounded(name, MAX_METRIC_LEN)),
            ("share_of: the metric of the rule itself", name != rule.metric),
            ("share_of: only with for_each", rule.for_each.is_some()),
            ("share_of: only with a threshold condition", level.is_some()),
            (
                "share_of: a threshold above 0 and below 1",
                level.is_none_or(|(threshold, _)| is_share(threshold)),
            ),
            ("share_of: a clear above 0 and below 1", level.is_none_or(|(_, clear)| is_share(clear))),
        ];
        checks.iter().find(|check| !check.1).map(|check| check.0)
    })
}


/// The column of the part, its place in the grouping and the value of each part: a total is the largest of its minute.
pub fn share_columns(table: MetricsTable, value: &str) -> (String, &'static str, String) {
    let total = value_expression(table, Aggregate::Max);
    (
        format!("if(`metric` = {{share_of:String}}, '{PART_TOTAL}', '{PART_VALUE}') AS `part`, "),
        ", `metric`",
        format!("if(`metric` = {{share_of:String}}, {total}, {value})"),
    )
}


/// The total of a minute, or the latest one before it, never a later one; a total that is not a number above 0 is none and hides the ones before it.
pub fn total_at(totals: &SeriesData, minute: Timestamp) -> Option<f64> {
    let bad = totals.non_finite.iter().map(|bucket| (bucket.ts, f64::NAN));
    let known = totals.points.iter().copied().chain(bad).filter(|total| total.0 <= minute);
    known
        .max_by_key(|total| total.0)
        .map(|total| total.1)
        .filter(|total| *total > EXCLUSIVE_FLOOR)
}


/// A share too large for a number is the largest one, so it is judged and written like the others.
pub fn figures_of(value: f64, total: f64) -> Figures {
    Figures {
        value,
        total,
        share: (value / total).clamp(f64::MIN, f64::MAX),
    }
}


pub fn shares_of(values: &SeriesData, totals: &SeriesData) -> Shared {
    let judged: Vec<(Timestamp, Figures)> = values
        .points
        .iter()
        .filter_map(|(minute, value)| total_at(totals, *minute).map(|total| (*minute, figures_of(*value, total))))
        .collect();
    let usable = totals.points.iter().any(|total| total.1 > EXCLUSIVE_FLOOR);
    Shared {
        points: judged.iter().map(|(minute, figures)| (*minute, figures.share)).collect(),
        newest: judged.iter().max_by_key(|(minute, _)| *minute).map(|(_, figures)| *figures),
        missing: judged.len() < values.points.len(),
        unwatched: !values.points.is_empty() && !usable,
    }
}
