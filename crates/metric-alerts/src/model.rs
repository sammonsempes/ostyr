use crate::sets::written_list;
use crate::share::written_name;
use crate::types::{LabelValues, Labels};
use serde::Deserialize;


#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Above,
    Below,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}


/// The period a baseline learns: 24 hour-of-day buckets or 168 hour-of-week buckets, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Season {
    Day,
    Week,
}


/// `clear` is the level a firing alert must cross back over to resolve; absent, it equals `threshold`. Durations are in seconds.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Condition {
    Threshold {
        direction: Direction,
        threshold: f64,
        clear: Option<f64>,
    },
    Rate {
        direction: Direction,
        threshold: f64,
        clear: Option<f64>,
    },
    Absence {
        interval: u64,
    },
    Baseline {
        season: Season,
        direction: Direction,
        history: u64,
        deviations: f64,
        clear: Option<f64>,
        min_samples: usize,
        min_scale: f64,
    },
    Forecast {
        window: u64,
        capacity: Capacity,
        horizon: u64,
        min_confidence: f64,
        min_points: usize,
    },
}


/// Where the capacity a forecast projects towards comes from: a constant, or the latest value of another metric.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case", deny_unknown_fields)]
pub enum Capacity {
    Fixed { value: f64 },
    Metric { name: String },
}


#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub metric: String,
    #[serde(default)]
    pub selector: Labels,
    #[serde(default, deserialize_with = "written_list")]
    pub for_each: Option<Vec<String>>,
    #[serde(default)]
    pub except: LabelValues,
    #[serde(default, deserialize_with = "written_name")]
    pub share_of: Option<String>,
    pub condition: Condition,
    #[serde(rename = "for", default)]
    pub hold_for: u64,
    pub close_after: u64,
    pub severity: Severity,
    #[serde(default)]
    pub labels: Labels,
    pub runbook: String,
}


#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    pub rules: Vec<Rule>,
}
