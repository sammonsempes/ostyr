//! The one envelope of the lines this agent builds itself: `@timestamp`, `ecs` and `event`, which siem-ingest requires.

use crate::software::{DATASET_SOFTWARE, DATASET_SOFTWARE_SUMMARY};
use crate::winget::{DATASET_SUMMARY, DATASET_UPDATE};
use agent_channel::outcome::timestamp_text;
use core_audit::ecs::ECS_VERSION;
use serde_json::{json, Map, Value};
use time::OffsetDateTime;
use tracing::warn;


/// One variant per dataset the agent writes through `own_line`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnLine {
    Software,
    SoftwareSummary,
    Updates,
    UpdatesSummary,
}


pub fn event_of(kind: OwnLine) -> Value {
    let dataset = match kind {
        OwnLine::Software => DATASET_SOFTWARE,
        OwnLine::SoftwareSummary => DATASET_SOFTWARE_SUMMARY,
        OwnLine::Updates => DATASET_UPDATE,
        OwnLine::UpdatesSummary => DATASET_SUMMARY,
    };
    json!({"kind": "state", "category": ["package"], "type": ["info"], "dataset": dataset})
}


/// The time of a run from its id, the epoch second it started; a second no date can hold gives the epoch and a warn.
pub fn run_stamp(seconds: u64) -> OffsetDateTime {
    i64::try_from(seconds)
        .ok()
        .and_then(|signed| OffsetDateTime::from_unix_timestamp(signed).ok())
        .unwrap_or_else(|| {
            warn!(seconds, "run id is not a date, the epoch is used");
            OffsetDateTime::UNIX_EPOCH
        })
}


/// The line without its newline: the envelope is written after `fields`, so its three keys win.
pub fn own_line(kind: OwnLine, stamp: OffsetDateTime, fields: Map<String, Value>) -> String {
    let mut line = fields;
    line.insert("@timestamp".to_owned(), json!(timestamp_text(stamp)));
    line.insert("ecs".to_owned(), json!({"version": ECS_VERSION}));
    line.insert("event".to_owned(), event_of(kind));
    Value::Object(line).to_string()
}
