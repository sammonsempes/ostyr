//! The one envelope of the lines this agent builds itself: `@timestamp`, `ecs` and `event`, which siem-ingest requires.

use crate::agent_log::DATASET_AGENT_LOG;
use crate::defender_run::DATASET_DEFENDER;
use crate::lines::{health_name, DATASET_CHANNEL, DATASET_EVENT_GAP, DATASET_EVENT_REFUSED, KIND_CHANNEL, KIND_EVENT_GAP, KIND_EVENT_REFUSED};
use crate::model::ChannelHealth;
use crate::policy_change::POLICY_DATASET;
use crate::software::{DATASET_SOFTWARE, DATASET_SOFTWARE_SUMMARY};
use crate::update_install::UPDATE_STATE_DATASET;
use crate::winget::{DATASET_SUMMARY, DATASET_UPDATE};
use crate::winget_round::DATASET_WINGET;
use agent_channel::outcome::timestamp_text;
use core_audit::ecs::ECS_VERSION;
use serde_json::{json, Map, Value};
use time::OffsetDateTime;
use tracing::warn;


pub const KIND_STATE: &str = "state";


/// One variant per dataset the agent writes through `own_line`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnLine {
    Software,
    SoftwareSummary,
    Updates,
    UpdatesSummary,
    Defender,
    EventGap,
    EventRefused,
    AgentLog,
    AgentPolicy,
    AgentUpdate,
    AgentWinget,
    Channel(ChannelHealth),
}


pub fn event_of(kind: OwnLine) -> Value {
    match kind {
        OwnLine::Software => package_event(DATASET_SOFTWARE),
        OwnLine::SoftwareSummary => package_event(DATASET_SOFTWARE_SUMMARY),
        OwnLine::Updates => package_event(DATASET_UPDATE),
        OwnLine::UpdatesSummary => package_event(DATASET_SUMMARY),
        OwnLine::Defender => host_event(KIND_STATE, DATASET_DEFENDER),
        OwnLine::EventGap => host_event(KIND_EVENT_GAP, DATASET_EVENT_GAP),
        OwnLine::EventRefused => json!({"kind": KIND_EVENT_REFUSED, "dataset": DATASET_EVENT_REFUSED}),
        OwnLine::AgentLog => json!({"kind": KIND_STATE, "dataset": DATASET_AGENT_LOG}),
        OwnLine::AgentPolicy => json!({"kind": KIND_STATE, "dataset": POLICY_DATASET}),
        OwnLine::AgentUpdate => json!({"kind": KIND_STATE, "dataset": UPDATE_STATE_DATASET}),
        OwnLine::AgentWinget => json!({"kind": KIND_STATE, "dataset": DATASET_WINGET}),
        OwnLine::Channel(health) => channel_event(health),
    }
}


/// A rule selects by category, so the line of a channel state carries one.
pub fn channel_event(health: ChannelHealth) -> Value {
    json!({
        "kind": KIND_CHANNEL,
        "category": ["host"],
        "type": ["info"],
        "action": format!("channel_{}", health_name(health)),
        "dataset": DATASET_CHANNEL,
    })
}


/// A rule selects by category, so the state of the antivirus and a gap in a log carry one.
pub fn host_event(kind: &str, dataset: &str) -> Value {
    json!({"kind": kind, "category": ["host"], "type": ["info"], "dataset": dataset})
}


pub fn package_event(dataset: &str) -> Value {
    json!({"kind": KIND_STATE, "category": ["package"], "type": ["info"], "dataset": dataset})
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
