use crate::envelope::{own_line, OwnLine};
use crate::metrics::{computer_name, host_fields, present};
use crate::model::{Channel, ChannelHealth, GapReason, HealthReading, HealthReason, Refusal, SystemInfo};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;


pub const KIND_EVENT_GAP: &str = "agent.event_gap";


pub const DATASET_EVENT_GAP: &str = "ostyr.agent.event_gap";


pub const KIND_EVENT_REFUSED: &str = "agent.event_refused";


pub const DATASET_EVENT_REFUSED: &str = "ostyr.agent.event_refused";


pub const KIND_CHANNEL: &str = "agent.sensor";


pub const DATASET_CHANNEL: &str = "ostyr.agent.channel";


/// The `previous` of a channel the platform was told nothing about since the start.
pub const HEALTH_UNKNOWN: &str = "unknown";


pub fn health_name(health: ChannelHealth) -> &'static str {
    match health {
        ChannelHealth::Enabled => "enabled",
        ChannelHealth::Disabled => "disabled",
        ChannelHealth::Absent => "absent",
        ChannelHealth::Unreadable => "unreadable",
    }
}


pub fn health_reason_text(reason: HealthReason) -> String {
    match reason {
        HealthReason::Exit(code) => format!("exit_{code}"),
        HealthReason::NoAnswer => "no_answer".to_owned(),
        HealthReason::NotRun => "not_run".to_owned(),
        HealthReason::Config => "config".to_owned(),
    }
}


/// One change of a channel's state; a reason or a host name that is not known is an absent key.
pub fn channel_line(channel: &Channel, reading: &HealthReading, previous: &str, host: Option<&str>, stamp: OffsetDateTime) -> String {
    let sensor = present(vec![
        ("name", Some(json!(channel.key))),
        ("state", Some(json!(health_name(reading.health)))),
        ("previous", Some(json!(previous))),
        ("reason", reading.reason.map(|reason| json!(health_reason_text(reason)))),
    ]);
    let mut fields = Map::new();
    fields.insert("agent".to_owned(), json!({"sensor": sensor}));
    fields.insert("host".to_owned(), Value::Object(host_fields(host)));
    own_line(OwnLine::Channel(reading.health), stamp, fields)
}


pub fn reason_name(reason: GapReason) -> &'static str {
    match reason {
        GapReason::Hole => "hole",
        GapReason::CursorInvalid => "cursor_invalid",
        GapReason::CursorAhead => "cursor_ahead",
        GapReason::LogRecreated => "log_recreated",
        GapReason::LogCleared => "log_cleared",
        GapReason::Utf16 => "utf16",
    }
}


pub fn refusal_name(reason: Refusal) -> &'static str {
    match reason {
        Refusal::Oversized => "oversized",
        Refusal::Malformed => "malformed",
        Refusal::Forged => "forged",
    }
}


/// The one builder of a gap line: the host keys let a rule fold it by machine.
pub fn event_gap(details: Value, stamp: OffsetDateTime) -> String {
    let mut fields = Map::new();
    fields.insert("agent".to_owned(), json!({"event_gap": details}));
    fields.insert("host".to_owned(), Value::Object(host_fields(computer_name().as_deref())));
    own_line(OwnLine::EventGap, stamp, fields)
}


/// `stamp` is the time of the poll that saw the gap.
pub fn gap_line(channel: &Channel, reason: GapReason, range: Option<(u64, u64)>, stamp: OffsetDateTime) -> String {
    let first = range.map(|(start, _)| start);
    let last = range.map(|(_, end)| end);
    let count = range.map(|(start, end)| end - start + 1);
    let details = json!({
        "channel": channel.name,
        "reason": reason_name(reason),
        "first_missing": first,
        "last_missing": last,
        "count": count,
    });
    event_gap(details, stamp)
}


pub fn forged_line(channel: &Channel, first: Option<u64>, breaking: Option<u64>, stamp: OffsetDateTime) -> String {
    let details = json!({
        "channel": channel.name,
        "reason": "forged",
        "first_id": first,
        "breaking_id": breaking,
    });
    event_gap(details, stamp)
}


/// `stamp` is the time of the poll that refused the event; the event's own time stays in `agent.event_refused.time`.
pub fn refused_line(channel: &Channel, info: &SystemInfo, reason: Refusal, size: usize, stamp: OffsetDateTime) -> String {
    let details = json!({
        "channel": channel.name,
        "record_id": info.record_id,
        "event_id": info.event_id,
        "time": info.time,
        "reason": refusal_name(reason),
        "bytes": size,
    });
    let mut fields = Map::new();
    fields.insert("agent".to_owned(), json!({"event_refused": details}));
    own_line(OwnLine::EventRefused, stamp, fields)
}
