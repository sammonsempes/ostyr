use crate::envelope::{own_line, OwnLine};
use crate::model::{Channel, GapReason, Refusal, SystemInfo};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;


pub const KIND_EVENT_GAP: &str = "agent.event_gap";


pub const DATASET_EVENT_GAP: &str = "ostyr.agent.event_gap";


pub const KIND_EVENT_REFUSED: &str = "agent.event_refused";


pub const DATASET_EVENT_REFUSED: &str = "ostyr.agent.event_refused";


pub fn reason_name(reason: GapReason) -> &'static str {
    match reason {
        GapReason::Hole => "hole",
        GapReason::CursorInvalid => "cursor_invalid",
        GapReason::CursorAhead => "cursor_ahead",
        GapReason::LogRecreated => "log_recreated",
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


pub fn event_gap(details: Value, stamp: OffsetDateTime) -> String {
    let mut fields = Map::new();
    fields.insert("agent".to_owned(), json!({"event_gap": details}));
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
