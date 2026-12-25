//! The time of an event as a message shows it: one form for the three notations of `alerts.event_time`, and never the text itself.

use crate::limits::{EVENT_YEARS, MAX_EVENT_TIME_BYTES, SEEN_APART_SECONDS};
use crate::model::{ChannelKind, EventTime, NoticeTime};
use chrono::{DateTime, Datelike, NaiveDate, NaiveTime, SecondsFormat, TimeDelta, Utc};
use serde_json::Value;


pub fn shown_year(time: &DateTime<Utc>) -> bool {
    EVENT_YEARS.contains(&time.year())
}


pub fn time_of_micros(micros: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_micros(micros).filter(shown_year)
}


/// Only the full form `2026-12-24`, which reads back as itself.
pub fn day_of(text: &str) -> Option<NaiveDate> {
    text.parse::<NaiveDate>()
        .ok()
        .filter(|day| EVENT_YEARS.contains(&day.year()) && day.to_string() == text)
}


/// RFC 3339, a count of microseconds, or a day alone; any other text is `Unknown`.
pub fn event_time_of(text: &str) -> EventTime {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    if text.len() > MAX_EVENT_TIME_BYTES {
        EventTime::Unknown
    } else if digits {
        text.parse().ok().and_then(time_of_micros).map_or(EventTime::Unknown, EventTime::At)
    } else if let Some(day) = day_of(text) {
        EventTime::Day(day)
    } else {
        DateTime::parse_from_rfc3339(text)
            .ok()
            .map(|time| time.to_utc())
            .filter(shown_year)
            .map_or(EventTime::Unknown, EventTime::At)
    }
}


/// From the first to the last moment that the event's time names.
pub fn span_of(event: &EventTime) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    match event {
        EventTime::At(time) => Some((*time, *time)),
        EventTime::Day(day) => {
            let start = day.and_time(NaiveTime::MIN).and_utc();
            Some((start, start + TimeDelta::days(1)))
        }
        EventTime::Unknown => None,
    }
}


/// Whether the platform saw the event long after it, or long before: an agent chooses the time of its event.
pub fn is_apart(event: &EventTime, seen: DateTime<Utc>) -> bool {
    let limit = TimeDelta::seconds(SEEN_APART_SECONDS);
    span_of(event).is_some_and(|(first, last)| seen > last + limit || first > seen + limit)
}


pub fn notice_time(text: &str, created_micros: i64) -> NoticeTime {
    let event = event_time_of(text);
    NoticeTime {
        event,
        seen: time_of_micros(created_micros).filter(|seen| is_apart(&event, *seen)),
    }
}


/// `Time: 2026-12-24 10:02 UTC (seen at 10:09 UTC)`; Discord also gets the form that it shows in the hour of its reader.
pub fn time_line(time: &NoticeTime, kind: ChannelKind) -> String {
    let (event, day) = match time.event {
        EventTime::At(at) => (at.format("%Y-%m-%d %H:%M UTC").to_string(), Some(at.date_naive())),
        EventTime::Day(day) => (day.to_string(), None),
        EventTime::Unknown => ("unknown".to_owned(), None),
    };
    let seen = time.seen.map_or_else(String::new, |seen| {
        let form = if day == Some(seen.date_naive()) {
            "%H:%M UTC"
        } else {
            "%Y-%m-%d %H:%M UTC"
        };
        format!(" (seen at {})", seen.format(form))
    });
    let local = match (kind, time.event) {
        (ChannelKind::Discord, EventTime::At(at)) => format!(" <t:{}:f>", at.timestamp()),
        _ => String::new(),
    };
    format!("Time: {event}{seen}{local}\n")
}


/// The time of the event for a program, as a JSON value: RFC 3339, the day alone, or null.
pub fn time_field(time: Option<&NoticeTime>) -> Value {
    match time.map(|shown| shown.event) {
        Some(EventTime::At(at)) => at.to_rfc3339_opts(SecondsFormat::AutoSi, true).into(),
        Some(EventTime::Day(day)) => day.to_string().into(),
        Some(EventTime::Unknown) | None => Value::Null,
    }
}
