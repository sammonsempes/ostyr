//! The time of an event as a message shows it: one form for the three notations of `alerts.event_time`, and never the text itself.

use crate::limits::SEEN_APART_SECONDS;
use crate::model::{ChannelKind, NoticeTime};
use crate::words::{moment, word, Text};
use alert_meanings::event_time::{event_time_of, time_of_micros};
use alert_meanings::model::{EventTime, Language};
use chrono::{DateTime, NaiveTime, SecondsFormat, TimeDelta, Utc};
use serde_json::Value;


pub const MOMENT_FORM: &str = "%Y-%m-%d %H:%M UTC";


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


/// `back_micros` is 0 for an alert that the platform did not close.
pub fn notice_time(text: &str, created_micros: i64, back_micros: i64) -> NoticeTime {
    let event = event_time_of(text);
    NoticeTime {
        event,
        seen: time_of_micros(created_micros).filter(|seen| is_apart(&event, *seen)),
        back: time_of_micros(back_micros),
    }
}


/// The form that Discord shows in the hour of its reader, nothing for the other kinds.
pub fn local_text(at: DateTime<Utc>, kind: ChannelKind) -> String {
    if kind == ChannelKind::Discord {
        format!(" <t:{}:f>", at.timestamp())
    } else {
        String::new()
    }
}


/// `Time: 2026-12-24 10:02 UTC (seen at 10:09 UTC)`, then `Back to normal at 2026-12-24 11:30 UTC` when the platform closed the alert.
pub fn time_line(time: &NoticeTime, kind: ChannelKind, language: Language) -> String {
    let (event, day) = match time.event {
        EventTime::At(at) => (at.format(MOMENT_FORM).to_string(), Some(at.date_naive())),
        EventTime::Day(day) => (day.to_string(), None),
        EventTime::Unknown => (word(Text::UnknownTime, language).to_owned(), None),
    };
    let seen = time.seen.map_or_else(String::new, |seen| {
        let form = if day == Some(seen.date_naive()) { Text::SeenHour } else { Text::SeenDay };
        format!(" ({})", moment(seen, form, language))
    });
    let local = match time.event {
        EventTime::At(at) => local_text(at, kind),
        EventTime::Day(_) | EventTime::Unknown => String::new(),
    };
    let back = time.back.map_or_else(String::new, |at| {
        format!("{}{}\n", moment(at, Text::Back, language), local_text(at, kind))
    });
    format!("{}{event}{seen}{local}\n{back}", word(Text::Time, language))
}


/// The time of the event for a program, as a JSON value: RFC 3339, the day alone, or null.
pub fn time_field(time: Option<&NoticeTime>) -> Value {
    match time.map(|shown| shown.event) {
        Some(EventTime::At(at)) => at.to_rfc3339_opts(SecondsFormat::AutoSi, true).into(),
        Some(EventTime::Day(day)) => day.to_string().into(),
        Some(EventTime::Unknown) | None => Value::Null,
    }
}
