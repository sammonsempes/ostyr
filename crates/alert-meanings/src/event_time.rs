//! The one reader of the three notations of `alerts.event_time`.

use crate::limits::{EVENT_YEARS, MAX_EVENT_TIME_BYTES};
use crate::model::EventTime;
use chrono::{DateTime, Datelike, NaiveDate, Utc};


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
