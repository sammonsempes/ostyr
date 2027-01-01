//! The three notations of an event's time, and every text that is none of them.

use crate::types::TestResult;
use alert_meanings::event_time::{event_time_of, time_of_micros};
use alert_meanings::limits::MAX_EVENT_TIME_BYTES;
use alert_meanings::model::{EventTime, Language};
use chrono::NaiveDate;


/// 2026-12-24 10:02 UTC.
const EVENT: i64 = 1_798_106_520_000_000;


const MILLION: i64 = 1_000_000;


const LONG_TEXT: usize = 10_000;


const MANY_ZEROS: usize = 90;


const DAY: (i32, u32, u32) = (2_026, 12, 24);


const FIRST_SECOND: i64 = 946_684_800;


const LAST_SECOND: i64 = 253_402_300_799;


const LAST_DAY: (i32, u32, u32) = (9_999, 12, 31);


/// The instant in whole seconds, or `None` when the text is no instant.
fn seconds(text: &str) -> Option<i64> {
    match event_time_of(text) {
        EventTime::At(at) => Some(at.timestamp()),
        EventTime::Day(_) | EventTime::Unknown => None,
    }
}


fn day(parts: (i32, u32, u32)) -> Option<EventTime> {
    let (year, month, date) = parts;
    NaiveDate::from_ymd_opt(year, month, date).map(EventTime::Day)
}


#[test]
fn the_notations_of_one_instant_are_read_as_the_same_one() -> TestResult {
    let micros = EVENT.to_string();
    for text in [
        "2026-12-24T10:02:00Z",
        "2026-12-24T12:02:00+02:00",
        "2026-12-24T05:02:00.999999-05:00",
        "2026-12-24T10:02:00.123456789Z",
        micros.as_str(),
    ] {
        assert_eq!(seconds(text), Some(EVENT / MILLION), "{text}");
    }
    assert_eq!(Some(event_time_of("2026-12-24")), day(DAY));
    Ok(())
}


#[test]
fn a_text_that_is_no_time_or_out_of_range_is_unknown() -> TestResult {
    let long = "9".repeat(LONG_TEXT);
    let padded = format!("2026-12-24T10:02:00.{}Z", "0".repeat(MANY_ZEROS));
    let hostile = [
        "9999-12-31T23:00:00-02:00",
        "1999-12-31T23:59:59Z",
        "2000-01-01T00:00:00+00:01",
        "-1798106520000000",
        "+1798106520000000",
        "0",
        "1798106520",
        "1798106520000",
        "946684799999999",
        "253402300800000000",
        "99999999999999999999",
        "1999-12-31",
        "2026-13-01",
        "2026-12-4",
        "+2026-12-4",
        "2026-12-24 ",
        "",
        " ",
        "MARKER\u{1b}[31m",
        "2026-12-24T10:02:00Z MARKER",
        "<t:0:R>",
        long.as_str(),
        padded.as_str(),
    ];
    for text in hostile {
        assert_eq!(event_time_of(text), EventTime::Unknown, "{text}");
    }
    Ok(())
}


/// An RFC 3339 text of `length` bytes.
fn text_of(length: usize) -> String {
    let start = "2026-12-24T10:02:00.";
    format!("{start}{}Z", "0".repeat(length - start.len() - 1))
}


#[test]
fn a_text_of_the_longest_length_is_read_and_a_longer_one_is_not() -> TestResult {
    assert_eq!(seconds(&text_of(MAX_EVENT_TIME_BYTES)), Some(EVENT / MILLION));
    assert_eq!(event_time_of(&text_of(MAX_EVENT_TIME_BYTES + 1)), EventTime::Unknown);
    Ok(())
}


#[test]
fn the_first_and_the_last_years_are_read() -> TestResult {
    assert_eq!(seconds("2000-01-01T00:00:00Z"), Some(FIRST_SECOND));
    assert_eq!(seconds("946684800000000"), Some(FIRST_SECOND));
    assert_eq!(seconds("9999-12-31T23:59:59Z"), Some(LAST_SECOND));
    assert_eq!(seconds("253402300799999999"), Some(LAST_SECOND));
    assert_eq!(Some(event_time_of("9999-12-31")), day(LAST_DAY));
    assert_eq!(time_of_micros(0), None);
    Ok(())
}


#[test]
fn a_language_is_written_with_two_letters_and_english_is_the_default() -> TestResult {
    assert_eq!(serde_saphyr::from_str::<Language>("fr")?, Language::French);
    assert_eq!(serde_saphyr::from_str::<Language>("en")?, Language::default());
    for text in ["de", "Fr", "French", "\"\""] {
        assert!(serde_saphyr::from_str::<Language>(text).is_err(), "{text}");
    }
    Ok(())
}
