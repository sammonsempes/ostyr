use crate::types::TestResult;
use chrono::DateTime;
use oncall::event_time::{notice_time, time_field, time_line};
use oncall::limits::MAX_EVENT_TIME_BYTES;
use oncall::model::{ChannelKind, EventTime};


/// 2026-12-24 10:02 UTC.
const EVENT: i64 = 1_798_106_520_000_000;


const MINUTE: i64 = 60_000_000;


const SECOND: i64 = 1_000_000;


const LATE_MINUTES: i64 = 7;


const DAY_MINUTES: i64 = 1_440;


/// The last minute of the day of `EVENT`.
const LAST_MINUTE: i64 = 837;


/// 23:54:59, five minutes and a second before the day of `EVENT`.
const BEFORE_THE_DAY: i64 = -602 * MINUTE - 5 * MINUTE - SECOND;


const LIMIT: i64 = 5 * MINUTE;


const LONG_TEXT: usize = 10_000;


const LINE_BOUND: usize = 90;


const EVENT_TEXT: &str = "2026-12-24T10:02:00Z";


fn line(text: &str, created: i64) -> String {
    time_line(&notice_time(text, created, 0), ChannelKind::Webhook)
}


#[test]
fn the_notations_of_one_instant_give_one_line() -> TestResult {
    let expected = "Time: 2026-12-24 10:02 UTC\n";
    let micros = EVENT.to_string();
    for text in [
        EVENT_TEXT,
        "2026-12-24T12:02:00+02:00",
        "2026-12-24T05:02:59.999999-05:00",
        "2026-12-24T10:02:00.123456789Z",
        micros.as_str(),
    ] {
        assert_eq!(line(text, EVENT), expected, "{text}");
    }
    assert_eq!(line("2026-12-24", EVENT), "Time: 2026-12-24\n");
    Ok(())
}


#[test]
fn a_text_that_is_no_time_or_out_of_range_is_unknown_and_never_shown() -> TestResult {
    let long = "9".repeat(LONG_TEXT);
    let padded = format!("2026-12-24T10:02:00.{}Z", "0".repeat(LINE_BOUND));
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
        assert_eq!(line(text, EVENT), "Time: unknown\n", "{text}");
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
    assert_eq!(line(&text_of(MAX_EVENT_TIME_BYTES), EVENT), "Time: 2026-12-24 10:02 UTC\n");
    assert_eq!(line(&text_of(MAX_EVENT_TIME_BYTES + 1), EVENT), "Time: unknown\n");
    Ok(())
}


#[test]
fn the_first_and_the_last_years_are_shown() -> TestResult {
    let first = |text: &str| line(text, 0);
    assert_eq!(first("2000-01-01T00:00:00Z"), "Time: 2000-01-01 00:00 UTC\n");
    assert_eq!(first("946684800000000"), "Time: 2000-01-01 00:00 UTC\n");
    assert_eq!(first("9999-12-31T23:59:59Z"), "Time: 9999-12-31 23:59 UTC\n");
    assert_eq!(first("253402300799999999"), "Time: 9999-12-31 23:59 UTC\n");
    assert_eq!(first("9999-12-31"), "Time: 9999-12-31\n");
    Ok(())
}


#[test]
fn both_times_are_shown_when_they_are_more_than_five_minutes_apart_either_way() -> TestResult {
    let alone = "Time: 2026-12-24 10:02 UTC\n";
    for created in [EVENT + LIMIT, EVENT - LIMIT, EVENT] {
        assert_eq!(line(EVENT_TEXT, created), alone, "{created}");
    }
    assert_eq!(
        line(EVENT_TEXT, EVENT + LIMIT + SECOND),
        "Time: 2026-12-24 10:02 UTC (seen at 10:07 UTC)\n"
    );
    assert_eq!(
        line(EVENT_TEXT, EVENT - LIMIT - SECOND),
        "Time: 2026-12-24 10:02 UTC (seen at 09:56 UTC)\n"
    );
    assert_eq!(
        line(EVENT_TEXT, EVENT + DAY_MINUTES * MINUTE),
        "Time: 2026-12-24 10:02 UTC (seen at 2026-12-25 10:02 UTC)\n"
    );
    for (event, start) in [("2099-01-01T00:00:00Z", "2099-01-01"), ("2001-01-01T00:00:00Z", "2001-01-01")] {
        assert_eq!(line(event, EVENT), format!("Time: {start} 00:00 UTC (seen at 2026-12-24 10:02 UTC)\n"));
    }
    for created in [0, -1, i64::MAX, i64::MIN] {
        assert_eq!(line(EVENT_TEXT, created), alone, "{created}");
    }
    Ok(())
}


#[test]
fn a_day_alone_has_no_hour_and_is_apart_only_outside_the_day() -> TestResult {
    let day = "2026-12-24";
    let last = EVENT + LAST_MINUTE * MINUTE;
    for created in [EVENT, last, last + LIMIT] {
        assert_eq!(line(day, created), "Time: 2026-12-24\n", "{created}");
    }
    assert_eq!(
        line(day, last + LIMIT + MINUTE + SECOND),
        "Time: 2026-12-24 (seen at 2026-12-25 00:05 UTC)\n"
    );
    assert_eq!(line(day, EVENT + BEFORE_THE_DAY + SECOND), "Time: 2026-12-24\n");
    assert_eq!(line(day, EVENT + BEFORE_THE_DAY), "Time: 2026-12-24 (seen at 2026-12-23 23:54 UTC)\n");
    Ok(())
}


#[test]
fn only_discord_gets_the_form_for_the_hour_of_its_reader() -> TestResult {
    let shown = |text: &str, kind: ChannelKind| time_line(&notice_time(text, EVENT + LATE_MINUTES * MINUTE, 0), kind);
    let plain = "Time: 2026-12-24 10:02 UTC (seen at 10:09 UTC)";
    assert_eq!(shown(EVENT_TEXT, ChannelKind::Discord), format!("{plain} <t:1798106520:f>\n"));
    for kind in [
        ChannelKind::Smtp,
        ChannelKind::Webhook,
        ChannelKind::Ntfy,
        ChannelKind::Teams,
        ChannelKind::Slack,
        ChannelKind::Sms,
    ] {
        assert_eq!(shown(EVENT_TEXT, kind), format!("{plain}\n"), "{kind:?}");
    }
    assert_eq!(shown("2026-12-24", ChannelKind::Discord), "Time: 2026-12-24\n");
    assert_eq!(shown("x", ChannelKind::Discord), "Time: unknown\n");
    let longest = shown("9999-12-31T23:59:59Z", ChannelKind::Discord);
    assert!(longest.contains("seen at 2026-12-24") && longest.len() <= LINE_BOUND, "{longest}");
    Ok(())
}


#[test]
fn the_close_by_the_platform_is_one_line_more_in_the_same_notation() -> TestResult {
    let shown = |text: &str, back: i64, kind: ChannelKind| time_line(&notice_time(text, EVENT, back), kind);
    let back = EVENT + LATE_MINUTES * MINUTE;
    assert_eq!(
        shown(EVENT_TEXT, back, ChannelKind::Webhook),
        "Time: 2026-12-24 10:02 UTC\nBack to normal at 2026-12-24 10:09 UTC\n"
    );
    assert_eq!(
        shown(EVENT_TEXT, back, ChannelKind::Discord),
        "Time: 2026-12-24 10:02 UTC <t:1798106520:f>\nBack to normal at 2026-12-24 10:09 UTC <t:1798106940:f>\n"
    );
    assert_eq!(
        shown("x", back, ChannelKind::Sms),
        "Time: unknown\nBack to normal at 2026-12-24 10:09 UTC\n"
    );
    for none in [0, -1, i64::MAX, i64::MIN] {
        assert_eq!(shown(EVENT_TEXT, none, ChannelKind::Sms), "Time: 2026-12-24 10:02 UTC\n", "{none}");
    }
    Ok(())
}


#[test]
fn the_field_for_a_program_is_rfc_3339_the_day_or_null() -> TestResult {
    let field = |text: &str| time_field(Some(&notice_time(text, EVENT, 0)));
    assert_eq!(field(EVENT_TEXT), EVENT_TEXT);
    assert_eq!(field("2026-12-24T12:02:00.5+02:00"), "2026-12-24T10:02:00.500Z");
    assert_eq!(field("2026-12-24"), "2026-12-24");
    assert!(field("x").is_null() && time_field(None).is_null());
    let at = DateTime::from_timestamp_micros(EVENT).ok_or("no time")?;
    assert_eq!(notice_time(EVENT_TEXT, EVENT, 0).event, EventTime::At(at));
    Ok(())
}
