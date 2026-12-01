#[path = "common/types.rs"]
mod types;


use core_config::rfc3339::{check_unix_range, format_rfc3339, format_unix, parse_rfc3339, Rfc3339Error, Rfc3339Refusals};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};
use types::TestResult;


const YEAR_0_START: i64 = -62_167_219_200;


const YEAR_9999_LAST_SECOND: i64 = 253_402_300_799;


const LAST_DAY: u8 = 31;


const LAST_YEAR: i32 = 9999;


const HOUR_BEFORE_MIDNIGHT: u8 = 23;


const OFFSET_HOURS: i8 = -2;


const RECENT: i64 = 1_700_000_000;


const SAMPLES: [i64; 5] = [YEAR_0_START, -1, 0, RECENT, YEAR_9999_LAST_SECOND];


#[test]
fn the_documented_hostile_value_is_refused() -> TestResult {
    let refusals = Rfc3339Refusals::default();
    assert!(matches!(
        parse_rfc3339("9999-12-31T23:00:00-02:00", &refusals),
        Err(Rfc3339Error::OutOfRange)
    ));
    assert!(matches!(
        parse_rfc3339("0000-01-01T00:00:00+02:00", &refusals),
        Err(Rfc3339Error::OutOfRange)
    ));
    assert!(matches!(parse_rfc3339("not a time", &refusals), Err(Rfc3339Error::Parse)));
    assert_eq!(parse_rfc3339("9999-12-31T23:59:59Z", &refusals)?.unix_timestamp(), YEAR_9999_LAST_SECOND);
    assert_eq!(parse_rfc3339("0000-01-01T00:00:00Z", &refusals)?.unix_timestamp(), YEAR_0_START);
    Ok(())
}


#[test]
fn every_written_value_parses_back() -> TestResult {
    let refusals = Rfc3339Refusals::default();
    SAMPLES.iter().try_for_each(|seconds| -> TestResult {
        let text = format_unix(*seconds)?;
        assert_eq!(parse_rfc3339(&text, &refusals)?.unix_timestamp(), *seconds);
        let moment = OffsetDateTime::from_unix_timestamp(*seconds)?;
        assert_eq!(format_rfc3339(moment, &refusals)?, text);
        Ok(())
    })
}


#[test]
fn a_time_whose_utc_year_is_out_of_range_is_not_written() -> TestResult {
    let refusals = Rfc3339Refusals::default();
    let date = Date::from_calendar_date(LAST_YEAR, Month::December, LAST_DAY)?;
    let local = PrimitiveDateTime::new(date, Time::from_hms(HOUR_BEFORE_MIDNIGHT, 0, 0)?).assume_offset(UtcOffset::from_hms(OFFSET_HOURS, 0, 0)?);
    assert!(matches!(format_rfc3339(local, &refusals), Err(Rfc3339Error::OutOfRange)));
    Ok(())
}


#[test]
fn unix_seconds_out_of_range_are_refused() -> TestResult {
    assert_eq!(check_unix_range(0).ok(), Some(0));
    assert!(matches!(check_unix_range(YEAR_0_START - 1), Err(Rfc3339Error::OutOfRange)));
    assert!(matches!(check_unix_range(YEAR_9999_LAST_SECOND + 1), Err(Rfc3339Error::Component(_))));
    assert!(matches!(format_unix(i64::MAX), Err(Rfc3339Error::Component(_))));
    Ok(())
}
