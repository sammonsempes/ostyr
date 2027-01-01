use core_config::rfc3339::{format_rfc3339, parse_rfc3339, refusal_count, Rfc3339Refusals};
use time::{Date, Month, PrimitiveDateTime, Time, UtcOffset};


const LAST_DAY: u8 = 31;


const LAST_YEAR: i32 = 9999;


const HOUR_BEFORE_MIDNIGHT: u8 = 23;


const OFFSET_HOURS: i8 = -2;


const SECOND_REFUSAL: u64 = 2;


const THIRD_REFUSAL: u64 = 3;


#[test]
fn a_refusal_is_counted_and_an_accepted_value_is_not() -> Result<(), Box<dyn std::error::Error>> {
    let refusals = Rfc3339Refusals::default();
    assert!(parse_rfc3339("1970-01-01T00:00:00Z", &refusals).is_ok());
    assert_eq!(refusal_count(&refusals), 0);
    assert!(parse_rfc3339("9999-12-31T23:00:00-02:00", &refusals).is_err());
    assert_eq!(refusal_count(&refusals), 1);
    assert!(parse_rfc3339("garbage", &refusals).is_err());
    assert_eq!(refusal_count(&refusals), SECOND_REFUSAL);
    let date = Date::from_calendar_date(LAST_YEAR, Month::December, LAST_DAY)?;
    let local = PrimitiveDateTime::new(date, Time::from_hms(HOUR_BEFORE_MIDNIGHT, 0, 0)?).assume_offset(UtcOffset::from_hms(OFFSET_HOURS, 0, 0)?);
    assert!(format_rfc3339(local, &refusals).is_err());
    assert_eq!(refusal_count(&refusals), THIRD_REFUSAL);
    Ok(())
}
