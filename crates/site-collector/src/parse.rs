use crate::error::ParseError;
use crate::model::{SdElement, SyslogRecord, FACILITY_WEIGHT, MAX_APP_BYTES, MAX_HOST_BYTES, MAX_SD_ELEMENTS, MAX_SD_PARAMS, MAX_SD_STRING_BYTES};
use crate::types::YearlessDate;
use chrono::{TimeZone, Utc};
use syslog_loose::{parse_message_with_year_exact_tz, Message, StructuredElement, Variant};
use time::OffsetDateTime;


const MAX_YEAR_DISTANCE_SECONDS: u64 = 184 * 86_400;


/// A year chrono has no date in, so the library refuses the line.
const NO_YEAR: i32 = i32::MAX;


fn within(len: usize, max: usize, error: ParseError) -> Result<(), ParseError> {
    (len <= max).then_some(()).ok_or(error)
}


fn bounded_field(value: Option<&str>, max: usize, field: &'static str) -> Result<Option<String>, ParseError> {
    value
        .map(|text| within(text.len(), max, ParseError::FieldTooLong(field)).map(|()| text.to_string()))
        .transpose()
}


fn bounded_text(text: &str) -> Result<String, ParseError> {
    within(text.len(), MAX_SD_STRING_BYTES, ParseError::TooMuchStructuredData).map(|()| text.to_string())
}


fn bound_element(element: &StructuredElement<&str>) -> Result<SdElement, ParseError> {
    within(element.params.len(), MAX_SD_PARAMS, ParseError::TooMuchStructuredData)?;
    let params = element
        .params()
        .map(|(name, value)| Ok((bounded_text(name)?, bounded_text(&value)?)))
        .collect::<Result<Vec<_>, ParseError>>()?;
    Ok(SdElement {
        id: bounded_text(element.id)?,
        params,
    })
}


fn bound_structured_data(elements: &[StructuredElement<&str>]) -> Result<Vec<SdElement>, ParseError> {
    within(elements.len(), MAX_SD_ELEMENTS, ParseError::TooMuchStructuredData)?;
    elements.iter().map(bound_element).collect()
}


fn bound(message: &Message<&str>) -> Result<SyslogRecord, ParseError> {
    let priority = message
        .facility
        .zip(message.severity)
        .map(|(facility, severity)| facility as u8 * FACILITY_WEIGHT + severity as u8)
        .ok_or(ParseError::MissingPriority)?;
    Ok(SyslogRecord {
        priority,
        timestamp: message.timestamp.map(|timestamp| timestamp.timestamp()),
        host: bounded_field(message.hostname, MAX_HOST_BYTES, "hostname")?,
        app: bounded_field(message.appname, MAX_APP_BYTES, "app")?,
        message: message.msg.to_string(),
        structured_data: bound_structured_data(&message.structured_data)?,
    })
}


/// The year that puts a date nearest to `moment` (UTC), none when no year puts it within 184 days; at the same distance the year of `moment`.
pub fn nearest_year(date: YearlessDate, moment: OffsetDateTime) -> Option<i32> {
    let (month, day, hour, minute, second) = date;
    let present = moment.year();
    [present, present - 1, present + 1]
        .into_iter()
        .filter_map(|year| {
            Utc.with_ymd_and_hms(year, month, day, hour, minute, second)
                .earliest()
                .map(|found| (year, found.timestamp().abs_diff(moment.unix_timestamp())))
        })
        .filter(|(_, distance)| *distance <= MAX_YEAR_DISTANCE_SECONDS)
        .min_by_key(|(_, distance)| *distance)
        .map(|(year, _)| year)
}


/// `moment` (UTC) is the receipt of the line: a 3164 date gets its year from it, and is refused when no year is near enough.
pub fn parse_syslog(payload: &[u8], moment: OffsetDateTime) -> Result<SyslogRecord, ParseError> {
    let text = std::str::from_utf8(payload)?;
    let year_of = move |date| nearest_year(date, moment).unwrap_or(NO_YEAR);
    let message = parse_message_with_year_exact_tz(text, year_of, Some(Utc), Variant::Either).map_err(|_| ParseError::Malformed)?;
    bound(&message)
}
