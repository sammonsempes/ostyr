//! The one checked RFC 3339 reader and writer: a UTC year outside 0 to 9999 is refused, never a panic; `Rfc3339Refusals` counts the refusals.

use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use time::error::{ComponentRange, Format};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};


/// First year RFC 3339 can write.
pub const MIN_YEAR: i32 = 0;


/// Last year RFC 3339 can write.
pub const MAX_YEAR: i32 = 9999;


/// Refusals of one owner (a service, a reader); the owner keeps it and passes it by reference.
#[derive(Debug, Default)]
pub struct Rfc3339Refusals {
    pub count: AtomicU64,
}


/// A refusal never holds the text it refused.
#[derive(Debug, Error)]
pub enum Rfc3339Error {
    #[error("time is outside the RFC 3339 range of years 0 to 9999")]
    OutOfRange,
    #[error("not an RFC 3339 time")]
    Parse,
    #[error("invalid calendar value")]
    Component(#[from] ComponentRange),
    #[error("cannot format a time")]
    Format(#[from] Format),
}


/// Refusals counted so far.
pub fn refusal_count(refusals: &Rfc3339Refusals) -> u64 {
    refusals.count.load(Ordering::Relaxed)
}


fn counted<Output>(result: Result<Output, Rfc3339Error>, refusals: &Rfc3339Refusals) -> Result<Output, Rfc3339Error> {
    if result.is_err() {
        refusals.count.fetch_add(1, Ordering::Relaxed);
    }
    result
}


fn year_ok(time: OffsetDateTime) -> Result<OffsetDateTime, Rfc3339Error> {
    (MIN_YEAR..=MAX_YEAR)
        .contains(&time.year())
        .then_some(time)
        .ok_or(Rfc3339Error::OutOfRange)
}


fn utc_checked(time: OffsetDateTime) -> Result<OffsetDateTime, Rfc3339Error> {
    year_ok(time.checked_to_offset(UtcOffset::UTC).ok_or(Rfc3339Error::OutOfRange)?)
}


/// The seconds unchanged when their UTC date is in the years RFC 3339 can write.
pub fn check_unix_range(seconds: i64) -> Result<i64, Rfc3339Error> {
    year_ok(OffsetDateTime::from_unix_timestamp(seconds)?)?;
    Ok(seconds)
}


/// Unix seconds as UTC RFC 3339 text that `parse_rfc3339` reads back.
pub fn format_unix(seconds: i64) -> Result<String, Rfc3339Error> {
    Ok(OffsetDateTime::from_unix_timestamp(check_unix_range(seconds)?)?.format(&Rfc3339)?)
}


fn time_text(time: OffsetDateTime) -> Result<String, Rfc3339Error> {
    Ok(utc_checked(time)?.format(&Rfc3339)?)
}


/// Any time as UTC RFC 3339 text that `parse_rfc3339` reads back; a refusal is counted.
pub fn format_rfc3339(time: OffsetDateTime, refusals: &Rfc3339Refusals) -> Result<String, Rfc3339Error> {
    counted(time_text(time), refusals)
}


fn parsed(text: &str) -> Result<OffsetDateTime, Rfc3339Error> {
    utc_checked(OffsetDateTime::parse(text, &Rfc3339).map_err(|_| Rfc3339Error::Parse)?)
}


/// The time in UTC, or a counted refusal when the text is not RFC 3339 or its UTC year is outside 0 to 9999.
pub fn parse_rfc3339(text: &str, refusals: &Rfc3339Refusals) -> Result<OffsetDateTime, Rfc3339Error> {
    counted(parsed(text), refusals)
}
