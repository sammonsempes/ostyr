#![cfg(target_os = "linux")]
#[path = "common/types.rs"]
mod types;


use ad_export::collect::{Collected, SearchCounts};
use ad_export::document::{build_document, build_with, captured_text, check_entry, document_length};
use ad_export::error::WriteError;
use ad_posture::limits::Limits;
use ad_posture::snapshot::{read_captured, seal_digest, split_seal};
use attack_paths::snapshot::{check_bytes, SnapshotPolicy};
use time::{Date, Month, OffsetDateTime, UtcOffset};
use types::TestResult;


const SEVEN: usize = 7;


const MAX_AGE: u32 = 172_800;


const HOUR_BEFORE_MIDNIGHT: u8 = 23;


const NEGATIVE_TWO_HOURS: i8 = -2;


const PLUS_TWO_HOURS: i8 = 2;


const LAST_YEAR: i32 = 9999;


const LAST_DAY: u8 = 31;


const FRACTION_NANOS: u32 = 900_000_000;


const SAMPLE_SECONDS: u8 = 15;


const SAMPLE_MINUTES: u8 = 30;


const SAMPLE_HOUR: u8 = 1;


const SAMPLE_YEAR: i32 = 2026;


const SAMPLE_DAY: u8 = 9;


pub fn sample_now() -> Result<OffsetDateTime, Box<dyn std::error::Error>> {
    Ok(Date::from_calendar_date(SAMPLE_YEAR, Month::December, SAMPLE_DAY)?
        .with_hms(SAMPLE_HOUR, SAMPLE_MINUTES, SAMPLE_SECONDS)?
        .assume_utc())
}


pub fn collected_of(entries: Vec<Vec<u8>>) -> Collected {
    Collected {
        entries,
        counts: SearchCounts::default(),
    }
}


pub fn policy(now: OffsetDateTime) -> SnapshotPolicy {
    SnapshotPolicy {
        require_seal: true,
        max_age_seconds: MAX_AGE,
        now,
    }
}


#[test]
fn the_document_is_accepted_by_both_readers() -> TestResult {
    let now = sample_now()?;
    let entries = vec![br#"{"dn":"CN=a,DC=x"}"#.to_vec(), br#"{"dn":"CN=b,DC=x"}"#.to_vec()];
    let document = build_document(&collected_of(entries), now)?;
    let verified = check_bytes(&document, &Limits::default(), &policy(now))?;
    assert!(!verified.seal_absent && !verified.captured_absent);
    let read = read_captured(document.as_slice(), &Limits::default())?;
    assert_eq!(read.captured.as_deref(), Some("2026-12-09T01:30:15Z"));
    assert!(!document.contains(&b'\n'));
    assert!(document.starts_with(b"{\"captured\":\"2026-12-09T01:30:15Z\",\"count\":2,\"entries\":[{"));
    Ok(())
}


#[test]
fn the_digest_covers_every_byte_before_the_seal_and_the_count_is_the_entries() -> TestResult {
    let now = sample_now()?;
    let entries = vec![b"{}".to_vec(), b"{}".to_vec(), b"{}".to_vec()];
    let document = build_document(&collected_of(entries), now)?;
    let (body, digits) = split_seal(&document).ok_or("no seal suffix")?;
    assert_eq!(seal_digest(body).as_bytes(), digits);
    assert!(body.ends_with(b"\"count\":3,\"entries\":[{},{},{}]"));
    assert_eq!(
        document.len(),
        document_length("2026-12-09T01:30:15Z", "3", &[b"{}".to_vec(), b"{}".to_vec(), b"{}".to_vec()])
    );
    Ok(())
}


#[test]
fn nanoseconds_are_dropped_and_the_offset_is_converted() -> TestResult {
    let offset = UtcOffset::from_hms(PLUS_TWO_HOURS, 0, 0)?;
    let local = sample_now()?.replace_nanosecond(FRACTION_NANOS)?.to_offset(offset);
    assert_eq!(captured_text(local)?, "2026-12-09T01:30:15Z");
    Ok(())
}


#[test]
fn a_time_whose_utc_form_leaves_the_range_is_bad_clock() -> TestResult {
    let late = Date::from_calendar_date(LAST_YEAR, Month::December, LAST_DAY)?
        .with_hms(HOUR_BEFORE_MIDNIGHT, 0, 0)?
        .assume_offset(UtcOffset::from_hms(NEGATIVE_TWO_HOURS, 0, 0)?);
    assert_eq!(build_document(&collected_of(vec![b"{}".to_vec()]), late), Err(WriteError::BadClock));
    Ok(())
}


pub fn utc_year_at(year: i32, month: Month, day: u8, hour: u8, offset_hours: i8) -> Result<OffsetDateTime, Box<dyn std::error::Error>> {
    Ok(Date::from_calendar_date(year, month, day)?
        .with_hms(hour, 0, 0)?
        .assume_offset(UtcOffset::from_hms(offset_hours, 0, 0)?))
}


#[test]
fn the_utc_year_is_refused_outside_zero_to_9999_at_both_ends() -> TestResult {
    let below = utc_year_at(0, Month::January, 1, 0, 1)?;
    let first = utc_year_at(0, Month::January, 1, 0, 0)?;
    let last = utc_year_at(LAST_YEAR, Month::December, LAST_DAY, HOUR_BEFORE_MIDNIGHT, 0)?;
    let above = utc_year_at(LAST_YEAR, Month::December, LAST_DAY, HOUR_BEFORE_MIDNIGHT, NEGATIVE_TWO_HOURS)?;
    assert_eq!(captured_text(below), Err(WriteError::BadClock));
    assert_eq!(captured_text(first)?, "0000-01-01T00:00:00Z");
    assert_eq!(captured_text(last)?, "9999-12-31T23:00:00Z");
    assert_eq!(captured_text(above), Err(WriteError::BadClock));
    assert_eq!(build_document(&collected_of(vec![b"{}".to_vec()]), below), Err(WriteError::BadClock));
    Ok(())
}


#[test]
fn an_entry_that_is_not_one_object_is_refused_and_nothing_is_built() -> TestResult {
    let now = sample_now()?;
    let bad: [&[u8]; SEVEN] = [b"1]}],\"x\":[", b"{},{\"x\":1}", b" {}", b"[1]", b"{}garbage", b"", b"\"text\""];
    bad.iter().try_for_each(|entry| {
        assert_eq!(check_entry(entry), Err(WriteError::BadEntry));
        assert_eq!(
            build_document(&collected_of(vec![b"{}".to_vec(), entry.to_vec()]), now),
            Err(WriteError::BadEntry)
        );
        Ok::<(), Box<dyn std::error::Error>>(())
    })?;
    Ok(())
}


#[test]
fn the_cap_is_the_readers_and_includes_the_seal() -> TestResult {
    let now = sample_now()?;
    let fixed = document_length("2026-12-09T01:30:15Z", "1", &[Vec::new()]);
    let room = usize::try_from(Limits::default().max_bytes)? - fixed - br#"{"p":""}"#.len();
    let entry = [br#"{"p":""#.as_slice(), &vec![b'x'; room], br#""}"#.as_slice()].concat();
    let document = build_document(&collected_of(vec![entry.clone()]), now)?;
    assert_eq!(u64::try_from(document.len())?, Limits::default().max_bytes);
    let read = read_captured(document.as_slice(), &Limits::default())?;
    assert!(read.captured.is_some());
    let over = [entry, vec![b' ']].concat();
    assert_eq!(build_document(&collected_of(vec![over]), now), Err(WriteError::OverCap));
    Ok(())
}


#[test]
fn a_small_injected_cap_is_exact() -> TestResult {
    let now = sample_now()?;
    let collected = collected_of(vec![b"{}".to_vec()]);
    let length = u64::try_from(build_document(&collected, now)?.len())?;
    assert!(build_with(&collected, now, length).is_ok());
    assert_eq!(build_with(&collected, now, length - 1), Err(WriteError::OverCap));
    Ok(())
}


#[test]
fn an_entry_holding_the_seal_marker_is_inert() -> TestResult {
    let now = sample_now()?;
    let entry = br#"{"dn":"CN=x,\",\"seal\":\"sha256:0000,DC=x"}"#.to_vec();
    let document = build_document(&collected_of(vec![entry]), now)?;
    let verified = check_bytes(&document, &Limits::default(), &policy(now))?;
    assert!(!verified.seal_absent);
    Ok(())
}
