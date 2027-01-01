//! The sealed snapshot document (L7): `captured`, `count`, `entries`, then the seal over every byte before it.

use crate::collect::Collected;
use crate::error::WriteError;
use ad_posture::limits::Limits;
use ad_posture::snapshot::{sealed_snapshot, SEAL_SUFFIX_BYTES};
use serde_json::value::RawValue;
use time::{OffsetDateTime, UtcOffset};


pub const CAPTURED_FIELD: &[u8] = b"{\"captured\":\"";


pub const COUNT_FIELD: &[u8] = b"\",\"count\":";


pub const ENTRIES_FIELD: &[u8] = b",\"entries\":[";


pub const ENTRIES_CLOSE: &[u8] = b"]";


pub const LAST_YEAR: i32 = 9999;


pub const ENTRY_SEPARATOR: [u8; 1] = *b",";


/// `now` in UTC, whole seconds, RFC 3339; a UTC year outside 0 to 9999 (RFC 3339 cannot write it back) is `bad_clock`.
pub fn captured_text(now: OffsetDateTime) -> Result<String, WriteError> {
    let utc = now.checked_to_offset(UtcOffset::UTC).ok_or(WriteError::BadClock)?;
    (0..=LAST_YEAR).contains(&utc.year()).then_some(()).ok_or(WriteError::BadClock)?;
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        utc.year(),
        u8::from(utc.month()),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second()
    ))
}


/// One JSON object and nothing else: the child's bytes are inserted unmodified, so a fragment that would change the document is refused.
pub fn check_entry(entry: &[u8]) -> Result<(), WriteError> {
    serde_json::from_slice::<&RawValue>(entry).or(Err(WriteError::BadEntry))?;
    (entry.first() == Some(&b'{')).then_some(()).ok_or(WriteError::BadEntry)
}


/// The length of the whole document, computed before anything is allocated.
pub fn document_length(captured: &str, count: &str, entries: &[Vec<u8>]) -> usize {
    let separators = entries.len().saturating_sub(1);
    [
        CAPTURED_FIELD.len(),
        captured.len(),
        COUNT_FIELD.len(),
        count.len(),
        ENTRIES_FIELD.len(),
        separators,
        ENTRIES_CLOSE.len(),
        SEAL_SUFFIX_BYTES,
    ]
    .into_iter()
    .chain(entries.iter().map(Vec::len))
    .fold(0, usize::saturating_add)
}


/// The sealed document, with the byte cap injected (production: `build_document`).
pub fn build_with(collected: &Collected, now: OffsetDateTime, max_bytes: u64) -> Result<Vec<u8>, WriteError> {
    let captured = captured_text(now)?;
    let count = collected.entries.len().to_string();
    let length = document_length(&captured, &count, &collected.entries);
    u64::try_from(length)
        .is_ok_and(|bytes| bytes <= max_bytes)
        .then_some(())
        .ok_or(WriteError::OverCap)?;
    collected.entries.iter().try_for_each(|entry| check_entry(entry))?;
    let mut body = Vec::with_capacity(length);
    body.extend_from_slice(CAPTURED_FIELD);
    body.extend_from_slice(captured.as_bytes());
    body.extend_from_slice(COUNT_FIELD);
    body.extend_from_slice(count.as_bytes());
    body.extend_from_slice(ENTRIES_FIELD);
    body.extend_from_slice(&collected.entries.join(&ENTRY_SEPARATOR[..]));
    body.extend_from_slice(ENTRIES_CLOSE);
    Ok(sealed_snapshot(&body))
}


/// The sealed document within the reader's own byte cap (`Limits::default().max_bytes`, read, never copied).
pub fn build_document(collected: &Collected, now: OffsetDateTime) -> Result<Vec<u8>, WriteError> {
    build_with(collected, now, Limits::default().max_bytes)
}
