use crate::canonical::{compute_hash, render_line};
use crate::error::{AuditError, BrokenReason};
use crate::model::{Record, GENESIS_HASH};
use std::io::{self, BufRead, Read};


#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub records: usize,
    pub head: String,
}


/// Parses one stored line and checks form, chain link and hash; returns the record.
pub fn check_line(bytes: &[u8], previous_hash: &str) -> Result<Record, BrokenReason> {
    bytes.strip_suffix(b"\n").ok_or(BrokenReason::Unterminated)?;
    let record: Record = serde_json::from_slice(bytes).map_err(BrokenReason::Malformed)?;
    let canonical = render_line(&record).as_bytes() == bytes;
    let linked = record.previous_hash == previous_hash;
    let hashed = compute_hash(&record) == record.hash;
    match (canonical, linked, hashed) {
        (false, _, _) => Err(BrokenReason::NonCanonical),
        (true, false, _) => Err(BrokenReason::ChainMismatch),
        (true, true, false) => Err(BrokenReason::HashMismatch),
        (true, true, true) => Ok(record),
    }
}


pub const MAX_RECORD_BYTES: usize = 1_048_576;


/// Raw lines with their newline, each read through at most `max_line + 1` bytes; a line without one, or an I/O error (yielded as an item), is the last.
pub fn raw_lines_capped<Input: BufRead>(mut input: Input, max_line: usize) -> impl Iterator<Item = io::Result<Vec<u8>>> {
    let mut at_end = false;
    std::iter::from_fn(move || {
        if at_end {
            None
        } else {
            let mut line = Vec::new();
            let outcome = (&mut input).take(max_line as u64 + 1).read_until(b'\n', &mut line);
            at_end = !line.ends_with(b"\n");
            match outcome {
                Ok(0) => None,
                Ok(_) => Some(Ok(line)),
                Err(error) => Some(Err(error)),
            }
        }
    })
}


pub fn raw_lines<Input: BufRead>(input: Input) -> impl Iterator<Item = io::Result<Vec<u8>>> {
    raw_lines_capped(input, MAX_RECORD_BYTES)
}


/// Reports the first broken record by 1-based line; `expected_head` also refuses a truncated tail.
pub fn verify<Input: BufRead>(input: Input, expected_head: Option<&str>) -> Result<VerifyReport, AuditError> {
    verify_capped(input, expected_head, MAX_RECORD_BYTES)
}


/// The verified lines of a log so far: their count, the head, their length in bytes, and what follows the last line feed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    pub records: usize,
    pub head: String,
    pub length: u64,
    pub rest: Vec<u8>,
}


pub fn empty_scan() -> Scan {
    Scan {
        records: 0,
        head: GENESIS_HASH.to_owned(),
        length: 0,
        rest: Vec::new(),
    }
}


/// Verifies every ended line after `start`; the bytes after the last line feed are returned, not judged. Any line over `max_line` is refused.
pub fn scan<Input: BufRead>(input: Input, start: Scan, max_line: usize) -> Result<Scan, AuditError> {
    raw_lines_capped(input, max_line).try_fold(start, |before, read| {
        let bytes = read?;
        let line = before.records + 1;
        if bytes.len() > max_line {
            Err(AuditError::RecordTooLong { line, max: max_line })
        } else if bytes.ends_with(b"\n") {
            check_line(&bytes, &before.head)
                .map(|record| Scan {
                    records: line,
                    head: record.hash,
                    length: before.length + bytes.len() as u64,
                    rest: Vec::new(),
                })
                .map_err(|reason| AuditError::Broken { line, reason })
        } else {
            Ok(Scan { rest: bytes, ..before })
        }
    })
}


/// The refusal of a log whose last line has no line feed.
pub fn unterminated(found: &Scan) -> AuditError {
    AuditError::Broken {
        line: found.records + 1,
        reason: BrokenReason::Unterminated,
    }
}


/// A line longer than `max_line` bytes is refused by its line number before it is parsed; a last line without a line feed is refused.
pub fn verify_capped<Input: BufRead>(input: Input, expected_head: Option<&str>, max_line: usize) -> Result<VerifyReport, AuditError> {
    let found = scan(input, empty_scan(), max_line)?;
    if found.rest.is_empty() {
        check_head(expected_head, found.head).map(|head| VerifyReport {
            records: found.records,
            head,
        })
    } else {
        Err(unterminated(&found))
    }
}


/// Passes the head through when no anchor is given or it matches the anchor.
pub fn check_head(expected_head: Option<&str>, head: String) -> Result<String, AuditError> {
    match expected_head {
        Some(expected) if expected != head => Err(AuditError::HeadMismatch {
            expected: expected.to_owned(),
            actual: head,
        }),
        _ => Ok(head),
    }
}


/// Pass two must end on the head and count pass one verified, else the input changed between the passes.
pub fn same_as_first_pass(report: &VerifyReport, head: String, records: usize) -> Result<usize, AuditError> {
    (head == report.head && records == report.records)
        .then_some(records)
        .ok_or_else(|| AuditError::HeadMismatch {
            expected: report.head.clone(),
            actual: head.clone(),
        })
}
