//! The reply of a search child: frames of `[u32 BE payload length][kind][payload]`, entries first, exactly one end frame last.

use crate::admit::{admit, over_cap, with_observed, Totals};
use crate::entry::Counts;
use crate::outcome::{failure_code, failure_of_code, ConnectOutcome, SearchOutcome};
use ad_posture::limits::Limits;
use serde_json::value::RawValue;
use std::io::{self, Write};
use std::ops::ControlFlow;
use tracing::warn;


pub const KIND_ENTRY: u8 = 1;


pub const KIND_END: u8 = 2;


pub const LENGTH_BYTES: usize = 4;


pub const FRAME_OVERHEAD: usize = 5;


pub const COUNT_BYTES: usize = 8;


pub const COUNT_FIELDS: usize = 8;


pub const END_PAYLOAD_BYTES: usize = 1 + COUNT_BYTES * COUNT_FIELDS + 1;


pub const END_FRAME_BYTES: usize = FRAME_OVERHEAD + END_PAYLOAD_BYTES;


pub const STEP_MARGIN: usize = 2;


pub const OBJECT_START: u8 = b'{';


/// What the child counted: pages, continuation references, what the mapping refused or dropped, the first non-zero result code of a page, and whether a `domainDNS` object came.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    pub pages: u64,
    pub references: u64,
    pub counts: Counts,
    pub result_code: u64,
    pub domain_object: bool,
}


/// What the parent holds after a clean parse.
#[derive(Debug, PartialEq, Eq)]
pub struct Parsed {
    pub entries: Vec<Vec<u8>>,
    pub tally: Tally,
}


struct Cursor<'a> {
    rest: &'a [u8],
    entries: Vec<Vec<u8>>,
    totals: Totals,
    end: Option<(u8, Tally)>,
}


pub fn write_frame(out: &mut dyn Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    let length = u32::try_from(payload.len()).map_err(io::Error::other)?;
    out.write_all(&length.to_be_bytes())?;
    out.write_all(&[kind])?;
    out.write_all(payload)
}


/// The end payload: the code (0 for a complete search), eight counts of 8 bytes, the domain flag.
pub fn end_payload(code: u8, tally: &Tally) -> Vec<u8> {
    let counts = &tally.counts;
    let fields = [
        tally.pages,
        tally.references,
        counts.null_values as u64,
        counts.extra_values as u64,
        counts.option_attributes as u64,
        counts.duplicate_attributes as u64,
        counts.dropped_attributes as u64,
        tally.result_code,
    ];
    let mut payload = vec![code];
    fields.iter().for_each(|field| payload.extend_from_slice(&field.to_be_bytes()));
    payload.push(u8::from(tally.domain_object));
    payload
}


/// The end frame of a finished search: a failure's code or 0.
pub fn write_end(out: &mut dyn Write, result: Result<(), SearchOutcome>, tally: &Tally) -> io::Result<()> {
    let code = result.map_or_else(failure_code, |()| 0);
    write_frame(out, KIND_END, &end_payload(code, tally))
}


fn count_at(payload: &[u8], index: usize) -> Option<u64> {
    let start = 1 + index * COUNT_BYTES;
    let bytes: [u8; COUNT_BYTES] = payload.get(start..start + COUNT_BYTES)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}


/// The code and counts of an end payload of exactly `END_PAYLOAD_BYTES`, else `None`.
pub fn decode_end(payload: &[u8]) -> Option<(u8, Tally)> {
    (payload.len() == END_PAYLOAD_BYTES).then_some(())?;
    let flag = payload.get(END_PAYLOAD_BYTES - 1).copied()?;
    let fields = (0..COUNT_FIELDS).map(|index| count_at(payload, index)).collect::<Option<Vec<u64>>>()?;
    let [pages, references, nulls, extras, options, duplicates, dropped, result_code]: [u64; COUNT_FIELDS] = fields.try_into().ok()?;
    let count = |value: u64| usize::try_from(value).ok();
    let tally = Tally {
        pages,
        references,
        counts: Counts {
            null_values: count(nulls)?,
            extra_values: count(extras)?,
            option_attributes: count(options)?,
            duplicate_attributes: count(duplicates)?,
            dropped_attributes: count(dropped)?,
        },
        result_code,
        domain_object: flag == 1,
    };
    Some((payload.first().copied()?, tally))
}


fn child_failed() -> SearchOutcome {
    SearchOutcome::Connect(ConnectOutcome::ChildFailed)
}


/// One frame off the front: its kind, its payload and what follows; a cut frame is `None`.
pub fn split_frame(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let prefix: [u8; LENGTH_BYTES] = bytes.get(..LENGTH_BYTES)?.try_into().ok()?;
    let length = usize::try_from(u32::from_be_bytes(prefix)).ok()?;
    let kind = bytes.get(LENGTH_BYTES).copied()?;
    let payload = bytes.get(FRAME_OVERHEAD..FRAME_OVERHEAD.checked_add(length)?)?;
    let rest = bytes.get(FRAME_OVERHEAD + length..)?;
    Some((kind, payload, rest))
}


fn take_entry(cursor: &mut Cursor<'_>, payload: &[u8], limits: &Limits) -> Result<(), SearchOutcome> {
    (payload.first() == Some(&OBJECT_START)).then_some(()).ok_or(child_failed())?;
    serde_json::from_slice::<&RawValue>(payload).or(Err(child_failed()))?;
    admit(payload, &mut cursor.totals, limits).map_err(|bound| over_cap(bound, limits))?;
    cursor.entries.push(payload.to_vec());
    Ok(())
}


fn step<'a>(mut cursor: Cursor<'a>, limits: &Limits) -> ControlFlow<Result<Parsed, SearchOutcome>, Cursor<'a>> {
    if cursor.rest.is_empty() {
        ControlFlow::Break(
            cursor
                .end
                .map(|(code, tally)| finish(code, tally, cursor.entries, limits))
                .unwrap_or_else(|| Err(child_failed())),
        )
    } else if cursor.end.is_some() {
        ControlFlow::Break(Err(child_failed()))
    } else {
        match split_frame(cursor.rest) {
            None => ControlFlow::Break(Err(child_failed())),
            Some((KIND_ENTRY, payload, rest)) => {
                cursor.rest = rest;
                match take_entry(&mut cursor, payload, limits) {
                    Ok(()) => ControlFlow::Continue(cursor),
                    Err(failure) => ControlFlow::Break(Err(failure)),
                }
            }
            Some((KIND_END, payload, rest)) => {
                cursor.rest = rest;
                cursor.end = decode_end(payload);
                if cursor.end.is_some() {
                    ControlFlow::Continue(cursor)
                } else {
                    ControlFlow::Break(Err(child_failed()))
                }
            }
            Some(_) => ControlFlow::Break(Err(child_failed())),
        }
    }
}


/// Logs the directory's result code, an integer the child read from the result and never any text of it, when a page was refused.
pub fn log_result_code(outcome: SearchOutcome, tally: &Tally) {
    let result_code = tally.result_code;
    if outcome == SearchOutcome::ResultFailed {
        warn!(result_code, "the directory refused a page");
    }
}


fn finish(code: u8, tally: Tally, entries: Vec<Vec<u8>>, limits: &Limits) -> Result<Parsed, SearchOutcome> {
    match code {
        0 => Ok(Parsed { entries, tally }),
        failure => {
            let outcome = failure_of_code(failure).map_or_else(child_failed, |named| with_observed(named, limits));
            log_result_code(outcome, &tally);
            Err(outcome)
        }
    }
}


/// Parses a child's whole reply: every length checked against the bytes left, every entry a JSON object admitted again, one end frame last.
pub fn parse_frames(bytes: &[u8], limits: &Limits) -> Result<Parsed, SearchOutcome> {
    let cursor = Cursor {
        rest: bytes,
        entries: Vec::new(),
        totals: Totals::default(),
        end: None,
    };
    let steps = limits.max_entries + STEP_MARGIN;
    (0..steps)
        .try_fold(cursor, |state, _| step(state, limits))
        .break_value()
        .unwrap_or(Err(child_failed()))
}
