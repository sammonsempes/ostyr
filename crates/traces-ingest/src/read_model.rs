use crate::decode::is_nonzero;
use crate::model::{SPAN_ID_BYTES, TRACE_ID_BYTES};
use crate::types::TraceId;
use serde::{Deserialize, Serialize};
use thiserror::Error;


/// The whole raw query string is at most this long, checked before anything else.
pub const MAX_QUERY_BYTES: usize = 256;


pub const TRACE_PREFIX: &str = "trace=";


pub const TRACE_HEX_CHARS: usize = TRACE_ID_BYTES * 2;


pub const SPAN_HEX_CHARS: usize = SPAN_ID_BYTES * 2;


pub const HEX_RADIX: u8 = 16;


pub const LETTER_OFFSET: u8 = 10;


pub const HEX_DIGITS_PER_BYTE: usize = 2;


/// A trace returns at most this many spans; the statement asks for one more so a cut is detected, never silent.
pub const MAX_TRACE_SPANS: usize = 2_000;


/// Each text column is cut on the server to this many characters (never bytes: a byte cut splits UTF-8).
pub const MAX_TEXT_CHARS: usize = 64;


pub const MAX_SPAN_ATTRIBUTES: usize = 16;


/// JSON escapes one control character as six bytes, the worst factor of a character in `JSONEachRow`.
pub const WORST_ESCAPING_FACTOR: usize = 6;


/// Five span texts plus a key and a value for each listed attribute.
pub const TEXTS_PER_ROW: usize = 5 + 2 * MAX_SPAN_ATTRIBUTES;


/// Quotes and a comma around one text.
pub const TEXT_FRAMING_BYTES: usize = 3;


/// Field names, ids, numbers and braces of one row, with a wide margin.
pub const ROW_FIXED_BYTES: usize = 2_048;


pub const MAX_ROW_BYTES: usize = TEXTS_PER_ROW * (MAX_TEXT_CHARS * WORST_ESCAPING_FACTOR + TEXT_FRAMING_BYTES) + ROW_FIXED_BYTES;


/// The whole reply: the worst row and its newline times the rows asked for.
pub const MAX_TRACE_BODY_BYTES: u64 = ((MAX_ROW_BYTES + 1) * (MAX_TRACE_SPANS + 1)) as u64;


pub const CUT_MARKER: &str = "...[+";


pub const CUT_SUFFIX: &str = " bytes]";


pub const CODE_ROWS: u32 = 158;


pub const CODE_TIME: u32 = 159;


pub const CODE_TOO_SLOW: u32 = 160;


pub const CODE_BYTES: u32 = 307;


pub const CODE_RESULT_ROWS: u32 = 396;


pub const BOUND_CODES: [u32; 5] = [CODE_ROWS, CODE_TIME, CODE_TOO_SLOW, CODE_BYTES, CODE_RESULT_ROWS];


/// Every text is fixed: no request value, parser text or server text ever reaches an error, and none keeps a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TraceError {
    #[error("the request is not valid")]
    BadRequest,
    #[error("the reader settings could not be used")]
    Setup,
    #[error("the reader profile changed")]
    ProfileChanged,
    #[error("a read bound was reached")]
    BoundReached,
    #[error("the trace store is unavailable")]
    Unavailable,
    #[error("the trace store refused the read")]
    Refused,
}


/// One span: ids in lower-case hex, times in integer nanoseconds, every text data (JSON-escaped by serde) with a visible cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TraceSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: String,
    pub service_name: String,
    pub name: String,
    pub kind: String,
    pub start_nanos: u64,
    pub duration_nanos: u64,
    pub status_code: String,
    pub status_message: String,
    pub attributes: Vec<(String, String)>,
    pub attributes_omitted: u32,
    pub event_count: u32,
    pub link_count: u32,
}


/// The spans of one trace; `truncated` is true when more than `MAX_TRACE_SPANS` rows exist, `skipped` counts rows that did not decode.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct TraceReply {
    pub spans: Vec<TraceSpan>,
    pub truncated: bool,
    pub skipped: u64,
}


/// One `JSONEachRow` line as the statement of `read.rs` writes it; 64-bit values travel as text so no server setting changes their form.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub trace: String,
    pub span: String,
    pub parent: String,
    pub service: String,
    pub service_cut: u32,
    pub span_name: String,
    pub span_name_cut: u32,
    pub kind_text: String,
    pub kind_cut: u32,
    pub status: String,
    pub status_cut: u32,
    pub message: String,
    pub message_cut: u32,
    pub start_nanos: String,
    pub duration: String,
    pub events: u32,
    pub links: u32,
    pub attr_keys: Vec<String>,
    pub attr_keys_cut: Vec<u32>,
    pub attr_values: Vec<String>,
    pub attr_values_cut: Vec<u32>,
    pub attr_total: u32,
}


/// The value of one lower-case hex digit.
pub fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + LETTER_OFFSET),
        _ => None,
    }
}


/// Exactly `TRACE_HEX_CHARS` lower-case hex characters, not all zero, as bytes.
pub fn decode_trace_hex(text: &str) -> Result<TraceId, TraceError> {
    let digits = text
        .as_bytes()
        .iter()
        .map(|byte| nibble(*byte))
        .collect::<Option<Vec<u8>>>()
        .filter(|found| found.len() == TRACE_HEX_CHARS)
        .ok_or(TraceError::BadRequest)?;
    let bytes: Vec<u8> = digits
        .chunks(HEX_DIGITS_PER_BYTE)
        .map(|pair| pair.iter().fold(u8::MIN, |sum, digit| sum.wrapping_mul(HEX_RADIX).wrapping_add(*digit)))
        .collect();
    let id = TraceId::try_from(bytes).map_err(|_source| TraceError::BadRequest)?;
    is_nonzero(&id).then_some(id).ok_or(TraceError::BadRequest)
}


/// The raw query is exactly `trace=` and 32 lower-case hex characters, compared as bytes before any decoding: `%`, `+`, `&`, `;`, a second key and upper case are refused.
pub fn parse_trace_query(raw: Option<&str>) -> Result<TraceId, TraceError> {
    let query = raw.ok_or(TraceError::BadRequest)?;
    (query.len() <= MAX_QUERY_BYTES).then_some(()).ok_or(TraceError::BadRequest)?;
    decode_trace_hex(query.strip_prefix(TRACE_PREFIX).ok_or(TraceError::BadRequest)?)
}
