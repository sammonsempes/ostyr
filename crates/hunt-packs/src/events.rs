use crate::run::{check_profile, left_of, post_statement, RunError};
use core_pg::scope::{tenant_of, tenant_scope};
use metric_alerts::fetch::{agent_for, load_fetch_settings, read_key, validate_fetch_settings};
pub use metric_alerts::fetch::{FetchError, FetchSettings};
use serde::{Deserialize, Serialize};
use siem_ingest::clickhouse::{classify_reply, exception_code};
use siem_ingest::error::InsertClass;
use siem_ingest::reader_profile::pin_clause;
use siem_ingest::settings::DEFAULT_CLICKHOUSE_DATABASE;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use thiserror::Error;
use ureq::Agent;
use utoipa::ToSchema;


pub const PAGE_ROWS: usize = 50;


pub const FETCH_ROWS: u64 = PAGE_ROWS as u64 + 1;


pub const MAX_LINE_BYTES: usize = 16_384;


pub const MAX_BODY_BYTES: u64 = FETCH_ROWS * MAX_LINE_BYTES as u64;


pub const MAX_RAW_QUERY_BYTES: usize = 512;


pub const MAX_PAIRS: usize = 3;


pub const MAX_CURSOR_BYTES: usize = 32;


pub const MAX_TIME_DIGITS: usize = 13;


pub const MAX_SKIP_DIGITS: usize = 4;


pub const MAX_OMITTED_DIGITS: usize = 20;


pub const MAX_PORT_DIGITS: usize = 5;


pub const MAX_SPAN_MS: i64 = 86_400_000;


pub const MAX_NOW_MS: i64 = 9_999_999_999_999;


pub const MAX_TIE_SKIP: u32 = 1_000;


pub const MAX_HOST_BYTES: usize = 128;


pub const MAX_DATASET_BYTES: usize = 64;


pub const MIN_TEXT_BYTES: usize = 3;


pub const MAX_TEXT_BYTES: usize = 128;


pub const MAX_CATEGORIES: usize = 8;


pub const KEY_WINDOW: &str = "window";


pub const KEY_HOST: &str = "host";


pub const KEY_CURSOR: &str = "cursor";


pub const KEY_IP: &str = "ip";


pub const KEY_UPPER: &str = "upper_ms";


pub const KEY_DATASET: &str = "dataset";


/// The parameter the masking rule of `clickhouse-config.xml` names: another name puts the searched text in the log of ClickHouse.
pub const KEY_TEXT: &str = "text";


pub const KEYS: [&str; 4] = [KEY_WINDOW, KEY_HOST, KEY_CURSOR, KEY_IP];


pub const MAX_IP_RAW_BYTES: usize = 64;


pub const MAX_IP_BYTES: usize = 39;


pub const IP_SKEW_MS: i64 = 86_400_000;


pub const DEFAULT_WINDOW: &str = "1h";


pub const WINDOWS: [(&str, i64); 4] = [("15m", 900_000), ("1h", 3_600_000), ("6h", 21_600_000), ("24h", MAX_SPAN_MS)];


pub const HOST_CUT: usize = 128;


pub const KIND_CUT: usize = 64;


pub const CATEGORY_CUT: usize = 64;


pub const ACTION_CUT: usize = 128;


pub const OUTCOME_CUT: usize = 64;


pub const DATASET_CUT: usize = 128;


pub const USER_CUT: usize = 128;


pub const SOURCE_IP_CUT: usize = 64;


pub const DESTINATION_IP_CUT: usize = 64;


pub const PROCESS_CUT: usize = 128;


pub const MESSAGE_CUT: usize = 512;


pub const CODE_ROWS: u32 = 158;


pub const CODE_BYTES: u32 = 307;


pub const CODE_TIME: u32 = 159;


pub const CODE_TOO_SLOW: u32 = 160;


pub const EVENTS_DATABASE: &str = DEFAULT_CLICKHOUSE_DATABASE;


pub const MILLIS_PER_SECOND: u64 = 1_000;


pub const TIMEOUT_MARGIN_MS: u64 = 1_000;


pub const MAX_EXECUTION_SECONDS: u64 = 10;


pub const MIN_TIMEOUT_MS: u64 = MAX_EXECUTION_SECONDS * MILLIS_PER_SECOND + TIMEOUT_MARGIN_MS;


pub const MAX_ROWS_TO_READ: u64 = 10_000_000;


pub const MAX_BYTES_TO_READ: u64 = 2_000_000_000;


/// The reader's own cost limits, pinned in each statement's `SETTINGS` clause and allowed by the settings check.
pub const LIMITS: [(&str, u64); 3] = [
    ("max_execution_time", MAX_EXECUTION_SECONDS),
    ("max_rows_to_read", MAX_ROWS_TO_READ),
    ("max_bytes_to_read", MAX_BYTES_TO_READ),
];


/// Pinned so that `message` is read for the rows of the page only, never for the rows the page is chosen from.
pub const LAZY_PINS: [(&str, u64); 2] = [
    ("query_plan_optimize_lazy_materialization", 1),
    ("query_plan_max_limit_for_lazy_materialization", FETCH_ROWS + MAX_TIE_SKIP as u64),
];


/// Pinned for a read that filters and sorts by time: its rows come back in order from each part, with no block of every part held in memory.
pub const IN_ORDER_PINS: [(&str, u64); 1] = [("read_in_order_use_buffering", 0)];


/// The server sends its status once the whole reply is known, and holds any reply `read_body` accepts in memory: a full disk refuses no read.
pub const WAIT_FOR_END: [(&str, &str); 2] = [("wait_end_of_query", "1"), ("buffer_size", "1048576")];


pub const FORMAT_JSON: &str = " FORMAT JSONEachRow";


pub const SELECT_LIST: &str = "SELECT
toString(toUnixTimestamp64Milli(`@timestamp`)) AS out_time,
toValidUTF8(substring(`host.name`, 1, 128)) AS out_host,
toString(greatest(length(`host.name`), 128) - 128) AS out_host_omitted,
toValidUTF8(substring(`event.kind`, 1, 64)) AS out_kind,
toString(greatest(length(`event.kind`), 64) - 64) AS out_kind_omitted,
arrayMap(entry -> toValidUTF8(substring(entry, 1, 64)), arraySlice(`event.category`, 1, 8)) AS out_category,
toString(greatest(length(`event.category`), 8) - 8) AS out_category_omitted,
toString(arrayCount(entry -> length(entry) > 64, arraySlice(`event.category`, 1, 8))) AS out_category_cut,
toValidUTF8(substring(`event.action`, 1, 128)) AS out_action,
toString(greatest(length(`event.action`), 128) - 128) AS out_action_omitted,
toValidUTF8(substring(`event.outcome`, 1, 64)) AS out_outcome,
toString(greatest(length(`event.outcome`), 64) - 64) AS out_outcome_omitted,
toValidUTF8(substring(`event.dataset`, 1, 128)) AS out_dataset,
toString(greatest(length(`event.dataset`), 128) - 128) AS out_dataset_omitted,
toValidUTF8(substring(`user.name`, 1, 128)) AS out_user,
toString(greatest(length(`user.name`), 128) - 128) AS out_user_omitted,
toValidUTF8(substring(`source.ip`, 1, 64)) AS out_source_ip,
toString(greatest(length(`source.ip`), 64) - 64) AS out_source_ip_omitted,
toValidUTF8(substring(`destination.ip`, 1, 64)) AS out_destination_ip,
toString(greatest(length(`destination.ip`), 64) - 64) AS out_destination_ip_omitted,
toString(`destination.port`) AS out_destination_port,
toValidUTF8(substring(`process.name`, 1, 128)) AS out_process,
toString(greatest(length(`process.name`), 128) - 128) AS out_process_omitted,
toString(if(`event.ingested` > fromUnixTimestamp64Milli(0, 'UTC') AND `event.ingested` <= fromUnixTimestamp64Milli(9999999999999, 'UTC'), toUnixTimestamp64Milli(`event.ingested`), 0)) AS out_ingested,
toValidUTF8(substring(`message`, 1, 512)) AS out_message,
toString(greatest(length(`message`), 512) - 512) AS out_message_omitted
FROM events";


/// Read before any other column, so the others are read for the granules that hold the machine only.
pub const HOST_CLAUSE: &str = "`host.name` = {host:String}";


/// Read before the text, as the machine is: a rare source costs its own granules only.
pub const DATASET_CLAUSE: &str = "`event.dataset` = {dataset:String}";


/// Plain text, ASCII case aside. The masking rule of `clickhouse-config.xml` hides whatever follows this function name in the log of ClickHouse.
pub const TEXT_CLAUSE: &str = "\nAND positionCaseInsensitive(`message`, {text:String}) > 0";


pub const WHERE_CLAUSE: &str = "\nWHERE tenant = {tenant:String}
AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')";


pub const UPPER_CLAUSE: &str = "\nAND `@timestamp` <= fromUnixTimestamp64Milli({before_ms:Int64}, 'UTC')";


pub const IP_UPPER_CLAUSE: &str = "\nAND `@timestamp` <= fromUnixTimestamp64Milli({upper_ms:Int64}, 'UTC')";


pub const IP_CLAUSE: &str = "\nAND has(`host.ip`, {ip:String})\nAND `event.ingested` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')\n\
AND `event.ingested` <= fromUnixTimestamp64Milli({before_ms:Int64}, 'UTC')";


pub const IP_ORDER: &str = "`event.ingested` DESC, ";


pub const ORDER_LIST: &str = "`@timestamp` DESC, out_time, out_host, out_host_omitted, out_kind, out_kind_omitted, out_category, \
out_category_omitted, out_category_cut, out_action, out_action_omitted, out_outcome, out_outcome_omitted, out_dataset, out_dataset_omitted, \
out_user, out_user_omitted, out_source_ip, out_source_ip_omitted, out_destination_ip, out_destination_ip_omitted, out_destination_port, \
out_process, out_process_omitted, out_ingested, `event.sequence` NULLS FIRST, `_block_number`, `_part_offset`";


/// Why ClickHouse stopped the read: the rows, the bytes or the time it was allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitKind {
    Rows,
    Bytes,
    Time,
}


/// A refused settings file, the field named.
#[derive(Debug, Error)]
pub enum EventsSettingsError {
    #[error("database must be {EVENTS_DATABASE}: the events row policy applies to that database only")]
    Database,
    #[error("timeout_ms must be at least {MIN_TIMEOUT_MS}: the read limit plus a margin")]
    Timeout,
    #[error(transparent)]
    Fetch(#[from] FetchError),
}


/// Every text is fixed: the server's message, a row, the SQL, the URL and the password never reach an error.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum EventsError {
    #[error("the request is malformed")]
    BadRequest,
    #[error("the tenant is not valid")]
    Tenant,
    #[error("the clock is outside the supported range")]
    Clock,
    #[error("the read passed its limit")]
    ReadLimit(LimitKind),
    #[error("the reply is malformed")]
    Malformed,
    #[error("reader_profile_changed: {0} setting(s) outside the allowed list")]
    ProfileChanged(usize),
    #[error("the event store is unavailable")]
    Unavailable,
    #[error("the event store refused the read")]
    Refused,
    #[error("the reader settings could not be used")]
    Setup,
    #[error("the read task failed")]
    Join,
}


/// The page position: events from `from_ms` up to `before_ms` inclusive, newest first, the first `skip` events at `before_ms` already shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub from_ms: i64,
    pub before_ms: i64,
    pub skip: u32,
}


/// One machine: an exact host name, or an exact canonical address of `host.ip`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Machine {
    Host(String),
    Ip(String),
}


/// The parts of a read's filter, all of them true of each event shown. `Debug` shows the searched text: never log one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub machine: Option<Machine>,
    pub dataset: Option<String>,
    pub text: Option<String>,
}


/// The raw values of a search, as the body of `POST /events/search` gives them. It holds the searched text: never log one.
#[derive(Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SearchBody {
    /// `15m`, `1h` (default), `6h` or `24h`.
    pub window: Option<String>,
    /// Exact host name.
    pub host: Option<String>,
    /// Exact canonical address of `host.ip`; not with `host` or `cursor`; one page, newest receipt first.
    pub ip: Option<String>,
    /// Opaque cursor from `next_cursor`, sent with the same other parts as the first page.
    pub cursor: Option<String>,
    /// Exact source, 1 to 64 bytes of `[A-Za-z0-9._-]`.
    pub dataset: Option<String>,
    /// Plain text of 3 to 128 bytes, found anywhere in the stored line; the case of ASCII letters is ignored, of others not.
    pub text: Option<String>,
}


/// The checked query of the route: window, filter and cursor, nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventsQuery {
    pub window_ms: i64,
    pub filter: Filter,
    pub cursor: Option<Cursor>,
}


/// One read: the page position and the filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventsRequest {
    pub cursor: Cursor,
    pub filter: Filter,
}


/// What follows a page: the next cursor, or the notice that one millisecond holds more events than a cursor can skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Paging {
    pub next: Option<Cursor>,
    pub tie_overflow: bool,
}


/// One event as the API shows it; every cut text carries the number of bytes left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct EventView {
    pub time_ms: i64,
    pub ingested_ms: i64,
    pub host: String,
    pub host_omitted: u64,
    pub kind: String,
    pub kind_omitted: u64,
    pub category: Vec<String>,
    pub category_omitted: u64,
    pub category_cut: u64,
    pub action: String,
    pub action_omitted: u64,
    pub outcome: String,
    pub outcome_omitted: u64,
    pub dataset: String,
    pub dataset_omitted: u64,
    pub user: String,
    pub user_omitted: u64,
    pub source_ip: String,
    pub source_ip_omitted: u64,
    pub destination_ip: String,
    pub destination_ip_omitted: u64,
    pub destination_port: u16,
    pub process: String,
    pub process_omitted: u64,
    /// The text of the log line, empty when the event has none.
    pub message: String,
    /// Bytes left out of the stored text only: a line the agent or the collector cut before storage carries its own marker and may read 0 here.
    pub message_omitted: u64,
}


/// One reply line exactly as the statement names its columns.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRow {
    pub out_time: String,
    pub out_host: String,
    pub out_host_omitted: String,
    pub out_kind: String,
    pub out_kind_omitted: String,
    pub out_category: Vec<String>,
    pub out_category_omitted: String,
    pub out_category_cut: String,
    pub out_action: String,
    pub out_action_omitted: String,
    pub out_outcome: String,
    pub out_outcome_omitted: String,
    pub out_dataset: String,
    pub out_dataset_omitted: String,
    pub out_user: String,
    pub out_user_omitted: String,
    pub out_source_ip: String,
    pub out_source_ip_omitted: String,
    pub out_destination_ip: String,
    pub out_destination_ip_omitted: String,
    pub out_destination_port: String,
    pub out_process: String,
    pub out_process_omitted: String,
    pub out_ingested: String,
    pub out_message: String,
    pub out_message_omitted: String,
}


pub fn limits() -> Vec<(&'static str, String)> {
    LIMITS.iter().map(|(name, value)| (*name, value.to_string())).collect()
}


/// The pins of the read: its cost limits, which a profile may change too, then the lazy text and the order, which it may not.
pub fn read_pins(filter: &Filter) -> Vec<(&'static str, String)> {
    let in_order: &[(&str, u64)] = match (&filter.machine, &filter.dataset, &filter.text) {
        (Some(Machine::Ip(_)), _, _) | (None, None, None) => &[],
        _ => &IN_ORDER_PINS,
    };
    LIMITS
        .iter()
        .chain(LAZY_PINS.iter())
        .chain(in_order)
        .map(|(name, value)| (*name, value.to_string()))
        .collect()
}


/// An unsigned decimal of at most `max_digits` ASCII digits with no sign, no space and no leading zero.
pub fn canonical(text: &str, max_digits: usize) -> Option<u64> {
    let plain =
        !text.is_empty() && text.len() <= max_digits && text.bytes().all(|byte| byte.is_ascii_digit()) && (text == "0" || !text.starts_with('0'));
    plain.then(|| text.parse::<u64>().ok()).flatten()
}


/// `15m`, `1h`, `6h` or `24h`.
pub fn window_of(text: &str) -> Result<i64, EventsError> {
    WINDOWS
        .iter()
        .find(|(name, _)| *name == text)
        .map(|(_, milliseconds)| *milliseconds)
        .ok_or(EventsError::BadRequest)
}


/// An ASCII host name of 1 to 128 bytes: a letter or digit first, then letters, digits, dot, underscore or hyphen.
pub fn host_of(text: &str) -> Result<String, EventsError> {
    let plain = !text.is_empty()
        && text.len() <= MAX_HOST_BYTES
        && text.starts_with(|first: char| first.is_ascii_alphanumeric())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    plain.then(|| text.to_owned()).ok_or(EventsError::BadRequest)
}


/// A source name of 1 to 64 bytes of letters, digits, dot, underscore or hyphen, with no leading hyphen.
pub fn dataset_of(text: &str) -> Result<String, EventsError> {
    let plain = !text.is_empty()
        && text.len() <= MAX_DATASET_BYTES
        && !text.starts_with('-')
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    plain.then(|| text.to_owned()).ok_or(EventsError::BadRequest)
}


/// A searched text of 3 to 128 bytes with no control character; the error never holds it.
pub fn text_of(text: &str) -> Result<String, EventsError> {
    let plain = (MIN_TEXT_BYTES..=MAX_TEXT_BYTES).contains(&text.len()) && !text.chars().any(char::is_control);
    plain.then(|| text.to_owned()).ok_or(EventsError::BadRequest)
}


/// The `:` of a form encoder is `%3A` or `%3a`: each is read once, any other `%` sequence is refused.
pub fn decode_colons(raw: &str) -> Option<String> {
    let mut parts = raw.split('%');
    let head = parts.next()?;
    parts
        .map(|part| part.strip_prefix("3A").or_else(|| part.strip_prefix("3a")))
        .collect::<Option<Vec<&str>>>()
        .map(|rest| rest.iter().fold(head.to_owned(), |text, part| format!("{text}:{part}")))
}


/// A canonical IPv4 or IPv6 text, the one the collector writes into `host.ip`: at most 64 raw bytes of `[0-9a-fA-F.:%]`, one decode of `%3A`, 39 bytes.
pub fn ip_of(raw: &str) -> Result<String, EventsError> {
    let plain = raw.len() <= MAX_IP_RAW_BYTES && raw.bytes().all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b'.' | b':' | b'%'));
    let decoded = plain.then(|| decode_colons(raw)).flatten().ok_or(EventsError::BadRequest)?;
    let address = (decoded.len() <= MAX_IP_BYTES)
        .then(|| decoded.parse::<IpAddr>().ok())
        .flatten()
        .ok_or(EventsError::BadRequest)?;
    (address.to_canonical().to_string() == decoded)
        .then_some(decoded)
        .ok_or(EventsError::BadRequest)
}


/// `<from_ms>.<before_ms>.<skip>`: canonical decimals, `from <= before`, a span of at most a day, a skip of at most `MAX_TIE_SKIP`.
pub fn parse_cursor(text: &str) -> Result<Cursor, EventsError> {
    let parts: Vec<&str> = text.split('.').collect();
    let (from, before, skip) = match parts.as_slice() {
        [from_text, before_text, skip_text] if text.len() <= MAX_CURSOR_BYTES => (
            canonical(from_text, MAX_TIME_DIGITS).and_then(|value| i64::try_from(value).ok()),
            canonical(before_text, MAX_TIME_DIGITS).and_then(|value| i64::try_from(value).ok()),
            canonical(skip_text, MAX_SKIP_DIGITS).and_then(|value| u32::try_from(value).ok()),
        ),
        _ => (None, None, None),
    };
    let (from_ms, before_ms, skipped) = from
        .zip(before)
        .zip(skip)
        .map(|((first, second), third)| (first, second, third))
        .ok_or(EventsError::BadRequest)?;
    (from_ms <= before_ms && before_ms - from_ms <= MAX_SPAN_MS && skipped <= MAX_TIE_SKIP)
        .then_some(Cursor {
            from_ms,
            before_ms,
            skip: skipped,
        })
        .ok_or(EventsError::BadRequest)
}


pub fn render_cursor(cursor: &Cursor) -> String {
    format!("{}.{}.{}", cursor.from_ms, cursor.before_ms, cursor.skip)
}


/// The raw query counted before anything is decoded: at most `MAX_RAW_QUERY_BYTES` bytes and `MAX_PAIRS` pairs, each `key=value`, keys from `KEYS`, none repeated.
pub fn split_pairs(raw: &str) -> Result<Vec<(&str, &str)>, EventsError> {
    let counted = (raw.len() <= MAX_RAW_QUERY_BYTES && raw.split('&').count() <= MAX_PAIRS)
        .then_some(raw)
        .ok_or(EventsError::BadRequest)?;
    let pairs = if counted.is_empty() {
        Vec::new()
    } else {
        counted
            .split('&')
            .map(|pair| pair.split_once('=').ok_or(EventsError::BadRequest))
            .collect::<Result<Vec<_>, _>>()?
    };
    pairs
        .iter()
        .all(|(key, _)| KEYS.contains(key) && pairs.iter().filter(|(other, _)| other == key).count() == 1)
        .then_some(pairs)
        .ok_or(EventsError::BadRequest)
}


/// The checked parts: `window` (default `1h`), `host` or `ip` (never both, and an `ip` read has no `cursor`), `cursor`, `dataset`, `text`.
pub fn query_of(raw: &SearchBody) -> Result<EventsQuery, EventsError> {
    let host = raw.host.as_deref().map(host_of).transpose()?;
    let ip = raw.ip.as_deref().map(ip_of).transpose()?;
    let cursor = raw.cursor.as_deref().map(parse_cursor).transpose()?;
    let machine = match (host, ip, cursor.is_some()) {
        (None, None, _) => Ok(None),
        (Some(name), None, _) => Ok(Some(Machine::Host(name))),
        (None, Some(address), false) => Ok(Some(Machine::Ip(address))),
        _ => Err(EventsError::BadRequest),
    }?;
    Ok(EventsQuery {
        window_ms: window_of(raw.window.as_deref().unwrap_or(DEFAULT_WINDOW))?,
        filter: Filter {
            machine,
            dataset: raw.dataset.as_deref().map(dataset_of).transpose()?,
            text: raw.text.as_deref().map(text_of).transpose()?,
        },
        cursor,
    })
}


/// The query of the GET, with the keys of `KEYS` only: a text or a source is `BadRequest` there, because a URL stays in histories and logs.
pub fn parse_query(raw: Option<&str>) -> Result<EventsQuery, EventsError> {
    let pairs = split_pairs(raw.unwrap_or(""))?;
    let find = |key: &str| pairs.iter().find(|(name, _)| *name == key).map(|(_, value)| (*value).to_owned());
    query_of(&SearchBody {
        window: find(KEY_WINDOW),
        host: find(KEY_HOST),
        ip: find(KEY_IP),
        cursor: find(KEY_CURSOR),
        ..SearchBody::default()
    })
}


/// The body of the POST: one JSON object with the keys of `SearchBody`, none repeated; the serde error is dropped (it repeats the caller's text).
pub fn parse_search(body: &[u8]) -> Result<EventsQuery, EventsError> {
    serde_json::from_slice::<SearchBody>(body)
        .map_err(|_source| EventsError::BadRequest)
        .and_then(|raw| query_of(&raw))
}


/// The cursor of the first page: `before` is now, `from` a window earlier, never below 0; a clock outside 0 to `MAX_NOW_MS` is `Clock`.
pub fn first_cursor(window_ms: i64, now_ms: i64) -> Result<Cursor, EventsError> {
    (0..=MAX_NOW_MS)
        .contains(&now_ms)
        .then(|| Cursor {
            from_ms: (now_ms - window_ms).max(0),
            before_ms: now_ms,
            skip: 0,
        })
        .ok_or(EventsError::Clock)
}


/// The next cursor after `shown` when more follow: the last time's events are skipped by count, and past `tie_cap` the walk goes below it.
pub fn next_page(cursor: &Cursor, shown: &[i64], more: bool, tie_cap: u32) -> Paging {
    let last = shown.last().filter(|_| more);
    let skip_next = last.map(|time| {
        let at_last = u32::try_from(shown.iter().filter(|other| *other == time).count()).unwrap_or(u32::MAX);
        let carried = if *time == cursor.before_ms { cursor.skip } else { 0 };
        at_last.saturating_add(carried)
    });
    match (last, skip_next) {
        (Some(time), Some(skip)) if skip <= tie_cap => Paging {
            next: Some(Cursor {
                from_ms: cursor.from_ms,
                before_ms: *time,
                skip,
            }),
            tie_overflow: false,
        },
        (Some(time), Some(_)) => Paging {
            next: time.checked_sub(1).filter(|below| *below >= cursor.from_ms).map(|below| Cursor {
                from_ms: cursor.from_ms,
                before_ms: below,
                skip: 0,
            }),
            tie_overflow: true,
        },
        _ => Paging {
            next: None,
            tie_overflow: false,
        },
    }
}


/// The one statement: the tenant, the window and the filter as typed parameters (none of the filter's text is formatted in), only the typed skip, the pins before `FORMAT`.
pub fn statement(filter: &Filter, skip: u32) -> String {
    let (host, upper, address, first_order) = match filter.machine {
        None => (None, UPPER_CLAUSE, "", ""),
        Some(Machine::Host(_)) => (Some(HOST_CLAUSE), UPPER_CLAUSE, "", ""),
        Some(Machine::Ip(_)) => (None, IP_UPPER_CLAUSE, IP_CLAUSE, IP_ORDER),
    };
    let first: Vec<&str> = host.into_iter().chain(filter.dataset.as_ref().map(|_name| DATASET_CLAUSE)).collect();
    let prewhere = if first.is_empty() {
        String::new()
    } else {
        format!("\nPREWHERE {}", first.join(" AND "))
    };
    let text = filter.text.as_ref().map_or("", |_searched| TEXT_CLAUSE);
    let pins = pin_clause(&read_pins(filter), FETCH_ROWS);
    format!(
        "{SELECT_LIST}{prewhere}{WHERE_CLAUSE}{upper}{address}{text}\
        \nORDER BY {first_order}{ORDER_LIST}\nLIMIT {FETCH_ROWS} OFFSET {skip}{pins}{FORMAT_JSON}"
    )
}


/// The reply read through `MAX_BODY_BYTES + 1` bytes; a longer body is malformed.
pub fn read_body(reader: &mut dyn Read) -> Result<Vec<u8>, EventsError> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_BODY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_source| EventsError::Unavailable)?;
    (bytes.len() as u64 <= MAX_BODY_BYTES).then_some(bytes).ok_or(EventsError::Malformed)
}


/// A text of at most `cut` characters (the SQL cut is in bytes and `toValidUTF8` never adds characters) and the canonical count of bytes left out.
pub fn clipped(value: String, omitted: &str, cut: usize) -> Result<(String, u64), EventsError> {
    let left_out = canonical(omitted, MAX_OMITTED_DIGITS).ok_or(EventsError::Malformed)?;
    (value.chars().count() <= cut).then_some((value, left_out)).ok_or(EventsError::Malformed)
}


/// One reply line as an event; any text, count or number outside its bound is `Malformed`.
pub fn event_of(raw: RawRow) -> Result<EventView, EventsError> {
    let time_ms = canonical(&raw.out_time, MAX_TIME_DIGITS)
        .and_then(|value| i64::try_from(value).ok())
        .ok_or(EventsError::Malformed)?;
    let (host, host_omitted) = clipped(raw.out_host, &raw.out_host_omitted, HOST_CUT)?;
    let (kind, kind_omitted) = clipped(raw.out_kind, &raw.out_kind_omitted, KIND_CUT)?;
    let (action, action_omitted) = clipped(raw.out_action, &raw.out_action_omitted, ACTION_CUT)?;
    let (outcome, outcome_omitted) = clipped(raw.out_outcome, &raw.out_outcome_omitted, OUTCOME_CUT)?;
    let (dataset, dataset_omitted) = clipped(raw.out_dataset, &raw.out_dataset_omitted, DATASET_CUT)?;
    let (user, user_omitted) = clipped(raw.out_user, &raw.out_user_omitted, USER_CUT)?;
    let (source_ip, source_ip_omitted) = clipped(raw.out_source_ip, &raw.out_source_ip_omitted, SOURCE_IP_CUT)?;
    let (destination_ip, destination_ip_omitted) = clipped(raw.out_destination_ip, &raw.out_destination_ip_omitted, DESTINATION_IP_CUT)?;
    let (process, process_omitted) = clipped(raw.out_process, &raw.out_process_omitted, PROCESS_CUT)?;
    let (message, message_omitted) = clipped(raw.out_message, &raw.out_message_omitted, MESSAGE_CUT)?;
    let ingested_ms = canonical(&raw.out_ingested, MAX_TIME_DIGITS)
        .and_then(|value| i64::try_from(value).ok())
        .ok_or(EventsError::Malformed)?;
    let category_omitted = canonical(&raw.out_category_omitted, MAX_OMITTED_DIGITS).ok_or(EventsError::Malformed)?;
    let category_cut = canonical(&raw.out_category_cut, MAX_OMITTED_DIGITS).ok_or(EventsError::Malformed)?;
    let category_fits = raw.out_category.len() <= MAX_CATEGORIES && raw.out_category.iter().all(|entry| entry.chars().count() <= CATEGORY_CUT);
    let destination_port = canonical(&raw.out_destination_port, MAX_PORT_DIGITS)
        .and_then(|value| u16::try_from(value).ok())
        .ok_or(EventsError::Malformed)?;
    category_fits.then_some(()).ok_or(EventsError::Malformed)?;
    Ok(EventView {
        time_ms,
        ingested_ms,
        host,
        host_omitted,
        kind,
        kind_omitted,
        category: raw.out_category,
        category_omitted,
        category_cut,
        action,
        action_omitted,
        outcome,
        outcome_omitted,
        dataset,
        dataset_omitted,
        user,
        user_omitted,
        source_ip,
        source_ip_omitted,
        destination_ip,
        destination_ip_omitted,
        destination_port,
        process,
        process_omitted,
        message,
        message_omitted,
    })
}


/// The lines of a reply: at most `FETCH_ROWS`, each at most `MAX_LINE_BYTES`, each a row; the serde error is dropped (it repeats the peer's text).
pub fn parse_body(bytes: &[u8]) -> Result<Vec<EventView>, EventsError> {
    let text = std::str::from_utf8(bytes).map_err(|_source| EventsError::Malformed)?;
    let lines: Vec<&str> = if text.is_empty() {
        Vec::new()
    } else {
        text.strip_suffix('\n').ok_or(EventsError::Malformed)?.split('\n').collect()
    };
    (lines.len() as u64 <= FETCH_ROWS && lines.iter().all(|line| line.len() <= MAX_LINE_BYTES))
        .then_some(())
        .ok_or(EventsError::Malformed)?;
    lines
        .iter()
        .map(|line| {
            serde_json::from_str::<RawRow>(line)
                .map_err(|_source| EventsError::Malformed)
                .and_then(event_of)
        })
        .collect()
}


/// Rows inside the window and in order: by time, or for an `ip` read by receipt with device times up to `IP_SKEW_MS` ahead.
pub fn in_order(rows: &[EventView], cursor: &Cursor, filter: &Filter) -> bool {
    let pairs = || rows.iter().zip(rows.iter().skip(1));
    match filter.machine {
        Some(Machine::Ip(_)) => cursor.before_ms.checked_add(IP_SKEW_MS).is_some_and(|upper| {
            rows.iter()
                .all(|row| (cursor.from_ms..=upper).contains(&row.time_ms) && (cursor.from_ms..=cursor.before_ms).contains(&row.ingested_ms))
                && pairs().all(|(newer, older)| newer.ingested_ms >= older.ingested_ms)
        }),
        None | Some(Machine::Host(_)) => {
            rows.iter().all(|row| (cursor.from_ms..=cursor.before_ms).contains(&row.time_ms))
                && pairs().all(|(newer, older)| newer.time_ms >= older.time_ms)
        }
    }
}


/// The error of an error reply: the three read limits by exception code, anything else by class only.
pub fn failure_of(code: Option<u32>, class: InsertClass) -> EventsError {
    match (code, class) {
        (Some(CODE_ROWS), _) => EventsError::ReadLimit(LimitKind::Rows),
        (Some(CODE_BYTES), _) => EventsError::ReadLimit(LimitKind::Bytes),
        (Some(CODE_TIME | CODE_TOO_SLOW), _) => EventsError::ReadLimit(LimitKind::Time),
        (_, InsertClass::Timeout | InsertClass::Unavailable) => EventsError::Unavailable,
        _ => EventsError::Refused,
    }
}


impl From<RunError> for EventsError {
    fn from(error: RunError) -> Self {
        match error {
            RunError::ReaderProfileChanged(count) => EventsError::ProfileChanged(count),
            RunError::Failed(InsertClass::Timeout | InsertClass::Unavailable) | RunError::Body(_) => EventsError::Unavailable,
            _ => EventsError::Refused,
        }
    }
}


/// A host name, source or text over its bound is `BadRequest` before any I/O: `ureq` panics on a URL that is too long.
pub fn check_lengths(filter: &Filter) -> Result<(), EventsError> {
    let host_fits = !matches!(&filter.machine, Some(Machine::Host(name)) if name.len() > MAX_HOST_BYTES);
    let fits = |part: &Option<String>, most: usize| part.as_ref().is_none_or(|value| value.len() <= most);
    (host_fits && fits(&filter.dataset, MAX_DATASET_BYTES) && fits(&filter.text, MAX_TEXT_BYTES))
        .then_some(())
        .ok_or(EventsError::BadRequest)
}


/// The settings check first, then the read, under one deadline (`budget` is the time left). The tenant is only the argument, sent as `param_tenant`.
pub fn read_events(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    tenant: &str,
    request: &EventsRequest,
    budget: &dyn Fn() -> Duration,
) -> Result<Vec<EventView>, EventsError> {
    let scope = tenant_scope(tenant).map_err(|_source| EventsError::Tenant)?;
    check_lengths(&request.filter)?;
    let upper_ms = request.cursor.before_ms.checked_add(IP_SKEW_MS).ok_or(EventsError::Clock)?.to_string();
    check_profile(agent, settings, password, &limits(), left_of(budget)?)?;
    let from_ms = request.cursor.from_ms.to_string();
    let before_ms = request.cursor.before_ms.to_string();
    let machine_params: Vec<(&str, &str)> = match &request.filter.machine {
        None => Vec::new(),
        Some(Machine::Host(name)) => vec![(KEY_HOST, name.as_str())],
        Some(Machine::Ip(address)) => vec![(KEY_IP, address.as_str()), (KEY_UPPER, upper_ms.as_str())],
    };
    let params: Vec<(&str, &str)> = [
        ("tenant", tenant_of(&scope)),
        ("from_ms", from_ms.as_str()),
        ("before_ms", before_ms.as_str()),
    ]
    .into_iter()
    .chain(machine_params)
    .chain(request.filter.dataset.as_deref().map(|name| (KEY_DATASET, name)))
    .chain(request.filter.text.as_deref().map(|searched| (KEY_TEXT, searched)))
    .collect();
    let text = statement(&request.filter, request.cursor.skip);
    let response = post_statement(agent, settings, password, &text, &params, &WAIT_FOR_END, left_of(budget)?)?;
    let code = exception_code(response.headers());
    let rows = match classify_reply(response.status(), code) {
        Some(class) => Err(failure_of(code, class)),
        None => read_body(&mut response.into_body().into_reader()).and_then(|body| parse_body(&body)),
    }?;
    in_order(&rows, &request.cursor, &request.filter)
        .then_some(rows)
        .ok_or(EventsError::Malformed)
}


/// The shared fetch checks, then the events database and a timeout above the pinned read limit.
pub fn validate_events_settings(settings: &FetchSettings) -> Result<(), EventsSettingsError> {
    validate_fetch_settings(settings)?;
    if settings.database.as_deref() != Some(EVENTS_DATABASE) {
        Err(EventsSettingsError::Database)
    } else if settings.timeout_ms < MIN_TIMEOUT_MS {
        Err(EventsSettingsError::Timeout)
    } else {
        Ok(())
    }
}


/// Strict YAML through the shared loader, then the events checks.
pub fn load_events_settings(path: &Path) -> Result<FetchSettings, EventsSettingsError> {
    let settings = load_fetch_settings(path)?;
    validate_events_settings(&settings)?;
    Ok(settings)
}


/// One settings snapshot per read: validated, the agent and the password read afresh, `settings.timeout_ms` as the one deadline.
pub fn fetch_events(settings: &FetchSettings, tenant: &str, request: &EventsRequest) -> Result<Vec<EventView>, EventsError> {
    validate_events_settings(settings).map_err(|_source| EventsError::Setup)?;
    let agent = agent_for(settings).map_err(|_source| EventsError::Setup)?;
    let password = read_key(settings).map_err(|_source| EventsError::Setup)?;
    let started = Instant::now();
    let deadline = Duration::from_millis(settings.timeout_ms);
    read_events(&agent, settings, &password, tenant, request, &|| {
        deadline.saturating_sub(started.elapsed())
    })
}
