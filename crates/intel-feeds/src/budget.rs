//! What the tenant's table already holds, read by the writer before a round so a round never takes the table past what the RPZ read can return.

use crate::config::{validate_clickhouse, ClickhouseConfig, FeedConfig};
use crate::limits::{DIGEST_HEX_CHARS, MAX_LOGGED_FEED_NAMES, MAX_READER_SKEW_SECONDS, MAX_READ_BYTES, MAX_READ_ROWS, MAX_SCAN_ROWS};
use crate::lines::numbered_lines;
use crate::load::{agent_for, ensure_schema, LoadError};
use crate::model::IocType;
use crate::read::{check_profile, remaining_of, row_params, send_statement, ReadError, EXCEPTION_PREFIX};
use crate::store::{bytes_statement, count_statement, digest_statement, keys_statement, top_statement};
use crate::types::{ElapsedFn, IocKey};
use core_pg::password::read_password;
use serde::Deserialize;
use siem_ingest::clickhouse::{classify_reply, exception_code};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Read};
use std::time::Instant;
use time::{Duration, OffsetDateTime};


pub const CODE_RESULT_ROWS: u32 = 396;


pub const CODE_ROWS_LIMIT: u32 = 158;


/// The server stopped a read: 158 is the scan or group cap (`ScanCapHit`), 396 the result row cap (`TooManyRows`).
pub fn rows_error(code: Option<u32>, max_rows: usize) -> Option<ReadError> {
    match code {
        Some(CODE_ROWS_LIMIT) => Some(ReadError::ScanCapHit(MAX_SCAN_ROWS)),
        Some(CODE_RESULT_ROWS) => Some(ReadError::TooManyRows(max_rows)),
        _ => None,
    }
}


/// One feed's share of the table and the digests of the distinct values it holds (none when it already holds more than the share: `exceeded`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FeedRoom {
    pub cap: usize,
    pub digests: BTreeSet<String>,
    pub exceeded: bool,
}


/// The tenant's live rows: the read-type keys (empty when `exceeded`), the count of every type, the feeds holding the most, and the room of every feed with a share.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stored {
    pub keys: BTreeSet<IocKey>,
    pub live: usize,
    pub bytes: u64,
    pub exceeded: bool,
    pub top: Vec<(String, u64)>,
    pub feeds: BTreeMap<String, FeedRoom>,
}


#[derive(Deserialize)]
pub struct KeyRow {
    pub ioc_type: IocType,
    pub value: String,
}


#[derive(Deserialize)]
pub struct CountRow {
    pub live: usize,
}


#[derive(Deserialize)]
pub struct BytesRow {
    pub bytes: u64,
}


#[derive(Deserialize)]
pub struct TopRow {
    pub feed: String,
    pub live: u64,
}


#[derive(Deserialize)]
pub struct DigestRow {
    pub digest: String,
}


/// `fetch_params` with the tenant, the time and the limit as its only parameters.
pub fn fetch_lines(
    agent: &ureq::Agent,
    config: &ClickhouseConfig,
    password: &str,
    statement: &str,
    now: OffsetDateTime,
    max_rows: usize,
    elapsed: &ElapsedFn,
) -> Result<Vec<String>, ReadError> {
    fetch_params(agent, config, password, statement, &row_params(config, now, max_rows), max_rows, elapsed)
}


/// Reads at most `max_rows` lines of one reply under what is left of the deadline; more rows, or the exception code 396, is `TooManyRows`.
pub fn fetch_params(
    agent: &ureq::Agent,
    config: &ClickhouseConfig,
    password: &str,
    statement: &str,
    params: &[(&str, String)],
    max_rows: usize,
    elapsed: &ElapsedFn,
) -> Result<Vec<String>, ReadError> {
    let response = send_statement(agent, config, password, statement, params, remaining_of(config, elapsed)?)?;
    let code = exception_code(response.headers());
    if let Some(refused) = rows_error(code, max_rows) {
        Err(refused)
    } else if let Some(class) = classify_reply(response.status(), code) {
        Err(ReadError::Refused(class))
    } else {
        let mut reader = BufReader::new(response.into_body().into_reader().take(MAX_READ_BYTES + 1));
        let lines = reply_lines(&mut reader, max_rows);
        if reader.get_ref().limit() == 0 {
            Err(ReadError::TooManyBytes(MAX_READ_BYTES))
        } else {
            lines
        }
    }
}


/// Every line of the reply; a line that is too long, not UTF-8 or an exception is an error, never a skipped row.
pub fn reply_lines(reader: &mut dyn std::io::BufRead, max_rows: usize) -> Result<Vec<String>, ReadError> {
    numbered_lines(reader).try_fold(Vec::new(), |mut lines, line| {
        let text = line.map_err(ReadError::Body)?.text.map_err(|_unusable| ReadError::MalformedReply)?;
        if text.starts_with(EXCEPTION_PREFIX) {
            Err(ReadError::ExceptionInBody)
        } else if lines.len() >= max_rows {
            Err(ReadError::TooManyRows(max_rows))
        } else {
            lines.push(text);
            Ok(lines)
        }
    })
}


pub fn key_row(line: &str) -> Result<IocKey, ReadError> {
    serde_json::from_str::<KeyRow>(line)
        .map(|row| (row.ioc_type, row.value))
        .map_err(|_malformed| ReadError::MalformedReply)
}


pub fn count_row(lines: &[String]) -> Result<usize, ReadError> {
    lines
        .first()
        .ok_or(ReadError::MalformedReply)
        .and_then(|line| serde_json::from_str::<CountRow>(line).map_err(|_malformed| ReadError::MalformedReply))
        .map(|row| row.live)
}


pub fn bytes_row(lines: &[String]) -> Result<u64, ReadError> {
    lines
        .first()
        .ok_or(ReadError::MalformedReply)
        .and_then(|line| serde_json::from_str::<BytesRow>(line).map_err(|_malformed| ReadError::MalformedReply))
        .map(|row| row.bytes)
}


pub fn top_row(line: &str) -> Result<(String, u64), ReadError> {
    serde_json::from_str::<TopRow>(line)
        .map(|row| (row.feed, row.live))
        .map_err(|_malformed| ReadError::MalformedReply)
}


/// A digest is exactly 64 lowercase hexadecimal characters; the text of a bad line is never kept.
pub fn digest_row(line: &str) -> Result<String, ReadError> {
    serde_json::from_str::<DigestRow>(line)
        .ok()
        .map(|row| row.digest)
        .filter(|digest| digest.len() == DIGEST_HEX_CHARS && digest.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or(ReadError::MalformedReply)
}


/// The key query: `exceeded` when the table already holds more read-type rows than the read can return.
pub fn read_keys(
    agent: &ureq::Agent,
    config: &ClickhouseConfig,
    password: &str,
    now: OffsetDateTime,
    elapsed: &ElapsedFn,
) -> Result<(BTreeSet<IocKey>, bool), ReadError> {
    let statement = keys_statement(&config.database, &config.table)?;
    match fetch_lines(agent, config, password, &statement, now, MAX_READ_ROWS, elapsed) {
        Err(ReadError::TooManyRows(_) | ReadError::ScanCapHit(_) | ReadError::TooManyBytes(_)) => Ok((BTreeSet::new(), true)),
        other => other
            .and_then(|lines| lines.iter().map(|line| key_row(line)).collect::<Result<BTreeSet<_>, _>>())
            .map(|keys| (keys, false)),
    }
}


/// The count of the tenant's live rows of every type.
pub fn read_live(
    agent: &ureq::Agent,
    config: &ClickhouseConfig,
    password: &str,
    now: OffsetDateTime,
    elapsed: &ElapsedFn,
) -> Result<usize, ReadError> {
    let statement = count_statement(&config.database, &config.table)?;
    fetch_lines(agent, config, password, &statement, now, 1, elapsed).and_then(|lines| count_row(&lines))
}


/// The bytes the RPZ read would return for the live rows (`store::row_bytes`, counted by the server); a scan or group cap hit saturates it.
pub fn read_bytes(
    agent: &ureq::Agent,
    config: &ClickhouseConfig,
    password: &str,
    now: OffsetDateTime,
    elapsed: &ElapsedFn,
) -> Result<u64, ReadError> {
    let statement = bytes_statement(&config.database, &config.table)?;
    match fetch_lines(agent, config, password, &statement, now, 1, elapsed) {
        Err(ReadError::ScanCapHit(_)) => Ok(u64::MAX),
        other => other.and_then(|lines| bytes_row(&lines)),
    }
}


/// The feeds holding the most live rows, at most `MAX_LOGGED_FEED_NAMES`.
pub fn read_top(
    agent: &ureq::Agent,
    config: &ClickhouseConfig,
    password: &str,
    now: OffsetDateTime,
    elapsed: &ElapsedFn,
) -> Result<Vec<(String, u64)>, ReadError> {
    let statement = top_statement(&config.database, &config.table)?;
    fetch_lines(agent, config, password, &statement, now, MAX_LOGGED_FEED_NAMES, elapsed)
        .and_then(|lines| lines.iter().map(|line| top_row(line)).collect())
}


/// What one feed holds of its share: more values than the share is `exceeded` for that feed only, any other failure fails the whole read.
pub fn read_room(
    agent: &ureq::Agent,
    config: &ClickhouseConfig,
    password: &str,
    share: (&str, usize),
    now: OffsetDateTime,
    elapsed: &ElapsedFn,
) -> Result<FeedRoom, ReadError> {
    let (feed, cap) = share;
    let statement = digest_statement(&config.database, &config.table, cap)?;
    let params: Vec<(&str, String)> = row_params(config, now, cap)
        .into_iter()
        .chain([("param_feed", feed.to_owned())])
        .collect();
    match fetch_params(agent, config, password, &statement, &params, cap, elapsed) {
        Err(ReadError::TooManyRows(_)) => Ok(FeedRoom {
            cap,
            digests: BTreeSet::new(),
            exceeded: true,
        }),
        other => other
            .and_then(|lines| lines.iter().map(|line| digest_row(line)).collect::<Result<BTreeSet<_>, _>>())
            .map(|digests| FeedRoom {
                cap,
                digests,
                exceeded: false,
            }),
    }
}


/// The settings check, the key query, the count of every type, the biggest feeds, the bytes and the room of each feed with a share, under one deadline, after the schema exists.
pub fn read_stored_timed(config: &ClickhouseConfig, feeds: &[FeedConfig], now: OffsetDateTime, elapsed: &ElapsedFn) -> Result<Stored, ReadError> {
    validate_clickhouse(config).map_err(LoadError::Settings)?;
    let password = read_password(&config.password_file).map_err(LoadError::Password)?;
    let key = std::str::from_utf8(&password).map_err(LoadError::PasswordEncoding)?;
    let agent = agent_for(config)?;
    ensure_schema(&agent, config, key, elapsed)?;
    check_profile(&agent, config, key, remaining_of(config, elapsed)?)?;
    let skewed = now.saturating_sub(Duration::seconds(MAX_READER_SKEW_SECONDS));
    let (keys, exceeded) = read_keys(&agent, config, key, skewed, elapsed)?;
    let live = read_live(&agent, config, key, skewed, elapsed)?;
    let top = read_top(&agent, config, key, skewed, elapsed)?;
    let bytes = read_bytes(&agent, config, key, skewed, elapsed)?;
    let rooms = feeds
        .iter()
        .filter_map(|feed| feed.max_live_rows.map(|cap| (feed.name.as_str(), cap)))
        .map(|share| read_room(&agent, config, key, share, skewed, elapsed).map(|room| (share.0.to_owned(), room)))
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    Ok(Stored {
        keys,
        live,
        bytes,
        exceeded,
        top,
        feeds: rooms,
    })
}


pub fn read_stored(config: &ClickhouseConfig, feeds: &[FeedConfig], now: OffsetDateTime) -> Result<Stored, ReadError> {
    let started = Instant::now();
    read_stored_timed(config, feeds, now, &|| started.elapsed())
}
