use crate::command_outcome::{millis_of, OutcomeReadError, CLOCK_SKEW_SECONDS, MAX_AGENT_BYTES};
use crate::events::{canonical, failure_of, limits, validate_events_settings, EventsError, FetchSettings, LimitKind, FORMAT_JSON};
use crate::run::{check_profile, left_of, send_statement};
use core_pg::scope::{tenant_of, TenantScope};
use metric_alerts::fetch::{agent_for, read_key};
use serde::Deserialize;
use siem_ingest::clickhouse::{classify_reply, exception_code};
use siem_ingest::reader_profile::pin_clause;
use std::io::Read;
use std::time::{Duration, Instant};
use ureq::Agent;


pub const ANSWERED_WINDOW_SECONDS: u64 = 7_200;


/// 10 000 agents with two key classes each.
pub const MAX_ANSWERED_ROWS: u64 = 20_000;


pub const MAX_ANSWERED_LINE_BYTES: u64 = 192;


pub const MAX_ANSWERED_BODY_BYTES: u64 = MAX_ANSWERED_ROWS * MAX_ANSWERED_LINE_BYTES;


/// The digits of the largest `u64`.
pub const MAX_SEQUENCE_DIGITS: usize = 20;


/// The ClickHouse code of a result over `max_result_rows`.
pub const CODE_RESULT_ROWS: u32 = 396;


pub const ROUTINE_WORD: &str = "routine";


pub const SENSITIVE_WORD: &str = "sensitive";


pub const ANSWERED_SELECT: &str = "SELECT
toValidUTF8(substring(`agent.id`, 1, 65)) AS out_agent,
`agent.command.key_class` AS out_class,
toString(max(`agent.command.sequence`)) AS out_sequence
FROM events
WHERE tenant = {tenant:String}
AND `event.dataset` = 'ostyr.agent.command'
AND `agent.command.key_class` IN ('routine', 'sensitive')
AND `agent.command.sequence` > 0
AND `agent.id` != ''
AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({to_ms:Int64}, 'UTC')
GROUP BY out_agent, out_class
ORDER BY out_agent, out_class";


/// The key class of an order, as the agent's outcome line names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnsweredClass {
    Routine,
    Sensitive,
}


/// The highest order number one agent answered for one key class, a failed order included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnsweredRow {
    pub agent: String,
    pub class: AnsweredClass,
    pub sequence: u64,
}


/// The whole list of the tenant, and how many rows were left out because one of their values is out of bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnsweredRead {
    pub rows: Vec<AnsweredRow>,
    pub skipped: u64,
}


/// One reply line exactly as the statement names its columns.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawAnswered {
    pub out_agent: String,
    pub out_class: String,
    pub out_sequence: String,
}


/// The one statement: typed parameters only, the pins before `FORMAT`.
pub fn answered_statement() -> String {
    format!("{ANSWERED_SELECT}{}{FORMAT_JSON}", pin_clause(&limits(), MAX_ANSWERED_ROWS))
}


/// The window in milliseconds: `ANSWERED_WINDOW_SECONDS` before `now_seconds` (never below 0) to `CLOCK_SKEW_SECONDS` after it.
pub fn answered_window(now_seconds: u64) -> Result<(String, String), OutcomeReadError> {
    let from = millis_of(now_seconds.saturating_sub(ANSWERED_WINDOW_SECONDS))?;
    let to = now_seconds
        .checked_add(CLOCK_SKEW_SECONDS)
        .ok_or(OutcomeReadError::Window)
        .and_then(millis_of)?;
    Ok((from, to))
}


pub fn class_of(word: &str) -> Option<AnsweredClass> {
    match word {
        ROUTINE_WORD => Some(AnsweredClass::Routine),
        SENSITIVE_WORD => Some(AnsweredClass::Sensitive),
        _ => None,
    }
}


/// A row whose three values are in bounds: an agent id of 1 to `MAX_AGENT_BYTES` bytes, a known class, a canonical number above 0.
pub fn answered_row(raw: RawAnswered) -> Option<AnsweredRow> {
    let sequence = canonical(&raw.out_sequence, MAX_SEQUENCE_DIGITS).filter(|number| *number > 0);
    match (class_of(&raw.out_class), sequence) {
        (Some(class), Some(number)) if (1..=MAX_AGENT_BYTES).contains(&raw.out_agent.len()) => Some(AnsweredRow {
            agent: raw.out_agent,
            class,
            sequence: number,
        }),
        _ => None,
    }
}


/// One line, which must be the expected JSON object (serde alone takes an array too); the serde error is dropped, it repeats the peer's text.
pub fn parse_answered_line(line: &str) -> Result<Option<AnsweredRow>, OutcomeReadError> {
    line.starts_with('{')
        .then(|| serde_json::from_str::<RawAnswered>(line).ok())
        .flatten()
        .map(answered_row)
        .ok_or(OutcomeReadError::MalformedReply)
}


/// The lines are counted before any is parsed; more than `MAX_ANSWERED_ROWS` is an error, never a shorter list.
pub fn parse_answered_body(bytes: &[u8]) -> Result<AnsweredRead, OutcomeReadError> {
    let text = std::str::from_utf8(bytes).map_err(|_source| OutcomeReadError::MalformedReply)?;
    (text.is_empty() || text.ends_with('\n'))
        .then_some(())
        .ok_or(OutcomeReadError::MalformedReply)?;
    (text.matches('\n').count() as u64 <= MAX_ANSWERED_ROWS)
        .then_some(())
        .ok_or(OutcomeReadError::ReadLimit(LimitKind::Rows))?;
    let parsed = text
        .split_terminator('\n')
        .map(parse_answered_line)
        .collect::<Result<Vec<_>, OutcomeReadError>>()?;
    let skipped = parsed.iter().filter(|row| row.is_none()).count() as u64;
    Ok(AnsweredRead {
        rows: parsed.into_iter().flatten().collect(),
        skipped,
    })
}


/// The reply read through `MAX_ANSWERED_BODY_BYTES + 1` bytes; a longer body is `BodyOverCap`.
pub fn read_answered_body(reader: &mut dyn Read) -> Result<Vec<u8>, OutcomeReadError> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_ANSWERED_BODY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_source| OutcomeReadError::Unavailable)?;
    (bytes.len() as u64 <= MAX_ANSWERED_BODY_BYTES)
        .then_some(bytes)
        .ok_or(OutcomeReadError::BodyOverCap)
}


/// The settings check first, then the read, under one deadline (`budget` is the time left). The tenant is only the argument, sent as `param_tenant`.
pub fn read_answered(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    tenant: &TenantScope,
    now_seconds: u64,
    budget: &dyn Fn() -> Duration,
) -> Result<AnsweredRead, OutcomeReadError> {
    let (from_ms, to_ms) = answered_window(now_seconds)?;
    let checking = left_of(budget).map_err(EventsError::from)?;
    check_profile(agent, settings, password, &limits(), checking).map_err(EventsError::from)?;
    let params = [("tenant", tenant_of(tenant)), ("from_ms", from_ms.as_str()), ("to_ms", to_ms.as_str())];
    let remaining = left_of(budget).map_err(EventsError::from)?;
    let response = send_statement(agent, settings, password, &answered_statement(), &params, remaining).map_err(EventsError::from)?;
    let code = exception_code(response.headers());
    match (classify_reply(response.status(), code), code) {
        (Some(_), Some(CODE_RESULT_ROWS)) => Err(OutcomeReadError::ReadLimit(LimitKind::Rows)),
        (Some(class), _) => Err(OutcomeReadError::from(failure_of(code, class))),
        (None, _) => read_answered_body(&mut response.into_body().into_reader()).and_then(|body| parse_answered_body(&body)),
    }
}


/// One settings snapshot per read: validated, the agent and the password read afresh, `settings.timeout_ms` as the one deadline.
pub fn fetch_answered(settings: &FetchSettings, tenant: &TenantScope, now_seconds: u64) -> Result<AnsweredRead, OutcomeReadError> {
    validate_events_settings(settings).map_err(|_source| OutcomeReadError::Setup)?;
    let agent = agent_for(settings).map_err(|_source| OutcomeReadError::Setup)?;
    let password = read_key(settings).map_err(|_source| OutcomeReadError::Setup)?;
    let started = Instant::now();
    let deadline = Duration::from_millis(settings.timeout_ms);
    read_answered(&agent, settings, &password, tenant, now_seconds, &|| {
        deadline.saturating_sub(started.elapsed())
    })
}
