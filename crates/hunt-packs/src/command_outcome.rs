use crate::events::{failure_of, limits, validate_events_settings, EventsError, FetchSettings, LimitKind};
use crate::events::{FORMAT_JSON, MILLIS_PER_SECOND, OUTCOME_CUT};
use crate::run::{check_profile, left_of, send_statement};
use core_pg::scope::{tenant_of, TenantScope};
use metric_alerts::fetch::{agent_for, read_key};
use serde::Deserialize;
use siem_ingest::clickhouse::{classify_reply, exception_code};
use siem_ingest::reader_profile::pin_clause;
use std::io::Read;
use std::time::{Duration, Instant};
use thiserror::Error;
use ureq::Agent;


pub const CLOCK_SKEW_SECONDS: u64 = 600;


pub const OUTCOME_SETTLE_SECONDS: u64 = 300;


pub const MAX_OUTCOME_ROWS: u64 = 2;


pub const REASON_CUT: usize = 64;


pub const MAX_AGENT_BYTES: usize = 64;


pub const MAX_KIND_BYTES: usize = 14;


pub const MAX_OUTCOME_LINE_BYTES: u64 = 1_024;


pub const MAX_OUTCOME_BODY_BYTES: u64 = MAX_OUTCOME_ROWS * MAX_OUTCOME_LINE_BYTES;


pub const OUTCOME_SELECT: &str = "SELECT DISTINCT
toValidUTF8(substring(`event.outcome`, 1, 65)) AS out_outcome,
toValidUTF8(substring(`agent.command.reason`, 1, 65)) AS out_reason
FROM events
WHERE tenant = {tenant:String}
AND `agent.id` = {agent:String}
AND `event.dataset` = 'ostyr.agent.command'
AND `agent.command.kind` = {kind:String}
AND `agent.command.sequence` = {sequence:UInt64}
AND `agent.command.issued_at` = {issued_at:UInt64}
AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({to_ms:Int64}, 'UTC')
ORDER BY out_outcome, out_reason
LIMIT 2";


/// The command a caller names, every part already checked by the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeKey {
    pub kind: String,
    pub agent: String,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
}


/// One reported pair exactly as stored, cut to its length bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomePair {
    pub outcome: String,
    pub reason: String,
}


/// At most `MAX_OUTCOME_ROWS` distinct pairs, as the store returned them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutcomeRows {
    pub pairs: Vec<OutcomePair>,
}


/// One reply line exactly as the statement names its columns.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawOutcome {
    pub out_outcome: String,
    pub out_reason: String,
}


/// Every text is fixed: the server's message, a row, the SQL, the URL and the password never reach an error.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum OutcomeReadError {
    #[error("the command key is not usable")]
    BadKey,
    #[error("the time window leaves the supported range")]
    Window,
    #[error("the read passed its limit")]
    ReadLimit(LimitKind),
    #[error("the reply is larger than its byte cap")]
    BodyOverCap,
    #[error("the reply is malformed")]
    MalformedReply,
    #[error("reader_profile_changed: {0} setting(s) outside the allowed list")]
    ProfileChanged(usize),
    #[error("the event store is unavailable")]
    Unavailable,
    #[error("the event store refused the read")]
    Refused,
    #[error("the reader settings could not be used")]
    Setup,
}


impl From<EventsError> for OutcomeReadError {
    fn from(error: EventsError) -> Self {
        match error {
            EventsError::ReadLimit(kind) => OutcomeReadError::ReadLimit(kind),
            EventsError::Malformed => OutcomeReadError::MalformedReply,
            EventsError::ProfileChanged(count) => OutcomeReadError::ProfileChanged(count),
            EventsError::Unavailable => OutcomeReadError::Unavailable,
            EventsError::Setup => OutcomeReadError::Setup,
            EventsError::BadRequest | EventsError::Tenant | EventsError::Clock | EventsError::Refused | EventsError::Join => {
                OutcomeReadError::Refused
            }
        }
    }
}


/// The one statement: typed parameters only, the pins before `FORMAT`.
pub fn outcome_statement() -> String {
    format!("{OUTCOME_SELECT}{}{FORMAT_JSON}", pin_clause(&limits(), MAX_OUTCOME_ROWS))
}


/// Seconds as a millisecond count in text, refused when it leaves `i64`.
pub fn millis_of(seconds: u64) -> Result<String, OutcomeReadError> {
    seconds
        .checked_mul(MILLIS_PER_SECOND)
        .and_then(|millis| i64::try_from(millis).ok())
        .map(|millis| millis.to_string())
        .ok_or(OutcomeReadError::Window)
}


/// The window in milliseconds: from `issued_at` less the skew (never below 0) to `expires_at` plus the skew and the settle margin.
pub fn window_of(key: &OutcomeKey) -> Result<(String, String), OutcomeReadError> {
    let from = millis_of(key.issued_at.saturating_sub(CLOCK_SKEW_SECONDS))?;
    let to = key
        .expires_at
        .checked_add(CLOCK_SKEW_SECONDS + OUTCOME_SETTLE_SECONDS)
        .ok_or(OutcomeReadError::Window)
        .and_then(millis_of)?;
    Ok((from, to))
}


/// The reply read through `MAX_OUTCOME_BODY_BYTES + 1` bytes; a longer body is `BodyOverCap`.
pub fn read_outcome_body(reader: &mut dyn Read) -> Result<Vec<u8>, OutcomeReadError> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_OUTCOME_BODY_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_source| OutcomeReadError::Unavailable)?;
    (bytes.len() as u64 <= MAX_OUTCOME_BODY_BYTES)
        .then_some(bytes)
        .ok_or(OutcomeReadError::BodyOverCap)
}


/// A text of at most `cut` characters.
pub fn bounded(text: String, cut: usize) -> Result<String, OutcomeReadError> {
    (text.chars().count() <= cut).then_some(text).ok_or(OutcomeReadError::MalformedReply)
}


/// The lines of a reply: at most `MAX_OUTCOME_ROWS`, each a row; the serde error is dropped (it repeats the peer's text).
pub fn parse_outcome_body(bytes: &[u8]) -> Result<OutcomeRows, OutcomeReadError> {
    let text = std::str::from_utf8(bytes).map_err(|_source| OutcomeReadError::MalformedReply)?;
    let lines: Vec<&str> = if text.is_empty() {
        Vec::new()
    } else {
        text.strip_suffix('\n').ok_or(OutcomeReadError::MalformedReply)?.split('\n').collect()
    };
    (lines.len() as u64 <= MAX_OUTCOME_ROWS)
        .then_some(())
        .ok_or(OutcomeReadError::MalformedReply)?;
    let pairs = lines
        .iter()
        .map(|line| {
            let raw = serde_json::from_str::<RawOutcome>(line).map_err(|_source| OutcomeReadError::MalformedReply)?;
            Ok(OutcomePair {
                outcome: bounded(raw.out_outcome, OUTCOME_CUT)?,
                reason: bounded(raw.out_reason, REASON_CUT)?,
            })
        })
        .collect::<Result<Vec<_>, OutcomeReadError>>()?;
    Ok(OutcomeRows { pairs })
}


/// An agent id of 1 to `MAX_AGENT_BYTES` bytes (the agent identity cap) and a kind of 1 to `MAX_KIND_BYTES` (the longest command word).
pub fn check_key(key: &OutcomeKey) -> Result<(), OutcomeReadError> {
    ((1..=MAX_AGENT_BYTES).contains(&key.agent.len()) && (1..=MAX_KIND_BYTES).contains(&key.kind.len()))
        .then_some(())
        .ok_or(OutcomeReadError::BadKey)
}


/// The settings check first, then the read, under one deadline (`budget` is the time left). The tenant is only the argument, sent as `param_tenant`.
pub fn read_command_outcome(
    agent: &Agent,
    settings: &FetchSettings,
    password: &str,
    tenant: &TenantScope,
    key: &OutcomeKey,
    budget: &dyn Fn() -> Duration,
) -> Result<OutcomeRows, OutcomeReadError> {
    check_key(key)?;
    let (from_ms, to_ms) = window_of(key)?;
    let checking = left_of(budget).map_err(EventsError::from)?;
    check_profile(agent, settings, password, &limits(), checking).map_err(EventsError::from)?;
    let sequence = key.sequence.to_string();
    let issued_at = key.issued_at.to_string();
    let params = [
        ("tenant", tenant_of(tenant)),
        ("agent", key.agent.as_str()),
        ("kind", key.kind.as_str()),
        ("sequence", sequence.as_str()),
        ("issued_at", issued_at.as_str()),
        ("from_ms", from_ms.as_str()),
        ("to_ms", to_ms.as_str()),
    ];
    let remaining = left_of(budget).map_err(EventsError::from)?;
    let response = send_statement(agent, settings, password, &outcome_statement(), &params, remaining).map_err(EventsError::from)?;
    let code = exception_code(response.headers());
    match classify_reply(response.status(), code) {
        Some(class) => Err(OutcomeReadError::from(failure_of(code, class))),
        None => read_outcome_body(&mut response.into_body().into_reader()).and_then(|body| parse_outcome_body(&body)),
    }
}


/// One settings snapshot per read: validated, the agent and the password read afresh, `settings.timeout_ms` as the one deadline.
pub fn fetch_command_outcome(settings: &FetchSettings, tenant: &TenantScope, key: &OutcomeKey) -> Result<OutcomeRows, OutcomeReadError> {
    validate_events_settings(settings).map_err(|_source| OutcomeReadError::Setup)?;
    let agent = agent_for(settings).map_err(|_source| OutcomeReadError::Setup)?;
    let password = read_key(settings).map_err(|_source| OutcomeReadError::Setup)?;
    let started = Instant::now();
    let deadline = Duration::from_millis(settings.timeout_ms);
    read_command_outcome(&agent, settings, &password, tenant, key, &|| deadline.saturating_sub(started.elapsed()))
}
