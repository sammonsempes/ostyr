//! `GET /commands/{kind}/{agent}/{sequence}/{issued_at}`: the outcome an agent reported for one command, read from the events store under the events permit.
#![cfg(unix)]


use crate::events::EventsRuntime;
use crate::types::{JoinedRead, OutcomeReadFn};
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, RawQuery};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use command_issue::issue::check_agent_id;
use command_issue::limits::{ISSUE_LIFETIME_SECONDS, LIFETIME_SECONDS};
use core_api::failure::error_response;
use core_api::model::{ApiError, ApiIdentity, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_auth::rbac::PERMISSION_EVENTS_READ;
use core_config::reload::current_config;
use core_pg::scope::{tenant_scope, TenantScope};
use hunt_packs::command_outcome::{fetch_command_outcome, OutcomeKey, OutcomePair, OutcomeReadError, OutcomeRows, REASON_CUT};
use hunt_packs::events::FetchSettings;
use hunt_packs::events_api::fixed;
use hunt_packs::types::SettingsFn;
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};


pub const OUTCOME_PATH: &str = "/commands/{kind}/{agent}/{sequence}/{issued_at}";


/// The longest an agent runs one scan: the platform depends on no agent crate, so nothing but this number follows theirs.
pub const AV_SCAN_MAX_RUN_SECONDS: u64 = 3_600;


/// Each command word that is served, with the seconds after its issue at which the agent can still write its last outcome.
pub const KIND_SPANS: [(&str, u64); 3] = [
    ("ping", LIFETIME_SECONDS),
    ("collect_status", LIFETIME_SECONDS),
    ("av_scan", ISSUE_LIFETIME_SECONDS + AV_SCAN_MAX_RUN_SECONDS),
];


/// How a person is told each answer, `av_scan` above all: the words come from the agents and are never turned into health.
pub const OUTCOME_WORDING: &str = "The outcome the agent reported, or a named state. \
`state` alone is never enough to show an `av_scan`: on Windows every scan is a `failure`. How to show an `av_scan`, by `state` and `reason`:\n\n\
- `success`, `ok`: \"no threat found in what was scanned\"; never \"clean\" or \"safe\"\n\
- `failure`, `threat_found`: \"threat found\"\n\
- `failure`, `spool_full` or `append_failed`: \"threat found, its event was not stored: read the audit log of the machine\"\n\
- `failure`, `scan_ended`: \"ended, nothing proved: look at the malware events of the machine\"\n\
- `failure`, any other word: \"no result\", with the word as it is, and \"a threat may have been found: look at the malware events of the machine\"\n\
- `outcome_unknown`: \"no answer: running, refused, lost, or the machine is offline\"; a scan takes up to one hour\n\
- `outcome_conflict`, `reason_invalid`, `outcome_invalid`: \"unreadable answer: look at the malware events of the machine\"\n\n\
Malware events are matched by path, never by time.";


/// The 503 also stands for a read that no retry can serve, which only the log names.
pub const UNAVAILABLE_WORDING: &str = "The event store cannot be read now. \
A tenant with more than 10 000 000 events in the time the read covers (86 minutes for `av_scan`, 30 for the others) gets it at each retry; \
the log of the platform then says `read_limit`.";


pub const MAX_DECIMAL_DIGITS: usize = 20;


pub const OK_REASON: &str = "ok";


pub const OUTCOME_SUCCESS: &str = "success";


pub const OUTCOME_FAILURE: &str = "failure";


pub const STATE_UNKNOWN: &str = "outcome_unknown";


pub const STATE_CONFLICT: &str = "outcome_conflict";


pub const STATE_OUTCOME_INVALID: &str = "outcome_invalid";


pub const STATE_REASON_INVALID: &str = "reason_invalid";


pub const SOURCE_AGENT: &str = "agent_reported";


pub const UNAVAILABLE_CODE: &str = "outcome_store_unavailable";


pub const BUSY_CODE: &str = "too_many_requests";


/// Everything one read needs: the settings snapshot source, the events module permits and the injectable read.
#[derive(Clone)]
pub struct OutcomeState {
    pub settings: SettingsFn,
    pub permits: Arc<Semaphore>,
    pub read: OutcomeReadFn,
}


/// The answer: a state word, who says so, and the reason word only when it passed the grammar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OutcomeView {
    pub state: &'static str,
    pub source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}


#[derive(OpenApi)]
#[openapi(paths(outcome_endpoint), components(schemas(OutcomeView)))]
pub struct OutcomesDoc;


/// Decimal digits only, no leading zero, at most 20 of them, and a value that fits `u64`.
pub fn decimal(text: &str) -> Option<u64> {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    (digits && text.len() <= MAX_DECIMAL_DIGITS && !text.starts_with('0'))
        .then(|| text.parse::<u64>().ok())
        .flatten()
}


/// The key of one command from the four path parts; `expires_at` is the issue time plus the span of the kind, never a parameter.
pub fn key_of(kind: &str, agent: &str, sequence: &str, issued_at: &str) -> Option<OutcomeKey> {
    let issued = decimal(issued_at)?;
    let span = KIND_SPANS.iter().find_map(|(word, seconds)| (*word == kind).then_some(*seconds))?;
    let expires_at = issued.checked_add(span)?;
    check_agent_id(agent).ok()?;
    Some(OutcomeKey {
        kind: kind.to_owned(),
        agent: agent.to_owned(),
        sequence: decimal(sequence)?,
        issued_at: issued,
        expires_at,
    })
}


/// A reason word of the agent line grammar: 1 to 64 bytes of `a-z`, `0-9` and `_`.
pub fn valid_reason(reason: &str) -> bool {
    (1..=REASON_CUT).contains(&reason.len())
        && reason
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}


pub fn state_only(state: &'static str) -> OutcomeView {
    OutcomeView {
        state,
        source: SOURCE_AGENT,
        reason: None,
    }
}


pub fn judged(state: &'static str, reason: &str, fits: bool) -> OutcomeView {
    if valid_reason(reason) && fits {
        OutcomeView {
            state,
            source: SOURCE_AGENT,
            reason: Some(reason.to_owned()),
        }
    } else {
        state_only(STATE_REASON_INVALID)
    }
}


/// One stored pair: a success carries `ok`, a failure any other word; anything else is named and never echoed.
pub fn pair_view(pair: &OutcomePair) -> OutcomeView {
    match pair.outcome.as_str() {
        OUTCOME_SUCCESS => judged(OUTCOME_SUCCESS, &pair.reason, pair.reason == OK_REASON),
        OUTCOME_FAILURE => judged(OUTCOME_FAILURE, &pair.reason, pair.reason != OK_REASON),
        _ => state_only(STATE_OUTCOME_INVALID),
    }
}


pub fn view_of(rows: &OutcomeRows) -> OutcomeView {
    match rows.pairs.as_slice() {
        [] => state_only(STATE_UNKNOWN),
        [pair] => pair_view(pair),
        _ => state_only(STATE_CONFLICT),
    }
}


/// The fixed class that is logged, never the error.
pub fn error_category(error: &OutcomeReadError) -> &'static str {
    match error {
        OutcomeReadError::BadKey => "key",
        OutcomeReadError::Window => "window",
        OutcomeReadError::ReadLimit(_) => "read_limit",
        OutcomeReadError::BodyOverCap => "body_over_cap",
        OutcomeReadError::MalformedReply => "malformed_reply",
        OutcomeReadError::ProfileChanged(_) => "reader_profile_changed",
        OutcomeReadError::Unavailable => "unavailable",
        OutcomeReadError::Refused => "refused",
        OutcomeReadError::Setup => "setup",
    }
}


/// A bad key is the caller's 400; every other failure is the one named 503, never an unknown outcome.
pub fn failure_response(error: &OutcomeReadError) -> Response {
    let category = error_category(error);
    tracing::warn!(category, "command outcome read failed");
    match error {
        OutcomeReadError::BadKey => error_response(&ApiError::BadRequest),
        _ => fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            UNAVAILABLE_CODE,
            "the command outcome cannot be read now",
            None,
            true,
        ),
    }
}


pub fn busy_response() -> Response {
    tracing::warn!("command outcome reads refused as busy");
    fixed(StatusCode::TOO_MANY_REQUESTS, BUSY_CODE, "too many requests, retry later", None, true)
}


/// A task that panicked or was cancelled is a fixed 500, logged without detail.
pub fn answer(joined: JoinedRead) -> Response {
    match joined {
        Ok(Ok(rows)) => Json(view_of(&rows)).into_response(),
        Ok(Err(error)) => failure_response(&error),
        Err(_error) => {
            tracing::error!("command outcome task failed");
            error_response(&ApiError::Internal)
        }
    }
}


/// One read under one permit, or `None` when the pool is full; the permit moves into the blocking task that owns it until the ClickHouse call ends.
pub async fn permitted_read(state: &OutcomeState, settings: FetchSettings, scope: TenantScope, key: OutcomeKey) -> Option<JoinedRead> {
    let admitted = Arc::clone(&state.permits).try_acquire_owned().ok()?;
    let read = state.read;
    Some(
        tokio::task::spawn_blocking(move || {
            let _held = admitted;
            read(&settings, &scope, &key)
        })
        .await,
    )
}


pub async fn read_outcome(identity: &ApiIdentity, state: &OutcomeState, key: OutcomeKey) -> Response {
    match tenant_scope(&identity.tenant) {
        Err(_source) => {
            tracing::error!("command outcome tenant refused");
            error_response(&ApiError::Internal)
        }
        Ok(scope) => permitted_read(state, (state.settings)(), scope, key)
            .await
            .map_or_else(busy_response, answer),
    }
}


/// A query string, a path that does not decode or a part that fails its check is a fixed 400 before any I/O.
pub async fn outcome_flow(
    identity: &ApiIdentity,
    state: &OutcomeState,
    query: Option<String>,
    path: Result<Path<(String, String, String, String)>, PathRejection>,
) -> Response {
    let key = path
        .ok()
        .and_then(|Path((kind, agent, sequence, issued_at))| key_of(&kind, &agent, &sequence, &issued_at));
    match (query, key) {
        (None, Some(found)) => read_outcome(identity, state, found).await,
        _ => error_response(&ApiError::BadRequest),
    }
}


#[utoipa::path(
    get,
    path = "/commands/{kind}/{agent}/{sequence}/{issued_at}",
    params(
        ("kind" = String, Path, description = "ping, collect_status or av_scan"),
        ("agent" = String, Path, description = "The agent id"),
        ("sequence" = u64, Path, description = "The sequence returned when the command was issued"),
        ("issued_at" = u64, Path, description = "The issued_at returned when the command was issued")
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = OUTCOME_WORDING, body = OutcomeView),
        (status = 400, description = "A path part or a query string is refused"),
        (status = 401, description = "No valid session"),
        (status = 403, description = "Permission denied"),
        (status = 429, description = "Too many reads at once"),
        (status = 503, description = UNAVAILABLE_WORDING)
    )
)]
pub async fn outcome_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(state): Extension<OutcomeState>,
    RawQuery(query): RawQuery,
    path: Result<Path<(String, String, String, String)>, PathRejection>,
) -> Response {
    outcome_flow(&identity, &state, query, path).await
}


pub fn command_outcomes_router(state: OutcomeState) -> Router<SharedState> {
    Router::new().route(OUTCOME_PATH, get(outcome_endpoint)).layer(Extension(state))
}


/// The events module's settings engine and permits, with the production read.
pub fn outcome_state(runtime: &EventsRuntime, permits: &Arc<Semaphore>) -> OutcomeState {
    let engine = Arc::clone(&runtime.settings);
    OutcomeState {
        settings: Arc::new(move || FetchSettings::clone(&current_config(&engine))),
        permits: Arc::clone(permits),
        read: fetch_command_outcome,
    }
}


pub fn command_outcomes_mounted(runtime: &EventsRuntime, permits: &Arc<Semaphore>) -> Router<SharedState> {
    command_outcomes_router(outcome_state(runtime, permits))
}


/// `events.read`, sensitive: every call, allowed or denied, is one `api.request` record that names the route pattern only.
pub fn command_outcomes_access() -> AccessTable {
    [(
        route_key("GET", OUTCOME_PATH),
        Rule {
            requirement: Requirement::Permission(PERMISSION_EVENTS_READ.to_owned()),
            sensitive: true,
        },
    )]
    .into_iter()
    .collect()
}


pub fn command_outcomes_document() -> OpenApiDocument {
    OutcomesDoc::openapi()
}
