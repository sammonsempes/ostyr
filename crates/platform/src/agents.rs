//! `GET /agents`: which machines of the tenant were heard in the last 24 hours, with their agent version; `presence_of`: is this machine there now.
#![cfg(unix)]


use crate::events::EventsRuntime;
use crate::types::{JoinedSeen, SeenReadFn};
use agent_channel::identity::valid_component;
use agent_channel::presence::{checked_version, MAX_VERSION_BYTES};
use axum::extract::RawQuery;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use core_api::failure::error_response;
use core_api::model::{ApiError, ApiIdentity, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_auth::rbac::PERMISSION_CMDB_READ;
use core_config::reload::current_config;
use core_config::rfc3339::format_unix;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use hunt_packs::answered::CODE_RESULT_ROWS;
use hunt_packs::command_outcome::MAX_AGENT_BYTES;
use hunt_packs::events::{
    canonical, failure_of, limits, validate_events_settings, EventsError, FetchSettings, LimitKind, FORMAT_JSON, MAX_NOW_MS, MAX_TIME_DIGITS,
};
use hunt_packs::events_api::{error_category, fixed, kind_text};
use hunt_packs::run::{check_profile, left_of, send_statement};
use hunt_packs::types::{NowMsFn, SettingsFn};
use metric_alerts::fetch::{agent_for, read_key};
use serde::{Deserialize, Serialize};
use siem_ingest::clickhouse::{classify_reply, exception_code};
use siem_ingest::reader_profile::pin_clause;
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::Semaphore;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};


pub const AGENTS_PATH: &str = "/agents";


pub const MILLIS_PER_SECOND: i64 = 1_000;


pub const WINDOW_HOURS: u64 = 24;


/// How far back the list looks: `WINDOW_HOURS`.
pub const LIST_WINDOW_SECONDS: i64 = 86_400;


/// How far back `presence_of` looks: a window this short keeps its read inside the key.
pub const PRESENCE_WINDOW_SECONDS: i64 = 300;


/// The age of the last heartbeat up to which a machine is there.
pub const PRESENCE_FRESH_SECONDS: i64 = 120;


/// How far ahead of the platform's clock a heartbeat may be dated.
pub const AHEAD_SECONDS: i64 = 60;


/// The wait of the route: as long as the settings of the read allow.
pub const SETTINGS_WAIT: Duration = Duration::MAX;


pub const MAX_LISTED_AGENTS: usize = 1_000;


/// One row more than the list may hold, so a longer one is refused and never cut.
pub const LIST_ROWS: usize = MAX_LISTED_AGENTS + 1;


pub const LIST_LIMIT_TEXT: &str = "over 1 000 machines, or a day of events over the read limits";


pub const MAX_ASKED_AGENTS: usize = 256;


/// JSON writes one byte in six at most (a control character).
pub const JSON_BYTES_PER_BYTE: usize = 6;


/// The longest line of a reply: the frame and its line feed, then each value at its cut, one byte over what is accepted.
pub const MAX_SEEN_LINE_BYTES: usize =
    LINE_FRAME.len() + 1 + (MAX_AGENT_BYTES + 1) * JSON_BYTES_PER_BYTE + MAX_TIME_DIGITS + (MAX_VERSION_BYTES + 1) * JSON_BYTES_PER_BYTE;


pub const LINE_FRAME: &str = r#"{"out_agent":"","out_seen":"","out_version":""}"#;


/// The newest heartbeat of each agent and the version of that very line; time, then receipt, then the version text settle two lines.
pub const LIST_SELECT: &str = "SELECT
toValidUTF8(substring(`agent.id`, 1, 65)) AS out_agent,
toString(toUnixTimestamp64Milli(max(`@timestamp`))) AS out_seen,
toValidUTF8(argMax(substring(`package.version`, 1, 33), (`@timestamp`, `event.ingested`, substring(`package.version`, 1, 33)))) AS out_version";


/// The newest heartbeat of each agent and nothing else: no text a machine writes is in the answer.
pub const PRESENCE_SELECT: &str = "SELECT
toValidUTF8(substring(`agent.id`, 1, 65)) AS out_agent,
toString(toUnixTimestamp64Milli(max(`@timestamp`))) AS out_seen,
'' AS out_version";


/// The dataset comes first, so the rest is read for the heartbeats only: over a whole day no other order was as cheap.
pub const LIST_FILTER: &str = "
FROM events
PREWHERE `event.dataset` = 'ostyr.agent.beat'
WHERE tenant = {tenant:String}
AND `package.name` = 'ostyr-agent'";


/// The dataset is a text a machine writes, so it comes last: a stranger's value is not read before the machines are chosen.
pub const PRESENCE_FILTER: &str = "
FROM events
PREWHERE tenant = {tenant:String}";


pub const WINDOW_CLAUSE: &str = "
AND `@timestamp` >= fromUnixTimestamp64Milli({from_ms:Int64}, 'UTC')
AND `@timestamp` <= fromUnixTimestamp64Milli({to_ms:Int64}, 'UTC')";


/// Part of the `PREWHERE`: the gateway writes `agent.id` from the certificate, so what follows is read for the machines asked only.
pub const ASKED_CLAUSE: &str = "
AND `agent.id` IN {agents:Array(String)}";


pub const BEAT_CLAUSE: &str = "
WHERE `event.dataset` = 'ostyr.agent.beat'";


pub const SEEN_ORDER: &str = "
GROUP BY `agent.id`
ORDER BY `agent.id`";


/// Which machines one read is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    Everyone,
    Named(Vec<String>),
}


/// One read: the machines, and the platform's clock in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenRequest {
    pub asked: Asked,
    pub now_ms: i64,
}


/// The first and the last moment a read takes, both included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeenWindow {
    pub from_ms: i64,
    pub to_ms: i64,
}


/// One reply line exactly as the statement names its columns.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawSeen {
    pub out_agent: String,
    pub out_seen: String,
    pub out_version: String,
}


/// The last heartbeat of one agent; the agent id and the version are still the store's text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenRow {
    pub agent: String,
    pub seen_ms: i64,
    pub version: String,
}


/// A machine whose last heartbeat is recent, or one that was not heard: never "switched off".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    There,
    NotHeard,
}


/// No answer for any of the machines asked; every text is fixed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PresenceError {
    #[error("between 1 and 256 agents can be asked for at once")]
    Count,
    #[error("an agent id is not valid")]
    AgentId,
    #[error("the heartbeats cannot be read")]
    Read(#[from] EventsError),
}


/// Everything both readers need: the settings snapshot source, the places of the events module and the injectable read.
#[derive(Clone)]
pub struct AgentsSource {
    pub settings: SettingsFn,
    pub permits: Arc<Semaphore>,
    pub read: SeenReadFn,
}


#[derive(Clone)]
pub struct AgentsState {
    pub source: AgentsSource,
    pub now_ms: NowMsFn,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AgentSeen {
    pub agent: String,
    /// Time of the last heartbeat (RFC 3339, UTC). An old one means not heard from since, never that the machine is off.
    pub last_seen: String,
    /// What the agent says it runs, `invalid` when that is not a version.
    pub version: String,
}


#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AgentsView {
    /// The machines heard in the window, by agent id; one that is missing was not heard from.
    pub agents: Vec<AgentSeen>,
    /// The platform's clock at the read (RFC 3339, UTC).
    pub now: String,
    pub window_hours: u64,
}


#[derive(OpenApi)]
#[openapi(paths(agents_endpoint), components(schemas(AgentsView, AgentSeen)))]
pub struct AgentsDoc;


/// `back_seconds` before `now_ms` to `AHEAD_SECONDS` after it; a clock outside the range of the store is `Clock`.
pub fn window_of(now_ms: i64, back_seconds: i64) -> Result<SeenWindow, EventsError> {
    (0..=MAX_NOW_MS).contains(&now_ms).then_some(()).ok_or(EventsError::Clock)?;
    Ok(SeenWindow {
        from_ms: (now_ms - back_seconds * MILLIS_PER_SECOND).max(0),
        to_ms: now_ms + AHEAD_SECONDS * MILLIS_PER_SECOND,
    })
}


pub fn back_seconds(asked: &Asked) -> i64 {
    match asked {
        Asked::Everyone => LIST_WINDOW_SECONDS,
        Asked::Named(_) => PRESENCE_WINDOW_SECONDS,
    }
}


/// The lines one reply may hold.
pub fn most_rows(asked: &Asked) -> usize {
    match asked {
        Asked::Everyone => LIST_ROWS,
        Asked::Named(_) => MAX_ASKED_AGENTS,
    }
}


/// The one statement: typed parameters only, the pins before `FORMAT`.
pub fn seen_statement(asked: &Asked) -> String {
    let pins = pin_clause(&limits(), most_rows(asked) as u64);
    match asked {
        Asked::Everyone => format!("{LIST_SELECT}{LIST_FILTER}{WINDOW_CLAUSE}{SEEN_ORDER}\nLIMIT {LIST_ROWS}{pins}{FORMAT_JSON}"),
        Asked::Named(_) => format!("{PRESENCE_SELECT}{PRESENCE_FILTER}{WINDOW_CLAUSE}{ASKED_CLAUSE}{BEAT_CLAUSE}{SEEN_ORDER}{pins}{FORMAT_JSON}"),
    }
}


/// ClickHouse text of the asked ids; each holds letters, digits, `-`, `_` and `.` only, so nothing is escaped.
pub fn agents_param(asked: &Asked) -> Option<String> {
    match asked {
        Asked::Everyone => None,
        Asked::Named(agents) => Some(format!("['{}']", agents.join("','"))),
    }
}


/// One line, which must be the expected JSON object with a time inside the window; the serde error is dropped, it repeats the peer's text.
pub fn parse_seen_line(line: &str, window: SeenWindow) -> Result<SeenRow, EventsError> {
    let raw = line
        .starts_with('{')
        .then(|| serde_json::from_str::<RawSeen>(line).ok())
        .flatten()
        .ok_or(EventsError::Malformed)?;
    canonical(&raw.out_seen, MAX_TIME_DIGITS)
        .and_then(|millis| i64::try_from(millis).ok())
        .filter(|millis| (window.from_ms..=window.to_ms).contains(millis))
        .map(|seen_ms| SeenRow {
            agent: raw.out_agent,
            seen_ms,
            version: raw.out_version,
        })
        .ok_or(EventsError::Malformed)
}


/// The lines are counted before any is parsed: a list of more than `MAX_LISTED_AGENTS` is an error, never a shorter one.
pub fn parse_seen(bytes: &[u8], window: SeenWindow) -> Result<Vec<SeenRow>, EventsError> {
    let text = std::str::from_utf8(bytes).map_err(|_source| EventsError::Malformed)?;
    (text.is_empty() || text.ends_with('\n')).then_some(()).ok_or(EventsError::Malformed)?;
    (text.matches('\n').count() <= MAX_LISTED_AGENTS)
        .then_some(())
        .ok_or(EventsError::ReadLimit(LimitKind::Rows))?;
    text.split_terminator('\n').map(|line| parse_seen_line(line, window)).collect()
}


pub fn read_seen_body(reader: &mut dyn Read, rows: usize) -> Result<Vec<u8>, EventsError> {
    read_within(reader, rows * MAX_SEEN_LINE_BYTES)
}


/// The reply read through one byte more than its longest form; a longer body is `Malformed`.
pub fn read_within(reader: &mut dyn Read, longest: usize) -> Result<Vec<u8>, EventsError> {
    let most = longest as u64;
    let mut bytes = Vec::new();
    reader
        .take(most + 1)
        .read_to_end(&mut bytes)
        .map_err(|_source| EventsError::Unavailable)?;
    (bytes.len() as u64 <= most).then_some(bytes).ok_or(EventsError::Malformed)
}


/// What the caller will wait at most, never more than the settings allow.
pub fn longest_wait(settings: &FetchSettings, wait: Duration) -> Duration {
    wait.min(Duration::from_millis(settings.timeout_ms))
}


/// The settings check first, then the read, under one deadline: `wait` less what `elapsed` says is spent. The tenant is only the scope's, sent as `param_tenant`.
pub fn fetch_seen_timed(
    settings: &FetchSettings,
    scope: &TenantScope,
    request: &SeenRequest,
    wait: Duration,
    elapsed: &dyn Fn() -> Duration,
) -> Result<Vec<SeenRow>, EventsError> {
    validate_events_settings(settings).map_err(|_source| EventsError::Setup)?;
    let SeenRequest { asked, now_ms } = request;
    let window = window_of(*now_ms, back_seconds(asked))?;
    let client = agent_for(settings).map_err(|_source| EventsError::Setup)?;
    let password = read_key(settings).map_err(|_source| EventsError::Setup)?;
    let longest = longest_wait(settings, wait);
    let budget = || longest.saturating_sub(elapsed());
    check_profile(&client, settings, &password, &limits(), left_of(&budget)?)?;
    let (from_ms, to_ms, named) = (window.from_ms.to_string(), window.to_ms.to_string(), agents_param(asked));
    let params: Vec<(&str, &str)> = [("tenant", tenant_of(scope)), ("from_ms", from_ms.as_str()), ("to_ms", to_ms.as_str())]
        .into_iter()
        .chain(named.as_deref().map(|text| ("agents", text)))
        .collect();
    let response = send_statement(&client, settings, &password, &seen_statement(asked), &params, left_of(&budget)?)?;
    let code = exception_code(response.headers());
    match (classify_reply(response.status(), code), code) {
        (Some(_), Some(CODE_RESULT_ROWS)) => Err(EventsError::ReadLimit(LimitKind::Rows)),
        (Some(class), _) => Err(failure_of(code, class)),
        (None, _) => read_seen_body(&mut response.into_body().into_reader(), most_rows(asked)).and_then(|body| parse_seen(&body, window)),
    }
}


/// The production read, on the real monotonic clock.
pub fn fetch_seen(settings: &FetchSettings, scope: &TenantScope, request: &SeenRequest, wait: Duration) -> Result<Vec<SeenRow>, EventsError> {
    let started = Instant::now();
    fetch_seen_timed(settings, scope, request, wait, &|| started.elapsed())
}


/// A read task that ended without a result (panic or cancellation) is the fixed `Join` error.
pub fn joined_seen(outcome: JoinedSeen) -> Result<Vec<SeenRow>, EventsError> {
    outcome.unwrap_or(Err(EventsError::Join))
}


/// One read under one place of the events module, never waited for: a full pool is `Unavailable`. The place moves into the blocking task until the ClickHouse call ends.
pub async fn permitted_seen(
    source: &AgentsSource,
    settings: FetchSettings,
    scope: TenantScope,
    request: SeenRequest,
    wait: Duration,
) -> Result<Vec<SeenRow>, EventsError> {
    let admitted = Arc::clone(&source.permits)
        .try_acquire_owned()
        .map_err(|_full| EventsError::Unavailable)?;
    let read = Arc::clone(&source.read);
    joined_seen(
        tokio::task::spawn_blocking(move || {
            let _held = admitted;
            read(&settings, &scope, &request, wait)
        })
        .await,
    )
}


/// The machines heard in the last `WINDOW_HOURS`, waiting `wait` at most and never longer than the settings allow.
pub async fn heard_agents(source: &AgentsSource, scope: TenantScope, now_ms: i64, wait: Duration) -> Result<AgentsView, EventsError> {
    let request = SeenRequest {
        asked: Asked::Everyone,
        now_ms,
    };
    let rows = permitted_seen(source, (source.settings)(), scope, request, wait).await?;
    agents_view(rows, now_ms)
}


pub fn time_text(millis: i64) -> Result<String, EventsError> {
    format_unix(millis.div_euclid(MILLIS_PER_SECOND)).map_err(|_source| EventsError::Clock)
}


pub fn agent_seen(row: SeenRow) -> Result<AgentSeen, EventsError> {
    Ok(AgentSeen {
        last_seen: time_text(row.seen_ms)?,
        version: checked_version(&row.version).to_owned(),
        agent: row.agent,
    })
}


/// A line whose agent id is not one is left out and counted in the log, never an error for the others.
pub fn agents_view(rows: Vec<SeenRow>, now_ms: i64) -> Result<AgentsView, EventsError> {
    let (known, foreign): (Vec<_>, Vec<_>) = rows.into_iter().partition(|row| valid_component(&row.agent));
    let left_out = foreign.len();
    if left_out > 0 {
        tracing::warn!(left_out, "heartbeats of invalid agent ids left out");
    }
    Ok(AgentsView {
        agents: known.into_iter().map(agent_seen).collect::<Result<_, _>>()?,
        now: time_text(now_ms)?,
        window_hours: WINDOW_HOURS,
    })
}


/// There up to `PRESENCE_FRESH_SECONDS` after the last heartbeat; one dated ahead has age 0.
pub fn presence_at(seen_ms: i64, now_ms: i64) -> Presence {
    if now_ms.saturating_sub(seen_ms) <= PRESENCE_FRESH_SECONDS * MILLIS_PER_SECOND {
        Presence::There
    } else {
        Presence::NotHeard
    }
}


/// Every id asked is in the answer; a line that names another one, or one twice, makes the whole reply an error.
pub fn presence_map(agents: &[String], rows: Vec<SeenRow>, now_ms: i64) -> Result<BTreeMap<String, Presence>, EventsError> {
    let lines = rows.len();
    let heard: BTreeMap<String, i64> = rows.into_iter().map(|row| (row.agent, row.seen_ms)).collect();
    let answer: BTreeMap<String, Presence> = agents
        .iter()
        .map(|agent| {
            let found = heard.get(agent).map_or(Presence::NotHeard, |seen_ms| presence_at(*seen_ms, now_ms));
            (agent.clone(), found)
        })
        .collect();
    let all_asked = heard.keys().all(|agent| answer.contains_key(agent));
    (heard.len() == lines && all_asked).then_some(answer).ok_or(EventsError::Malformed)
}


/// Is each of these machines there now? One answer for all of them or an error, never a part: a store that cannot be read is not "not heard".
pub async fn presence_of(
    source: &AgentsSource,
    scope: TenantScope,
    agents: &[String],
    now_ms: i64,
    wait: Duration,
) -> Result<BTreeMap<String, Presence>, PresenceError> {
    (1..=MAX_ASKED_AGENTS).contains(&agents.len()).then_some(()).ok_or(PresenceError::Count)?;
    agents
        .iter()
        .all(|agent| valid_component(agent))
        .then_some(())
        .ok_or(PresenceError::AgentId)?;
    let request = SeenRequest {
        asked: Asked::Named(agents.to_vec()),
        now_ms,
    };
    let rows = permitted_seen(source, (source.settings)(), scope, request, wait).await?;
    Ok(presence_map(agents, rows, now_ms)?)
}


/// Any query string is refused before any I/O: the tenant is the session's and nothing can be chosen.
pub async fn agents_flow(identity: &ApiIdentity, state: &AgentsState, query: Option<String>) -> Result<AgentsView, EventsError> {
    query.is_none().then_some(()).ok_or(EventsError::BadRequest)?;
    let scope = tenant_scope(&identity.tenant).map_err(|_source| EventsError::Tenant)?;
    heard_agents(&state.source, scope, (state.now_ms)(), SETTINGS_WAIT).await
}


/// The answer to a failed list; only the class of the error is logged.
pub fn agents_failure(error: &EventsError) -> Response {
    let category = error_category(error);
    tracing::warn!(category, "list of machines not read");
    refusal_of(error, LIST_LIMIT_TEXT)
}


/// The statuses and codes of the event search, with the words of the read that passed its limit.
pub fn refusal_of(error: &EventsError, limit_text: &'static str) -> Response {
    let refused = |status, code, message| fixed(status, code, message, None, false);
    match error {
        EventsError::BadRequest => error_response(&ApiError::BadRequest),
        EventsError::Tenant | EventsError::Clock | EventsError::Setup | EventsError::Join => error_response(&ApiError::Internal),
        EventsError::ReadLimit(kind) => fixed(StatusCode::UNPROCESSABLE_ENTITY, "read_limit", limit_text, Some(kind_text(*kind)), false),
        EventsError::Malformed => refused(StatusCode::BAD_GATEWAY, "malformed_reply", "the event store gave an unusable reply"),
        EventsError::Refused => refused(StatusCode::BAD_GATEWAY, "reader_refused", "the event store refused the read"),
        EventsError::ProfileChanged(_) => refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "reader_profile_changed",
            "the event store reader profile changed",
        ),
        EventsError::Unavailable => fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            "reader_unavailable",
            "the event store is unavailable",
            None,
            true,
        ),
    }
}


#[utoipa::path(
    get,
    path = "/agents",
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Machines heard in 24 hours; none: nobody was heard, look at the services first", body = AgentsView),
        (status = 400, description = "A query string is refused"),
        (status = 401, description = "No valid session"),
        (status = 403, description = "Permission denied"),
        (status = 422, description = "read_limit: over 1 000 machines, or a day of events over the read limits; never a cut list"),
        (status = 502, description = "The event store gave an unusable reply or refused the read"),
        (status = 503, description = "The event store cannot be read now, or every place of the events module is taken")
    )
)]
pub async fn agents_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(state): Extension<AgentsState>,
    RawQuery(query): RawQuery,
) -> Response {
    agents_flow(&identity, &state, query)
        .await
        .map_or_else(|error| agents_failure(&error), |view| Json(view).into_response())
}


pub fn agents_router(state: AgentsState) -> Router<SharedState> {
    Router::new().route(AGENTS_PATH, get(agents_endpoint)).layer(Extension(state))
}


/// The events module's settings engine and places, with the production read: what the orders give to `presence_of`.
pub fn agents_source(runtime: &EventsRuntime, permits: &Arc<Semaphore>) -> AgentsSource {
    let engine = Arc::clone(&runtime.settings);
    AgentsSource {
        settings: Arc::new(move || FetchSettings::clone(&current_config(&engine))),
        permits: Arc::clone(permits),
        read: Arc::new(fetch_seen),
    }
}


pub fn agents_mounted(runtime: &EventsRuntime, permits: &Arc<Semaphore>) -> Router<SharedState> {
    agents_router(AgentsState {
        source: agents_source(runtime, permits),
        now_ms: Arc::clone(&runtime.now_ms),
    })
}


/// `cmdb.read`, as the inventory of the same machines; every route of `events` is sensitive.
pub fn agents_access() -> AccessTable {
    [(
        route_key("GET", AGENTS_PATH),
        Rule {
            requirement: Requirement::Permission(PERMISSION_CMDB_READ.to_owned()),
            sensitive: true,
        },
    )]
    .into_iter()
    .collect()
}


pub fn agents_document() -> OpenApiDocument {
    AgentsDoc::openapi()
}
