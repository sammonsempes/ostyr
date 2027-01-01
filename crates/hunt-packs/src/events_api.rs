use crate::events::{
    fetch_events, first_cursor, next_page, parse_query, parse_search, render_cursor, EventView, EventsError, EventsQuery, EventsRequest, LimitKind,
    Machine, Paging, SearchBody, MAX_TIE_SKIP, PAGE_ROWS,
};
use crate::types::{EventsFn, NowMsFn, SettingsFn};
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, RawQuery};
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{AppendHeaders, IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use core_api::failure::error_response;
use core_api::model::{ApiError, ApiIdentity, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_auth::rbac::PERMISSION_EVENTS_READ;
use core_pg::scope::{tenant_of, tenant_scope};
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinError;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};


pub const EVENTS_PATH: &str = "/events/search";


pub const RETRY_AFTER_SECONDS: &str = "1";


pub const NARROW_TEXT: &str = "narrow the window, then the host or the dataset";


/// The largest body of `POST /events/search`, refused before it is parsed.
pub const MAX_SEARCH_BYTES: usize = 1_024;


/// Searches of a text at the same time, below the permits of the module: the pages without one always have a place.
pub const MAX_TEXT_READS: usize = 2;


#[derive(OpenApi)]
#[openapi(
    paths(events_endpoint, search_endpoint),
    components(schemas(EventView, EventsView, ReadErrorBody, ReadErrorDetail, SearchBody))
)]
pub struct EventsDoc;


/// The slots of the searches of a text, one pool for the routes of `events_router`.
#[derive(Debug, Clone)]
pub struct TextReads(pub Arc<Semaphore>);


/// One page of events, newest first; `tie_overflow` says the rest of one millisecond is not listed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct EventsView {
    pub items: Vec<EventView>,
    pub next_cursor: Option<String>,
    pub tie_overflow: bool,
    pub from_ms: i64,
    pub before_ms: i64,
}


#[derive(Debug, Serialize, ToSchema)]
pub struct ReadErrorDetail {
    pub code: &'static str,
    pub message: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<&'static str>,
}


#[derive(Debug, Serialize, ToSchema)]
pub struct ReadErrorBody {
    pub error: ReadErrorDetail,
}


pub fn kind_text(kind: LimitKind) -> &'static str {
    match kind {
        LimitKind::Rows => "rows",
        LimitKind::Bytes => "bytes",
        LimitKind::Time => "time",
    }
}


/// The fixed class that is logged, never the error.
pub fn error_category(error: &EventsError) -> &'static str {
    match error {
        EventsError::BadRequest => "request",
        EventsError::Tenant => "tenant",
        EventsError::Clock => "clock",
        EventsError::ReadLimit(_) => "read_limit",
        EventsError::Malformed => "malformed_reply",
        EventsError::ProfileChanged(_) => "reader_profile_changed",
        EventsError::Unavailable => "unavailable",
        EventsError::Refused => "refused",
        EventsError::Setup => "setup",
        EventsError::Join => "task",
    }
}


pub fn fixed(status: StatusCode, code: &'static str, message: &'static str, kind: Option<&'static str>, retry: bool) -> Response {
    let header = retry.then_some((RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_SECONDS)));
    let body = ReadErrorBody {
        error: ReadErrorDetail { code, message, kind },
    };
    (status, AppendHeaders(header), Json(body)).into_response()
}


/// A bad request is the caller's 400; the read errors have fixed codes and texts, only their class is logged.
pub fn events_failure(error: &EventsError) -> Response {
    let category = error_category(error);
    tracing::warn!(category, "events search failed");
    match error {
        EventsError::BadRequest => error_response(&ApiError::BadRequest),
        EventsError::Tenant | EventsError::Clock | EventsError::Setup | EventsError::Join => error_response(&ApiError::Internal),
        EventsError::Malformed => fixed(
            StatusCode::BAD_GATEWAY,
            "malformed_reply",
            "the event store gave an unusable reply",
            None,
            false,
        ),
        EventsError::ReadLimit(kind) => fixed(StatusCode::UNPROCESSABLE_ENTITY, "read_limit", NARROW_TEXT, Some(kind_text(*kind)), false),
        EventsError::ProfileChanged(_) => fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            "reader_profile_changed",
            "the event store reader profile changed",
            None,
            false,
        ),
        EventsError::Unavailable => fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            "reader_unavailable",
            "the event store is unavailable",
            None,
            true,
        ),
        EventsError::Refused => fixed(StatusCode::BAD_GATEWAY, "reader_refused", "the event store refused the read", None, false),
    }
}


/// The tenant is the identity snapshot's, the clock is injected. A text holds its slot through the read; none left is the 503.
pub async fn events_flow(
    identity: &ApiIdentity,
    read: &EventsFn,
    now_ms: &NowMsFn,
    texts: &TextReads,
    parsed: Result<EventsQuery, EventsError>,
) -> Result<EventsView, EventsError> {
    let scope = tenant_scope(&identity.tenant).map_err(|_source| EventsError::Tenant)?;
    let query = parsed?;
    let cursor = query.cursor.map_or_else(|| first_cursor(query.window_ms, now_ms()), Ok)?;
    let by_ip = matches!(query.filter.machine, Some(Machine::Ip(_)));
    let request = EventsRequest {
        cursor,
        filter: query.filter,
    };
    let _slot = request
        .filter
        .text
        .as_ref()
        .map(|_searched| Arc::clone(&texts.0).try_acquire_owned())
        .transpose()
        .map_err(|_full| EventsError::Unavailable)?;
    let rows = read(scope, request).await?;
    let more = rows.len() > PAGE_ROWS;
    let items: Vec<EventView> = rows.into_iter().take(PAGE_ROWS).collect();
    let times: Vec<i64> = items.iter().map(|item| item.time_ms).collect();
    let paging = if by_ip {
        Paging {
            next: None,
            tie_overflow: false,
        }
    } else {
        next_page(&cursor, &times, more, MAX_TIE_SKIP)
    };
    Ok(EventsView {
        items,
        next_cursor: paging.next.as_ref().map(render_cursor),
        tie_overflow: paging.tie_overflow,
        from_ms: cursor.from_ms,
        before_ms: cursor.before_ms,
    })
}


pub fn events_reply(result: Result<EventsView, EventsError>) -> Response {
    result.map_or_else(|error| events_failure(&error), |view| Json(view).into_response())
}


#[utoipa::path(
    get,
    path = "/events/search",
    params(
        ("window" = Option<String>, Query, description = "15m, 1h (default), 6h or 24h"),
        ("host" = Option<String>, Query, description = "Exact host name"),
        ("ip" = Option<String>, Query, description = "Exact canonical address of host.ip; not with host or cursor; one page, newest receipt first"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from next_cursor")
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One page of the tenant's events, newest first", body = EventsView),
        (status = 400, description = "Malformed query", body = ReadErrorBody),
        (status = 401, description = "No valid session", body = ReadErrorBody),
        (status = 403, description = "Permission denied", body = ReadErrorBody),
        (status = 422, description = "The read passed its limit", body = ReadErrorBody),
        (status = 502, description = "Unusable reply from the event store", body = ReadErrorBody),
        (status = 503, description = "The event store is unavailable", body = ReadErrorBody)
    )
)]
pub async fn events_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(read): Extension<EventsFn>,
    Extension(now_ms): Extension<NowMsFn>,
    Extension(texts): Extension<TextReads>,
    RawQuery(raw): RawQuery,
) -> Response {
    events_reply(events_flow(&identity, &read, &now_ms, &texts, parse_query(raw.as_deref())).await)
}


/// A query string is refused, so that no text is sent there; the bytes are counted before any parse, and every refusal is the one fixed 400.
pub fn search_of(raw: Option<&str>, body: Result<Bytes, BytesRejection>) -> Result<EventsQuery, EventsError> {
    match (raw, body) {
        (None, Ok(bytes)) => parse_search(&bytes),
        _ => Err(EventsError::BadRequest),
    }
}


#[utoipa::path(
    post,
    path = "/events/search",
    request_body(
        content = SearchBody,
        description = "At most 1 024 bytes. The parts given are all true of each event. A text is compared with every stored line of the window, \
            and a read stops at 2 GB: a text that few lines hold is a 422 over 24 h of a busy site, \
            whatever a busy host or dataset, so narrow the window first, then the host or the dataset."
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One page of the tenant's events, newest first; nothing is changed", body = EventsView),
        (status = 400, description = "Malformed or too long body, or a query string", body = ReadErrorBody),
        (status = 401, description = "No valid session", body = ReadErrorBody),
        (status = 403, description = "Permission denied", body = ReadErrorBody),
        (status = 422, description = "The read passed its limit: not an empty page, narrow the search", body = ReadErrorBody),
        (status = 502, description = "Unusable reply from the event store", body = ReadErrorBody),
        (status = 503, description = "The event store is unavailable, or two searches of a text already run", body = ReadErrorBody)
    )
)]
pub async fn search_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(read): Extension<EventsFn>,
    Extension(now_ms): Extension<NowMsFn>,
    Extension(texts): Extension<TextReads>,
    RawQuery(raw): RawQuery,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    events_reply(events_flow(&identity, &read, &now_ms, &texts, search_of(raw.as_deref(), body)).await)
}


/// A read task that ended without a result (panic or cancellation) is the fixed `Join` error.
pub fn joined(outcome: Result<Result<Vec<EventView>, EventsError>, JoinError>) -> Result<Vec<EventView>, EventsError> {
    outcome.unwrap_or(Err(EventsError::Join))
}


/// The ClickHouse read in one `spawn_blocking`: one settings snapshot per read, the tenant from the scope.
pub fn clickhouse_backend(settings: SettingsFn) -> EventsFn {
    Arc::new(move |scope, request| {
        let snapshot = settings();
        let tenant = tenant_of(&scope).to_owned();
        Box::pin(async move { joined(tokio::task::spawn_blocking(move || fetch_events(&snapshot, &tenant, &request)).await) })
    })
}


pub fn events_router(read: EventsFn, now_ms: NowMsFn) -> Router<SharedState> {
    Router::new()
        .route(
            EVENTS_PATH,
            get(events_endpoint).post(search_endpoint).layer(DefaultBodyLimit::max(MAX_SEARCH_BYTES)),
        )
        .layer(Extension(read))
        .layer(Extension(now_ms))
        .layer(Extension(TextReads(Arc::new(Semaphore::new(MAX_TEXT_READS)))))
}


pub fn events_access() -> AccessTable {
    ["GET", "POST"]
        .into_iter()
        .map(|method| {
            (
                route_key(method, EVENTS_PATH),
                Rule {
                    requirement: Requirement::Permission(PERMISSION_EVENTS_READ.to_owned()),
                    sensitive: true,
                },
            )
        })
        .collect()
}


pub fn events_document() -> OpenApiDocument {
    EventsDoc::openapi()
}
