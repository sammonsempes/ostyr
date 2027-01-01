//! Authenticated read routes for the stored SLA reports: list, JSON and CSV, always for the tenant of the caller's identity.

use crate::api_model::{ListQuery, NoQuery, ReportItem, ReportListView, RouteError, SlaState, StoredBody};
use crate::error::StoreError;
use crate::export::to_csv;
use crate::model::{ListPage, Report};
use crate::read::{get_body, list_reports, report_id_ok};
use crate::types::{CsvRender, RowsFn};
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query};
use axum::http::header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use core_api::failure::reply;
use core_api::model::{ApiError, ApiIdentity, ErrorBody, ErrorDetail, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_auth::rbac::PERMISSION_METRICS_READ;
use core_pg::scope::{tenant_scope, TenantScope};
use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::{Semaphore, SemaphorePermit};
use tracing::warn;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const DEFAULT_LIMIT: usize = 50;


pub const MAX_LIST_LIMIT: usize = 200;


/// The longest decimal `i64` is 19 digits.
pub const MAX_CURSOR_DIGITS: usize = 19;


/// The most bytes a CSV download may hold; a larger rendering is a fixed 500.
pub const MAX_CSV_BYTES: usize = 4_194_304;


/// The most reads in flight: worst case memory is this many times the 1 MiB body, its decoded form and its CSV (at most `MAX_CSV_BYTES`).
pub const MAX_CONCURRENT_READS: usize = 8;


pub const LIST_PATH: &str = "/sla/reports";


pub const GET_PATH: &str = "/sla/reports/{id}";


pub const CSV_PATH: &str = "/sla/reports/{id}/csv";


pub const JSON_CONTENT_TYPE: &str = "application/json";


pub const CSV_CONTENT_TYPE: &str = "text/csv; charset=utf-8";


pub const CSV_DISPOSITION: &str = "attachment; filename=\"sla-report.csv\"";


pub const NO_STORE: &str = "no-store";


pub const NOSNIFF: &str = "nosniff";


pub const NOT_FOUND_CODE: &str = "not_found";


pub const NOT_FOUND_MESSAGE: &str = "no such report";


pub const STORE_CODE: &str = "store";


pub const STORE_MESSAGE: &str = "the report store is not available";


/// SQLSTATE `undefined_table`: the service has not migrated yet.
pub const MISSING_TABLE: &str = "42P01";


#[derive(OpenApi)]
#[openapi(paths(list_endpoint, get_endpoint, csv_endpoint), components(schemas(ReportItem, ReportListView)))]
pub struct SlaDoc;


/// The tenant is the one of the identity snapshot core-api's `guard` admitted the request under: no request value selects it.
pub fn scope_of(identity: &ApiIdentity) -> Result<TenantScope, ApiError> {
    tenant_scope(&identity.tenant).map_err(|_refused| {
        warn!(category = "tenant", "sla report read refused: the module tenant is unusable");
        ApiError::Internal
    })
}


pub fn parse_limit(text: Option<&str>) -> Result<usize, ApiError> {
    text.map_or(Ok(DEFAULT_LIMIT), |digits| {
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse::<usize>().ok())
            .flatten()
            .filter(|size| (1..=MAX_LIST_LIMIT).contains(size))
            .ok_or(ApiError::BadRequest)
    })
}


/// One to 19 digits, no sign, no leading zero, a positive `i64`; no cursor reads from the newest row.
pub fn parse_cursor(text: Option<&str>) -> Result<i64, ApiError> {
    text.map_or(Ok(i64::MAX), |digits| {
        (digits.len() <= MAX_CURSOR_DIGITS && !digits.starts_with('0') && digits.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| digits.parse::<i64>().ok())
            .flatten()
            .ok_or(ApiError::BadRequest)
    })
}


/// A report id of the path that fails the grammar is answered like an unknown id.
pub fn parse_id(id: Result<Path<String>, PathRejection>) -> Option<String> {
    id.ok().map(|found| found.0).filter(|text| report_id_ok(text))
}


pub fn not_found() -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: NOT_FOUND_CODE.to_owned(),
            message: NOT_FOUND_MESSAGE.to_owned(),
        },
    };
    (StatusCode::NOT_FOUND, Json(body)).into_response()
}


pub fn store_unavailable() -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: STORE_CODE.to_owned(),
            message: STORE_MESSAGE.to_owned(),
        },
    };
    (StatusCode::SERVICE_UNAVAILABLE, Json(body)).into_response()
}


pub fn route_reply(result: Result<Response, RouteError>) -> Response {
    match result {
        Ok(response) => response,
        Err(RouteError::Api(error)) => reply(Err(error)),
        Err(RouteError::StoreUnavailable) => store_unavailable(),
    }
}


/// Fixed category of a failed read for the log line: never the database text.
pub fn read_category(error: &StoreError) -> &'static str {
    match error {
        StoreError::Database { code } if code == MISSING_TABLE => "store_missing",
        StoreError::Database { .. } => "store_database",
        StoreError::Deadline => "store_deadline",
        StoreError::BadRow => "store_row",
        _ => "store_unavailable",
    }
}


/// A missing table is the 503 `store`; any other failure is a generic 500 and only its category is logged.
pub fn store_failure(error: &StoreError) -> RouteError {
    let category = read_category(error);
    warn!(category, "sla report read failed in the store");
    match error {
        StoreError::Database { code } if code == MISSING_TABLE => RouteError::StoreUnavailable,
        _ => RouteError::Api(ApiError::Internal),
    }
}


/// Taken after authorisation (core-api's guard runs before any handler); a full pool is a counted 429.
pub fn take_permit(state: &SlaState) -> Result<SemaphorePermit<'_>, ApiError> {
    state.permits.try_acquire().map_err(|_full| {
        let total = state.refused.fetch_add(1, Ordering::SeqCst).saturating_add(1);
        warn!(category = "busy", total, "sla report read refused: too many reads in flight");
        ApiError::TooManyRequests
    })
}


/// The stored body must decode as a `Report`; the log line holds the serde category only, never the body text.
pub fn decode_body(body: String) -> Result<StoredBody, RouteError> {
    serde_json::from_str::<Report>(&body)
        .map(|report| StoredBody { body, report })
        .map_err(|error| {
            let category = format!("{:?}", error.classify());
            warn!(category, "sla report read: the stored body is unreadable");
            RouteError::Api(ApiError::Internal)
        })
}


pub fn item_of(page: &ListPage) -> Vec<ReportItem> {
    page.items
        .iter()
        .map(|meta| ReportItem {
            report_id: meta.report_id.clone(),
            definition_id: meta.definition_id.clone(),
            period_start: meta.period_start,
            period_end: meta.period_end,
            stored_at: meta.stored_at,
            bytes: meta.bytes,
        })
        .collect()
}


pub fn view_of(page: &ListPage) -> ReportListView {
    ReportListView {
        items: item_of(page),
        next_cursor: page.next.map(|seq| seq.to_string()),
    }
}


pub async fn list_flow(identity: &ApiIdentity, state: &SlaState, query: Result<ListQuery, ApiError>) -> Result<Response, RouteError> {
    let parsed = query?;
    let scope = scope_of(identity)?;
    let before = parse_cursor(parsed.cursor.as_deref())?;
    let limit = parse_limit(parsed.limit.as_deref())?;
    let _permit = take_permit(state)?;
    let page = list_reports(&state.rows, &scope, before, limit)
        .await
        .map_err(|error| store_failure(&error))?;
    Ok(Json(view_of(&page)).into_response())
}


/// The decoded report and the read's permit, kept by the caller until its answer is built; unknown, foreign and malformed ids are `None`.
pub async fn read_one<'pool>(
    identity: &ApiIdentity,
    state: &'pool SlaState,
    request: Result<Option<String>, ApiError>,
) -> Result<Option<(StoredBody, SemaphorePermit<'pool>)>, RouteError> {
    let checked = request?;
    let scope = scope_of(identity)?;
    match checked {
        None => Ok(None),
        Some(id) => {
            let permit = take_permit(state)?;
            let found = get_body(&state.rows, &scope, &id).await.map_err(|error| store_failure(&error))?;
            found.map(decode_body).transpose().map(|decoded| decoded.map(|stored| (stored, permit)))
        }
    }
}


/// The stored bytes, served as they were written once they decode as a `Report`.
pub fn json_response(stored: StoredBody) -> Response {
    (
        [
            (CONTENT_TYPE, JSON_CONTENT_TYPE),
            (X_CONTENT_TYPE_OPTIONS, NOSNIFF),
            (CACHE_CONTROL, NO_STORE),
        ],
        stored.body,
    )
        .into_response()
}


pub async fn get_flow(identity: &ApiIdentity, state: &SlaState, request: Result<Option<String>, ApiError>) -> Result<Response, RouteError> {
    let found = read_one(identity, state, request).await?;
    Ok(found.map_or_else(not_found, |(stored, _permit)| json_response(stored)))
}


pub fn write_csv(report: &Report, output: &mut dyn Write) -> Result<(), ApiError> {
    to_csv(report, output).map_err(|_error| {
        warn!(category = "csv_render", "sla report csv: the rendering failed");
        ApiError::Internal
    })
}


/// The CSV text of a decoded report (neutralised at render time); a failing writer or a text above `limit` is a fixed 500 whose cause is only logged.
pub fn csv_body(report: &Report, limit: usize) -> Result<Vec<u8>, ApiError> {
    let mut bytes = Vec::new();
    write_csv(report, &mut bytes)?;
    (bytes.len() <= limit).then_some(bytes).ok_or_else(|| {
        warn!(category = "csv_cap", "sla report csv: the rendering is above the cap");
        ApiError::Internal
    })
}


pub fn csv_response(stored: &StoredBody, limit: usize) -> Result<Response, ApiError> {
    csv_body(&stored.report, limit).map(|bytes| {
        (
            [
                (CONTENT_TYPE, CSV_CONTENT_TYPE),
                (CONTENT_DISPOSITION, CSV_DISPOSITION),
                (X_CONTENT_TYPE_OPTIONS, NOSNIFF),
                (CACHE_CONTROL, NO_STORE),
            ],
            bytes,
        )
            .into_response()
    })
}


/// The production renderer; `state` is there so a test renderer can look at the pool while the permit is held.
pub fn render_csv(_state: &SlaState, stored: &StoredBody, limit: usize) -> Result<Response, ApiError> {
    csv_response(stored, limit)
}


/// The permit is held through the rendering (up to `MAX_CSV_BYTES`), so the memory bound of `MAX_CONCURRENT_READS` is true.
pub async fn csv_flow(
    identity: &ApiIdentity,
    state: &SlaState,
    request: Result<Option<String>, ApiError>,
    limit: usize,
    render: CsvRender,
) -> Result<Response, RouteError> {
    let found = read_one(identity, state, request).await?;
    match found {
        None => Ok(not_found()),
        Some((stored, _permit)) => Ok(render(state, &stored, limit)?),
    }
}


#[utoipa::path(
    get,
    path = "/sla/reports",
    params(ListQuery),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The tenant's stored reports, newest first, metadata only", body = ReportListView),
        (status = 400, description = "Bad limit, bad cursor or an unknown query key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 429, description = "Too many reads in flight", body = ErrorBody),
        (status = 503, description = "The report store is not available", body = ErrorBody)
    )
)]
pub async fn list_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(state): Extension<SlaState>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let parsed = query.map(|found| found.0).map_err(|_rejection| ApiError::BadRequest);
    route_reply(list_flow(&identity, &state, parsed).await)
}


#[utoipa::path(
    get,
    path = "/sla/reports/{id}",
    params(("id" = String, Path, description = "Report id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The stored report body", content_type = "application/json", body = Object),
        (status = 400, description = "The request has a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such report for this tenant", body = ErrorBody),
        (status = 429, description = "Too many reads in flight", body = ErrorBody),
        (status = 500, description = "The stored body cannot be read", body = ErrorBody),
        (status = 503, description = "The report store is not available", body = ErrorBody)
    )
)]
pub async fn get_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(state): Extension<SlaState>,
    id: Result<Path<String>, PathRejection>,
    query: Result<Query<NoQuery>, QueryRejection>,
) -> Response {
    let request = query.map(|_found| parse_id(id)).map_err(|_rejection| ApiError::BadRequest);
    route_reply(get_flow(&identity, &state, request).await)
}


#[utoipa::path(
    get,
    path = "/sla/reports/{id}/csv",
    params(("id" = String, Path, description = "Report id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One CSV row per service, formula-neutralised, as an attachment", content_type = "text/csv", body = String),
        (status = 400, description = "The request has a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such report for this tenant", body = ErrorBody),
        (status = 429, description = "Too many reads in flight", body = ErrorBody),
        (status = 500, description = "The stored body cannot be read or rendered", body = ErrorBody),
        (status = 503, description = "The report store is not available", body = ErrorBody)
    )
)]
pub async fn csv_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(state): Extension<SlaState>,
    id: Result<Path<String>, PathRejection>,
    query: Result<Query<NoQuery>, QueryRejection>,
) -> Response {
    let request = query.map(|_found| parse_id(id)).map_err(|_rejection| ApiError::BadRequest);
    route_reply(csv_flow(&identity, &state, request, MAX_CSV_BYTES, render_csv).await)
}


pub fn sla_router(state: SlaState) -> Router<SharedState> {
    Router::new()
        .route(LIST_PATH, get(list_endpoint))
        .route(GET_PATH, get(get_endpoint))
        .route(CSV_PATH, get(csv_endpoint))
        .layer(Extension(state))
}


/// `metrics.read`, deny by default: a role without it is a 403 before any handler.
pub fn sla_access() -> AccessTable {
    [LIST_PATH, GET_PATH, CSV_PATH]
        .map(|path| {
            (
                route_key("GET", path),
                Rule {
                    requirement: Requirement::Permission(PERMISSION_METRICS_READ.to_owned()),
                    sensitive: false,
                },
            )
        })
        .into_iter()
        .collect()
}


pub fn sla_document() -> OpenApiDocument {
    SlaDoc::openapi()
}


pub fn new_state(rows: RowsFn, reads: usize) -> SlaState {
    SlaState {
        rows,
        permits: Arc::new(Semaphore::new(reads)),
        refused: Arc::default(),
    }
}
