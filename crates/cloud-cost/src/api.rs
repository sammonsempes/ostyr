use crate::api_model::{CostBackend, CostFailure, CostQueryError, CostQueryParams, CostReply, CostRowView, CostSetupError};
use crate::read::{
    check_account, check_span, parse_day_text, parse_dimension, read_daily_timed, DailyCost, DailyQuery, ReadCaps, ReadError, MAX_READ_ROWS,
};
use crate::settings::{validate_config, CostLoadConfig};
use crate::types::CostReadFn;
use axum::extract::RawQuery;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use core_api::failure::error_parts;
use core_api::model::{ApiError, ApiIdentity, ErrorBody, ErrorDetail, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::AccessTable;
use core_auth::rbac::PERMISSION_METRICS_READ;
use core_pg::scope::{tenant_of, tenant_scope};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;
use url::form_urlencoded;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const COSTS_PATH: &str = "/costs/daily";


pub const MAX_COST_QUERY_BYTES: usize = 4_096;


pub const MAX_COST_QUERY_PAIRS: usize = 4;


/// Concurrent blocking reads the whole route admits; one more is a counted 429.
pub const MAX_COST_READS: usize = 4;


/// The most permits a backend may be given (`Semaphore::new` panics above its own maximum).
pub const MAX_ROUTE_PERMITS: usize = 64;


/// The largest `timeout_ms` of the reader settings: a permit is held at most this long by one read.
pub const MAX_ROUTE_TIMEOUT_MS: u64 = 60_000;


pub const ROUTE_MAX_BYTES: u64 = 33_554_432;


pub const ROUTE_CAPS: ReadCaps = ReadCaps {
    rows: MAX_READ_ROWS,
    bytes: ROUTE_MAX_BYTES,
};


pub const KEY_FROM: &str = "from";


pub const KEY_TO: &str = "to";


pub const KEY_DIMENSION: &str = "dimension";


pub const KEY_ACCOUNT: &str = "account";


pub const NOT_CONFIGURED_CODE: &str = "cost_not_configured";


pub const BUSY_CODE: &str = "cost_busy";


pub const UNAVAILABLE_CODE: &str = "cost_unavailable";


pub const MALFORMED_CODE: &str = "cost_malformed";


pub const IN_PROGRESS_CODE: &str = "cost_load_in_progress";


pub const READER_PROFILE_CODE: &str = "cost_reader_profile";


pub const TOO_MANY_ROWS_CODE: &str = "cost_too_many_rows";


pub const TOO_MANY_ROWS_MESSAGE: &str = "the result is over 50000 rows or 32 MiB: narrow the span, the dimension or the account";


pub const FOREIGN_CATEGORY: &str = "foreign_tenant";


#[derive(Default)]
pub struct Fields {
    pub from: Option<String>,
    pub to: Option<String>,
    pub dimension: Option<String>,
    pub account: Option<String>,
}


#[derive(OpenApi)]
#[openapi(paths(costs_endpoint), components(schemas(CostReply, CostRowView)))]
pub struct CostDoc;


pub fn take_once(slot: &mut Option<String>, key: &'static str, value: &str) -> Result<(), CostQueryError> {
    if slot.is_some() {
        Err(CostQueryError::Repeated(key))
    } else {
        *slot = Some(value.to_owned());
        Ok(())
    }
}


/// `account` is one label of the table's grammar (`check_account`, which refuses an empty one): never "no filter".
pub fn parse_account(text: Option<String>) -> Result<Option<String>, CostQueryError> {
    match text {
        Some(found) => check_account(Some(&found))
            .map(|()| Some(found))
            .map_err(|_| CostQueryError::Invalid(KEY_ACCOUNT)),
        None => Ok(None),
    }
}


/// The raw query, bounded in size and pair count before any decoding; only four keys, each once, compared after decoding.
pub fn parse_query(raw: Option<&str>) -> Result<DailyQuery, CostQueryError> {
    let text = raw.unwrap_or("");
    let sized = text.len() <= MAX_COST_QUERY_BYTES && text.split('&').count() <= MAX_COST_QUERY_PAIRS;
    sized.then_some(()).ok_or(CostQueryError::Shape)?;
    let mut fields = Fields::default();
    form_urlencoded::parse(text.as_bytes()).try_for_each(|(key, value)| match key.as_ref() {
        KEY_FROM => take_once(&mut fields.from, KEY_FROM, &value),
        KEY_TO => take_once(&mut fields.to, KEY_TO, &value),
        KEY_DIMENSION => take_once(&mut fields.dimension, KEY_DIMENSION, &value),
        KEY_ACCOUNT => take_once(&mut fields.account, KEY_ACCOUNT, &value),
        _ => Err(CostQueryError::UnknownKey),
    })?;
    let from_text = fields.from.as_deref().ok_or(CostQueryError::Missing(KEY_FROM))?;
    let to_text = fields.to.as_deref().ok_or(CostQueryError::Missing(KEY_TO))?;
    let dimension_text = fields.dimension.as_deref().ok_or(CostQueryError::Missing(KEY_DIMENSION))?;
    let from = parse_day_text(from_text).ok_or(CostQueryError::Invalid(KEY_FROM))?;
    let to = parse_day_text(to_text).ok_or(CostQueryError::Invalid(KEY_TO))?;
    let dimension = parse_dimension(dimension_text).ok_or(CostQueryError::Invalid(KEY_DIMENSION))?;
    check_span(from, to).map_err(|_| CostQueryError::Span)?;
    let account = parse_account(fields.account)?;
    Ok(DailyQuery {
        from,
        to,
        dimension,
        account,
    })
}


/// The production `CostReadFn`: `read_daily_timed` under an `Instant` deadline, with no log of its own.
pub fn read_cost(config: &CostLoadConfig, tenant: &str, query: &DailyQuery, caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    let started = Instant::now();
    read_daily_timed(config, tenant, query, caps, &|| started.elapsed())
}


/// The reader settings (valid, never a loader user, a bounded deadline) and the permits; start-only.
pub fn cost_backend(config: CostLoadConfig, loader_users: &[&str], read: CostReadFn, permits: usize) -> Result<CostBackend, CostSetupError> {
    validate_config(&config).map_err(CostSetupError::Settings)?;
    if loader_users.contains(&config.user.as_str()) {
        Err(CostSetupError::ReaderIsLoader)
    } else if config.timeout_ms > MAX_ROUTE_TIMEOUT_MS {
        Err(CostSetupError::Timeout)
    } else if permits == 0 || permits > MAX_ROUTE_PERMITS {
        Err(CostSetupError::Permits)
    } else {
        Ok(CostBackend {
            config: Arc::new(config),
            read,
            permits: Arc::new(Semaphore::new(permits)),
            busy: Arc::new(AtomicU64::new(0)),
        })
    }
}


pub fn view_of(row: &DailyCost) -> CostRowView {
    CostRowView {
        day: row.day.to_string(),
        account: row.account.clone(),
        source: row.source.clone(),
        dimension: row.dimension.clone(),
        key1: row.key1.clone(),
        key2: row.key2.clone(),
        cost: row.cost.to_string(),
        currency: row.currency.clone(),
    }
}


pub fn reply_of(rows: &[DailyCost]) -> CostReply {
    CostReply {
        rows: rows.iter().map(view_of).collect(),
        row_cap: ROUTE_CAPS.rows,
    }
}


/// The tenant is the one of the identity snapshot core-api admitted the request under; it must be the settings tenant, and nothing in the request names one.
pub async fn costs_flow(identity: &ApiIdentity, backend: &CostBackend, raw: Option<&str>) -> Result<Response, CostFailure> {
    let scope = tenant_scope(&identity.tenant).map_err(|_| CostFailure::Tenant)?;
    let tenant = tenant_of(&scope).to_owned();
    (tenant == backend.config.tenant).then_some(()).ok_or(CostFailure::NotConfigured)?;
    let query = parse_query(raw).map_err(CostFailure::Query)?;
    let permit = Arc::clone(&backend.permits).try_acquire_owned().map_err(|_| {
        let refused = backend.busy.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::warn!(refused, "cost reads refused as busy");
        CostFailure::Busy
    })?;
    let config = Arc::clone(&backend.config);
    let read = backend.read;
    let handle = tokio::task::spawn_blocking(move || {
        let outcome = read(&config, &tenant, &query, ROUTE_CAPS);
        drop(permit);
        outcome
    });
    let rows = handle.await.map_err(|_| CostFailure::Join)?.map_err(CostFailure::Read)?;
    Ok(Json(reply_of(&rows)).into_response())
}


/// Status, code, message and the logged category of a read error: one exhaustive match, and no text of the error in any of them.
pub fn read_parts(error: &ReadError) -> (StatusCode, &'static str, &'static str, &'static str) {
    let (bad_status, bad_code, bad_message) = error_parts(&ApiError::BadRequest);
    let (internal_status, internal_code, internal_message) = error_parts(&ApiError::Internal);
    let unavailable = (StatusCode::SERVICE_UNAVAILABLE, UNAVAILABLE_CODE, "the cost store is unavailable");
    let malformed = (StatusCode::BAD_GATEWAY, MALFORMED_CODE, "the cost store gave an unusable reply");
    match error {
        ReadError::DayOutOfRange => (bad_status, bad_code, bad_message, "day_out_of_range"),
        ReadError::SpanOrder => (bad_status, bad_code, bad_message, "span_order"),
        ReadError::SpanTooLong => (bad_status, bad_code, bad_message, "span_too_long"),
        ReadError::BadAccount => (bad_status, bad_code, bad_message, "bad_account"),
        ReadError::LoadInProgress => (
            StatusCode::CONFLICT,
            IN_PROGRESS_CODE,
            "a load is running or failed; figures withheld",
            "load_in_progress",
        ),
        ReadError::ReaderProfileChanged(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            READER_PROFILE_CODE,
            "the cost store's reader profile changed",
            "reader_profile",
        ),
        ReadError::TooManyRows(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            TOO_MANY_ROWS_CODE,
            TOO_MANY_ROWS_MESSAGE,
            "too_many_rows",
        ),
        ReadError::TooManyBytes(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            TOO_MANY_ROWS_CODE,
            TOO_MANY_ROWS_MESSAGE,
            "too_many_bytes",
        ),
        ReadError::Refused(_) => (unavailable.0, unavailable.1, unavailable.2, "refused"),
        ReadError::Body(_) => (unavailable.0, unavailable.1, unavailable.2, "body"),
        ReadError::Setup(_) => (unavailable.0, unavailable.1, unavailable.2, "setup"),
        ReadError::MalformedReply => (malformed.0, malformed.1, malformed.2, "malformed"),
        ReadError::ExceptionInBody => (malformed.0, malformed.1, malformed.2, "exception"),
        ReadError::OutOfScope => (malformed.0, malformed.1, malformed.2, "out_of_scope"),
        ReadError::ForeignTenant => (malformed.0, malformed.1, malformed.2, FOREIGN_CATEGORY),
        ReadError::Settings(_) => (internal_status, internal_code, internal_message, "settings"),
        ReadError::Statement(_) => (internal_status, internal_code, internal_message, "statement"),
        ReadError::TenantMismatch => (internal_status, internal_code, internal_message, "tenant_mismatch"),
    }
}


/// Status, code, message and the logged category: a store error never reaches any of them.
pub fn failure_parts(failure: &CostFailure) -> (StatusCode, &'static str, String, &'static str) {
    let (bad_status, bad_code, _) = error_parts(&ApiError::BadRequest);
    let (internal_status, internal_code, internal_message) = error_parts(&ApiError::Internal);
    match failure {
        CostFailure::Query(error) => (bad_status, bad_code, error.to_string(), "query"),
        CostFailure::Tenant => (internal_status, internal_code, internal_message.to_owned(), "tenant"),
        CostFailure::NotConfigured => (
            StatusCode::NOT_FOUND,
            NOT_CONFIGURED_CODE,
            "no cost reader is configured for this tenant".to_owned(),
            "not_configured",
        ),
        CostFailure::Busy => (
            StatusCode::TOO_MANY_REQUESTS,
            BUSY_CODE,
            "the cost reader is busy, retry later".to_owned(),
            "busy",
        ),
        CostFailure::Join => (
            StatusCode::SERVICE_UNAVAILABLE,
            UNAVAILABLE_CODE,
            "the cost store is unavailable".to_owned(),
            "task",
        ),
        CostFailure::Read(error) => {
            let (status, code, message, category) = read_parts(error);
            (status, code, message.to_owned(), category)
        }
    }
}


/// One line with the fixed category only; a foreign-tenant row is an ERROR.
pub fn log_failure(category: &'static str) {
    if category == FOREIGN_CATEGORY {
        tracing::error!(category, "cost read failed");
    } else {
        tracing::warn!(category, "cost read failed");
    }
}


pub fn failure_response(failure: &CostFailure) -> Response {
    let (status, code, message, category) = failure_parts(failure);
    log_failure(category);
    let body = ErrorBody {
        error: ErrorDetail {
            code: code.to_owned(),
            message,
        },
    };
    (status, Json(body)).into_response()
}


#[utoipa::path(
    get,
    path = "/costs/daily",
    params(CostQueryParams),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "Every stored daily aggregate of the tenant in the span, never a cut list", body = CostReply),
        (status = 400, description = "A missing, repeated, unknown or invalid query key", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No cost reader is configured for this tenant", body = ErrorBody),
        (status = 409, description = "A load is running or failed: figures withheld", body = ErrorBody),
        (status = 422, description = "More than 50000 rows or 32 MiB: narrow the query", body = ErrorBody),
        (status = 429, description = "Every read permit is taken", body = ErrorBody),
        (status = 502, description = "The cost store gave an unusable reply", body = ErrorBody),
        (status = 503, description = "The cost store is unavailable", body = ErrorBody)
    )
)]
pub async fn costs_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(backend): Extension<CostBackend>,
    RawQuery(raw): RawQuery,
) -> Response {
    costs_flow(&identity, &backend, raw.as_deref())
        .await
        .unwrap_or_else(|failure| failure_response(&failure))
}


pub fn cost_router<State: Clone + Send + Sync + 'static>(backend: CostBackend) -> Router<State> {
    Router::new().route(COSTS_PATH, get(costs_endpoint)).layer(Extension(backend))
}


/// `metrics.read` (reader, analyst, administrator, auditor), every read audited by core-api.
pub fn cost_access() -> AccessTable {
    [(
        route_key("GET", COSTS_PATH),
        Rule {
            requirement: Requirement::Permission(PERMISSION_METRICS_READ.to_owned()),
            sensitive: true,
        },
    )]
    .into_iter()
    .collect()
}


pub fn cost_document() -> OpenApiDocument {
    CostDoc::openapi()
}
