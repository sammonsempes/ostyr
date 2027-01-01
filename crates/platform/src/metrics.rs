use crate::error::PlatformError;
use crate::events::settings_state;
use crate::model::Module;
use crate::traces::context_of;
use crate::types::{NowSecondsFn, SeriesReadFn};
use alerts::settings::module_audit;
use axum::extract::RawQuery;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use core_api::failure::error_response;
use core_api::model::{ApiError, ApiIdentity, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::SharedListener;
use core_api::types::{AccessTable, SharedState};
use core_auth::rbac::PERMISSION_METRICS_READ;
use core_config::error::ConfigError;
use core_config::reload::{current_config, open_engine, ReloadEngine};
use core_config::types::{LoaderFn, SettingsMap};
use core_pg::scope::tenant_scope;
use hunt_packs::events_api::fixed;
use metric_alerts::fetch::{agent_for, load_fetch_settings, read_key, FetchError, FetchSettings};
use metric_alerts::query::MetricQuery;
use metric_alerts::series::{aggregate_name, parse_series_query, series_sql, NonFiniteBucket, NonFiniteKind, SeriesData, SeriesError, SeriesRequest};
use serde::Serialize;
use siem_schema::metrics::MetricsRetention;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinError;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::{OpenApi, ToSchema};


pub const SETTING_METRICS_FETCH_SETTINGS: &str = "metrics.fetch_settings";


pub const SERIES_PATH: &str = "/metrics/series";


/// The metrics reads that may run at once, whatever the module cap: the read holds a blocking thread and a ClickHouse query.
pub const METRICS_READS: usize = 2;


#[derive(OpenApi)]
#[openapi(
    paths(series_endpoint),
    components(schemas(SeriesView, SeriesPoint, SeriesNonFinite, SeriesNonFiniteKind))
)]
pub struct MetricsDoc;


#[derive(Debug, Clone, Copy, PartialEq, Serialize, ToSchema)]
pub struct SeriesPoint {
    pub ts: u64,
    pub value: f64,
}


/// One series of one metric of the caller's tenant: every matching series folded by `aggregate`, buckets of `step` seconds.
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct SeriesView {
    pub metric: String,
    pub aggregate: &'static str,
    pub from: u64,
    pub to: u64,
    pub step: u64,
    pub points: Vec<SeriesPoint>,
    /// Buckets whose aggregate overflowed or is undefined: absent from `points`, and never zero.
    pub non_finite: Vec<SeriesNonFinite>,
}


/// The kinds of a non-finite bucket, as the document lists them.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SeriesNonFiniteKind {
    PositiveOverflow,
    NegativeOverflow,
    Undefined,
}


#[derive(Debug, Clone, Copy, PartialEq, Serialize, ToSchema)]
pub struct SeriesNonFinite {
    pub ts: u64,
    pub kind: SeriesNonFiniteKind,
}


pub fn non_finite_kind(kind: NonFiniteKind) -> SeriesNonFiniteKind {
    match kind {
        NonFiniteKind::PositiveOverflow => SeriesNonFiniteKind::PositiveOverflow,
        NonFiniteKind::NegativeOverflow => SeriesNonFiniteKind::NegativeOverflow,
        NonFiniteKind::Undefined => SeriesNonFiniteKind::Undefined,
    }
}


pub fn non_finite_view(bucket: NonFiniteBucket) -> SeriesNonFinite {
    SeriesNonFinite {
        ts: bucket.ts,
        kind: non_finite_kind(bucket.kind),
    }
}


/// The live reader settings, the read pool of the module, the retention (the default tiers) and the injected read and clock.
#[derive(Clone)]
pub struct MetricsRuntime {
    pub settings: Arc<ReloadEngine<FetchSettings>>,
    pub reads: Arc<Semaphore>,
    pub retention: Arc<MetricsRetention>,
    pub read: SeriesReadFn,
    pub now: NowSecondsFn,
}


/// The runtime and the module's own permits, mounted together.
#[derive(Clone)]
pub struct MetricsMount {
    pub runtime: MetricsRuntime,
    pub module: Arc<Semaphore>,
}


/// The settings file of the module, required (and checked at start) only when `metrics` is selected.
pub fn metrics_file_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<PathBuf>, PlatformError> {
    if modules.contains(&Module::Metrics) {
        settings
            .get(SETTING_METRICS_FETCH_SETTINGS)
            .map(|file| Some(PathBuf::from(file)))
            .ok_or(PlatformError::MissingMetricsSettings)
    } else {
        Ok(None)
    }
}


pub fn now_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


/// A refused file keeps its fixed text: a parse error as the engine's own, any other check by its `Display`.
pub fn settings_refusal(path: &Path, error: FetchError) -> ConfigError {
    match error {
        FetchError::Config(config) => config,
        other => ConfigError::WatchedFile {
            file: path.display().to_string(),
            reason: other.to_string(),
        },
    }
}


/// The checks every read runs on the password and CA files, run once at load: the results are dropped and nothing is kept.
pub fn secrets_usable(settings: &FetchSettings) -> Result<(), FetchError> {
    agent_for(settings)?;
    read_key(settings)?;
    Ok(())
}


pub fn load_usable(path: &Path) -> Result<FetchSettings, FetchError> {
    let settings = load_fetch_settings(path)?;
    secrets_usable(&settings)?;
    Ok(settings)
}


pub fn settings_loader(path: PathBuf) -> Box<LoaderFn<FetchSettings>> {
    Box::new(move || load_usable(&path).map_err(|error| settings_refusal(&path, error)))
}


/// A bad first file is an error (the module never starts open); later reloads are audited in the module audit log and a bad one keeps the old file.
pub fn open_metrics(file: &Path, tenant: &str, module: &str, listener: &SharedListener) -> Result<MetricsRuntime, PlatformError> {
    let engine = open_engine(
        settings_loader(file.to_path_buf()),
        settings_state,
        Vec::new(),
        module_audit(listener.clone()),
        context_of(tenant, module, file),
    )
    .map_err(|error| {
        let reason = error.to_string();
        tracing::error!(reason, "the metrics fetch settings are refused");
        PlatformError::MetricsSettings
    })?;
    Ok(MetricsRuntime {
        settings: Arc::new(engine),
        reads: Arc::new(Semaphore::new(METRICS_READS)),
        retention: Arc::new(MetricsRetention::default()),
        read: metric_alerts::series::fetch_series,
        now: now_seconds,
    })
}


/// The module permit and the read permit, both before any I/O; a miss on either is `Busy` and the first is given back.
pub fn acquire(mount: &MetricsMount) -> Result<(OwnedSemaphorePermit, OwnedSemaphorePermit), SeriesError> {
    let module = Arc::clone(&mount.module).try_acquire_owned().map_err(|_full| SeriesError::Busy)?;
    let reads = Arc::clone(&mount.runtime.reads).try_acquire_owned().map_err(|_full| SeriesError::Busy)?;
    Ok((module, reads))
}


/// A read task that ended without a result (panic or cancellation) is the fixed `Join` error.
pub fn joined(outcome: Result<Result<SeriesData, SeriesError>, JoinError>) -> Result<SeriesData, SeriesError> {
    outcome.unwrap_or(Err(SeriesError::Join))
}


pub fn view_of(request: &SeriesRequest, data: SeriesData) -> SeriesView {
    SeriesView {
        metric: request.metric.clone(),
        aggregate: aggregate_name(request.aggregate),
        from: request.from,
        to: request.to,
        step: request.step,
        points: data.points.into_iter().map(|(ts, value)| SeriesPoint { ts, value }).collect(),
        non_finite: data.non_finite.into_iter().map(non_finite_view).collect(),
    }
}


/// The permits are taken before the read starts and move into the blocking task, which owns them until the ClickHouse call ends.
pub async fn run_read(mount: &MetricsMount, query: MetricQuery) -> Result<SeriesData, SeriesError> {
    let held = acquire(mount)?;
    let snapshot = current_config(&mount.runtime.settings);
    let read = mount.runtime.read;
    joined(
        tokio::task::spawn_blocking(move || {
            let _permits = held;
            read(&snapshot, &query)
        })
        .await,
    )
}


/// The tenant is the identity snapshot's and nothing else; the query is checked and built before any permit or I/O.
pub async fn series_flow(identity: &ApiIdentity, mount: &MetricsMount, raw: Option<String>) -> Result<SeriesView, SeriesError> {
    let scope = tenant_scope(&identity.tenant).map_err(|_source| SeriesError::Tenant)?;
    let now = (mount.runtime.now)();
    let request = parse_series_query(raw.as_deref(), now)?;
    let query = series_sql(&scope, &request, now, &mount.runtime.retention)?;
    let data = run_read(mount, query).await?;
    Ok(view_of(&request, data))
}


/// The fixed class that is logged, never the error.
pub fn error_category(error: SeriesError) -> &'static str {
    match error {
        SeriesError::BadRequest => "request",
        SeriesError::StepNotAligned => "step_not_aligned",
        SeriesError::NoTable => "no_table_for_range",
        SeriesError::Tenant => "tenant",
        SeriesError::Setup => "setup",
        SeriesError::ProfileChanged => "reader_profile_changed",
        SeriesError::BoundReached => "metrics_bound_reached",
        SeriesError::Malformed => "malformed_reply",
        SeriesError::Unavailable => "unavailable",
        SeriesError::Refused => "refused",
        SeriesError::Busy => "busy",
        SeriesError::Join => "task",
    }
}


/// A bad request is the caller's 400; the read errors have fixed codes and texts, only their class is logged.
pub fn series_failure(error: SeriesError) -> Response {
    let category = error_category(error);
    tracing::warn!(category, "metrics series failed");
    match error {
        SeriesError::BadRequest => error_response(&ApiError::BadRequest),
        SeriesError::StepNotAligned => fixed(
            StatusCode::BAD_REQUEST,
            "step_not_aligned",
            "the step must be a multiple of the table resolution",
            None,
            false,
        ),
        SeriesError::NoTable => fixed(
            StatusCode::BAD_REQUEST,
            "no_table_for_range",
            "no table covers the range at this step",
            None,
            false,
        ),
        SeriesError::Tenant | SeriesError::Setup | SeriesError::Join => error_response(&ApiError::Internal),
        SeriesError::ProfileChanged => fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            "reader_profile_changed",
            "the metric store reader profile changed",
            None,
            false,
        ),
        SeriesError::BoundReached => fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            "metrics_bound_reached",
            "the read passed a bound, narrow the range",
            None,
            false,
        ),
        SeriesError::Malformed => fixed(
            StatusCode::BAD_GATEWAY,
            "malformed_reply",
            "the metric store gave an unusable reply",
            None,
            false,
        ),
        SeriesError::Unavailable => fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            "reader_unavailable",
            "the metric store is unavailable",
            None,
            true,
        ),
        SeriesError::Refused => fixed(
            StatusCode::BAD_GATEWAY,
            "reader_refused",
            "the metric store refused the read",
            None,
            false,
        ),
        SeriesError::Busy => fixed(StatusCode::TOO_MANY_REQUESTS, "busy", "too many metric reads are running", None, true),
    }
}


pub fn series_reply(result: Result<SeriesView, SeriesError>) -> Response {
    result.map_or_else(series_failure, |view| Json(view).into_response())
}


#[utoipa::path(
    get,
    path = "/metrics/series",
    params(
        ("metric" = String, Query, description = "Metric name"),
        ("from" = u64, Query, description = "Unix seconds"),
        ("to" = u64, Query, description = "Unix seconds, at most 31 days after from"),
        ("step" = u64, Query, description = "Bucket seconds, 10 to 86400, at most 2000 buckets"),
        ("agg" = String, Query, description = "avg, min, max, sum or count"),
        ("label" = Option<String>, Query, description = "name=value, repeatable")
    ),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One series of the tenant's metric", body = SeriesView),
        (status = 400, description = "Malformed query", body = hunt_packs::events_api::ReadErrorBody),
        (status = 401, description = "No valid session", body = hunt_packs::events_api::ReadErrorBody),
        (status = 403, description = "Permission denied", body = hunt_packs::events_api::ReadErrorBody),
        (status = 429, description = "Too many metric reads", body = hunt_packs::events_api::ReadErrorBody),
        (status = 502, description = "Unusable reply from the metric store", body = hunt_packs::events_api::ReadErrorBody),
        (status = 503, description = "The metric store is unavailable or a read bound was reached", body = hunt_packs::events_api::ReadErrorBody)
    )
)]
pub async fn series_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(mount): Extension<MetricsMount>,
    RawQuery(raw): RawQuery,
) -> Response {
    series_reply(series_flow(&identity, &mount, raw).await)
}


pub fn metrics_router(mount: MetricsMount) -> Router<SharedState> {
    Router::new().route(SERIES_PATH, get(series_endpoint)).layer(Extension(mount))
}


pub fn metrics_mounted(runtime: &MetricsRuntime, permits: &Arc<Semaphore>) -> Router<SharedState> {
    metrics_router(MetricsMount {
        runtime: runtime.clone(),
        module: Arc::clone(permits),
    })
}


pub fn metrics_access() -> AccessTable {
    [(
        route_key("GET", SERIES_PATH),
        Rule {
            requirement: Requirement::Permission(PERMISSION_METRICS_READ.to_owned()),
            sensitive: true,
        },
    )]
    .into_iter()
    .collect()
}


pub fn metrics_document() -> OpenApiDocument {
    MetricsDoc::openapi()
}
