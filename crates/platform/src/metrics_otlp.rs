use crate::error::PlatformError;
use crate::model::Module;
use crate::traces::{context_of, ingest_secrets_usable, now_nanos, push_senders, secrets_refusal, sender_listed, SETTING_SENDERS_FILE};
use crate::types::AppendFn;
use alerts::settings::module_audit;
use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use core_api::middleware::admitted_digest;
use core_api::model::{AdmittedSender, ApiIdentity, RequestId, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedListener, SharedState};
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::error::ConfigError;
use core_config::reload::{current_config, open_engine, ReloadEngine, Subscriber};
use core_config::types::{ConfigState, LoaderFn, SettingsMap};
use metrics_ingest::cardinality::CardinalityState;
use metrics_ingest::receive::{fixed, receive_export, Exported, Reply, STATUS_INTERNAL, STATUS_OK, STATUS_UNAUTHORIZED, TEXT_FAILED};
use metrics_ingest::settings::{load_settings, MetricsSettings, MAX_REQUEST_BYTES_CEILING};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::task::JoinError;
use traces_ingest::reload::settings_refusal;
use traces_ingest::senders::{senders_loader, senders_state};
use traces_ingest::types::SenderTable;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const SETTING_METRICS_OTLP_SETTINGS: &str = "metrics_otlp.settings_file";


pub const METRICS_PATH: &str = "/v1/metrics";


pub const SENDERS_SECTION: &str = "senders";


pub const RETRY_AFTER_SECONDS: &str = "1";


pub const ACTION_EXPORT: &str = "metrics.export";


/// The keys the export record may carry; `sender` is a configured name, the rest are fixed words and numbers.
pub const EXPORT_DECLARED_KEYS: [&str; 5] = ["sender", "status", "stored", "rejected", "unknown"];


/// The two files of the module: the ClickHouse settings, and the senders file shared with every OTLP route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsOtlpFiles {
    pub settings: PathBuf,
    pub senders: PathBuf,
}


/// One live snapshot per engine, read once per request, and the process cardinality state.
#[derive(Clone)]
pub struct MetricsOtlpRuntime {
    pub settings: Arc<ReloadEngine<MetricsSettings>>,
    pub senders: Arc<ReloadEngine<SenderTable>>,
    pub state: Arc<Mutex<CardinalityState>>,
    pub append: AppendFn,
}


/// The audited state of the settings: paths and numbers, never the password.
pub fn settings_state(settings: &MetricsSettings) -> ConfigState {
    [
        ("url", settings.url.clone()),
        ("user", settings.user.clone()),
        ("password_file", settings.password_file.display().to_string()),
        (
            "ca_file",
            settings.ca_file.as_ref().map_or_else(String::new, |file| file.display().to_string()),
        ),
        ("database", settings.database.clone()),
        ("table", settings.table.clone()),
        ("timeout_ms", settings.timeout_ms.to_string()),
        ("limits", format!("{:?}", settings.limits)),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}


/// The production append: the process audit log of core-api, with the declared keys.
pub fn append_record(app: &SharedState, entry: NewEntry) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    append_declared(&app.audit, entry, &EXPORT_DECLARED_KEYS)
        .map(|_record| ())
        .map_err(Box::from)
}


/// The settings loader that also refuses a password or CA file every export would refuse (the first file and every reload).
pub fn usable_settings_loader(path: PathBuf) -> Box<LoaderFn<MetricsSettings>> {
    Box::new(move || {
        let settings = load_settings(&path).map_err(|error| settings_refusal(&path, error))?;
        ingest_secrets_usable(&settings).map_err(|error| secrets_refusal(&path, &error))?;
        Ok(settings)
    })
}


/// Reads the two files once (a bad first file is an error: the module never starts open); later reloads are audited in the module audit log.
pub fn open_metrics_otlp(
    files: &MetricsOtlpFiles,
    tenant: &str,
    module: &str,
    listener: &SharedListener,
    append: AppendFn,
) -> Result<MetricsOtlpRuntime, ConfigError> {
    let hand_over = listener.clone();
    let senders_subscriber = Subscriber {
        section: SENDERS_SECTION.to_owned(),
        validate: Box::new(|_| Ok(())),
        apply: Box::new(move |table: &SenderTable| push_senders(&hand_over, table)),
    };
    Ok(MetricsOtlpRuntime {
        settings: Arc::new(open_engine(
            usable_settings_loader(files.settings.clone()),
            settings_state,
            Vec::new(),
            module_audit(listener.clone()),
            context_of(tenant, module, &files.settings),
        )?),
        senders: Arc::new(open_engine(
            senders_loader(files.senders.clone()),
            senders_state,
            vec![senders_subscriber],
            module_audit(listener.clone()),
            context_of(tenant, module, &files.senders),
        )?),
        state: Arc::new(Mutex::new(CardinalityState::default())),
        append,
    })
}


/// The files of the module, required (and read) only when `metrics_otlp` is selected.
pub fn metrics_otlp_files_of(settings: &SettingsMap, modules: &[Module]) -> Result<Option<MetricsOtlpFiles>, PlatformError> {
    if modules.contains(&Module::MetricsOtlp) {
        Ok(Some(MetricsOtlpFiles {
            settings: settings
                .get(SETTING_METRICS_OTLP_SETTINGS)
                .map(PathBuf::from)
                .ok_or(PlatformError::MissingMetricsOtlpSettings)?,
            senders: settings
                .get(SETTING_SENDERS_FILE)
                .map(PathBuf::from)
                .ok_or(PlatformError::MissingSendersFile)?,
        }))
    } else {
        Ok(None)
    }
}


#[derive(OpenApi)]
#[openapi(paths(export_endpoint))]
pub struct MetricsOtlpDoc;


/// The sender ceiling is the largest `max_request_bytes` the settings admit; the settings value is checked again on the snapshot (413).
pub fn metrics_otlp_access() -> AccessTable {
    [(
        route_key("POST", METRICS_PATH),
        Rule {
            requirement: Requirement::Sender(usize::try_from(MAX_REQUEST_BYTES_CEILING).unwrap_or(usize::MAX)),
            sensitive: false,
        },
    )]
    .into_iter()
    .collect()
}


pub fn metrics_otlp_document() -> OpenApiDocument {
    MetricsOtlpDoc::openapi()
}


pub fn metrics_otlp_router(runtime: MetricsOtlpRuntime) -> Router<SharedState> {
    Router::new().route(METRICS_PATH, post(export_endpoint)).layer(Extension(runtime))
}


/// One settings snapshot for the whole request; the sender is re-checked in the current table before every batch.
pub fn process(runtime: &MetricsOtlpRuntime, tenant: &str, sender: &AdmittedSender, body: &[u8], now: u64) -> Exported {
    let settings = current_config(&runtime.settings);
    let started = Instant::now();
    let admitted = || sender_listed(&current_config(&runtime.senders), admitted_digest(sender), &sender.name);
    receive_export(&settings, body, tenant, &runtime.state, now, &|| started.elapsed(), &admitted)
}


pub fn export_outcome(status: u16) -> Outcome {
    if status == STATUS_OK {
        Outcome::Success
    } else if status == STATUS_UNAUTHORIZED {
        Outcome::Denied
    } else {
        Outcome::Failure
    }
}


/// The record of one export: the sender name, the status and the counts, never a token, a digest or metric text.
pub fn export_entry(app: &SharedState, identity: &ApiIdentity, request_id: &str, sender: &str, status: u16, exported: &Exported) -> NewEntry {
    NewEntry {
        timestamp: (app.clock)(),
        actor: Actor {
            kind: ActorKind::System,
            id: sender.to_owned(),
        },
        tenant: identity.tenant.clone(),
        module: identity.module.clone(),
        action: ACTION_EXPORT.to_owned(),
        target: METRICS_PATH.to_owned(),
        outcome: export_outcome(status),
        request_id: request_id.to_owned(),
        justification: None,
        parameters: [
            ("sender", sender.to_owned()),
            ("status", status.to_string()),
            ("stored", exported.counts.stored.to_string()),
            ("rejected", exported.counts.rejected.to_string()),
            ("unknown", exported.counts.unknown.to_string()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect(),
    }
}


/// Appends the export record after the store; a failed append is a fixed 500 (the client retries, so rows can be stored twice).
pub fn audited(runtime: &MetricsOtlpRuntime, app: &SharedState, identity: &ApiIdentity, request_id: &str, sender: &str, exported: Exported) -> Reply {
    let entry = export_entry(app, identity, request_id, sender, exported.reply.status, &exported);
    match (runtime.append)(app, entry) {
        Ok(()) => exported.reply,
        Err(error) => {
            let reason = error.to_string();
            tracing::error!(reason, "metrics export audit append failed");
            fixed(STATUS_INTERNAL, TEXT_FAILED, false)
        }
    }
}


pub fn response_of(reply: Reply) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(reply.content_type));
    if reply.retry_after {
        headers.insert(RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_SECONDS));
    }
    (
        StatusCode::from_u16(reply.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
        headers,
        reply.body,
    )
        .into_response()
}


/// A task that ended without a reply (panic or cancellation) is a fixed 500, logged without detail.
pub fn joined(result: Result<Reply, JoinError>) -> Response {
    match result {
        Ok(reply) => response_of(reply),
        Err(error) => {
            let reason = error.to_string();
            tracing::error!(reason, "the metrics export task failed");
            response_of(fixed(STATUS_INTERNAL, TEXT_FAILED, false))
        }
    }
}


#[utoipa::path(
    post,
    path = "/v1/metrics",
    request_body(content = Vec<u8>, content_type = "application/x-protobuf"),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "ExportMetricsServiceResponse, with a partial success count when points were not confirmed"),
        (status = 400, description = "Malformed or refused request"),
        (status = 401, description = "Unknown token or a sender removed meanwhile"),
        (status = 413, description = "Body over the limit"),
        (status = 415, description = "Not application/x-protobuf, or a content encoding"),
        (status = 429, description = "Sender or global decode slots full, Retry-After given"),
        (status = 503, description = "The metric store is unavailable, Retry-After given")
    )
)]
pub async fn export_endpoint(
    State(app): State<SharedState>,
    Extension(runtime): Extension<MetricsOtlpRuntime>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(admitted): Extension<AdmittedSender>,
    Extension(request): Extension<RequestId>,
    body: Bytes,
) -> Response {
    let task = tokio::task::spawn_blocking(move || {
        let held = admitted;
        let exported = process(&runtime, &identity.tenant, &held, &body, now_nanos());
        audited(&runtime, &app, &identity, &request.0, &held.name, exported)
    });
    joined(task.await)
}
