use crate::api_model::{AssetListView, AuditStamp, CmdbBackend, ListQuery, ObservationRequest};
use crate::error::{CmdbError, RequestError, StoreError};
use crate::model::Observation;
use crate::reconcile::{MAX_ATTRIBUTE_NAME_BYTES, MAX_OBSERVATION_ATTRIBUTES, MAX_VALUE_BYTES};
use crate::request::parse_observation;
use crate::stored::{AssetCounts, AssetDetail, AssetPage, AssetSummary, AttributeView, KeyView, ObservedAsset, SummaryList};
use crate::summary::{check_id, MAX_LIST_LIMIT};
use crate::types::AuditAppendFn;
use axum::body::Bytes;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{from_fn, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use core_api::failure::{error_response, reply};
use core_api::model::{ApiError, ApiIdentity, Authenticated, ErrorBody, ErrorDetail, RequestId, Requirement, Rule};
use core_api::routes::{route_key, BODY_LIMIT_BYTES};
use core_api::types::{AccessTable, SharedState};
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_auth::rbac::{PERMISSION_CMDB_READ, PERMISSION_CMDB_WRITE};
use core_pg::error::PgError;
use core_pg::scope::{tenant_scope, TenantScope};
use data_encoding::BASE64URL_NOPAD;
use std::sync::Arc;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const DEFAULT_LIMIT: usize = 50;


/// An id of `MAX_ID_BYTES` (512) bytes is 683 base64 characters: a cursor of any admitted id fits.
pub const MAX_CURSOR_CHARS: usize = 768;


pub const LIST_PATH: &str = "/assets";


pub const GET_PATH: &str = "/assets/{id}";


pub const NOT_FOUND_CODE: &str = "not_found";


pub const NOT_FOUND_MESSAGE: &str = "no such asset";


pub const OBSERVE_PATH: &str = "/assets/observations";


pub const OBSERVE_ACTION: &str = "cmdb.observation.write";


pub const OBSERVE_AUDIT_KEYS: [&str; 5] = ["created", "conflicts_written", "conflicts_refused", "conflicts_duplicate", "result"];


pub const RESULT_UNKNOWN: &str = "unknown";


pub const NO_REQUEST_ID: &str = "none";


pub const INVALID_CODE: &str = "invalid_observation";


pub const CONFLICT_CODE: &str = "conflict";


pub const FULL_CODE: &str = "cmdb_full";


pub const COLLISION_CODE: &str = "id_collision";


pub const DEADLINE_CODE: &str = "cmdb_read_deadline";


pub const UNKNOWN_CODE: &str = "cmdb_apply_unknown";


pub const MAC_CODE: &str = "mac_invalid";


pub const CLOUD_ID_CODE: &str = "cloud_id_not_accepted";


pub const JSON_MEDIA_TYPE: &str = "application/json";


/// The most JSON bytes one observation can take: the attribute entries (name, value, quotes, colon, comma at their widest escape), the four keys and the envelope.
pub const MAX_JSON_BYTES_PER_BYTE: usize = 6;


pub const ENTRY_OVERHEAD_BYTES: usize = 8;


pub const ENVELOPE_BYTES: usize = 256;


/// The body a maximal valid observation takes, every byte in its longest JSON form.
pub const MAXIMAL_OBSERVATION_BODY: usize = MAX_OBSERVATION_ATTRIBUTES
    * ((MAX_ATTRIBUTE_NAME_BYTES + MAX_VALUE_BYTES) * MAX_JSON_BYTES_PER_BYTE + ENTRY_OVERHEAD_BYTES)
    + crate::request::MAX_REQUEST_KEYS * (MAX_VALUE_BYTES * MAX_JSON_BYTES_PER_BYTE + ENTRY_OVERHEAD_BYTES)
    + ENVELOPE_BYTES;


/// core-api buffers every session route body at `BODY_LIMIT_BYTES` before the route, so the route limit is the smaller of that and the maximal body.
pub const OBSERVATION_BODY_LIMIT: usize = if MAXIMAL_OBSERVATION_BODY < BODY_LIMIT_BYTES {
    MAXIMAL_OBSERVATION_BODY
} else {
    BODY_LIMIT_BYTES
};


#[derive(OpenApi)]
#[openapi(
    paths(list_endpoint, get_endpoint, observe_endpoint),
    components(schemas(
        AssetSummary,
        AssetDetail,
        AssetCounts,
        AssetListView,
        KeyView,
        AttributeView,
        ObservationRequest,
        ObservedAsset
    ))
)]
pub struct CmdbDoc;


/// The tenant is the one of the identity snapshot core-api's `guard` admitted the request under (a session carries none): no request value selects it.
pub fn scope_of(identity: &ApiIdentity) -> Result<TenantScope, StoreError> {
    Ok(tenant_scope(&identity.tenant)?)
}


pub fn parse_limit(text: Option<&str>) -> Result<usize, StoreError> {
    text.map_or(Ok(DEFAULT_LIMIT), |digits| {
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse::<usize>().ok())
            .flatten()
            .filter(|size| (1..=MAX_LIST_LIMIT).contains(size))
            .ok_or(StoreError::BadPageSize { limit: MAX_LIST_LIMIT })
    })
}


pub fn encode_cursor(id: &str) -> String {
    BASE64URL_NOPAD.encode(id.as_bytes())
}


pub fn decode_cursor(text: &str) -> Result<String, StoreError> {
    let bytes = (text.len() <= MAX_CURSOR_CHARS)
        .then(|| BASE64URL_NOPAD.decode(text.as_bytes()).ok())
        .flatten()
        .ok_or(StoreError::BadCursor)?;
    let decoded = String::from_utf8(bytes).map_err(|_source| StoreError::BadCursor)?;
    check_id(&decoded).map(|()| decoded).map_err(|_bad| StoreError::BadCursor)
}


pub fn page_of(query: &ListQuery) -> Result<AssetPage, StoreError> {
    Ok(AssetPage {
        after: query.cursor.as_deref().map(decode_cursor).transpose()?,
        size: parse_limit(query.limit.as_deref())?,
    })
}


/// A bad cursor or limit is the caller's 400; anything else is logged and answered with a generic error, never the database text.
pub fn store_failure(error: &StoreError) -> ApiError {
    match error {
        StoreError::BadCursor | StoreError::BadPageSize { .. } | StoreError::BadId => ApiError::BadRequest,
        StoreError::Lease(alerts::error::StoreError::Busy) => ApiError::TooManyRequests,
        other => {
            tracing::warn!(error = %other, "cmdb store failure");
            ApiError::Internal
        }
    }
}


pub fn coded(status: StatusCode, code: &str, message: &str) -> Response {
    let body = ErrorBody {
        error: ErrorDetail {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    };
    (status, Json(body)).into_response()
}


/// A refused body is the 400 with a fixed code and text; no input text reaches it.
pub fn request_refusal(error: &RequestError) -> Response {
    match error {
        RequestError::Malformed => error_response(&ApiError::BadRequest),
        RequestError::Refused(refusal) => cmdb_refusal(refusal),
        RequestError::CloudId => coded(
            StatusCode::BAD_REQUEST,
            CLOUD_ID_CODE,
            "a `cloud_id` key belongs to the connectors and is not accepted on this route",
        ),
        _other => coded(StatusCode::BAD_REQUEST, INVALID_CODE, "the observation is not valid"),
    }
}


/// A refused observation: a `mac` that is not a unicast address of six octets has its own code, everything else the common one; never the value.
pub fn cmdb_refusal(error: &CmdbError) -> Response {
    match error {
        CmdbError::MacForm { .. } => coded(
            StatusCode::BAD_REQUEST,
            MAC_CODE,
            "the `mac` key must be a unicast address of six hex octets joined by `:` or `-`",
        ),
        _other => coded(StatusCode::BAD_REQUEST, INVALID_CODE, "the observation is not valid"),
    }
}


pub fn full_answer(table: &str) -> Response {
    coded(
        StatusCode::CONFLICT,
        FULL_CODE,
        &format!("the tenant is at its cap for `{table}`, nothing was written"),
    )
}


/// Conflicts, a full tenant, a collision, a missed deadline (nothing written) and an apply cut by the client (the one unknown outcome) have their own answer.
pub fn observe_failure(error: &StoreError) -> Result<Response, ApiError> {
    match error {
        StoreError::VersionConflict | StoreError::RetriesExhausted { .. } => Ok(coded(
            StatusCode::CONFLICT,
            CONFLICT_CODE,
            "the asset changed while the observation was applied, retry",
        )),
        StoreError::CapReached { table } | StoreError::TooManyRows { table, .. } => Ok(full_answer(table)),
        StoreError::Cmdb(CmdbError::IdCollision { .. }) => Ok(coded(
            StatusCode::CONFLICT,
            COLLISION_CODE,
            "the derived asset id belongs to an asset that does not own that key",
        )),
        StoreError::Cmdb(refusal) => Ok(cmdb_refusal(refusal)),
        StoreError::Pg(PgError::StatementTimeout { .. }) | StoreError::Lease(alerts::error::StoreError::Pg(PgError::ConnectTimeout { .. })) => {
            Ok(coded(
                StatusCode::SERVICE_UNAVAILABLE,
                DEADLINE_CODE,
                "the database did not answer in time, nothing was written",
            ))
        }
        StoreError::Pg(PgError::ClientDeadline { .. }) => Ok(coded(
            StatusCode::SERVICE_UNAVAILABLE,
            UNKNOWN_CODE,
            "the observation may be stored, read the asset before retrying",
        )),
        other => Err(store_failure(other)),
    }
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


pub fn list_view(found: SummaryList) -> AssetListView {
    AssetListView {
        next_cursor: found.next.as_deref().map(encode_cursor),
        items: found.summaries,
    }
}


pub async fn list_flow(identity: &ApiIdentity, backend: &CmdbBackend, query: Result<ListQuery, ApiError>) -> Result<Response, ApiError> {
    let parsed = query?;
    let scope = scope_of(identity).map_err(|error| store_failure(&error))?;
    let page = page_of(&parsed).map_err(|error| store_failure(&error))?;
    let found = (backend.list)(scope, page).await.map_err(|error| store_failure(&error))?;
    Ok(Json(list_view(found)).into_response())
}


/// A malformed id, or one the extractor refuses (not UTF-8), is answered like a missing one, without a store call.
pub async fn get_flow(identity: &ApiIdentity, backend: &CmdbBackend, id: Result<String, PathRejection>) -> Result<Response, ApiError> {
    let scope = scope_of(identity).map_err(|error| store_failure(&error))?;
    let checked = id
        .map_err(|_rejection| ())
        .and_then(|text| check_id(&text).map(|()| text).map_err(|_malformed| ()));
    match checked {
        Err(()) => Ok(not_found()),
        Ok(text) => (backend.get)(scope, text)
            .await
            .map_err(|error| store_failure(&error))
            .map(|found| found.map_or_else(not_found, |detail| Json(detail).into_response())),
    }
}


/// The user of the session `guard` validated; a request that reached a handler without one is never written anonymously.
pub fn actor_of(session: Option<&Authenticated>) -> Result<String, ApiError> {
    session.map(|found| found.user.clone()).ok_or_else(|| {
        tracing::warn!("cmdb write reached without a session");
        ApiError::Internal
    })
}


pub fn request_id_of(found: Option<&RequestId>) -> String {
    found.map_or_else(|| NO_REQUEST_ID.to_owned(), |known| known.0.clone())
}


/// No write route takes a query string: a `tenant` parameter, or any other, is a 400 before the handler.
pub async fn refuse_query(request: Request, next: Next) -> Response {
    if request.uri().query().is_some() {
        error_response(&ApiError::BadRequest)
    } else {
        next.run(request).await
    }
}


pub fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(JSON_MEDIA_TYPE))
}


/// The audit record of one write: the actor is the session user, the target the asset id; `unknown` marks an apply that may or may not be stored.
pub fn observe_entry(
    identity: &ApiIdentity,
    actor: &str,
    target: &str,
    stamp: AuditStamp<'_>,
    outcome: Outcome,
    parameters: Vec<(&str, String)>,
) -> NewEntry {
    NewEntry {
        timestamp: stamp.timestamp,
        actor: Actor {
            kind: ActorKind::User,
            id: actor.to_owned(),
        },
        tenant: identity.tenant.clone(),
        module: identity.module.clone(),
        action: OBSERVE_ACTION.to_owned(),
        target: target.to_owned(),
        outcome,
        request_id: stamp.request_id.to_owned(),
        justification: None,
        parameters: parameters.into_iter().map(|(key, value)| (key.to_owned(), value)).collect(),
    }
}


pub fn written_parameters(done: &ObservedAsset) -> Vec<(&'static str, String)> {
    vec![
        ("created", done.created.to_string()),
        ("conflicts_written", done.conflicts_written.to_string()),
        ("conflicts_refused", done.conflicts_refused.to_string()),
        ("conflicts_duplicate", done.conflicts_duplicate.to_string()),
    ]
}


/// The write is committed before this runs, so a failed append is logged and answered with the generic 500, never with success.
pub fn audit_write(audit: AuditAppendFn<'_>, entry: NewEntry) -> Result<(), ApiError> {
    audit(entry).map_err(|error| {
        tracing::error!(%error, "cmdb write audit append failed");
        ApiError::Internal
    })
}


/// The id the observation's strongest key would give a new asset: the target of an unknown apply, whose real asset is not known.
pub fn derived_target(observation: &Observation) -> String {
    observation
        .keys
        .iter()
        .next()
        .map_or_else(String::new, |(key, value)| format!("{key}:{value}"))
}


pub struct ObserveInput<'a> {
    pub session: Option<&'a Authenticated>,
    pub json: bool,
    pub body: Bytes,
    pub stamp: AuditStamp<'a>,
}


pub async fn observe_flow(
    identity: &ApiIdentity,
    backend: &CmdbBackend,
    input: ObserveInput<'_>,
    audit: AuditAppendFn<'_>,
) -> Result<Response, ApiError> {
    let actor = actor_of(input.session)?;
    let scope = scope_of(identity).map_err(|error| store_failure(&error))?;
    match (input.json, parse_observation(&input.body)) {
        (false, _) => Err(ApiError::UnsupportedMediaType),
        (true, Err(refusal)) => Ok(request_refusal(&refusal)),
        (true, Ok(observation)) => {
            let target = derived_target(&observation);
            match (backend.observe)(scope, observation).await {
                Ok(done) => {
                    let entry = observe_entry(identity, &actor, &done.asset, input.stamp, Outcome::Success, written_parameters(&done));
                    audit_write(audit, entry)?;
                    let status = if done.created { StatusCode::CREATED } else { StatusCode::OK };
                    Ok((status, Json(done)).into_response())
                }
                Err(error) => {
                    let unknown = vec![("result", RESULT_UNKNOWN.to_owned())];
                    matches!(error, StoreError::Pg(PgError::ClientDeadline { .. }))
                        .then(|| audit_write(audit, observe_entry(identity, &actor, &target, input.stamp, Outcome::Failure, unknown)))
                        .transpose()?;
                    observe_failure(&error)
                }
            }
        }
    }
}


#[utoipa::path(
    post,
    path = "/assets/observations",
    request_body = ObservationRequest,
    security(("bearer" = [])),
    responses(
        (status = 200, description = "An existing asset was matched and updated", body = ObservedAsset),
        (status = 201, description = "A new asset was created", body = ObservedAsset),
        (status = 400, description = "Malformed or invalid observation, a refused key or a query string", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 409, description = "The asset changed, the tenant is full, or the derived id collides", body = ErrorBody),
        (status = 413, description = "Body too large", body = ErrorBody),
        (status = 415, description = "Not application/json", body = ErrorBody),
        (status = 429, description = "Too many requests", body = ErrorBody),
        (status = 503, description = "The database did not answer in time, or the apply may be stored", body = ErrorBody)
    )
)]
pub async fn observe_endpoint(
    State(state): State<SharedState>,
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(backend): Extension<CmdbBackend>,
    parts: Parts,
    body: Bytes,
) -> Response {
    let input = ObserveInput {
        session: parts.extensions.get::<Authenticated>(),
        json: is_json(&parts.headers),
        body,
        stamp: AuditStamp {
            request_id: &request_id_of(parts.extensions.get::<RequestId>()),
            timestamp: (state.clock)(),
        },
    };
    reply(
        observe_flow(&identity, &backend, input, &|entry| {
            append_declared(&state.audit, entry, &OBSERVE_AUDIT_KEYS).map(|_record| ())
        })
        .await,
    )
}


#[utoipa::path(
    get,
    path = "/assets",
    params(ListQuery),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "One page of asset summaries ordered by id", body = AssetListView),
        (status = 400, description = "Malformed cursor or limit", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 429, description = "Too many requests", body = ErrorBody)
    )
)]
pub async fn list_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(backend): Extension<CmdbBackend>,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    reply(list_flow(&identity, &backend, query.map(|found| found.0).map_err(|_rejection| ApiError::BadRequest)).await)
}


#[utoipa::path(
    get,
    path = "/assets/{id}",
    params(("id" = String, Path, description = "Asset id")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The asset with its keys and attributes, truncated flag set when some are not shown", body = AssetDetail),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No such asset for this tenant", body = ErrorBody),
        (status = 429, description = "Too many requests", body = ErrorBody)
    )
)]
pub async fn get_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(backend): Extension<CmdbBackend>,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    reply(get_flow(&identity, &backend, id.map(|found| found.0)).await)
}


pub fn cmdb_router(backend: CmdbBackend) -> Router<SharedState> {
    let writes = Router::new()
        .route(OBSERVE_PATH, post(observe_endpoint))
        .layer(from_fn(refuse_query))
        .layer(DefaultBodyLimit::max(OBSERVATION_BODY_LIMIT));
    Router::new()
        .route(LIST_PATH, get(list_endpoint))
        .route(GET_PATH, get(get_endpoint))
        .merge(writes)
        .layer(Extension(backend))
}


/// `cmdb.read` for the two reads, `cmdb.write` for the one write, deny by default for the rest.
pub fn cmdb_access() -> AccessTable {
    let reads = [LIST_PATH, GET_PATH].map(|path| (route_key("GET", path), PERMISSION_CMDB_READ));
    let writes = [(route_key("POST", OBSERVE_PATH), PERMISSION_CMDB_WRITE)];
    reads
        .into_iter()
        .chain(writes)
        .map(|(key, permission)| {
            (
                key,
                Rule {
                    requirement: Requirement::Permission(permission.to_owned()),
                    sensitive: false,
                },
            )
        })
        .collect()
}


pub fn cmdb_document() -> OpenApiDocument {
    CmdbDoc::openapi()
}
