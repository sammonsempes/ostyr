//! `GET /software/plan/{asset}`: the catalogue plan of one device, read from files at request time.

use crate::api_model::{ActionView, AvailableGapView, GapView, PlanView};
use crate::read::checked_asset;
use crate::read_error::ReadError;
use crate::types::PlanFn;
use axum::extract::rejection::PathRejection;
use axum::extract::Path;
use axum::http::header::RETRY_AFTER;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{AppendHeaders, IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use core_api::failure::error_response;
use core_api::model::{ApiError, ApiIdentity, ErrorBody, ErrorDetail, Requirement, Rule};
use core_api::routes::route_key;
use core_api::types::{AccessTable, SharedState};
use core_auth::rbac::PERMISSION_SOFTWARE_READ;
use std::sync::Arc;
use utoipa::openapi::OpenApi as OpenApiDocument;
use utoipa::OpenApi;


pub const PLAN_PATH: &str = "/software/plan/{asset}";


pub const RETRY_AFTER_SECONDS: &str = "1";


#[derive(OpenApi)]
#[openapi(paths(plan_endpoint), components(schemas(PlanView, ActionView, GapView, AvailableGapView, ErrorBody)))]
pub struct SoftwareDoc;


/// The tenant the process started with: a request whose identity snapshot holds another one is refused.
#[derive(Debug, Clone)]
pub struct StartTenant(pub String);


pub fn fixed(status: StatusCode, code: &'static str, message: &'static str, retry: bool) -> Response {
    let header = retry.then_some((RETRY_AFTER, HeaderValue::from_static(RETRY_AFTER_SECONDS)));
    let body = ErrorBody {
        error: ErrorDetail {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    };
    (status, AppendHeaders(header), Json(body)).into_response()
}


pub fn failure(error: &ReadError) -> Response {
    match error {
        ReadError::BadAsset => fixed(StatusCode::BAD_REQUEST, "bad_asset", "the asset id is not valid", false),
        ReadError::NoInventory => fixed(StatusCode::NOT_FOUND, "no_inventory", "no inventory for this asset", false),
        ReadError::InventoryGap => fixed(StatusCode::CONFLICT, "inventory_gap", "the inventory cannot be read in full", false),
        ReadError::TenantChanged => fixed(StatusCode::CONFLICT, "tenant_changed", "the module tenant changed since the start", false),
        ReadError::CatalogueInvalid => fixed(
            StatusCode::SERVICE_UNAVAILABLE,
            "catalogue_invalid",
            "the catalogue or the assignment is not valid",
            false,
        ),
        ReadError::Busy => fixed(StatusCode::TOO_MANY_REQUESTS, "busy", "too many plans in flight", true),
        ReadError::Internal => error_response(&ApiError::Internal),
    }
}


/// The asset and the tenant are checked before the read starts; the read itself is the injected function.
pub async fn plan_flow(
    identity: &ApiIdentity,
    start: &StartTenant,
    read: &PlanFn,
    asset: Result<String, PathRejection>,
) -> Result<PlanView, ReadError> {
    let text = asset.map_err(|_rejection| ReadError::BadAsset)?;
    let name = checked_asset(&text)?;
    if identity.tenant == start.0 {
        read(name).await
    } else {
        Err(ReadError::TenantChanged)
    }
}


#[utoipa::path(
    get,
    path = "/software/plan/{asset}",
    params(("asset" = String, Path, description = "Asset id in the inventory grammar")),
    security(("bearer" = [])),
    responses(
        (status = 200, description = "The catalogue plan of the asset, without argument vectors", body = PlanView),
        (status = 400, description = "Invalid asset id", body = ErrorBody),
        (status = 401, description = "No valid session", body = ErrorBody),
        (status = 403, description = "Permission denied", body = ErrorBody),
        (status = 404, description = "No inventory for the asset", body = ErrorBody),
        (status = 409, description = "Inventory gap or tenant changed", body = ErrorBody),
        (status = 429, description = "Too many plans in flight", body = ErrorBody),
        (status = 503, description = "Catalogue or assignment invalid", body = ErrorBody)
    )
)]
pub async fn plan_endpoint(
    Extension(identity): Extension<Arc<ApiIdentity>>,
    Extension(start): Extension<StartTenant>,
    Extension(read): Extension<PlanFn>,
    asset: Result<Path<String>, PathRejection>,
) -> Response {
    plan_flow(&identity, &start, &read, asset.map(|found| found.0))
        .await
        .map_or_else(|error| failure(&error), |view| Json(view).into_response())
}


pub fn software_router(read: PlanFn, tenant: String) -> Router<SharedState> {
    Router::new()
        .route(PLAN_PATH, get(plan_endpoint))
        .layer(Extension(read))
        .layer(Extension(StartTenant(tenant)))
}


pub fn software_access() -> AccessTable {
    [(
        route_key("GET", PLAN_PATH),
        Rule {
            requirement: Requirement::Permission(PERMISSION_SOFTWARE_READ.to_owned()),
            sensitive: false,
        },
    )]
    .into_iter()
    .collect()
}


pub fn software_document() -> OpenApiDocument {
    SoftwareDoc::openapi()
}
