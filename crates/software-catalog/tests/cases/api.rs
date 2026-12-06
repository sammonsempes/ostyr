use crate::common::types::Case;
use crate::common::TestResult;
use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::routing::get;
use axum::{Extension, Router};
use core_api::model::{ApiIdentity, Requirement};
use core_api::routes::route_key;
use core_auth::rbac::{
    builtin_catalog, is_allowed, PERMISSION_SOFTWARE_READ, ROLE_ADMINISTRATOR, ROLE_ANALYST, ROLE_AUDITOR, ROLE_READER, ROLE_RESPONDER,
};
use serde_json::Value;
use software_catalog::api::{failure, plan_endpoint, software_access, software_document, StartTenant, PLAN_PATH};
use software_catalog::api_model::PlanView;
use software_catalog::read_error::ReadError;
use software_catalog::types::PlanFn;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use tower::ServiceExt;


const BODY_LIMIT: usize = 65_536;


const TENANT: &str = "acme";


const LONG_ASSET: usize = 600;


const OUTCOME_COUNT: usize = 5;


fn view_of(asset: &str) -> PlanView {
    PlanView {
        asset: asset.to_owned(),
        actions: Vec::new(),
        refused_uninstalls: Vec::new(),
        inventory_gaps: Vec::new(),
        available_gaps: Vec::new(),
        not_in_catalogue: 0,
    }
}


fn reading(calls: &Arc<Mutex<Vec<String>>>, outcome: fn(&str) -> Result<PlanView, ReadError>) -> PlanFn {
    let seen = Arc::clone(calls);
    Arc::new(move |asset| {
        if let Ok(mut held) = seen.lock() {
            held.push(asset.clone());
        }
        Box::pin(async move { outcome(&asset) })
    })
}


fn router(read: PlanFn, tenant: &str) -> Router {
    Router::new()
        .route(PLAN_PATH, get(plan_endpoint))
        .layer(Extension(read))
        .layer(Extension(StartTenant(TENANT.to_owned())))
        .layer(Extension(Arc::new(ApiIdentity {
            module: "software".to_owned(),
            tenant: tenant.to_owned(),
            generation: 0,
        })))
}


async fn answer(app: Router, path: &str) -> Result<(StatusCode, Value, Option<String>), Box<dyn std::error::Error>> {
    let response = app.oneshot(Request::builder().uri(path).body(Body::empty())?).await?;
    let status = response.status();
    let retry = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), BODY_LIMIT).await?;
    Ok((status, serde_json::from_slice(&bytes)?, retry))
}


fn code_of(body: &Value) -> Option<&str> {
    body.get("error").and_then(|error| error.get("code")).and_then(Value::as_str)
}


#[tokio::test]
async fn a_valid_asset_reaches_the_read_once_and_its_plan_is_returned() -> TestResult {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let (status, body, _) = answer(router(reading(&calls, |asset| Ok(view_of(asset))), TENANT), "/software/plan/web01").await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.get("asset").and_then(Value::as_str), Some("web01"));
    assert_eq!(body.get("not_in_catalogue").and_then(Value::as_u64), Some(0));
    assert_eq!(calls.lock().map_err(|_poisoned| "poisoned")?.as_slice(), ["web01"]);
    Ok(())
}


#[tokio::test]
async fn a_bad_asset_is_400_before_the_read() -> TestResult {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let long = format!("/software/plan/{}", "a".repeat(LONG_ASSET));
    let paths = [
        "/software/plan/..",
        "/software/plan/.hidden",
        "/software/plan/a%2Fb",
        "/software/plan/..%2Fx",
        "/software/plan/a%5Cb",
        "/software/plan/a%00b",
        "/software/plan/%E3%85%A4",
        "/software/plan/%FF",
        "/software/plan/-x",
        "/software/plan/a%20b",
        long.as_str(),
    ];
    for path in paths {
        let (status, body, _) = answer(router(reading(&calls, |asset| Ok(view_of(asset))), TENANT), path).await?;
        assert_eq!((status, code_of(&body)), (StatusCode::BAD_REQUEST, Some("bad_asset")), "{path}");
    }
    assert!(calls.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn another_tenant_in_the_identity_is_409_before_the_read() -> TestResult {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let (status, body, _) = answer(router(reading(&calls, |asset| Ok(view_of(asset))), "other"), "/software/plan/web01").await?;
    assert_eq!((status, code_of(&body)), (StatusCode::CONFLICT, Some("tenant_changed")));
    assert!(calls.lock().map_err(|_poisoned| "poisoned")?.is_empty());
    Ok(())
}


#[tokio::test]
async fn each_read_error_has_its_fixed_status_and_code() -> TestResult {
    let cases: [Case; OUTCOME_COUNT] = [
        (|_| Err(ReadError::NoInventory), StatusCode::NOT_FOUND, "no_inventory"),
        (|_| Err(ReadError::InventoryGap), StatusCode::CONFLICT, "inventory_gap"),
        (|_| Err(ReadError::CatalogueInvalid), StatusCode::SERVICE_UNAVAILABLE, "catalogue_invalid"),
        (|_| Err(ReadError::Busy), StatusCode::TOO_MANY_REQUESTS, "busy"),
        (|_| Err(ReadError::Internal), StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    ];
    for (outcome, expected, code) in cases {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let (status, body, retry) = answer(router(reading(&calls, outcome), TENANT), "/software/plan/web01").await?;
        assert_eq!(status, expected, "{code}");
        assert_eq!(retry.is_some(), expected == StatusCode::TOO_MANY_REQUESTS, "{code}");
        assert!(code_of(&body).is_some(), "{code}");
        assert_eq!(code_of(&body) == Some(code), code != "internal", "{code}");
    }
    assert_eq!(failure(&ReadError::BadAsset).status(), StatusCode::BAD_REQUEST);
    assert_eq!(failure(&ReadError::TenantChanged).status(), StatusCode::CONFLICT);
    Ok(())
}


#[test]
fn the_route_needs_software_read_which_analyst_and_administrator_hold_only() -> TestResult {
    let access = software_access();
    let rule = access.get(&route_key("GET", PLAN_PATH)).ok_or("no rule")?;
    assert_eq!(access.len(), 1);
    assert_eq!(rule.requirement, Requirement::Permission(PERMISSION_SOFTWARE_READ.to_owned()));
    let catalog = builtin_catalog();
    let holders: Vec<&str> = [ROLE_READER, ROLE_ANALYST, ROLE_RESPONDER, ROLE_ADMINISTRATOR, ROLE_AUDITOR]
        .into_iter()
        .filter(|role| is_allowed(&catalog, &BTreeSet::from([(*role).to_owned()]), PERMISSION_SOFTWARE_READ))
        .collect();
    assert_eq!(holders, [ROLE_ANALYST, ROLE_ADMINISTRATOR]);
    assert!(software_document().paths.paths.contains_key(PLAN_PATH));
    Ok(())
}
