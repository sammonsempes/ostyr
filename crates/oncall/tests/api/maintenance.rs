use crate::fixture::{at, backend_of, fixture, lock, Fixture, ANALYST, OTHER_TENANT, READER, TENANT};
use crate::http::{body_json, call, get, login};
use crate::types::TestResult;
use axum::http::StatusCode;
use core_api::model::{ApiError, ApiIdentity};
use oncall::api::{maintenance_flow, maintenance_list_view, maintenance_view, oncall_access, oncall_document, MAINTENANCE_PATH};
use oncall::api_model::ListQuery;
use oncall::limits::{MAX_LISTED_ASSETS, MAX_WINDOWS};
use oncall::model::{SilenceSnapshot, TenantSilences, Window};
use serde_json::{json, Value};
use std::sync::Arc;


const DAY: i64 = 86_400;


const TWO_DAYS: i64 = DAY * 2;


const THREE_DAYS: i64 = DAY * 3;


const FOUR_DAYS: i64 = DAY * 4;


const TWO: usize = 2;


const VERSION: &str = "feed01";


const THREE: usize = 3;


const OMITTED: usize = 5;


const TOP_TEXT: &str = "256";


const OVER_TEXT: &str = "257";


fn window(name: &str, starts: i64, ends: i64) -> Result<Window, Box<dyn std::error::Error>> {
    Ok(Window {
        name: name.to_owned(),
        assets: vec!["srv-1".to_owned(), "srv-2".to_owned()],
        author: "bob".to_owned(),
        reason: "monthly".to_owned(),
        starts_at: at(starts)?,
        ends_at: at(ends)?,
    })
}


fn publish(fx: &Fixture, tenant: &str, windows: Vec<Window>) {
    *lock(&fx.script.silences) = SilenceSnapshot {
        tenant: Some(tenant.to_owned()),
        silences: Some(TenantSilences {
            version: VERSION.to_owned(),
            silences: Vec::new(),
            windows,
            refused_windows: Vec::new(),
        }),
    };
}


fn names(json: &Value) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(json
        .get("items")
        .and_then(Value::as_array)
        .ok_or("no items")?
        .iter()
        .filter_map(|item| item.get("name").and_then(Value::as_str))
        .map(str::to_owned)
        .collect())
}


#[tokio::test]
async fn the_list_is_the_unfinished_windows_of_the_tenant_ordered_by_end_then_name() -> TestResult {
    let fx = fixture()?;
    publish(
        &fx,
        TENANT,
        vec![
            window("late", 0, THREE_DAYS)?,
            window("over", 0, 1)?,
            window("soon", 0, DAY)?,
            window("also-soon", 0, DAY)?,
            window("later-start", TWO_DAYS, FOUR_DAYS)?,
        ],
    );
    let token = login(&fx.router, ANALYST).await?;
    let response = get(&fx.router, MAINTENANCE_PATH, Some(&token)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    assert_eq!(names(&json)?, ["also-soon", "soon", "late", "later-start"]);
    assert_eq!(json.get("version"), Some(&json!(VERSION)));
    assert_eq!(json.get("skipped"), Some(&json!(0)));
    assert_eq!(
        json.pointer("/items/0"),
        Some(&json!({
            "name": "also-soon", "assets": ["srv-1", "srv-2"], "assets_omitted": 0, "author": "bob", "reason": "monthly",
            "starts_at": "2027-01-15T08:00:00.000000Z", "ends_at": "2027-01-16T08:00:00.000000Z"
        }))
    );
    Ok(())
}


async fn fixed_503(fx: &Fixture, code: &str) -> TestResult {
    let token = login(&fx.router, ANALYST).await?;
    let response = get(&fx.router, MAINTENANCE_PATH, Some(&token)).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_json(response).await?.to_string();
    assert!(text.contains(code));
    assert!(!text.contains("items") && !text.contains("version"));
    Ok(())
}


#[tokio::test]
async fn no_file_no_engine_and_a_foreign_tenant_are_fixed_503s_never_an_empty_list() -> TestResult {
    let unconfigured = fixture()?;
    fixed_503(&unconfigured, "silences_not_configured").await?;
    let missing = fixture()?;
    *lock(&missing.script.silences) = SilenceSnapshot {
        tenant: Some(TENANT.to_owned()),
        silences: None,
    };
    fixed_503(&missing, "silences_unavailable").await?;
    let foreign = fixture()?;
    publish(&foreign, OTHER_TENANT, vec![window("foreign", 0, DAY)?]);
    fixed_503(&foreign, "silences_unavailable").await?;
    let text = body_json(get(&foreign.router, MAINTENANCE_PATH, Some(&login(&foreign.router, ANALYST).await?)).await?)
        .await?
        .to_string();
    assert!(!text.contains("foreign") && !text.contains(OTHER_TENANT));
    Ok(())
}


#[tokio::test]
async fn the_limit_cuts_the_list_and_a_bad_query_is_a_400() -> TestResult {
    let fx = fixture()?;
    publish(
        &fx,
        TENANT,
        vec![window("a", 0, DAY)?, window("b", 0, TWO_DAYS)?, window("c", 0, THREE_DAYS)?],
    );
    let token = login(&fx.router, ANALYST).await?;
    let one = body_json(get(&fx.router, "/oncall/maintenance?limit=1", Some(&token)).await?).await?;
    assert_eq!(names(&one)?, ["a"]);
    for query in [
        "limit=0",
        "limit=257",
        "limit=x",
        "limit=-1",
        "tenant=globex",
        "limit=1&limit=2",
        "limit=1&other=2",
    ] {
        let status = get(&fx.router, &format!("/oncall/maintenance?{query}"), Some(&token)).await?.status();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
    let top = body_json(get(&fx.router, &format!("/oncall/maintenance?limit={TOP_TEXT}"), Some(&token)).await?).await?;
    assert_eq!(names(&top)?.len(), THREE);
    assert_eq!(MAX_WINDOWS.to_string(), TOP_TEXT);
    assert_ne!(OVER_TEXT, TOP_TEXT);
    Ok(())
}


#[tokio::test]
async fn analyst_reads_reader_is_403_no_token_is_401_and_nothing_writes() -> TestResult {
    let fx = fixture()?;
    publish(&fx, TENANT, vec![window("a", 0, DAY)?]);
    assert_eq!(get(&fx.router, MAINTENANCE_PATH, None).await?.status(), StatusCode::UNAUTHORIZED);
    let reader = login(&fx.router, READER).await?;
    assert_eq!(get(&fx.router, MAINTENANCE_PATH, Some(&reader)).await?.status(), StatusCode::FORBIDDEN);
    let analyst = login(&fx.router, ANALYST).await?;
    assert_eq!(get(&fx.router, MAINTENANCE_PATH, Some(&analyst)).await?.status(), StatusCode::OK);
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let status = call(&fx.router, method, MAINTENANCE_PATH, Some(&analyst), axum::body::Body::from("{}"))
            .await?
            .status();
        assert!(
            matches!(status, StatusCode::FORBIDDEN | StatusCode::METHOD_NOT_ALLOWED),
            "{method} {status}"
        );
    }
    Ok(())
}


#[test]
fn assets_are_cut_with_an_omitted_count_and_unshowable_windows_are_skipped_and_counted() -> TestResult {
    let mut many = window("many", 0, DAY)?;
    many.assets = (0..MAX_LISTED_ASSETS + OMITTED).map(|number| format!("a{number}")).collect();
    let view = maintenance_view(&many)?;
    assert_eq!((view.assets.len(), view.assets_omitted), (MAX_LISTED_ASSETS, OMITTED));
    assert_eq!(view.assets.first().map(String::as_str), Some("a0"));
    let mut escaped = window("esc", 0, TWO_DAYS)?;
    escaped.assets = vec!["a\u{1b}".to_owned()];
    let mut wide = window("wide", 0, TWO_DAYS)?;
    wide.reason = "caf\u{e9}".to_owned();
    let mut far = window("far", 0, TWO_DAYS)?;
    far.ends_at = chrono::DateTime::<chrono::Utc>::MAX_UTC;
    let mut named = window("named", 0, TWO_DAYS)?;
    named.name = "a  b".to_owned();
    let mut authored = window("authored", 0, TWO_DAYS)?;
    authored.author = "a  b".to_owned();
    assert!(maintenance_view(&escaped).is_err() && maintenance_view(&wide).is_err() && maintenance_view(&far).is_err());
    assert!(maintenance_view(&named).is_err() && maintenance_view(&authored).is_err());
    let found = TenantSilences {
        version: VERSION.to_owned(),
        silences: Vec::new(),
        windows: vec![window("first", 0, DAY)?, wide, escaped, window("fine", 0, THREE_DAYS)?],
        refused_windows: Vec::new(),
    };
    let one = maintenance_list_view(Some(&found), at(0)?, 1);
    assert_eq!((one.items.len(), one.skipped), (1, 0));
    let wide_view = maintenance_list_view(Some(&found), at(0)?, THREE + 1);
    assert_eq!((wide_view.items.len(), wide_view.skipped), (TWO, TWO));
    let none = maintenance_list_view(None, at(0)?, 1);
    assert_eq!((none.items.len(), none.skipped, none.version), (0, 0, None));
    Ok(())
}


#[tokio::test]
async fn the_flow_reads_the_tenant_of_the_identity_only() -> TestResult {
    let fx = fixture()?;
    publish(&fx, TENANT, vec![window("mine", 0, DAY)?]);
    let backend = backend_of(&Arc::clone(&fx.script));
    let identity = ApiIdentity {
        module: "oncall".to_owned(),
        tenant: TENANT.to_owned(),
        generation: 0,
    };
    let response = maintenance_flow(&identity, &backend, Ok(ListQuery { limit: None })).map_err(|_refused| "refused")?;
    let bytes = axum::body::to_bytes(response.into_body(), crate::http::BODY_READ_LIMIT).await?;
    assert_eq!(names(&serde_json::from_slice(&bytes)?)?, ["mine"]);
    let bad = ApiIdentity {
        module: "oncall".to_owned(),
        tenant: "-bad".to_owned(),
        generation: 0,
    };
    assert!(matches!(
        maintenance_flow(&bad, &backend, Ok(ListQuery { limit: None })),
        Err(ApiError::Internal)
    ));
    assert!(matches!(
        maintenance_flow(&identity, &backend, Err(ApiError::BadRequest)),
        Err(ApiError::BadRequest)
    ));
    Ok(())
}


#[test]
fn the_access_table_and_the_document_carry_the_new_route() -> TestResult {
    let table = oncall_access();
    let key = core_api::routes::route_key("GET", MAINTENANCE_PATH);
    let rule = table.get(&key).ok_or("no rule")?;
    assert_eq!(
        rule.requirement,
        core_api::model::Requirement::Permission(core_auth::rbac::PERMISSION_ONCALL_READ.to_owned())
    );
    assert!(!rule.sensitive);
    let document = serde_json::to_string(&oncall_document())?;
    assert!(document.contains("/oncall/maintenance") && document.contains("MaintenanceListView") && document.contains("assets_omitted"));
    Ok(())
}
