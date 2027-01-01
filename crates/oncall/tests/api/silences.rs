use crate::capture::{Capture, ANCHOR};
use crate::fixture::{at, fixture, lock, Fixture, ANALYST, OTHER_TENANT, READER, TENANT};
use crate::http::{body_json, get, login};
use crate::types::TestResult;
use axum::http::StatusCode;
use core_api::model::{ApiError, ApiIdentity};
use oncall::api::{parse_silence_limit, silence_list_view, silence_view, silences_flow, SILENCES_PATH};
use oncall::api_model::{ListQuery, OncallBackend};
use oncall::model::{MatchKind, Matcher, Silence, SilenceSnapshot, TenantSilences};
use serde_json::{json, Value};
use std::sync::{Arc, LazyLock};
use tracing::Dispatch;


const DAY: i64 = 86_400;


const VERSION: &str = "abc123";


const THREE: usize = 3;


const TWO_DAYS: i64 = 2;


const THREE_DAYS: i64 = 3;


const SKIPPED_ROWS: usize = 2;


const DEFAULT_LIMIT: usize = 50;


const TOP_LIMIT: usize = 1024;


const TOP_TEXT: &str = "1024";


const ESC_NAME: &str = "bad\u{1b}name";


fn silence(name: &str, starts: i64, expires: i64) -> Result<Silence, Box<dyn std::error::Error>> {
    Ok(Silence {
        name: name.to_owned(),
        matchers: vec![Matcher {
            label: "host".to_owned(),
            kind: MatchKind::Equal,
            value: "web01".to_owned(),
        }],
        author: "alice".to_owned(),
        reason: "planned work".to_owned(),
        starts_at: at(starts)?,
        expires_at: at(expires)?,
    })
}


fn publish(fx: &Fixture, tenant: &str, silences: Vec<Silence>) {
    *lock(&fx.script.silences) = SilenceSnapshot {
        tenant: Some(tenant.to_owned()),
        silences: Some(TenantSilences {
            version: VERSION.to_owned(),
            silences,
            windows: Vec::new(),
            refused_windows: Vec::new(),
        }),
    };
}


fn publish_without_file(fx: &Fixture, tenant: &str) {
    *lock(&fx.script.silences) = SilenceSnapshot {
        tenant: Some(tenant.to_owned()),
        silences: None,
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
async fn the_list_is_the_live_silences_of_the_tenant_ordered_by_expiry() -> TestResult {
    let fx = fixture()?;
    publish(
        &fx,
        TENANT,
        vec![
            silence("late", 0, DAY * THREE_DAYS)?,
            silence("expired", 0, 1)?,
            silence("soon", 0, DAY)?,
            silence("also-soon", 0, DAY)?,
        ],
    );
    let token = login(&fx.router, ANALYST).await?;
    let response = get(&fx.router, SILENCES_PATH, Some(&token)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    assert_eq!(names(&json)?, ["also-soon", "soon", "late"]);
    assert_eq!(json.get("version"), Some(&json!(VERSION)));
    assert_eq!(json.get("skipped"), Some(&json!(0)));
    let first = json
        .get("items")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .ok_or("none")?;
    assert_eq!(
        first,
        &json!({"name": "also-soon", "author": "alice", "reason": "planned work", "starts_at": "2027-01-15T08:00:00.000000Z", "expires_at": "2027-01-16T08:00:00.000000Z"})
    );
    assert!(!json.to_string().contains("web01"));
    Ok(())
}


async fn fixed_503(fx: &Fixture, code: &str) -> TestResult {
    let token = login(&fx.router, ANALYST).await?;
    let response = get(&fx.router, SILENCES_PATH, Some(&token)).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_json(response).await?.to_string();
    assert!(text.contains(code));
    assert!(!text.contains("items") && !text.contains("version"));
    Ok(())
}


#[tokio::test]
async fn a_tenant_without_a_file_answers_the_fixed_503_never_an_empty_list() -> TestResult {
    let fx = fixture()?;
    publish_without_file(&fx, TENANT);
    fixed_503(&fx, "silences_unavailable").await
}


#[tokio::test]
async fn a_backend_without_a_silence_engine_answers_silences_not_configured() -> TestResult {
    let fx = fixture()?;
    fixed_503(&fx, "silences_not_configured").await
}


#[tokio::test]
async fn a_snapshot_of_another_tenant_with_a_file_is_the_same_503() -> TestResult {
    let fx = fixture()?;
    publish(&fx, OTHER_TENANT, vec![silence("foreign", 0, DAY)?]);
    fixed_503(&fx, "silences_unavailable").await
}


#[test]
fn skipped_counts_only_the_rows_examined_before_the_limit() -> TestResult {
    let mut bad = silence("bad", 0, DAY * THREE_DAYS)?;
    bad.author = "a  b".to_owned();
    let found = TenantSilences {
        version: VERSION.to_owned(),
        silences: vec![silence("first", 0, DAY)?, bad],
        windows: Vec::new(),
        refused_windows: Vec::new(),
    };
    let view = silence_list_view(Some(&found), at(0)?, 1);
    assert_eq!((view.items.len(), view.skipped), (1, 0));
    let wide = silence_list_view(Some(&found), at(0)?, THREE);
    assert_eq!((wide.items.len(), wide.skipped), (1, 1));
    Ok(())
}


#[tokio::test]
async fn an_instance_that_loaded_another_tenant_answers_a_fixed_503_never_an_empty_list() -> TestResult {
    let fx = fixture()?;
    publish_without_file(&fx, OTHER_TENANT);
    let token = login(&fx.router, ANALYST).await?;
    let capture = Capture(Arc::default());
    LazyLock::force(&ANCHOR);
    let sink = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish());
    let response = {
        let _guard = tracing::dispatcher::set_default(&dispatch);
        get(&fx.router, SILENCES_PATH, Some(&token)).await?
    };
    assert!(String::from_utf8(capture.0.lock().map_err(|error| error.to_string())?.clone())?.contains("unavailable for this tenant"));
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let text = body_json(response).await?.to_string();
    assert!(text.contains("silences_unavailable"));
    assert!(!text.contains(OTHER_TENANT) && !text.contains("foreign") && !text.contains(TENANT));
    Ok(())
}


#[tokio::test]
async fn the_limit_cuts_the_list_and_a_bad_query_is_a_400() -> TestResult {
    let fx = fixture()?;
    publish(
        &fx,
        TENANT,
        vec![
            silence("a", 0, DAY)?,
            silence("b", 0, DAY * TWO_DAYS)?,
            silence("c", 0, DAY * THREE_DAYS)?,
        ],
    );
    let token = login(&fx.router, ANALYST).await?;
    let one = body_json(get(&fx.router, "/oncall/silences?limit=1", Some(&token)).await?).await?;
    assert_eq!(names(&one)?, ["a"]);
    for query in [
        "limit=0",
        "limit=1025",
        "limit=x",
        "limit=-1",
        "tenant=globex",
        "limit=1&limit=2",
        "limit=1&other=2",
    ] {
        let status = get(&fx.router, &format!("/oncall/silences?{query}"), Some(&token)).await?.status();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
    let top = body_json(get(&fx.router, "/oncall/silences?limit=1024", Some(&token)).await?).await?;
    assert_eq!(names(&top)?.len(), THREE);
    Ok(())
}


#[tokio::test]
async fn no_token_is_401_and_a_role_without_oncall_read_is_403() -> TestResult {
    let fx = fixture()?;
    publish(&fx, TENANT, vec![silence("a", 0, DAY)?]);
    assert_eq!(get(&fx.router, SILENCES_PATH, None).await?.status(), StatusCode::UNAUTHORIZED);
    let reader = login(&fx.router, READER).await?;
    assert_eq!(get(&fx.router, SILENCES_PATH, Some(&reader)).await?.status(), StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn no_write_route_exists_for_silences() -> TestResult {
    let fx = fixture()?;
    let token = login(&fx.router, ANALYST).await?;
    for method in ["POST", "PUT", "DELETE", "PATCH"] {
        let status = crate::http::call(&fx.router, method, SILENCES_PATH, Some(&token), axum::body::Body::from("{}"))
            .await?
            .status();
        assert!(
            matches!(status, StatusCode::FORBIDDEN | StatusCode::METHOD_NOT_ALLOWED),
            "{method} {status}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn a_silence_that_cannot_be_shown_is_skipped_and_counted() -> TestResult {
    let fx = fixture()?;
    let mut wide = silence("wide", 0, DAY)?;
    wide.reason = "caf\u{e9}".to_owned();
    publish(&fx, TENANT, vec![silence(ESC_NAME, 0, DAY)?, wide, silence("fine", 0, DAY)?]);
    let token = login(&fx.router, ANALYST).await?;
    let capture = Capture(Arc::default());
    LazyLock::force(&ANCHOR);
    let sink = capture.clone();
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_ansi(false).with_writer(move || sink.clone()).finish());
    let response = {
        let _guard = tracing::dispatcher::set_default(&dispatch);
        get(&fx.router, SILENCES_PATH, Some(&token)).await?
    };
    let log = String::from_utf8(capture.0.lock().map_err(|error| error.to_string())?.clone())?;
    assert!(log.contains("refused and skipped") && !log.contains('\u{1b}') && !log.contains("caf"));
    let json = body_json(response).await?;
    assert_eq!(names(&json)?, ["fine"]);
    assert_eq!(json.get("skipped"), Some(&json!(SKIPPED_ROWS)));
    assert!(!json.to_string().contains('\u{1b}'));
    Ok(())
}


#[test]
fn the_view_refuses_text_and_years_the_list_cannot_write() -> TestResult {
    let mut author = silence("n", 0, DAY)?;
    author.author = "a  b".to_owned();
    assert!(silence_view(&author).is_err());
    let mut far = silence("n", 0, DAY)?;
    far.expires_at = chrono::DateTime::<chrono::Utc>::MAX_UTC;
    assert!(silence_view(&far).is_err());
    let view = silence_list_view(None, at(0)?, 1);
    assert_eq!((view.items.len(), view.skipped, view.version), (0, 0, None));
    Ok(())
}


#[test]
fn the_limit_parser_takes_digits_in_range_only() -> TestResult {
    assert_eq!(parse_silence_limit(None).ok(), Some(DEFAULT_LIMIT));
    assert_eq!(parse_silence_limit(Some(TOP_TEXT)).ok(), Some(TOP_LIMIT));
    for bad in ["0", "1025", "", "1x", "+1", "99999999999999999999999"] {
        assert!(matches!(parse_silence_limit(Some(bad)), Err(ApiError::BadRequest)), "{bad}");
    }
    Ok(())
}


#[tokio::test]
async fn the_flow_reads_the_tenant_of_the_identity_only() -> TestResult {
    let fx = fixture()?;
    publish(&fx, TENANT, vec![silence("mine", 0, DAY)?]);
    let script = Arc::clone(&fx.script);
    let backend: OncallBackend = crate::fixture::backend_of(&script);
    let identity = ApiIdentity {
        module: "oncall".to_owned(),
        tenant: TENANT.to_owned(),
        generation: 0,
    };
    let response = silences_flow(&identity, &backend, Ok(ListQuery { limit: None })).map_err(|_refused| "refused")?;
    let bytes = axum::body::to_bytes(response.into_body(), crate::http::BODY_READ_LIMIT).await?;
    let json: Value = serde_json::from_slice(&bytes)?;
    assert_eq!(names(&json)?, ["mine"]);
    let bad = ApiIdentity {
        module: "oncall".to_owned(),
        tenant: "-bad".to_owned(),
        generation: 0,
    };
    assert!(matches!(
        silences_flow(&bad, &backend, Ok(ListQuery { limit: None })),
        Err(ApiError::Internal)
    ));
    assert!(matches!(
        silences_flow(&identity, &backend, Err(ApiError::BadRequest)),
        Err(ApiError::BadRequest)
    ));
    Ok(())
}
