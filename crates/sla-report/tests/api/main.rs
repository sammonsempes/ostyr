mod cells;
mod fixture;
mod held;
#[path = "../../../alerts/tests/api/http.rs"]
mod http;
mod memory;
mod types;


use axum::body::to_bytes;
use axum::http::StatusCode;
use core_api::model::{ApiError, ApiIdentity};
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use fixture::{body_of, fixture, fixture_over, report, seed_row, stamp, Fixture, OTHER_TENANT, READER, RESPONDER, TENANT};
use http::{get, login, BODY_READ_LIMIT};
use memory::{failing_rows, fixed_rows, lock, memory_rows, Db, STORED_BASE};
use serde_json::{json, Value};
use sla_report::api::{
    csv_body, decode_body, parse_cursor, parse_limit, read_category, scope_of, sla_access, sla_document, store_failure, write_csv, DEFAULT_LIMIT,
    LIST_PATH, MAX_CONCURRENT_READS, MAX_CSV_BYTES,
};
use sla_report::api_model::RouteError;
use sla_report::error::StoreError;
use sla_report::model::Report;
use sla_report::read::{decode_meta, get_body, list_reports, report_id_ok, stamp_ok, GET_SQL, LIST_SQL};
use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex};
use tracing::Dispatch;
use types::{Calls, TestError, TestResult};


const TOTAL_ROWS: usize = 3;


const ROUTES: usize = 3;


const REFUSED: u64 = 3;


const SECOND_DAY: u32 = 8;


const THIRD_DAY: u32 = 15;


const OTHER_DAY: u32 = 22;


const BROKEN_DAY: u32 = 3;


const BEFORE: i64 = 5;


const ASKED_TWO: usize = 2;


const LIMIT_MAX: usize = 200;


const MIB: usize = 1_048_576;


const CSV_MIB: usize = 4;


const ID_MAX: usize = 64;


const ID_MAX_BYTES: usize = 81;


const NUMERIC_CELLS: [usize; 5] = [0, 3, 4, 5, 6];


const MARKER: &str = "SECRET-MARKER-7731";


const DIGITS_20: &str = "10000000000000000000";


const BAD_CURSORS: [&str; 10] = ["0", "01", "-1", "+1", "", "1e3", "abc", DIGITS_20, "9223372036854775808", "%2D1"];


const BAD_LIMITS: [&str; 9] = ["0", "201", "-1", "1e3", "", "+5", "5.0", "%205", "abc"];


const BAD_IDS: [&str; 8] = [
    "..",
    "weekly",
    "weekly_2026",
    "_20261001T000000Z",
    "weekly-20261001T000000Z",
    "weekly_20261001T000000z",
    "we%2Fekly_20261001T000000Z",
    "%FF",
];


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct Captured(Arc<Mutex<Vec<u8>>>);


impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        lock(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


struct Failing;


impl Write for Failing {
    fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other(MARKER))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other(MARKER))
    }
}


fn capture() -> (Dispatch, Arc<Mutex<Vec<u8>>>) {
    LazyLock::force(&ANCHOR);
    let sink: Arc<Mutex<Vec<u8>>> = Arc::default();
    let writer = Arc::clone(&sink);
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Captured(Arc::clone(&writer)))
            .finish(),
    );
    (dispatch, sink)
}


fn identity(tenant: &str) -> ApiIdentity {
    ApiIdentity {
        module: "sla".to_owned(),
        tenant: tenant.to_owned(),
        generation: 0,
    }
}


fn seeded() -> Result<Fixture, TestError> {
    let fx = fixture()?;
    seed_row(&fx.db, TENANT, "weekly", 1, body_of(&report(TENANT, &["web"]))?);
    seed_row(
        &fx.db,
        TENANT,
        "weekly",
        SECOND_DAY,
        body_of(&report(TENANT, &["web", "=HYPERLINK(\"http://evil\")"]))?,
    );
    seed_row(&fx.db, TENANT, "monthly", THIRD_DAY, body_of(&report(TENANT, &["db"]))?);
    seed_row(
        &fx.db,
        OTHER_TENANT,
        "weekly",
        OTHER_DAY,
        body_of(&report(OTHER_TENANT, &["globex-web"]))?,
    );
    Ok(fx)
}


async fn read(fx: &Fixture, path: &str, token: Option<&str>) -> Result<(StatusCode, axum::http::HeaderMap, Vec<u8>), TestError> {
    let response = get(&fx.router, path, token).await?;
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), BODY_READ_LIMIT).await?;
    Ok((status, headers, bytes.to_vec()))
}


async fn read_json(fx: &Fixture, path: &str, token: Option<&str>) -> Result<(StatusCode, Value), TestError> {
    let (status, _headers, bytes) = read(fx, path, token).await?;
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null)))
}


fn calls_of(fx: &Fixture) -> Vec<String> {
    lock(&fx.calls).clone()
}


fn error_code(answer: &Value) -> Option<&str> {
    answer.pointer("/error/code").and_then(Value::as_str)
}


fn ids(answer: &Value) -> Result<Vec<String>, TestError> {
    answer
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("report_id").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .ok_or_else(|| "no items".into())
}


#[tokio::test]
async fn the_routes_need_a_session_and_the_metrics_permission() -> TestResult {
    let fx = seeded()?;
    let (anonymous, _headers, _body) = read(&fx, LIST_PATH, None).await?;
    assert_eq!(anonymous, StatusCode::UNAUTHORIZED);
    let responder = login(&fx.router, RESPONDER).await?;
    for path in [
        LIST_PATH,
        "/sla/reports/weekly_20261001T000000Z",
        "/sla/reports/weekly_20261001T000000Z/csv",
    ] {
        let (status, _responder_headers, _responder_body) = read(&fx, path, Some(&responder)).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    assert!(calls_of(&fx).is_empty());
    assert_eq!(sla_access().len(), ROUTES);
    assert!(!sla_document().paths.paths.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_list_is_the_callers_tenant_newest_first_without_the_body() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, READER).await?;
    let (status, answer) = read_json(&fx, LIST_PATH, Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        ids(&answer)?,
        vec!["monthly_20261015T000000Z", "weekly_20261008T000000Z", "weekly_20261001T000000Z"]
    );
    assert_eq!(answer.get("next_cursor"), Some(&Value::Null));
    let first = answer.pointer("/items/2").ok_or("no item")?;
    assert_eq!(first.get("definition_id"), Some(&json!("weekly")));
    assert_eq!(first.get("period_start"), Some(&json!(fixture::PERIOD_START)));
    assert_eq!(first.get("period_end"), Some(&json!(fixture::PERIOD_END)));
    assert_eq!(first.get("stored_at"), Some(&json!(STORED_BASE + 1)));
    assert!(first.get("bytes").and_then(Value::as_u64).is_some_and(|bytes| bytes > 0));
    assert!(first.get("body").is_none());
    let keys: Vec<&str> = first.as_object().ok_or("not an object")?.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        vec!["bytes", "definition_id", "period_end", "period_start", "report_id", "stored_at"]
    );
    assert!(!answer.to_string().contains("globex"));
    assert!(!answer.to_string().contains("HYPERLINK"));
    assert_eq!(calls_of(&fx), vec![format!("list {TENANT} {}|{}", i64::MAX, DEFAULT_LIMIT + 1)]);
    Ok(())
}


#[tokio::test]
async fn the_cursor_walks_the_pages_and_the_last_page_has_none() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, READER).await?;
    let (_status, page) = read_json(&fx, "/sla/reports?limit=2", Some(&token)).await?;
    assert_eq!(ids(&page)?, vec!["monthly_20261015T000000Z", "weekly_20261008T000000Z"]);
    assert_eq!(page.get("next_cursor"), Some(&json!("2")));
    let (_second_status, rest) = read_json(&fx, "/sla/reports?limit=2&cursor=2", Some(&token)).await?;
    assert_eq!(ids(&rest)?, vec!["weekly_20261001T000000Z"]);
    assert_eq!(rest.get("next_cursor"), Some(&Value::Null));
    let (_third_status, exact) = read_json(&fx, "/sla/reports?limit=3", Some(&token)).await?;
    assert_eq!(exact.get("next_cursor"), Some(&Value::Null));
    let (status, forged) = read_json(&fx, &format!("/sla/reports?cursor={}", i64::MAX), Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ids(&forged)?.len(), TOTAL_ROWS);
    Ok(())
}


#[tokio::test]
async fn a_cursor_from_another_tenants_row_gives_the_callers_rows_only() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, READER).await?;
    let (_status, answer) = read_json(&fx, "/sla/reports?cursor=5", Some(&token)).await?;
    assert_eq!(ids(&answer)?.len(), TOTAL_ROWS);
    assert!(!answer.to_string().contains("globex"));
    Ok(())
}


#[tokio::test]
async fn a_bad_cursor_limit_or_query_key_is_a_400_before_any_store_call() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, READER).await?;
    for cursor in BAD_CURSORS {
        let (status, answer) = read_json(&fx, &format!("/sla/reports?cursor={cursor}"), Some(&token)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{cursor}");
        assert_eq!(error_code(&answer), Some("bad_request"));
    }
    for limit in BAD_LIMITS {
        let (status, _answer) = read_json(&fx, &format!("/sla/reports?limit={limit}"), Some(&token)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{limit}");
    }
    for query in ["tenant=globex", "limit=1&limit=2", "limit=1&tenant=globex", "cursor=1&cursor=2"] {
        let (status, _answer) = read_json(&fx, &format!("/sla/reports?{query}"), Some(&token)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
    for path in [
        "/sla/reports/weekly_20261001T000000Z?tenant=globex",
        "/sla/reports/weekly_20261001T000000Z/csv?x=1",
    ] {
        let (status, _answer) = read_json(&fx, path, Some(&token)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
    assert!(calls_of(&fx).is_empty());
    Ok(())
}


#[tokio::test]
async fn the_json_is_the_stored_body_byte_for_byte_with_fixed_headers() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, READER).await?;
    let (status, headers, bytes) = read(&fx, "/sla/reports/weekly_20261001T000000Z", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(String::from_utf8(bytes)?, body_of(&report(TENANT, &["web"]))?);
    assert_eq!(
        headers.get("content-type").and_then(|value| value.to_str().ok()),
        Some("application/json")
    );
    assert_eq!(
        headers.get("x-content-type-options").and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(calls_of(&fx), vec!["get acme weekly_20261001T000000Z".to_owned()]);
    Ok(())
}


#[tokio::test]
async fn another_tenants_id_an_unknown_id_and_a_malformed_id_are_the_same_404() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, READER).await?;
    let (other_status, _other_headers, other) = read(&fx, "/sla/reports/weekly_20261022T000000Z", Some(&token)).await?;
    let (unknown_status, _unknown_headers, unknown) = read(&fx, "/sla/reports/weekly_20261023T000000Z", Some(&token)).await?;
    assert_eq!(other_status, StatusCode::NOT_FOUND);
    assert_eq!(unknown_status, StatusCode::NOT_FOUND);
    assert_eq!(other, unknown);
    assert!(!String::from_utf8(other)?.contains("globex"));
    let queried = calls_of(&fx).len();
    for id in BAD_IDS {
        let (status, _headers, body) = read(&fx, &format!("/sla/reports/{id}"), Some(&token)).await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "{id}");
        let (csv_status, _csv_headers, csv) = read(&fx, &format!("/sla/reports/{id}/csv"), Some(&token)).await?;
        assert_eq!(csv_status, StatusCode::NOT_FOUND, "{id}");
        assert_eq!(body, csv);
    }
    let long = format!("{}_{}", "a".repeat(ID_MAX + 1), stamp(1));
    let (status, _long_headers, _long_body) = read(&fx, &format!("/sla/reports/{long}"), Some(&token)).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(calls_of(&fx).len(), queried);
    Ok(())
}


#[tokio::test]
async fn the_csv_neutralises_a_formula_and_has_a_fixed_file_name() -> TestResult {
    let fx = seeded()?;
    let token = login(&fx.router, READER).await?;
    let (status, headers, bytes) = read(&fx, "/sla/reports/weekly_20261008T000000Z/csv", Some(&token)).await?;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(bytes)?;
    assert!(text.starts_with("service,objective_percent"), "{text}");
    assert!(text.contains("'=HYPERLINK"), "{text}");
    assert!(!text.contains("\n=HYPERLINK") && !text.contains(",=HYPERLINK"));
    assert_eq!(
        headers.get("content-type").and_then(|value| value.to_str().ok()),
        Some("text/csv; charset=utf-8")
    );
    assert_eq!(
        headers.get("content-disposition").and_then(|value| value.to_str().ok()),
        Some("attachment; filename=\"sla-report.csv\"")
    );
    assert_eq!(
        headers.get("x-content-type-options").and_then(|value| value.to_str().ok()),
        Some("nosniff")
    );
    let (other, _headers, _body) = read(&fx, "/sla/reports/weekly_20261022T000000Z/csv", Some(&token)).await?;
    assert_eq!(other, StatusCode::NOT_FOUND);
    Ok(())
}


#[test]
fn a_stored_body_that_is_not_a_report_is_a_fixed_500_without_its_text() -> TestResult {
    let (dispatch, sink) = capture();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        runtime.block_on(async {
            let fx = seeded()?;
            seed_row(
                &fx.db,
                TENANT,
                "broken",
                BROKEN_DAY,
                format!("{{\"tenant\": \"{MARKER}\", \"lines\": 7}}"),
            );
            let token = login(&fx.router, READER).await?;
            for path in ["/sla/reports/broken_20261003T000000Z", "/sla/reports/broken_20261003T000000Z/csv"] {
                let (status, _headers, body) = read(&fx, path, Some(&token)).await?;
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{path}");
                assert!(!String::from_utf8(body)?.contains(MARKER));
            }
            Ok(())
        })
    })?;
    let logged = String::from_utf8(lock(&sink).clone())?;
    assert!(logged.contains("category"), "{logged}");
    assert!(!logged.contains(MARKER), "{logged}");
    Ok(())
}


#[tokio::test]
async fn a_full_pool_is_a_counted_429_and_a_free_one_is_released() -> TestResult {
    let db: Arc<Db> = Arc::default();
    let calls: Calls = Arc::default();
    let rows = memory_rows(&db, &calls);
    let fx = fixture_over(Arc::clone(&db), calls, rows, 0)?;
    seed_row(&fx.db, TENANT, "weekly", 1, body_of(&report(TENANT, &["web"]))?);
    let token = login(&fx.router, READER).await?;
    for path in [
        LIST_PATH,
        "/sla/reports/weekly_20261001T000000Z",
        "/sla/reports/weekly_20261001T000000Z/csv",
    ] {
        let (status, answer) = read_json(&fx, path, Some(&token)).await?;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{path}");
        assert_eq!(error_code(&answer), Some("too_many_requests"));
    }
    assert_eq!(fx.state.refused.load(Ordering::SeqCst), REFUSED);
    assert!(calls_of(&fx).is_empty());
    let (status, _headers, _body) = read(&fx, "/sla/reports/nope", Some(&token)).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let free = seeded()?;
    let other = login(&free.router, READER).await?;
    let (first, _answer) = read_json(&free, LIST_PATH, Some(&other)).await?;
    let (second, _second_answer) = read_json(&free, LIST_PATH, Some(&other)).await?;
    assert_eq!((first, second), (StatusCode::OK, StatusCode::OK));
    assert_eq!(free.state.permits.available_permits(), MAX_CONCURRENT_READS);
    assert_eq!(free.state.refused.load(Ordering::SeqCst), 0);
    Ok(())
}


fn missing_table() -> PgError {
    PgError::Server {
        code: "42P01".to_owned(),
        class: "syntax",
    }
}


fn other_server_error() -> PgError {
    PgError::Server {
        code: "XX000".to_owned(),
        class: "internal",
    }
}


fn marker_error() -> PgError {
    PgError::Io {
        file: MARKER.to_owned(),
        source: std::io::Error::other(MARKER),
    }
}


#[test]
fn a_missing_table_is_a_503_store_and_other_failures_are_a_fixed_500() -> TestResult {
    let (dispatch, sink) = capture();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    tracing::dispatcher::with_default(&dispatch, || -> TestResult {
        runtime.block_on(async {
            for (failure, status, code) in [
                (missing_table as fn() -> PgError, StatusCode::SERVICE_UNAVAILABLE, "store"),
                (other_server_error, StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
                (marker_error, StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
            ] {
                let fx = fixture_over(Arc::default(), Arc::default(), failing_rows(failure), MAX_CONCURRENT_READS)?;
                let own = login(&fx.router, READER).await?;
                for path in [
                    LIST_PATH,
                    "/sla/reports/weekly_20261001T000000Z",
                    "/sla/reports/weekly_20261001T000000Z/csv",
                ] {
                    let (got, _headers, body) = read(&fx, path, Some(&own)).await?;
                    assert_eq!(got, status, "{path}");
                    let text = String::from_utf8(body)?;
                    assert!(text.contains(&format!("\"{code}\"")), "{text}");
                    assert!(!text.contains(MARKER));
                }
            }
            Ok(())
        })
    })?;
    let logged = String::from_utf8(lock(&sink).clone())?;
    assert!(
        logged.contains("store_missing") && logged.contains("store_database") && logged.contains("store_unavailable"),
        "{logged}"
    );
    assert!(!logged.contains(MARKER), "{logged}");
    Ok(())
}


#[test]
fn the_failure_categories_are_fixed() -> TestResult {
    assert_eq!(read_category(&StoreError::Deadline), "store_deadline");
    assert_eq!(read_category(&StoreError::BadRow), "store_row");
    assert_eq!(read_category(&StoreError::Unavailable), "store_unavailable");
    assert_eq!(read_category(&StoreError::Database { code: "42P01".to_owned() }), "store_missing");
    assert_eq!(read_category(&StoreError::Database { code: "22P02".to_owned() }), "store_database");
    assert_eq!(store_failure(&StoreError::Deadline), RouteError::Api(ApiError::Internal));
    assert_eq!(
        store_failure(&StoreError::Database { code: "42P01".to_owned() }),
        RouteError::StoreUnavailable
    );
    Ok(())
}


#[test]
fn the_parsers_follow_the_grammar() -> TestResult {
    assert_eq!(parse_cursor(None).map_err(|error| format!("{error:?}"))?, i64::MAX);
    assert_eq!(parse_cursor(Some("1")).map_err(|error| format!("{error:?}"))?, 1);
    assert_eq!(parse_cursor(Some("9223372036854775807")).map_err(|error| format!("{error:?}"))?, i64::MAX);
    assert_eq!(parse_limit(None).map_err(|error| format!("{error:?}"))?, DEFAULT_LIMIT);
    assert_eq!(parse_limit(Some("200")).map_err(|error| format!("{error:?}"))?, LIMIT_MAX);
    assert_eq!(parse_limit(Some("201")), Err(ApiError::BadRequest));
    assert_eq!(parse_cursor(Some(DIGITS_20)), Err(ApiError::BadRequest));
    assert_eq!(
        scope_of(&identity("acme")).map(|scope| core_pg::scope::tenant_of(&scope).to_owned()),
        Ok("acme".to_owned())
    );
    assert_eq!(scope_of(&identity("-bad")).err(), Some(ApiError::Internal));
    Ok(())
}


#[test]
fn the_id_grammar_is_a_definition_id_an_underscore_and_a_stamp() -> TestResult {
    let longest = format!("{}_{}", "a".repeat(ID_MAX), stamp(1));
    assert_eq!(longest.len(), ID_MAX_BYTES);
    assert!(report_id_ok(&longest));
    assert!(!report_id_ok(&format!("{}_{}", "a".repeat(ID_MAX + 1), stamp(1))));
    assert!(report_id_ok("a_20261001T000000Z"));
    assert!(report_id_ok("we_ek.ly-1_20261001T000000Z"));
    assert!(!report_id_ok("20261001T000000Z"));
    assert!(!report_id_ok("_20261001T000000Z"));
    assert!(!report_id_ok("a/b_20261001T000000Z"));
    assert!(!report_id_ok("a_20261001T000000Zx"));
    assert!(!report_id_ok("é_20261001T000000Z"));
    assert!(!report_id_ok("a-20261001T000000Z"));
    assert!(!report_id_ok("a_2026100XT000000Z"));
    assert!(stamp_ok("20261001T000000Z"));
    assert!(!stamp_ok("20261001t000000Z"));
    assert!(!stamp_ok("20261001T000000z"));
    assert!(!stamp_ok("2026"));
    Ok(())
}


#[tokio::test]
async fn the_read_functions_refuse_rows_they_cannot_read() -> TestResult {
    let scope = tenant_scope(TENANT)?;
    let row = ["1", "weekly_20261001T000000Z", "weekly", "10", "20", "30", "40"]
        .map(str::to_owned)
        .to_vec();
    assert!(decode_meta(&row).is_ok());
    for index in 0..row.len() {
        let mut broken = row.clone();
        broken.remove(index);
        assert_eq!(decode_meta(&broken), Err(StoreError::BadRow));
    }
    for index in NUMERIC_CELLS {
        let mut broken = row.clone();
        if let Some(cell) = broken.get_mut(index) {
            *cell = "x".to_owned();
        }
        assert_eq!(decode_meta(&broken), Err(StoreError::BadRow), "{index}");
    }
    let many = fixed_rows(vec![row.clone(), row.clone(), row.clone()]);
    assert_eq!(list_reports(&many, &scope, BEFORE, 1).await.err(), Some(StoreError::BadRow));
    assert_eq!(list_reports(&many, &scope, BEFORE, ASKED_TWO).await.map(|page| page.next), Ok(Some(1)));
    let narrow = fixed_rows(vec![vec!["1".to_owned()]]);
    assert_eq!(list_reports(&narrow, &scope, BEFORE, ASKED_TWO).await.err(), Some(StoreError::BadRow));
    assert_eq!(get_body(&many, &scope, "x").await.err(), Some(StoreError::BadRow));
    assert_eq!(get_body(&narrow, &scope, "x").await, Ok(Some("1".to_owned())));
    assert_eq!(
        get_body(&fixed_rows(vec![row.clone()]), &scope, "x").await.err(),
        Some(StoreError::BadRow)
    );
    assert_eq!(get_body(&fixed_rows(Vec::new()), &scope, "x").await, Ok(None));
    assert_eq!(
        list_reports(&failing_rows(missing_table), &scope, BEFORE, ASKED_TWO).await.err(),
        Some(StoreError::Database { code: "42P01".to_owned() })
    );
    assert_eq!(
        get_body(&failing_rows(missing_table), &scope, "x").await.err(),
        Some(StoreError::Database { code: "42P01".to_owned() })
    );
    assert_eq!(
        LIST_SQL,
        "SELECT seq::text, report_id, definition_id, period_start::text, period_end::text, \
extract(epoch from stored_at)::bigint::text, octet_length(body)::text FROM sla_report \
WHERE tenant = $1 AND seq < $2::text::bigint ORDER BY sla_report.seq DESC LIMIT $3::text::bigint"
    );
    assert_eq!(GET_SQL, "SELECT body FROM sla_report WHERE tenant = $1 AND report_id = $2");
    Ok(())
}


#[test]
fn the_csv_is_capped_and_a_failing_writer_is_a_fixed_500() -> TestResult {
    let value = report(TENANT, &["web", "db"]);
    let small = csv_body(&value, MAX_CSV_BYTES).map_err(|error| format!("{error:?}"))?;
    assert!(small.len() < MAX_CSV_BYTES);
    assert_eq!(csv_body(&value, small.len()).map(|bytes| bytes.len()), Ok(small.len()));
    assert_eq!(csv_body(&value, small.len() - 1), Err(ApiError::Internal));
    assert_eq!(write_csv(&value, &mut Failing), Err(ApiError::Internal));
    assert_eq!(MAX_CSV_BYTES, CSV_MIB * MIB);
    let stored = decode_body(body_of(&value)?).map_err(|_error| "decode")?;
    assert_eq!(stored.report, value);
    let refused: Result<_, RouteError> = decode_body("[]".to_owned());
    assert_eq!(refused.err(), Some(RouteError::Api(ApiError::Internal)));
    let round: Report = serde_json::from_str(&body_of(&value)?)?;
    assert_eq!(round, value);
    Ok(())
}
