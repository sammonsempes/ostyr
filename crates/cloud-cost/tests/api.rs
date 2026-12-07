#[path = "common/accept.rs"]
mod accept;
#[path = "common/types.rs"]
mod types;


use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use axum::Extension;
use cloud_cost::api::{
    cost_access, cost_backend, cost_document, cost_router, costs_flow, failure_parts, failure_response, log_failure, parse_account, parse_query,
    read_cost, read_parts, reply_of, take_once, COSTS_PATH, FOREIGN_CATEGORY, MAX_COST_QUERY_BYTES, MAX_ROUTE_PERMITS, MAX_ROUTE_TIMEOUT_MS,
    ROUTE_CAPS, ROUTE_MAX_BYTES, TOO_MANY_ROWS_MESSAGE,
};
use cloud_cost::api_model::{CostBackend, CostFailure, CostQueryError, CostSetupError};
use cloud_cost::load::LoadError;
use cloud_cost::read::{DailyCost, DailyQuery, Dimension, ReadCaps, ReadError, MAX_READ_ROWS};
use cloud_cost::settings::{CostLoadConfig, CostSettingsError};
use core_api::model::{ApiIdentity, Requirement};
use core_api::routes::route_key;
use rust_decimal::Decimal;
use serde_json::Value;
use siem_ingest::error::InsertClass;
use std::fs;
use std::io::{self, Read};
use std::net::{TcpListener as StdListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use time::{Date, Month};
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;
use types::TestResult;


const TENANT: &str = "acme";


const OTHER: &str = "globex";


const MARKER: &str = "SECRET-MARKER-5e1d";


const PERMITS: usize = 2;


const BODY_LIMIT: usize = 1_048_576;


const HANG_GUARD: Duration = Duration::from_secs(30);


const POLL_PAUSE: Duration = Duration::from_millis(10);


const POLL_CAP: usize = 3_000;


const GOOD: &str = "from=2026-01-05&to=2026-01-07&dimension=total";


const READER_TIMEOUT_MS: u64 = 1_000;


const OVER_QUERY: usize = MAX_COST_QUERY_BYTES + 1;


const ACCOUNT_BYTES: usize = 1024;


const OVER_ACCOUNT_BYTES: usize = 1025;


const VALID_UP_TO: usize = 48271;


const MEBIBYTE: u64 = 1_048_576;


const THIRTY_TWO: u64 = 32;


#[cfg(unix)]
const SECRET_MODE: u32 = 0o600;


const TTL_DAYS: u32 = 400;


const TWO_REFUSALS: u64 = 2;


const BAD_BYTES: [u8; 1] = [0xff];


const HUGE_VALUE: usize = 10_000;


const YEAR: i32 = 2026;


const FIRST: u8 = 5;


const LAST: u8 = 7;


fn config(user: &str) -> CostLoadConfig {
    CostLoadConfig {
        url: "http://127.0.0.1:1".to_owned(),
        user: user.to_owned(),
        password_file: "/nonexistent".into(),
        ca_file: None,
        database: "ostyr".to_owned(),
        table: "cloud_cost_daily".to_owned(),
        timeout_ms: READER_TIMEOUT_MS,
        ttl_days: TTL_DAYS,
        tenant: TENANT.to_owned(),
    }
}


fn day(day_of_month: u8) -> Result<Date, time::error::ComponentRange> {
    Date::from_calendar_date(YEAR, Month::January, day_of_month)
}


fn echo_read(_config: &CostLoadConfig, tenant: &str, query: &DailyQuery, _caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    let cost = "12.340000000".parse::<Decimal>().map_err(|_| ReadError::MalformedReply)?;
    Ok(vec![DailyCost {
        day: query.from,
        account: query.account.clone().unwrap_or_else(|| format!("{tenant}-acct")),
        source: "digest".to_owned(),
        dimension: "total".to_owned(),
        key1: "k\"1\u{1b}".to_owned(),
        key2: String::new(),
        cost,
        currency: "EUR".to_owned(),
    }])
}


fn failing_read(_config: &CostLoadConfig, _tenant: &str, _query: &DailyQuery, _caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    Err(ReadError::Body(io::Error::other(MARKER).kind()))
}


fn foreign_read(_config: &CostLoadConfig, _tenant: &str, _query: &DailyQuery, _caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    Err(ReadError::ForeignTenant)
}


fn in_progress_read(_config: &CostLoadConfig, _tenant: &str, _query: &DailyQuery, _caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    Err(ReadError::LoadInProgress)
}


fn too_many_read(_config: &CostLoadConfig, _tenant: &str, _query: &DailyQuery, caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    Err(ReadError::TooManyRows(caps.rows))
}


fn encoding_read(_config: &CostLoadConfig, _tenant: &str, _query: &DailyQuery, _caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    let mut bytes = vec![b'a'; VALID_UP_TO];
    bytes.extend_from_slice(&BAD_BYTES);
    let error = std::str::from_utf8(&bytes).err().ok_or(ReadError::MalformedReply)?;
    Err(ReadError::Setup(LoadError::PasswordEncoding(error)))
}


fn panicking_read(_config: &CostLoadConfig, _tenant: &str, _query: &DailyQuery, _caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    std::panic::resume_unwind(Box::new(MARKER))
}


fn blocking_read(config: &CostLoadConfig, _tenant: &str, _query: &DailyQuery, _caps: ReadCaps) -> Result<Vec<DailyCost>, ReadError> {
    let address = config.url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(address).map_err(|error| ReadError::Body(error.kind()))?;
    stream.set_read_timeout(Some(HANG_GUARD)).map_err(|error| ReadError::Body(error.kind()))?;
    let mut byte = [u8::MIN; 1];
    stream.read(&mut byte).map_err(|error| ReadError::Body(error.kind()))?;
    Ok(Vec::new())
}


fn backend_with(read: cloud_cost::types::CostReadFn, permits: usize) -> Result<CostBackend, CostSetupError> {
    let _anchor = &*ANCHOR;
    cost_backend(config("reader_cost"), &["loader"], read, permits)
}


fn identity(tenant: &str) -> ApiIdentity {
    let _anchor = &*ANCHOR;
    ApiIdentity {
        module: "cost".to_owned(),
        tenant: tenant.to_owned(),
        generation: 1,
    }
}


async fn body_of(response: Response) -> Result<(StatusCode, Value, String), Box<dyn std::error::Error>> {
    let status = response.status();
    let bytes = to_bytes(response.into_body(), BODY_LIMIT).await?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok((status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), text))
}


async fn call(backend: &CostBackend, tenant: &str, raw: Option<&str>) -> Result<(StatusCode, Value, String), Box<dyn std::error::Error>> {
    let response = match costs_flow(&identity(tenant), backend, raw).await {
        Ok(found) => found,
        Err(failure) => failure_response(&failure),
    };
    body_of(response).await
}


fn code_of(body: &Value) -> Option<&str> {
    body.pointer("/error/code").and_then(Value::as_str)
}


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| {
    let dispatch = Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish());
    if let Err(error) = tracing::dispatcher::set_global_default(dispatch.clone()) {
        tracing::debug!(%error, "the anchor dispatcher was already set");
    }
    dispatch
});


struct Sink(Arc<std::sync::Mutex<Vec<u8>>>);


impl io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


async fn logged_call(backend: &CostBackend, raw: Option<&str>) -> Result<(StatusCode, String, String), Box<dyn std::error::Error>> {
    let _anchor = &*ANCHOR;
    let captured = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let writer = Arc::clone(&captured);
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || Sink(Arc::clone(&writer)))
        .finish();
    let (status, _, text) = call(backend, TENANT, raw).with_subscriber(subscriber).await?;
    let logged = String::from_utf8_lossy(&captured.lock().map_err(|_| "poisoned")?).into_owned();
    Ok((status, text, logged))
}


#[test]
fn a_good_query_parses_and_the_account_is_optional() -> TestResult {
    let plain = parse_query(Some(GOOD))?;
    assert_eq!(
        (plain.from, plain.to, plain.dimension, plain.account),
        (day(FIRST)?, day(LAST)?, Dimension::Total, None)
    );
    let full = parse_query(Some("account=CORP%5Cx&dimension=account_service&to=2026-01-07&from=2026-01-05"))?;
    assert_eq!((full.dimension, full.account.as_deref()), (Dimension::AccountService, Some("CORP\\x")));
    let encoded = parse_query(Some("fr%6Fm=2026-01-05&to=2026-01-05&dimension=tag"))?;
    assert_eq!((encoded.from, encoded.dimension), (day(FIRST)?, Dimension::Tag));
    Ok(())
}


#[test]
fn every_bad_query_is_one_fixed_refusal_naming_the_key() -> TestResult {
    let refused = [
        (None, CostQueryError::Missing("from")),
        (Some(""), CostQueryError::Missing("from")),
        (Some("to=2026-01-07&dimension=total"), CostQueryError::Missing("from")),
        (Some("from=2026-01-05&dimension=total"), CostQueryError::Missing("to")),
        (Some("from=2026-01-05&to=2026-01-07"), CostQueryError::Missing("dimension")),
        (Some("tenant=globex&from=2026-01-05&to=2026-01-07"), CostQueryError::UnknownKey),
        (Some("FROM=2026-01-05"), CostQueryError::UnknownKey),
        (Some("from=2026-01-05&from=2026-01-05"), CostQueryError::Repeated("from")),
        (Some("from=2026-01-05&fr%6Fm=2026-01-05"), CostQueryError::Repeated("from")),
        (Some("to=a&to=b"), CostQueryError::Repeated("to")),
        (Some("dimension=total&dimension=total"), CostQueryError::Repeated("dimension")),
        (Some("account=a&account=a"), CostQueryError::Repeated("account")),
        (Some("from=2026-1-01&to=2026-01-07&dimension=total"), CostQueryError::Invalid("from")),
        (Some("from=%2B2026-01-01&to=2026-01-07&dimension=total"), CostQueryError::Invalid("from")),
        (Some("from=2026-01-05&to=nope&dimension=total"), CostQueryError::Invalid("to")),
        (
            Some("from=2026-01-05&to=2026-01-07&dimension=other"),
            CostQueryError::Invalid("dimension"),
        ),
        (
            Some("from=2026-01-05&to=2026-01-07&dimension=total&account="),
            CostQueryError::Invalid("account"),
        ),
        (
            Some("from=2026-01-05&to=2026-01-07&dimension=total&account=%00"),
            CostQueryError::Invalid("account"),
        ),
        (
            Some("from=2026-01-05&to=2026-01-07&dimension=total&account=a%27b%00"),
            CostQueryError::Invalid("account"),
        ),
        (Some("from=2026-01-07&to=2026-01-05&dimension=total"), CostQueryError::Span),
        (Some("from=2026-01-01&to=2027-06-01&dimension=total"), CostQueryError::Span),
        (Some("from=2999-01-01&to=2999-01-02&dimension=total"), CostQueryError::Span),
        (Some("from=2026-01-05&to=2026-01-07&dimension=total&x=1&y=2"), CostQueryError::Shape),
        (Some("&&&&&"), CostQueryError::Shape),
    ];
    refused
        .iter()
        .for_each(|(text, error)| assert_eq!(parse_query(*text).err(), Some(*error), "{text:?}"));
    Ok(())
}


#[test]
fn the_query_size_is_bounded_before_any_decode_at_the_boundary() -> TestResult {
    let pad = |total: usize| format!("{GOOD}&account={}", "a".repeat(total - GOOD.len() - "&account=".len()));
    let at = pad(MAX_COST_QUERY_BYTES);
    assert_eq!(at.len(), MAX_COST_QUERY_BYTES);
    assert_eq!(parse_query(Some(&at)).err(), Some(CostQueryError::Invalid("account")));
    let over = pad(OVER_QUERY);
    assert_eq!(parse_query(Some(&over)).err(), Some(CostQueryError::Shape));
    let huge = format!("{GOOD}&account={}", "a".repeat(HUGE_VALUE));
    assert_eq!(parse_query(Some(&huge)).err(), Some(CostQueryError::Shape));
    let longest = format!("{GOOD}&account={}", "%5C".repeat(ACCOUNT_BYTES));
    assert!(longest.len() <= MAX_COST_QUERY_BYTES);
    assert!(parse_query(Some(&longest)).is_ok_and(|query| query.account.is_some_and(|text| text.len() == ACCOUNT_BYTES)));
    let too_long = format!("{GOOD}&account={}", "a".repeat(OVER_ACCOUNT_BYTES));
    assert_eq!(parse_query(Some(&too_long)).err(), Some(CostQueryError::Invalid("account")));
    Ok(())
}


#[test]
fn account_and_take_once_have_each_arm() -> TestResult {
    assert_eq!(parse_account(None), Ok(None));
    assert_eq!(parse_account(Some("acct".to_owned())), Ok(Some("acct".to_owned())));
    assert_eq!(parse_account(Some(String::new())), Err(CostQueryError::Invalid("account")));
    let mut slot = None;
    take_once(&mut slot, "from", "a")?;
    assert_eq!(take_once(&mut slot, "from", "b"), Err(CostQueryError::Repeated("from")));
    assert_eq!(slot.as_deref(), Some("a"));
    Ok(())
}


#[test]
fn the_backend_refuses_a_loader_user_a_long_deadline_and_bad_permits() -> TestResult {
    assert!(backend_with(echo_read, PERMITS).is_ok());
    let loader = cost_backend(config("loader"), &["loader"], echo_read, PERMITS).err().ok_or("no error")?;
    assert!(matches!(loader, CostSetupError::ReaderIsLoader), "{loader:?}");
    let mut slow = config("reader_cost");
    slow.timeout_ms = MAX_ROUTE_TIMEOUT_MS + 1;
    assert!(matches!(cost_backend(slow, &[], echo_read, PERMITS).err(), Some(CostSetupError::Timeout)));
    let mut edge = config("reader_cost");
    edge.timeout_ms = MAX_ROUTE_TIMEOUT_MS;
    assert!(cost_backend(edge, &[], echo_read, 1).is_ok());
    assert!(matches!(backend_with(echo_read, 0).err(), Some(CostSetupError::Permits)));
    assert!(matches!(
        backend_with(echo_read, MAX_ROUTE_PERMITS + 1).err(),
        Some(CostSetupError::Permits)
    ));
    assert!(backend_with(echo_read, MAX_ROUTE_PERMITS).is_ok());
    let mut bad = config("reader_cost");
    bad.tenant = "-x".to_owned();
    let refused = cost_backend(bad, &[], echo_read, 1).err().ok_or("no error")?;
    assert!(matches!(refused, CostSetupError::Settings(CostSettingsError::Tenant(_))), "{refused:?}");
    assert!(std::error::Error::source(&refused).is_some());
    Ok(())
}


#[tokio::test]
async fn the_reply_has_the_rows_the_cap_and_exact_text() -> TestResult {
    let backend = backend_with(echo_read, PERMITS)?;
    let (status, body, _) = call(&backend, TENANT, Some("from=2026-01-05&to=2026-01-07&dimension=total&account=CORP%5Cx")).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.get("row_cap").and_then(Value::as_u64), Some(MAX_READ_ROWS as u64));
    assert_eq!(body.pointer("/rows/0/day").and_then(Value::as_str), Some("2026-01-05"));
    assert_eq!(body.pointer("/rows/0/account").and_then(Value::as_str), Some("CORP\\x"));
    assert_eq!(body.pointer("/rows/0/source").and_then(Value::as_str), Some("digest"));
    assert_eq!(body.pointer("/rows/0/cost").and_then(Value::as_str), Some("12.340000000"));
    assert_eq!(body.pointer("/rows/0/key1").and_then(Value::as_str), Some("k\"1\u{1b}"));
    assert_eq!(body.pointer("/rows/0/currency").and_then(Value::as_str), Some("EUR"));
    assert_eq!(reply_of(&[]).rows.len(), 0);
    assert_eq!(
        ROUTE_CAPS,
        ReadCaps {
            rows: MAX_READ_ROWS,
            bytes: ROUTE_MAX_BYTES
        }
    );
    assert_eq!(ROUTE_MAX_BYTES, MEBIBYTE * THIRTY_TWO);
    assert!(TOO_MANY_ROWS_MESSAGE.contains(&MAX_READ_ROWS.to_string()) && TOO_MANY_ROWS_MESSAGE.contains("32 MiB"));
    Ok(())
}


#[tokio::test]
async fn another_tenants_identity_is_a_fixed_404_before_any_read() -> TestResult {
    let backend = backend_with(failing_read, PERMITS)?;
    let (status, body, text) = call(&backend, OTHER, Some(GOOD)).await?;
    assert_eq!((status, code_of(&body)), (StatusCode::NOT_FOUND, Some("cost_not_configured")));
    assert!(!text.contains(MARKER) && !text.contains(TENANT));
    assert_eq!(backend.permits.available_permits(), PERMITS);
    let (bad_status, bad_body, _) = call(&backend, "-x", Some(GOOD)).await?;
    assert_eq!(
        (bad_status, code_of(&bad_body)),
        (StatusCode::INTERNAL_SERVER_ERROR, Some("internal_error"))
    );
    let (query_status, query_body, query_text) = call(&backend, TENANT, Some("tenant=globex")).await?;
    assert_eq!((query_status, code_of(&query_body)), (StatusCode::BAD_REQUEST, Some("bad_request")));
    assert!(!query_text.contains(OTHER));
    let (value_status, _, value_text) = call(&backend, TENANT, Some("from=SECRET-VALUE&to=2026-01-07&dimension=total")).await?;
    assert_eq!(value_status, StatusCode::BAD_REQUEST);
    assert!(value_text.contains("from") && !value_text.contains("SECRET-VALUE"));
    Ok(())
}


#[tokio::test]
async fn a_full_pool_is_a_counted_429_and_a_released_permit_serves() -> TestResult {
    let _anchor = &*ANCHOR;
    let none = backend_with(echo_read, 1)?;
    let permit = Arc::clone(&none.permits).try_acquire_owned()?;
    let (status, body, _) = call(&none, TENANT, Some(GOOD)).await?;
    assert_eq!((status, code_of(&body)), (StatusCode::TOO_MANY_REQUESTS, Some("cost_busy")));
    call(&none, TENANT, Some(GOOD)).await?;
    assert_eq!(none.busy.load(Ordering::Relaxed), TWO_REFUSALS);
    drop(permit);
    assert_eq!(call(&none, TENANT, Some(GOOD)).await?.0, StatusCode::OK);
    assert_eq!(none.permits.available_permits(), 1);
    Ok(())
}


#[tokio::test]
async fn the_permit_is_held_for_the_whole_read_even_when_the_route_future_is_aborted() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut held = config("reader_cost");
    held.url = format!("http://{}", listener.local_addr()?);
    let backend = Arc::new(cost_backend(held, &[], blocking_read, 1)?);
    let route = {
        let shared = Arc::clone(&backend);
        tokio::spawn(async move { costs_flow(&identity(TENANT), &shared, Some(GOOD)).await.map(|_| ()) })
    };
    let (peer, _) = timeout(HANG_GUARD, listener.accept()).await??;
    assert_eq!(backend.permits.available_permits(), 0);
    assert_eq!(call(&backend, TENANT, Some(GOOD)).await?.0, StatusCode::TOO_MANY_REQUESTS);
    route.abort();
    assert!(route.await.err().is_some_and(|error| error.is_cancelled()));
    assert_eq!(backend.permits.available_permits(), 0);
    drop(peer);
    for _ in 0..POLL_CAP {
        if backend.permits.available_permits() == 0 {
            sleep(POLL_PAUSE).await;
        }
    }
    assert_eq!(backend.permits.available_permits(), 1);
    Ok(())
}


#[tokio::test]
async fn a_failing_or_panicking_read_frees_the_permit_and_leaks_nothing() -> TestResult {
    let failing = backend_with(failing_read, 1)?;
    let (status, body, text) = call(&failing, TENANT, Some(GOOD)).await?;
    assert_eq!((status, code_of(&body)), (StatusCode::SERVICE_UNAVAILABLE, Some("cost_unavailable")));
    assert!(!text.contains(MARKER) && !text.contains("Other"));
    assert_eq!(failing.permits.available_permits(), 1);
    let panicking = backend_with(panicking_read, 1)?;
    let (join_status, join_body, join_text) = call(&panicking, TENANT, Some(GOOD)).await?;
    assert_eq!(
        (join_status, code_of(&join_body)),
        (StatusCode::SERVICE_UNAVAILABLE, Some("cost_unavailable"))
    );
    assert!(!join_text.contains(MARKER));
    assert_eq!(panicking.permits.available_permits(), 1);
    Ok(())
}


#[tokio::test]
async fn a_load_in_progress_is_a_409_with_no_rows_and_too_many_rows_a_422() -> TestResult {
    let (status, body, _) = call(&backend_with(in_progress_read, 1)?, TENANT, Some(GOOD)).await?;
    assert_eq!((status, code_of(&body)), (StatusCode::CONFLICT, Some("cost_load_in_progress")));
    assert!(body.get("rows").is_none());
    let (big_status, big_body, big_text) = call(&backend_with(too_many_read, 1)?, TENANT, Some(GOOD)).await?;
    assert_eq!(
        (big_status, code_of(&big_body)),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("cost_too_many_rows"))
    );
    assert!(big_text.contains("narrow") && big_body.get("rows").is_none() && big_body.get("truncated").is_none());
    Ok(())
}


#[tokio::test]
async fn the_log_carries_the_category_only() -> TestResult {
    let (status, text, logged) = logged_call(&backend_with(encoding_read, 1)?, Some(GOOD)).await?;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let marker = VALID_UP_TO.to_string();
    assert!(
        logged.contains("setup") && !logged.contains("valid up to") && !logged.contains(&marker) && !logged.contains("Utf8"),
        "{logged}"
    );
    assert!(
        !text.contains("valid up to") && !text.contains(&marker) && !text.contains("Utf8"),
        "{text}"
    );
    let (_, _, body_logged) = logged_call(&backend_with(failing_read, 1)?, Some(GOOD)).await?;
    assert!(
        body_logged.contains("body") && !body_logged.contains(MARKER) && !body_logged.contains("Other"),
        "{body_logged}"
    );
    let (foreign_status, _, foreign_logged) = logged_call(&backend_with(foreign_read, 1)?, Some(GOOD)).await?;
    assert_eq!(foreign_status, StatusCode::BAD_GATEWAY);
    assert!(
        foreign_logged.contains("ERROR") && foreign_logged.contains(FOREIGN_CATEGORY),
        "{foreign_logged}"
    );
    let busy = backend_with(echo_read, 1)?;
    let held = Arc::clone(&busy.permits).try_acquire_owned()?;
    let (_, _, busy_logged) = logged_call(&busy, Some(GOOD)).await?;
    drop(held);
    assert!(busy_logged.contains("busy"), "{busy_logged}");
    log_failure(FOREIGN_CATEGORY);
    log_failure("other");
    Ok(())
}


#[test]
fn every_read_error_has_a_fixed_status_code_and_category() -> TestResult {
    let utf8 = String::from_utf8(BAD_BYTES.to_vec()).err().ok_or("no error")?.utf8_error();
    let table: Vec<(ReadError, StatusCode, &str, &str)> = vec![
        (ReadError::DayOutOfRange, StatusCode::BAD_REQUEST, "bad_request", "day_out_of_range"),
        (ReadError::SpanOrder, StatusCode::BAD_REQUEST, "bad_request", "span_order"),
        (ReadError::SpanTooLong, StatusCode::BAD_REQUEST, "bad_request", "span_too_long"),
        (ReadError::BadAccount, StatusCode::BAD_REQUEST, "bad_request", "bad_account"),
        (
            ReadError::LoadInProgress,
            StatusCode::CONFLICT,
            "cost_load_in_progress",
            "load_in_progress",
        ),
        (
            ReadError::ReaderProfileChanged(1),
            StatusCode::SERVICE_UNAVAILABLE,
            "cost_reader_profile",
            "reader_profile",
        ),
        (
            ReadError::TooManyRows(1),
            StatusCode::UNPROCESSABLE_ENTITY,
            "cost_too_many_rows",
            "too_many_rows",
        ),
        (
            ReadError::TooManyBytes(1),
            StatusCode::UNPROCESSABLE_ENTITY,
            "cost_too_many_rows",
            "too_many_bytes",
        ),
        (
            ReadError::Refused(InsertClass::Timeout),
            StatusCode::SERVICE_UNAVAILABLE,
            "cost_unavailable",
            "refused",
        ),
        (
            ReadError::Body(io::ErrorKind::Other),
            StatusCode::SERVICE_UNAVAILABLE,
            "cost_unavailable",
            "body",
        ),
        (
            ReadError::Setup(LoadError::PasswordEncoding(utf8)),
            StatusCode::SERVICE_UNAVAILABLE,
            "cost_unavailable",
            "setup",
        ),
        (ReadError::MalformedReply, StatusCode::BAD_GATEWAY, "cost_malformed", "malformed"),
        (ReadError::ExceptionInBody, StatusCode::BAD_GATEWAY, "cost_malformed", "exception"),
        (ReadError::OutOfScope, StatusCode::BAD_GATEWAY, "cost_malformed", "out_of_scope"),
        (ReadError::ForeignTenant, StatusCode::BAD_GATEWAY, "cost_malformed", "foreign_tenant"),
        (
            ReadError::Settings(CostSettingsError::User),
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "settings",
        ),
        (
            ReadError::Statement(siem_schema::error::SchemaError::InvalidIdentifier(MARKER.to_owned())),
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "statement",
        ),
        (
            ReadError::TenantMismatch,
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "tenant_mismatch",
        ),
    ];
    table.iter().for_each(|(error, status, code, category)| {
        let (found_status, found_code, message, found_category) = read_parts(error);
        assert_eq!((found_status, found_code, found_category), (*status, *code, *category), "{error:?}");
        assert!(!message.contains(MARKER));
    });
    let (whole_status, whole_code, _, whole_category) = failure_parts(&CostFailure::Read(ReadError::LoadInProgress));
    assert_eq!(
        (whole_status, whole_code, whole_category),
        (StatusCode::CONFLICT, "cost_load_in_progress", "load_in_progress")
    );
    let (join_status, join_code, _, join_category) = failure_parts(&CostFailure::Join);
    assert_eq!(
        (join_status, join_code, join_category),
        (StatusCode::SERVICE_UNAVAILABLE, "cost_unavailable", "task")
    );
    let (tenant_status, _, _, tenant_category) = failure_parts(&CostFailure::Tenant);
    assert_eq!((tenant_status, tenant_category), (StatusCode::INTERNAL_SERVER_ERROR, "tenant"));
    Ok(())
}


#[tokio::test]
async fn the_router_serves_the_route_for_the_identity_it_is_given() -> TestResult {
    let router = cost_router::<()>(backend_with(echo_read, PERMITS)?).layer(Extension(Arc::new(identity(TENANT))));
    let request1 = Request::builder().uri(format!("{COSTS_PATH}?{GOOD}")).body(Body::empty())?;
    let (status, body, _) = body_of(router.oneshot(request1).await?).await?;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.pointer("/rows/0/account").and_then(Value::as_str), Some("acme-acct"));
    let other = cost_router::<()>(backend_with(echo_read, PERMITS)?).layer(Extension(Arc::new(identity(OTHER))));
    let request2 = Request::builder().uri(format!("{COSTS_PATH}?{GOOD}")).body(Body::empty())?;
    assert_eq!(other.oneshot(request2).await?.status(), StatusCode::NOT_FOUND);
    let bare = cost_router::<()>(backend_with(echo_read, PERMITS)?).layer(Extension(Arc::new(identity(TENANT))));
    let request3 = Request::builder().uri(COSTS_PATH).body(Body::empty())?;
    assert_eq!(bare.oneshot(request3).await?.status(), StatusCode::BAD_REQUEST);
    Ok(())
}


#[test]
fn the_access_table_asks_for_metrics_read_and_audits_every_read() -> TestResult {
    let table = cost_access();
    let rule = table.get(&route_key("GET", COSTS_PATH)).ok_or("no rule")?;
    assert!(matches!(&rule.requirement, Requirement::Permission(name) if name == "metrics.read"));
    assert!(rule.sensitive);
    assert_eq!(table.len(), 1);
    Ok(())
}


#[test]
fn the_document_lists_the_route_and_every_status() -> TestResult {
    let document = serde_json::to_value(cost_document())?;
    let operation = document.pointer("/paths/~1costs~1daily/get").ok_or("no operation")?;
    ["200", "400", "401", "403", "404", "409", "422", "429", "502", "503"]
        .iter()
        .for_each(|status| assert!(operation.pointer(&format!("/responses/{status}")).is_some(), "{status}"));
    let names: Vec<&str> = operation
        .get("parameters")
        .and_then(Value::as_array)
        .ok_or("no parameters")?
        .iter()
        .filter_map(|parameter| parameter.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(names, ["from", "to", "dimension", "account"]);
    Ok(())
}


#[test]
fn the_production_read_refuses_before_any_io() -> TestResult {
    let query = parse_query(Some(GOOD))?;
    let refused = read_cost(&config("reader_cost"), OTHER, &query, ROUTE_CAPS);
    assert!(matches!(refused, Err(ReadError::TenantMismatch)), "{refused:?}");
    Ok(())
}


#[cfg(unix)]
fn write_secret(path: &std::path::Path, content: &str) -> io::Result<()> {
    fs::write(path, content)?;
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


#[cfg(not(unix))]
fn write_secret(path: &std::path::Path, content: &str) -> io::Result<()> {
    fs::write(path, content)
}


#[test]
fn the_production_read_measures_its_deadline_and_reports_a_dropped_connection() -> TestResult {
    let dir = tempfile::tempdir()?;
    let password = dir.path().join("reader.pw");
    write_secret(&password, "pw")?;
    let listener = StdListener::bind("127.0.0.1:0")?;
    let mut reading = config("reader_cost");
    reading.url = format!("http://{}", listener.local_addr()?);
    reading.password_file = password;
    let peer = std::thread::spawn(move || accept::accept_bounded(&listener).map(drop));
    let query = parse_query(Some(GOOD))?;
    let outcome = read_cost(&reading, TENANT, &query, ROUTE_CAPS);
    assert!(matches!(outcome, Err(ReadError::Refused(_))), "{outcome:?}");
    peer.join().map_err(|_| "the stub thread panicked")??;
    Ok(())
}
