mod fixture;
#[path = "../../../alerts/tests/api/http.rs"]
mod http;
#[path = "../common/stub.rs"]
mod stub;
mod types;


use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use axum::Router;
use core_api::model::ApiIdentity;
use fixture::{fixture, Fixture, NOBODY, READER, TENANT};
use http::{body_json, call, get, login};
use hunt_packs::events::{parse_query, Cursor, EventView, EventsError, Filter, LimitKind, Machine, FETCH_ROWS, MAX_TIE_SKIP, PAGE_ROWS};
use hunt_packs::events_api::{
    clickhouse_backend, events_access, events_document, events_failure, events_flow, joined, TextReads, EVENTS_PATH, MAX_SEARCH_BYTES, MAX_TEXT_READS,
};
use hunt_packs::types::{EventsFn, NowMsFn};
use metric_alerts::fetch::FetchSettings;
use serde_json::Value;
use std::io::Write;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use stub::reply;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tokio::sync::Semaphore;
use tokio::task::{spawn_local, LocalSet};
use tokio::time::timeout;
use tracing::instrument::WithSubscriber;
use tracing::Dispatch;
use types::{Calls, TestResult};


const NOW_MS: i64 = 1_800_000_000_000;


const QUARTER_HOUR: i64 = 900_000;


const HOUR: i64 = 3_600_000;


const TIE_MS: i64 = 1_799_999_999_000;


const CARRIED: u32 = 960;


const NUMBERS: i64 = 100;


const MARKER: &str = "SERVER-MARKER-5e2b";


const FAILED: &str = "500 Internal Server Error";


const TIMEOUT_MS: u64 = 12_000;


const SPREAD_MS: i64 = 1_000;


const MINTED_FROM: i64 = 5;


const MINTED_SKIP: u32 = 7;


const CHANGED: usize = 3;


const OMITTED: u64 = 3_584;


const LINE_MARKER: &str = "LINE-MARKER-c07d";


const ROW_BEFORE_MS: i64 = 500;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);


fn lock<Value>(mutex: &Mutex<Value>) -> MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        lock(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


fn event(time_ms: i64) -> EventView {
    EventView {
        time_ms,
        ingested_ms: 0,
        host: "web-01".to_owned(),
        host_omitted: 0,
        kind: "event".to_owned(),
        kind_omitted: 0,
        category: vec!["process".to_owned()],
        category_omitted: 0,
        category_cut: 0,
        action: "start".to_owned(),
        action_omitted: 0,
        outcome: "success".to_owned(),
        outcome_omitted: 0,
        dataset: "linux.exec".to_owned(),
        dataset_omitted: 0,
        user: "root".to_owned(),
        user_omitted: 0,
        source_ip: "10.0.0.1".to_owned(),
        source_ip_omitted: 0,
        destination_ip: "10.0.0.2".to_owned(),
        destination_ip_omitted: 0,
        destination_port: 0,
        process: "curl".to_owned(),
        process_omitted: 0,
        message: format!("{LINE_MARKER} {time_ms}"),
        message_omitted: OMITTED,
    }
}


fn on_host(name: &str) -> Filter {
    Filter {
        machine: Some(Machine::Host(name.to_owned())),
        ..Filter::default()
    }
}


fn on_address(address: &str) -> Filter {
    Filter {
        machine: Some(Machine::Ip(address.to_owned())),
        ..Filter::default()
    }
}


fn clock() -> NowMsFn {
    Arc::new(|| NOW_MS)
}


fn memory(calls: &Calls, outcome: Result<Vec<i64>, EventsError>) -> EventsFn {
    let held = Arc::clone(calls);
    Arc::new(move |scope, request| {
        lock(&held).push((hunt_packs_tenant(&scope), request));
        let answer = outcome.clone().map(|times| times.into_iter().map(event).collect::<Vec<EventView>>());
        Box::pin(std::future::ready(answer))
    })
}


fn hunt_packs_tenant(scope: &core_pg::scope::TenantScope) -> String {
    core_pg::scope::tenant_of(scope).to_owned()
}


fn descending(count: usize, start: i64) -> Vec<i64> {
    (0..count).map(|step| start - i64::try_from(step).unwrap_or(0)).collect()
}


async fn served(outcome: Result<Vec<i64>, EventsError>) -> Result<(Fixture, Calls, String), types::TestError> {
    let calls = Calls::default();
    let fx = fixture(memory(&calls, outcome), clock())?;
    let token = login(&fx.router, READER).await?;
    Ok((fx, calls, token))
}


#[tokio::test]
async fn a_full_page_names_the_next_cursor_and_the_identity_tenant_is_the_only_one() -> TestResult {
    let (fx, calls, token) = served(Ok(descending(FETCH_ROWS as usize, NOW_MS))).await?;
    let response = get(&fx.router, "/events/search?window=15m&host=web-01", Some(&token)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    assert_eq!(json.get("items").and_then(Value::as_array).map(Vec::len), Some(PAGE_ROWS));
    let last = NOW_MS - i64::try_from(PAGE_ROWS)? + 1;
    let expected = format!("{}.{last}.1", NOW_MS - QUARTER_HOUR);
    assert_eq!(json.get("next_cursor"), Some(&Value::from(expected)));
    assert_eq!(json.get("tie_overflow"), Some(&Value::from(false)));
    assert_eq!(json.get("from_ms"), Some(&Value::from(NOW_MS - QUARTER_HOUR)));
    assert_eq!(json.get("before_ms"), Some(&Value::from(NOW_MS)));
    let seen = lock(&calls).clone();
    assert_eq!(seen.len(), 1);
    let (tenant, request) = seen.first().ok_or("no call")?;
    assert_eq!((tenant.as_str(), &request.filter), (TENANT, &on_host("web-01")));
    assert_eq!(
        request.cursor,
        Cursor {
            from_ms: NOW_MS - QUARTER_HOUR,
            before_ms: NOW_MS,
            skip: 0
        }
    );
    Ok(())
}


#[tokio::test]
async fn a_short_page_has_no_cursor_and_the_default_window_is_an_hour() -> TestResult {
    let (fx, calls, token) = served(Ok(descending(PAGE_ROWS, NOW_MS))).await?;
    let json = body_json(get(&fx.router, EVENTS_PATH, Some(&token)).await?).await?;
    assert_eq!(json.get("next_cursor"), Some(&Value::Null));
    assert_eq!(json.get("from_ms"), Some(&Value::from(NOW_MS - HOUR)));
    assert_eq!(lock(&calls).len(), 1);
    Ok(())
}


#[tokio::test]
async fn forged_or_malformed_queries_are_400_before_any_read() -> TestResult {
    let (fx, calls, token) = served(Ok(Vec::new())).await?;
    for query in [
        "tenant=b",
        "limit=999",
        "host=a&host=b",
        "window=2h",
        "host=-x",
        "cursor=1.2.1001",
        "cursor=2.1.0",
        "cursor=0.86400001.0",
        "window=1h&host=a&cursor=1.2.3&tenant=b",
    ] {
        let response = get(&fx.router, &format!("{EVENTS_PATH}?{query}"), Some(&token)).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
    }
    assert!(lock(&calls).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_minted_cursor_passes_and_carries_its_own_window() -> TestResult {
    let (fx, calls, token) = served(Ok(Vec::new())).await?;
    let response = get(
        &fx.router,
        &format!("{EVENTS_PATH}?window=15m&cursor={MINTED_FROM}.{SPREAD_MS}.{MINTED_SKIP}"),
        Some(&token),
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    let seen = lock(&calls).clone();
    let (_, request) = seen.first().ok_or("no call")?;
    assert_eq!(
        request.cursor,
        Cursor {
            from_ms: MINTED_FROM,
            before_ms: SPREAD_MS,
            skip: MINTED_SKIP
        }
    );
    Ok(())
}


#[tokio::test]
async fn one_millisecond_past_the_skip_cap_is_named_and_the_walk_goes_below() -> TestResult {
    let (fx, _calls, token) = served(Ok(vec![TIE_MS; FETCH_ROWS as usize])).await?;
    let cursor = format!("{}.{TIE_MS}.{CARRIED}", TIE_MS - NUMBERS);
    let json = body_json(get(&fx.router, &format!("{EVENTS_PATH}?cursor={cursor}"), Some(&token)).await?).await?;
    assert_eq!(json.get("tie_overflow"), Some(&Value::from(true)));
    assert_eq!(
        json.get("next_cursor"),
        Some(&Value::from(format!("{}.{}.0", TIE_MS - NUMBERS, TIE_MS - 1)))
    );
    assert!(CARRIED + u32::try_from(PAGE_ROWS)? > MAX_TIE_SKIP);
    Ok(())
}


#[tokio::test]
async fn no_token_and_no_permission_never_reach_the_read() -> TestResult {
    let calls = Calls::default();
    let fx = fixture(memory(&calls, Ok(Vec::new())), clock())?;
    assert_eq!(get(&fx.router, EVENTS_PATH, None).await?.status(), StatusCode::UNAUTHORIZED);
    let nobody = login(&fx.router, NOBODY).await?;
    assert_eq!(get(&fx.router, EVENTS_PATH, Some(&nobody)).await?.status(), StatusCode::FORBIDDEN);
    assert!(lock(&calls).is_empty());
    Ok(())
}


#[tokio::test]
async fn every_failure_has_a_fixed_status_code_and_no_text_of_its_own() -> TestResult {
    let table = [
        (EventsError::Malformed, StatusCode::BAD_GATEWAY, "malformed_reply", None, false),
        (
            EventsError::ReadLimit(LimitKind::Rows),
            StatusCode::UNPROCESSABLE_ENTITY,
            "read_limit",
            Some("rows"),
            false,
        ),
        (
            EventsError::ReadLimit(LimitKind::Bytes),
            StatusCode::UNPROCESSABLE_ENTITY,
            "read_limit",
            Some("bytes"),
            false,
        ),
        (
            EventsError::ReadLimit(LimitKind::Time),
            StatusCode::UNPROCESSABLE_ENTITY,
            "read_limit",
            Some("time"),
            false,
        ),
        (
            EventsError::ProfileChanged(CHANGED),
            StatusCode::SERVICE_UNAVAILABLE,
            "reader_profile_changed",
            None,
            false,
        ),
        (
            EventsError::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "reader_unavailable",
            None,
            true,
        ),
        (EventsError::Refused, StatusCode::BAD_GATEWAY, "reader_refused", None, false),
        (EventsError::Tenant, StatusCode::INTERNAL_SERVER_ERROR, "internal_error", None, false),
        (EventsError::Clock, StatusCode::INTERNAL_SERVER_ERROR, "internal_error", None, false),
        (EventsError::Setup, StatusCode::INTERNAL_SERVER_ERROR, "internal_error", None, false),
        (EventsError::Join, StatusCode::INTERNAL_SERVER_ERROR, "internal_error", None, false),
        (EventsError::BadRequest, StatusCode::BAD_REQUEST, "bad_request", None, false),
    ];
    for (error, status, code, kind, retry) in table {
        let (fx, _calls, token) = served(Err(error.clone())).await?;
        let response = get(&fx.router, EVENTS_PATH, Some(&token)).await?;
        assert_eq!(response.status(), status, "{code}");
        assert_eq!(response.headers().contains_key("retry-after"), retry, "{code}");
        let direct = events_failure(&error);
        assert_eq!(direct.status(), status);
        let json = body_json(response).await?;
        let detail = json.get("error").ok_or("no error")?;
        assert_eq!(detail.get("code"), Some(&Value::from(code)));
        assert_eq!(detail.get("kind").and_then(Value::as_str), kind);
        assert_eq!(
            detail.get("message").and_then(Value::as_str).map(|text| text.contains("narrow")),
            Some(kind.is_some())
        );
        assert!(kind.is_none() || detail.get("message") == Some(&Value::from("narrow the window, then the host or the dataset")));
    }
    Ok(())
}


#[tokio::test]
async fn the_flow_refuses_a_bad_tenant_and_a_bad_clock_before_the_read() -> TestResult {
    let slots = || TextReads(Arc::new(Semaphore::new(0)));
    let calls = Calls::default();
    let read = memory(&calls, Ok(Vec::new()));
    let identity = |tenant: &str| ApiIdentity {
        module: "events".to_owned(),
        tenant: tenant.to_owned(),
        generation: 0,
    };
    assert_eq!(
        events_flow(&identity("-x"), &read, &clock(), &slots(), parse_query(None)).await.err(),
        Some(EventsError::Tenant)
    );
    let broken: NowMsFn = Arc::new(|| -1);
    assert_eq!(
        events_flow(&identity(TENANT), &read, &broken, &slots(), parse_query(None)).await.err(),
        Some(EventsError::Clock)
    );
    assert!(lock(&calls).is_empty());
    assert!(events_flow(&identity(TENANT), &read, &clock(), &slots(), parse_query(None)).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_cancelled_read_task_is_a_fixed_join_error() -> TestResult {
    let handle = tokio::spawn(std::future::pending::<Result<Vec<EventView>, EventsError>>());
    handle.abort();
    assert_eq!(joined(handle.await).err(), Some(EventsError::Join));
    assert_eq!(joined(Ok(Ok(Vec::new()))).map(|rows| rows.len()), Ok(0));
    Ok(())
}


#[test]
fn the_route_needs_events_read_and_is_sensitive_and_documented() -> TestResult {
    let table = events_access();
    assert_eq!(table.keys().collect::<Vec<_>>(), ["GET /events/search", "POST /events/search"]);
    for rule in table.values() {
        assert!(rule.sensitive);
        assert_eq!(
            format!("{:?}", rule.requirement),
            format!("Permission({:?})", core_auth::rbac::PERMISSION_EVENTS_READ)
        );
    }
    let document = serde_json::to_value(events_document())?;
    let path = document.pointer("/paths/~1events~1search").ok_or("no path")?;
    assert!(path.get("get").is_some() && path.get("post").is_some());
    Ok(())
}


fn loopback(password_dir: &tempfile::TempDir, port: u16) -> Result<EventsFn, types::TestError> {
    let password_file = password_dir.path().join("clickhouse.password");
    fixture::private_file(&password_file, b"CH-PASSWORD-1")?;
    let settings = FetchSettings {
        url: format!("http://127.0.0.1:{port}"),
        user: "events".to_owned(),
        password_file,
        ca_file: None,
        timeout_ms: TIMEOUT_MS,
        database: Some("ostyr".to_owned()),
    };
    Ok(clickhouse_backend(Arc::new(move || settings.clone())))
}


#[tokio::test]
async fn the_clickhouse_backend_sends_the_identity_tenant_and_hides_every_server_text() -> TestResult {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let handle = reply(
        listener,
        FAILED,
        "X-ClickHouse-Exception-Message: SERVER-MARKER-5e2b\r\n",
        MARKER.as_bytes().to_vec(),
    );
    let dir = tempfile::tempdir()?;
    let fx = fixture(loopback(&dir, port)?, clock())?;
    let token = login(&fx.router, READER).await?;
    let sink = Sink::default();
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer({
                let held = sink.clone();
                move || held.clone()
            })
            .finish(),
    );
    let _anchor = &*ANCHOR;
    let response = get(&fx.router, &format!("{EVENTS_PATH}?host=web-01"), Some(&token))
        .with_subscriber(dispatch)
        .await?;
    let seen = handle.join().map_err(|_panic| "the stand-in panicked")??;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(seen.contains(&format!("param_tenant={TENANT}")));
    assert!(seen.contains("param_host=web-01"));
    assert!(seen.contains("x-clickhouse-user: events") || seen.contains("X-ClickHouse-User: events"));
    let text = String::from_utf8(serde_json::to_vec(&body_json(response).await?)?)?;
    assert!(!text.contains(MARKER) && !text.contains("CH-PASSWORD-1"));
    let logged = String::from_utf8(lock(&sink.0).clone())?;
    assert!(!logged.contains(MARKER) && !logged.contains("CH-PASSWORD-1"));
    Ok(())
}


#[tokio::test]
async fn an_ip_read_is_one_first_page_with_no_cursor_whatever_the_reply_holds() -> TestResult {
    let (fx, calls, token) = served(Ok(descending(FETCH_ROWS as usize, NOW_MS))).await?;
    let response = get(&fx.router, "/events/search?window=15m&ip=192.0.2.1", Some(&token)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    assert_eq!(json.get("items").and_then(Value::as_array).map(Vec::len), Some(PAGE_ROWS));
    assert_eq!(json.get("next_cursor"), Some(&Value::Null));
    assert_eq!(json.get("tie_overflow"), Some(&Value::from(false)));
    let seen = lock(&calls).clone();
    let (tenant, request) = seen.first().ok_or("no call")?;
    assert_eq!((tenant.as_str(), &request.filter), (TENANT, &on_address("192.0.2.1")));
    let hosted = get(&fx.router, "/events/search?window=15m&ip=192.0.2.1&host=web-01", Some(&token)).await?;
    assert_eq!(hosted.status(), StatusCode::BAD_REQUEST);
    let walked = get(&fx.router, "/events/search?ip=192.0.2.1&cursor=1.2.3", Some(&token)).await?;
    assert_eq!(walked.status(), StatusCode::BAD_REQUEST);
    assert_eq!(lock(&calls).len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_items_carry_the_text_of_the_line_and_the_bytes_left_out() -> TestResult {
    let (fx, _calls, token) = served(Ok(vec![NOW_MS])).await?;
    let json = body_json(get(&fx.router, EVENTS_PATH, Some(&token)).await?).await?;
    let item = json.pointer("/items/0").ok_or("no item")?;
    assert_eq!(item.get("message"), Some(&Value::from(format!("{LINE_MARKER} {NOW_MS}"))));
    assert_eq!(item.get("message_omitted"), Some(&Value::from(OMITTED)));
    Ok(())
}


fn line_of(omitted: &str) -> Vec<u8> {
    let time = (NOW_MS - ROW_BEFORE_MS).to_string();
    let row = serde_json::json!({
        "out_time": time, "out_host": "web-01", "out_host_omitted": "0", "out_kind": "event", "out_kind_omitted": "0",
        "out_category": ["process"], "out_category_omitted": "0", "out_category_cut": "0", "out_action": "start", "out_action_omitted": "0",
        "out_outcome": "success", "out_outcome_omitted": "0", "out_dataset": "linux.journal", "out_dataset_omitted": "0",
        "out_user": "root", "out_user_omitted": "0", "out_source_ip": "", "out_source_ip_omitted": "0",
        "out_destination_ip": "", "out_destination_ip_omitted": "0", "out_destination_port": "0",
        "out_process": "sudo", "out_process_omitted": "0", "out_ingested": "0", "out_message": LINE_MARKER, "out_message_omitted": omitted
    });
    format!("{row}\n").into_bytes()
}


#[tokio::test]
async fn the_text_of_a_line_reaches_the_reader_and_no_log_at_trace_nor_the_audit() -> TestResult {
    for (omitted, status, shown) in [("0", StatusCode::OK, true), ("x", StatusCode::BAD_GATEWAY, false)] {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        let handle = reply(listener, "200 OK", "", line_of(omitted));
        let dir = tempfile::tempdir()?;
        let fx = fixture(loopback(&dir, port)?, clock())?;
        let token = login(&fx.router, READER).await?;
        let sink = Sink::default();
        let held = sink.clone();
        let dispatch = Dispatch::new(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(move || held.clone())
                .finish(),
        );
        LazyLock::force(&ANCHOR);
        let asked = async {
            tracing::error!("log probe");
            get(&fx.router, EVENTS_PATH, Some(&token)).await
        };
        let response = asked.with_subscriber(dispatch).await?;
        handle.join().map_err(|_panic| "the stand-in panicked")??;
        assert_eq!(response.status(), status);
        let text = body_json(response).await?.to_string();
        assert_eq!(text.contains(LINE_MARKER), shown);
        let logged = String::from_utf8(lock(&sink.0).clone())?;
        assert!(logged.contains("log probe") && !logged.contains(LINE_MARKER), "{logged}");
        let audit = std::fs::read_to_string(fx._dir.path().join("audit.log"))?;
        assert!(!audit.is_empty() && !audit.contains(LINE_MARKER));
    }
    Ok(())
}


const HANG_GUARD: Duration = Duration::from_secs(60);


const SEARCHED: &str = "SEARCHED-MARKER-2f8e";


async fn search(router: &Router, token: Option<&str>, body: impl Into<Body>) -> Result<Response, types::TestError> {
    call(router, "POST", EVENTS_PATH, token, body.into()).await
}


#[tokio::test]
async fn a_posted_search_reaches_the_read_whole_and_a_cursor_keeps_its_filter() -> TestResult {
    let (fx, calls, token) = served(Ok(descending(FETCH_ROWS as usize, NOW_MS))).await?;
    let first = search(
        &fx.router,
        Some(&token),
        r#"{"window":"15m","host":"web-01","dataset":"linux.exec","text":"abc"}"#,
    )
    .await?;
    assert_eq!(first.status(), StatusCode::OK);
    let json = body_json(first).await?;
    let next = json.get("next_cursor").and_then(Value::as_str).ok_or("no cursor")?;
    let more = format!(r#"{{"cursor":"{next}","host":"web-01","dataset":"linux.exec","text":"abc"}}"#);
    assert_eq!(search(&fx.router, Some(&token), more).await?.status(), StatusCode::OK);
    let expected = Filter {
        dataset: Some("linux.exec".to_owned()),
        text: Some("abc".to_owned()),
        ..on_host("web-01")
    };
    let seen = lock(&calls).clone();
    assert_eq!(seen.len(), MAX_TEXT_READS);
    assert!(seen.iter().all(|(tenant, request)| tenant == TENANT && request.filter == expected));
    assert_eq!(seen.last().map(|(_, request)| request.cursor.skip), Some(1));
    Ok(())
}


#[tokio::test]
async fn a_search_is_refused_before_any_read_when_it_is_too_long_malformed_or_in_the_url() -> TestResult {
    let (fx, calls, token) = served(Ok(Vec::new())).await?;
    let padded = |size: usize| format!("{:<size$}", r#"{"text":"abc"}"#);
    for body in [padded(MAX_SEARCH_BYTES + 1), String::new(), r#"{"text":"abc","tenant":"b"}"#.to_owned()] {
        assert_eq!(search(&fx.router, Some(&token), body).await?.status(), StatusCode::BAD_REQUEST);
    }
    let in_url = format!("{EVENTS_PATH}?text={SEARCHED}");
    let posted = call(&fx.router, "POST", &in_url, Some(&token), Body::from(r#"{"text":"abc"}"#)).await?;
    assert_eq!(posted.status(), StatusCode::BAD_REQUEST);
    assert_eq!(get(&fx.router, &in_url, Some(&token)).await?.status(), StatusCode::BAD_REQUEST);
    let by_source = get(&fx.router, &format!("{EVENTS_PATH}?dataset=linux.exec"), Some(&token)).await?;
    assert_eq!(by_source.status(), StatusCode::BAD_REQUEST);
    assert!(lock(&calls).is_empty());
    assert_eq!(search(&fx.router, Some(&token), padded(MAX_SEARCH_BYTES)).await?.status(), StatusCode::OK);
    let audit = std::fs::read_to_string(fx._dir.path().join("audit.log"))?;
    assert!(audit.contains("POST /events/search") && !audit.contains(SEARCHED));
    Ok(())
}


#[tokio::test]
async fn a_posted_search_needs_a_session_and_the_permission() -> TestResult {
    let calls = Calls::default();
    let fx = fixture(memory(&calls, Ok(Vec::new())), clock())?;
    assert_eq!(search(&fx.router, None, "{}").await?.status(), StatusCode::UNAUTHORIZED);
    let nobody = login(&fx.router, NOBODY).await?;
    assert_eq!(search(&fx.router, Some(&nobody), "{}").await?.status(), StatusCode::FORBIDDEN);
    assert!(lock(&calls).is_empty());
    Ok(())
}


/// A read of a text says it has begun, then waits for a place in `gate`; any other read answers at once.
fn gated(gate: &Arc<Semaphore>) -> (EventsFn, UnboundedReceiver<()>) {
    let (begun, seen) = unbounded_channel();
    let held = Arc::clone(gate);
    let read: EventsFn = Arc::new(move |_scope, request| {
        let place = Arc::clone(&held);
        let told = begun.send(()).map_err(|_closed| EventsError::Join);
        Box::pin(async move {
            told?;
            if request.filter.text.is_some() {
                place.acquire().await.map_err(|_closed| EventsError::Join)?.forget();
            }
            Ok(Vec::new())
        })
    });
    (read, seen)
}


async fn only_two_texts_at_once(leaves: bool) -> TestResult {
    let gate = Arc::new(Semaphore::new(0));
    let (read, mut begun) = gated(&gate);
    let fx = fixture(read, clock())?;
    let token = login(&fx.router, READER).await?;
    let body = r#"{"text":"abc"}"#;
    let running: Vec<_> = (0..MAX_TEXT_READS)
        .map(|_| {
            let (router, bearer) = (fx.router.clone(), token.clone());
            spawn_local(async move { search(&router, Some(&bearer), body).await.map(|response| response.status()) })
        })
        .collect();
    for _ in 0..MAX_TEXT_READS {
        begun.recv().await.ok_or("no read")?;
    }
    if leaves {
        running.iter().for_each(tokio::task::JoinHandle::abort);
        for left in running {
            assert!(left.await.is_err_and(|error| error.is_cancelled()));
        }
        assert_eq!(search(&fx.router, Some(&token), body).await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    } else {
        let third = search(&fx.router, Some(&token), body).await?;
        assert_eq!(third.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(third.headers().contains_key("retry-after"));
        assert!(begun.try_recv().is_err());
        assert_eq!(get(&fx.router, EVENTS_PATH, Some(&token)).await?.status(), StatusCode::OK);
        let by_source = search(&fx.router, Some(&token), r#"{"dataset":"linux.exec"}"#).await?;
        assert_eq!(by_source.status(), StatusCode::OK);
        gate.add_permits(MAX_TEXT_READS + 1);
        for finished in running {
            assert_eq!(finished.await??, StatusCode::OK);
        }
        assert_eq!(search(&fx.router, Some(&token), body).await?.status(), StatusCode::OK);
    }
    Ok(())
}


#[tokio::test]
async fn a_third_search_of_a_text_is_refused_at_once_and_a_page_without_one_is_served() -> TestResult {
    LocalSet::new().run_until(timeout(HANG_GUARD, only_two_texts_at_once(false))).await?
}


#[tokio::test]
async fn a_client_that_leaves_does_not_free_the_place_of_its_search() -> TestResult {
    LocalSet::new().run_until(timeout(HANG_GUARD, only_two_texts_at_once(true))).await?
}


#[tokio::test]
async fn a_searched_text_is_in_no_reply_no_log_at_trace_and_no_audit() -> TestResult {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let port = listener.local_addr()?.port();
    let handle = reply(listener, FAILED, "X-ClickHouse-Exception-Code: 307\r\n", SEARCHED.as_bytes().to_vec());
    let dir = tempfile::tempdir()?;
    let fx = fixture(loopback(&dir, port)?, clock())?;
    let token = login(&fx.router, READER).await?;
    let sink = Sink::default();
    let held = sink.clone();
    let dispatch = Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || held.clone())
            .finish(),
    );
    LazyLock::force(&ANCHOR);
    let asked = async {
        tracing::error!("log probe");
        let stopped = search(&fx.router, Some(&token), format!(r#"{{"text":"{SEARCHED}"}}"#)).await?;
        let refused = search(&fx.router, Some(&token), format!(r#"{{"text":"{SEARCHED}","{SEARCHED}":1}}"#)).await?;
        Ok::<_, types::TestError>((stopped, refused))
    };
    let (stopped, refused) = asked.with_subscriber(dispatch).await?;
    assert!(handle.join().map_err(|_panic| "the stand-in panicked")??.contains(SEARCHED));
    assert_eq!(
        (stopped.status(), refused.status()),
        (StatusCode::UNPROCESSABLE_ENTITY, StatusCode::BAD_REQUEST)
    );
    for response in [stopped, refused] {
        assert!(!body_json(response).await?.to_string().contains(SEARCHED));
    }
    let logged = String::from_utf8(lock(&sink.0).clone())?;
    assert!(
        logged.contains("log probe") && logged.contains("read_limit") && !logged.contains(SEARCHED),
        "{logged}"
    );
    let audit = std::fs::read_to_string(fx._dir.path().join("audit.log"))?;
    assert!(audit.contains("POST /events/search") && !audit.contains(SEARCHED));
    Ok(())
}
