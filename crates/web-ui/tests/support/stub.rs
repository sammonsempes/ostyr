use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::net::TcpListener;
use web_ui::api::{POSTURE_LIMIT, POSTURE_TEXT_BYTES, POSTURE_UID_BYTES};


pub const ID_LENGTH: usize = 64;


pub const SUMMARY_COUNT: u32 = 3;


pub const TOKEN: &str = "tok-alice";


pub const LEAK: &str = "API-LEAK-TEXT";


pub const FIRST_CURSOR: &str = "abc_-=";


pub const OVERSIZE_BYTES: usize = 1_100_000;


pub const CHUNK_COUNT: usize = 40_000;


pub const MANY_ITEMS: usize = 101;


pub const MANY_ENTRIES: usize = 70;


pub const MANY_EVENTS: usize = 60;


pub const LONG_TITLE_CHARS: usize = 300;


pub const HOSTILE: &str = "<script>alert(1)</script>\"'</td>&amp;";


#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    Hostile,
    Oversize,
    Chunked,
    TooMany,
    BadSeverity,
    BadId,
    BadCursor,
    Status(StatusCode),
    UnreadableAlert,
    Oversize422,
    StoredValue,
    PostureWorst,
}


#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReadFault {
    Status(StatusCode),
    Hang,
}


pub const LOCK_AFTER: u32 = 3;


pub struct StubState {
    pub forwarded: Mutex<Vec<Option<String>>>,
    pub failures: Mutex<BTreeMap<String, u32>>,
    pub logged_out: Mutex<Vec<String>>,
    pub mode: Mutex<Mode>,
    pub logouts: AtomicUsize,
    pub logins: AtomicUsize,
    pub details: AtomicUsize,
    pub case_paths: Mutex<Vec<String>>,
    pub asset_paths: Mutex<Vec<String>>,
    pub risk_paths: Mutex<Vec<String>>,
    pub cert_paths: Mutex<Vec<String>>,
    pub hunt_paths: Mutex<Vec<String>>,
    pub events_paths: Mutex<Vec<String>>,
    pub events_items: Mutex<Option<Vec<Value>>>,
    pub events_bodies: Mutex<Vec<String>>,
    pub events_planted: Mutex<Option<(StatusCode, Value)>>,
    pub state_paths: Mutex<Vec<String>>,
    pub vuln_paths: Mutex<Vec<String>>,
    pub vuln_reply: Mutex<Option<Value>>,
    pub machines_reply: Mutex<Option<(StatusCode, Value)>>,
    pub machines_calls: AtomicUsize,
    pub state_replies: Mutex<BTreeMap<String, (StatusCode, Value)>>,
    pub dhcp_paths: Mutex<Vec<String>>,
    pub posture_paths: Mutex<Vec<String>>,
    pub shell_paths: Mutex<Vec<String>>,
    pub desktop_paths: Mutex<Vec<String>>,
    pub deployment_paths: Mutex<Vec<String>>,
    pub deployment_reply: Mutex<Option<(StatusCode, String)>>,
    pub desktop_create_reply: Mutex<Option<String>>,
    pub desktop_open_reply: Mutex<Option<(StatusCode, String)>>,
    pub oncall_paths: Mutex<Vec<String>>,
    pub oncall_state: Mutex<Option<String>>,
    pub report_paths: Mutex<Vec<String>>,
    pub playbook_paths: Mutex<Vec<String>>,
    pub playbook_reply: Mutex<Option<String>>,
    pub writes: Mutex<Vec<String>>,
    pub requests: AtomicUsize,
    pub conflict: Mutex<Option<String>>,
    pub last_query: Mutex<String>,
    pub read_fault: Mutex<Option<ReadFault>>,
    pub stored: AtomicBool,
    pub cases_after: Mutex<HashMap<String, Value>>,
    pub triage: Mutex<Option<Value>>,
    pub folded: Mutex<Value>,
    pub linked: Mutex<Vec<String>>,
    pub link_paths: Mutex<Vec<String>>,
    pub groups_reply: Mutex<Option<Value>>,
    pub group_paths: Mutex<Vec<String>>,
    pub links_reply: Mutex<Option<Value>>,
    pub links_fault: Mutex<Option<StatusCode>>,
    pub observables: Mutex<Vec<Value>>,
    pub observables_reply: Mutex<Option<Value>>,
    pub observables_fault: Mutex<Option<StatusCode>>,
    pub status_body: Mutex<Option<String>>,
}


pub struct Stub {
    pub address: SocketAddr,
    pub state: Arc<StubState>,
}


pub fn id_of(fill: char) -> String {
    fill.to_string().repeat(ID_LENGTH)
}


pub fn alert(id: &str, title: &str) -> Value {
    json!({
        "id": id, "rule_id": "rule-1", "rule_title": title, "severity": "high",
        "event_time": "2026-11-10T10:00:00Z", "created": "2026-11-10T10:00:05Z",
        "host_name": "srv-1", "user_name": null, "event_ids": ["ev-1", "ev-2"],
        "summary": {"count": SUMMARY_COUNT, "note": "text"}, "summary_truncated": false
    })
}


pub fn hostile_alert(id: &str) -> Value {
    let long = "t".repeat(LONG_TITLE_CHARS);
    let summary: serde_json::Map<String, Value> = (0..MANY_ENTRIES).map(|index| (format!("k{index:03}{HOSTILE}"), json!(HOSTILE))).collect();
    let events: Vec<String> = (0..MANY_EVENTS).map(|index| format!("e{index}{HOSTILE}")).collect();
    json!({
        "id": id, "rule_id": HOSTILE, "rule_title": format!("{HOSTILE}\u{202e}{long}"), "severity": "critical",
        "event_time": HOSTILE, "created": HOSTILE, "host_name": HOSTILE, "user_name": HOSTILE,
        "event_ids": events, "summary": summary, "summary_truncated": true
    })
}


pub fn page(items: Vec<Value>, next: Option<&str>) -> Value {
    json!({ "items": items, "next_cursor": next })
}


pub fn authorised(headers: &HeaderMap) -> bool {
    headers
        .get("authorization")
        .is_some_and(|value| value.as_bytes().starts_with(b"Bearer tok-"))
}


pub fn mode_of(state: &StubState) -> Mode {
    *state.mode.lock().unwrap_or_else(PoisonError::into_inner)
}


pub fn error_reply(status: StatusCode) -> Response {
    (status, Json(json!({"error": {"code": "x", "message": LEAK}}))).into_response()
}


pub const NO_SOURCE: &str = "none";


pub fn note_forwarded(state: &StubState, headers: &HeaderMap) -> String {
    let seen = headers.get("forwarded").and_then(|value| value.to_str().ok()).map(str::to_owned);
    state.forwarded.lock().unwrap_or_else(PoisonError::into_inner).push(seen.clone());
    seen.unwrap_or_else(|| NO_SOURCE.to_owned())
}


pub fn locked(state: &StubState, source: &str) -> bool {
    state
        .failures
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(source)
        .is_some_and(|count| *count >= LOCK_AFTER)
}


pub fn fail_login(state: &StubState, source: &str) -> Response {
    *state
        .failures
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(source.to_owned())
        .or_insert(0) += 1;
    error_reply(StatusCode::UNAUTHORIZED)
}


pub fn login_reply(state: &StubState, source: &str, attempt: usize, username: &str, password: &str) -> Response {
    match (username, password) {
        ("alice", "secret") => Json(json!({"token": TOKEN, "token_type": "bearer"})).into_response(),
        ("Alice", "secret") => Json(json!({"token": format!("tok-upper-{attempt}"), "token_type": "bearer"})).into_response(),
        ("multi", "secret") => Json(json!({"token": format!("tok-multi-{attempt}"), "token_type": "bearer"})).into_response(),
        ("mfa", _) => error_reply(StatusCode::UNAUTHORIZED),
        ("enrol", _) => error_reply(StatusCode::FORBIDDEN),
        ("shape", _) => error_reply(StatusCode::BAD_REQUEST),
        ("limited", _) => error_reply(StatusCode::TOO_MANY_REQUESTS),
        ("broken", _) => error_reply(StatusCode::INTERNAL_SERVER_ERROR),
        ("spacey", _) => Json(json!({"token": "a b", "token_type": "bearer"})).into_response(),
        ("garbage", _) => "not json".into_response(),
        _ => fail_login(state, source),
    }
}


pub async fn login_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let source = note_forwarded(&state, &headers);
    let attempt = state.logins.fetch_add(1, Ordering::SeqCst);
    let username = body.get("username").and_then(Value::as_str).unwrap_or("");
    let password = body.get("password").and_then(Value::as_str).unwrap_or("");
    if locked(&state, &source) {
        error_reply(StatusCode::TOO_MANY_REQUESTS)
    } else {
        login_reply(&state, &source, attempt, username, password)
    }
}


pub async fn logout_handler(State(state): State<Arc<StubState>>, headers: HeaderMap) -> Response {
    note_forwarded(&state, &headers);
    let bearer = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    state.logged_out.lock().unwrap_or_else(PoisonError::into_inner).push(bearer);
    state.logouts.fetch_add(1, Ordering::SeqCst);
    match mode_of(&state) {
        Mode::Status(status) => error_reply(status),
        _ => Json(json!({})).into_response(),
    }
}


pub fn stream_body() -> Body {
    Body::from_stream(tokio_stream::iter(
        (0..CHUNK_COUNT).map(|_| Ok::<Bytes, Infallible>(Bytes::from_static(b" "))),
    ))
}


/// The alert plus the keys a test put in `folded`; the untouched stub answers like a core-api that never sends them.
pub fn folded_alert(state: &StubState, id: &str, title: &str) -> Value {
    merged(alert(id, title), state.folded.lock().unwrap_or_else(PoisonError::into_inner).clone())
}


pub async fn alerts_handler(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
    uri: axum::http::Uri,
) -> Response {
    note_forwarded(&state, &headers);
    *state.last_query.lock().unwrap_or_else(PoisonError::into_inner) = uri.query().unwrap_or("").to_owned();
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::UnreadableAlert | Mode::Oversize422 => error_reply(StatusCode::UNPROCESSABLE_ENTITY),
            Mode::StoredValue => stored_value_reply(),
            Mode::Hostile => Json(page(vec![hostile_alert(&id_of('a'))], None)).into_response(),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::PostureWorst => error_reply(StatusCode::NOT_IMPLEMENTED),
            Mode::Chunked => stream_body().into_response(),
            Mode::TooMany => Json(page((0..MANY_ITEMS).map(|_| alert(&id_of('a'), "t")).collect(), None)).into_response(),
            Mode::BadSeverity => {
                let mut broken = alert(&id_of('a'), "t");
                broken.get_mut("severity").iter_mut().for_each(|slot| **slot = json!("urgent"));
                Json(page(vec![broken], None)).into_response()
            }
            Mode::BadId => Json(page(vec![alert("short", "t")], None)).into_response(),
            Mode::BadCursor => Json(page(vec![alert(&id_of('a'), "t")], Some("a b"))).into_response(),
            Mode::Normal => match query.get("cursor").map(String::as_str) {
                None => Json(page(
                    vec![folded_alert(&state, &id_of('a'), "Brute force"), alert(&id_of('b'), "Malware")],
                    Some(FIRST_CURSOR),
                ))
                .into_response(),
                Some(FIRST_CURSOR) => Json(page(vec![alert(&id_of('c'), "Beacon")], None)).into_response(),
                Some(_) => error_reply(StatusCode::BAD_REQUEST),
            },
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn detail_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    state.details.fetch_add(1, Ordering::SeqCst);
    note_forwarded(&state, &headers);
    let fault = *state.read_fault.lock().unwrap_or_else(PoisonError::into_inner);
    let stored = state.stored.load(Ordering::SeqCst);
    if authorised(&headers) {
        match mode_of(&state) {
            _ if stored && matches!(fault, Some(ReadFault::Status(_))) => error_reply(match fault {
                Some(ReadFault::Status(status)) => status,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            }),
            Mode::Status(status) => error_reply(status),
            Mode::Hostile => Json(hostile_alert(&id)).into_response(),
            Mode::BadId => Json(alert(&id_of('f'), "t")).into_response(),
            _ if id == id_of('d') => error_reply(StatusCode::NOT_FOUND),
            _ => {
                let triage = state.triage.lock().unwrap_or_else(PoisonError::into_inner).clone().unwrap_or(Value::Null);
                Json(merged(folded_alert(&state, &id, "Brute force"), json!({ "triage": triage }))).into_response()
            }
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub fn triage_view(status: &str, note: &Value, version: i64) -> Value {
    json!({"status": status, "actor": "alice", "note": note, "updated_at": "2026-11-22T08:00:00Z", "version": version})
}


pub async fn triage_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    note_forwarded(&state, &headers);
    note_write(&state, format!("/alerts/{id}/triage"), &body);
    if authorised(&headers) {
        write_failure(&state).unwrap_or_else(|| {
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let status = parsed.get("status").and_then(Value::as_str).unwrap_or("closed");
            let version = parsed.get("version").and_then(Value::as_i64).unwrap_or(0) + 1;
            let view = triage_view(status, parsed.get("note").unwrap_or(&Value::Null), version);
            state.stored.store(true, Ordering::SeqCst);
            *state.triage.lock().unwrap_or_else(PoisonError::into_inner) = Some(view.clone());
            Json(view).into_response()
        })
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const LONG_CASE_ID_CHARS: usize = 129;


pub const ALERT_COUNT: u32 = SUMMARY_COUNT + SUMMARY_COUNT;


pub const HUGE_TITLE_CHARS: usize = 10_000;


pub const MANY_TASKS: usize = 70;


pub const CASE_CREATED: i64 = 1_700_000_000;


pub const FAR_FUTURE: i64 = i64::MAX;


pub const BEFORE_YEAR_ZERO: i64 = -100_000_000_000;


pub fn case(id: &str, title: &str, status: &str) -> Value {
    json!({
        "id": id, "title": title, "severity": "high", "status": status, "assignee": "bob", "case_type": null,
        "created_at": CASE_CREATED, "updated_at": CASE_CREATED, "version": 1,
        "counts": {"tasks": 0, "observables": SUMMARY_COUNT, "comments": 0, "history": 0, "alerts": ALERT_COUNT}
    })
}


pub fn merged(base: Value, extra: Value) -> Value {
    Value::Object(
        base.as_object()
            .into_iter()
            .chain(extra.as_object())
            .flat_map(|fields| fields.iter().map(|(name, value)| (name.clone(), value.clone())))
            .collect(),
    )
}


pub fn case_detail(id: &str, title: &str, status: &str) -> Value {
    merged(
        case(id, title, status),
        json!({
            "description": "Initial description", "resolution": "benign", "template": "phishing",
            "tasks": [{"title": "Isolate host", "status": "in_progress", "due": CASE_CREATED, "log": []}]
        }),
    )
}


pub fn hostile_cases() -> Vec<Value> {
    let huge = "h".repeat(HUGE_TITLE_CHARS);
    let hostile_title = format!("{HOSTILE}\u{202e}\"><img src=x></style>{huge}");
    vec![
        case("case-1", &format!("{HOSTILE}\u{202e}\"><img src=x></style>{huge}"), "weird"),
        merged(case("../x", &hostile_title, "new"), json!({"assignee": HOSTILE})),
        case("-x", "dash", "closed"),
        case(&"i".repeat(LONG_CASE_ID_CHARS), &hostile_title, "new"),
        case("a/b", "slash", "new"),
        case("%2e%2e", "encoded", "new"),
        case("line\nfeed", "newline", "new"),
    ]
}


pub fn hostile_detail(id: &str) -> Value {
    let tasks: Vec<Value> = (0..MANY_TASKS)
        .map(|index| json!({"title": format!("task{index}{HOSTILE}"), "status": "odd", "due": FAR_FUTURE, "log": []}))
        .collect();
    merged(
        case_detail(id, HOSTILE, "weird"),
        json!({
            "description": format!("{HOSTILE}\u{202e}"), "resolution": "mystery", "template": format!("{HOSTILE}\u{202e}"), "tasks": tasks, "severity": "urgent",
            "assignee": format!("{HOSTILE}\u{202e}"), "case_type": format!("{HOSTILE}\u{202e}"),
            "created_at": BEFORE_YEAR_ZERO, "updated_at": FAR_FUTURE
        }),
    )
}


pub async fn cases_handler(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
    uri: axum::http::Uri,
) -> Response {
    note_forwarded(&state, &headers);
    state.case_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Hostile => Json(page(hostile_cases(), None)).into_response(),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(page((0..MANY_ITEMS).map(|_| case("c", "t", "new")).collect(), None)).into_response(),
            Mode::BadCursor => Json(page(vec![case("c", "t", "new")], Some("a b"))).into_response(),
            Mode::Normal => match query.get("cursor").map(String::as_str) {
                None => Json(page(
                    vec![case("case-1", "Phishing wave", "new"), case("case-2", "Ransomware", "in_progress")],
                    Some(FIRST_CURSOR),
                ))
                .into_response(),
                Some(FIRST_CURSOR) => Json(page(vec![case("case-3", "Old case", "closed")], None)).into_response(),
                Some(_) => error_reply(StatusCode::BAD_REQUEST),
            },
            _ => Json(page(vec![], None)).into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn case_detail_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    note_forwarded(&state, &headers);
    state
        .case_paths
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(format!("/cases/{id}"));
    let fault = *state.read_fault.lock().unwrap_or_else(PoisonError::into_inner);
    let stored = state.stored.load(Ordering::SeqCst);
    if stored && fault == Some(ReadFault::Hang) {
        std::future::pending::<()>().await;
    }
    if authorised(&headers) {
        match (mode_of(&state), fault) {
            (_, Some(ReadFault::Status(status))) if stored => error_reply(status),
            (Mode::Status(status), _) => error_reply(status),
            (Mode::Hostile, _) => Json(hostile_detail(&id)).into_response(),
            (Mode::Oversize, _) => "x".repeat(OVERSIZE_BYTES).into_response(),
            (Mode::BadId, _) => Json(case_detail("other", "t", "new")).into_response(),
            _ if id == "missing" => error_reply(StatusCode::NOT_FOUND),
            _ => {
                let after = state.cases_after.lock().unwrap_or_else(PoisonError::into_inner).get(&id).cloned();
                Json(after.unwrap_or_else(|| case_detail(&id, "Phishing wave", status_of(&id)))).into_response()
            }
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const RAW_CONFLICT: &str = "raw";


pub fn status_of(id: &str) -> &'static str {
    if id.ends_with("-new") {
        "new"
    } else if id.ends_with("-closed") {
        "closed"
    } else {
        "in_progress"
    }
}


pub fn conflict_reply(code: &str) -> Response {
    if code == RAW_CONFLICT {
        (StatusCode::CONFLICT, "not json").into_response()
    } else {
        (StatusCode::CONFLICT, Json(json!({"error": {"code": code, "message": LEAK}}))).into_response()
    }
}


pub fn note_write(state: &StubState, path: String, body: &Bytes) {
    state
        .writes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(format!("{path} {}", String::from_utf8_lossy(body)));
}


pub fn write_failure(state: &StubState) -> Option<Response> {
    let conflict = state.conflict.lock().unwrap_or_else(PoisonError::into_inner).clone();
    match (conflict, mode_of(state)) {
        (Some(code), _) => Some(conflict_reply(&code)),
        (None, Mode::Status(status)) => Some(error_reply(status)),
        _ => None,
    }
}


pub fn action_reply(id: &str, body: &Value) -> Value {
    let status = match body.get("action").and_then(Value::as_str) {
        Some("close") => "closed",
        _ => "in_progress",
    };
    merged(
        case_detail(id, "Phishing wave", status),
        json!({"resolution": body.get("resolution").cloned().unwrap_or(Value::Null)}),
    )
}


pub async fn case_action_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    note_forwarded(&state, &headers);
    note_write(&state, format!("/cases/{id}/actions"), &body);
    if authorised(&headers) {
        write_failure(&state).unwrap_or_else(|| {
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let reply_id = if mode_of(&state) == Mode::BadId { "other" } else { id.as_str() };
            let after = action_reply(reply_id, &parsed);
            state
                .cases_after
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(id.clone(), after.clone());
            Json(after).into_response()
        })
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub fn hostile_author() -> Value {
    json!(format!("\"><img src=x>\u{202e}{}", "a".repeat(HUGE_TITLE_CHARS)))
}


pub async fn case_comment_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    note_forwarded(&state, &headers);
    note_write(&state, format!("/cases/{id}/comments"), &body);
    if authorised(&headers) {
        write_failure(&state).unwrap_or_else(|| {
            state.stored.store(true, Ordering::SeqCst);
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let (author, text) = match mode_of(&state) {
                Mode::Hostile => (hostile_author(), json!(format!("{HOSTILE}\u{202e}"))),
                _ => (json!("alice"), parsed.get("text").cloned().unwrap_or(Value::Null)),
            };
            (StatusCode::CREATED, Json(json!({"author": author, "at": CASE_CREATED, "text": text}))).into_response()
        })
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub fn link_item(alert_id: &str) -> Value {
    json!({"alert_id": alert_id, "linked_by": "alice", "linked_at": CASE_CREATED})
}


pub async fn links_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, RawQuery(query): RawQuery) -> Response {
    note_forwarded(&state, &headers);
    state
        .link_paths
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(format!("/cases/{id}/alerts?{}", query.unwrap_or_else(String::new)));
    let fault = *state.links_fault.lock().unwrap_or_else(PoisonError::into_inner);
    let forged = state.links_reply.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if !authorised(&headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if let Some(status) = fault {
        error_reply(status)
    } else if let Some(reply) = forged {
        Json(reply).into_response()
    } else {
        let items: Vec<Value> = state
            .linked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|alert| link_item(alert))
            .collect();
        Json(json!({"items": items, "next_cursor": null})).into_response()
    }
}


pub async fn link_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    note_forwarded(&state, &headers);
    note_write(&state, format!("/cases/{id}/alerts"), &body);
    if authorised(&headers) {
        write_failure(&state).unwrap_or_else(|| {
            state.stored.store(true, Ordering::SeqCst);
            let alert = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|parsed| parsed.get("alert_id").and_then(Value::as_str).map(str::to_owned));
            match alert {
                Some(alert_id) => {
                    let mut linked = state.linked.lock().unwrap_or_else(PoisonError::into_inner);
                    let added = !linked.contains(&alert_id);
                    if added {
                        linked.push(alert_id.clone());
                    }
                    (
                        if added { StatusCode::CREATED } else { StatusCode::OK },
                        Json(json!({"alert_id": alert_id})),
                    )
                        .into_response()
                }
                None => error_reply(StatusCode::BAD_REQUEST),
            }
        })
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub fn seen_item(stored: &Value) -> Value {
    merged(stored.clone(), json!({"seen_in": ["case-2"], "seen_in_truncated": false}))
}


pub async fn observables_handler(State(state): State<Arc<StubState>>, headers: HeaderMap) -> Response {
    note_forwarded(&state, &headers);
    let fault = *state.observables_fault.lock().unwrap_or_else(PoisonError::into_inner);
    let forged = state.observables_reply.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if !authorised(&headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if let Some(status) = fault {
        error_reply(status)
    } else if let Some(reply) = forged {
        Json(reply).into_response()
    } else {
        let items: Vec<Value> = state
            .observables
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(seen_item)
            .collect();
        Json(json!({"items": items})).into_response()
    }
}


pub async fn observable_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    note_forwarded(&state, &headers);
    note_write(&state, format!("/cases/{id}/observables"), &body);
    if authorised(&headers) {
        write_failure(&state).unwrap_or_else(|| {
            state.stored.store(true, Ordering::SeqCst);
            let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let mut stored = state.observables.lock().unwrap_or_else(PoisonError::into_inner);
            let present = stored
                .iter()
                .any(|held| held.get("kind") == parsed.get("kind") && held.get("value") == parsed.get("value"));
            if !present {
                stored.push(parsed.clone());
            }
            let status = if present { StatusCode::OK } else { StatusCode::CREATED };
            (status, Json(merged(parsed, json!({"already_present": present})))).into_response()
        })
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn status_incident_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, body: Bytes) -> Response {
    note_forwarded(&state, &headers);
    note_write(&state, "/status/incidents".to_owned(), &body);
    let custom = state.status_body.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if !authorised(&headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if let Some(failure) = write_failure(&state) {
        failure
    } else if let Some(text) = custom {
        (StatusCode::CREATED, text).into_response()
    } else {
        (StatusCode::CREATED, Json(json!({"id": 1, "version": 0}))).into_response()
    }
}


pub const ODD_ASSET_ID: &str = "serial:A/B?c#d %e \u{e9}";


pub const ASSET_KEYS: u32 = 2;


pub const ASSET_ATTRIBUTES: u32 = 4;


pub const BIG_ASSET: &str = "big";


pub const BIG_VALUE_BYTES: usize = 4096;


pub const BIG_ATTRIBUTES: usize = 500;


pub const MANY_ATTRIBUTES: usize = 501;


pub fn asset(id: &str, kind: &str) -> Value {
    json!({"id": id, "kind": kind, "lifecycle": "active", "version": 1, "counts": {"keys": ASSET_KEYS, "attributes": ASSET_ATTRIBUTES, "open_conflicts": 1}})
}


pub fn asset_detail(id: &str, attributes: Vec<Value>, truncated: bool) -> Value {
    merged(
        asset(id, "server"),
        json!({
            "keys": [{"key": "serial", "value": "A1"}, {"key": "hostname", "value": "srv-1"}],
            "attributes": attributes, "truncated": truncated
        }),
    )
}


pub fn attribute(name: &str, value: &str) -> Value {
    json!({"name": name, "value": value, "source": "agent"})
}


pub fn hostile_assets() -> Vec<Value> {
    vec![
        asset(&format!("a{HOSTILE}"), "kind"),
        asset("gap:victim\u{e0041}", "server"),
        asset("gap:\u{61c}mitciv", "server"),
        asset("gap:\u{115f}x", "server"),
        asset("gap:\u{2800}x", "server"),
        asset("gap:\u{ffa0}x", "server"),
        asset("gap:\u{180e}x", "server"),
        asset("gap:victim", &format!("{HOSTILE}\u{202e}kind")),
        asset("gap:kind-tag", "k\u{e0041}"),
        asset("gap:kept", "server"),
    ]
}


pub fn hostile_asset_detail(id: &str) -> Value {
    let huge = "v".repeat(BIG_VALUE_BYTES);
    merged(
        asset_detail(
            id,
            vec![
                attribute(
                    HOSTILE,
                    &format!("{HOSTILE}\u{202e}\u{e0041}\u{61c}\u{115f}\u{2800}\u{ffa0}\u{180e}{huge}"),
                ),
                attribute("name", "<script>alert(2)</script>"),
            ],
            false,
        ),
        json!({"kind": format!("{HOSTILE}\u{202e}"), "keys": [{"key": HOSTILE, "value": format!("{HOSTILE}\u{202e}")}]}),
    )
}


pub async fn assets_handler(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
    Query(query): Query<BTreeMap<String, String>>,
    uri: axum::http::Uri,
) -> Response {
    note_forwarded(&state, &headers);
    state.asset_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Hostile => Json(page(hostile_assets(), None)).into_response(),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(page((0..MANY_ITEMS).map(|_| asset("c", "t")).collect(), None)).into_response(),
            Mode::BadCursor => Json(page(vec![asset("c", "t")], Some("a b"))).into_response(),
            Mode::BadId => Json(page(vec![asset("a\u{202e}b", "t")], None)).into_response(),
            Mode::Normal => match query.get("cursor").map(String::as_str) {
                None => Json(page(vec![asset("srv-1", "server"), asset(ODD_ASSET_ID, "switch")], Some(FIRST_CURSOR))).into_response(),
                Some(FIRST_CURSOR) => Json(page(vec![asset("srv-3", "laptop")], None)).into_response(),
                Some(_) => error_reply(StatusCode::BAD_REQUEST),
            },
            _ => Json(page(vec![], None)).into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn asset_detail_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    {
        let mut seen = state.asset_paths.lock().unwrap_or_else(PoisonError::into_inner);
        seen.push(uri.path().to_owned());
        seen.push(format!("id={id}"));
    }
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Hostile => Json(hostile_asset_detail(&id)).into_response(),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::BadId => Json(asset_detail("other", vec![], false)).into_response(),
            Mode::TooMany => Json(asset_detail(&id, (0..MANY_ATTRIBUTES).map(|_| attribute("n", "v")).collect(), true)).into_response(),
            _ if id == "missing" => error_reply(StatusCode::NOT_FOUND),
            _ if id == BIG_ASSET => Json(asset_detail(
                &id,
                (0..BIG_ATTRIBUTES).map(|index| attribute(&format!("n{index}"), "v")).collect(),
                true,
            ))
            .into_response(),
            _ => Json(asset_detail(&id, vec![attribute("os", "linux")], false)).into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const RISK_ALERTS_READ: u32 = 1234;


pub const RISK_CAP: u32 = 5678;


pub const RISK_USED: u32 = 3;


pub const RISK_COMPUTED_AT: i64 = 1_700_000_000;


pub const RISK_DETAIL_SCORE: u32 = 55;


pub const RISK_WEB_SCORE: u32 = 80;


pub const RISK_DB_SCORE: u32 = 40;


pub const RISK_ALICE_SCORE: u32 = 10;


pub const RISK_ODD_ID: &str = "a/b?c#d%e";


pub const RISK_UNREADABLE_IDS: [&str; 6] = ["bad\u{202e}id", "two  spaces", "cafe\u{301}", "hole\u{3164}x", "", "trail "];


pub fn risk_entity(kind: &str, id: &str, value: u32) -> Value {
    json!({"kind": kind, "id": id, "value": value, "contributions_used": RISK_USED, "contributions_dropped": 0})
}


pub fn risk_list(entities: Vec<Value>, truncated: bool) -> Value {
    let bound = json!({"limit": "alerts", "read": RISK_ALERTS_READ, "cap": RISK_CAP});
    json!({
        "computed_at": RISK_COMPUTED_AT, "alerts_read": RISK_ALERTS_READ, "informational": 0, "refused": {"host": 1},
        "truncated": if truncated { bound } else { Value::Null }, "entities": entities
    })
}


pub async fn risk_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.risk_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(risk_list((0..=MAX_RISK_ROWS).map(|_| risk_entity("host", "h", 1)).collect(), false)).into_response(),
            Mode::Hostile => {
                let mut rows: Vec<Value> = RISK_UNREADABLE_IDS.iter().map(|id| risk_entity("host", id, 1)).collect();
                rows.push(risk_entity("host", "over", OVER_SCORE));
                rows.push(risk_entity("group", "g", 1));
                rows.push(risk_entity("host", RISK_ODD_ID, 1));
                Json(risk_list(rows, true)).into_response()
            }
            Mode::Chunked => Json(risk_list(vec![], false)).into_response(),
            _ => {
                let rows = vec![
                    risk_entity("host", "web01", RISK_WEB_SCORE),
                    risk_entity("host", "db01", RISK_DB_SCORE),
                    risk_entity("user", "alice", RISK_ALICE_SCORE),
                ];
                let wanted = uri.query().unwrap_or("").contains("kind=user");
                let kept = rows.into_iter().filter(|row| !wanted || row["kind"] == "user").collect();
                Json(risk_list(kept, true)).into_response()
            }
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn risk_detail_handler(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
    Path((kind, id)): Path<(String, String)>,
    uri: axum::http::Uri,
) -> Response {
    note_forwarded(&state, &headers);
    {
        let mut seen = state.risk_paths.lock().unwrap_or_else(PoisonError::into_inner);
        seen.push(uri.path().to_owned());
        seen.push(format!("id={id}"));
    }
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::BadId => Json(json!({"computed_at": 1, "truncated": null, "entity": risk_entity(&kind, "other", 1)})).into_response(),
            Mode::Hostile => Json(json!({"computed_at": 1, "truncated": null, "entity": risk_entity(&kind, &id, OVER_SCORE)})).into_response(),
            _ if id == "swapped" => Json(json!({"computed_at": 1, "truncated": null, "entity": risk_entity("user", &id, 1)})).into_response(),
            _ => {
                let bound = json!({"limit": "weird", "read": RISK_ALERTS_READ, "cap": RISK_CAP});
                Json(json!({"computed_at": RISK_COMPUTED_AT, "truncated": bound, "entity": risk_entity(&kind, &id, RISK_DETAIL_SCORE)}))
                    .into_response()
            }
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const MAX_RISK_ROWS: usize = 500;


pub const CERT_CURSOR_TIME: &str = "1800000000";


pub const CERT_SKIPPED: u32 = 2;


pub const CERT_HUGE_SUBJECT: usize = 5000;


pub const CERT_MANY_NAMES: usize = 150;


pub const CERT_MANY_SIGHTINGS: usize = 501;


pub const CERT_HOSTILE_SUBJECT: &str = "evil\u{1b}[31m\u{202e}cn\nnext";


pub const CERT_BAD_FINGERPRINT_COUNT: usize = 3;


pub fn cert_fingerprint(fill: char) -> String {
    id_of(fill)
}


pub fn cert(fingerprint: &str, subject: &str, expiry: &str, names: usize) -> Value {
    let dns: Vec<String> = (0..names).map(|index| format!("host{index}.example.test")).collect();
    json!({
        "fingerprint": fingerprint, "subject": subject, "issuer": "CN=Test CA", "dns_names": dns,
        "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
        "first_seen": "2026-02-01T00:00:00Z", "last_seen": "2026-03-01T00:00:00Z",
        "key_type": "rsa", "key_bits": if expiry == "weird" { Value::Null } else { json!(CERT_KEY_BITS) }, "self_signed": expiry == "weird", "expiry": expiry
    })
}


pub fn cert_list(items: Vec<Value>, skipped: u32, next: Option<String>) -> Value {
    json!({"items": items, "skipped": skipped, "next_cursor": next})
}


pub fn cert_detail(fingerprint: &str, subject: &str, expiry: &str, names: usize, sightings: usize, flagged: bool) -> Value {
    let mut body = cert(fingerprint, subject, expiry, names);
    let seen: Vec<Value> = (0..sightings)
        .map(|index| json!({"kind": "file", "reference": format!("/etc/ssl/{index}.pem{CERT_HOSTILE_SUBJECT}"), "last_seen": "2026-03-01T00:00:00Z"}))
        .collect();
    if let Some(map) = body.as_object_mut() {
        map.insert("sightings".to_owned(), Value::Array(seen));
        map.insert("sightings_skipped".to_owned(), json!(if flagged { CERT_SKIPPED } else { 0 }));
        map.insert("sightings_truncated".to_owned(), json!(flagged));
    }
    body
}


pub fn cert_hostile_list() -> Value {
    let upper = format!("A{}", "a".repeat(CERT_SHORT_FINGERPRINT));
    let short = "a".repeat(CERT_SHORT_FINGERPRINT);
    let mut items: Vec<Value> = [upper.as_str(), short.as_str(), "../x"]
        .iter()
        .map(|fingerprint| cert(fingerprint, "bad", "ok", 0))
        .collect();
    let subject = format!("{CERT_HOSTILE_SUBJECT}{}", "s".repeat(CERT_HUGE_SUBJECT));
    items.push(cert(&cert_fingerprint('e'), &subject, "weird", CERT_ROW_NAMES));
    cert_list(items, CERT_SKIPPED, None)
}


pub async fn cert_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.cert_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(cert_list(
                (0..MANY_ITEMS).map(|_| cert(&cert_fingerprint('a'), "s", "ok", 0)).collect(),
                0,
                None,
            ))
            .into_response(),
            Mode::BadCursor => Json(cert_list(vec![], 0, Some("a b".to_owned()))).into_response(),
            Mode::Hostile => Json(cert_hostile_list()).into_response(),
            Mode::Chunked => Json(cert_list(vec![], 0, None)).into_response(),
            _ => Json(cert_list(
                vec![
                    cert(&cert_fingerprint('a'), "CN=one", "expired", CERT_PAIR),
                    cert(&cert_fingerprint('b'), "CN=two", "near", 1),
                    cert(&cert_fingerprint('c'), "CN=three", "ok", 0),
                ],
                CERT_SKIPPED,
                Some(format!("{CERT_CURSOR_TIME}:{}", cert_fingerprint('c'))),
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn cert_detail_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(fingerprint): Path<String>) -> Response {
    note_forwarded(&state, &headers);
    state
        .cert_paths
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(format!("/certificates/{fingerprint}"));
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::BadId => Json(cert_detail(&cert_fingerprint('f'), "s", "ok", 0, 0, false)).into_response(),
            Mode::TooMany => Json(cert_detail(&fingerprint, "s", "ok", 0, CERT_MANY_SIGHTINGS, false)).into_response(),
            Mode::Hostile => {
                let subject = format!("{CERT_HOSTILE_SUBJECT}{}", "s".repeat(CERT_HUGE_SUBJECT));
                Json(cert_detail(&fingerprint, &subject, "weird", CERT_MANY_NAMES, CERT_PAIR, true)).into_response()
            }
            _ => Json(cert_detail(&fingerprint, "CN=one", "near", CERT_PAIR, CERT_PAIR, false)).into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const HUNT_NEXT_CURSOR: &str = "MTgwMDAwMDAwMDpwYWNrLWM";


pub const HUNT_SKIPPED: u32 = 2;


pub const HUNT_MATCHES: u32 = 7;


pub const HUNT_MAX_MATCHES: u32 = 500;


pub const HUNT_OVERSIZED: u32 = 4;


pub const HUNT_HOSTILE_PACK: &str = "evil\u{1b}[31m\u{3164}pack";


pub fn finding(pack_id: &str, start: &str, end: &str) -> Value {
    json!({"pack_id": pack_id, "window_start": start, "window_end": end, "matches": HUNT_MATCHES, "max_matches": HUNT_MAX_MATCHES})
}


pub fn finding_list(items: Vec<Value>, skipped: u32, oversized: u32, capped: bool, next: Option<&str>) -> Value {
    json!({"items": items, "skipped": skipped, "oversized": {"count": oversized, "capped": capped}, "next_cursor": next})
}


pub const HUNT_START: &str = "2026-03-01T00:00:00Z";


pub const HUNT_END: &str = "2026-03-02T01:00:00+01:00";


pub fn hunt_hostile_list() -> Value {
    finding_list(
        vec![
            finding(HUNT_HOSTILE_PACK, HUNT_START, HUNT_END),
            finding("good-pack", "not a time", HUNT_END),
            finding("good-pack", HUNT_START, "0000-01-01T00:00:00+02:00"),
            finding("Upper", HUNT_START, HUNT_END),
            finding("fine.pack_1", HUNT_START, HUNT_END),
        ],
        HUNT_SKIPPED,
        HUNT_OVERSIZED,
        true,
        None,
    )
}


pub const GROUP_ALERTS: u64 = 3;


pub const GROUP_ALERTS_READ: u64 = 42;


pub fn group_json(rule: &str, representative: &str) -> Value {
    json!({
        "rule_id": rule,
        "host_name": "web01",
        "user_name": null,
        "representative": representative,
        "alert_ids": [representative],
        "omitted": false,
        "alert_count": GROUP_ALERTS,
        "duplicates": 1,
        "first_time": "2026-03-01T00:00:00Z",
        "last_time": "2026-03-01T00:05:00Z",
        "max_severity": "high",
        "cut_at_older": false
    })
}


pub fn group_list_json(groups: Vec<Value>, complete: bool) -> Value {
    json!({"groups": groups, "complete": complete, "alerts_read": GROUP_ALERTS_READ, "oldest_read": "2026-02-28T00:00:00Z"})
}


pub async fn group_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.group_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let forged = state.groups_reply.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if authorised(&headers) {
        match (mode_of(&state), forged) {
            (Mode::Status(status), _) => error_reply(status),
            (_, Some(reply)) => Json(reply).into_response(),
            _ => Json(group_list_json(
                vec![group_json("rule-a", &id_of('a')), group_json("rule-b", &id_of('b'))],
                true,
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const EVENTS_NEXT_CURSOR: &str = "1771996400000.1772000000123.1";


pub const EVENTS_FROM_MS: i64 = 1_771_996_400_000;


pub const EVENTS_BEFORE_MS: i64 = 1_772_000_000_123;


pub struct EventFields<'a> {
    pub host: &'a str,
    pub host_omitted: u64,
    pub kind: &'a str,
    pub category: Vec<&'a str>,
    pub category_omitted: u64,
    pub category_cut: u64,
    pub action: &'a str,
    pub user: &'a str,
    pub port: u16,
}


pub fn event_fields() -> EventFields<'static> {
    EventFields {
        host: "srv-1",
        host_omitted: 0,
        kind: "event",
        category: vec!["authentication", "network"],
        category_omitted: 0,
        category_cut: 0,
        action: "logon",
        user: "alice",
        port: EVENTS_PORT,
    }
}


pub fn event_item(time_ms: i64, fields: &EventFields<'_>) -> Value {
    json!({
        "time_ms": time_ms, "host": fields.host, "host_omitted": fields.host_omitted, "kind": fields.kind, "kind_omitted": 0,
        "category": fields.category, "category_omitted": fields.category_omitted, "category_cut": fields.category_cut,
        "action": fields.action, "action_omitted": 0, "outcome": "success", "outcome_omitted": 0, "dataset": "auth.log", "dataset_omitted": 0,
        "user": fields.user, "user_omitted": 0, "source_ip": "10.0.0.1", "source_ip_omitted": 0,
        "destination_ip": "10.0.0.2", "destination_ip_omitted": 0, "destination_port": fields.port, "process": "sshd", "process_omitted": 0
    })
}


pub fn events_reply(items: Vec<Value>, next: Option<&str>, tie_overflow: bool) -> Value {
    json!({"items": items, "next_cursor": next, "tie_overflow": tie_overflow, "from_ms": EVENTS_FROM_MS, "before_ms": EVENTS_BEFORE_MS})
}


pub const EVENTS_HOSTILE_HOST: &str = "evil\u{1b}[31m";


pub const EVENTS_HOSTILE_OMITTED: u64 = 9_872;


pub fn events_hostile_items() -> Vec<Value> {
    let long_host = "h".repeat(EVENTS_HOST_CUT);
    vec![
        event_item(
            EVENTS_BEFORE_MS,
            &EventFields {
                host: EVENTS_HOSTILE_HOST,
                kind: "<script>alert(1)</script>",
                action: "run\u{202e}txt",
                user: "adm\u{3164}in",
                ..event_fields()
            },
        ),
        event_item(
            EVENTS_BEFORE_MS - 1,
            &EventFields {
                host: &long_host,
                host_omitted: EVENTS_HOSTILE_OMITTED,
                category: vec!["a", "b", "c", "d", "e", "f", "g", "h"],
                category_omitted: 1,
                category_cut: EVENTS_CATEGORY_CUT,
                port: 0,
                user: "",
                ..event_fields()
            },
        ),
        event_item(
            i64::MAX,
            &EventFields {
                category: vec![],
                ..event_fields()
            },
        ),
    ]
}


pub async fn events_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.events_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let items = state.events_items.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if let (true, Some(rows)) = (authorised(&headers), items) {
        Json(events_reply(rows, None, false)).into_response()
    } else if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::UnreadableAlert => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error": {"code": "read_limit", "message": LEAK, "kind": "rows"}})),
            )
                .into_response(),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(events_reply(
                (0..=EVENTS_PAGE_ITEMS).map(|_| event_item(EVENTS_BEFORE_MS, &event_fields())).collect(),
                None,
                false,
            ))
            .into_response(),
            Mode::PostureWorst => Json(events_reply(
                vec![event_item(
                    EVENTS_BEFORE_MS,
                    &EventFields {
                        category: vec!["a"; EVENTS_NINE],
                        ..event_fields()
                    },
                )],
                None,
                false,
            ))
            .into_response(),
            Mode::BadCursor => Json(events_reply(vec![], Some("1.2.3x"), false)).into_response(),
            Mode::Hostile => Json(events_reply(events_hostile_items(), None, false)).into_response(),
            Mode::Chunked => Json(events_reply(vec![], None, false)).into_response(),
            Mode::BadId => Json(events_reply(
                vec![event_item(EVENTS_BEFORE_MS, &event_fields())],
                Some(EVENTS_NEXT_CURSOR),
                true,
            ))
            .into_response(),
            _ => Json(events_reply(
                vec![
                    event_item(EVENTS_BEFORE_MS, &event_fields()),
                    event_item(
                        EVENTS_BEFORE_MS - 1,
                        &EventFields {
                            host: "srv-2",
                            user: "bob",
                            ..event_fields()
                        },
                    ),
                ],
                Some(EVENTS_NEXT_CURSOR),
                false,
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


/// The posted search: its body is kept, then a planted reply or the one of the `GET`.
pub async fn events_search_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri, body: String) -> Response {
    state.events_bodies.lock().unwrap_or_else(PoisonError::into_inner).push(body);
    let planted = state.events_planted.lock().unwrap_or_else(PoisonError::into_inner).clone();
    match planted.filter(|_| authorised(&headers)) {
        Some((status, reply)) => (status, Json(reply)).into_response(),
        None => events_handler(State(state), headers, uri).await,
    }
}


pub const EVENTS_PAGE_ITEMS: usize = 50;


pub const EVENTS_PORT: u16 = 443;


pub const EVENTS_HOST_CUT: usize = 128;


pub const EVENTS_CATEGORY_CUT: u64 = 2;


pub const EVENTS_NINE: usize = 9;


pub async fn hunt_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.hunt_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(finding_list(
                (0..MANY_ITEMS).map(|_| finding("p", HUNT_START, HUNT_END)).collect(),
                0,
                0,
                false,
                None,
            ))
            .into_response(),
            Mode::BadCursor => Json(finding_list(vec![], 0, 0, false, Some("a b"))).into_response(),
            Mode::Hostile => Json(hunt_hostile_list()).into_response(),
            Mode::Chunked => Json(finding_list(vec![], 0, 0, false, None)).into_response(),
            Mode::BadId => Json(finding_list(vec![], 1, 1, false, Some(HUNT_NEXT_CURSOR))).into_response(),
            Mode::BadSeverity => Json(finding_list(vec![finding("p", HUNT_START, HUNT_END)], 0, 1, true, None)).into_response(),
            _ => Json(finding_list(
                vec![finding("baseline-1", HUNT_START, HUNT_END), finding("lateral.move", HUNT_START, HUNT_END)],
                HUNT_SKIPPED,
                HUNT_OVERSIZED,
                false,
                Some(HUNT_NEXT_CURSOR),
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const STATE_ASSET_LIMIT: usize = 1000;


pub const STATE_MANY_SKIPPED: u32 = 3;


pub const STATE_ASSET_SKIPPED: u32 = 2;


pub const STATE_NEXT_CURSOR: &str = "626173650063746c00686f73742d31";


pub const STATE_HOSTILE_BASELINE: &str = "evil\u{1b}[31m";


pub const STATE_HOSTILE_ASSET: &str = "web\u{3164}01";


pub const STATE_FIRST_FAILED: &str = "2026-03-01T10:00:00+01:00";


pub const STATE_LAST_SEEN: &str = "2026-03-02T00:00:00Z";


pub fn state_item(baseline: &str, control: &str, asset: &str, verdict: &str, first_failed: Option<&str>, last_seen: &str) -> Value {
    json!({"baseline": baseline, "control": control, "asset": asset, "verdict": verdict, "first_failed": first_failed, "last_seen": last_seen})
}


pub fn state_list(items: Vec<Value>, skipped: u32, next: Option<&str>) -> Value {
    json!({"items": items, "skipped": skipped, "next_cursor": next})
}


pub fn state_asset(items: Vec<Value>, skipped: u32, truncated: bool) -> Value {
    json!({"items": items, "skipped": skipped, "truncated": truncated})
}


pub fn state_hostile_items(asset: &str) -> Vec<Value> {
    vec![
        state_item(STATE_HOSTILE_BASELINE, "c1", asset, "fail", Some(STATE_FIRST_FAILED), STATE_LAST_SEEN),
        state_item("base", "c<script>", asset, "fail", Some(STATE_FIRST_FAILED), STATE_LAST_SEEN),
        state_item("base", "c2", STATE_HOSTILE_ASSET, "fail", Some(STATE_FIRST_FAILED), STATE_LAST_SEEN),
        state_item("base", "c3", "-x", "fail", Some(STATE_FIRST_FAILED), STATE_LAST_SEEN),
        state_item("base", "c4", asset, "bogus", None, STATE_LAST_SEEN),
        state_item("base", "c5", asset, "fail", Some("not a time"), STATE_LAST_SEEN),
        state_item("base", "c6", asset, "pass", Some("0000-01-01T00:00:00+02:00"), STATE_LAST_SEEN),
        state_item("base", "c7", asset, "pass", None, "9999-12-31T23:00:00-02:00"),
        state_item("base", "c8", "other-asset", "pass", None, STATE_LAST_SEEN),
        state_item("base", "fine.1", asset, "excepted", None, STATE_LAST_SEEN),
    ]
}


pub async fn state_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.state_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let planted = planted_states(&state, &uri);
    if let Some((status, reply)) = planted.filter(|_| authorised(&headers)) {
        (status, Json(reply)).into_response()
    } else if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(state_list(
                (0..MANY_ITEMS)
                    .map(|_| state_item("b", "c", "a", "fail", Some(STATE_FIRST_FAILED), STATE_LAST_SEEN))
                    .collect(),
                0,
                None,
            ))
            .into_response(),
            Mode::BadCursor => Json(state_list(vec![], 0, Some("ABCDEF"))).into_response(),
            Mode::Hostile => Json(state_list(state_hostile_items("web01"), 1, None)).into_response(),
            Mode::Chunked => Json(state_list(vec![], 0, None)).into_response(),
            Mode::BadId => Json(state_list(vec![], 1, Some(STATE_NEXT_CURSOR))).into_response(),
            Mode::BadSeverity => Json(state_list(vec![], STATE_MANY_SKIPPED, None)).into_response(),
            _ => Json(state_list(
                vec![
                    state_item("base", "ctl-1", "host-1", "fail", Some(STATE_FIRST_FAILED), STATE_LAST_SEEN),
                    state_item("base", "ctl-2", "a/b+c", "pass", None, STATE_LAST_SEEN),
                ],
                1,
                Some(STATE_NEXT_CURSOR),
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn state_asset_handler(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
    Path(asset): Path<String>,
    uri: axum::http::Uri,
) -> Response {
    note_forwarded(&state, &headers);
    state.state_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(state_asset(
                (0..=STATE_ASSET_LIMIT)
                    .map(|_| state_item("b", "c", &asset, "fail", Some(STATE_FIRST_FAILED), STATE_LAST_SEEN))
                    .collect(),
                0,
                false,
            ))
            .into_response(),
            Mode::Hostile => Json(state_asset(state_hostile_items(&asset), 1, true)).into_response(),
            Mode::Chunked => Json(state_asset(vec![], 0, false)).into_response(),
            Mode::BadId => Json(state_asset(vec![], 1, false)).into_response(),
            _ if asset == "elsewhere" => error_reply(StatusCode::NOT_FOUND),
            _ => Json(state_asset(
                vec![
                    state_item("base", "ctl-1", &asset, "fail", Some(STATE_FIRST_FAILED), STATE_LAST_SEEN),
                    state_item("base", "ctl-2", &asset, "error", None, STATE_LAST_SEEN),
                ],
                STATE_ASSET_SKIPPED,
                true,
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const VULN_ASSET_LIMIT: usize = 1000;


pub const VULN_CVSS: f64 = 7.5;


pub const VULN_EPSS: f64 = 0.25;


pub const VULN_PRIORITY: u32 = 900;


pub const VULN_OVER_CVSS: u32 = 11;


pub const VULN_OVER_EPSS: u32 = 2;


pub const VULN_NEXT_CURSOR: &str = "900 host-1 npm lodash CVE-1";


pub const VULN_SEEN: &str = "2026-03-01T10:00:00+01:00";


pub const VULN_HOSTILE_PACKAGE: &str = "evil\u{1b}[31m";


pub const VULN_HOSTILE_RECORD: &str = "<script>x</script>";


pub struct VulnFields<'a> {
    pub asset: &'a str,
    pub package: &'a str,
    pub record: &'a str,
    pub installed: &'a str,
    pub fixed: Option<&'a str>,
    pub cvss: Value,
    pub epss: Value,
    pub kev: bool,
    pub seen: &'a str,
}


pub fn vuln_good(asset: &str) -> VulnFields<'_> {
    VulnFields {
        asset,
        package: "lodash",
        record: "CVE-2021-23337",
        installed: "4.17.0",
        fixed: Some("4.17.21"),
        cvss: json!(VULN_CVSS),
        epss: json!(VULN_EPSS),
        kev: false,
        seen: VULN_SEEN,
    }
}


pub fn vuln_item(fields: &VulnFields<'_>) -> Value {
    json!({
        "asset": fields.asset, "ecosystem": "npm", "package": fields.package, "record_id": fields.record,
        "installed_version": fields.installed, "fixed_version": fields.fixed, "cvss": fields.cvss, "epss": fields.epss,
        "kev": fields.kev, "priority": VULN_PRIORITY, "first_seen": fields.seen, "last_seen": "2026-03-02T00:00:00Z"
    })
}


pub const VULN_SCANNED_ASSETS: u64 = 2;


/// Thirteen hours before the harness clock.
pub const VULN_SCANNED_AT: &str = "2023-11-14T09:00:00Z";


pub fn planted_vulns(state: &StubState) -> Option<Value> {
    state.vuln_reply.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


/// The reply a test planted for the asked verdict.
pub fn planted_states(state: &StubState, uri: &axum::http::Uri) -> Option<(StatusCode, Value)> {
    let verdict = uri.query()?.split('&').find_map(|pair| pair.strip_prefix("verdict="))?;
    state.state_replies.lock().unwrap_or_else(PoisonError::into_inner).get(verdict).cloned()
}


pub fn vuln_list(items: Vec<Value>, skipped: u32, next: Option<&str>) -> Value {
    json!({
        "items": items, "skipped": skipped, "next_cursor": next,
        "scanned_assets": VULN_SCANNED_ASSETS, "oldest_scan_at": VULN_SCANNED_AT, "last_scan_at": VULN_SCANNED_AT
    })
}


pub fn vuln_asset(items: Vec<Value>, skipped: u32, truncated: bool) -> Value {
    json!({
        "items": items, "skipped": skipped, "truncated": truncated, "scanned_at": VULN_SCANNED_AT,
        "system": {"platform": "ubuntu", "version": "24.04", "end_of_updates": "2029-05-31"}
    })
}


pub fn vuln_hostile_items(asset: &str) -> Vec<Value> {
    let good = || vuln_good(asset);
    vec![
        vuln_item(&VulnFields {
            package: VULN_HOSTILE_PACKAGE,
            ..good()
        }),
        vuln_item(&VulnFields {
            package: "pk\u{3164}g",
            ..good()
        }),
        vuln_item(&VulnFields { cvss: Value::Null, ..good() }),
        vuln_item(&VulnFields {
            cvss: json!(VULN_OVER_CVSS),
            ..good()
        }),
        vuln_item(&VulnFields {
            epss: json!(VULN_OVER_EPSS),
            ..good()
        }),
        vuln_item(&VulnFields {
            cvss: json!("NaN"),
            ..good()
        }),
        vuln_item(&VulnFields {
            seen: "not a time",
            ..good()
        }),
        vuln_item(&VulnFields { fixed: Some("-x"), ..good() }),
        vuln_item(&VulnFields { installed: "", ..good() }),
        vuln_item(&VulnFields {
            record: VULN_HOSTILE_RECORD,
            ..good()
        }),
        vuln_item(&VulnFields {
            kev: true,
            fixed: None,
            package: "fine",
            ..good()
        }),
        vuln_item(&VulnFields {
            asset: "other-asset",
            package: "foreign",
            ..good()
        }),
    ]
}


pub async fn vuln_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.vuln_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let planted = planted_vulns(&state);
    if let Some(reply) = planted.filter(|_| authorised(&headers)) {
        Json(reply).into_response()
    } else if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(vuln_list((0..MANY_ITEMS).map(|_| vuln_item(&vuln_good("a"))).collect(), 0, None)).into_response(),
            Mode::BadCursor => Json(vuln_list(vec![], 0, Some("ABCDEF"))).into_response(),
            Mode::Hostile => Json(vuln_list(vuln_hostile_items("web01"), 1, None)).into_response(),
            Mode::Chunked => Json(vuln_list(vec![], 0, None)).into_response(),
            Mode::BadId => Json(vuln_list(vec![], 1, Some(VULN_NEXT_CURSOR))).into_response(),
            Mode::BadSeverity => Json(vuln_list(vec![], STATE_MANY_SKIPPED, None)).into_response(),
            _ => Json(vuln_list(
                vec![
                    vuln_item(&VulnFields {
                        kev: true,
                        ..vuln_good("host-1")
                    }),
                    vuln_item(&VulnFields {
                        fixed: None,
                        ..vuln_good("a/b+c")
                    }),
                ],
                1,
                Some(VULN_NEXT_CURSOR),
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub fn machines_list(items: Vec<Value>, skipped: u32, truncated: bool) -> Value {
    json!({"items": items, "skipped": skipped, "truncated": truncated})
}


/// The planted reply, or one machine with a system and a date; any query is refused, as by the real API.
pub async fn machines_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.machines_calls.fetch_add(1, Ordering::SeqCst);
    let planted = state.machines_reply.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if !authorised(&headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if uri.query().is_some() {
        error_reply(StatusCode::BAD_REQUEST)
    } else {
        let (status, body) = planted.unwrap_or_else(|| {
            let system = json!({"platform": "ubuntu", "version": "24.04", "end_of_updates": "2029-05-31"});
            let machine = json!({"asset": "host-1", "system": system, "scanned_at": VULN_SCANNED_AT});
            (StatusCode::OK, machines_list(vec![machine], 0, false))
        });
        (status, Json(body)).into_response()
    }
}


pub async fn vuln_asset_handler(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
    Path(asset): Path<String>,
    uri: axum::http::Uri,
) -> Response {
    note_forwarded(&state, &headers);
    state.vuln_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let planted = planted_vulns(&state);
    if let Some(reply) = planted.filter(|_| authorised(&headers)) {
        Json(reply).into_response()
    } else if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(vuln_asset(
                (0..=VULN_ASSET_LIMIT).map(|_| vuln_item(&vuln_good(&asset))).collect(),
                0,
                false,
            ))
            .into_response(),
            Mode::Hostile => Json(vuln_asset(vuln_hostile_items(&asset), 1, true)).into_response(),
            Mode::Chunked => Json(vuln_asset(vec![], 0, false)).into_response(),
            Mode::BadId => Json(vuln_asset(vec![], 1, false)).into_response(),
            _ if asset == "elsewhere" => error_reply(StatusCode::NOT_FOUND),
            _ => Json(vuln_asset(
                vec![
                    vuln_item(&vuln_good(&asset)),
                    vuln_item(&VulnFields {
                        kev: true,
                        ..vuln_good(&asset)
                    }),
                ],
                STATE_ASSET_SKIPPED,
                true,
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const OVER_SCORE: u32 = 101;


pub async fn count_request(State(state): State<Arc<StubState>>, request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    state.requests.fetch_add(1, Ordering::SeqCst);
    next.run(request).await
}


pub const ONCALL_OPENED: &str = "2026-03-01T10:00:00+01:00";


pub const ONCALL_MANY: usize = 1001;


pub const ONCALL_LONG: usize = 257;


pub const ONCALL_FIRST_ID: i64 = 7;


pub const ONCALL_LEVEL: u32 = 2;


pub const ONCALL_OCCURRENCES: i64 = 3;


pub const ONCALL_MISSING_ID: &str = "99";


pub fn oncall_item(id: i64, fingerprint: &str, state: &str, opened: &str, acknowledged: Option<&str>, resolved: Option<&str>) -> Value {
    json!({
        "id": id, "fingerprint": fingerprint, "state": state, "level": ONCALL_LEVEL, "occurrences": ONCALL_OCCURRENCES,
        "opened_at": opened, "acknowledged_at": acknowledged, "resolved_at": resolved,
    })
}


pub fn oncall_hostile_items() -> Vec<Value> {
    let long = "a".repeat(ONCALL_LONG);
    let rows = vec![
        ("evil\u{1b}[31m", "open", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
        ("a\u{3164}b", "open", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
        ("<script>x</script>\u{e9}", "open", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
        ("two  spaces", "open", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
        (" lead", "open", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
        ("trail ", "open", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
        ("", "open", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
        (&long, "open", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
        ("fp", "bogus", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
        ("fp", "open", "not a time", None, None, ONCALL_OCCURRENCES),
        (
            "fp",
            "resolved",
            ONCALL_OPENED,
            Some("0000-01-01T00:00:00+02:00"),
            None,
            ONCALL_OCCURRENCES,
        ),
        (
            "fp",
            "resolved",
            ONCALL_OPENED,
            None,
            Some("9999-12-31T23:00:00-02:00"),
            ONCALL_OCCURRENCES,
        ),
        ("fp", "open", ONCALL_OPENED, None, None, -1),
        ("fine.fp 1", "escalated", ONCALL_OPENED, None, None, ONCALL_OCCURRENCES),
    ];
    rows.into_iter()
        .enumerate()
        .map(|(index, (fingerprint, state, opened, acknowledged, resolved, occurrences))| {
            json!({
                "id": index + 1, "fingerprint": fingerprint, "state": state, "level": ONCALL_LEVEL, "occurrences": occurrences,
                "opened_at": opened, "acknowledged_at": acknowledged, "resolved_at": resolved,
            })
        })
        .chain([oncall_item(-1, "fp", "open", ONCALL_OPENED, None, None)])
        .collect()
}


pub async fn oncall_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.oncall_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(
                json!({"items": (0..ONCALL_MANY).map(|_| oncall_item(1, "fp", "open", ONCALL_OPENED, None, None)).collect::<Vec<_>>(), "skipped": 0}),
            )
            .into_response(),
            Mode::Hostile => Json(json!({"items": oncall_hostile_items(), "skipped": 1})).into_response(),
            Mode::Chunked => Json(json!({"items": [], "skipped": 0})).into_response(),
            Mode::BadId => Json(json!({"items": [], "skipped": 1})).into_response(),
            Mode::BadSeverity => Json(json!({"items": [], "skipped": STATE_MANY_SKIPPED})).into_response(),
            Mode::BadCursor => Json(json!({"items": "wrong", "skipped": 0})).into_response(),
            _ => Json(json!({
                "items": [
                    oncall_item(ONCALL_FIRST_ID, "fp one", "open", ONCALL_OPENED, None, None),
                    oncall_item(ONCALL_FIRST_ID + 1, "fp-two", "acknowledged", ONCALL_OPENED, Some("2026-03-02T00:00:00Z"), None),
                ],
                "skipped": 1,
            }))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn oncall_alert_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.oncall_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let number: i64 = id.parse().unwrap_or(0);
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::UnreadableAlert => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({"error": {"code": "unreadable_alert", "message": LEAK}})),
            )
                .into_response(),
            Mode::Oversize422 => (StatusCode::UNPROCESSABLE_ENTITY, "x".repeat(OVERSIZE_BYTES)).into_response(),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::Hostile => Json(oncall_item(number, "evil\u{1b}[31m", "open", ONCALL_OPENED, None, None)).into_response(),
            Mode::BadId => Json(oncall_item(number + 1, "fp", "open", ONCALL_OPENED, None, None)).into_response(),
            _ if id == ONCALL_MISSING_ID => error_reply(StatusCode::NOT_FOUND),
            _ => Json(oncall_in_state(
                number,
                state
                    .oncall_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_deref()
                    .unwrap_or("resolved"),
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub fn oncall_in_state(number: i64, phase: &str) -> Value {
    let acknowledged = ["acknowledged", "resolved"].contains(&phase).then_some("2026-03-02T00:00:00Z");
    let resolved = (phase == "resolved").then_some("2026-03-03T00:00:00Z");
    oncall_item(number, "fp one", phase, ONCALL_OPENED, acknowledged, resolved)
}


pub fn oncall_change(state: &StubState, headers: &HeaderMap, id: &str, uri: &axum::http::Uri, body: &Bytes, target: &str) -> Response {
    note_forwarded(state, headers);
    note_write(state, uri.to_string(), body);
    let number: i64 = id.parse().unwrap_or(0);
    let phase = state
        .oncall_state
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| "open".to_owned());
    let allowed = match target {
        "acknowledged" => ["open", "escalated"].contains(&phase.as_str()),
        _ => phase != "resolved",
    };
    if !authorised(headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if let Some(failure) = write_failure(state) {
        failure
    } else if id == ONCALL_MISSING_ID {
        error_reply(StatusCode::NOT_FOUND)
    } else if !allowed {
        conflict_reply("conflict")
    } else if mode_of(state) == Mode::BadId {
        Json(oncall_in_state(number + 1, target)).into_response()
    } else {
        *state.oncall_state.lock().unwrap_or_else(PoisonError::into_inner) = Some(target.to_owned());
        Json(oncall_in_state(number, target)).into_response()
    }
}


pub async fn oncall_acknowledge_handler(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    uri: axum::http::Uri,
    body: Bytes,
) -> Response {
    oncall_change(&state, &headers, &id, &uri, &body, "acknowledged")
}


pub async fn oncall_resolve_handler(
    State(state): State<Arc<StubState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    uri: axum::http::Uri,
    body: Bytes,
) -> Response {
    oncall_change(&state, &headers, &id, &uri, &body, "resolved")
}


pub const SHELL_NEXT_CURSOR: &str = "1772000000.s-2";


pub const SHELL_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


pub const SHELL_OPENED: &str = "2026-03-01T10:00:00+01:00";


pub const SHELL_CLOSED: &str = "2026-03-01T11:00:00Z";


pub const SHELL_FRAMES: i64 = 12;


pub const SHELL_BYTES: i64 = 4096;


pub struct ShellFields<'a> {
    pub id: &'a str,
    pub requester: &'a str,
    pub asset: &'a str,
    pub ticket: &'a str,
    pub opened: &'a str,
    pub closed: Option<&'a str>,
    pub reason: Option<&'a str>,
    pub frames: Option<i64>,
    pub hash: Option<&'a str>,
    pub bytes: Option<i64>,
}


pub fn shell_closed(id: &str) -> ShellFields<'_> {
    ShellFields {
        id,
        requester: "auth0|a+b/c=d",
        asset: "host/1",
        ticket: "T-1",
        opened: SHELL_OPENED,
        closed: Some(SHELL_CLOSED),
        reason: Some("user_close"),
        frames: Some(SHELL_FRAMES),
        hash: Some(SHELL_HASH),
        bytes: Some(SHELL_BYTES),
    }
}


pub fn shell_open(id: &str) -> ShellFields<'_> {
    ShellFields {
        closed: None,
        reason: None,
        frames: None,
        hash: None,
        bytes: None,
        ..shell_closed(id)
    }
}


pub fn shell_item(fields: &ShellFields<'_>) -> Value {
    json!({
        "session_id": fields.id, "requester": fields.requester, "asset": fields.asset, "ticket": fields.ticket,
        "opened_at": fields.opened, "closed_at": fields.closed, "close_reason": fields.reason,
        "recording_frames": fields.frames, "recording_hash": fields.hash, "recording_bytes": fields.bytes
    })
}


pub fn shell_list(items: Vec<Value>, skipped: u32, next: Option<&str>) -> Value {
    json!({"items": items, "skipped": skipped, "next_cursor": next})
}


pub const SHELL_HOSTILE_REQUESTER: &str = "evil\u{1b}[31m";


pub const SHELL_HOSTILE_TICKET: &str = "T\u{3164}1";


pub fn shell_hostile_items() -> Vec<Value> {
    let good = || shell_closed("s-1");
    vec![
        shell_item(&ShellFields {
            requester: SHELL_HOSTILE_REQUESTER,
            ..good()
        }),
        shell_item(&ShellFields {
            requester: "x\u{202e}y",
            ..good()
        }),
        shell_item(&ShellFields {
            ticket: SHELL_HOSTILE_TICKET,
            ..good()
        }),
        shell_item(&ShellFields {
            asset: "<script>x</script>",
            ..good()
        }),
        shell_item(&ShellFields { id: "-x", ..good() }),
        shell_item(&ShellFields {
            opened: "not a time",
            ..good()
        }),
        shell_item(&ShellFields {
            closed: Some("not a time"),
            ..good()
        }),
        shell_item(&ShellFields {
            reason: Some("evil"),
            ..good()
        }),
        shell_item(&ShellFields {
            hash: Some(&SHELL_HASH.to_ascii_uppercase()),
            ..good()
        }),
        shell_item(&ShellFields { hash: Some("abc"), ..good() }),
        shell_item(&ShellFields { frames: Some(1), ..good() }),
        shell_item(&ShellFields { bytes: Some(-1), ..good() }),
        shell_item(&ShellFields { reason: None, ..good() }),
        shell_item(&ShellFields { closed: None, ..good() }),
        shell_item(&ShellFields { frames: None, ..good() }),
        shell_item(&ShellFields { hash: None, ..good() }),
        shell_item(&ShellFields { bytes: None, ..good() }),
        shell_item(&shell_open("fine")),
    ]
}


pub fn stored_value_reply() -> Response {
    let body = json!({"error": {"code": "stored_value", "message": "a stored value cannot be served"}});
    (StatusCode::INTERNAL_SERVER_ERROR, Json(body)).into_response()
}


pub async fn shell_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.shell_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::StoredValue => stored_value_reply(),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(shell_list((0..MANY_ITEMS).map(|_| shell_item(&shell_open("s"))).collect(), 0, None)).into_response(),
            Mode::BadCursor => Json(shell_list(vec![], 0, Some("bad cursor"))).into_response(),
            Mode::Hostile => Json(shell_list(shell_hostile_items(), 1, None)).into_response(),
            Mode::Chunked => Json(shell_list(vec![], 0, None)).into_response(),
            Mode::BadId => Json(shell_list(vec![], 1, Some(SHELL_NEXT_CURSOR))).into_response(),
            Mode::BadSeverity => Json(shell_list(vec![], STATE_MANY_SKIPPED, None)).into_response(),
            _ => Json(shell_list(
                vec![shell_item(&shell_closed("s-1")), shell_item(&shell_open("s-2"))],
                1,
                Some(SHELL_NEXT_CURSOR),
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn shell_detail_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.shell_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::StoredValue => stored_value_reply(),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::Hostile => Json(shell_item(&ShellFields {
                requester: SHELL_HOSTILE_REQUESTER,
                ..shell_closed(&id)
            }))
            .into_response(),
            Mode::BadId => Json(shell_item(&shell_closed("other"))).into_response(),
            Mode::Chunked => Json(shell_item(&shell_open(&id))).into_response(),
            _ if id == "elsewhere" => error_reply(StatusCode::NOT_FOUND),
            _ => Json(shell_item(&shell_closed(&id))).into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const DESKTOP_NEXT_CURSOR: &str = "1772000000.0123456789abcdef0123456789abcdef";


pub const DESKTOP_HOSTILE_REQUESTER: &str = "evil\u{1b}[31m";


pub fn desktop_id(digit: char) -> String {
    digit.to_string().repeat(web_ui::api::DESKTOP_ID_CHARS)
}


pub fn desktop_row(id: &str, state: &str) -> Value {
    json!({
        "session_id": id,
        "asset": "host/1",
        "requester": "auth0|a+b/c=d",
        "state": state,
        "opened_at": "2026-03-01T10:00:00+01:00",
        "live_until": "2026-03-01T10:05:00Z",
        "issued_at": null,
        "closed_at": null,
    })
}


pub fn desktop_set(row: Value, key: &str, value: Value) -> Value {
    match row {
        Value::Object(mut map) => {
            map.insert(key.to_owned(), value);
            Value::Object(map)
        }
        other => other,
    }
}


pub fn desktop_list(rows: Vec<Value>, skipped: u32, next: Option<&str>) -> Value {
    json!({"rows": rows, "skipped": skipped, "next_cursor": next})
}


pub fn desktop_hostile_rows() -> Vec<Value> {
    let good = || desktop_row(&desktop_id('a'), "requested");
    let with = |key: &str, value: Value| desktop_set(good(), key, value);
    vec![
        with("session_id", json!("ABCDEF0123456789ABCDEF0123456789")),
        with("session_id", json!("abc")),
        with("session_id", json!(1)),
        with("asset", json!("-x")),
        with("asset", json!("a b")),
        with("requester", json!("-x")),
        with("requester", json!(DESKTOP_HOSTILE_REQUESTER)),
        with("requester", json!("a\u{3164}")),
        with("state", json!("bogus")),
        with("state", json!("REQUESTED")),
        with("opened_at", json!("not a time")),
        with("live_until", json!("not a time")),
        with("live_until", json!("10000-01-01T00:00:00Z")),
        with("issued_at", json!("not a time")),
        with("closed_at", json!("not a time")),
        json!({}),
        json!("text"),
        desktop_row(&desktop_id('b'), "closed"),
    ]
}


pub async fn desktop_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.desktop_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::StoredValue => stored_value_reply(),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(desktop_list(
                (0..MANY_ITEMS).map(|_| desktop_row(&desktop_id('a'), "requested")).collect(),
                0,
                None,
            ))
            .into_response(),
            Mode::BadCursor => Json(desktop_list(vec![], 0, Some("bad cursor"))).into_response(),
            Mode::Hostile => Json(desktop_list(desktop_hostile_rows(), 1, None)).into_response(),
            Mode::Chunked => Json(desktop_list(vec![], 0, None)).into_response(),
            Mode::BadId => Json(desktop_list(vec![], 1, Some(DESKTOP_NEXT_CURSOR))).into_response(),
            Mode::BadSeverity => Json(desktop_list(vec![], STATE_MANY_SKIPPED, None)).into_response(),
            _ => {
                let issued = desktop_set(desktop_row(&desktop_id('b'), "closed"), "issued_at", json!("2026-03-01T09:01:00Z"));
                let closed = desktop_set(issued, "closed_at", json!("2026-03-01T09:04:00Z"));
                Json(desktop_list(
                    vec![desktop_row(&desktop_id('a'), "requested"), closed],
                    1,
                    Some(DESKTOP_NEXT_CURSOR),
                ))
                .into_response()
            }
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const DESKTOP_CREATED_ID: &str = "cccccccccccccccccccccccccccccccc";


pub async fn desktop_create_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, body: Bytes) -> Response {
    note_forwarded(&state, &headers);
    note_write(&state, "/access-requests/desktop".to_owned(), &body);
    let custom = state.desktop_create_reply.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if !authorised(&headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if let Some(failure) = write_failure(&state) {
        failure
    } else if let Some(text) = custom {
        (StatusCode::CREATED, text).into_response()
    } else {
        let reply = json!({"request_id": DESKTOP_CREATED_ID, "created_at": "2026-03-01T09:00:00Z", "expires_at": "2026-03-01T09:30:00Z"});
        (StatusCode::CREATED, Json(reply)).into_response()
    }
}


pub async fn desktop_open_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, body: Bytes) -> Response {
    note_forwarded(&state, &headers);
    note_write(&state, "/remote-desktop/sessions".to_owned(), &body);
    let custom = state.desktop_open_reply.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let asked = serde_json::from_slice::<Value>(&body)
        .ok()
        .and_then(|parsed| parsed.get("request_id").cloned());
    if !authorised(&headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if let Some((status, text)) = custom {
        (status, text).into_response()
    } else if let Some(failure) = write_failure(&state) {
        failure
    } else {
        let reply = json!({"session_id": asked, "state": "requested", "expires_at": "2026-03-01T09:30:00Z"});
        (StatusCode::CREATED, Json(reply)).into_response()
    }
}


pub async fn desktop_forbidden_handler(State(state): State<Arc<StubState>>, uri: axum::http::Uri) -> Response {
    state.desktop_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    error_reply(StatusCode::FORBIDDEN)
}


/// Both deployment reads: the reply a test planted, whatever the path, or a 404.
pub async fn deployment_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state
        .deployment_paths
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(uri.to_string());
    let planted = state.deployment_reply.lock().unwrap_or_else(PoisonError::into_inner).clone();
    match planted.filter(|_| authorised(&headers)) {
        Some((status, body)) => (status, body).into_response(),
        None => error_reply(StatusCode::NOT_FOUND),
    }
}


pub async fn start_stub(mode: Mode) -> Result<Stub, std::io::Error> {
    let state = Arc::new(StubState {
        mode: Mutex::new(mode),
        forwarded: Mutex::new(Vec::new()),
        failures: Mutex::new(BTreeMap::new()),
        logged_out: Mutex::new(Vec::new()),
        logouts: AtomicUsize::new(0),
        logins: AtomicUsize::new(0),
        details: AtomicUsize::new(0),
        case_paths: Mutex::new(Vec::new()),
        asset_paths: Mutex::new(Vec::new()),
        risk_paths: Mutex::new(Vec::new()),
        cert_paths: Mutex::new(Vec::new()),
        hunt_paths: Mutex::new(Vec::new()),
        events_paths: Mutex::new(Vec::new()),
        events_items: Mutex::new(None),
        events_bodies: Mutex::new(Vec::new()),
        events_planted: Mutex::new(None),
        state_paths: Mutex::new(Vec::new()),
        vuln_paths: Mutex::new(Vec::new()),
        vuln_reply: Mutex::new(None),
        machines_reply: Mutex::new(None),
        machines_calls: AtomicUsize::new(0),
        state_replies: Mutex::new(BTreeMap::new()),
        dhcp_paths: Mutex::new(Vec::new()),
        posture_paths: Mutex::new(Vec::new()),
        shell_paths: Mutex::new(Vec::new()),
        desktop_paths: Mutex::new(Vec::new()),
        deployment_paths: Mutex::new(Vec::new()),
        deployment_reply: Mutex::new(None),
        desktop_create_reply: Mutex::new(None),
        desktop_open_reply: Mutex::new(None),
        oncall_paths: Mutex::new(Vec::new()),
        oncall_state: Mutex::new(None),
        report_paths: Mutex::new(Vec::new()),
        playbook_paths: Mutex::new(Vec::new()),
        playbook_reply: Mutex::new(None),
        writes: Mutex::new(Vec::new()),
        requests: AtomicUsize::new(0),
        conflict: Mutex::new(None),
        last_query: Mutex::new(String::new()),
        read_fault: Mutex::new(None),
        stored: AtomicBool::new(false),
        cases_after: Mutex::new(HashMap::new()),
        triage: Mutex::new(None),
        folded: Mutex::new(json!({})),
        linked: Mutex::new(Vec::new()),
        link_paths: Mutex::new(Vec::new()),
        groups_reply: Mutex::new(None),
        group_paths: Mutex::new(Vec::new()),
        links_reply: Mutex::new(None),
        links_fault: Mutex::new(None),
        observables: Mutex::new(Vec::new()),
        observables_reply: Mutex::new(None),
        observables_fault: Mutex::new(None),
        status_body: Mutex::new(None),
    });
    let router = Router::new()
        .route("/auth/login", post(login_handler))
        .route("/auth/logout", post(logout_handler))
        .route("/alerts", get(alerts_handler))
        .route("/alerts/{id}", get(detail_handler))
        .route("/alerts/{id}/triage", post(triage_handler))
        .route("/assets", get(assets_handler))
        .route("/assets/{id}", get(asset_detail_handler))
        .route("/risk/entities", get(risk_list_handler))
        .route("/risk/entities/{kind}/{id}", get(risk_detail_handler))
        .route("/certificates", get(cert_list_handler))
        .route("/certificates/{fingerprint}", get(cert_detail_handler))
        .route("/alert-groups", get(group_list_handler))
        .route("/hunts/findings", get(hunt_list_handler))
        .route("/events/search", get(events_handler).post(events_search_handler))
        .route("/compliance/state", get(state_list_handler))
        .route("/compliance/assets/{asset}", get(state_asset_handler))
        .route("/dhcp/leases/at", get(dhcp_handler))
        .route("/dhcp/leases/mac", get(dhcp_handler))
        .route("/posture/accounts/{account}/findings", get(posture_handler))
        .route("/remote-desktop/sessions", get(desktop_list_handler).post(desktop_open_handler))
        .route("/deployments", get(deployment_handler))
        .route("/deployments/{name}", get(deployment_handler))
        .route("/deployments/{name}/advance", get(deployment_handler))
        .route("/access-requests/desktop", post(desktop_create_handler))
        .route("/remote-desktop/sessions/{id}/credentials", get(desktop_forbidden_handler))
        .route("/access-requests/desktop/pending", get(desktop_forbidden_handler))
        .route("/remote-shell/sessions", get(shell_list_handler))
        .route("/remote-shell/sessions/{id}", get(shell_detail_handler))
        .route("/vulnerabilities/findings", get(vuln_list_handler))
        .route("/vulnerabilities/assets/{asset}", get(vuln_asset_handler))
        .route("/vulnerabilities/systems", get(machines_handler))
        .route("/oncall/alerts", get(oncall_list_handler))
        .route("/oncall/alerts/{id}", get(oncall_alert_handler))
        .route("/oncall/alerts/{id}/acknowledge", post(oncall_acknowledge_handler))
        .route("/oncall/alerts/{id}/resolve", post(oncall_resolve_handler))
        .route("/grc/reports", get(grc_list_handler))
        .route("/backups/restore-tests", get(backup_list_handler))
        .route("/grc/reports/{id}", get(grc_get_handler))
        .route("/grc/reports/{id}/csv", get(grc_csv_handler))
        .route("/sla/reports", get(sla_list_handler))
        .route("/sla/reports/{id}", get(sla_get_handler))
        .route("/sla/reports/{id}/csv", get(sla_csv_handler))
        .route("/playbooks/runs", get(playbook_list_handler))
        .route("/playbooks/runs/{id}", get(playbook_run_handler))
        .route("/attack-paths/reports", get(attack_list_handler))
        .route("/attack-paths/reports/{id}", get(attack_get_handler))
        .route("/status/incidents", post(status_incident_handler))
        .route("/cases", get(cases_handler))
        .route("/cases/{id}", get(case_detail_handler))
        .route("/cases/{id}/actions", post(case_action_handler))
        .route("/cases/{id}/comments", post(case_comment_handler))
        .route("/cases/{id}/alerts", get(links_handler).post(link_handler))
        .route("/cases/{id}/observables", get(observables_handler).post(observable_handler))
        .layer(axum::middleware::from_fn_with_state(state.clone(), count_request))
        .with_state(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    tokio::spawn(async move { axum::serve(listener, router).await });
    Ok(Stub { address, state })
}


pub const CERT_KEY_BITS: u32 = 2048;


pub const CERT_SHORT_FINGERPRINT: usize = 63;


pub const CERT_ROW_NAMES: usize = 30;


pub const CERT_PAIR: usize = 2;


pub const DHCP_HOSTILE_HOSTNAMES: [&str; 3] = ["evil\u{1b}[31m", "\u{3164}x", "<script>x</script>"];


pub const DHCP_HOSTILE_BYTES: usize = 10_000;


pub const LEASE_SUBNET: i64 = 7;


pub fn lease_item(address: &str, mac: Value, hostname: Value, starts: &str, action: &str) -> Value {
    json!({"address": address, "mac": mac, "hostname": hostname, "starts": starts, "ends": "2026-03-02T00:00:00Z", "action": action, "subnet_id": LEASE_SUBNET})
}


pub fn lease_good(hostname: &str) -> Value {
    lease_item(
        "10.0.0.5",
        json!("AA-BB-CC-DD-EE-FF"),
        json!(hostname),
        "2026-03-01T10:00:00+01:00",
        "lease-assigned",
    )
}


pub fn lease_refused_hostname() -> Value {
    json!({
        "address": "10.0.0.10", "mac": "AA-BB-CC-DD-EE-01", "hostname": null, "hostname_refused": true, "starts": "2026-03-01T00:00:00Z",
        "ends": "2026-03-02T00:00:00Z", "action": "lease-assigned", "subnet_id": LEASE_SUBNET
    })
}


pub fn dhcp_lookup(items: Vec<Value>, skipped: u32, truncated: bool) -> Value {
    json!({"intervals": items, "skipped": skipped, "truncated": truncated})
}


pub fn dhcp_hostile_items() -> Vec<Value> {
    let mut items: Vec<Value> = DHCP_HOSTILE_HOSTNAMES.iter().map(|name| lease_good(name)).collect();
    items.push(lease_good(&"a".repeat(DHCP_HOSTILE_BYTES)));
    items.push(lease_good("-x"));
    items.push(lease_item(
        "-x",
        json!("AA-BB-CC-DD-EE-FF"),
        json!("ok"),
        "2026-03-01T00:00:00Z",
        "lease-assigned",
    ));
    items.push(lease_item(
        "10.0.0.6",
        json!("evil"),
        json!("ok"),
        "2026-03-01T00:00:00Z",
        "lease-assigned",
    ));
    items.push(lease_item(
        "10.0.0.7",
        json!("AA-BB-CC-DD-EE-FF"),
        json!("ok"),
        "not a time",
        "lease-assigned",
    ));
    items.push(lease_item(
        "10.0.0.8",
        json!("AA-BB-CC-DD-EE-FF"),
        json!("fine"),
        "2026-03-01T00:00:00Z",
        "evil\u{1b}action",
    ));
    items
}


pub async fn dhcp_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.dhcp_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => Json(dhcp_lookup((0..MANY_ITEMS).map(|_| lease_good("ok")).collect(), 0, false)).into_response(),
            Mode::Hostile => Json(dhcp_lookup(dhcp_hostile_items(), 1, false)).into_response(),
            Mode::BadCursor => Json(json!({"intervals": LEAK, "skipped": 0, "truncated": false})).into_response(),
            Mode::Chunked => Json(dhcp_lookup(vec![], 0, false)).into_response(),
            Mode::BadId => Json(dhcp_lookup(vec![], 1, false)).into_response(),
            Mode::BadSeverity => Json(dhcp_lookup(vec![], STATE_MANY_SKIPPED, false)).into_response(),
            _ => Json(dhcp_lookup(
                vec![
                    lease_good("host-1.example.com"),
                    lease_item("2001:db8::1", Value::Null, Value::Null, "2026-03-01T00:00:00Z", "lease-state-9"),
                    lease_item(
                        "10.0.0.9",
                        json!("aa:bb:cc:dd:ee:00"),
                        Value::Null,
                        "2026-03-01T00:00:00Z",
                        "lease-expired-reclaimed",
                    ),
                    lease_refused_hostname(),
                ],
                1,
                true,
            ))
            .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const POSTURE_CURSOR: &str = "run1 1772000000000000 4 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


pub const POSTURE_FINISHED_MICROS: i64 = 1_772_000_000_000_000;


pub const POSTURE_TIME_UNIX: i64 = 1_772_000_000;


pub const POSTURE_HOSTILE_BYTES: usize = 10_000;


pub const POSTURE_CUT: u64 = 12;


pub fn posture_item(check: &str, status: &str, severity: &str, title: &str, detail: &str) -> Value {
    json!({
        "uid": "prowler-k8s-uid", "check_id": check, "status": status, "severity": severity, "provider": "kubernetes", "account": "a",
        "region": "r", "resource_uid": "pod/web", "resource_type": "Pod", "time_unix": POSTURE_TIME_UNIX,
        "title": title, "title_cut": 0, "detail": detail, "detail_cut": POSTURE_CUT
    })
}


pub const POSTURE_UNSERVABLE: u32 = 2;


pub const POSTURE_REFUSED: u32 = 2;


pub const POSTURE_ITEMS: u32 = 3;


pub const POSTURE_BAD_FIELD: u32 = 4;


pub const POSTURE_DUPLICATE: u32 = 5;


pub const POSTURE_FOREIGN: u32 = 6;


pub fn posture_run() -> Value {
    posture_run_with(true, Value::Null)
}


pub fn posture_run_with(pending: bool, refused_micros: Value) -> Value {
    json!({
        "run_id": "run1", "finished_micros": POSTURE_FINISHED_MICROS, "refused_micros": refused_micros, "refused_items": POSTURE_REFUSED,
        "items": POSTURE_ITEMS, "unparsable": 0, "bad_field": POSTURE_BAD_FIELD, "duplicate": POSTURE_DUPLICATE,
        "foreign_account": POSTURE_FOREIGN, "refused_pass": 1, "refused_muted": 0, "refused_manual": 0, "refused_fail": 1,
        "store_refused": 0, "refusal_pending": pending
    })
}


pub fn posture_view(run: Value, items: Vec<Value>, unservable: u32, next: Value) -> Value {
    json!({"run": run, "unservable": unservable, "items": items, "next_cursor": next})
}


pub fn posture_worst_items(count: usize) -> Vec<Value> {
    let escaped = "\\u{1b}";
    let item = json!({
        "uid": escaped.repeat(POSTURE_UID_BYTES), "check_id": "worst", "status": "FAIL", "severity": "High", "provider": "kubernetes",
        "account": "a", "region": "r", "resource_uid": "pod/web", "resource_type": "Pod", "time_unix": POSTURE_TIME_UNIX,
        "title": escaped.repeat(POSTURE_TEXT_BYTES), "title_cut": 0, "detail": escaped.repeat(POSTURE_TEXT_BYTES), "detail_cut": 0
    });
    vec![item; count]
}


pub fn posture_hostile_items() -> Vec<Value> {
    vec![
        posture_item(
            "evil\u{1b}[31mcheck",
            "FAIL",
            "High",
            "t\u{1b}[31mitle \u{202e}rtl",
            "det\u{3164}ail <script>x</script>",
        ),
        posture_item("c2", "evil\u{1b}", "weird", "forged \\[12 bytes cut]", &"a".repeat(POSTURE_HOSTILE_BYTES)),
    ]
}


pub async fn posture_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(account): Path<String>, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.posture_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let conflict = state.conflict.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if !authorised(&headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if let Some(code) = conflict {
        conflict_reply(&code)
    } else {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::PostureWorst => Json(posture_view(posture_run(), posture_worst_items(POSTURE_LIMIT), 0, json!(POSTURE_CURSOR))).into_response(),
            Mode::TooMany => Json(posture_view(
                posture_run(),
                (0..=POSTURE_LIMIT).map(|_| posture_item("c", "PASS", "Low", "t", "d")).collect(),
                0,
                Value::Null,
            ))
            .into_response(),
            Mode::Hostile => Json(posture_view(
                posture_run_with(false, json!(POSTURE_FINISHED_MICROS)),
                posture_hostile_items(),
                1,
                json!(POSTURE_CURSOR),
            ))
            .into_response(),
            Mode::BadCursor => Json(posture_view(posture_run(), vec![], 0, json!("bad cursor"))).into_response(),
            Mode::Chunked => Json(posture_view(Value::Null, vec![], 0, Value::Null)).into_response(),
            Mode::BadId => Json(posture_view(posture_run(), vec![], POSTURE_UNSERVABLE, Value::Null)).into_response(),
            Mode::BadSeverity => Json(json!({"run": posture_run(), "unservable": 0, "items": LEAK, "next_cursor": null})).into_response(),
            _ => Json(posture_view(
                posture_run(),
                vec![
                    posture_item("check-1", "FAIL", "Critical", "Title one", "Detail one"),
                    posture_item(&account, "PASS", "Informational", "Title two", "Detail two"),
                    posture_item("c3", "MANUAL", "Fatal", "t3", "d3"),
                ],
                POSTURE_UNSERVABLE,
                json!(POSTURE_CURSOR),
            ))
            .into_response(),
        }
    }
}


pub const REPORT_MANY: usize = 101;


pub const REPORT_FIRST_ID: i64 = 5;


pub const REPORT_HOSTILE_TEXT: &str = "<script>alert(1)</script>\"><img src=x onerror=alert(2)>\u{1b}[31m\u{202e}\u{3164}";


pub const REPORT_LONG: usize = 400;


pub const REPORT_VERSION: u32 = 2;


pub const REPORT_GRC_BYTES: u64 = 1234;


pub const REPORT_ATTACK_BYTES: u64 = 777;


pub const REPORT_STORED_AT: i64 = 1_772_000_000;


pub const REPORT_COUNT: u64 = 11;


pub const REPORT_COUNT_PARTIAL: u64 = 12;


pub const REPORT_COUNT_FAILED: u64 = 13;


pub const REPORT_COUNT_UNKNOWN: u64 = 14;


pub const REPORT_UNSEARCHED: u64 = 3;


pub const REPORT_DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


pub fn report_hostile_text() -> String {
    format!("{REPORT_HOSTILE_TEXT}{}", "z".repeat(REPORT_LONG))
}


pub fn grc_item(id: i64, framework: &str, generated: &str) -> Value {
    json!({"id": id, "framework": framework, "version": REPORT_VERSION, "generated": generated, "digest": REPORT_DIGEST, "bytes": REPORT_GRC_BYTES, "stored_at": REPORT_STORED_AT})
}


pub fn attack_item(id: i64, generated: &str, truncated: bool, unsearched: u64) -> Value {
    json!({
        "id": id, "graph_digest": REPORT_DIGEST, "generated": generated, "digest": REPORT_DIGEST, "bytes": REPORT_ATTACK_BYTES, "truncated": truncated,
        "budget_reached": false, "unsearched_count": unsearched, "stored_at": REPORT_STORED_AT,
    })
}


pub fn report_list_reply(state: &StubState, uri: &axum::http::Uri, headers: &HeaderMap, normal: Value, hostile: Value) -> Response {
    note_forwarded(state, headers);
    state.report_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(headers) {
        match mode_of(state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::TooMany => {
                let first = normal.get("items").and_then(|items| items.get(0)).cloned();
                let mut many = normal.as_object().map_or_else(serde_json::Map::new, Clone::clone);
                many.insert("items".to_string(), json!(vec![first; REPORT_MANY]));
                Json(many).into_response()
            }
            Mode::BadCursor => Json(json!({"items": "wrong"})).into_response(),
            Mode::Chunked => Json(json!({"items": []})).into_response(),
            Mode::Hostile => Json(hostile).into_response(),
            _ => Json(normal).into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub fn report_get_reply(state: &StubState, uri: &axum::http::Uri, headers: &HeaderMap, id: &str, normal: Value, hostile: Value) -> Response {
    note_forwarded(state, headers);
    state.report_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(headers) {
        match mode_of(state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(OVERSIZE_BYTES).into_response(),
            Mode::BadCursor => Json(json!({"unexpected": true})).into_response(),
            _ if id == ONCALL_MISSING_ID => error_reply(StatusCode::NOT_FOUND),
            Mode::Hostile => Json(hostile).into_response(),
            _ => Json(normal).into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub fn backup_item(repository: &str, host: &str, outcome: &str, category: Option<&str>) -> Value {
    json!({
        "repository": repository, "host": host, "path": "/srv/.ostyr-restore-canary", "outcome": outcome,
        "snapshot_id": category.map_or(Some(REPORT_DIGEST), |_word| None), "snapshot_at": category.map_or(Some("2026-03-01T09:00:00Z"), |_word| None),
        "tested_at": "2026-03-02T10:00:00Z", "error_category": category,
    })
}


pub async fn backup_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    let normal = if matches!(mode_of(&state), Mode::StoredValue) {
        json!({"items": [], "truncated": false})
    } else {
        json!({"items": [backup_item("repo-a", "host-1", "restored", None), backup_item("repo-b", "host-2", "run_error", Some("timeout"))], "truncated": false})
    };
    let hostile = json!({"items": [
        backup_item(&report_hostile_text(), &report_hostile_text(), &report_hostile_text(), Some(&report_hostile_text())),
    ], "truncated": true});
    report_list_reply(&state, &uri, &headers, normal, hostile)
}


pub async fn grc_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    let normal = json!({"items": [grc_item(REPORT_FIRST_ID, "iso27001", "2026-03-01"), grc_item(REPORT_FIRST_ID - 1, "cis-v8", "2026-02-01")]});
    let hostile = json!({"items": [
        grc_item(1, &report_hostile_text(), &report_hostile_text()),
        grc_item(-1, "negative", "2026-03-01"),
        grc_item(REPORT_FIRST_ID, "fine-one", "2026-03-01"),
    ]});
    report_list_reply(&state, &uri, &headers, normal, hostile)
}


pub async fn grc_get_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, uri: axum::http::Uri) -> Response {
    let body = |framework: &str, generated: &str| {
        json!({
            "tenant": "a", "framework": framework, "version": REPORT_VERSION, "generated": generated,
            "counts": {"compliant": REPORT_COUNT, "partially_compliant": REPORT_COUNT_PARTIAL, "non_compliant": REPORT_COUNT_FAILED, "not_assessable": REPORT_COUNT_UNKNOWN},
            "controls": [{"id": "a"}, {"id": "b"}, {"id": "c"}], "gaps": [{"id": "g"}], "plan": [],
        })
    };
    report_get_reply(
        &state,
        &uri,
        &headers,
        &id,
        body("iso27001", "2026-03-01"),
        body(&report_hostile_text(), &report_hostile_text()),
    )
}


pub async fn attack_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    let normal = json!({"items": [
        attack_item(REPORT_FIRST_ID, "2026-03-01T10:00:00Z", false, 0),
        attack_item(REPORT_FIRST_ID - 1, "2026-02-01T10:00:00Z", true, REPORT_UNSEARCHED),
    ]});
    let hostile = json!({"items": [
        attack_item(1, &report_hostile_text(), false, 0),
        attack_item(-1, "2026-03-01T10:00:00Z", false, 0),
        attack_item(REPORT_FIRST_ID, "2026-03-01T10:00:00+01:00", false, 0),
    ]});
    report_list_reply(&state, &uri, &headers, normal, hostile)
}


pub async fn attack_get_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, uri: axum::http::Uri) -> Response {
    let (truncated, budget, unsearched) = match mode_of(&state) {
        Mode::BadId => (false, true, json!([])),
        Mode::StoredValue => (false, false, json!([])),
        Mode::Hostile => (false, false, json!([{"id": "x", "reason": "path_cap"}])),
        _ => (true, false, json!([{"id": "x", "reason": "path_cap"}])),
    };
    let body = |digest: &str| {
        json!({
            "graph_digest": digest, "truncated": truncated, "budget_reached": budget, "unsearched": unsearched,
            "paths": [{"nodes": ["a", "b"]}, {"nodes": ["a", "c"]}], "choke_points": [{"node": "b", "paths_through": REPORT_VERSION}], "recommendations": [],
        })
    };
    report_get_reply(&state, &uri, &headers, &id, body(REPORT_DIGEST), body(&report_hostile_text()))
}


pub const CSV_STUB_BODY: &str = "control,title\r\nc1,'=x\r\n";


pub const SLA_ID: &str = "weekly_20260301T000000Z";


pub const SLA_OLDER_ID: &str = "weekly_20260222T000000Z";


pub const SLA_CURSOR: &str = "42";


pub const SLA_LINES_TOO_MANY: usize = 501;


pub const SLA_ITEMS_TOO_MANY: usize = 201;


pub const SLA_CSV_OVERSIZE_BYTES: usize = 4_300_000;


pub const SLA_START: i64 = 1_772_323_200;


pub const SLA_END: i64 = 1_772_928_000;


pub const SLA_BYTES: u64 = 321;


pub const SLA_USED: i64 = 5;


pub const SLA_ALLOWED: i64 = 604;


pub const SLA_DOWN: i64 = 6;


pub const SLA_UNKNOWN: i64 = 7;


pub const SLA_SERVICES: u64 = 2;


pub const SLA_TOTAL_USED: i64 = 9;


pub const SLA_TOTAL_DOWN: i64 = 10;


pub const SLA_TOTAL_UNKNOWN: i64 = 11;


pub fn sla_item(report_id: &str, definition: &str) -> Value {
    json!({"report_id": report_id, "definition_id": definition, "period_start": SLA_START, "period_end": SLA_END, "stored_at": REPORT_STORED_AT, "bytes": SLA_BYTES})
}


pub fn sla_line(name: &str, availability: Option<&str>) -> Value {
    sla_line_with(name, "99.900", availability, "uptime")
}


pub fn sla_line_with(name: &str, objective: &str, availability: Option<&str>, method: &str) -> Value {
    json!({
        "name": name, "objective_percent": objective, "availability_percent": availability, "budget_used_seconds": SLA_USED, "budget_allowed_seconds": SLA_ALLOWED,
        "down_seconds": SLA_DOWN, "unknown_seconds": SLA_UNKNOWN, "method": method,
    })
}


pub async fn sla_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    let next = if matches!(mode_of(&state), Mode::BadId) { "0a" } else { SLA_CURSOR };
    let items = if matches!(mode_of(&state), Mode::StoredValue) {
        vec![json!({"report_id": true})]
    } else {
        vec![sla_item(SLA_ID, "weekly"), sla_item(SLA_OLDER_ID, "weekly")]
    };
    let normal = json!({"items": items, "next_cursor": next});
    let hostile = json!({"items": [
        sla_item(SLA_ID, &report_hostile_text()),
        sla_item("../x", "bad-id"),
        sla_item(&report_hostile_text(), "bad-id-two"),
    ], "next_cursor": null});
    if matches!(mode_of(&state), Mode::TooMany) {
        state.report_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
        Json(json!({"items": vec![sla_item(SLA_ID, "weekly"); SLA_ITEMS_TOO_MANY], "next_cursor": null})).into_response()
    } else {
        report_list_reply(&state, &uri, &headers, normal, hostile)
    }
}


pub async fn sla_get_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, uri: axum::http::Uri) -> Response {
    let many: Vec<Value> = (0..SLA_LINES_TOO_MANY).map(|_| sla_line("svc", None)).collect();
    let body = |lines: Vec<Value>| json!({"tenant": "a", "start": SLA_START, "end": SLA_END, "lines": lines, "totals": {"services": SLA_SERVICES, "budget_used_seconds": SLA_TOTAL_USED, "down_seconds": SLA_TOTAL_DOWN, "unknown_seconds": SLA_TOTAL_UNKNOWN}});
    let normal = if matches!(mode_of(&state), Mode::TooMany) {
        body(many)
    } else if matches!(mode_of(&state), Mode::StoredValue) {
        body(vec![json!({"name": true})])
    } else {
        body(vec![sla_line("web", Some("99.990")), sla_line("db", None)])
    };
    let hostile = body(vec![sla_line_with(
        &report_hostile_text(),
        &report_hostile_text(),
        Some(&report_hostile_text()),
        &report_hostile_text(),
    )]);
    report_get_reply(&state, &uri, &headers, &id, normal, hostile)
}


pub async fn sla_csv_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(_id): Path<String>, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.report_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            Mode::Oversize => "x".repeat(SLA_CSV_OVERSIZE_BYTES).into_response(),
            _ => (
                [
                    ("content-type", "application/octet-stream"),
                    ("content-disposition", "attachment; filename=\"evil.sh\""),
                ],
                CSV_STUB_BODY,
            )
                .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub async fn grc_csv_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(_id): Path<String>, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.report_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    if authorised(&headers) {
        match mode_of(&state) {
            Mode::Status(status) => error_reply(status),
            _ => (
                [
                    ("content-type", "application/octet-stream"),
                    ("content-disposition", "attachment; filename=\"evil.sh\""),
                ],
                CSV_STUB_BODY,
            )
                .into_response(),
        }
    } else {
        error_reply(StatusCode::UNAUTHORIZED)
    }
}


pub const PLAYBOOK_MAX_LIMIT: usize = 100;


pub const PLAYBOOK_CURSOR: &str = "77";


pub const PLAYBOOK_CREATED: i64 = 1_772_323_200;


pub const PLAYBOOK_STEPS: u64 = 3;


pub const PLAYBOOK_OMITTED_EVENTS: u64 = 12;


pub fn playbook_item(id: &str, text: &str) -> Value {
    json!({"id": id, "alert_id": text, "playbook": text, "mode": text, "outcome": text, "steps": PLAYBOOK_STEPS, "created": PLAYBOOK_CREATED})
}


pub fn playbook_run_json(id: &str, text: &str, trace: Value) -> Value {
    let mut run = playbook_item(id, text);
    if let Some(object) = run.as_object_mut() {
        object.insert("trace".to_owned(), trace);
    }
    run
}


pub fn playbook_default_trace() -> Value {
    json!([
        {"kind": "step", "outcome": "ok", "path": "p/1", "action": "isolate", "connector": "edr", "step": "s1", "params": {"host": "asset", "reason": "text"}},
        {"kind": "omitted", "events": PLAYBOOK_OMITTED_EVENTS}
    ])
}


pub fn playbook_json_reply(body: String) -> Response {
    ([("content-type", "application/json")], body).into_response()
}


pub fn playbook_limit_refused(uri: &axum::http::Uri) -> bool {
    uri.query()
        .unwrap_or("")
        .split('&')
        .filter_map(|pair| pair.strip_prefix("limit="))
        .any(|value| value.parse::<usize>().map_or(true, |limit| limit == 0 || limit > PLAYBOOK_MAX_LIMIT))
}


pub async fn playbook_list_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.playbook_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let forged = state.playbook_reply.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if !authorised(&headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if playbook_limit_refused(&uri) {
        error_reply(StatusCode::BAD_REQUEST)
    } else {
        match (mode_of(&state), forged) {
            (Mode::Status(status), _) => error_reply(status),
            (_, Some(body)) => playbook_json_reply(body),
            _ => Json(json!({
                "items": [playbook_item(&id_of('a'), "nightly"), playbook_item(&id_of('b'), "nightly")],
                "next_cursor": PLAYBOOK_CURSOR
            }))
            .into_response(),
        }
    }
}


pub async fn playbook_run_handler(State(state): State<Arc<StubState>>, headers: HeaderMap, Path(id): Path<String>, uri: axum::http::Uri) -> Response {
    note_forwarded(&state, &headers);
    state.playbook_paths.lock().unwrap_or_else(PoisonError::into_inner).push(uri.to_string());
    let forged = state.playbook_reply.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if !authorised(&headers) {
        error_reply(StatusCode::UNAUTHORIZED)
    } else if uri.query().is_some() {
        error_reply(StatusCode::BAD_REQUEST)
    } else {
        match (mode_of(&state), forged) {
            (Mode::Status(status), _) => error_reply(status),
            (_, Some(body)) => playbook_json_reply(body),
            _ => Json(playbook_run_json(&id, "nightly", playbook_default_trace())).into_response(),
        }
    }
}
