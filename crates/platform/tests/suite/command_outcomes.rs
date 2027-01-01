use crate::events::{
    accept_guarded, bound_port, read_request, respond, site_timed, status_of, write_settings_timed, Site, CLEAN_NAMES, GATE_WAIT, PATIENT_TIMEOUT_MS,
};
use crate::fixture::{body_json, call, login, PINGER, READER};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use core_api::model::ApiIdentity;
use hunt_packs::command_outcome::{OutcomeKey, OutcomePair, OutcomeReadError, OutcomeRows};
use hunt_packs::events::{FetchSettings, LimitKind};
use platform::command_outcomes::{
    answer, busy_response, command_outcomes_access, command_outcomes_document, decimal, error_category, failure_response, key_of, pair_view,
    read_outcome, valid_reason, view_of, OutcomeState, KIND_SPANS, OUTCOME_PATH,
};
use platform::permits::SMALL_CAP;
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::thread::{spawn, JoinHandle};
use tempfile::tempdir;
use tokio::sync::Semaphore;


const PATH: &str = "/commands/ping/agent1/7/1000";


const STATUS_PATH: &str = "/commands/collect_status/agent1/7/1000";


const SCAN_PATH: &str = "/commands/av_scan/agent1/7/1000";


const MARKER_REASON: &str = "zz_marker_reason";


const SEQUENCE: u64 = 7;


const ISSUED_AT: u64 = 1_000;


const FROM_MS: &str = "param_from_ms=400000";


const TO_MS: &str = "param_to_ms=2200000";


const SCAN_TO_MS: &str = "param_to_ms=5560000";


const ROUTINE_END: u64 = 1_300;


const SCAN_END: u64 = 4_660;


const SCAN_SPAN: u64 = 3_660;


const MAX_U64: &str = "18446744073709551615";


const OVER_U64: &str = "18446744073709551616";


const TWENTY_ONE_DIGITS: &str = "100000000000000000000";


const HUGE_AGENT: usize = 60_000;


const EXTRA_BYTES: usize = 100;


const SHOWN_PATH: usize = 60;


pub struct Stand {
    pub handle: JoinHandle<io::Result<Vec<String>>>,
    pub read_seen: Receiver<()>,
}


pub fn ok_reply(body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}


pub fn cut_reply(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len() + EXTRA_BYTES
    )
    .into_bytes()
}


pub fn error_reply() -> Vec<u8> {
    b"HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: 159\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
}


fn line(outcome: &str, reason: &str) -> String {
    format!("{}\n", serde_json::json!({ "out_outcome": outcome, "out_reason": reason }))
}


pub fn stand(listener: TcpListener, reply: Vec<u8>, gate: Option<Receiver<()>>) -> (Stand, Receiver<()>) {
    let (announce, read_seen) = channel();
    let (done_tx, done_rx) = channel();
    let handle = spawn(move || {
        let mut first = accept_guarded(&listener)?;
        let check = read_request(&mut first)?;
        respond(&mut first, format!("{}\n", CLEAN_NAMES.join("\n")).as_bytes())?;
        let mut stream: TcpStream = accept_guarded(&listener)?;
        let seen = read_request(&mut stream)?;
        announce.send(()).map_err(io::Error::other)?;
        if let Some(held) = gate {
            held.recv_timeout(GATE_WAIT).map_err(io::Error::other)?;
        }
        stream.write_all(&reply)?;
        done_tx.send(()).map_err(io::Error::other)?;
        Ok(vec![check, seen])
    });
    (Stand { handle, read_seen }, done_rx)
}


struct Served {
    status: StatusCode,
    json: serde_json::Value,
    statement: String,
    site: Site,
}


async fn served(reply: Vec<u8>, path: &str) -> Result<Served, TestError> {
    let (listener, port) = bound_port()?;
    let fixed = site_timed("events", port, PATIENT_TIMEOUT_MS)?;
    let (running, _done) = stand(listener, reply, None);
    let token = login(&fixed.router, READER).await?;
    let response = call(&fixed.router, "GET", path, Some(&token), Body::empty()).await?;
    let status = response.status();
    let json = body_json(response).await?;
    let seen = running.handle.join().map_err(|_| "stand-in panicked")??;
    Ok(Served {
        status,
        json,
        statement: seen.get(1).ok_or("no read")?.clone(),
        site: fixed,
    })
}


fn state_text(json: &serde_json::Value) -> Option<&str> {
    json.get("state").and_then(serde_json::Value::as_str)
}


#[tokio::test]
async fn a_reported_failure_is_read_with_the_tenant_agent_and_window_of_the_command() -> TestResult {
    let result = served(ok_reply(&line("failure", MARKER_REASON)), PATH).await?;
    assert_eq!(result.status, StatusCode::OK);
    assert_eq!(state_text(&result.json), Some("failure"));
    assert_eq!(result.json.get("source").and_then(serde_json::Value::as_str), Some("agent_reported"));
    assert_eq!(result.json.get("reason").and_then(serde_json::Value::as_str), Some(MARKER_REASON));
    assert!(result.json.get("reported_at").is_none());
    let statement = result.statement.as_str();
    for expected in [
        "param_tenant=acme",
        "param_agent=agent1",
        "param_kind=ping",
        "param_sequence=7",
        "param_issued_at=1000",
        FROM_MS,
        TO_MS,
    ] {
        assert!(statement.contains(expected), "{expected} in {statement}");
    }
    assert_eq!(result.site.permits.available_permits(), SMALL_CAP);
    Ok(())
}


#[tokio::test]
async fn a_scan_outcome_is_read_over_the_hour_a_scan_may_take_and_its_word_is_passed_on() -> TestResult {
    let result = served(ok_reply(&line("failure", "scan_ended")), SCAN_PATH).await?;
    assert_eq!(result.status, StatusCode::OK);
    assert_eq!(
        result.json,
        serde_json::json!({ "state": "failure", "source": "agent_reported", "reason": "scan_ended" })
    );
    let statement = result.statement.as_str();
    for expected in [
        "param_tenant=acme",
        "param_agent=agent1",
        "param_kind=av_scan",
        "param_sequence=7",
        "param_issued_at=1000",
        FROM_MS,
        SCAN_TO_MS,
    ] {
        assert!(statement.contains(expected), "{expected} in {statement}");
    }
    Ok(())
}


#[tokio::test]
async fn a_scan_that_says_both_no_threat_and_a_threat_is_a_conflict() -> TestResult {
    let both = format!("{}{}", line("failure", "threat_found"), line("success", "ok"));
    let conflict = served(ok_reply(&both), SCAN_PATH).await?;
    assert_eq!(conflict.status, StatusCode::OK);
    assert_eq!(
        conflict.json,
        serde_json::json!({ "state": "outcome_conflict", "source": "agent_reported" })
    );
    Ok(())
}


#[tokio::test]
async fn one_read_leaves_one_api_request_record_with_the_route_only_and_no_outcome_text() -> TestResult {
    let result = served(ok_reply(&line("failure", MARKER_REASON)), PATH).await?;
    let audit = std::fs::read_to_string(result.site.dir.path().join("audit.log"))?;
    let records: Vec<&str> = audit
        .lines()
        .filter(|text| text.contains("api.request") && text.contains("/commands/"))
        .collect();
    assert_eq!(records.len(), 1, "{audit}");
    let record = records.first().ok_or("no record")?;
    assert!(record.contains(OUTCOME_PATH), "{record}");
    assert!(!audit.contains(MARKER_REASON) && !audit.contains("agent1"), "{audit}");
    assert!(!audit.contains("command.outcome"), "{audit}");
    Ok(())
}


#[tokio::test]
async fn no_row_is_outcome_unknown_and_two_distinct_rows_are_a_conflict() -> TestResult {
    let empty = served(ok_reply(""), PATH).await?;
    assert_eq!((empty.status, state_text(&empty.json)), (StatusCode::OK, Some("outcome_unknown")));
    assert!(empty.json.get("reason").is_none());
    let two = format!("{}{}", line("failure", "bad_one"), line("success", "ok"));
    let conflict = served(ok_reply(&two), STATUS_PATH).await?;
    assert_eq!((conflict.status, state_text(&conflict.json)), (StatusCode::OK, Some("outcome_conflict")));
    assert!(conflict.statement.contains("param_kind=collect_status"));
    assert!(conflict.statement.contains(TO_MS), "{}", conflict.statement);
    assert!(!conflict.json.to_string().contains("bad_one"));
    Ok(())
}


#[tokio::test]
async fn a_poisoned_reason_or_outcome_is_named_and_never_echoed() -> TestResult {
    for (outcome, reason, expected) in [
        ("failure", "bad\"quote", "reason_invalid"),
        ("failure", "ctl\u{7}byte", "reason_invalid"),
        ("success", "not_ok_marker", "reason_invalid"),
        ("failure", "ok", "reason_invalid"),
        ("weird_marker", "ok", "outcome_invalid"),
    ] {
        let result = served(ok_reply(&line(outcome, reason)), PATH).await?;
        assert_eq!(state_text(&result.json), Some(expected), "{outcome} {reason}");
        let text = result.json.to_string();
        assert!(!text.contains("marker") && !text.contains("quote") && !text.contains("byte"), "{text}");
    }
    Ok(())
}


#[tokio::test]
async fn a_store_that_is_down_cut_or_wrong_is_the_named_503_and_never_an_unknown_outcome() -> TestResult {
    let down = site_timed("events", 1, PATIENT_TIMEOUT_MS)?;
    let token = login(&down.router, READER).await?;
    let response = call(&down.router, "GET", PATH, Some(&token), Body::empty()).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().contains_key("retry-after"));
    let json = body_json(response).await?;
    assert_eq!(
        json.pointer("/error/code").and_then(serde_json::Value::as_str),
        Some("outcome_store_unavailable")
    );
    assert_eq!(down.permits.available_permits(), SMALL_CAP);
    let three = format!("{}{}{}", line("failure", "a"), line("failure", "b"), line("failure", "c"));
    for reply in [
        cut_reply(&line("success", "ok")),
        error_reply(),
        ok_reply(&three),
        ok_reply("{\"exception\":\"boom\"}\n"),
    ] {
        let result = served(reply, PATH).await?;
        assert_eq!(result.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            result.json.pointer("/error/code").and_then(serde_json::Value::as_str),
            Some("outcome_store_unavailable")
        );
        assert!(state_text(&result.json).is_none());
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_path_is_a_400_before_any_connection() -> TestResult {
    let fixed = site_timed("events", 1, PATIENT_TIMEOUT_MS)?;
    let token = login(&fixed.router, READER).await?;
    let huge = format!("/commands/ping/{}/7/1000", "a".repeat(HUGE_AGENT));
    let long_sequence = format!("/commands/ping/agent1/{TWENTY_ONE_DIGITS}/1000");
    let over_sequence = format!("/commands/ping/agent1/{OVER_U64}/1000");
    let over_issued = format!("/commands/ping/agent1/7/{OVER_U64}");
    let max_issued = format!("/commands/ping/agent1/7/{MAX_U64}");
    let max_scan = format!("/commands/av_scan/agent1/7/{MAX_U64}");
    let paths = [
        "/commands/isolate/agent1/7/1000",
        "/commands/kill/agent1/7/1000",
        "/commands/PING/agent1/7/1000",
        "/commands/AV_SCAN/agent1/7/1000",
        "/commands/av_scan%20/agent1/7/1000",
        "/commands/ping/-x/7/1000",
        "/commands/ping/.hidden/7/1000",
        "/commands/ping/a%2Fb/7/1000",
        "/commands/ping/a%FFb/7/1000",
        "/commands/ping/agent1/07/1000",
        "/commands/ping/agent1/7/01000",
        "/commands/ping/agent1/+7/1000",
        "/commands/ping/agent1/7/1000?tenant=b",
        huge.as_str(),
        long_sequence.as_str(),
        over_sequence.as_str(),
        over_issued.as_str(),
        max_issued.as_str(),
        max_scan.as_str(),
    ];
    for path in paths {
        let response = call(&fixed.router, "GET", path, Some(&token), Body::empty()).await?;
        assert_eq!(
            response.status(),
            StatusCode::BAD_REQUEST,
            "{}",
            path.chars().take(SHOWN_PATH).collect::<String>()
        );
    }
    assert_eq!(fixed.permits.available_permits(), SMALL_CAP);
    Ok(())
}


#[tokio::test]
async fn the_route_needs_events_read_and_is_absent_without_the_module() -> TestResult {
    let fixed = site_timed("events", 1, PATIENT_TIMEOUT_MS)?;
    let pinger = login(&fixed.router, PINGER).await?;
    assert_eq!(status_of(&fixed.router, "GET", PATH, Some(&pinger)).await?, StatusCode::FORBIDDEN);
    assert_eq!(status_of(&fixed.router, "GET", PATH, None).await?, StatusCode::UNAUTHORIZED);
    let reader = login(&fixed.router, READER).await?;
    for method in ["POST", "PUT", "DELETE", "HEAD"] {
        assert_eq!(
            status_of(&fixed.router, method, PATH, Some(&reader)).await?,
            StatusCode::FORBIDDEN,
            "{method}"
        );
    }
    let document = body_json(call(&fixed.router, "GET", "/openapi.json", Some(&reader), Body::empty()).await?).await?;
    assert!(document.get("paths").and_then(|paths| paths.get(OUTCOME_PATH)).is_some());
    let other = crate::fixture::fixture("alerts")?;
    let token = login(&other.router, READER).await?;
    assert_eq!(status_of(&other.router, "GET", PATH, Some(&token)).await?, StatusCode::FORBIDDEN);
    assert_eq!(status_of(&other.router, "GET", PATH, None).await?, StatusCode::UNAUTHORIZED);
    Ok(())
}


async fn second_while_held(
    fixed: &Site,
    token: &str,
    read_seen: Receiver<()>,
    release: std::sync::mpsc::Sender<()>,
) -> Result<(StatusCode, bool, usize), TestError> {
    tokio::task::spawn_blocking(move || read_seen.recv_timeout(GATE_WAIT)).await??;
    let response = call(&fixed.router, "GET", PATH, Some(token), Body::empty()).await?;
    let retry = response.headers().contains_key("retry-after");
    let held = fixed.permits.available_permits();
    release.send(())?;
    Ok((response.status(), retry, held))
}


#[tokio::test]
async fn a_read_held_inside_the_store_call_keeps_its_permit_and_a_second_read_is_a_429() -> TestResult {
    let (listener, port) = bound_port()?;
    let fixed = site_timed("events", port, PATIENT_TIMEOUT_MS)?;
    let spare = Arc::clone(&fixed.permits).try_acquire_many_owned(u32::try_from(SMALL_CAP - 1)?)?;
    let (release, held) = channel();
    let (running, _done) = stand(listener, ok_reply(&line("success", "ok")), Some(held));
    let token = login(&fixed.router, READER).await?;
    let (first, second) = tokio::join!(
        call(&fixed.router, "GET", PATH, Some(&token), Body::empty()),
        second_while_held(&fixed, &token, running.read_seen, release)
    );
    let (status, retry, permits_while_held) = second?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(retry);
    assert_eq!(permits_while_held, 0);
    let served_first = first?;
    assert_eq!(served_first.status(), StatusCode::OK);
    assert_eq!(state_text(&body_json(served_first).await?), Some("success"));
    running.handle.join().map_err(|_| "stand-in panicked")??;
    drop(spare);
    assert_eq!(fixed.permits.available_permits(), SMALL_CAP);
    Ok(())
}


fn pair(outcome: &str, reason: &str) -> OutcomePair {
    OutcomePair {
        outcome: outcome.to_owned(),
        reason: reason.to_owned(),
    }
}


#[test]
fn decimals_have_no_sign_no_leading_zero_and_fit_u64() -> TestResult {
    assert_eq!(decimal("7"), Some(SEQUENCE));
    assert_eq!(decimal(MAX_U64), Some(u64::MAX));
    for refused in ["", "0", "07", "+7", "-7", "7a", "٣", OVER_U64, TWENTY_ONE_DIGITS] {
        assert_eq!(decimal(refused), None, "{refused}");
    }
    Ok(())
}


#[test]
fn the_key_takes_its_expiry_from_the_span_of_its_kind_and_refuses_each_bad_part() -> TestResult {
    let key = key_of("ping", "agent1", "7", "1000").ok_or("refused")?;
    assert_eq!(
        key,
        OutcomeKey {
            kind: "ping".to_owned(),
            agent: "agent1".to_owned(),
            sequence: SEQUENCE,
            issued_at: ISSUED_AT,
            expires_at: ISSUED_AT + command_issue::limits::LIFETIME_SECONDS,
        }
    );
    let ends: Vec<(&str, Option<u64>)> = KIND_SPANS
        .iter()
        .map(|(kind, _)| (*kind, key_of(kind, "agent1", "7", "1000").map(|found| found.expires_at)))
        .collect();
    assert_eq!(
        ends,
        [
            ("ping", Some(ROUTINE_END)),
            ("collect_status", Some(ROUTINE_END)),
            ("av_scan", Some(SCAN_END))
        ]
    );
    let last = u64::MAX - SCAN_SPAN;
    assert_eq!(
        key_of("av_scan", "agent1", "7", &last.to_string()).map(|found| found.expires_at),
        Some(u64::MAX)
    );
    assert!(key_of("av_scan", "agent1", "7", &(last + 1).to_string()).is_none());
    assert!(key_of("ping", "agent1", "7", MAX_U64).is_none());
    assert!(key_of("kill", "agent1", "7", "1000").is_none());
    assert!(key_of("ping", "-agent", "7", "1000").is_none());
    assert!(key_of("ping", "", "7", "1000").is_none());
    assert!(key_of("ping", "agent1", "0", "1000").is_none());
    assert!(key_of("ping", "agent1", "7", "0").is_none());
    Ok(())
}


#[test]
fn the_reason_grammar_is_the_agent_line_word() -> TestResult {
    assert!(valid_reason("ok") && valid_reason("a_b9") && valid_reason(&"a".repeat(hunt_packs::command_outcome::REASON_CUT)));
    for refused in [
        "",
        "A",
        "a b",
        "a-b",
        "a\"",
        "é",
        "a\u{7}",
        &"a".repeat(hunt_packs::command_outcome::REASON_CUT + 1),
    ] {
        assert!(!valid_reason(refused), "{refused:?}");
    }
    Ok(())
}


#[test]
fn each_stored_pair_has_one_named_answer() -> TestResult {
    let cases = [
        (pair("success", "ok"), "success", Some("ok")),
        (pair("failure", "signature_refused"), "failure", Some("signature_refused")),
        (pair("failure", "ok"), "reason_invalid", None),
        (pair("success", "fine"), "reason_invalid", None),
        (pair("success", "OK"), "reason_invalid", None),
        (pair("failure", "Bad"), "reason_invalid", None),
        (pair("failure", ""), "reason_invalid", None),
        (pair("Success", "ok"), "outcome_invalid", None),
        (pair("", "ok"), "outcome_invalid", None),
    ];
    for (stored, state, reason) in cases {
        let view = pair_view(&stored);
        assert_eq!((view.state, view.reason.as_deref()), (state, reason), "{stored:?}");
        assert_eq!(view.source, "agent_reported");
    }
    let rows = |pairs: Vec<OutcomePair>| view_of(&OutcomeRows { pairs }).state;
    assert_eq!(rows(vec![]), "outcome_unknown");
    assert_eq!(rows(vec![pair("success", "ok")]), "success");
    assert_eq!(rows(vec![pair("success", "ok"), pair("failure", "x")]), "outcome_conflict");
    Ok(())
}


#[test]
fn every_read_error_but_a_bad_key_is_the_named_503() -> TestResult {
    let errors = [
        OutcomeReadError::BadKey,
        OutcomeReadError::Window,
        OutcomeReadError::ReadLimit(LimitKind::Rows),
        OutcomeReadError::BodyOverCap,
        OutcomeReadError::MalformedReply,
        OutcomeReadError::ProfileChanged(1),
        OutcomeReadError::Unavailable,
        OutcomeReadError::Refused,
        OutcomeReadError::Setup,
    ];
    let categories: std::collections::BTreeSet<&str> = errors.iter().map(error_category).collect();
    assert_eq!(categories.len(), errors.len());
    for error in &errors {
        let expected = if *error == OutcomeReadError::BadKey {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        assert_eq!(failure_response(error).status(), expected, "{error:?}");
    }
    assert_eq!(busy_response().status(), StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[tokio::test]
async fn a_cancelled_read_task_is_a_fixed_500() -> TestResult {
    let pending = tokio::spawn(std::future::pending::<Result<OutcomeRows, OutcomeReadError>>());
    pending.abort();
    let response = answer(pending.await);
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}


fn never_read(_: &FetchSettings, _: &core_pg::scope::TenantScope, _: &OutcomeKey) -> Result<OutcomeRows, OutcomeReadError> {
    Err(OutcomeReadError::Setup)
}


#[tokio::test]
async fn a_tenant_the_scope_refuses_is_a_500_before_the_permit_or_the_read() -> TestResult {
    let dir = tempdir()?;
    let file = write_settings_timed(dir.path(), 1, PATIENT_TIMEOUT_MS)?;
    let settings = hunt_packs::events::load_events_settings(&file)?;
    let permits = Arc::new(Semaphore::new(1));
    let state = OutcomeState {
        settings: Arc::new(move || FetchSettings::clone(&settings)),
        permits: Arc::clone(&permits),
        read: never_read,
    };
    let identity = ApiIdentity {
        module: "platform".to_owned(),
        tenant: "-x".to_owned(),
        generation: 0,
    };
    let key = key_of("ping", "agent1", "7", "1000").ok_or("refused")?;
    let refused = read_outcome(&identity, &state, key.clone()).await;
    assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let good = ApiIdentity {
        tenant: "acme".to_owned(),
        ..identity
    };
    assert_eq!(read_outcome(&good, &state, key).await.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(permits.available_permits(), 1);
    Ok(())
}


#[test]
fn the_access_table_and_document_name_the_route() -> TestResult {
    let access = command_outcomes_access();
    assert_eq!(access.len(), 1);
    assert!(access.values().all(|rule| rule.sensitive));
    assert!(command_outcomes_document().paths.paths.contains_key(OUTCOME_PATH));
    Ok(())
}


#[test]
fn the_document_says_how_each_scan_answer_is_told_to_a_person() -> TestResult {
    let document = serde_json::to_value(command_outcomes_document())?;
    let operation = document
        .get("paths")
        .and_then(|paths| paths.get(OUTCOME_PATH))
        .and_then(|path| path.get("get"))
        .ok_or("no operation")?;
    let text = |pointer: &str| operation.pointer(pointer).and_then(serde_json::Value::as_str).unwrap_or("");
    assert_eq!(text("/parameters/0/description"), "ping, collect_status or av_scan");
    let answers = text("/responses/200/description");
    let rows: Vec<&str> = answers.lines().filter(|row| row.starts_with("- ")).collect();
    assert_eq!(
        rows,
        [
            "- `success`, `ok`: \"no threat found in what was scanned\"; never \"clean\" or \"safe\"",
            "- `failure`, `threat_found`: \"threat found\"",
            "- `failure`, `spool_full` or `append_failed`: \"threat found, its event was not stored: read the audit log of the machine\"",
            "- `failure`, `scan_ended`: \"ended, nothing proved: look at the malware events of the machine\"",
            "- `failure`, any other word: \"no result\", with the word as it is, and \
             \"a threat may have been found: look at the malware events of the machine\"",
            "- `outcome_unknown`: \"no answer: running, refused, lost, or the machine is offline\"; a scan takes up to one hour",
            "- `outcome_conflict`, `reason_invalid`, `outcome_invalid`: \"unreadable answer: look at the malware events of the machine\"",
        ]
    );
    assert!(answers.ends_with("Malware events are matched by path, never by time."), "{answers}");
    assert!(answers.contains("on Windows every scan is a `failure`"), "{answers}");
    assert!(text("/responses/503/description").contains("`read_limit`"));
    Ok(())
}
