use crate::fake::{approval_count, calls, id_of, insert, seeded_row, Fake, BINDING_CELLS};
use crate::fixture::{
    fixture, fixture_with, other_tenant, Fixture, APPROVER, COMMAND_APPROVER, COMMAND_REQUESTER_ONLY, NOBODY, PASSWORD, REQUESTER,
    SECOND_COMMAND_APPROVER, SHELL_ONLY, TOTP_SECRET_BYTES, TOTP_SECRET_FILL,
};
use crate::http::{body_json, call, login};
use crate::types::{Failure, TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use core_auth::totp::{code_for_step, unix_seconds, TOTP_STEP_SECONDS};
use remote_shell::access_api::{
    access_requests_document, command_list, command_pending_flow, command_view, COMMAND_APPROVE_PATH, COMMAND_PENDING_PATH, DESKTOP_APPROVE_PATH,
    SHELL_APPROVE_PATH,
};
use remote_shell::access_api_model::AccessBackend;
use remote_shell::command_request_model::{CommandPendingPage, CommandRow};
use remote_shell::error::ApprovalError;
use remote_shell::request::PENDING_LIST_LIMIT;
use remote_shell::request_model::{RequestKind, RequestRow};
use remote_shell::store_model::Cell;
use serde_json::{json, Value};
use std::sync::Arc;
use time::OffsetDateTime;


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const SUMMARY: &str = "update version=2.4.1 <b>&amp;</b>";


const FRESH: i64 = 10;


const EXPIRED: i64 = 901;


const DIGEST_PREFIX: &str = "0123456789ab";


const EXTRA: usize = 1;


const NUMBER_SELF: usize = 2;


const NUMBER_DESKTOP: usize = 3;


const NUMBER_EXPIRED: usize = 4;


const NUMBER_CONTROL_ESCAPE: usize = 2;


const NUMBER_CONTROL_BREAK: usize = 3;


const NUMBER_EMPTY: usize = 4;


const NUMBER_UNBOUND: usize = 5;


const SKIPPED_ROWS: usize = 4;


const MISSING: usize = 999;


const LONG_ID: usize = 33;


const AUDIT_RECORDS: usize = 3;


const PAIR: usize = 2;


const FAILURE_CASES: usize = 3;


pub async fn login_totp(router: &axum::Router, user: &str) -> Result<String, TestError> {
    let code = code_for_step(
        &[TOTP_SECRET_FILL; TOTP_SECRET_BYTES],
        unix_seconds(OffsetDateTime::now_utc())? / TOTP_STEP_SECONDS,
    );
    let body = Body::from(json!({ "username": user, "password": PASSWORD, "totp_code": code }).to_string());
    let json = body_json(call(router, "POST", "/auth/login", None, body).await?).await?;
    Ok(json.get("token").and_then(Value::as_str).ok_or("no token")?.to_owned())
}


async fn send(fx: &Fixture, method: &str, path: &str, token: &str) -> Result<(StatusCode, Value, Option<String>), TestError> {
    let response = call(&fx.router, method, path, Some(token), Body::empty()).await?;
    let status = response.status();
    let cache = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    Ok((status, body_json(response).await?, cache))
}


fn code_of(json: &Value) -> Option<&str> {
    json.get("error").and_then(|error| error.get("code")).and_then(Value::as_str)
}


fn now_seconds() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}


fn cells(summary: &str) -> [Cell; BINDING_CELLS] {
    [
        Cell::Text("update".to_owned()),
        Cell::Text(DIGEST.to_owned()),
        Cell::Text(summary.to_owned()),
    ]
}


fn seed(
    fake: &Fake,
    number: usize,
    kind: RequestKind,
    requester: &str,
    age: i64,
    binding: Option<[Cell; BINDING_CELLS]>,
) -> Result<String, TestError> {
    let id = id_of(number);
    insert(fake, "acme", seeded_row(&id, kind, requester, now_seconds() - age));
    if let Some(found) = binding {
        fake.bindings
            .lock()
            .map_err(|_poisoned| "lock")?
            .insert(("acme".to_owned(), id.clone()), found);
    }
    Ok(id)
}


fn seed_command(fake: &Fake, number: usize, requester: &str) -> Result<String, TestError> {
    seed(fake, number, RequestKind::Command, requester, FRESH, Some(cells(SUMMARY)))
}


#[tokio::test]
async fn a_second_user_lists_and_approves_a_command_request_and_the_requester_cannot() -> TestResult {
    let fx = fixture()?;
    let id = seed_command(&fx.fake, 1, REQUESTER)?;
    let approver = login_totp(&fx.router, SECOND_COMMAND_APPROVER).await?;
    let (status, listed, cache) = send(&fx, "GET", COMMAND_PENDING_PATH, &approver).await?;
    assert_eq!((status, cache.as_deref()), (StatusCode::OK, Some("no-store")));
    let item = listed
        .get("items")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .ok_or("no item")?;
    assert_eq!(item.get("request_id"), Some(&json!(id)));
    assert_eq!(item.get("asset"), Some(&json!("host-1")));
    assert_eq!(item.get("requester"), Some(&json!(REQUESTER)));
    assert_eq!(item.get("ticket"), Some(&json!("INC-1")));
    assert_eq!(item.get("action"), Some(&json!("update")));
    assert_eq!(item.get("summary"), Some(&json!(SUMMARY)));
    assert_eq!(item.get("digest12"), Some(&json!(DIGEST_PREFIX)));
    assert!(item.get("digest").is_none() && item.get("signature").is_none() && item.get("policy").is_none());
    assert!(!listed.to_string().contains(DIGEST));
    let path = COMMAND_APPROVE_PATH.replace("{id}", &id);
    let own_approve = login_totp(&fx.router, COMMAND_APPROVER).await?;
    seed(&fx.fake, NUMBER_SELF, RequestKind::Command, COMMAND_APPROVER, FRESH, Some(cells(SUMMARY)))?;
    let (own_list, own, _) = send(&fx, "GET", COMMAND_PENDING_PATH, &own_approve).await?;
    assert_eq!(own_list, StatusCode::OK);
    assert_eq!(own.get("items").and_then(Value::as_array).map(Vec::len), Some(1));
    let (self_status, self_json, _) = send(&fx, "POST", &COMMAND_APPROVE_PATH.replace("{id}", &id_of(NUMBER_SELF)), &own_approve).await?;
    assert_eq!((self_status, code_of(&self_json)), (StatusCode::FORBIDDEN, Some("self_approval")));
    assert_eq!(approval_count(&fx.fake), 0);
    let (approved, body, approve_cache) = send(&fx, "POST", &path, &approver).await?;
    assert_eq!((approved, approve_cache.as_deref()), (StatusCode::OK, Some("no-store")));
    assert_eq!(body.get("request_id"), Some(&json!(id)));
    assert_eq!(approval_count(&fx.fake), 1);
    let (again, again_json, _) = send(&fx, "POST", &path, &approver).await?;
    assert_eq!((again, code_of(&again_json)), (StatusCode::CONFLICT, Some("already_approved")));
    let text = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    let records: Vec<Value> = text.lines().map(serde_json::from_str::<Value>).collect::<Result<_, _>>()?;
    let approvals: Vec<&Value> = records
        .iter()
        .filter(|record| record.get("action") == Some(&json!("remote_shell.access")))
        .collect();
    assert_eq!(approvals.len(), AUDIT_RECORDS);
    let first = approvals.get(1).ok_or("no record")?;
    assert_eq!(first.get("parameters").and_then(|found| found.get("kind")), Some(&json!("command")));
    assert_eq!(first.get("parameters").and_then(|found| found.get("reason")), Some(&json!("ok")));
    assert_eq!(first.get("outcome"), Some(&json!("success")));
    let denied = approvals.first().ok_or("no record")?;
    assert_eq!(denied.get("outcome"), Some(&json!("denied")));
    assert_eq!(
        denied.get("parameters").and_then(|found| found.get("reason")),
        Some(&json!("self_approval"))
    );
    Ok(())
}


#[tokio::test]
async fn only_command_approve_reaches_the_command_routes() -> TestResult {
    let fx = fixture()?;
    let id = seed_command(&fx.fake, 1, REQUESTER)?;
    let path = COMMAND_APPROVE_PATH.replace("{id}", &id);
    for user in [SHELL_ONLY, COMMAND_REQUESTER_ONLY, NOBODY, APPROVER] {
        let token = login(&fx.router, user).await?;
        for (method, target) in [("POST", path.as_str()), ("GET", COMMAND_PENDING_PATH)] {
            let (status, _json, _) = send(&fx, method, target, &token).await?;
            assert_eq!(status, StatusCode::FORBIDDEN, "{user} {method}");
        }
    }
    assert_eq!(calls(&fx.fake.approve_calls) + calls(&fx.fake.command_pending_calls), 0);
    assert_eq!(approval_count(&fx.fake), 0);
    Ok(())
}


#[tokio::test]
async fn another_kind_another_tenant_expired_and_malformed_ids_are_one_404() -> TestResult {
    let fx = fixture()?;
    let foreign = other_tenant(&fx.fake)?;
    let command = seed_command(&fx.fake, 1, REQUESTER)?;
    let shell = seed(&fx.fake, NUMBER_SELF, RequestKind::Shell, REQUESTER, FRESH, None)?;
    let desktop = seed(&fx.fake, NUMBER_DESKTOP, RequestKind::Desktop, REQUESTER, FRESH, None)?;
    let expired = seed(&fx.fake, NUMBER_EXPIRED, RequestKind::Command, REQUESTER, EXPIRED, Some(cells(SUMMARY)))?;
    let approver = login_totp(&fx.router, COMMAND_APPROVER).await?;
    let foreign_approver = login_totp(&foreign.router, COMMAND_APPROVER).await?;
    let shell_approver = login(&fx.router, APPROVER).await?;
    let mut bodies = Vec::new();
    for (router_fx, token, path) in [
        (&fx, &approver, COMMAND_APPROVE_PATH.replace("{id}", &shell)),
        (&fx, &approver, COMMAND_APPROVE_PATH.replace("{id}", &desktop)),
        (&fx, &shell_approver, SHELL_APPROVE_PATH.replace("{id}", &command)),
        (&fx, &shell_approver, DESKTOP_APPROVE_PATH.replace("{id}", &command)),
        (&fx, &approver, COMMAND_APPROVE_PATH.replace("{id}", &expired)),
        (&fx, &approver, COMMAND_APPROVE_PATH.replace("{id}", &id_of(MISSING))),
        (&foreign, &foreign_approver, COMMAND_APPROVE_PATH.replace("{id}", &command)),
    ] {
        let (status, json, _) = send(router_fx, "POST", &path, token).await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        bodies.push(json);
    }
    let before = calls(&fx.fake.approve_calls);
    for text in ["zz", "%00", "%FF", &"a".repeat(LONG_ID)] {
        let (status, json, _) = send(&fx, "POST", &COMMAND_APPROVE_PATH.replace("{id}", text), &approver).await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
        bodies.push(json);
    }
    assert_eq!(calls(&fx.fake.approve_calls), before);
    assert!(bodies.windows(PAIR).all(|pair| pair.first() == pair.get(1)));
    assert_eq!(approval_count(&fx.fake), 0);
    let (_, other, _) = send(&foreign, "GET", COMMAND_PENDING_PATH, &foreign_approver).await?;
    assert_eq!(other.get("items").and_then(Value::as_array).map(Vec::len), Some(0));
    let (_, own, _) = send(&fx, "GET", COMMAND_PENDING_PATH, &approver).await?;
    let listed: Vec<&str> = own
        .get("items")
        .and_then(Value::as_array)
        .ok_or("no items")?
        .iter()
        .filter_map(|item| item.get("request_id").and_then(Value::as_str))
        .collect();
    assert_eq!(listed, vec![command.as_str()]);
    Ok(())
}


#[tokio::test]
async fn the_seventeenth_approval_is_a_429_and_a_query_string_a_400_with_no_store_call() -> TestResult {
    let fx = fixture_with(|fake| AccessBackend {
        approve: Arc::new(|_scope, _input, _now| Box::pin(std::future::ready(Err(ApprovalError::TooMany)))),
        ..crate::fake::memory_backend(fake)
    })?;
    let id = seed_command(&fx.fake, 1, REQUESTER)?;
    let approver = login_totp(&fx.router, COMMAND_APPROVER).await?;
    let (status, json, _) = send(&fx, "POST", &COMMAND_APPROVE_PATH.replace("{id}", &id), &approver).await?;
    assert_eq!((status, code_of(&json)), (StatusCode::TOO_MANY_REQUESTS, Some("too_many")));
    for query in ["?tenant=globex", "?", "?limit=1", "?cursor=x"] {
        let (bad, bad_json, _) = send(&fx, "GET", &format!("{COMMAND_PENDING_PATH}{query}"), &approver).await?;
        assert_eq!((bad, code_of(&bad_json)), (StatusCode::BAD_REQUEST, Some("bad_request")), "{query}");
    }
    assert_eq!(calls(&fx.fake.command_pending_calls), 0);
    Ok(())
}


#[tokio::test]
async fn the_list_holds_fifty_items_and_marks_the_fifty_first() -> TestResult {
    let fx = fixture()?;
    let approver = login_totp(&fx.router, COMMAND_APPROVER).await?;
    (1..=PENDING_LIST_LIMIT).try_for_each(|number| seed_command(&fx.fake, number, REQUESTER).map(|_id| ()))?;
    let (_, full, _) = send(&fx, "GET", COMMAND_PENDING_PATH, &approver).await?;
    assert_eq!(full.get("items").and_then(Value::as_array).map(Vec::len), Some(PENDING_LIST_LIMIT));
    assert_eq!(full.get("truncated"), Some(&json!(false)));
    seed_command(&fx.fake, PENDING_LIST_LIMIT + EXTRA, REQUESTER)?;
    let (_, cut, _) = send(&fx, "GET", COMMAND_PENDING_PATH, &approver).await?;
    assert_eq!(cut.get("items").and_then(Value::as_array).map(Vec::len), Some(PENDING_LIST_LIMIT));
    assert_eq!(cut.get("truncated"), Some(&json!(true)));
    Ok(())
}


#[tokio::test]
async fn a_stored_row_with_control_bytes_or_no_binding_is_skipped_and_counted() -> TestResult {
    let fx = fixture()?;
    let approver = login_totp(&fx.router, COMMAND_APPROVER).await?;
    let good = seed_command(&fx.fake, 1, REQUESTER)?;
    seed(
        &fx.fake,
        NUMBER_CONTROL_ESCAPE,
        RequestKind::Command,
        REQUESTER,
        FRESH,
        Some(cells("update\u{1b}[2J")),
    )?;
    seed(
        &fx.fake,
        NUMBER_CONTROL_BREAK,
        RequestKind::Command,
        REQUESTER,
        FRESH,
        Some(cells("line\nbreak")),
    )?;
    seed(&fx.fake, NUMBER_EMPTY, RequestKind::Command, REQUESTER, FRESH, Some(cells("")))?;
    seed(&fx.fake, NUMBER_UNBOUND, RequestKind::Command, REQUESTER, FRESH, None)?;
    let (_, listed, _) = send(&fx, "GET", COMMAND_PENDING_PATH, &approver).await?;
    assert_eq!(listed.get("skipped"), Some(&json!(SKIPPED_ROWS)));
    let ids: Vec<&str> = listed
        .get("items")
        .and_then(Value::as_array)
        .ok_or("no items")?
        .iter()
        .filter_map(|item| item.get("request_id").and_then(Value::as_str))
        .collect();
    assert_eq!(ids, vec![good.as_str()]);
    assert!(!listed.to_string().contains('\u{1b}'));
    Ok(())
}


#[test]
fn a_view_that_cannot_write_its_time_is_left_out_and_counted() -> TestResult {
    let row = RequestRow {
        request_id: id_of(1),
        kind: RequestKind::Command,
        requester: "a".to_owned(),
        asset: "host-1".to_owned(),
        ticket: "INC-1".to_owned(),
        created_at: i64::MAX,
        state: remote_shell::request_model::RequestState::Pending,
    };
    let command = CommandRow {
        request: row,
        action: "update".to_owned(),
        digest: DIGEST.to_owned(),
        summary: SUMMARY.to_owned(),
    };
    assert!(command_view(&command).is_none());
    let page = CommandPendingPage {
        rows: vec![command],
        skipped: 1,
        truncated: false,
    };
    let listed = command_list(&page);
    assert_eq!((listed.items.len(), listed.skipped), (0, PAIR));
    Ok(())
}


#[test]
fn the_document_describes_both_command_routes() -> TestResult {
    let document = serde_json::to_value(access_requests_document())?;
    let paths = document.get("paths").ok_or("no paths")?;
    assert!(paths.get(COMMAND_APPROVE_PATH).and_then(|path| path.get("post")).is_some());
    assert!(paths.get(COMMAND_PENDING_PATH).and_then(|path| path.get("get")).is_some());
    assert!(document.to_string().contains("CommandPendingListView"));
    Ok(())
}


#[tokio::test]
async fn a_tenant_the_scope_refuses_is_a_fixed_500_and_a_store_failure_a_fixed_reply() -> TestResult {
    let fx = fixture()?;
    let refused = command_pending_flow(&crate::caller_in(&fx, "-x", REQUESTER), None).await;
    assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(calls(&fx.fake.command_pending_calls), 0);
    let approver = login_totp(&fx.router, COMMAND_APPROVER).await?;
    let id = seed_command(&fx.fake, 1, REQUESTER)?;
    let path = COMMAND_APPROVE_PATH.replace("{id}", &id);
    for (failure, expected, code) in [
        (crate::marker_failure as Failure, StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        (crate::pg_failure, StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (crate::busy_failure, StatusCode::TOO_MANY_REQUESTS, "too_many"),
    ] {
        crate::set_failure(&fx, Some(failure))?;
        for (method, target) in [("GET", COMMAND_PENDING_PATH), ("POST", path.as_str())] {
            let (status, json, cache) = send(&fx, method, target, &approver).await?;
            assert_eq!(
                (status, code_of(&json), cache.as_deref()),
                (expected, Some(code), Some("no-store")),
                "{target}"
            );
            assert!(!json.to_string().contains(crate::MARKER));
        }
    }
    assert_eq!(calls(&fx.fake.command_pending_calls), FAILURE_CASES);
    Ok(())
}
