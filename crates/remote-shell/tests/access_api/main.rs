mod command;
mod deployment;
mod fake;
mod fixture;
#[path = "../../../alerts/tests/api/http.rs"]
mod http;
mod types;


use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::response::Response;
use core_api::model::ApiIdentity;
use core_audit::model::NewEntry;
use fake::{approval_count, calls, id_of, insert, memory_backend, seeded_row, stored_count, REQUESTER_CAP};
use fixture::{fixture, fixture_with, other_tenant, Fixture, APPROVER, DUAL, NOBODY, REQUESTER, SECOND_APPROVER, SECOND_REQUESTER, SHELL_ONLY};
use http::{body_json, call, get, login};
use remote_shell::access_api::{
    access_requests_access, access_requests_document, append_record, approve_flow, audit_entry, create_flow, created_view, kind_name, no_store,
    parse_approve, parse_create, pending_flow, pending_list, pending_view, read_body, refusal_of_approval, refusal_of_request, refusal_of_store,
    BODY_LIMIT, COMMAND_APPROVE_PATH, COMMAND_PENDING_PATH, DESKTOP_APPROVE_PATH, DESKTOP_PATH, DESKTOP_PENDING_PATH, SHELL_APPROVE_PATH, SHELL_PATH,
    SHELL_PENDING_PATH,
};
use remote_shell::access_api_model::{AccessBackend, Caller};
use remote_shell::error::{ApprovalError, RequestError, StoreError};
use remote_shell::open::{permissions_of, AccessKind};
use remote_shell::request::{PENDING_FETCH_LIMIT, PENDING_LIST_LIMIT, REQUEST_LIFETIME_SECONDS};
use remote_shell::request_model::{PendingPage, RequestKind};
use remote_shell::types::BoxedCause;
use serde_json::{json, Value};
use std::io::{Error as IoError, ErrorKind};
use std::sync::Arc;
use types::{Failure, TestError, TestResult};


const MARKER: &str = "SECRET-MARKER-7f3a";


const GOOD: &str = r#"{"asset":"host-1","ticket":"INC-1"}"#;


const ROUTE_COUNT: usize = 15;


const YEAR_10000: i64 = 253_402_300_800;


const NINE: usize = 9;


const TEN_MEGABYTES: usize = 10_000_000;


const ONE_MORE: usize = 1;


const SECONDS_PER_DAY: i64 = 86_400;


const FRESH_AGE: i64 = 10;


const FIFTY_ONE: usize = 51;


const KINDS: [(AccessKind, &str, &str, &str); 2] = [
    (
        AccessKind::Shell,
        "/access-requests/shell",
        "/access-requests/shell/pending",
        "/access-requests/shell/{id}/approve",
    ),
    (
        AccessKind::Desktop,
        "/access-requests/desktop",
        "/access-requests/desktop/pending",
        "/access-requests/desktop/{id}/approve",
    ),
];


fn approve_path(template: &str, id: &str) -> String {
    template.replace("{id}", id)
}


async fn send(fx: &Fixture, method: &str, path: &str, token: &str, body: &str) -> Result<Response, TestError> {
    call(&fx.router, method, path, Some(token), Body::from(body.to_owned())).await
}


async fn answer(response: Response) -> Result<(StatusCode, Value), TestError> {
    let status = response.status();
    Ok((status, body_json(response).await?))
}


fn code_of(json: &Value) -> Option<&str> {
    json.get("error").and_then(|error| error.get("code")).and_then(Value::as_str)
}


fn now_seconds() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}


fn access_records(fx: &Fixture) -> Result<Vec<Value>, TestError> {
    let text = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    let records = text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>, _>>()?;
    Ok(records
        .into_iter()
        .filter(|record| record.get("action") == Some(&json!("remote_shell.access")))
        .collect())
}


fn denied_requests(fx: &Fixture) -> Result<usize, TestError> {
    let text = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    let records = text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>, _>>()?;
    Ok(records
        .iter()
        .filter(|record| record.get("action") == Some(&json!("api.request")) && record.get("outcome") == Some(&json!("denied")))
        .count())
}


fn identity_of(tenant: &str) -> Arc<ApiIdentity> {
    Arc::new(ApiIdentity {
        module: "remote-shell".to_owned(),
        tenant: tenant.to_owned(),
        generation: 0,
    })
}


fn caller_in(fx: &Fixture, tenant: &str, user: &str) -> Caller {
    Caller {
        app: Arc::clone(&fx.state),
        identity: identity_of(tenant),
        user: user.to_owned(),
        request_id: "req-1".to_owned(),
        backend: memory_backend(&fx.fake),
    }
}


fn is_no_store(response: &Response) -> bool {
    response.headers().get("cache-control").and_then(|value| value.to_str().ok()) == Some("no-store")
}


#[tokio::test]
async fn a_request_is_created_approved_by_a_second_account_and_listed() -> TestResult {
    for (_kind, create, pending, approve) in KINDS {
        let fx = fixture()?;
        let requester = login(&fx.router, REQUESTER).await?;
        let approver = login(&fx.router, APPROVER).await?;
        let (status, created) = answer(send(&fx, "POST", create, &requester, GOOD).await?).await?;
        assert_eq!(status, StatusCode::CREATED, "{create}");
        let id = created.get("request_id").and_then(Value::as_str).ok_or("no id")?.to_owned();
        assert_eq!(id.len(), fake::ID_CHARS);
        assert!(created.get("created_at").is_some() && created.get("expires_at").is_some());
        assert!(created.get("tenant").is_none() && created.get("requester").is_none());
        let (listed_status, listed) = answer(send(&fx, "GET", pending, &approver, "").await?).await?;
        assert_eq!(listed_status, StatusCode::OK);
        let items = listed.get("items").and_then(Value::as_array).ok_or("no items")?;
        assert_eq!(items.len(), 1);
        let item = items.first().ok_or("no item")?;
        assert_eq!(item.get("request_id"), Some(&json!(id)));
        assert_eq!(item.get("asset"), Some(&json!("host-1")));
        assert_eq!(item.get("requester"), Some(&json!(REQUESTER)));
        assert_eq!(item.get("ticket"), Some(&json!("INC-1")));
        assert!(item.get("created_at").is_some() && item.get("tenant").is_none());
        assert_eq!(listed.get("truncated"), Some(&json!(false)));
        let target = approve_path(approve, &id);
        let (approved_status, approved) = answer(send(&fx, "POST", &target, &approver, "").await?).await?;
        assert_eq!(approved_status, StatusCode::OK, "{approved}");
        assert_eq!(approved.get("request_id"), Some(&json!(id)));
        assert!(approved.get("approved_at").is_some());
        let records = access_records(&fx)?;
        assert_eq!(records.len(), TWO, "{records:?}");
        let first = records.first().ok_or("no record")?;
        assert_eq!(first.get("target"), Some(&json!(id)));
        assert_eq!(first.get("outcome"), Some(&json!("success")));
        assert_eq!(first.get("actor_id"), Some(&json!(REQUESTER)));
        assert_eq!(first.get("tenant"), Some(&json!("acme")));
        assert_eq!(first.get("parameters").and_then(|found| found.get("op")), Some(&json!("create")));
        let second = records.get(1).ok_or("no second record")?;
        assert_eq!(second.get("actor_id"), Some(&json!(APPROVER)));
        assert_eq!(second.get("parameters").and_then(|found| found.get("op")), Some(&json!("approve")));
        assert_eq!(second.get("parameters").and_then(|found| found.get("reason")), Some(&json!("ok")));
        let stored = fx.fake.rows.lock().map_err(|_poisoned| "lock")?;
        assert_eq!(stored.first().map(|row| row.row.requester.as_str()), Some(REQUESTER));
    }
    Ok(())
}


#[tokio::test]
async fn a_body_naming_tenant_requester_approver_or_subject_is_a_400_and_stores_nothing() -> TestResult {
    let fx = fixture()?;
    let requester = login(&fx.router, REQUESTER).await?;
    for (_kind, create, _pending, _approve) in KINDS {
        for key in ["tenant", "requester", "approver", "subject", "request_id", "kind"] {
            let body = format!(r#"{{"asset":"host-1","ticket":"INC-1","{key}":"globex"}}"#);
            let (status, json) = answer(send(&fx, "POST", create, &requester, &body).await?).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{key}");
            assert_eq!(code_of(&json), Some("bad_request"));
        }
        for body in [
            "",
            "null",
            "[]",
            "{}",
            r#"{"asset":"host-1"}"#,
            r#"{"ticket":"INC-1"}"#,
            r#"{"asset":1,"ticket":"INC-1"}"#,
            r#"{"asset":"host-1","asset":"host-2","ticket":"INC-1"}"#,
            r#"{"asset":"-x","ticket":"INC-1"}"#,
            r#"{"asset":"host-1","ticket":"a b"}"#,
            r#"{"asset":"","ticket":"INC-1"}"#,
        ] {
            let (status, _json) = answer(send(&fx, "POST", create, &requester, body).await?).await?;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
    }
    assert_eq!(stored_count(&fx.fake), 0);
    Ok(())
}


#[tokio::test]
async fn a_missing_permission_is_a_403_before_any_store_call_and_audited_by_core_api() -> TestResult {
    let fx = fixture()?;
    let id = id_of(1);
    let mut refused = 0;
    for user in [NOBODY, REQUESTER, APPROVER, SHELL_ONLY] {
        let token = login(&fx.router, user).await?;
        for (kind, create, pending, approve) in KINDS {
            let permissions = permissions_of(kind);
            let held = |name: &str| match user {
                NOBODY => false,
                REQUESTER => name == permissions.open,
                APPROVER => name == permissions.approve,
                _other => kind == AccessKind::Shell,
            };
            let target = approve_path(approve, &id);
            let attempts = [
                ("POST", create.to_owned(), GOOD, permissions.open),
                ("POST", target, "", permissions.approve),
                ("GET", pending.to_owned(), "", permissions.approve),
            ];
            for (method, path, body, needed) in attempts {
                if !held(needed) {
                    let response = send(&fx, method, &path, &token, body).await?;
                    assert_eq!(response.status(), StatusCode::FORBIDDEN, "{user} {method} {path}");
                    refused += 1;
                }
            }
        }
    }
    assert_eq!(
        calls(&fx.fake.create_calls) + calls(&fx.fake.approve_calls) + calls(&fx.fake.pending_calls),
        0
    );
    assert_eq!(denied_requests(&fx)?, refused);
    assert!(access_records(&fx)?.is_empty());
    let anonymous = call(&fx.router, "POST", SHELL_PATH, None, Body::from(GOOD)).await?;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}


#[tokio::test]
async fn one_session_cannot_approve_its_own_request() -> TestResult {
    let fx = fixture()?;
    let token = login(&fx.router, DUAL).await?;
    let (_status, created) = answer(send(&fx, "POST", SHELL_PATH, &token, GOOD).await?).await?;
    let id = created.get("request_id").and_then(Value::as_str).ok_or("no id")?;
    let (own, own_list) = answer(send(&fx, "GET", SHELL_PENDING_PATH, &token, "").await?).await?;
    assert_eq!(own, StatusCode::OK);
    assert_eq!(own_list.get("items"), Some(&json!([])));
    let (status, refused) = answer(send(&fx, "POST", &approve_path(SHELL_APPROVE_PATH, id), &token, "").await?).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(code_of(&refused), Some("self_approval"));
    assert_eq!(approval_count(&fx.fake), 0);
    let records = access_records(&fx)?;
    let last = records.last().ok_or("no record")?;
    assert_eq!(last.get("outcome"), Some(&json!("denied")));
    assert_eq!(
        last.get("parameters").and_then(|found| found.get("reason")),
        Some(&json!("self_approval"))
    );
    assert_eq!(last.get("target"), Some(&json!(id)));
    Ok(())
}


#[tokio::test]
async fn a_second_approval_by_one_account_is_a_409_and_two_accounts_both_count() -> TestResult {
    let fx = fixture()?;
    let requester = login(&fx.router, REQUESTER).await?;
    let first = login(&fx.router, APPROVER).await?;
    let second = login(&fx.router, SECOND_APPROVER).await?;
    let (_status, created) = answer(send(&fx, "POST", DESKTOP_PATH, &requester, GOOD).await?).await?;
    let id = created.get("request_id").and_then(Value::as_str).ok_or("no id")?;
    let target = approve_path(DESKTOP_APPROVE_PATH, id);
    assert_eq!(send(&fx, "POST", &target, &first, "{}").await?.status(), StatusCode::OK);
    let (status, again) = answer(send(&fx, "POST", &target, &first, "").await?).await?;
    assert_eq!((status, code_of(&again)), (StatusCode::CONFLICT, Some("already_approved")));
    assert_eq!(send(&fx, "POST", &target, &second, "").await?.status(), StatusCode::OK);
    assert_eq!(approval_count(&fx.fake), TWO);
    Ok(())
}


#[tokio::test]
async fn unknown_foreign_other_kind_and_malformed_ids_are_one_404() -> TestResult {
    let fx = fixture()?;
    let foreign = other_tenant(&fx.fake)?;
    let requester = login(&fx.router, REQUESTER).await?;
    let approver = login(&fx.router, APPROVER).await?;
    let foreign_approver = login(&foreign.router, APPROVER).await?;
    let (_status, created) = answer(send(&fx, "POST", SHELL_PATH, &requester, GOOD).await?).await?;
    let id = created.get("request_id").and_then(Value::as_str).ok_or("no id")?.to_owned();
    let before = calls(&fx.fake.approve_calls);
    let mut bodies = Vec::new();
    for (router_fx, token, path) in [
        (&fx, &approver, approve_path(SHELL_APPROVE_PATH, &id_of(MISSING))),
        (&foreign, &foreign_approver, approve_path(SHELL_APPROVE_PATH, &id)),
        (&fx, &approver, approve_path(DESKTOP_APPROVE_PATH, &id)),
    ] {
        let (status, json) = answer(send(router_fx, "POST", &path, token, "").await?).await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        bodies.push(json);
    }
    assert_eq!(calls(&fx.fake.approve_calls), before + bodies.len());
    let inside = calls(&fx.fake.approve_calls);
    let hostile = [
        "zz".to_owned(),
        "a".repeat(fake::ID_CHARS - ONE_MORE),
        "a".repeat(fake::ID_CHARS + ONE_MORE),
        id.replace('0', "O"),
        "%00".to_owned(),
        "%FF".to_owned(),
        MARKER.to_owned(),
    ];
    for text in &hostile {
        let (status, json) = answer(send(&fx, "POST", &approve_path(SHELL_APPROVE_PATH, text), &approver, "").await?).await?;
        assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
        bodies.push(json);
    }
    assert_eq!(calls(&fx.fake.approve_calls), inside);
    assert!(bodies.windows(TWO).all(|pair| pair.first() == pair.get(1)));
    assert_eq!(approval_count(&fx.fake), 0);
    Ok(())
}


const MISSING: usize = 999;


const TWO: usize = 2;


const THREE: usize = 3;


const SEED_OWN: usize = 2;


const SEED_EXPIRED: usize = 3;


const SEED_DESKTOP: usize = 4;


const SEED_FOREIGN: usize = 5;


const FAILURE_RECORDS: usize = 4;


const EXPECTED_BODY_LIMIT: usize = 1_024;


const SKIPPED_TOTAL: usize = 3;


const PARAMETER_COUNT: usize = 3;


#[tokio::test]
async fn the_ninth_pending_request_of_one_account_is_a_counted_429() -> TestResult {
    let fx = fixture()?;
    let requester = login(&fx.router, REQUESTER).await?;
    let other = login(&fx.router, SECOND_REQUESTER).await?;
    for _index in 0..REQUESTER_CAP {
        assert_eq!(send(&fx, "POST", SHELL_PATH, &requester, GOOD).await?.status(), StatusCode::CREATED);
    }
    let (status, refused) = answer(send(&fx, "POST", SHELL_PATH, &requester, GOOD).await?).await?;
    assert_eq!((status, code_of(&refused)), (StatusCode::TOO_MANY_REQUESTS, Some("too_many")));
    assert_eq!(stored_count(&fx.fake), REQUESTER_CAP);
    assert_eq!(send(&fx, "POST", SHELL_PATH, &other, GOOD).await?.status(), StatusCode::CREATED);
    let records = access_records(&fx)?;
    assert_eq!(records.len(), NINE + ONE_MORE);
    let denied = records
        .iter()
        .find(|record| record.get("outcome") == Some(&json!("denied")))
        .ok_or("no denial")?;
    assert_eq!(denied.get("parameters").and_then(|found| found.get("reason")), Some(&json!("too_many")));
    assert_eq!(denied.get("target"), Some(&json!("-")));
    Ok(())
}


#[tokio::test]
async fn the_body_is_capped_before_it_is_decoded() -> TestResult {
    let fx = fixture()?;
    let requester = login(&fx.router, REQUESTER).await?;
    let approver = login(&fx.router, APPROVER).await?;
    let id = id_of(1);
    let target = approve_path(SHELL_APPROVE_PATH, &id);
    let padded = format!("{GOOD}{}", " ".repeat(BODY_LIMIT - GOOD.len()));
    assert_eq!(padded.len(), BODY_LIMIT);
    assert_eq!(send(&fx, "POST", SHELL_PATH, &requester, &padded).await?.status(), StatusCode::CREATED);
    let before = calls(&fx.fake.create_calls);
    for body in ["x".repeat(BODY_LIMIT + ONE_MORE), format!("{padded} "), "x".repeat(TEN_MEGABYTES)] {
        let (status, json) = answer(send(&fx, "POST", SHELL_PATH, &requester, &body).await?).await?;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{}", body.len());
        assert!(code_of(&json).is_some());
        assert_eq!(
            send(&fx, "POST", &target, &approver, &body).await?.status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
    assert_eq!(calls(&fx.fake.create_calls), before);
    assert_eq!(calls(&fx.fake.approve_calls), 0);
    Ok(())
}


#[tokio::test]
async fn an_approve_body_is_empty_or_an_empty_object() -> TestResult {
    let fx = fixture()?;
    let approver = login(&fx.router, APPROVER).await?;
    let target = approve_path(SHELL_APPROVE_PATH, &id_of(1));
    for body in [
        r#"{"approver":"x"}"#,
        r#"{"tenant":"globex"}"#,
        r#"{"subject":"x"}"#,
        "null",
        "[]",
        "not json",
        r#"{"#,
    ] {
        assert_eq!(
            send(&fx, "POST", &target, &approver, body).await?.status(),
            StatusCode::BAD_REQUEST,
            "{body}"
        );
    }
    assert_eq!(calls(&fx.fake.approve_calls), 0);
    for body in ["", "{}", " { } "] {
        assert_eq!(
            send(&fx, "POST", &target, &approver, body).await?.status(),
            StatusCode::NOT_FOUND,
            "{body}"
        );
    }
    assert_eq!(calls(&fx.fake.approve_calls), THREE);
    Ok(())
}


#[tokio::test]
async fn an_approver_lists_only_its_tenants_current_rows_of_the_kind_and_not_its_own() -> TestResult {
    let fx = fixture()?;
    let foreign = other_tenant(&fx.fake)?;
    let now = now_seconds();
    insert(&fx.fake, "acme", seeded_row(&id_of(1), RequestKind::Shell, "someone", now - FRESH_AGE));
    insert(
        &fx.fake,
        "acme",
        seeded_row(&id_of(SEED_OWN), RequestKind::Shell, "approver", now - FRESH_AGE),
    );
    insert(
        &fx.fake,
        "acme",
        seeded_row(&id_of(SEED_EXPIRED), RequestKind::Shell, "someone", now - REQUEST_LIFETIME_SECONDS - 1),
    );
    insert(
        &fx.fake,
        "acme",
        seeded_row(&id_of(SEED_DESKTOP), RequestKind::Desktop, "someone", now - FRESH_AGE),
    );
    insert(
        &fx.fake,
        "globex",
        seeded_row(&id_of(SEED_FOREIGN), RequestKind::Shell, "someone", now - FRESH_AGE),
    );
    let approver = login(&fx.router, APPROVER).await?;
    let (_status, listed) = answer(send(&fx, "GET", SHELL_PENDING_PATH, &approver, "").await?).await?;
    let ids: Vec<&str> = listed
        .get("items")
        .and_then(Value::as_array)
        .ok_or("no items")?
        .iter()
        .filter_map(|item| item.get("request_id").and_then(Value::as_str))
        .collect();
    assert_eq!(ids, [id_of(1)]);
    let (_desktop_status, desktop) = answer(send(&fx, "GET", DESKTOP_PENDING_PATH, &approver, "").await?).await?;
    assert_eq!(desktop.get("items").and_then(Value::as_array).map(Vec::len), Some(1));
    let foreign_token = login(&foreign.router, APPROVER).await?;
    let (_theirs_status, theirs) = answer(send(&foreign, "GET", SHELL_PENDING_PATH, &foreign_token, "").await?).await?;
    let their_ids: Vec<&str> = theirs
        .get("items")
        .and_then(Value::as_array)
        .ok_or("no items")?
        .iter()
        .filter_map(|item| item.get("request_id").and_then(Value::as_str))
        .collect();
    assert_eq!(their_ids, [id_of(SEED_FOREIGN)]);
    Ok(())
}


#[tokio::test]
async fn the_list_is_cut_at_fifty_with_a_visible_marker_and_refuses_a_query() -> TestResult {
    let fx = fixture()?;
    let now = now_seconds();
    (0..PENDING_LIST_LIMIT).for_each(|index| {
        insert(
            &fx.fake,
            "acme",
            seeded_row(&id_of(index + 1), RequestKind::Shell, "someone", now - FRESH_AGE),
        )
    });
    let approver = login(&fx.router, APPROVER).await?;
    let (_status, full) = answer(get(&fx.router, SHELL_PENDING_PATH, Some(&approver)).await?).await?;
    assert_eq!(full.get("items").and_then(Value::as_array).map(Vec::len), Some(PENDING_LIST_LIMIT));
    assert_eq!(full.get("truncated"), Some(&json!(false)));
    insert(
        &fx.fake,
        "acme",
        seeded_row(&id_of(FIFTY_ONE), RequestKind::Shell, "someone", now - FRESH_AGE),
    );
    let (_cut_status, cut) = answer(send(&fx, "GET", SHELL_PENDING_PATH, &approver, "").await?).await?;
    assert_eq!(cut.get("items").and_then(Value::as_array).map(Vec::len), Some(PENDING_LIST_LIMIT));
    assert_eq!(cut.get("truncated"), Some(&json!(true)));
    let before = calls(&fx.fake.pending_calls);
    for query in ["?tenant=globex", "?", "?limit=1", "?requester=x"] {
        let (status, json) = answer(send(&fx, "GET", &format!("{SHELL_PENDING_PATH}{query}"), &approver, "").await?).await?;
        assert_eq!((status, code_of(&json)), (StatusCode::BAD_REQUEST, Some("bad_request")), "{query}");
    }
    assert_eq!(calls(&fx.fake.pending_calls), before);
    assert_eq!(PENDING_FETCH_LIMIT, i64::try_from(PENDING_LIST_LIMIT)? + 1);
    Ok(())
}


fn marker_failure() -> StoreError {
    StoreError::Unknown {
        session_id: MARKER.to_owned(),
    }
}


fn busy_failure() -> StoreError {
    StoreError::Lease(alerts::error::StoreError::Busy)
}


fn pg_failure() -> StoreError {
    StoreError::Pg(core_pg::error::PgError::InvalidTenant)
}


fn set_failure(fx: &Fixture, failure: Option<Failure>) -> TestResult {
    *fx.fake.failure.lock().map_err(|_poisoned| "lock")? = failure;
    Ok(())
}


#[tokio::test]
async fn a_store_failure_is_a_fixed_reply_and_no_text_holds_its_cause() -> TestResult {
    let fx = fixture()?;
    let requester = login(&fx.router, REQUESTER).await?;
    let approver = login(&fx.router, APPROVER).await?;
    let hostile = format!(r#"{{"asset":"{MARKER} x","ticket":"INC-1"}}"#);
    let (status, bad) = answer(send(&fx, "POST", SHELL_PATH, &requester, &hostile).await?).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut texts = vec![bad.to_string()];
    for (failure, expected, code) in [
        (marker_failure as Failure, StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        (pg_failure, StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (busy_failure, StatusCode::TOO_MANY_REQUESTS, "too_many"),
    ] {
        set_failure(&fx, Some(failure))?;
        let target = approve_path(SHELL_APPROVE_PATH, &id_of(1));
        for (method, path, token, body) in [
            ("POST", SHELL_PATH.to_owned(), &requester, GOOD),
            ("POST", target, &approver, ""),
            ("GET", SHELL_PENDING_PATH.to_owned(), &approver, ""),
        ] {
            let (failed_status, failed) = answer(send(&fx, method, &path, token, body).await?).await?;
            assert_eq!((failed_status, code_of(&failed)), (expected, Some(code)), "{path}");
            texts.push(failed.to_string());
        }
    }
    let log = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    assert!(texts.iter().all(|text| !text.contains(MARKER)));
    assert!(!log.contains(MARKER));
    let document = serde_json::to_string(&access_requests_document())?;
    assert!(!document.contains(MARKER) && document.contains("/access-requests/shell/{id}/approve"));
    let failures = access_records(&fx)?
        .into_iter()
        .filter(|record| record.get("outcome") == Some(&json!("failure")))
        .count();
    assert_eq!(failures, FAILURE_RECORDS);
    Ok(())
}


#[tokio::test]
async fn every_answer_of_every_flow_is_no_store() -> TestResult {
    let fx = fixture()?;
    let caller = caller_in(&fx, "acme", REQUESTER);
    let approver = caller_in(&fx, "acme", APPROVER);
    let created = create_flow(&caller, AccessKind::Shell, Body::from(GOOD)).await;
    assert!(is_no_store(&created));
    let (_status, json) = answer(created).await?;
    let id = json.get("request_id").and_then(Value::as_str).ok_or("no id")?.to_owned();
    assert!(is_no_store(&create_flow(&caller, AccessKind::Shell, Body::from("{")).await));
    assert!(is_no_store(
        &approve_flow(&approver, AccessKind::Shell, Some(id.clone()), Body::empty()).await
    ));
    assert!(is_no_store(
        &approve_flow(&approver, AccessKind::Shell, Some(id.clone()), Body::empty()).await
    ));
    assert!(is_no_store(&approve_flow(&caller, AccessKind::Shell, Some(id), Body::empty()).await));
    assert!(is_no_store(&approve_flow(&approver, AccessKind::Shell, None, Body::empty()).await));
    assert!(is_no_store(&pending_flow(&approver, AccessKind::Shell, None).await));
    assert!(is_no_store(&pending_flow(&approver, AccessKind::Shell, Some("a=b".to_owned())).await));
    assert!(is_no_store(&no_store(Response::new(Body::empty()))));
    Ok(())
}


fn refuse_append(_app: &core_api::types::SharedState, _entry: NewEntry) -> Result<(), BoxedCause> {
    Err("the log is gone".into())
}


#[tokio::test]
async fn a_failing_audit_append_is_logged_and_the_answer_still_goes_out() -> TestResult {
    let fx = fixture_with(|fake| AccessBackend {
        append: refuse_append,
        ..memory_backend(fake)
    })?;
    let requester = login(&fx.router, REQUESTER).await?;
    assert_eq!(send(&fx, "POST", SHELL_PATH, &requester, GOOD).await?.status(), StatusCode::CREATED);
    assert!(access_records(&fx)?.is_empty());
    assert_eq!(stored_count(&fx.fake), 1);
    Ok(())
}


#[test]
fn the_error_mapping_names_each_refusal() -> TestResult {
    let invalid = |field| RequestError::Invalid { field };
    let status = |refusal: remote_shell::access_api_model::Refusal| (refusal.status, refusal.code);
    assert_eq!(status(refusal_of_request(&invalid("asset"))), (StatusCode::BAD_REQUEST, "bad_request"));
    assert_eq!(status(refusal_of_request(&invalid("ticket"))), (StatusCode::BAD_REQUEST, "bad_request"));
    assert_eq!(status(refusal_of_request(&invalid("digest"))), (StatusCode::BAD_REQUEST, "bad_request"));
    assert_eq!(
        status(refusal_of_request(&invalid("requester"))),
        (StatusCode::FORBIDDEN, "identity_refused")
    );
    assert_eq!(
        status(refusal_of_request(&invalid("kind"))),
        (StatusCode::INTERNAL_SERVER_ERROR, "internal")
    );
    for error in [RequestError::RequesterFull, RequestError::TenantFull, RequestError::DayFull] {
        assert_eq!(status(refusal_of_request(&error)), (StatusCode::TOO_MANY_REQUESTS, "too_many"));
    }
    assert_eq!(
        status(refusal_of_request(&RequestError::Duplicate)),
        (StatusCode::INTERNAL_SERVER_ERROR, "internal")
    );
    assert_eq!(
        status(refusal_of_request(&RequestError::NotAvailable)),
        (StatusCode::INTERNAL_SERVER_ERROR, "internal")
    );
    assert_eq!(
        status(refusal_of_request(&RequestError::Store(pg_failure()))),
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    );
    assert_eq!(
        status(refusal_of_approval(&ApprovalError::NotAvailable)),
        (StatusCode::NOT_FOUND, "not_found")
    );
    assert_eq!(
        status(refusal_of_approval(&ApprovalError::Invalid { field: "request_id" })),
        (StatusCode::NOT_FOUND, "not_found")
    );
    assert_eq!(
        status(refusal_of_approval(&ApprovalError::Invalid { field: "approver" })),
        (StatusCode::FORBIDDEN, "identity_refused")
    );
    assert_eq!(
        status(refusal_of_approval(&ApprovalError::Invalid { field: "now" })),
        (StatusCode::INTERNAL_SERVER_ERROR, "internal")
    );
    assert_eq!(
        status(refusal_of_approval(&ApprovalError::SelfApproval)),
        (StatusCode::FORBIDDEN, "self_approval")
    );
    assert_eq!(
        status(refusal_of_approval(&ApprovalError::Duplicate)),
        (StatusCode::CONFLICT, "already_approved")
    );
    assert_eq!(
        status(refusal_of_approval(&ApprovalError::TooMany)),
        (StatusCode::TOO_MANY_REQUESTS, "too_many")
    );
    assert_eq!(
        status(refusal_of_approval(&ApprovalError::KindMismatch)),
        (StatusCode::INTERNAL_SERVER_ERROR, "internal")
    );
    assert_eq!(
        status(refusal_of_approval(&ApprovalError::Store(busy_failure()))),
        (StatusCode::TOO_MANY_REQUESTS, "too_many")
    );
    assert_eq!(
        status(refusal_of_store(&StoreError::Lease(alerts::error::StoreError::TenantMismatch))),
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    );
    assert_eq!(
        status(refusal_of_store(&marker_failure())),
        (StatusCode::INTERNAL_SERVER_ERROR, "internal")
    );
    Ok(())
}


#[test]
fn the_access_table_pins_each_route_to_its_kinds_permission() -> TestResult {
    let table = access_requests_access();
    assert_eq!(table.len(), ROUTE_COUNT);
    for (kind, create, pending, approve) in KINDS {
        let permissions = permissions_of(kind);
        for (method, path, needed) in [
            ("POST", create, permissions.open),
            ("POST", approve, permissions.approve),
            ("GET", pending, permissions.approve),
        ] {
            let rule = table.get(&format!("{method} {path}")).ok_or("no rule")?;
            assert_eq!(rule.requirement, core_api::model::Requirement::Permission(needed.to_owned()), "{path}");
            assert!(rule.sensitive, "{path}");
        }
    }
    let command = permissions_of(AccessKind::Command);
    for (method, path, needed) in [
        ("POST", COMMAND_APPROVE_PATH, command.approve),
        ("GET", COMMAND_PENDING_PATH, command.approve),
    ] {
        let rule = table.get(&format!("{method} {path}")).ok_or("no command rule")?;
        assert_eq!(rule.requirement, core_api::model::Requirement::Permission(needed.to_owned()), "{path}");
        assert!(rule.sensitive, "{path}");
    }
    assert_ne!(permissions_of(AccessKind::Shell).open, permissions_of(AccessKind::Shell).approve);
    assert_eq!(kind_name(AccessKind::Shell), "shell");
    assert_eq!(kind_name(AccessKind::Desktop), "desktop");
    assert_eq!(kind_name(AccessKind::Command), "command");
    assert_eq!(kind_name(AccessKind::Deployment), "deployment");
    assert_eq!(BODY_LIMIT, EXPECTED_BODY_LIMIT);
    Ok(())
}


fn not_above(left: i64, right: i64) -> bool {
    left <= right
}


#[test]
fn the_step_up_windows_of_core_api_fit_this_registers_lifetimes() -> TestResult {
    let ceiling = i64::try_from(remote_shell::policy::CEILING_MFA_MAX_AGE_SECONDS)?;
    assert!(not_above(core_api::mfa_step_up::STEP_UP_PROOF_SECONDS, ceiling));
    assert!(not_above(core_api::mfa_step_up::STEP_UP_PROOF_SECONDS + 1, REQUEST_LIFETIME_SECONDS));
    assert_eq!(core_api::mfa_step_up::REQUEST_LIFETIME_SECONDS, REQUEST_LIFETIME_SECONDS);
    Ok(())
}


#[tokio::test]
async fn an_unreadable_body_is_a_400_and_a_long_one_a_413() -> TestResult {
    let broken = Body::from_stream(tokio_stream::iter([Err::<Bytes, IoError>(IoError::new(ErrorKind::BrokenPipe, MARKER))]));
    let refused = read_body(broken).await.err().ok_or("read")?;
    assert_eq!((refused.status, refused.code), (StatusCode::BAD_REQUEST, "bad_request"));
    let long = read_body(Body::from(vec![b'x'; BODY_LIMIT + ONE_MORE])).await.err().ok_or("read")?;
    assert_eq!(long.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        read_body(Body::from(vec![b'x'; BODY_LIMIT])).await.map(|bytes| bytes.len()).ok(),
        Some(BODY_LIMIT)
    );
    Ok(())
}


#[tokio::test]
async fn a_tenant_the_scope_refuses_is_a_fixed_500_before_any_store_call() -> TestResult {
    let fx = fixture()?;
    let caller = caller_in(&fx, "-x", REQUESTER);
    for response in [
        create_flow(&caller, AccessKind::Shell, Body::from(GOOD)).await,
        approve_flow(&caller, AccessKind::Shell, Some(id_of(1)), Body::empty()).await,
        pending_flow(&caller, AccessKind::Shell, None).await,
    ] {
        let (status, json) = answer(response).await?;
        assert_eq!((status, code_of(&json)), (StatusCode::INTERNAL_SERVER_ERROR, Some("internal")));
    }
    assert_eq!(
        calls(&fx.fake.create_calls) + calls(&fx.fake.approve_calls) + calls(&fx.fake.pending_calls),
        0
    );
    Ok(())
}


#[tokio::test]
async fn an_identity_the_register_refuses_is_a_403() -> TestResult {
    let fx = fixture()?;
    let caller = caller_in(&fx, "acme", "-x");
    let (status, json) = answer(create_flow(&caller, AccessKind::Shell, Body::from(GOOD)).await).await?;
    assert_eq!((status, code_of(&json)), (StatusCode::FORBIDDEN, Some("identity_refused")));
    assert_eq!(stored_count(&fx.fake), 0);
    Ok(())
}


fn set_time(fx: &Fixture, value: i64) -> TestResult {
    *fx.fake.time_override.lock().map_err(|_poisoned| "lock")? = Some(value);
    Ok(())
}


#[tokio::test]
async fn a_time_the_answer_cannot_write_is_a_fixed_500() -> TestResult {
    let fx = fixture()?;
    let requester = caller_in(&fx, "acme", REQUESTER);
    let (_status, created) = answer(create_flow(&requester, AccessKind::Shell, Body::from(GOOD)).await).await?;
    let id = created.get("request_id").and_then(Value::as_str).ok_or("no id")?.to_owned();
    for value in [YEAR_10000, i64::MAX] {
        set_time(&fx, value)?;
        let approver = caller_in(&fx, "acme", &format!("approver{value}"));
        let (made_status, made) = answer(create_flow(&requester, AccessKind::Shell, Body::from(GOOD)).await).await?;
        assert_eq!(
            (made_status, code_of(&made)),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("internal")),
            "{value}"
        );
        let (approved_status, approved) = answer(approve_flow(&approver, AccessKind::Shell, Some(id.clone()), Body::empty()).await).await?;
        assert_eq!(
            (approved_status, code_of(&approved)),
            (StatusCode::INTERNAL_SERVER_ERROR, Some("internal")),
            "{value}"
        );
    }
    Ok(())
}


#[test]
fn the_views_leave_out_what_cannot_be_written_and_count_it() -> TestResult {
    assert!(created_view(YEAR_10000, "a").is_none());
    assert!(created_view(i64::MAX, "a").is_none());
    assert!(created_view(YEAR_10000 - REQUEST_LIFETIME_SECONDS, "a").is_none());
    let view = created_view(0, "a").ok_or("no view")?;
    assert_eq!(
        (view.created_at.as_str(), view.expires_at.as_str()),
        ("1970-01-01T00:00:00Z", "1970-01-01T00:15:00Z")
    );
    let good = seeded_row("good", RequestKind::Shell, "someone", SECONDS_PER_DAY);
    let bad = seeded_row("bad", RequestKind::Shell, "someone", YEAR_10000);
    assert!(pending_view(&bad).is_none());
    let page = PendingPage {
        rows: vec![good.clone(), bad],
        skipped: TWO,
        truncated: true,
    };
    let list = pending_list(&page);
    assert_eq!((list.items.len(), list.skipped, list.truncated), (1, SKIPPED_TOTAL, true));
    assert_eq!(list.items.first().map(|item| item.request_id.as_str()), Some("good"));
    Ok(())
}


#[test]
fn the_body_parsers_refuse_every_unknown_key_and_the_audit_entry_names_its_fields() -> TestResult {
    assert!(parse_create(GOOD.as_bytes()).is_ok());
    assert!(parse_create(br#"{"asset":"a","ticket":"t","tenant":"x"}"#).is_err());
    assert!(parse_approve(b"").is_ok() && parse_approve(b"{}").is_ok());
    assert!(parse_approve(br#"{"approver":"x"}"#).is_err());
    Ok(())
}


#[tokio::test]
async fn the_audit_entry_is_the_callers_and_the_production_append_writes_it() -> TestResult {
    let fx = fixture()?;
    let caller = caller_in(&fx, "acme", REQUESTER);
    let entry = audit_entry(
        &caller,
        "create",
        AccessKind::Desktop,
        "target-1",
        (core_audit::model::Outcome::Denied, "too_many"),
    );
    assert_eq!(
        (
            entry.action.as_str(),
            entry.target.as_str(),
            entry.tenant.as_str(),
            entry.actor.id.as_str(),
            entry.request_id.as_str()
        ),
        ("remote_shell.access", "target-1", "acme", REQUESTER, "req-1")
    );
    assert_eq!(entry.parameters.get("kind").map(String::as_str), Some("desktop"));
    assert_eq!(entry.parameters.len(), PARAMETER_COUNT);
    append_record(&fx.state, entry).map_err(|error| error.to_string())?;
    assert_eq!(access_records(&fx)?.len(), 1);
    Ok(())
}
