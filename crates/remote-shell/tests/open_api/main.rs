mod fake;
mod fixture;
#[path = "../../../alerts/tests/api/http.rs"]
mod http;
mod types;


use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use core_api::mfa_step_up::lock_tables;
use core_api::state::lock_auth;
use fake::{Db, PENDING_CAP};
use fixture::{
    failing_append, fixture, fixture_appending, fixture_with_tickets, id_of, other_tenant, ready_request, seed_approval, seed_proof, seed_request,
    Fixture, IssuePlan, AGENT, ALICE, ASSET, BOB, CAROL, NOBODY, OPEN_PATH, OTHER_TENANT, PROOF_AGE, TENANT,
};
use http::{body_json, call, get, login};
use remote_shell::access_api::NOT_FOUND;
use remote_shell::access_api_model::Refusal;
use remote_shell::attach_ticket::{new_table, os_random, ticket_count, ticket_redeem};
use remote_shell::attach_ticket_model::{Binding, TicketLimits};
use remote_shell::error::TicketError;
use remote_shell::error::{ApprovalError, IssueFailure, RequestError, SignError, StoreError};
use remote_shell::open::{OpenRefusal, PERMISSION_REMOTE_SHELL_OPEN};
use remote_shell::open_api::{
    code_of, failure_response, leaves_open, live_row, mfa_of, open_access, open_document, open_request, outcome_of, parse_body, refusal_of_evidence,
    refusal_of_lost, refusal_of_sign, refusal_of_ticket, standing_of, view_of, ALREADY_USED, ASSET_UNAVAILABLE, BODY_LIMIT, ISSUE_FAILED,
    NOT_REQUESTER, NO_KEY, PUBLISH_UNCONFIRMED, SEQUENCE_GAP, TENANT_FULL, TICKET_BUSY, TICKET_UNAVAILABLE,
};
use remote_shell::open_api_model::Failure;
use remote_shell::open_store::{
    close_unproved, close_without_recording, open_from_request, CLOSE_UNPROVED_SQL, CLOSE_WITHOUT_RECORDING_SQL, OPEN_FROM_REQUEST_SQL,
};
use remote_shell::request::{READ_SQL, REQUEST_LIFETIME_SECONDS};
use remote_shell::request_model::{RequestKind, RequestState};
use remote_shell::session::CloseReason;
use remote_shell::sign::{CLAIM_SQL, SEQUENCE_SQL};
use remote_shell::sign_model::{OrderRequest, SignedShell};
use remote_shell::store_model::{SessionRow, Statement};
use remote_shell::types::Seconds;
use serde_json::{json, Value};
use std::sync::{Arc, LazyLock, MutexGuard};
use tokio::sync::Barrier;
use types::{Case, TestError, TestResult};


const TEN_MEGABYTES: usize = 10_000_000;


const ABC_ID: usize = 0xabc;


const FIRST_SEQUENCE: u64 = 1;


const FIXED_SEQUENCE: u64 = 41;


const FAR_FUTURE: i64 = 4_000_000_000;


const YEAR_10000: i64 = 253_402_300_800;


const REVOKED_AT_NANOS: i64 = 5_000_000_000;


const REVOKED_AT_SECONDS: i64 = 5;


const MAX_SECONDS_DEFAULT: u32 = 14_400;


const IDLE_SECONDS_DEFAULT: u32 = 900;


const ORDER_LIFETIME: i64 = 60;


const SEVENTEEN: usize = 17;


const TWO: usize = 2;


const ANSWER_FIELDS: usize = 5;


const NUMBER_ID: u64 = 7;


const DESKTOP_REQUEST: usize = 2;


const FOREIGN_REQUEST: usize = 3;


const EXPIRED_REQUEST: usize = 4;


const GLOBEX_REQUEST: usize = 5;


const OTHER_REQUEST: usize = 2;


const REQUEST_AGE: i64 = 20;


const APPROVAL_AGE: i64 = 5;


const CASE_COUNT: usize = 7;


const MFA_AT: i64 = 3;


const EXPECTED_BODY_LIMIT: usize = 1_024;


fn body_of(id: &str) -> String {
    json!({ "request_id": id }).to_string()
}


async fn send(fx: &Fixture, token: &str, body: &str) -> Result<(StatusCode, Value), TestError> {
    let response: Response = call(&fx.router, "POST", OPEN_PATH, Some(token), Body::from(body.to_owned())).await?;
    let status = response.status();
    Ok((status, body_json(response).await?))
}


fn code(json: &Value) -> Option<&str> {
    json.get("error").and_then(|error| error.get("code")).and_then(Value::as_str)
}


fn db(fx: &Fixture) -> Result<MutexGuard<'_, Db>, TestError> {
    Ok(fx.knobs.fake.db.lock().map_err(|_poisoned| "db")?)
}


fn orders(fx: &Fixture) -> Result<Vec<OrderRequest>, TestError> {
    Ok(fx.knobs.orders.lock().map_err(|_poisoned| "orders")?.clone())
}


fn request_state(fx: &Fixture, id: &str) -> Result<RequestState, TestError> {
    Ok(db(fx)?
        .requests
        .iter()
        .find(|(_tenant, row)| row.request_id == id)
        .map(|(_tenant, row)| row.state)
        .ok_or("no request")?)
}


fn session_of(fx: &Fixture, id: &str) -> Result<SessionRow, TestError> {
    Ok(db(fx)?
        .sessions
        .iter()
        .find(|(_tenant, row)| row.session_id == id)
        .map(|(_tenant, row)| row.clone())
        .ok_or("no session")?)
}


fn set_plan(fx: &Fixture, plan: IssuePlan) -> TestResult {
    *fx.knobs.plan.lock().map_err(|_poisoned| "plan")? = plan;
    Ok(())
}


fn statements(fx: &Fixture) -> Result<Vec<&'static str>, TestError> {
    Ok(db(fx)?.statements.clone())
}


fn open_records(fx: &Fixture) -> Result<Vec<Value>, TestError> {
    let text = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    let records = text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>, _>>()?;
    Ok(records
        .into_iter()
        .filter(|record| record.get("action") == Some(&json!("shell.open")))
        .collect())
}


fn parameter<'record>(record: &'record Value, key: &str) -> Option<&'record Value> {
    record.get("parameters").and_then(|found| found.get(key))
}


fn pg_failure() -> StoreError {
    StoreError::Pg(core_pg::error::PgError::InvalidTenant)
}


fn busy() -> StoreError {
    StoreError::Lease(alerts::error::StoreError::Busy)
}


fn bad_row() -> StoreError {
    StoreError::BadRow { column: "injected" }
}


fn fail_on(fx: &Fixture, sql: &'static str, make: fn() -> StoreError) -> TestResult {
    db(fx)?.fail_on = Some((sql, make));
    Ok(())
}


#[tokio::test]
async fn an_approved_request_opens_one_session_and_one_order_and_a_second_post_is_409() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let (status, opened) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    assert_eq!(opened.get("session_id"), Some(&json!(id)));
    assert_eq!(opened.get("max_seconds"), Some(&json!(MAX_SECONDS_DEFAULT)));
    assert_eq!(opened.get("idle_seconds"), Some(&json!(IDLE_SECONDS_DEFAULT)));
    assert!(opened.get("expires_at").and_then(Value::as_str).is_some());
    assert_eq!(opened.as_object().map(serde_json::Map::len), Some(ANSWER_FIELDS), "{opened}");
    let asked = orders(&fx)?;
    assert_eq!(asked.len(), 1);
    let order = asked.first().ok_or("no order")?;
    assert_eq!((order.tenant.as_str(), order.agent_id.as_str()), (TENANT, AGENT));
    assert!(matches!(&order.action, remote_shell_action if format!("{remote_shell_action:?}").contains(&id)));
    let session = session_of(&fx, &id)?;
    assert_eq!(
        (session.requester.as_str(), session.asset.as_str(), session.closed_at),
        (ALICE, ASSET, None)
    );
    assert_eq!(request_state(&fx, &id)?, RequestState::Used);
    assert_eq!(db(&fx)?.signed.iter().map(|entry| entry.sequence).collect::<Vec<_>>(), vec![Some(1)]);
    let (again, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((again, code(&refused)), (StatusCode::CONFLICT, Some("already_used")));
    assert_eq!(orders(&fx)?.len(), 1);
    let records = open_records(&fx)?;
    assert_eq!(records.len(), TWO);
    let first = records.first().ok_or("no record")?;
    assert_eq!(first.get("outcome"), Some(&json!("success")));
    assert_eq!(first.get("target"), Some(&json!(id)));
    assert_eq!(first.get("actor_id"), Some(&json!(ALICE)));
    for (key, value) in [("shell_id", id.as_str()), ("asset", ASSET), ("ticket", "INC-1"), ("reason", "ok")] {
        assert_eq!(parameter(first, key), Some(&json!(value)), "{key}");
    }
    let second = records.get(1).ok_or("no second record")?;
    assert_eq!(
        (second.get("outcome"), parameter(second, "reason")),
        (Some(&json!("denied")), Some(&json!("already_used")))
    );
    Ok(())
}


#[tokio::test]
async fn the_response_carries_no_store_and_no_agent_key_or_sequence() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let response = call(&fx.router, "POST", OPEN_PATH, Some(&token), Body::from(body_of(&id))).await?;
    assert_eq!(
        response.headers().get("cache-control").and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let text = body_json(response).await?.to_string();
    for forbidden in [AGENT, "shell-key", "sequence", "INC-1", "approvers"] {
        assert!(!text.contains(forbidden), "{forbidden} in {text}");
    }
    Ok(())
}


#[tokio::test]
async fn a_get_on_the_open_path_is_not_an_open() -> TestResult {
    let fx = fixture()?;
    let token = login(&fx.router, ALICE).await?;
    let response = get(&fx.router, OPEN_PATH, Some(&token)).await?;
    assert_ne!(response.status(), StatusCode::CREATED);
    assert_eq!(fx.knobs.orders.lock().map_err(|_poisoned| "orders")?.len(), 0);
    Ok(())
}


#[tokio::test]
async fn the_permission_matrix_admits_only_a_holder_of_the_open_permission() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    for user in [CAROL, NOBODY] {
        let token = login(&fx.router, user).await?;
        let (status, _refused) = send(&fx, &token, &body_of(&id)).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{user}");
    }
    let anonymous = call(&fx.router, "POST", OPEN_PATH, None, Body::from(body_of(&id))).await?;
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert!(statements(&fx)?.is_empty());
    assert!(orders(&fx)?.is_empty());
    assert_eq!(request_state(&fx, &id)?, RequestState::Pending);
    let token = login(&fx.router, ALICE).await?;
    assert_eq!(send(&fx, &token, &body_of(&id)).await?.0, StatusCode::CREATED);
    Ok(())
}


#[tokio::test]
async fn a_malformed_body_or_a_forged_key_is_refused_before_any_statement() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, ABC_ID, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let forged = [
        json!({ "request_id": id, "tenant": OTHER_TENANT }),
        json!({ "request_id": id, "agent_id": "agent-z" }),
        json!({ "request_id": id, "asset": "host-9" }),
        json!({ "request_id": id, "approvers": ["carol"] }),
        json!({ "request_id": id.to_uppercase() }),
        json!({ "request_id": "short" }),
        json!({ "request_id": NUMBER_ID }),
        json!({}),
    ];
    for body in forged {
        let (status, refused) = send(&fx, &token, &body.to_string()).await?;
        assert_eq!((status, code(&refused)), (StatusCode::BAD_REQUEST, Some("bad_request")), "{body}");
    }
    for text in ["", "not json", "[]"] {
        assert_eq!(send(&fx, &token, text).await?.0, StatusCode::BAD_REQUEST, "{text}");
    }
    let huge = format!("{{\"request_id\":\"{}\"}}", "a".repeat(BODY_LIMIT));
    assert_eq!(send(&fx, &token, &huge).await?.0, StatusCode::PAYLOAD_TOO_LARGE);
    let larger = "a".repeat(TEN_MEGABYTES);
    assert_eq!(send(&fx, &token, &larger).await?.0, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(statements(&fx)?.is_empty());
    assert!(orders(&fx)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn another_subject_cannot_open_the_requesters_session_and_burns_nothing() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    seed_proof(&fx, BOB, &id, PROOF_AGE)?;
    let token = login(&fx.router, BOB).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::FORBIDDEN, Some("not_requester")));
    assert_eq!(request_state(&fx, &id)?, RequestState::Pending);
    assert!(orders(&fx)?.is_empty());
    assert!(db(&fx)?.sessions.is_empty());
    let records = open_records(&fx)?;
    let last = records.last().ok_or("no record")?;
    assert_eq!(parameter(last, "reason"), Some(&json!("not_requester")));
    assert_eq!(last.get("actor_id"), Some(&json!(BOB)));
    let alice = login(&fx.router, ALICE).await?;
    assert_eq!(send(&fx, &alice, &body_of(&id)).await?.0, StatusCode::CREATED);
    Ok(())
}


#[tokio::test]
async fn an_unknown_other_kind_other_tenant_or_expired_request_is_one_404() -> TestResult {
    let fx = fixture()?;
    let token = login(&fx.router, ALICE).await?;
    let desktop = fixture::seed_row(
        &fx,
        TENANT,
        fixture::request_row(DESKTOP_REQUEST, RequestKind::Desktop, ALICE, REQUEST_AGE),
    )?;
    let foreign = fixture::seed_row(
        &fx,
        OTHER_TENANT,
        fixture::request_row(FOREIGN_REQUEST, RequestKind::Shell, ALICE, REQUEST_AGE),
    )?;
    let expired = fixture::seed_row(
        &fx,
        TENANT,
        fixture::request_row(EXPIRED_REQUEST, RequestKind::Shell, ALICE, REQUEST_LIFETIME_SECONDS),
    )?;
    for id in [id_of(1), desktop, foreign, expired] {
        let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
        assert_eq!((status, code(&refused)), (StatusCode::NOT_FOUND, Some("not_found")), "{id}");
    }
    assert!(orders(&fx)?.is_empty());
    assert!(db(&fx)?.sessions.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_request_of_another_tenant_is_never_visible_and_never_opened() -> TestResult {
    let fx = fixture()?;
    let globex = other_tenant(&fx)?;
    let id = fixture::seed_row(
        &globex,
        OTHER_TENANT,
        fixture::request_row(GLOBEX_REQUEST, RequestKind::Shell, ALICE, REQUEST_AGE),
    )?;
    seed_proof(&globex, ALICE, &id, PROOF_AGE)?;
    let token = login(&fx.router, ALICE).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::NOT_FOUND, Some("not_found")));
    assert_eq!(request_state(&fx, &id)?, RequestState::Pending);
    assert!(db(&fx)?.sessions.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_refused_decision_burns_nothing_and_names_its_reason() -> TestResult {
    let fx = fixture()?;
    let id = seed_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::FORBIDDEN, Some("mfa_missing")));
    seed_proof(&fx, ALICE, &id, PROOF_AGE)?;
    *fx.knobs.criticality.lock().map_err(|_poisoned| "criticality")? = Some(cmdb::model::Criticality::Critical);
    let (second_status, second_body) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((second_status, code(&second_body)), (StatusCode::FORBIDDEN, Some("approval_required")));
    assert_eq!(request_state(&fx, &id)?, RequestState::Pending);
    assert!(orders(&fx)?.is_empty());
    assert!(db(&fx)?.sessions.is_empty());
    assert!(!statements(&fx)?.contains(&OPEN_FROM_REQUEST_SQL));
    let records = open_records(&fx)?;
    let last = records.last().ok_or("no record")?;
    assert_eq!(
        (last.get("outcome"), parameter(last, "reason")),
        (Some(&json!("denied")), Some(&json!("approval_required")))
    );
    seed_approval(&fx, &id, CAROL, APPROVAL_AGE, "shell")?;
    let (third_status, third_body) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!(third_status, StatusCode::CREATED, "{third_body}");
    assert!(db(&fx)?.signed.iter().all(|entry| entry.approvers == CAROL));
    Ok(())
}


#[tokio::test]
async fn too_many_approvals_and_a_foreign_kind_approval_are_refused_by_name() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    seed_approval(&fx, &id, CAROL, APPROVAL_AGE, "desktop")?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::INTERNAL_SERVER_ERROR, Some("internal")));
    db(&fx)?.approvals.clear();
    (0..SEVENTEEN).try_for_each(|number| seed_approval(&fx, &id, &format!("approver-{number}"), APPROVAL_AGE, "shell"))?;
    let (second_status, second_body) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((second_status, code(&second_body)), (StatusCode::FORBIDDEN, Some("too_many_approvals")));
    assert_eq!(request_state(&fx, &id)?, RequestState::Pending);
    Ok(())
}


#[tokio::test]
async fn an_unknown_asset_or_a_missing_map_burns_nothing_and_the_map_is_read_once() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    *fx.knobs.agents.lock().map_err(|_poisoned| "agents")? = None;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::NOT_FOUND, Some("asset_unavailable")));
    *fx.knobs.agents.lock().map_err(|_poisoned| "agents")? = Some(fixture::map_of(TENANT, AGENT));
    fx.knobs.agents.lock().map_err(|_poisoned| "agents")?.iter_mut().for_each(|map| {
        *map = Arc::new(remote_shell::agent_map::AgentMap {
            tenant: TENANT.to_owned(),
            agents: std::collections::BTreeMap::new(),
            criticality: std::collections::BTreeMap::new(),
        })
    });
    let (third_status, third_body) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((third_status, code(&third_body)), (StatusCode::NOT_FOUND, Some("asset_unavailable")));
    assert_eq!(request_state(&fx, &id)?, RequestState::Pending);
    assert!(orders(&fx)?.is_empty());
    *fx.knobs.agents.lock().map_err(|_poisoned| "agents")? = Some(fixture::map_of(TENANT, AGENT));
    *fx.knobs.map_reads.lock().map_err(|_poisoned| "reads")? = 0;
    assert_eq!(send(&fx, &token, &body_of(&id)).await?.0, StatusCode::CREATED);
    assert_eq!(*fx.knobs.map_reads.lock().map_err(|_poisoned| "reads")?, 1);
    Ok(())
}


#[tokio::test]
async fn the_agent_of_the_order_is_the_one_of_the_single_map_snapshot() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    *fx.knobs.agents.lock().map_err(|_poisoned| "agents")? = Some(fixture::map_of(TENANT, "agent-moved"));
    let token = login(&fx.router, ALICE).await?;
    assert_eq!(send(&fx, &token, &body_of(&id)).await?.0, StatusCode::CREATED);
    let asked = orders(&fx)?;
    assert!(asked.iter().all(|order| order.agent_id == "agent-moved"));
    assert!(db(&fx)?
        .signed
        .iter()
        .all(|entry| entry.agent_id == "agent-moved" && entry.key_id == "shell-key"));
    Ok(())
}


#[tokio::test]
async fn one_pair_snapshot_serves_the_key_id_and_the_signature_of_one_open() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    assert_eq!(send(&fx, &token, &body_of(&id)).await?.0, StatusCode::CREATED);
    assert_eq!(*fx.knobs.issuer_reads.lock().map_err(|_poisoned| "reads")?, 1);
    assert_eq!(orders(&fx)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn two_posts_for_one_request_give_one_session_one_order_and_one_409() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    *fx.knobs.fake.gate.lock().map_err(|_poisoned| "gate")? = Some(Arc::new(Barrier::new(TWO)));
    fx.knobs.fake.reads_to_hold.store(TWO, std::sync::atomic::Ordering::SeqCst);
    let body = body_of(&id);
    let (first, second) = tokio::join!(send(&fx, &token, &body), send(&fx, &token, &body));
    let mut statuses = vec![first?.0, second?.0];
    statuses.sort();
    assert_eq!(statuses, vec![StatusCode::CREATED, StatusCode::CONFLICT]);
    assert_eq!(orders(&fx)?.len(), 1);
    assert_eq!(db(&fx)?.sessions.len(), 1);
    assert_eq!(db(&fx)?.statements.iter().filter(|sql| **sql == OPEN_FROM_REQUEST_SQL).count(), TWO);
    Ok(())
}


#[tokio::test]
async fn an_issue_failure_closes_the_row_at_once_and_burns_the_request() -> TestResult {
    let cases = [
        (IssueFailure::NoKey, StatusCode::SERVICE_UNAVAILABLE, "no_key"),
        (IssueFailure::SequenceGap, StatusCode::SERVICE_UNAVAILABLE, "sequence_gap"),
        (IssueFailure::Failed, StatusCode::SERVICE_UNAVAILABLE, "issue_failed"),
    ];
    for (failure, expected, word) in cases {
        let fx = fixture()?;
        let id = ready_request(&fx, 1, ALICE)?;
        set_plan(&fx, IssuePlan::Fail(failure))?;
        let token = login(&fx.router, ALICE).await?;
        let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
        assert_eq!((status, code(&refused)), (expected, Some(word)));
        let session = session_of(&fx, &id)?;
        assert_eq!(session.close_reason.as_deref(), Some("issue_failed"), "{word}");
        assert!(session.closed_at.is_some());
        assert_eq!(request_state(&fx, &id)?, RequestState::Used);
        let (again, _refused) = send(&fx, &token, &body_of(&id)).await?;
        assert_eq!(again, StatusCode::CONFLICT);
        let records = open_records(&fx)?;
        assert_eq!(records.first().and_then(|record| record.get("outcome")), Some(&json!("failure")));
        assert_eq!(records.first().and_then(|record| parameter(record, "reason")), Some(&json!(word)));
    }
    Ok(())
}


#[tokio::test]
async fn an_unconfirmed_publish_leaves_the_row_open_until_its_expiry() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    set_plan(&fx, IssuePlan::Fail(IssueFailure::Unconfirmed))?;
    let token = login(&fx.router, ALICE).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::SERVICE_UNAVAILABLE, Some("publish_unconfirmed")));
    let session = session_of(&fx, &id)?;
    assert_eq!((session.closed_at, session.close_reason), (None, None));
    assert!(!statements(&fx)?.contains(&CLOSE_WITHOUT_RECORDING_SQL));
    Ok(())
}


#[tokio::test]
async fn a_sequence_that_cannot_be_recorded_leaves_the_row_open_after_the_order() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    set_plan(&fx, IssuePlan::Fixed(u64::MAX))?;
    let token = login(&fx.router, ALICE).await?;
    assert_eq!(send(&fx, &token, &body_of(&id)).await?.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(orders(&fx)?.len(), 1);
    assert_eq!(session_of(&fx, &id)?.closed_at, None);
    let other = ready_request(&fx, OTHER_REQUEST, ALICE)?;
    set_plan(&fx, IssuePlan::Fixed(FIXED_SEQUENCE))?;
    fail_on(&fx, SEQUENCE_SQL, pg_failure)?;
    let (status, refused) = send(&fx, &token, &body_of(&other)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::SERVICE_UNAVAILABLE, Some("unavailable")));
    assert_eq!(session_of(&fx, &other)?.closed_at, None);
    Ok(())
}


#[tokio::test]
async fn a_full_tenant_is_a_counted_429_and_the_row_is_closed() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    (0..PENDING_CAP).for_each(|number| {
        if let Ok(mut held) = fx.knobs.fake.db.lock() {
            held.signed.push(fake::Claimed {
                tenant: TENANT.to_owned(),
                session_id: format!("old-{number}"),
                agent_id: "agent-x".to_owned(),
                approvers: String::new(),
                key_id: "k".to_owned(),
                expires_at: FAR_FUTURE,
                sequence: Some(1),
            });
        }
    });
    let token = login(&fx.router, ALICE).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::TOO_MANY_REQUESTS, Some("tenant_full")));
    assert_eq!(session_of(&fx, &id)?.close_reason.as_deref(), Some("issue_failed"));
    assert!(orders(&fx)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_store_failure_at_each_statement_is_a_fixed_refusal_and_never_a_cause() -> TestResult {
    let approvals = remote_shell::approval::LIST_SQL;
    let cases: [Case; CASE_COUNT] = [
        (READ_SQL, busy, StatusCode::TOO_MANY_REQUESTS, "too_many"),
        (READ_SQL, pg_failure, StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (approvals, pg_failure, StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (OPEN_FROM_REQUEST_SQL, pg_failure, StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (CLAIM_SQL, pg_failure, StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (OPEN_FROM_REQUEST_SQL, bad_row, StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        (approvals, bad_row, StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    ];
    for (sql, make, expected, word) in cases {
        let fx = fixture()?;
        let id = ready_request(&fx, 1, ALICE)?;
        fail_on(&fx, sql, make)?;
        let token = login(&fx.router, ALICE).await?;
        let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
        assert_eq!((status, code(&refused)), (expected, Some(word)), "{sql}");
        assert!(!refused.to_string().contains("injected"));
        assert!(orders(&fx)?.is_empty());
    }
    Ok(())
}


#[tokio::test]
async fn a_close_that_fails_is_logged_and_the_answer_stands() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    set_plan(&fx, IssuePlan::Fail(IssueFailure::Failed))?;
    fail_on(&fx, CLOSE_WITHOUT_RECORDING_SQL, pg_failure)?;
    let token = login(&fx.router, ALICE).await?;
    let capture = fake::Capture::default();
    let dispatch = fake::capture_dispatch(&capture);
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert!(fake::captured(&capture).contains("issue_failed_close"));
    assert_eq!((status, code(&refused)), (StatusCode::SERVICE_UNAVAILABLE, Some("issue_failed")));
    assert_eq!(session_of(&fx, &id)?.closed_at, None);
    Ok(())
}


#[tokio::test]
async fn a_lost_consume_whose_reread_fails_or_finds_nothing_is_named() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    db(&fx)?.requests.iter_mut().for_each(|(_tenant, row)| row.created_at = 0);
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::NOT_FOUND, Some("not_found")));
    Ok(())
}


#[tokio::test]
async fn a_failed_audit_append_never_changes_the_answer() -> TestResult {
    let fx = fixture_appending(failing_append)?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let capture = fake::Capture::default();
    let dispatch = fake::capture_dispatch(&capture);
    let _guard = tracing::dispatcher::set_default(&dispatch);
    assert_eq!(send(&fx, &token, &body_of(&id)).await?.0, StatusCode::CREATED);
    assert!(fake::captured(&capture).contains("open_audit_failed"));
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::CONFLICT, Some("already_used")));
    assert!(open_records(&fx)?.is_empty());
    Ok(())
}


#[test]
fn the_pure_pieces_answer_each_case() -> TestResult {
    let now: Seconds = fixture::now_seconds();
    let pending = fixture::request_row(1, RequestKind::Shell, ALICE, REQUEST_AGE);
    assert!(live_row(Some(pending.clone()), ALICE, now).is_ok());
    assert_eq!(live_row(None, ALICE, now).err(), Some(remote_shell::access_api::NOT_FOUND));
    assert_eq!(
        live_row(Some(fixture::request_row(1, RequestKind::Desktop, ALICE, REQUEST_AGE)), ALICE, now).err(),
        Some(remote_shell::access_api::NOT_FOUND)
    );
    assert_eq!(live_row(Some(pending.clone()), BOB, now).err(), Some(NOT_REQUESTER));
    let used = remote_shell::request_model::RequestRow {
        state: RequestState::Used,
        ..pending.clone()
    };
    assert_eq!(live_row(Some(used.clone()), ALICE, now).err(), Some(ALREADY_USED));
    assert_eq!(live_row(Some(used), BOB, now).err(), Some(NOT_REQUESTER));
    assert_eq!(
        live_row(Some(pending.clone()), ALICE, pending.created_at + REQUEST_LIFETIME_SECONDS).err(),
        Some(remote_shell::access_api::NOT_FOUND)
    );
    assert!(live_row(Some(pending.clone()), ALICE, pending.created_at + REQUEST_LIFETIME_SECONDS - 1).is_ok());
    assert_eq!(open_request(TENANT, ALICE, &pending).requester, ALICE);
    assert!(parse_body(b"{\"request_id\":\"00000000000000000000000000000001\"}").is_ok());
    assert!(parse_body(b"{\"request_id\":\"00000000000000000000000000000001\",\"x\":1}").is_err());
    let proof = core_api::mfa_step_up::StepUpProof {
        request_id: "r".to_owned(),
        tenant: "t".to_owned(),
        subject: "s".to_owned(),
        verified_at: MFA_AT,
    };
    let mfa = mfa_of(proof);
    assert_eq!(
        (mfa.request_id.as_str(), mfa.tenant.as_str(), mfa.subject.as_str(), mfa.verified_at),
        ("r", "t", "s", MFA_AT)
    );
    Ok(())
}


#[test]
fn every_sign_error_maps_to_one_fixed_failure_and_the_open_ones_stay_open() -> TestResult {
    let fixed = |failure: &Failure| match failure {
        Failure::Fixed(refusal) => Some(refusal.code),
        Failure::Open(_reason) => None,
    };
    let cases: Vec<(SignError, &str)> = vec![
        (SignError::UnknownAsset, ASSET_UNAVAILABLE.code),
        (SignError::TenantFull, TENANT_FULL.code),
        (SignError::Issue(IssueFailure::NoKey), NO_KEY.code),
        (SignError::Issue(IssueFailure::SequenceGap), SEQUENCE_GAP.code),
        (SignError::Issue(IssueFailure::Unconfirmed), PUBLISH_UNCONFIRMED.code),
        (SignError::Issue(IssueFailure::Failed), ISSUE_FAILED.code),
        (SignError::Closed, ISSUE_FAILED.code),
        (SignError::Stale, ISSUE_FAILED.code),
        (SignError::SequenceRecord, ISSUE_FAILED.code),
        (SignError::Store(pg_failure()), "unavailable"),
        (SignError::SequenceStore(busy()), "too_many"),
    ];
    for (error, word) in &cases {
        assert_eq!(fixed(&refusal_of_sign(error)), Some(*word), "{error}");
    }
    assert!(matches!(
        refusal_of_sign(&SignError::Refused(OpenRefusal::Role)),
        Failure::Open(OpenRefusal::Role)
    ));
    let open: Vec<bool> = cases.iter().map(|(error, _word)| leaves_open(error)).collect();
    assert_eq!(open, vec![false, false, false, false, true, false, false, false, true, false, true]);
    assert!(leaves_open(&SignError::SequenceRange));
    assert!(!leaves_open(&SignError::Refused(OpenRefusal::Role)));
    Ok(())
}


#[test]
fn a_failure_is_audited_by_its_word_and_answered_with_its_status() -> TestResult {
    let refusal: Refusal = ISSUE_FAILED;
    assert_eq!(code_of(&Failure::Fixed(refusal)), "issue_failed");
    assert_eq!(code_of(&Failure::Open(OpenRefusal::MfaMissing)), "mfa_missing");
    assert_eq!(outcome_of(&Failure::Fixed(ISSUE_FAILED)), core_audit::model::Outcome::Failure);
    assert_eq!(outcome_of(&Failure::Fixed(ALREADY_USED)), core_audit::model::Outcome::Denied);
    assert_eq!(outcome_of(&Failure::Open(OpenRefusal::Role)), core_audit::model::Outcome::Denied);
    assert_eq!(failure_response(&Failure::Open(OpenRefusal::Role)).status(), StatusCode::FORBIDDEN);
    assert_eq!(failure_response(&Failure::Fixed(ISSUE_FAILED)).status(), StatusCode::SERVICE_UNAVAILABLE);
    let evidence = [
        (ApprovalError::TooMany, true),
        (ApprovalError::KindMismatch, false),
        (ApprovalError::Store(pg_failure()), false),
    ];
    for (error, open) in evidence {
        assert_eq!(matches!(refusal_of_evidence(&error), Failure::Open(OpenRefusal::TooManyApprovals)), open);
    }
    let from: Failure = ISSUE_FAILED.into();
    assert!(matches!(from, Failure::Fixed(found) if found == ISSUE_FAILED));
    Ok(())
}


#[test]
fn the_view_refuses_a_time_rfc3339_cannot_write() -> TestResult {
    let signed = |expires_at: Seconds| SignedShell {
        identity: agent_channel::model::Identity {
            tenant: TENANT.to_owned(),
            agent_id: AGENT.to_owned(),
        },
        sequence: FIRST_SEQUENCE,
        max_seconds: MAX_SECONDS_DEFAULT,
        idle_seconds: IDLE_SECONDS_DEFAULT,
        expires_at,
    };
    let view = view_of("s", "t", &signed(ORDER_LIFETIME)).map_err(|_refused| "view")?;
    assert_eq!((view.max_seconds, view.idle_seconds), (MAX_SECONDS_DEFAULT, IDLE_SECONDS_DEFAULT));
    assert_eq!(view_of("s", "t", &signed(YEAR_10000)).err(), Some(remote_shell::access_api::INTERNAL));
    Ok(())
}


#[tokio::test]
async fn the_standing_of_an_approver_is_read_in_its_own_tenant_with_its_marker_floored() -> TestResult {
    let fx = fixture()?;
    let carol = standing_of(&fx.state, TENANT, CAROL);
    assert_eq!(carol.roles, vec!["shell-approver".to_owned()]);
    assert_eq!(carol.sessions_valid_after, None);
    assert!(standing_of(&fx.state, OTHER_TENANT, CAROL).roles.is_empty());
    assert!(standing_of(&fx.state, TENANT, "ghost").roles.is_empty());
    lock_auth(&fx.state)
        .accounts
        .iter_mut()
        .filter(|(name, _account)| name.as_str() == CAROL)
        .for_each(|(_name, account)| account.sessions_valid_after = Some(REVOKED_AT_NANOS + 1));
    assert_eq!(standing_of(&fx.state, TENANT, CAROL).sessions_valid_after, Some(REVOKED_AT_SECONDS));
    Ok(())
}


#[test]
fn the_route_is_one_sensitive_post_of_the_open_permission_and_is_documented() -> TestResult {
    let table = open_access();
    assert_eq!(table.len(), 1);
    let rule = table.values().next().ok_or("no rule")?;
    assert!(rule.sensitive);
    assert!(matches!(&rule.requirement, core_api::model::Requirement::Permission(name) if name == PERMISSION_REMOTE_SHELL_OPEN));
    assert!(open_document().paths.paths.contains_key(OPEN_PATH));
    assert_eq!(BODY_LIMIT, EXPECTED_BODY_LIMIT);
    Ok(())
}


fn scoped(tenant: &str) -> Result<core_pg::scope::TenantScope, TestError> {
    Ok(core_pg::scope::tenant_scope(tenant)?)
}


#[tokio::test]
async fn the_store_functions_refuse_bad_input_before_any_statement_and_bind_the_tenant() -> TestResult {
    let fx = fixture()?;
    let id = seed_request(&fx, 1, ALICE)?;
    let shared = Arc::clone(&fx.knobs.fake);
    let scope = scoped(TENANT)?;
    let mut exec = |found: &core_pg::scope::TenantScope, statement: Statement| fake::execute(Arc::clone(&shared), found.clone(), statement);
    let now = fixture::now_seconds();
    assert!(matches!(
        open_from_request(&mut exec, &scope, "bad", ALICE, now).await,
        Err(RequestError::Invalid { field: "request_id" })
    ));
    assert!(matches!(
        open_from_request(&mut exec, &scope, &id, "-x", now).await,
        Err(RequestError::Invalid { field: "requester" })
    ));
    assert!(matches!(
        open_from_request(&mut exec, &scope, &id, ALICE, i64::MAX).await,
        Err(RequestError::Invalid { field: "now" })
    ));
    assert!(matches!(
        close_without_recording(&mut exec, &scope, "-x", CloseReason::Abandoned, now).await,
        Err(StoreError::Invalid { field: "session_id" })
    ));
    assert!(statements(&fx)?.is_empty());
    assert!(matches!(
        open_from_request(&mut exec, &scope, &id, BOB, now).await,
        Err(RequestError::NotAvailable)
    ));
    let session = open_from_request(&mut exec, &scope, &id, ALICE, now).await?;
    assert_eq!(
        (session.session_id.as_str(), session.opened_at, session.closed_at),
        (id.as_str(), now, None)
    );
    assert!(matches!(
        open_from_request(&mut exec, &scope, &id, ALICE, now).await,
        Err(RequestError::NotAvailable)
    ));
    close_without_recording(&mut exec, &scope, &id, CloseReason::Abandoned, now).await?;
    assert_eq!(session_of(&fx, &id)?.close_reason.as_deref(), Some("abandoned"));
    assert!(matches!(
        close_without_recording(&mut exec, &scope, &id, CloseReason::Abandoned, now).await,
        Err(StoreError::AlreadyClosed { .. })
    ));
    assert!(OPEN_FROM_REQUEST_SQL.matches("tenant = $1").count() >= 1 && OPEN_FROM_REQUEST_SQL.contains("$1::text"));
    assert!(CLOSE_WITHOUT_RECORDING_SQL.contains("tenant = $1"));
    Ok(())
}


#[tokio::test]
async fn an_unproved_close_carries_the_size_of_the_file_it_leaves() -> TestResult {
    let fx = fixture()?;
    let shared = Arc::clone(&fx.knobs.fake);
    let scope = scoped(TENANT)?;
    let mut exec = |found: &core_pg::scope::TenantScope, statement: Statement| fake::execute(Arc::clone(&shared), found.clone(), statement);
    let now = fixture::now_seconds();
    let failed = CloseReason::RecordingFailed;
    assert!(matches!(
        close_unproved(&mut exec, &scope, "s-1", failed, now, Some(u64::MAX)).await,
        Err(StoreError::OutOfRange {
            field: "recording_file_bytes"
        })
    ));
    assert!(statements(&fx)?.is_empty());
    for (request, file_bytes, sql) in [(1, Some(0), CLOSE_UNPROVED_SQL), (TWO, None, CLOSE_WITHOUT_RECORDING_SQL)] {
        let id = seed_request(&fx, request, ALICE)?;
        open_from_request(&mut exec, &scope, &id, ALICE, now).await?;
        close_unproved(&mut exec, &scope, &id, failed, now, file_bytes).await?;
        assert_eq!(statements(&fx)?.last(), Some(&sql));
        assert_eq!(session_of(&fx, &id)?.close_reason.as_deref(), Some("recording_failed"));
        assert!(matches!(
            close_unproved(&mut exec, &scope, &id, failed, now, file_bytes).await,
            Err(StoreError::AlreadyClosed { .. })
        ));
    }
    assert!(CLOSE_UNPROVED_SQL.contains("recording_file_bytes = $5"));
    assert!(CLOSE_UNPROVED_SQL.contains("WHERE tenant = $1 AND session_id = $2 AND closed_at IS NULL AND opened_at <= $3"));
    Ok(())
}


#[test]
fn the_open_statement_consumes_and_registers_in_one_statement_with_every_predicate() -> TestResult {
    let sql = OPEN_FROM_REQUEST_SQL;
    for required in [
        "WITH used AS (UPDATE remote_shell_requests SET state = 'used'",
        "tenant = $1 AND request_id = $2",
        "state = 'pending'",
        "kind = 'shell'",
        "requester = $3",
        "created_at > $4::bigint - $5::bigint",
        "created_at <= $4::bigint + $6::bigint",
        "INSERT INTO remote_shell_sessions",
        "FROM used",
    ] {
        assert!(sql.contains(required), "{required} missing from {sql}");
    }
    assert_eq!(sql.matches("INSERT").count() + sql.matches("UPDATE").count(), TWO);
    Ok(())
}


#[tokio::test]
async fn a_lost_consume_is_named_by_one_reread_of_the_request() -> TestResult {
    let fx = fixture()?;
    let scope = scoped(TENANT)?;
    let shell = ready_request(&fx, 1, ALICE)?;
    let desktop = fixture::seed_row(
        &fx,
        TENANT,
        fixture::request_row(DESKTOP_REQUEST, RequestKind::Desktop, ALICE, REQUEST_AGE),
    )?;
    let pending = ready_request(&fx, OTHER_REQUEST + 1, ALICE)?;
    db(&fx)?.requests.iter_mut().for_each(|(_tenant, row)| {
        if row.request_id == shell || row.request_id == desktop {
            row.state = RequestState::Used;
        }
    });
    let shared = Arc::clone(&fx.knobs.fake);
    let mut exec = |bound: &core_pg::scope::TenantScope, statement: Statement| -> remote_shell::types::StoreFuture {
        Box::pin(fake::execute(Arc::clone(&shared), bound.clone(), statement))
    };
    assert_eq!(refusal_of_lost(&mut exec, &scope, &shell).await, ALREADY_USED);
    assert_eq!(refusal_of_lost(&mut exec, &scope, &desktop).await, NOT_FOUND);
    assert_eq!(refusal_of_lost(&mut exec, &scope, &pending).await, NOT_FOUND);
    assert_eq!(refusal_of_lost(&mut exec, &scope, &id_of(ABC_ID)).await, NOT_FOUND);
    let mut failing =
        |_scope: &core_pg::scope::TenantScope, _statement: Statement| -> remote_shell::types::StoreFuture { Box::pin(async { Err(pg_failure()) }) };
    let unavailable = refusal_of_lost(&mut failing, &scope, &shell).await;
    assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}


#[tokio::test]
async fn an_identity_whose_tenant_the_store_refuses_is_an_internal_refusal_before_any_statement() -> TestResult {
    let fx = fixture()?;
    let caller = remote_shell::open_api_model::Caller {
        app: Arc::clone(&fx.state),
        identity: Arc::new(core_api::model::ApiIdentity {
            module: "remote-shell".to_owned(),
            tenant: "-x".to_owned(),
            generation: 0,
        }),
        user: ALICE.to_owned(),
        request_id: "r".to_owned(),
        backend: fixture::backend_of(&fx.knobs, remote_shell::open_api::append_open),
    };
    let mut subject = remote_shell::open_api_model::Subject {
        session_id: String::new(),
        asset: String::new(),
        ticket: String::new(),
        criticality: String::new(),
    };
    let outcome = remote_shell::open_api::open_outcome(&caller, &mut subject, Body::from(body_of(&id_of(1)))).await;
    assert!(matches!(outcome, Err(Failure::Fixed(found)) if found == remote_shell::access_api::INTERNAL));
    assert!(statements(&fx)?.is_empty());
    Ok(())
}


fn class_knob(fx: &Fixture, class: Option<cmdb::model::Criticality>) -> TestResult {
    *fx.knobs.criticality.lock().map_err(|_poisoned| "criticality")? = class;
    Ok(())
}


fn audited_class(fx: &Fixture) -> Result<Option<Value>, TestError> {
    Ok(open_records(fx)?.last().and_then(|record| parameter(record, "criticality")).cloned())
}


#[tokio::test]
async fn a_high_asset_opens_with_the_step_up_alone_and_the_audit_names_its_class() -> TestResult {
    let fx = fixture()?;
    class_knob(&fx, Some(cmdb::model::Criticality::High))?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let (status, opened) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    assert_eq!(audited_class(&fx)?, Some(json!("high")));
    assert!(db(&fx)?.signed.iter().all(|entry| entry.approvers.is_empty()));
    Ok(())
}


#[tokio::test]
async fn an_absent_class_and_a_critical_one_both_need_an_approval_and_the_audit_says_critical() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    class_knob(&fx, None)?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::FORBIDDEN, Some("approval_required")));
    assert_eq!(audited_class(&fx)?, Some(json!("critical")));
    class_knob(&fx, Some(cmdb::model::Criticality::Critical))?;
    let (second, second_body) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((second, code(&second_body)), (StatusCode::FORBIDDEN, Some("approval_required")));
    assert_eq!(audited_class(&fx)?, Some(json!("critical")));
    assert_eq!(request_state(&fx, &id)?, RequestState::Pending);
    Ok(())
}


#[tokio::test]
async fn a_high_asset_still_needs_an_approval_when_the_policy_threshold_is_high() -> TestResult {
    let fx = fixture()?;
    class_knob(&fx, Some(cmdb::model::Criticality::High))?;
    let policy = remote_shell::policy::validate_policy(
        &remote_shell::policy::ShellPolicy {
            dual_approval_from: cmdb::model::Criticality::High,
            ..remote_shell::policy::ShellPolicy::default()
        },
        "policy",
    )?;
    *fx.knobs.policy.lock().map_err(|_poisoned| "policy")? = policy;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::FORBIDDEN, Some("approval_required")));
    assert_eq!(audited_class(&fx)?, Some(json!("high")));
    Ok(())
}


#[tokio::test]
async fn a_low_asset_without_a_step_up_is_still_refused_for_mfa() -> TestResult {
    let fx = fixture()?;
    class_knob(&fx, Some(cmdb::model::Criticality::Low))?;
    let id = seed_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::FORBIDDEN, Some("mfa_missing")));
    assert_eq!(request_state(&fx, &id)?, RequestState::Pending);
    Ok(())
}


#[tokio::test]
async fn an_early_refusal_audits_no_class_and_the_class_comes_from_the_one_snapshot() -> TestResult {
    let fx = fixture()?;
    class_knob(&fx, Some(cmdb::model::Criticality::High))?;
    *fx.knobs.agents.lock().map_err(|_poisoned| "agents")? = None;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::NOT_FOUND, Some("asset_unavailable")));
    assert_eq!(audited_class(&fx)?, Some(json!("-")));
    *fx.knobs.agents.lock().map_err(|_poisoned| "agents")? = Some(fixture::map_of(TENANT, AGENT));
    *fx.knobs.map_reads.lock().map_err(|_poisoned| "reads")? = 0;
    assert_eq!(send(&fx, &token, &body_of(&id)).await?.0, StatusCode::CREATED);
    assert_eq!(*fx.knobs.map_reads.lock().map_err(|_poisoned| "reads")?, 1);
    Ok(())
}


const TICKET_LENGTH: usize = 43;


const THREE: usize = 3;


const FOUR: usize = 4;


const ROOMY: usize = 100;


const LIVE_RESERVE: i64 = 60;


const NO_RESERVE: i64 = -1_000;


fn limits_of(max_live: usize, max_per_subject: usize, reserve_seconds: i64) -> TicketLimits {
    TicketLimits {
        max_live,
        max_per_subject,
        reserve_seconds,
        ..TicketLimits::default()
    }
}


fn failing_random(_bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn ticket_of(opened: &Value) -> Result<String, TestError> {
    Ok(opened.get("attach_ticket").and_then(Value::as_str).ok_or("no attach_ticket")?.to_owned())
}


fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}


fn tickets_audit(fx: &Fixture) -> Result<Vec<Value>, TestError> {
    let text = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    let records = text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>, _>>()?;
    Ok(records
        .into_iter()
        .filter(|record| record.get("action") == Some(&json!("shell.ticket")))
        .collect())
}


#[tokio::test]
async fn an_open_answers_a_ticket_bound_to_the_requester_and_the_session_and_it_redeems_once() -> TestResult {
    let fx = fixture()?;
    let capture = fake::Capture::default();
    let dispatch = fake::capture_dispatch(&capture);
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let (first, second) = (ready_request(&fx, 1, ALICE)?, ready_request(&fx, TWO, ALICE)?);
    let token = login(&fx.router, ALICE).await?;
    let (status, opened) = send(&fx, &token, &body_of(&first)).await?;
    assert_eq!(status, StatusCode::CREATED);
    let ticket = ticket_of(&opened)?;
    assert_eq!(ticket.len(), TICKET_LENGTH);
    assert_eq!(ticket_count(&fx.knobs.tickets), 1);
    assert!(matches!(
        ticket_redeem(&fx.knobs.tickets, &ticket, Some((TENANT, BOB)), now_unix()),
        Err(TicketError::Refused)
    ));
    assert!(matches!(
        ticket_redeem(&fx.knobs.tickets, &ticket, Some((TENANT, ALICE)), now_unix()),
        Err(TicketError::Refused)
    ));
    let (_status, again) = send(&fx, &token, &body_of(&second)).await?;
    let usable = ticket_of(&again)?;
    let bound = ticket_redeem(&fx.knobs.tickets, &usable, Some((TENANT, ALICE)), now_unix())?;
    assert_eq!(
        bound,
        Binding {
            tenant: TENANT.to_owned(),
            subject: ALICE.to_owned(),
            session_id: second.clone()
        }
    );
    assert!(ticket_redeem(&fx.knobs.tickets, &usable, Some((TENANT, ALICE)), now_unix()).is_err());
    let records = tickets_audit(&fx)?;
    assert_eq!(records.len(), TWO);
    let record = records.first().ok_or("no ticket record")?;
    assert_eq!(record.get("outcome"), Some(&json!("success")));
    assert_eq!(record.get("target"), Some(&json!(first)));
    let keys: Vec<&String> = record
        .get("parameters")
        .and_then(Value::as_object)
        .ok_or("no parameters")?
        .keys()
        .collect();
    assert_eq!(keys, ["reason", "shell_id"]);
    let log = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    let traced = fake::captured(&capture);
    for text in [&ticket, &usable] {
        assert!(!log.contains(text.as_str()) && !traced.contains(text.as_str()));
    }
    Ok(())
}


#[tokio::test]
async fn a_full_table_or_a_full_subject_refuses_before_any_order_and_burns_nothing() -> TestResult {
    let full = fixture_with_tickets(new_table(limits_of(0, TWO, LIVE_RESERVE), os_random))?;
    let id = ready_request(&full, 1, ALICE)?;
    let token = login(&full.router, ALICE).await?;
    let (status, refused) = send(&full, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::TOO_MANY_REQUESTS, Some("busy")));
    assert!(orders(&full)?.is_empty());
    assert_eq!(request_state(&full, &id)?, RequestState::Pending);
    assert!(!statements(&full)?.contains(&OPEN_FROM_REQUEST_SQL));
    let capped = fixture_with_tickets(new_table(limits_of(ROOMY, TWO, LIVE_RESERVE), os_random))?;
    let ids = (1..=THREE)
        .map(|number| ready_request(&capped, number, ALICE))
        .collect::<Result<Vec<_>, _>>()?;
    let bob = ready_request(&capped, FOUR, BOB)?;
    let (alice_token, bob_token) = (login(&capped.router, ALICE).await?, login(&capped.router, BOB).await?);
    for first_two in ids.iter().take(TWO) {
        assert_eq!(send(&capped, &alice_token, &body_of(first_two)).await?.0, StatusCode::CREATED);
    }
    let third = ids.get(TWO).ok_or("no third")?;
    let (capped_status, capped_refusal) = send(&capped, &alice_token, &body_of(third)).await?;
    assert_eq!((capped_status, code(&capped_refusal)), (StatusCode::TOO_MANY_REQUESTS, Some("busy")));
    assert_eq!(request_state(&capped, third)?, RequestState::Pending);
    assert_eq!(orders(&capped)?.len(), TWO);
    assert_eq!(send(&capped, &bob_token, &body_of(&bob)).await?.0, StatusCode::CREATED);
    Ok(())
}


#[tokio::test]
async fn a_failed_random_source_is_a_503_before_any_order() -> TestResult {
    let fx = fixture_with_tickets(new_table(TicketLimits::default(), failing_random))?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::SERVICE_UNAVAILABLE, Some("ticket_unavailable")));
    assert!(orders(&fx)?.is_empty());
    assert_eq!(request_state(&fx, &id)?, RequestState::Pending);
    assert_eq!(ticket_count(&fx.knobs.tickets), 0);
    Ok(())
}


#[tokio::test]
async fn an_issue_failure_and_a_lost_race_give_the_slot_back() -> TestResult {
    let fx = fixture()?;
    let (failing, winning) = (ready_request(&fx, 1, ALICE)?, ready_request(&fx, TWO, ALICE)?);
    let token = login(&fx.router, ALICE).await?;
    set_plan(&fx, IssuePlan::Fail(IssueFailure::Failed))?;
    assert_eq!(send(&fx, &token, &body_of(&failing)).await?.0, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ticket_count(&fx.knobs.tickets), 0);
    set_plan(&fx, IssuePlan::Counter)?;
    assert_eq!(send(&fx, &token, &body_of(&winning)).await?.0, StatusCode::CREATED);
    assert_eq!(send(&fx, &token, &body_of(&winning)).await?.0, StatusCode::CONFLICT);
    assert_eq!(ticket_count(&fx.knobs.tickets), 1);
    assert!(tickets_audit(&fx)?.len() == 1);
    Ok(())
}


#[tokio::test]
async fn a_slot_lost_before_the_fill_is_a_503_after_the_order_and_the_row_stays_open() -> TestResult {
    let fx = fixture_with_tickets(new_table(limits_of(ROOMY, TWO, NO_RESERVE), os_random))?;
    let id = ready_request(&fx, 1, ALICE)?;
    let token = login(&fx.router, ALICE).await?;
    let (status, refused) = send(&fx, &token, &body_of(&id)).await?;
    assert_eq!((status, code(&refused)), (StatusCode::SERVICE_UNAVAILABLE, Some("ticket_unavailable")));
    assert_eq!(orders(&fx)?.len(), 1);
    assert_eq!(session_of(&fx, &id)?.closed_at, None);
    assert_eq!(ticket_count(&fx.knobs.tickets), 0);
    assert!(tickets_audit(&fx)?.is_empty());
    Ok(())
}


#[test]
fn a_full_table_is_the_counted_429_and_any_other_ticket_failure_the_fixed_503() -> TestResult {
    assert_eq!(refusal_of_ticket(&TicketError::Busy), TICKET_BUSY);
    for other in [
        TicketError::Gone,
        TicketError::Refused,
        TicketError::Random(getrandom::Error::UNSUPPORTED),
    ] {
        assert_eq!(refusal_of_ticket(&other), TICKET_UNAVAILABLE);
    }
    assert_eq!((TICKET_BUSY.status, TICKET_BUSY.code), (StatusCode::TOO_MANY_REQUESTS, "busy"));
    assert_eq!(
        (TICKET_UNAVAILABLE.status, TICKET_UNAVAILABLE.code),
        (StatusCode::SERVICE_UNAVAILABLE, "ticket_unavailable")
    );
    Ok(())
}


const CLOCK_MOVE: i64 = 5;


const TICKET_LIFETIME: i64 = 30;


static CLOCK_BASE: LazyLock<i64> = LazyLock::new(now_unix);


fn clock_file() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("open-api-fill-clock-{}", std::process::id()))
}


fn moved_clock() -> time::OffsetDateTime {
    let moved: i64 = std::fs::read_to_string(clock_file()).map_or(0, |text| text.trim().parse().unwrap_or(0));
    time::OffsetDateTime::from_unix_timestamp(*CLOCK_BASE + moved).unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}


fn move_clock() {
    if let Err(error) = std::fs::write(clock_file(), CLOCK_MOVE.to_string()) {
        tracing::error!(clock_write_failed = error.to_string());
    }
}


#[tokio::test]
async fn the_ticket_lives_thirty_seconds_from_the_fill_clock_and_not_from_the_reserve() -> TestResult {
    let mut with = fixture::knobs();
    with.clock = moved_clock;
    with.on_issue = move_clock;
    let fx = fixture::build_with(TENANT, with, remote_shell::open_api::append_open)?;
    let (first, second) = (ready_request(&fx, 1, ALICE)?, ready_request(&fx, TWO, ALICE)?);
    let token = login(&fx.router, ALICE).await?;
    std::fs::remove_file(clock_file()).or_else(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(error)
        }
    })?;
    let filled_at = *CLOCK_BASE + CLOCK_MOVE;
    let early = ticket_of(&send(&fx, &token, &body_of(&first)).await?.1)?;
    std::fs::remove_file(clock_file())?;
    let late = ticket_of(&send(&fx, &token, &body_of(&second)).await?.1)?;
    std::fs::remove_file(clock_file())?;
    assert!(ticket_redeem(&fx.knobs.tickets, &early, Some((TENANT, ALICE)), filled_at + TICKET_LIFETIME - 1).is_ok());
    assert!(matches!(
        ticket_redeem(&fx.knobs.tickets, &late, Some((TENANT, ALICE)), filled_at + TICKET_LIFETIME),
        Err(TicketError::Refused)
    ));
    Ok(())
}


#[tokio::test]
async fn a_successful_open_consumes_the_step_up_proof_and_a_refused_one_keeps_it() -> TestResult {
    let fx = fixture()?;
    let kept = seed_request(&fx, 1, ALICE)?;
    seed_proof(&fx, ALICE, &kept, PROOF_AGE)?;
    *fx.knobs.criticality.lock().map_err(|_poisoned| "criticality")? = Some(cmdb::model::Criticality::Critical);
    let token = login(&fx.router, ALICE).await?;
    assert_eq!(send(&fx, &token, &body_of(&kept)).await?.0, StatusCode::FORBIDDEN);
    assert_eq!(lock_tables(&fx.state).proofs.len(), 1);
    let opened = ready_request(&fx, TWO, ALICE)?;
    *fx.knobs.criticality.lock().map_err(|_poisoned| "criticality")? = Some(cmdb::model::Criticality::Low);
    assert_eq!(lock_tables(&fx.state).proofs.len(), TWO);
    let (status, answer) = send(&fx, &token, &body_of(&opened)).await?;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let key = (TENANT.to_owned(), ALICE.to_owned(), opened);
    assert!(!lock_tables(&fx.state).proofs.contains_key(&key));
    assert_eq!(lock_tables(&fx.state).proofs.len(), 1);
    Ok(())
}
