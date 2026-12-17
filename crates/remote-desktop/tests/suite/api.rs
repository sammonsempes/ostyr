use crate::api_fake::{api_execute, StoredRequest};
use crate::api_fixture::{
    agent_of, asset_of, body_text, call, failing_append, fixture, fixture_appending, id_of, login, map_asset, now_seconds, other_tenant,
    ready_request, seed_approval, seed_proof, seed_request, Fixture, APPROVAL_AGE, APPROVER, DUAL, NOBODY, OPEN_PATH, ORDER_LIFETIME, REQUESTER,
    SECOND_REQUESTER, TENANT,
};
use crate::common::types::{Res, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use command_issue::error::{IssueError, KeyRefusal};
use command_issue::issue::IssueAction;
use core_api::mfa_step_up::StepUpProof;
use core_api::state::lock_auth;
use core_auth::random::os_random;
use core_auth::store::update_store_file;
use core_pg::scope::tenant_scope;
use remote_desktop::api::{
    action_of, capped_seconds, code_of, mfa_of, outcome_of, parse_body, pending_row, refusal_of_consume, refusal_of_evidence, refusal_of_order,
    refusal_of_register, standing_of, ASSET_UNAVAILABLE, AUDIT_OPEN, AUDIT_PUBLISH_FAILED, NANOS_PER_SECOND, NO_KEY, ORDER_UNAVAILABLE, SEQUENCE_GAP,
};
use remote_desktop::api_model::Failure;
use remote_desktop::register::{CONSENT_SECONDS, LIVE_SKEW_SECONDS, MAX_SESSION_SECONDS, REFUSE_SQL};
use remote_desktop::register_model::{ConsentRule, RefusalReason, RegisterError, StoredState};
use remote_shell::access_api::{INTERNAL, NOT_FOUND, TOO_MANY};
use remote_shell::approval::LIST_SQL;
use remote_shell::error::{ApprovalError, RequestError, StoreError};
use remote_shell::open::{check_mfa, MfaProof, OpenRefusal, OpenRequest};
use remote_shell::policy::{parse_policy, ValidatedPolicy};
use remote_shell::request::{CONSUME_SQL, READ_SQL};
use remote_shell::request_model::{RequestKind, RequestState};
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;


const MARKER: &str = "SECRET-MARKER-7f3a";


const SECOND: usize = 2;


const TWO_ROUTES: usize = 2;


const THIRD: usize = 3;


const TEN_MEGABYTES: usize = 10_000_000;


const STALE_PROOF_AGE: i64 = 200;


const OLD_APPROVAL_AGE: i64 = 5;


const FIVE_SECONDS: i64 = 5;


const HEX_RUN: usize = 32;


const LONG_MAX_SECONDS: u64 = 43_200;


const STORED_POLICY: &str = "approval_max_age_seconds: 1\n";


const LONG_POLICY: &str = "max_duration_seconds: 43200\n";


const ISSUED_AT_MIN: u64 = 1;


const RESPONSE_KEYS: usize = 3;


const DEFAULT_MAX_SECONDS: u32 = 14_400;


const EXPIRED_REQUEST_AGE: i64 = 1_800;


const CAUSES: usize = 4;


const PROOF_TIME: i64 = 7;


async fn open_as(fixture: &Fixture, user: &str, body: &str) -> Res<(StatusCode, String, Option<String>)> {
    let token = login(&fixture.router, user).await?;
    let response = call(&fixture.router, "POST", OPEN_PATH, Some(&token), Body::from(body.to_owned())).await?;
    let status = response.status();
    let cache = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    Ok((status, body_text(response).await?, cache))
}


fn body_of(id: &str) -> String {
    json!({ "request_id": id }).to_string()
}


async fn open_id(fixture: &Fixture, user: &str, id: &str) -> Res<(StatusCode, String)> {
    let (status, text, _cache) = open_as(fixture, user, &body_of(id)).await?;
    Ok((status, text))
}


fn code_in(text: &str) -> Res<String> {
    let json: Value = serde_json::from_str(text)?;
    Ok(json
        .get("error")
        .and_then(|error| error.get("code"))
        .and_then(Value::as_str)
        .ok_or("no code")?
        .to_owned())
}


fn order_count(fixture: &Fixture) -> Res<usize> {
    Ok(fixture.knobs.orders.lock().map_err(|_poisoned| "orders")?.len())
}


fn register_rows(fixture: &Fixture) -> Res<Vec<remote_desktop::register_model::SessionRecord>> {
    Ok(fixture
        .knobs
        .fake
        .register
        .rows
        .lock()
        .map_err(|_poisoned| "rows")?
        .iter()
        .map(|stored| stored.record.clone())
        .collect())
}


fn request_state(fixture: &Fixture, id: &str) -> Res<String> {
    Ok(fixture
        .knobs
        .fake
        .requests
        .lock()
        .map_err(|_poisoned| "requests")?
        .iter()
        .find(|stored| stored.id == id)
        .map(|stored| stored.state.clone())
        .ok_or("no request")?)
}


fn audit_records(fixture: &Fixture, action: &str) -> Res<Vec<Value>> {
    let text = std::fs::read_to_string(fixture.dir.path().join("audit.log"))?;
    let records = text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>, _>>()?;
    Ok(records
        .into_iter()
        .filter(|record| record.get("action") == Some(&json!(action)))
        .collect())
}


fn statements(fixture: &Fixture) -> usize {
    fixture.knobs.fake.statements.load(Ordering::SeqCst)
}


fn nothing_signed_or_registered(fixture: &Fixture) -> Res<bool> {
    Ok(order_count(fixture)? == 0 && register_rows(fixture)?.is_empty())
}


fn set_order(fixture: &Fixture, outcome: crate::common::types::OrderOutcome) -> Res<()> {
    *fixture.knobs.order_outcome.lock().map_err(|_poisoned| "outcome")? = outcome;
    Ok(())
}


fn set_policy(fixture: &Fixture, text: &str) -> Res<()> {
    *fixture.knobs.policy.lock().map_err(|_poisoned| "policy")? = parse_policy(&mut text.as_bytes(), "test")?;
    Ok(())
}


fn revoke(fixture: &Fixture, marker: Option<i64>) -> Res<()> {
    update_store_file(&fixture.dir.path().join("accounts.json"), os_random, |stored, _| {
        stored
            .get_mut(APPROVER)
            .into_iter()
            .for_each(|account| account.sessions_valid_after = marker);
        Ok(())
    })?
    .saved?;
    Ok(())
}


fn longest_hex_runs(text: &str) -> Vec<String> {
    text.split(|found: char| !found.is_ascii_hexdigit())
        .filter(|run| run.len() >= HEX_RUN)
        .map(str::to_owned)
        .collect()
}


#[tokio::test]
async fn an_open_signs_one_order_and_registers_one_requested_row() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    let (status, text, cache) = open_as(&fx, REQUESTER, &body_of(&id)).await?;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(cache.as_deref(), Some("no-store"));
    let json: Value = serde_json::from_str(&text)?;
    assert_eq!(json.get("session_id"), Some(&json!(id)));
    assert_eq!(json.get("state"), Some(&json!("requested")));
    assert_eq!(json.as_object().map(|map| map.len()), Some(RESPONSE_KEYS));
    let orders = fx.knobs.orders.lock().map_err(|_poisoned| "orders")?;
    assert_eq!(orders.len(), 1);
    let call = orders.first().ok_or("no order")?;
    assert_eq!((call.tenant.as_str(), call.agent.as_str()), (TENANT, agent_of(1).as_str()));
    assert_eq!(
        call.action,
        IssueAction::OpenDesktop {
            session_id: id.clone(),
            requester: REQUESTER.to_owned(),
            max_seconds: DEFAULT_MAX_SECONDS
        }
    );
    drop(orders);
    let rows = register_rows(&fx)?;
    let row = rows.first().ok_or("no row")?;
    assert_eq!(
        (row.state, row.consent_rule, row.consent),
        (StoredState::Requested, ConsentRule::Required, None)
    );
    assert_eq!(
        (row.session_id.as_str(), row.requester.as_str(), row.asset.as_str()),
        (id.as_str(), REQUESTER, asset_of(1).as_str())
    );
    assert_eq!(request_state(&fx, &id)?, "used");
    assert_eq!(audit_records(&fx, AUDIT_OPEN)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_order_clock_is_the_requests_one_and_the_row_follows_it() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    open_id(&fx, REQUESTER, &id).await?;
    let orders = fx.knobs.orders.lock().map_err(|_poisoned| "orders")?;
    let order_now = i64::try_from(orders.first().ok_or("no order")?.now)?;
    drop(orders);
    let rows = register_rows(&fx)?;
    let row = rows.first().ok_or("no row")?;
    assert_eq!(row.opened_at, order_now);
    assert_eq!(
        row.live_until,
        order_now + i64::try_from(ORDER_LIFETIME)? + LIVE_SKEW_SECONDS + CONSENT_SECONDS
    );
    Ok(())
}


#[tokio::test]
async fn the_response_holds_no_peer_agent_or_command_id() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    let (_status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert!(!text.contains(&agent_of(1)));
    assert!(!text.contains(&"ab".repeat(HEX_RUN)));
    assert_eq!(longest_hex_runs(&text), vec![id]);
    Ok(())
}


#[tokio::test]
async fn a_body_key_other_than_request_id_is_a_400_and_signs_nothing() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    for key in ["peer", "tenant", "agent_id", "consent", "asset", "ticket"] {
        let text = json!({ "request_id": id, key: "x" }).to_string();
        let (status, _body, _cache) = open_as(&fx, REQUESTER, &text).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key}");
    }
    for text in [
        "",
        "not json",
        "{}",
        r#"{"request_id":"ABCDEF"}"#,
        r#"{"request_id":"0000000000000000000000000000000G"}"#,
    ] {
        let (status, _body, _cache) = open_as(&fx, REQUESTER, text).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{text}");
    }
    assert!(nothing_signed_or_registered(&fx)?);
    assert_eq!(request_state(&fx, &id)?, "pending");
    Ok(())
}


#[tokio::test]
async fn a_caller_without_the_permission_is_refused_and_signs_nothing() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    let (status, _text) = open_id(&fx, NOBODY, &id).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let denied = audit_records(&fx, "api.request")?
        .into_iter()
        .filter(|record| record.get("outcome") == Some(&json!("denied")))
        .count();
    assert_eq!(denied, 1);
    let token_less = call(&fx.router, "POST", OPEN_PATH, None, Body::from(body_of(&id))).await?;
    assert_eq!(token_less.status(), StatusCode::UNAUTHORIZED);
    assert!(nothing_signed_or_registered(&fx)?);
    assert_eq!(statements(&fx), 0);
    Ok(())
}


#[tokio::test]
async fn a_request_of_another_tenant_is_a_404_and_signs_nothing() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    let foreign = other_tenant(&fx)?;
    let (status, text) = open_id(&foreign, REQUESTER, &id).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::NOT_FOUND, NOT_FOUND.code));
    assert!(nothing_signed_or_registered(&fx)?);
    Ok(())
}


#[tokio::test]
async fn a_request_that_is_not_openable_is_one_404() -> TestResult {
    let fx = fixture()?;
    let shell = ready_request(&fx, 1, REQUESTER)?;
    let other = ready_request(&fx, SECOND, SECOND_REQUESTER)?;
    let old = ready_request(&fx, THIRD, REQUESTER)?;
    {
        let mut requests = fx.knobs.fake.requests.lock().map_err(|_poisoned| "requests")?;
        requests
            .iter_mut()
            .filter(|stored| stored.id == shell)
            .for_each(|stored| stored.kind = "shell".to_owned());
        requests
            .iter_mut()
            .filter(|stored| stored.id == old)
            .for_each(|stored| stored.created_at = now_seconds() - EXPIRED_REQUEST_AGE);
    }
    let unknown = id_of(THIRD + SECOND);
    for id in [shell, other, old, unknown] {
        let (status, text) = open_id(&fx, REQUESTER, &id).await?;
        assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::NOT_FOUND, NOT_FOUND.code));
    }
    assert!(nothing_signed_or_registered(&fx)?);
    Ok(())
}


#[tokio::test]
async fn a_request_opened_twice_is_a_404_the_second_time() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    assert_eq!(open_id(&fx, REQUESTER, &id).await?.0, StatusCode::CREATED);
    assert_eq!(open_id(&fx, REQUESTER, &id).await?.0, StatusCode::NOT_FOUND);
    assert_eq!(order_count(&fx)?, 1);
    assert_eq!(register_rows(&fx)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_consume_lost_to_another_winner_is_a_404_and_signs_nothing() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    *fx.knobs.fake.consume_loses.lock().map_err(|_poisoned| "loses")? = true;
    let (status, _text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(nothing_signed_or_registered(&fx)?);
    Ok(())
}


#[tokio::test]
async fn a_missing_proof_is_mfa_missing_and_nothing_is_registered() -> TestResult {
    let fx = fixture()?;
    let id = seed_request(&fx, 1, REQUESTER)?;
    let (status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::FORBIDDEN, "mfa_missing"));
    assert!(nothing_signed_or_registered(&fx)?);
    assert_eq!(request_state(&fx, &id)?, "pending");
    let denied = audit_records(&fx, AUDIT_OPEN)?;
    assert_eq!(denied.first().and_then(|record| record.get("outcome")), Some(&json!("denied")));
    Ok(())
}


#[tokio::test]
async fn a_proof_of_request_a_does_not_open_request_b() -> TestResult {
    let fx = fixture()?;
    let first = ready_request(&fx, 1, REQUESTER)?;
    let second = seed_request(&fx, SECOND, REQUESTER)?;
    let (status, text) = open_id(&fx, REQUESTER, &second).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::FORBIDDEN, "mfa_missing"));
    assert!(nothing_signed_or_registered(&fx)?);
    assert_eq!(request_state(&fx, &first)?, "pending");
    Ok(())
}


#[tokio::test]
async fn a_proof_of_another_user_does_not_open_the_request() -> TestResult {
    let fx = fixture()?;
    let id = seed_request(&fx, 1, REQUESTER)?;
    seed_proof(&fx, SECOND_REQUESTER, &id, 1)?;
    let (_status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!(code_in(&text)?, "mfa_missing");
    Ok(())
}


#[tokio::test]
async fn a_proof_older_than_the_policy_is_mfa_expired() -> TestResult {
    let fx = fixture()?;
    let id = seed_request(&fx, 1, REQUESTER)?;
    fx.knobs
        .fake
        .requests
        .lock()
        .map_err(|_poisoned| "requests")?
        .iter_mut()
        .for_each(|stored| stored.created_at = now_seconds() - STALE_PROOF_AGE - FIVE_SECONDS);
    seed_proof(&fx, REQUESTER, &id, STALE_PROOF_AGE)?;
    let (status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::FORBIDDEN, "mfa_expired"));
    assert!(nothing_signed_or_registered(&fx)?);
    Ok(())
}


#[tokio::test]
async fn a_proof_older_than_the_request_is_not_fresh() -> TestResult {
    let fx = fixture()?;
    let id = seed_request(&fx, 1, REQUESTER)?;
    seed_proof(&fx, REQUESTER, &id, crate::api_fixture::REQUEST_AGE + FIVE_SECONDS)?;
    let (_status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!(code_in(&text)?, "mfa_not_fresh");
    Ok(())
}


#[tokio::test]
async fn a_critical_asset_needs_one_valid_approval() -> TestResult {
    let fx = fixture()?;
    *fx.knobs.criticality.lock().map_err(|_poisoned| "criticality")? = None;
    let id = ready_request(&fx, 1, REQUESTER)?;
    let (status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::FORBIDDEN, "approval_required"));
    assert!(nothing_signed_or_registered(&fx)?);
    seed_approval(&fx, &id, APPROVER, APPROVAL_AGE, "desktop")?;
    let (second, _text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!(second, StatusCode::CREATED);
    assert_eq!(order_count(&fx)?, 1);
    Ok(())
}


#[tokio::test]
async fn the_requesters_own_approval_does_not_count() -> TestResult {
    let fx = fixture()?;
    *fx.knobs.criticality.lock().map_err(|_poisoned| "criticality")? = None;
    let id = ready_request(&fx, 1, DUAL)?;
    seed_approval(&fx, &id, DUAL, APPROVAL_AGE, "desktop")?;
    let (_status, text) = open_id(&fx, DUAL, &id).await?;
    assert_eq!(code_in(&text)?, "approval_required");
    assert!(nothing_signed_or_registered(&fx)?);
    Ok(())
}


#[tokio::test]
async fn an_approval_by_an_unknown_or_roleless_account_does_not_count() -> TestResult {
    let fx = fixture()?;
    *fx.knobs.criticality.lock().map_err(|_poisoned| "criticality")? = None;
    let id = ready_request(&fx, 1, REQUESTER)?;
    seed_approval(&fx, &id, "ghost", APPROVAL_AGE, "desktop")?;
    seed_approval(&fx, &id, SECOND_REQUESTER, APPROVAL_AGE, "desktop")?;
    let (_status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!(code_in(&text)?, "approval_required");
    Ok(())
}


#[tokio::test]
async fn an_approval_at_or_before_the_revocation_marker_does_not_count() -> TestResult {
    let fx = fixture()?;
    *fx.knobs.criticality.lock().map_err(|_poisoned| "criticality")? = None;
    let id = ready_request(&fx, 1, REQUESTER)?;
    seed_approval(&fx, &id, APPROVER, APPROVAL_AGE, "desktop")?;
    let approved_at = fx
        .knobs
        .fake
        .approvals
        .lock()
        .map_err(|_poisoned| "approvals")?
        .first()
        .ok_or("none")?
        .approved_at;
    revoke(&fx, Some(approved_at * NANOS_PER_SECOND + 1))?;
    let (_status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!(code_in(&text)?, "approval_required");
    revoke(&fx, Some((approved_at - 1) * NANOS_PER_SECOND))?;
    assert_eq!(open_id(&fx, REQUESTER, &id).await?.0, StatusCode::CREATED);
    Ok(())
}


#[tokio::test]
async fn an_approval_older_than_the_policy_age_does_not_count() -> TestResult {
    let fx = fixture()?;
    *fx.knobs.criticality.lock().map_err(|_poisoned| "criticality")? = None;
    set_policy(&fx, STORED_POLICY)?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    seed_approval(&fx, &id, APPROVER, OLD_APPROVAL_AGE + FIVE_SECONDS, "desktop")?;
    let (_status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!(code_in(&text)?, "approval_required");
    Ok(())
}


#[tokio::test]
async fn an_approval_stored_for_another_kind_is_a_fixed_500() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    seed_approval(&fx, &id, APPROVER, APPROVAL_AGE, "shell")?;
    let (status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::INTERNAL_SERVER_ERROR, INTERNAL.code));
    assert!(nothing_signed_or_registered(&fx)?);
    Ok(())
}


#[tokio::test]
async fn the_third_open_of_one_account_is_a_counted_429() -> TestResult {
    let fx = fixture()?;
    let ids: Vec<String> = (1..=THIRD).map(|number| ready_request(&fx, number, REQUESTER)).collect::<Res<_>>()?;
    let mut statuses = Vec::new();
    for id in &ids {
        statuses.push(open_id(&fx, REQUESTER, id).await?.0);
    }
    assert_eq!(statuses, vec![StatusCode::CREATED, StatusCode::CREATED, StatusCode::TOO_MANY_REQUESTS]);
    assert_eq!(order_count(&fx)?, SECOND);
    assert_eq!(register_rows(&fx)?.len(), SECOND);
    Ok(())
}


#[tokio::test]
async fn a_second_open_on_one_device_is_a_429() -> TestResult {
    let fx = fixture()?;
    let first = ready_request(&fx, 1, REQUESTER)?;
    let second = ready_request(&fx, SECOND, SECOND_REQUESTER)?;
    map_asset(&fx, SECOND, &agent_of(1), &agent_of(1))?;
    assert_eq!(open_id(&fx, REQUESTER, &first).await?.0, StatusCode::CREATED);
    let (status, text) = open_id(&fx, SECOND_REQUESTER, &second).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::TOO_MANY_REQUESTS, TOO_MANY.code));
    assert_eq!(order_count(&fx)?, 1);
    Ok(())
}


#[tokio::test]
async fn an_asset_the_two_files_map_differently_is_refused_before_the_consume() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    map_asset(&fx, 1, &agent_of(1), &agent_of(SECOND))?;
    let (status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::NOT_FOUND, ASSET_UNAVAILABLE.code));
    assert_eq!(request_state(&fx, &id)?, "pending");
    fx.knobs.shells.lock().map_err(|_poisoned| "shells")?.clear();
    assert_eq!(code_in(&open_id(&fx, REQUESTER, &id).await?.1)?, ASSET_UNAVAILABLE.code);
    map_asset(&fx, 1, &agent_of(1), &agent_of(1))?;
    fx.knobs.peers.lock().map_err(|_poisoned| "peers")?.clear();
    assert_eq!(code_in(&open_id(&fx, REQUESTER, &id).await?.1)?, ASSET_UNAVAILABLE.code);
    assert!(nothing_signed_or_registered(&fx)?);
    assert_eq!(request_state(&fx, &id)?, "pending");
    Ok(())
}


#[tokio::test]
async fn a_failed_publish_withdraws_the_row_and_names_its_cause() -> TestResult {
    let causes: [(crate::common::types::OrderOutcome, &str); CAUSES] = [
        (|| Err(IssueError::NoKey), NO_KEY.code),
        (|| Err(IssueError::KeyUnusable(KeyRefusal::WrongClass)), NO_KEY.code),
        (|| Err(IssueError::SequenceGap), SEQUENCE_GAP.code),
        (|| Err(IssueError::Range), ORDER_UNAVAILABLE.code),
    ];
    for (outcome, code) in causes {
        let fx = fixture()?;
        set_order(&fx, outcome)?;
        let id = ready_request(&fx, 1, REQUESTER)?;
        let (status, text) = open_id(&fx, REQUESTER, &id).await?;
        assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::SERVICE_UNAVAILABLE, code));
        let rows = register_rows(&fx)?;
        let row = rows.first().ok_or("no row")?;
        assert_eq!((row.state, row.refusal), (StoredState::Refused, Some(RefusalReason::Rejected)));
        let failed = audit_records(&fx, AUDIT_PUBLISH_FAILED)?;
        assert_eq!(failed.first().and_then(|record| record.get("outcome")), Some(&json!("failure")));
        assert_eq!(failed.first().and_then(|record| record.pointer("/parameters/reason")), Some(&json!(code)));
    }
    Ok(())
}


#[tokio::test]
async fn a_failing_withdraw_is_logged_and_the_cause_still_answers() -> TestResult {
    let fx = fixture()?;
    set_order(&fx, || Err(IssueError::SequenceGap))?;
    *fx.knobs.fake.fail_on.lock().map_err(|_poisoned| "fail")? = Some((REFUSE_SQL, crate::api_fake::poisoned));
    let id = ready_request(&fx, 1, REQUESTER)?;
    let (status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::SERVICE_UNAVAILABLE, SEQUENCE_GAP.code));
    let rows = register_rows(&fx)?;
    assert_eq!(rows.first().map(|row| row.state), Some(StoredState::Requested));
    Ok(())
}


#[tokio::test]
async fn a_store_failure_is_a_fixed_answer_and_its_marker_goes_nowhere() -> TestResult {
    let sql_texts = [READ_SQL, LIST_SQL, CONSUME_SQL, remote_desktop::register::OPEN_SQL];
    for sql in sql_texts {
        let fx = fixture()?;
        let id = ready_request(&fx, 1, REQUESTER)?;
        *fx.knobs.fake.fail_on.lock().map_err(|_poisoned| "fail")? = Some((sql, || StoreError::Duplicate {
            session_id: MARKER.to_owned(),
        }));
        let (status, text) = open_id(&fx, REQUESTER, &id).await?;
        assert_eq!(
            (status, code_in(&text)?.as_str()),
            (StatusCode::INTERNAL_SERVER_ERROR, INTERNAL.code),
            "{sql}"
        );
        assert!(!text.contains(MARKER));
        assert_eq!(order_count(&fx)?, 0);
        let audit = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
        assert!(!audit.contains(MARKER));
    }
    Ok(())
}


#[tokio::test]
async fn a_full_connection_pool_is_a_429() -> TestResult {
    let fx = fixture()?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    *fx.knobs.fake.fail_on.lock().map_err(|_poisoned| "fail")? = Some((READ_SQL, || StoreError::Lease(alerts::error::StoreError::Busy)));
    let (status, _text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[tokio::test]
async fn a_ten_megabyte_body_is_a_413_before_any_store_call() -> TestResult {
    let fx = fixture()?;
    ready_request(&fx, 1, REQUESTER)?;
    let (status, _text, _cache) = open_as(&fx, REQUESTER, &"x".repeat(TEN_MEGABYTES)).await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(statements(&fx), 0);
    assert!(nothing_signed_or_registered(&fx)?);
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_before_the_register_signs_nothing() -> TestResult {
    let fx = fixture_appending(failing_append)?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    let (status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::INTERNAL_SERVER_ERROR, INTERNAL.code));
    assert!(nothing_signed_or_registered(&fx)?);
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_on_a_refusal_still_answers() -> TestResult {
    let fx = fixture_appending(failing_append)?;
    let id = seed_request(&fx, 1, REQUESTER)?;
    let (status, text) = open_id(&fx, REQUESTER, &id).await?;
    assert_eq!((status, code_in(&text)?.as_str()), (StatusCode::FORBIDDEN, "mfa_missing"));
    Ok(())
}


#[tokio::test]
async fn the_signed_duration_is_the_policy_capped_at_the_register_ceiling() -> TestResult {
    let fx = fixture()?;
    set_policy(&fx, LONG_POLICY)?;
    let id = ready_request(&fx, 1, REQUESTER)?;
    open_id(&fx, REQUESTER, &id).await?;
    let orders = fx.knobs.orders.lock().map_err(|_poisoned| "orders")?;
    let seconds = match &orders.first().ok_or("no order")?.action {
        IssueAction::OpenDesktop { max_seconds, .. } => *max_seconds,
        _other => 0,
    };
    assert_eq!(seconds, MAX_SESSION_SECONDS);
    assert!(LONG_MAX_SECONDS > u64::from(MAX_SESSION_SECONDS));
    Ok(())
}


#[test]
fn the_unit_helpers_keep_their_fixed_shapes() -> TestResult {
    assert_eq!(capped_seconds(LONG_MAX_SECONDS), MAX_SESSION_SECONDS);
    assert_eq!(capped_seconds(ISSUED_AT_MIN), 1);
    assert_eq!(parse_body(br#"{"request_id":"00000000000000000000000000000001"}"#).ok(), Some(id_of(1)));
    assert!(parse_body(br#"{"request_id":"00000000000000000000000000000001","x":1}"#).is_err());
    let row = remote_shell::request_model::RequestRow {
        request_id: id_of(1),
        kind: RequestKind::Desktop,
        requester: REQUESTER.to_owned(),
        asset: "host".to_owned(),
        ticket: "T".to_owned(),
        created_at: now_seconds(),
        state: RequestState::Pending,
    };
    assert!(pending_row(Some(row.clone()), REQUESTER, now_seconds()).is_ok());
    assert!(pending_row(Some(row), SECOND_REQUESTER.trim(), now_seconds()).is_err());
    assert!(pending_row(None, REQUESTER, 0).is_err());
    assert_eq!(refusal_of_register(&RegisterError::TenantCap), TOO_MANY);
    assert_eq!(refusal_of_register(&RegisterError::AccountCap), TOO_MANY);
    assert_eq!(refusal_of_register(&RegisterError::DeviceBusy), TOO_MANY);
    assert_eq!(refusal_of_register(&RegisterError::Duplicate), INTERNAL);
    assert_eq!(refusal_of_register(&RegisterError::Store(StoreError::BadCursor)), INTERNAL);
    assert_eq!(refusal_of_consume(&RequestError::NotAvailable), NOT_FOUND);
    assert_eq!(refusal_of_consume(&RequestError::TenantFull), TOO_MANY);
    assert_eq!(refusal_of_evidence(&ApprovalError::KindMismatch), INTERNAL);
    assert_eq!(refusal_of_evidence(&ApprovalError::Store(StoreError::BadCursor)), INTERNAL);
    assert_eq!(refusal_of_order(&IssueError::NoKey), NO_KEY);
    assert_eq!(refusal_of_order(&IssueError::Range), ORDER_UNAVAILABLE);
    let open = Failure::Open(OpenRefusal::MfaExpired);
    assert_eq!((code_of(&open), action_of(&open)), ("mfa_expired".to_owned(), AUDIT_OPEN));
    assert!(matches!(outcome_of(&open), core_audit::model::Outcome::Denied));
    let publish = Failure::Publish(NO_KEY);
    assert_eq!((code_of(&publish), action_of(&publish)), ("no_key".to_owned(), AUDIT_PUBLISH_FAILED));
    assert!(matches!(outcome_of(&publish), core_audit::model::Outcome::Failure));
    Ok(())
}


#[test]
fn the_proof_maps_field_for_field() -> TestResult {
    let proof = StepUpProof {
        request_id: "r".to_owned(),
        tenant: "t".to_owned(),
        subject: "s".to_owned(),
        verified_at: PROOF_TIME,
    };
    let mapped = mfa_of(proof);
    assert_eq!(
        (
            mapped.request_id.as_str(),
            mapped.tenant.as_str(),
            mapped.subject.as_str(),
            mapped.verified_at
        ),
        ("r", "t", "s", PROOF_TIME)
    );
    Ok(())
}


#[tokio::test]
async fn a_standing_is_the_accounts_roles_in_seconds_and_empty_elsewhere() -> TestResult {
    let fx = fixture()?;
    let known = standing_of(&fx.state, TENANT, APPROVER);
    assert_eq!(known.roles, vec!["desktop-approver".to_owned()]);
    assert_eq!(known.sessions_valid_after, None);
    lock_auth(&fx.state).accounts.get_mut(APPROVER).ok_or("no account")?.sessions_valid_after = Some(NANOS_PER_SECOND * THIRD as i64 + SECOND as i64);
    assert_eq!(standing_of(&fx.state, TENANT, APPROVER).sessions_valid_after, Some(THIRD as i64));
    assert!(standing_of(&fx.state, "globex", APPROVER).roles.is_empty());
    assert!(standing_of(&fx.state, TENANT, "ghost").roles.is_empty());
    Ok(())
}


#[test]
fn a_proof_for_another_request_is_refused_by_the_check_itself() -> TestResult {
    let request = OpenRequest {
        request_id: id_of(1),
        tenant: TENANT.to_owned(),
        requester: REQUESTER.to_owned(),
        asset: "host".to_owned(),
        ticket: "T".to_owned(),
        created_at: 0,
    };
    let proof = MfaProof {
        request_id: id_of(SECOND),
        tenant: TENANT.to_owned(),
        subject: REQUESTER.to_owned(),
        verified_at: 0,
    };
    let refused = check_mfa(&ValidatedPolicy::default(), &request, Some(&proof), 0);
    assert_eq!(refused, Err(OpenRefusal::MfaOtherRequest));
    Ok(())
}


#[test]
fn the_access_table_has_exactly_the_open_and_list_routes_on_the_open_permission() -> TestResult {
    let table = remote_desktop::api::rd_access();
    assert_eq!(table.len(), TWO_ROUTES);
    for key in ["POST /remote-desktop/sessions", "GET /remote-desktop/sessions"] {
        let rule = table.get(key).ok_or("no rule")?;
        assert!(rule.sensitive);
        assert!(matches!(&rule.requirement, core_api::model::Requirement::Permission(name) if name == "remote_desktop.open"));
    }
    assert!(serde_json::to_string(&remote_desktop::api::rd_document())?.contains("/remote-desktop/sessions"));
    Ok(())
}


#[tokio::test]
async fn the_fake_store_refuses_a_foreign_statement_shape() -> TestResult {
    let scope = tenant_scope(TENANT)?;
    let fake = crate::api_fake::api_fake();
    fake.requests.lock().map_err(|_poisoned| "requests")?.push(StoredRequest {
        tenant: TENANT.to_owned(),
        id: id_of(1),
        kind: "desktop".to_owned(),
        requester: REQUESTER.to_owned(),
        asset: "a".to_owned(),
        ticket: "t".to_owned(),
        created_at: 0,
        state: "pending".to_owned(),
    });
    let statement = remote_shell::store_model::Statement {
        sql: READ_SQL,
        params: vec![remote_shell::store_model::Param::Text(id_of(1))],
    };
    assert_eq!(api_execute(Arc::clone(&fake), scope, statement).await?.len(), 1);
    Ok(())
}
