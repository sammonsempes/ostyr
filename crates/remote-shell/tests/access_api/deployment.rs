use crate::command::login_totp;
use crate::fake::{approval_count, calls, id_of, memory_backend, stored_count, Fake, ID_CHARS, REQUESTER_CAP};
use crate::fixture::{
    fixture, fixture_with, other_tenant, Fixture, ANALYST, APPROVER, COMMAND_APPROVER, DEPLOYMENT_READER, DEPLOYMENT_RUNNER, NOBODY, REQUESTER,
    SECOND_DEPLOYMENT_RUNNER,
};
use crate::http::{body_json, call, login};
use crate::types::{Failure, TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use core_api::model::{ApiIdentity, Requirement};
use core_auth::rbac::{builtin_catalog, ROLE_ADMINISTRATOR, ROLE_ANALYST, ROLE_AUDITOR, ROLE_READER, ROLE_RESPONDER};
use remote_shell::access_api::{
    access_requests_access, access_requests_document, approve_flow, deployment_created_view, deployment_flow, parse_deployment, pending_flow,
    BODY_LIMIT, COMMAND_APPROVE_PATH, DEPLOYMENT_PATH, DESKTOP_APPROVE_PATH, SHELL_APPROVE_PATH, SHELL_PATH,
};
use remote_shell::access_api_model::{AccessBackend, Caller};
use remote_shell::error::{RequestError, StoreError};
use remote_shell::open::{permissions_of, AccessKind, PERMISSION_DEPLOYMENT_APPROVE, PERMISSION_DEPLOYMENT_READ, PERMISSION_DEPLOYMENT_RUN};
use remote_shell::request_model::{RequestKind, RequestState};
use remote_shell::step_up_api::{DEPLOYMENT_STEP_UP_BEGIN_PATH, DEPLOYMENT_STEP_UP_COMPLETE_PATH};
use serde_json::{json, Value};
use std::future::ready;
use std::sync::Arc;


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const NAME: &str = "firefox-esr";


const MARKER: &str = "SECRET-MARKER-7f3a";


const YEAR_10000: i64 = 253_402_300_800;


const PARAMETER_COUNT: usize = 3;


const VIEW_KEYS: usize = 2;


const DEPLOYMENT_ROUTES: usize = 3;


fn body_of(name: &str, digest: &str) -> String {
    json!({"deployment": name, "digest": digest}).to_string()
}


fn good() -> String {
    body_of(NAME, DIGEST)
}


async fn send(fx: &Fixture, method: &str, path: &str, token: Option<&str>, body: &str) -> Result<(StatusCode, Value), TestError> {
    let response = call(&fx.router, method, path, token, Body::from(body.to_owned())).await?;
    let status = response.status();
    assert_eq!(
        response.headers().get("cache-control").and_then(|value| value.to_str().ok()),
        Some("no-store"),
        "{method} {path}"
    );
    Ok((status, body_json(response).await?))
}


fn code_of(json: &Value) -> Option<&str> {
    json.pointer("/error/code").and_then(Value::as_str)
}


fn id_in(json: &Value) -> Result<String, TestError> {
    Ok(json.get("request_id").and_then(Value::as_str).ok_or("no id")?.to_owned())
}


fn creations(fx: &Fixture) -> usize {
    calls(&fx.fake.create_deployment_calls)
}


fn access_records(fx: &Fixture) -> Result<Vec<Value>, TestError> {
    let text = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    let records = text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>, _>>()?;
    Ok(records
        .into_iter()
        .filter(|record| record.get("action") == Some(&json!("remote_shell.access")))
        .collect())
}


fn caller_in(fx: &Fixture, tenant: &str, user: &str) -> Caller {
    Caller {
        app: Arc::clone(&fx.state),
        identity: Arc::new(ApiIdentity {
            module: "remote-shell".to_owned(),
            tenant: tenant.to_owned(),
            generation: 0,
        }),
        user: user.to_owned(),
        request_id: "req-1".to_owned(),
        backend: memory_backend(&fx.fake),
    }
}


async fn answer(response: axum::response::Response) -> Result<(StatusCode, Value), TestError> {
    let status = response.status();
    Ok((status, body_json(response).await?))
}


#[tokio::test]
async fn a_deployment_request_is_created_for_the_session_subject_with_its_name_and_digest() -> TestResult {
    let fx = fixture()?;
    let token = login_totp(&fx.router, DEPLOYMENT_RUNNER).await?;
    let (status, created) = send(&fx, "POST", DEPLOYMENT_PATH, Some(&token), &good()).await?;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = id_in(&created)?;
    assert_eq!(id.len(), ID_CHARS);
    assert!(created.get("created_at").and_then(Value::as_str).is_some_and(|text| text.ends_with('Z')));
    assert_eq!(created.as_object().map(serde_json::Map::len), Some(VIEW_KEYS));
    let rows = fx.fake.rows.lock().map_err(|_poisoned| "lock")?;
    let stored = rows.first().ok_or("no row")?;
    assert_eq!((stored.tenant.as_str(), stored.row.request_id.as_str()), ("acme", id.as_str()));
    assert_eq!((stored.row.kind, stored.row.state), (RequestKind::Deployment, RequestState::Pending));
    assert_eq!((stored.row.requester.as_str(), stored.row.asset.as_str()), (DEPLOYMENT_RUNNER, NAME));
    let digests = fx.fake.digests.lock().map_err(|_poisoned| "lock")?;
    assert_eq!(digests.get(&("acme".to_owned(), id.clone())).map(String::as_str), Some(DIGEST));
    let records = access_records(&fx)?;
    let record = records.first().ok_or("no record")?;
    assert_eq!(records.len(), 1);
    assert_eq!(record.get("target"), Some(&json!(id)));
    assert_eq!(record.get("outcome"), Some(&json!("success")));
    assert_eq!(record.get("actor_id"), Some(&json!(DEPLOYMENT_RUNNER)));
    assert_eq!(
        record.get("parameters"),
        Some(&json!({"kind": "deployment", "op": "create", "reason": "ok"}))
    );
    assert_eq!(
        record.get("parameters").and_then(Value::as_object).map(serde_json::Map::len),
        Some(PARAMETER_COUNT)
    );
    let line = record.to_string();
    assert!(!line.contains(NAME) && !line.contains(DIGEST));
    Ok(())
}


#[tokio::test]
async fn each_bad_body_is_a_400_and_stores_nothing() -> TestResult {
    let fx = fixture()?;
    let token = login_totp(&fx.router, DEPLOYMENT_RUNNER).await?;
    let short: String = DIGEST.chars().skip(1).collect();
    let long_name = "a".repeat(ID_CHARS * ID_CHARS / REQUESTER_CAP + 1);
    let mut bodies = vec![
        String::new(),
        "null".to_owned(),
        "[]".to_owned(),
        "{}".to_owned(),
        json!({"deployment": NAME}).to_string(),
        json!({"digest": DIGEST}).to_string(),
        json!({"deployment": 1, "digest": DIGEST}).to_string(),
        format!(r#"{{"deployment":"a","deployment":"b","digest":"{DIGEST}"}}"#),
        body_of(NAME, &short),
        body_of(NAME, &format!("{DIGEST}0")),
        body_of(NAME, &DIGEST.to_uppercase()),
        body_of(NAME, &DIGEST.replacen('0', "g", 1)),
        body_of(NAME, ""),
        body_of("../x", DIGEST),
        body_of("-x", DIGEST),
        body_of("a b", DIGEST),
        body_of("", DIGEST),
        body_of(&long_name, DIGEST),
        format!("{} x", good()),
    ];
    bodies.extend(
        ["tenant", "requester", "subject", "request_id", "kind", "ticket", "asset"]
            .iter()
            .map(|key| format!(r#"{{"deployment":"{NAME}","digest":"{DIGEST}","{key}":"globex"}}"#)),
    );
    for body in &bodies {
        let (status, refused) = send(&fx, "POST", DEPLOYMENT_PATH, Some(&token), body).await?;
        assert_eq!((status, code_of(&refused)), (StatusCode::BAD_REQUEST, Some("bad_request")), "{body}");
    }
    assert_eq!(stored_count(&fx.fake), 0);
    let records = access_records(&fx)?;
    assert_eq!(records.len(), bodies.len());
    assert!(records
        .iter()
        .all(|record| record.get("target") == Some(&json!("-")) && record.get("outcome") == Some(&json!("denied"))));
    Ok(())
}


#[tokio::test]
async fn a_query_string_is_a_400_before_the_store_and_before_the_body_is_read() -> TestResult {
    let fx = fixture()?;
    let token = login_totp(&fx.router, DEPLOYMENT_RUNNER).await?;
    let oversized = "x".repeat(BODY_LIMIT + 1);
    for query in ["?", "?tenant=globex", "?digest=x"] {
        for body in [&good(), &oversized] {
            let (status, refused) = send(&fx, "POST", &format!("{DEPLOYMENT_PATH}{query}"), Some(&token), body).await?;
            assert_eq!((status, code_of(&refused)), (StatusCode::BAD_REQUEST, Some("bad_request")), "{query}");
        }
    }
    assert_eq!(creations(&fx), 0);
    Ok(())
}


#[tokio::test]
async fn the_body_is_capped_before_it_is_decoded() -> TestResult {
    let fx = fixture()?;
    let token = login_totp(&fx.router, DEPLOYMENT_RUNNER).await?;
    let padded = format!("{}{}", good(), " ".repeat(BODY_LIMIT - good().len()));
    assert_eq!(send(&fx, "POST", DEPLOYMENT_PATH, Some(&token), &padded).await?.0, StatusCode::CREATED);
    let (status, refused) = send(&fx, "POST", DEPLOYMENT_PATH, Some(&token), &format!("{padded} ")).await?;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(code_of(&refused).is_some());
    assert_eq!(creations(&fx), 1);
    Ok(())
}


#[tokio::test]
async fn only_the_run_permission_reaches_the_create_route() -> TestResult {
    let fx = fixture()?;
    let (anonymous, _json) = answer(call(&fx.router, "POST", DEPLOYMENT_PATH, None, Body::from(good())).await?).await?;
    assert_eq!(anonymous, StatusCode::UNAUTHORIZED);
    for user in [ANALYST, NOBODY, DEPLOYMENT_READER, REQUESTER, APPROVER] {
        let token = login(&fx.router, user).await?;
        for path in [
            DEPLOYMENT_PATH.to_owned(),
            DEPLOYMENT_STEP_UP_BEGIN_PATH.replace("{id}", &id_of(1)),
            DEPLOYMENT_STEP_UP_COMPLETE_PATH.replace("{id}", &id_of(1)),
        ] {
            let response = call(&fx.router, "POST", &path, Some(&token), Body::from(good())).await?;
            assert_eq!(response.status(), StatusCode::FORBIDDEN, "{user} {path}");
        }
    }
    assert_eq!(creations(&fx) + calls(&fx.fake.read_calls), 0);
    let runner = login_totp(&fx.router, SECOND_DEPLOYMENT_RUNNER).await?;
    assert_eq!(send(&fx, "POST", DEPLOYMENT_PATH, Some(&runner), &good()).await?.0, StatusCode::CREATED);
    let shell = call(&fx.router, "POST", SHELL_PATH, Some(&runner), Body::from(good())).await?;
    assert_eq!(shell.status(), StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn the_requester_cap_counts_deployment_and_shell_requests_together() -> TestResult {
    let fx = fixture()?;
    let token = login_totp(&fx.router, DEPLOYMENT_RUNNER).await?;
    let shell = r#"{"asset":"host-1","ticket":"INC-1"}"#;
    assert_eq!(send(&fx, "POST", SHELL_PATH, Some(&token), shell).await?.0, StatusCode::CREATED);
    for _slot in 1..REQUESTER_CAP {
        assert_eq!(send(&fx, "POST", DEPLOYMENT_PATH, Some(&token), &good()).await?.0, StatusCode::CREATED);
    }
    for (path, body) in [(DEPLOYMENT_PATH, good()), (SHELL_PATH, shell.to_owned())] {
        let (status, refused) = send(&fx, "POST", path, Some(&token), &body).await?;
        assert_eq!((status, code_of(&refused)), (StatusCode::TOO_MANY_REQUESTS, Some("too_many")), "{path}");
    }
    assert_eq!(stored_count(&fx.fake), REQUESTER_CAP);
    Ok(())
}


#[tokio::test]
async fn each_full_cap_of_the_store_is_a_429_too_many() -> TestResult {
    let caps: [fn() -> RequestError; DEPLOYMENT_ROUTES] = [|| RequestError::RequesterFull, || RequestError::TenantFull, || RequestError::DayFull];
    for full in caps {
        let fx = fixture_with(|fake| AccessBackend {
            create_deployment: Arc::new(move |_scope, _new, _now| Box::pin(ready(Err(full())))),
            ..memory_backend(fake)
        })?;
        let token = login_totp(&fx.router, DEPLOYMENT_RUNNER).await?;
        let (status, refused) = send(&fx, "POST", DEPLOYMENT_PATH, Some(&token), &good()).await?;
        assert_eq!((status, code_of(&refused)), (StatusCode::TOO_MANY_REQUESTS, Some("too_many")));
    }
    Ok(())
}


#[tokio::test]
async fn a_deployment_id_is_the_one_404_on_every_approve_route_and_in_no_list() -> TestResult {
    let fx = fixture()?;
    let foreign = other_tenant(&fx.fake)?;
    let runner = login_totp(&fx.router, DEPLOYMENT_RUNNER).await?;
    let (_status, created) = send(&fx, "POST", DEPLOYMENT_PATH, Some(&runner), &good()).await?;
    let id = id_in(&created)?;
    let approver = login(&fx.router, APPROVER).await?;
    let command_approver = login_totp(&fx.router, COMMAND_APPROVER).await?;
    let (unknown_status, unknown) = send(
        &fx,
        "POST",
        &SHELL_APPROVE_PATH.replace("{id}", &id_of(REQUESTER_CAP)),
        Some(&approver),
        "",
    )
    .await?;
    assert_eq!(unknown_status, StatusCode::NOT_FOUND);
    for (path, token) in [
        (SHELL_APPROVE_PATH, &approver),
        (DESKTOP_APPROVE_PATH, &approver),
        (COMMAND_APPROVE_PATH, &command_approver),
    ] {
        let (status, refused) = send(&fx, "POST", &path.replace("{id}", &id), Some(token), "").await?;
        assert_eq!((status, &refused), (StatusCode::NOT_FOUND, &unknown), "{path}");
    }
    let foreign_approver = login(&foreign.router, APPROVER).await?;
    let foreign_answer = send(&foreign, "POST", &SHELL_APPROVE_PATH.replace("{id}", &id), Some(&foreign_approver), "").await?;
    assert_eq!(foreign_answer, (StatusCode::NOT_FOUND, unknown));
    for pending in ["/access-requests/shell/pending", "/access-requests/desktop/pending"] {
        let (status, listed) = send(&fx, "GET", pending, Some(&approver), "").await?;
        assert_eq!((status, listed.get("items")), (StatusCode::OK, Some(&json!([]))), "{pending}");
    }
    let (status, commands) = send(&fx, "GET", "/access-requests/command/pending", Some(&command_approver), "").await?;
    assert_eq!((status, commands.get("items")), (StatusCode::OK, Some(&json!([]))));
    for path in [format!("{DEPLOYMENT_PATH}/{id}/approve"), format!("{DEPLOYMENT_PATH}/pending")] {
        let response = call(&fx.router, "POST", &path, Some(&runner), Body::empty()).await?;
        assert!(response.status().is_client_error(), "{path}");
    }
    assert_eq!(approval_count(&fx.fake), 0);
    Ok(())
}


#[tokio::test]
async fn the_approve_and_pending_flows_refuse_the_kind_before_any_store_call() -> TestResult {
    let fx = fixture()?;
    let caller = caller_in(&fx, "acme", APPROVER);
    for response in [
        approve_flow(&caller, AccessKind::Deployment, Some(id_of(1)), Body::empty()).await,
        approve_flow(&caller, AccessKind::Deployment, Some(id_of(1)), Body::from("not json")).await,
        pending_flow(&caller, AccessKind::Deployment, None).await,
        pending_flow(&caller, AccessKind::Deployment, Some("a=b".to_owned())).await,
    ] {
        let (status, refused) = answer(response).await?;
        assert_eq!((status, code_of(&refused)), (StatusCode::NOT_FOUND, Some("not_found")));
    }
    assert_eq!(calls(&fx.fake.approve_calls) + calls(&fx.fake.pending_calls), 0);
    Ok(())
}


#[test]
fn the_three_routes_need_the_run_permission_and_no_approve_name_is_mounted() -> TestResult {
    let table = access_requests_access();
    let run = Requirement::Permission(PERMISSION_DEPLOYMENT_RUN.to_owned());
    for path in [DEPLOYMENT_PATH, DEPLOYMENT_STEP_UP_BEGIN_PATH, DEPLOYMENT_STEP_UP_COMPLETE_PATH] {
        let rule = table.get(&format!("POST {path}")).ok_or("no rule")?;
        assert_eq!(rule.requirement, run, "{path}");
        assert!(rule.sensitive, "{path}");
    }
    assert_eq!(
        table.keys().filter(|key| key.contains("/access-requests/deployment")).count(),
        DEPLOYMENT_ROUTES
    );
    assert_eq!(table.values().filter(|rule| rule.requirement == run).count(), DEPLOYMENT_ROUTES);
    for name in [PERMISSION_DEPLOYMENT_APPROVE, PERMISSION_DEPLOYMENT_READ] {
        assert!(table.values().all(|rule| rule.requirement != Requirement::Permission(name.to_owned())));
    }
    assert_ne!(permissions_of(AccessKind::Deployment).approve, PERMISSION_DEPLOYMENT_READ);
    let document = access_requests_document();
    for path in [DEPLOYMENT_PATH, DEPLOYMENT_STEP_UP_BEGIN_PATH, DEPLOYMENT_STEP_UP_COMPLETE_PATH] {
        assert!(document.paths.paths.contains_key(path), "{path}");
    }
    Ok(())
}


#[test]
fn each_built_in_role_holds_exactly_these_deployment_and_shell_rights() -> TestResult {
    let held: Vec<(String, Vec<String>)> = builtin_catalog()
        .into_iter()
        .map(|(role, permissions)| {
            let ours = permissions
                .into_iter()
                .filter(|permission| permission.starts_with("deployment.") || permission.starts_with("remote_shell."))
                .collect();
            (role, ours)
        })
        .collect();
    let all = ["deployment.read", "deployment.run", "remote_shell.open"].map(str::to_owned).to_vec();
    let expected = [
        (ROLE_ADMINISTRATOR.to_owned(), all),
        (ROLE_ANALYST.to_owned(), Vec::new()),
        (ROLE_AUDITOR.to_owned(), Vec::new()),
        (ROLE_READER.to_owned(), Vec::new()),
        (ROLE_RESPONDER.to_owned(), Vec::new()),
    ];
    assert_eq!(held, expected);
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


#[tokio::test]
async fn a_store_failure_is_a_fixed_reply_and_no_text_holds_its_cause() -> TestResult {
    let fx = fixture()?;
    let token = login_totp(&fx.router, DEPLOYMENT_RUNNER).await?;
    for (failure, expected, code) in [
        (marker_failure as Failure, StatusCode::INTERNAL_SERVER_ERROR, "internal"),
        (pg_failure, StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        (busy_failure, StatusCode::TOO_MANY_REQUESTS, "too_many"),
    ] {
        *fx.fake.failure.lock().map_err(|_poisoned| "lock")? = Some(failure);
        let (status, refused) = send(&fx, "POST", DEPLOYMENT_PATH, Some(&token), &good()).await?;
        assert_eq!((status, code_of(&refused)), (expected, Some(code)));
        assert!(!refused.to_string().contains(MARKER));
    }
    assert!(!std::fs::read_to_string(fx.dir.path().join("audit.log"))?.contains(MARKER));
    Ok(())
}


#[tokio::test]
async fn a_bad_tenant_a_refused_identity_and_an_unwritable_time_have_their_fixed_answers() -> TestResult {
    let fx = fixture()?;
    let (tenant_status, tenant) = answer(deployment_flow(&caller_in(&fx, "-x", DEPLOYMENT_RUNNER), None, Body::from(good())).await).await?;
    assert_eq!((tenant_status, code_of(&tenant)), (StatusCode::INTERNAL_SERVER_ERROR, Some("internal")));
    assert_eq!(creations(&fx), 0);
    let (who_status, who) = answer(deployment_flow(&caller_in(&fx, "acme", "-x"), None, Body::from(good())).await).await?;
    assert_eq!((who_status, code_of(&who)), (StatusCode::FORBIDDEN, Some("identity_refused")));
    assert_eq!(stored_count(&fx.fake), 0);
    *fx.fake.time_override.lock().map_err(|_poisoned| "lock")? = Some(YEAR_10000);
    let (time_status, late) = answer(deployment_flow(&caller_in(&fx, "acme", DEPLOYMENT_RUNNER), None, Body::from(good())).await).await?;
    assert_eq!((time_status, code_of(&late)), (StatusCode::INTERNAL_SERVER_ERROR, Some("internal")));
    assert!(deployment_created_view(YEAR_10000, "a").is_none());
    let view = deployment_created_view(0, "a").ok_or("no view")?;
    assert_eq!((view.request_id.as_str(), view.created_at.as_str()), ("a", "1970-01-01T00:00:00Z"));
    assert!(parse_deployment(good().as_bytes()).is_ok());
    Ok(())
}


#[tokio::test]
async fn one_tenants_rows_never_count_against_another() -> TestResult {
    let shared = Arc::new(Fake::default());
    let acme = fixture_with(|_fake| memory_backend(&shared))?;
    let globex = other_tenant(&shared)?;
    let here = login_totp(&acme.router, DEPLOYMENT_RUNNER).await?;
    let there = login_totp(&globex.router, DEPLOYMENT_RUNNER).await?;
    for _slot in 0..REQUESTER_CAP {
        send(&acme, "POST", DEPLOYMENT_PATH, Some(&here), &good()).await?;
    }
    assert_eq!(
        send(&acme, "POST", DEPLOYMENT_PATH, Some(&here), &good()).await?.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        send(&globex, "POST", DEPLOYMENT_PATH, Some(&there), &good()).await?.0,
        StatusCode::CREATED
    );
    Ok(())
}
