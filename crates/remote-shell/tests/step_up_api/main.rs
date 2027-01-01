mod command;
mod deployment;
mod fixture;
mod rows;
#[path = "../access_api/types.rs"]
mod types;
mod zit;


use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use axum::Router;
use core_api::mfa_step_up::{mfa_proof_of, StepUpCaller, StepUpChallenge, StepUpError, StepUpProof};
use core_api::model::{ApiIdentity, Authenticated, RequestId};
use core_api::zitadel_login::LoginMode;
use core_audit::model::NewEntry;
use core_auth::random::os_random;
use core_auth::session::create_session;
use fixture::{
    default_options, fixed_clock, fixture, fixture_options, fixture_with, other_tenant, token_of, user_of, Fixture, Options, APPROVER_NUMBER,
    FINGERPRINT, NOW, OTHER_TENANT, REQUESTER_NUMBER, SECOND_NUMBER, TENANT,
};
use remote_shell::access_api::{access_requests_access, access_requests_document, NOT_FOUND};
use remote_shell::access_api_model::{AccessBackend, Caller};
use remote_shell::error::{RequestError, StoreError};
use remote_shell::open::AccessKind;
use remote_shell::request::REQUEST_LIFETIME_SECONDS;
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use remote_shell::step_up_api::{
    begun_view, binding_of, check_row, completed_view, op_of, pending_of, pending_reader, refusal_of_step_up, respond, settle, step_up_entry,
    step_up_error_of, step_up_flow, step_up_outcome, DESKTOP_STEP_UP_BEGIN_PATH, DESKTOP_STEP_UP_COMPLETE_PATH, OP_STEP_UP_BEGIN,
    OP_STEP_UP_COMPLETE, SHELL_STEP_UP_BEGIN_PATH, SHELL_STEP_UP_COMPLETE_PATH, TARGET_INVALID,
};
use remote_shell::step_up_api_model::{Done, Step, StepUpInput};
use remote_shell::types::{BoxedCause, ReadFn};
use rows::{id_of, insert, memory_backend, seeded_row, Fake};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{Error as IoError, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tower::ServiceExt;
use types::{Failure, TestError, TestResult};
use zit::{count_of, CHALLENGE, CREDENTIAL_ID, RP_ID, RP_ORIGIN};


const TWO: usize = 2;


const THREE: usize = 3;


const FOUR: usize = 4;


const SECOND_ID: usize = 2;


const THIRD_ID: usize = 3;


const FOURTH_ID: usize = 4;


const UNKNOWN_ID: usize = 99;


const STATUS_401: u16 = 401;


const STATUS_403: u16 = 403;


const STATUS_404: u16 = 404;


const STATUS_429: u16 = 429;


const STATUS_500: u16 = 500;


const STATUS_503: u16 = 503;


const MARKER: &str = "SECRET-MARKER-7f3a";


const AGE: i64 = 10;


const CLIENT_PORT: u16 = 40_000;


const BODY_READ_LIMIT: usize = 1_048_576;


const OVER_BODY: usize = 16_385;


const AT_BODY: usize = 16_384;


const FLAGS_GOOD: u8 = 0x05;


const FLAGS_NO_UV: u8 = 0x01;


const COUNTER: [u8; 4] = [0, 0, 0, 1];


const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";


const GROUP_BYTES: usize = 3;


const GROUP_BITS: u32 = 8;


const SEXTET_BITS: u32 = 6;


const SEXTET_MASK: u32 = 0x3f;


const FULL_GROUP_SHIFT: u32 = 18;


const FLOOD: usize = 6;


const ATTEMPT_CAP: usize = 5;


const YEAR_10000: i64 = 253_402_300_800;


const ROUTE_COUNT: usize = 19;


const TIMEOUT_MS: u64 = 120_000;


const IPV6_PEER: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6);


struct Reply {
    status: StatusCode,
    no_store: bool,
    bytes: Vec<u8>,
    json: Value,
}


fn base64url(bytes: &[u8]) -> String {
    bytes
        .chunks(GROUP_BYTES)
        .flat_map(|group| {
            let packed = group.iter().fold(u32::MIN, |acc, byte| (acc << GROUP_BITS) | u32::from(*byte));
            let aligned = packed << (GROUP_BITS * u32::try_from(GROUP_BYTES - group.len()).unwrap_or(0));
            (0..=group.len()).filter_map(move |index| {
                let shift = FULL_GROUP_SHIFT.saturating_sub(SEXTET_BITS * u32::try_from(index).unwrap_or(0));
                ALPHABET
                    .get(usize::try_from((aligned >> shift) & SEXTET_MASK).unwrap_or(0))
                    .map(|letter| char::from(*letter))
            })
        })
        .collect()
}


fn assertion_with(challenge: &str, origin: &str, flags: u8) -> Vec<u8> {
    let mut authenticator = Sha256::digest(RP_ID.as_bytes()).to_vec();
    authenticator.push(flags);
    authenticator.extend_from_slice(&COUNTER);
    let client_data = json!({"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false});
    json!({"id": CREDENTIAL_ID, "rawId": CREDENTIAL_ID, "type": "public-key", "response": {
        "authenticatorData": base64url(&authenticator),
        "clientDataJSON": base64url(client_data.to_string().as_bytes()),
        "signature": base64url(&authenticator),
        "userHandle": "dXNlcg",
    }})
    .to_string()
    .into_bytes()
}


fn good_assertion() -> Vec<u8> {
    assertion_with(CHALLENGE, RP_ORIGIN, FLAGS_GOOD)
}


fn path_of(template: &str, id: &str) -> String {
    template.replace("{id}", id)
}


fn peer_v4() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), CLIENT_PORT)
}


async fn send_with(
    router: &Router,
    path: &str,
    token: Option<&str>,
    body: Vec<u8>,
    extra: (SocketAddr, &[(&str, &str)]),
) -> Result<Reply, TestError> {
    let mut builder = Request::builder().method("POST").uri(path).header("content-type", "application/json");
    if let Some(value) = token {
        builder = builder.header("authorization", format!("Bearer {value}"));
    }
    builder = extra
        .1
        .iter()
        .fold(builder, |accumulated, (name, value)| accumulated.header(*name, *value));
    let mut request = builder.body(Body::from(body))?;
    request.extensions_mut().insert(ConnectInfo(extra.0));
    let response = router.clone().oneshot(request).await?;
    let status = response.status();
    let no_store = response.headers().get("cache-control").and_then(|value| value.to_str().ok()) == Some("no-store");
    let bytes = to_bytes(response.into_body(), BODY_READ_LIMIT).await?.to_vec();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    Ok(Reply {
        status,
        no_store,
        bytes,
        json,
    })
}


async fn send(fx: &Fixture, path: &str, number: u32, body: Vec<u8>) -> Result<Reply, TestError> {
    send_with(&fx.router, path, Some(&token_of(number)), body, (peer_v4(), &[])).await
}


async fn begin(fx: &Fixture, id: &str, number: u32) -> Result<Reply, TestError> {
    send(fx, &path_of(SHELL_STEP_UP_BEGIN_PATH, id), number, Vec::new()).await
}


async fn complete(fx: &Fixture, id: &str, number: u32, body: Vec<u8>) -> Result<Reply, TestError> {
    send(fx, &path_of(SHELL_STEP_UP_COMPLETE_PATH, id), number, body).await
}


fn code_of(json: &Value) -> Option<&str> {
    json.get("error").and_then(|error| error.get("code")).and_then(Value::as_str)
}


fn seed(fx: &Fixture, number: usize, kind: RequestKind, requester: u32, age: i64) -> String {
    let id = id_of(number);
    insert(&fx.fake, TENANT, seeded_row(&id, kind, &user_of(requester), NOW - age));
    id
}


fn records_of(fx: &Fixture, action: &str) -> Result<Vec<Value>, TestError> {
    let text = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    let records = text.lines().map(serde_json::from_str::<Value>).collect::<Result<Vec<_>, _>>()?;
    Ok(records
        .into_iter()
        .filter(|record| record.get("action") == Some(&json!(action)))
        .collect())
}


fn reasons_of(records: &[Value]) -> Vec<String> {
    records
        .iter()
        .filter_map(|record| record.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned))
        .collect()
}


fn read_count(fx: &Fixture) -> usize {
    fx.fake.read_calls.load(Ordering::SeqCst)
}


fn no_zitadel(fx: &Fixture) -> TestResult {
    assert!(zit::calls_of(&fx.zit).is_empty(), "calls: {:?}", zit::calls_of(&fx.zit));
    Ok(())
}


fn identity_of(tenant: &str) -> Arc<ApiIdentity> {
    Arc::new(ApiIdentity {
        module: "remote-shell".to_owned(),
        tenant: tenant.to_owned(),
        generation: 0,
    })
}


fn caller_for(fx: &Fixture, tenant: &str, backend: AccessBackend) -> Caller {
    Caller {
        app: Arc::clone(&fx.state),
        identity: identity_of(tenant),
        user: user_of(REQUESTER_NUMBER),
        request_id: "req-1".to_owned(),
        backend,
    }
}


fn input_for(fx: &Fixture, tenant: &str) -> StepUpInput {
    StepUpInput {
        caller: caller_for(fx, tenant, memory_backend(&fx.fake)),
        bearer: Some(token_of(REQUESTER_NUMBER)),
        peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}


fn row_of(kind: RequestKind, requester: &str, age: i64, state: RequestState) -> RequestRow {
    RequestRow {
        request_id: id_of(1),
        kind,
        requester: requester.to_owned(),
        asset: "host-1".to_owned(),
        ticket: "INC-1".to_owned(),
        created_at: NOW - age,
        state,
    }
}


fn marker_failure() -> StoreError {
    StoreError::Unknown {
        session_id: MARKER.to_owned(),
    }
}


fn failing_append(_app: &core_api::types::SharedState, _entry: NewEntry) -> Result<(), BoxedCause> {
    Err(Box::new(IoError::from(ErrorKind::BrokenPipe)))
}


fn set_failure(fx: &Fixture, failure: Option<Failure>) -> TestResult {
    *fx.fake.failure.lock().map_err(|_poisoned| "poisoned")? = failure;
    Ok(())
}


#[tokio::test]
async fn a_begin_answers_the_options_and_never_a_credential_id() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    let reply = begin(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.no_store);
    assert_eq!(
        reply.json,
        json!({"request_id": id, "options": {"publicKey": {
            "challenge": CHALLENGE, "rpId": RP_ID, "timeout": TIMEOUT_MS, "userVerification": "required"}}})
    );
    let text = String::from_utf8(reply.bytes)?;
    assert!(!text.contains(CREDENTIAL_ID) && !text.contains("allowCredentials") && !text.contains("SESSIONTOKENMARKER"));
    assert_eq!(zit::calls_of(&fx.zit), vec!["POST /v2/sessions".to_owned()]);
    Ok(())
}


#[tokio::test]
async fn a_complete_after_a_begin_stores_the_proof_and_answers_only_the_time() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    let reply = complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.no_store);
    assert_eq!(reply.json, json!({"request_id": id, "verified_at": "2027-01-15T08:00:00Z"}));
    let text = String::from_utf8(reply.bytes)?;
    assert!(!text.contains("acme") && !text.contains("oidc:"));
    let caller = StepUpCaller {
        tenant: TENANT.to_owned(),
        user: user_of(REQUESTER_NUMBER),
        binding: None,
    };
    let proof = mfa_proof_of(&fx.state, &caller, &id).ok_or("no proof")?;
    assert_eq!(proof.verified_at, NOW);
    assert_eq!(proof.subject, user_of(REQUESTER_NUMBER));
    Ok(())
}


#[tokio::test]
async fn every_call_writes_the_three_records() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?;
    let access = records_of(&fx, "remote_shell.access")?;
    assert_eq!(access.len(), TWO);
    assert_eq!(
        access
            .iter()
            .filter_map(|record| record.pointer("/parameters/op").and_then(Value::as_str))
            .collect::<Vec<_>>(),
        vec![OP_STEP_UP_BEGIN, OP_STEP_UP_COMPLETE]
    );
    assert!(access
        .iter()
        .all(|record| record.get("target") == Some(&json!(id)) && record.pointer("/parameters/kind") == Some(&json!("shell"))));
    assert_eq!(reasons_of(&access), vec!["ok", "ok"]);
    assert_eq!(reasons_of(&records_of(&fx, "auth.step_up")?), vec!["begun", "verified"]);
    assert_eq!(records_of(&fx, "api.request")?.len(), TWO);
    Ok(())
}


#[tokio::test]
async fn the_desktop_routes_serve_a_desktop_request() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Desktop, REQUESTER_NUMBER, AGE);
    let started = send(&fx, &path_of(DESKTOP_STEP_UP_BEGIN_PATH, &id), REQUESTER_NUMBER, Vec::new()).await?;
    assert_eq!(started.status, StatusCode::OK);
    let done = send(&fx, &path_of(DESKTOP_STEP_UP_COMPLETE_PATH, &id), REQUESTER_NUMBER, good_assertion()).await?;
    assert_eq!(done.status, StatusCode::OK);
    let access = records_of(&fx, "remote_shell.access")?;
    assert!(access.iter().all(|record| record.pointer("/parameters/kind") == Some(&json!("desktop"))));
    Ok(())
}


#[tokio::test]
async fn a_kind_mismatch_is_the_one_404_with_no_zitadel_call_on_both_routes() -> TestResult {
    let fx = fixture()?;
    let desktop_id = seed(&fx, 1, RequestKind::Desktop, REQUESTER_NUMBER, AGE);
    let shell_id = seed(&fx, SECOND_ID, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    let command_id = seed(&fx, THIRD_ID, RequestKind::Command, REQUESTER_NUMBER, AGE);
    let unknown = begin(&fx, &id_of(UNKNOWN_ID), REQUESTER_NUMBER).await?;
    let wrong_ones = [
        begin(&fx, &desktop_id, REQUESTER_NUMBER).await?,
        complete(&fx, &desktop_id, REQUESTER_NUMBER, good_assertion()).await?,
        begin(&fx, &command_id, REQUESTER_NUMBER).await?,
        send(&fx, &path_of(DESKTOP_STEP_UP_BEGIN_PATH, &shell_id), REQUESTER_NUMBER, Vec::new()).await?,
        send(
            &fx,
            &path_of(DESKTOP_STEP_UP_COMPLETE_PATH, &shell_id),
            REQUESTER_NUMBER,
            good_assertion(),
        )
        .await?,
    ];
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert!(wrong_ones
        .iter()
        .all(|reply| reply.status == StatusCode::NOT_FOUND && reply.no_store && reply.bytes == unknown.bytes));
    assert!(records_of(&fx, "auth.step_up")?.is_empty());
    no_zitadel(&fx)
}


#[tokio::test]
async fn another_requesters_request_a_used_one_an_expired_one_and_another_tenants_are_the_same_404() -> TestResult {
    let fx = fixture()?;
    let others = seed(&fx, 1, RequestKind::Shell, SECOND_NUMBER, AGE);
    let used = id_of(SECOND_ID);
    insert(
        &fx.fake,
        TENANT,
        RequestRow {
            state: RequestState::Used,
            ..seeded_row(&used, RequestKind::Shell, &user_of(REQUESTER_NUMBER), NOW - AGE)
        },
    );
    let expired = seed(&fx, THIRD_ID, RequestKind::Shell, REQUESTER_NUMBER, REQUEST_LIFETIME_SECONDS);
    let foreign = id_of(FOURTH_ID);
    insert(
        &fx.fake,
        OTHER_TENANT,
        seeded_row(&foreign, RequestKind::Shell, &user_of(REQUESTER_NUMBER), NOW - AGE),
    );
    let unknown = begin(&fx, &id_of(UNKNOWN_ID), REQUESTER_NUMBER).await?;
    let mut replies = Vec::new();
    for id in [&others, &used, &expired, &foreign] {
        replies.push(begin(&fx, id, REQUESTER_NUMBER).await?);
        replies.push(complete(&fx, id, REQUESTER_NUMBER, good_assertion()).await?);
    }
    assert!(replies
        .iter()
        .all(|reply| reply.status == StatusCode::NOT_FOUND && reply.bytes == unknown.bytes && reply.no_store));
    assert!(records_of(&fx, "auth.step_up")?.is_empty());
    no_zitadel(&fx)
}


#[tokio::test]
async fn a_request_of_one_tenant_is_not_found_through_another_tenants_server() -> TestResult {
    let shared = Arc::new(Fake::default());
    let acme = fixture_with(|_fake| memory_backend(&shared))?;
    let globex = other_tenant(&shared)?;
    let id = id_of(1);
    insert(
        &shared,
        TENANT,
        seeded_row(&id, RequestKind::Shell, &user_of(REQUESTER_NUMBER), NOW - AGE),
    );
    assert_eq!(begin(&globex, &id, REQUESTER_NUMBER).await?.status, StatusCode::NOT_FOUND);
    no_zitadel(&globex)?;
    assert_eq!(begin(&acme, &id, REQUESTER_NUMBER).await?.status, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_malformed_id_is_a_404_without_a_store_call_and_its_text_is_never_audited() -> TestResult {
    let fx = fixture()?;
    let reply = begin(&fx, MARKER, REQUESTER_NUMBER).await?;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(read_count(&fx), 0);
    no_zitadel(&fx)?;
    let text = std::fs::read_to_string(fx.dir.path().join("audit.log"))?;
    assert!(!text.contains(MARKER));
    let access = records_of(&fx, "remote_shell.access")?;
    assert_eq!(access.first().and_then(|record| record.get("target")), Some(&json!(TARGET_INVALID)));
    assert_eq!(reasons_of(&access), vec!["not_found"]);
    Ok(())
}


#[tokio::test]
async fn an_empty_path_segment_is_refused_like_an_unknown_route() -> TestResult {
    let fx = fixture()?;
    let reply = send(&fx, "/access-requests/shell//step-up/begin", REQUESTER_NUMBER, Vec::new()).await?;
    assert!(reply.status.is_client_error());
    no_zitadel(&fx)
}


#[tokio::test]
async fn the_open_permission_is_needed_and_the_approve_one_is_not_enough() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, APPROVER_NUMBER, AGE);
    let approver = begin(&fx, &id, APPROVER_NUMBER).await?;
    assert_eq!(approver.status, StatusCode::FORBIDDEN);
    assert_eq!(code_of(&approver.json), Some("forbidden"));
    let anonymous = send_with(&fx.router, &path_of(SHELL_STEP_UP_BEGIN_PATH, &id), None, Vec::new(), (peer_v4(), &[])).await?;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    no_zitadel(&fx)?;
    assert_eq!(read_count(&fx), 0);
    let table = access_requests_access();
    assert_eq!(table.len(), ROUTE_COUNT);
    assert!(table.iter().filter(|(key, _rule)| key.contains("step-up")).all(|(key, rule)| {
        let needed = match key {
            text if text.contains("/deployment/") => "deployment.run",
            text if text.contains("/command/update/") => "command.update",
            text if text.contains("/command/change_policy/") => "command.change_policy",
            _plain => ".open",
        };
        rule.sensitive && format!("{:?}", rule.requirement).contains(needed)
    }));
    Ok(())
}


#[tokio::test]
async fn the_document_lists_the_four_routes() -> TestResult {
    let paths: Vec<String> = access_requests_document().paths.paths.keys().cloned().collect();
    [
        SHELL_STEP_UP_BEGIN_PATH,
        SHELL_STEP_UP_COMPLETE_PATH,
        DESKTOP_STEP_UP_BEGIN_PATH,
        DESKTOP_STEP_UP_COMPLETE_PATH,
    ]
    .iter()
    .for_each(|path| assert!(paths.iter().any(|listed| listed == path), "{path}"));
    Ok(())
}


#[tokio::test]
async fn a_begin_body_is_refused_and_an_oversized_complete_body_is_a_413_before_any_call() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    let with_body = send(&fx, &path_of(SHELL_STEP_UP_BEGIN_PATH, &id), REQUESTER_NUMBER, b"{}".to_vec()).await?;
    assert_eq!(with_body.status, StatusCode::BAD_REQUEST);
    let over = complete(&fx, &id, REQUESTER_NUMBER, vec![b'a'; OVER_BODY]).await?;
    assert_eq!(over.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(over.no_store);
    no_zitadel(&fx)?;
    assert_eq!(read_count(&fx), 0);
    let at_limit = complete(&fx, &id, REQUESTER_NUMBER, vec![b'a'; AT_BODY]).await?;
    assert_eq!(at_limit.status, StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn password_mode_and_a_missing_relying_party_answer_503_before_any_call() -> TestResult {
    for options in [
        Options {
            mode: LoginMode::Password,
            ..default_options()
        },
        Options {
            with_party: false,
            ..default_options()
        },
    ] {
        let fx = fixture_options(&options)?;
        let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
        let started = begin(&fx, &id, REQUESTER_NUMBER).await?;
        assert_eq!(started.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(code_of(&started.json), Some("step_up_unavailable"));
        assert_eq!(
            complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?.status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        no_zitadel(&fx)?;
    }
    Ok(())
}


#[tokio::test]
async fn every_assertion_refusal_is_one_byte_identical_403() -> TestResult {
    let fx = fixture()?;
    let ids: Vec<String> = (1..=FLOOD)
        .map(|number| seed(&fx, number, RequestKind::Shell, REQUESTER_NUMBER, AGE))
        .collect();
    let mut ids_left = ids.iter();
    let mut next = || ids_left.next().ok_or("no id");
    let missing = complete(&fx, next()?, REQUESTER_NUMBER, good_assertion()).await?;
    let bodies = [
        b"not json".to_vec(),
        assertion_with(CHALLENGE, "https://evil.example", FLAGS_GOOD),
        assertion_with(CHALLENGE, RP_ORIGIN, FLAGS_NO_UV),
    ];
    let mut refusals = Vec::new();
    for body in bodies {
        let id = next()?;
        begin(&fx, id, REQUESTER_NUMBER).await?;
        refusals.push(complete(&fx, id, REQUESTER_NUMBER, body).await?);
    }
    let refused_id = next()?;
    begin(&fx, refused_id, REQUESTER_NUMBER).await?;
    zit::lock(&fx.zit.flags).patch = zit::Patch::Refused;
    refusals.push(complete(&fx, refused_id, REQUESTER_NUMBER, good_assertion()).await?);
    assert_eq!(missing.status, StatusCode::FORBIDDEN);
    assert_eq!(code_of(&missing.json), Some("step_up_refused"));
    assert!(refusals
        .iter()
        .all(|reply| reply.status == StatusCode::FORBIDDEN && reply.bytes == missing.bytes && reply.no_store));
    Ok(())
}


#[tokio::test]
async fn a_user_with_another_subject_in_zitadel_is_the_same_403() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    let missing = complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?;
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    zit::lock(&fx.zit.flags).read = zit::Read::OtherUser;
    let other = complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?;
    assert_eq!(other.status, StatusCode::FORBIDDEN);
    assert_eq!(other.bytes, missing.bytes);
    Ok(())
}


#[tokio::test]
async fn a_completed_ceremony_cannot_be_replayed() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!(complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?.status, StatusCode::OK);
    let replay = complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?;
    assert_eq!(replay.status, StatusCode::FORBIDDEN);
    assert_eq!(count_of(&fx.zit, "PATCH"), 1);
    Ok(())
}


#[tokio::test]
async fn a_request_used_between_begin_and_complete_is_a_404_before_the_assertion_leaves() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    fx.fake
        .rows
        .lock()
        .map_err(|_poisoned| "poisoned")?
        .iter_mut()
        .for_each(|stored| stored.row.state = RequestState::Used);
    let reply = complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(count_of(&fx.zit, "PATCH"), 0);
    Ok(())
}


#[tokio::test]
async fn the_row_is_read_again_at_every_call_never_cached() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!(read_count(&fx), TWO);
    complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?;
    assert_eq!(read_count(&fx), TWO + THREE);
    Ok(())
}


#[tokio::test]
async fn a_reload_between_begin_and_complete_ends_the_session_and_no_assertion_leaves() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    let replacement = fixture::runtime_for(&fx.zit, &fx.dir, &default_options(), "reloaded")?;
    fx.state.oidc.store(Some(Arc::new(replacement)));
    let reply = complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(count_of(&fx.zit, "PATCH"), 0);
    Ok(())
}


#[tokio::test]
async fn a_begin_flood_is_a_counted_429_with_its_own_code() -> TestResult {
    let fx = fixture()?;
    let ids: Vec<String> = (1..=FLOOD)
        .map(|number| seed(&fx, number, RequestKind::Shell, REQUESTER_NUMBER, AGE))
        .collect();
    let mut codes = Vec::new();
    for id in &ids {
        let reply = begin(&fx, id, REQUESTER_NUMBER).await?;
        codes.push((reply.status, code_of(&reply.json).map(str::to_owned)));
    }
    assert!(codes.iter().take(zit::CEREMONY_CAP).all(|(status, _code)| *status == StatusCode::OK));
    assert!(codes
        .iter()
        .skip(zit::CEREMONY_CAP)
        .all(|(status, code)| *status == StatusCode::TOO_MANY_REQUESTS && code.as_deref() == Some("too_many_ceremonies")));
    assert_eq!(count_of(&fx.zit, "POST"), zit::CEREMONY_CAP);
    Ok(())
}


#[tokio::test]
async fn the_attempts_of_one_request_are_capped_with_their_own_code() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    let mut last = begin(&fx, &id, REQUESTER_NUMBER).await?;
    for _attempt in 1..ATTEMPT_CAP {
        last = begin(&fx, &id, REQUESTER_NUMBER).await?;
    }
    assert_eq!(last.status, StatusCode::OK);
    let refused = begin(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(code_of(&refused.json), Some("too_many_attempts"));
    assert_eq!(count_of(&fx.zit, "POST"), ATTEMPT_CAP);
    Ok(())
}


#[tokio::test]
async fn a_failing_register_read_is_a_fixed_refusal_with_no_zitadel_call() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    set_failure(&fx, Some(marker_failure))?;
    let reply = begin(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!(reply.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(reply.no_store);
    assert!(!String::from_utf8(reply.bytes)?.contains(MARKER));
    no_zitadel(&fx)?;
    let access = records_of(&fx, "remote_shell.access")?;
    assert_eq!(access.first().and_then(|record| record.get("outcome")), Some(&json!("failure")));
    Ok(())
}


#[tokio::test]
async fn a_lost_audit_record_after_a_complete_removes_the_proof_and_answers_500() -> TestResult {
    let fx = fixture_with(|fake| AccessBackend {
        append: failing_append,
        ..memory_backend(fake)
    })?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    let started = begin(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!(started.status, StatusCode::INTERNAL_SERVER_ERROR);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    let done = complete(&fx, &id, REQUESTER_NUMBER, good_assertion()).await?;
    assert_eq!(done.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(done.no_store);
    let caller = StepUpCaller {
        tenant: TENANT.to_owned(),
        user: user_of(REQUESTER_NUMBER),
        binding: None,
    };
    assert!(mfa_proof_of(&fx.state, &caller, &id).is_none());
    Ok(())
}


#[tokio::test]
async fn the_source_is_the_folded_edge_address_never_a_header_and_the_request_id_is_the_edges() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    let peer = SocketAddr::new(IpAddr::V6(IPV6_PEER), CLIENT_PORT);
    let reply = send_with(
        &fx.router,
        &path_of(SHELL_STEP_UP_BEGIN_PATH, &id),
        Some(&token_of(REQUESTER_NUMBER)),
        Vec::new(),
        (
            peer,
            &[
                ("x-forwarded-for", "203.0.113.9"),
                ("forwarded", "for=203.0.113.9"),
                ("x-request-id", "edge-req-7"),
            ],
        ),
    )
    .await?;
    assert_eq!(reply.status, StatusCode::OK);
    let step_up = records_of(&fx, "auth.step_up")?;
    assert_eq!(
        step_up.first().and_then(|record| record.pointer("/parameters/source")),
        Some(&json!("2001:db8:1:2::"))
    );
    assert_eq!(step_up.first().and_then(|record| record.get("request_id")), Some(&json!("edge-req-7")));
    let access = records_of(&fx, "remote_shell.access")?;
    assert_eq!(access.first().and_then(|record| record.get("request_id")), Some(&json!("edge-req-7")));
    Ok(())
}


#[tokio::test]
async fn the_tenant_is_the_snapshots_never_the_live_identity() -> TestResult {
    let fx = fixture()?;
    let id = id_of(1);
    insert(
        &fx.fake,
        OTHER_TENANT,
        seeded_row(&id, RequestKind::Shell, &user_of(REQUESTER_NUMBER), NOW - AGE),
    );
    let input = input_for(&fx, OTHER_TENANT);
    let reply = step_up_flow(input, AccessKind::Shell, Step::Begin, Some(id), Body::empty()).await;
    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        reply.headers().get("cache-control").and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    no_zitadel(&fx)
}


#[tokio::test]
async fn a_snapshot_with_a_tenant_outside_the_grammar_is_an_internal_error() -> TestResult {
    let fx = fixture()?;
    let input = input_for(&fx, "-bad");
    let outcome = step_up_outcome(&input, (AccessKind::Shell, Step::Begin), Some(id_of(1)), Body::empty()).await;
    assert_eq!(outcome.err().map(|refusal| refusal.code), Some("internal"));
    let missing = step_up_outcome(&input, (AccessKind::Shell, Step::Begin), None, Body::empty()).await;
    assert_eq!(missing.err(), Some(NOT_FOUND));
    Ok(())
}


#[test]
fn each_core_api_refusal_has_its_fixed_status_and_code() -> TestResult {
    let table = [
        (StepUpError::BadRequestId, STATUS_404, "not_found"),
        (StepUpError::NoPendingRequest, STATUS_404, "not_found"),
        (StepUpError::RequestExpired, STATUS_404, "not_found"),
        (StepUpError::StepUpUnavailable, STATUS_503, "step_up_unavailable"),
        (StepUpError::IdpUnbound, STATUS_401, "step_up_session"),
        (StepUpError::Reloaded, STATUS_401, "step_up_session"),
        (StepUpError::OtherTenant, STATUS_401, "step_up_session"),
        (StepUpError::AssertionRefused, STATUS_403, "step_up_refused"),
        (StepUpError::OtherSubject, STATUS_403, "step_up_refused"),
        (StepUpError::CeremonyMissing, STATUS_403, "step_up_refused"),
        (StepUpError::CeremonyExpired, STATUS_403, "step_up_refused"),
        (StepUpError::TooManyAttempts, STATUS_429, "too_many_attempts"),
        (StepUpError::Busy, STATUS_429, "busy"),
        (StepUpError::ProofsFull, STATUS_429, "proofs_full"),
        (StepUpError::TooManyCeremonies, STATUS_429, "too_many_ceremonies"),
        (StepUpError::ProviderUnavailable, STATUS_503, "identity_provider_unavailable"),
        (StepUpError::Internal, STATUS_500, "internal"),
    ];
    table.iter().for_each(|(error, status, code)| {
        let refusal = refusal_of_step_up(error);
        assert_eq!((refusal.status.as_u16(), refusal.code), (*status, *code), "{error}");
    });
    assert_eq!(refusal_of_step_up(&StepUpError::BadRequestId), NOT_FOUND);
    Ok(())
}


#[test]
fn a_full_pool_is_busy_and_any_other_read_failure_internal() -> TestResult {
    let busy = RequestError::Store(StoreError::Lease(alerts::error::StoreError::Busy));
    assert_eq!(step_up_error_of(&busy), StepUpError::Busy);
    assert_eq!(step_up_error_of(&RequestError::NotAvailable), StepUpError::Internal);
    assert_eq!(step_up_error_of(&RequestError::Store(marker_failure())), StepUpError::Internal);
    Ok(())
}


#[test]
fn the_row_check_wants_kind_requester_pending_and_age() -> TestResult {
    let user = user_of(REQUESTER_NUMBER);
    let good = || row_of(RequestKind::Shell, &user, AGE, RequestState::Pending);
    assert_eq!(check_row(Some(good()), AccessKind::Shell, &user, NOW), Ok(()));
    assert_eq!(check_row(None, AccessKind::Shell, &user, NOW), Err(NOT_FOUND));
    assert_eq!(check_row(Some(good()), AccessKind::Desktop, &user, NOW), Err(NOT_FOUND));
    assert_eq!(check_row(Some(good()), AccessKind::Shell, "oidc:1", NOW), Err(NOT_FOUND));
    assert_eq!(
        check_row(
            Some(row_of(RequestKind::Shell, &user, AGE, RequestState::Used)),
            AccessKind::Shell,
            &user,
            NOW
        ),
        Err(NOT_FOUND)
    );
    let old = row_of(RequestKind::Shell, &user, REQUEST_LIFETIME_SECONDS, RequestState::Pending);
    assert_eq!(check_row(Some(old), AccessKind::Shell, &user, NOW), Err(NOT_FOUND));
    let last_second = row_of(RequestKind::Shell, &user, REQUEST_LIFETIME_SECONDS - 1, RequestState::Pending);
    assert_eq!(check_row(Some(last_second), AccessKind::Shell, &user, NOW), Ok(()));
    assert!(pending_of(&good()).pending);
    assert!(!pending_of(&row_of(RequestKind::Shell, &user, AGE, RequestState::Used)).pending);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn the_blocking_reader_reads_each_time_and_maps_each_failure() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    let read: ReadFn = (memory_backend(&fx.fake)).read;
    let reader = pending_reader(Arc::clone(&read), tokio::runtime::Handle::current(), RequestKind::Shell);
    let desktop_reader = pending_reader(Arc::clone(&read), tokio::runtime::Handle::current(), RequestKind::Desktop);
    let probe = id.clone();
    let outcomes = tokio::task::spawn_blocking(move || {
        (
            reader(TENANT, &probe),
            reader(TENANT, &id_of(UNKNOWN_ID)),
            reader(OTHER_TENANT, &probe),
            reader("-bad", &probe),
            desktop_reader(TENANT, &probe),
        )
    })
    .await?;
    assert_eq!(
        outcomes.0.map(|found| found.map(|row| row.requester)),
        Ok(Some(user_of(REQUESTER_NUMBER)))
    );
    assert_eq!(outcomes.1, Ok(None));
    assert_eq!(outcomes.2, Ok(None));
    assert_eq!(outcomes.3, Err(StepUpError::Internal));
    assert_eq!(outcomes.4, Ok(None));
    assert_eq!(read_count(&fx), FOUR);
    set_failure(&fx, Some(marker_failure))?;
    let failing = pending_reader(read, tokio::runtime::Handle::current(), RequestKind::Shell);
    let failed = tokio::task::spawn_blocking(move || failing(TENANT, &id_of(1))).await?;
    assert_eq!(failed, Err(StepUpError::Internal));
    Ok(())
}


#[test]
fn the_views_carry_only_the_documented_fields() -> TestResult {
    let challenge = StepUpChallenge {
        request_id: id_of(1),
        challenge: "c".to_owned(),
        rp_id: "r".to_owned(),
        timeout_millis: 1,
    };
    let view = begun_view(challenge);
    assert_eq!(
        serde_json::to_value(&view)?,
        json!({"request_id": id_of(1), "options": {"publicKey": {"challenge": "c", "rpId": "r", "timeout": 1, "userVerification": "required"}}})
    );
    let proof = StepUpProof {
        request_id: id_of(1),
        tenant: TENANT.to_owned(),
        subject: "oidc:9".to_owned(),
        verified_at: 0,
    };
    assert_eq!(
        completed_view(&proof).map(|made| made.verified_at),
        Some("1970-01-01T00:00:00Z".to_owned())
    );
    assert_eq!(
        completed_view(&StepUpProof {
            verified_at: YEAR_10000,
            ..proof
        }),
        None
    );
    assert_eq!(op_of(Step::Begin), OP_STEP_UP_BEGIN);
    assert_eq!(op_of(Step::Complete), OP_STEP_UP_COMPLETE);
    Ok(())
}


#[tokio::test]
async fn a_proof_whose_time_cannot_be_written_is_removed_and_refused() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    let input = input_for(&fx, TENANT);
    let done = step_up_outcome(
        &input,
        (AccessKind::Shell, Step::Complete),
        Some(id.clone()),
        Body::from(good_assertion()),
    )
    .await;
    let proof = match done {
        Ok(Done::Completed(found)) => Some(found),
        _other => None,
    }
    .ok_or("no proof")?;
    let caller = StepUpCaller {
        tenant: TENANT.to_owned(),
        user: user_of(REQUESTER_NUMBER),
        binding: None,
    };
    assert!(mfa_proof_of(&fx.state, &caller, &id).is_some());
    let unwritable = StepUpProof {
        verified_at: YEAR_10000,
        ..proof
    };
    let outcome = respond(&input.caller, Done::Completed(unwritable));
    assert_eq!(outcome.err().map(|refusal| refusal.code), Some("internal"));
    assert!(mfa_proof_of(&fx.state, &caller, &id).is_none());
    Ok(())
}


#[tokio::test]
async fn settle_keeps_a_good_answer_and_drops_a_begun_one_whose_record_is_lost() -> TestResult {
    let fx = fixture()?;
    let input = input_for(&fx, TENANT);
    let begun = || {
        Done::Begun(StepUpChallenge {
            request_id: id_of(1),
            challenge: "c".to_owned(),
            rp_id: "r".to_owned(),
            timeout_millis: 1,
        })
    };
    assert!(settle(&input.caller, Ok(begun()), Ok(())).is_ok());
    let lost: Result<(), BoxedCause> = Err(Box::new(IoError::from(ErrorKind::BrokenPipe)));
    assert_eq!(
        settle(&input.caller, Ok(begun()), lost).err().map(|refusal| refusal.code),
        Some("internal")
    );
    assert_eq!(settle(&input.caller, Err(NOT_FOUND), Ok(())).err(), Some(NOT_FOUND));
    Ok(())
}


#[tokio::test]
async fn the_binding_is_read_from_the_bearers_session_only() -> TestResult {
    let fx = fixture()?;
    let held = binding_of(&fx.state, Some(&token_of(REQUESTER_NUMBER))).ok_or("no binding")?;
    assert_eq!(held.subject, REQUESTER_NUMBER.to_string());
    assert_eq!(held.runtime_fingerprint, FINGERPRINT);
    assert!(binding_of(&fx.state, Some("unknown")).is_none());
    assert!(binding_of(&fx.state, None).is_none());
    assert_eq!(fixed_clock().unix_timestamp(), NOW);
    Ok(())
}


#[tokio::test]
async fn a_request_missing_the_edges_extensions_is_a_fixed_500() -> TestResult {
    let fx = fixture()?;
    let token = create_session(
        &mut core_api::state::lock_auth(&fx.state).sessions,
        &user_of(REQUESTER_NUMBER),
        fixed_clock(),
        os_random,
    )?;
    let who = || {
        (
            identity_of(TENANT),
            Authenticated {
                user: user_of(REQUESTER_NUMBER),
                token: token.clone(),
            },
        )
    };
    let bare = Request::builder().body(Body::empty())?;
    let without_id = step_up_entry(
        Arc::clone(&fx.state),
        who(),
        memory_backend(&fx.fake),
        (AccessKind::Shell, Step::Begin),
        Some(id_of(1)),
        bare,
    )
    .await;
    assert_eq!(without_id.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let mut half = Request::builder().body(Body::empty())?;
    half.extensions_mut().insert(RequestId("req-1".to_owned()));
    let without_peer = step_up_entry(
        Arc::clone(&fx.state),
        who(),
        memory_backend(&fx.fake),
        (AccessKind::Shell, Step::Begin),
        Some(id_of(1)),
        half,
    )
    .await;
    assert_eq!(without_peer.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        without_peer.headers().get("cache-control").and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    no_zitadel(&fx)
}
