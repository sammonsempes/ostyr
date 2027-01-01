use crate::fixture::{
    default_options, fixture, fixture_options, Fixture, Options, APPROVER_NUMBER, LOCAL_NUMBER, LOCAL_USER, NOW, OTHER_TENANT, REQUESTER_NUMBER,
    SECOND_NUMBER, TENANT,
};
use crate::rows::{id_of, insert, seeded_row};
use crate::types::{TestError, TestResult};
use crate::zit::{calls_of, count_of};
use crate::{
    code_of, fixed_clock, good_assertion, input_for, no_zitadel, path_of, peer_v4, read_count, reasons_of, records_of, seed, send, send_with,
    token_of, user_of, Reply, AGE,
};
use axum::body::Body;
use axum::http::StatusCode;
use core_api::mfa_step_up::{mfa_proof_of, StepUpCaller};
use core_api::zitadel_login::LoginMode;
use remote_shell::open::AccessKind;
use remote_shell::request::REQUEST_LIFETIME_SECONDS;
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use remote_shell::step_up_api::{
    step_up_flow, DEPLOYMENT_STEP_UP_BEGIN_PATH, DEPLOYMENT_STEP_UP_COMPLETE_PATH, DESKTOP_STEP_UP_BEGIN_PATH, DESKTOP_STEP_UP_COMPLETE_PATH,
    OP_STEP_UP_BEGIN, OP_STEP_UP_COMPLETE, SHELL_STEP_UP_BEGIN_PATH, SHELL_STEP_UP_COMPLETE_PATH, TARGET_INVALID,
};
use remote_shell::step_up_api_model::Step;
use serde_json::{json, Value};


const OTHERS: usize = 2;


const USED: usize = 3;


const EXPIRED: usize = 4;


const FOREIGN: usize = 5;


const SHELL: usize = 6;


const DESKTOP: usize = 7;


const COMMAND: usize = 8;


const UNKNOWN: usize = 99;


const OVERSIZED: usize = 16_385;


async fn begin(fx: &Fixture, id: &str, number: u32) -> Result<Reply, TestError> {
    send(fx, &path_of(DEPLOYMENT_STEP_UP_BEGIN_PATH, id), number, Vec::new()).await
}


async fn complete(fx: &Fixture, id: &str, number: u32) -> Result<Reply, TestError> {
    send(fx, &path_of(DEPLOYMENT_STEP_UP_COMPLETE_PATH, id), number, good_assertion()).await
}


fn proof_time(fx: &Fixture, user: &str, id: &str) -> Option<i64> {
    let caller = StepUpCaller {
        tenant: TENANT.to_owned(),
        user: user.to_owned(),
        binding: None,
    };
    mfa_proof_of(&fx.state, &caller, id).map(|proof| proof.verified_at)
}


#[tokio::test]
async fn a_begin_then_a_complete_proves_this_request_and_is_audited_as_a_deployment() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Deployment, REQUESTER_NUMBER, AGE);
    let started = begin(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!(started.status, StatusCode::OK);
    assert_eq!(started.json.get("request_id"), Some(&json!(id)));
    assert_eq!(proof_time(&fx, &user_of(REQUESTER_NUMBER), &id), None);
    let done = complete(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!(done.status, StatusCode::OK);
    assert_eq!(done.json, json!({"request_id": id, "verified_at": "2027-01-15T08:00:00Z"}));
    assert!(started.no_store && done.no_store);
    assert_eq!(proof_time(&fx, &user_of(REQUESTER_NUMBER), &id), Some(NOW));
    assert_eq!(fixed_clock().unix_timestamp(), NOW);
    let access = records_of(&fx, "remote_shell.access")?;
    let ops: Vec<&str> = access
        .iter()
        .filter_map(|record| record.pointer("/parameters/op").and_then(Value::as_str))
        .collect();
    assert_eq!(ops, [OP_STEP_UP_BEGIN, OP_STEP_UP_COMPLETE]);
    assert_eq!(reasons_of(&access), ["ok", "ok"]);
    assert!(access
        .iter()
        .all(|record| record.get("target") == Some(&json!(id)) && record.pointer("/parameters/kind") == Some(&json!("deployment"))));
    Ok(())
}


#[tokio::test]
async fn a_completed_ceremony_cannot_be_replayed() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Deployment, REQUESTER_NUMBER, AGE);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!(complete(&fx, &id, REQUESTER_NUMBER).await?.status, StatusCode::OK);
    let replay = complete(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!((replay.status, code_of(&replay.json)), (StatusCode::FORBIDDEN, Some("step_up_refused")));
    assert_eq!(count_of(&fx.zit, "PATCH"), 1);
    Ok(())
}


#[tokio::test]
async fn a_shell_ceremony_or_proof_never_serves_a_deployment_request() -> TestResult {
    let fx = fixture()?;
    let shell = seed(&fx, SHELL, RequestKind::Shell, REQUESTER_NUMBER, AGE);
    let id = seed(&fx, 1, RequestKind::Deployment, REQUESTER_NUMBER, AGE);
    let started = send(&fx, &path_of(SHELL_STEP_UP_BEGIN_PATH, &shell), REQUESTER_NUMBER, Vec::new()).await?;
    assert_eq!(started.status, StatusCode::OK);
    let crossed = complete(&fx, &id, REQUESTER_NUMBER).await?;
    assert_eq!((crossed.status, code_of(&crossed.json)), (StatusCode::FORBIDDEN, Some("step_up_refused")));
    let done = send(&fx, &path_of(SHELL_STEP_UP_COMPLETE_PATH, &shell), REQUESTER_NUMBER, good_assertion()).await?;
    assert_eq!(done.status, StatusCode::OK);
    assert_eq!(proof_time(&fx, &user_of(REQUESTER_NUMBER), &shell), Some(NOW));
    assert_eq!(proof_time(&fx, &user_of(REQUESTER_NUMBER), &id), None);
    assert_eq!(count_of(&fx.zit, "PATCH"), 1);
    Ok(())
}


fn seed_unusable(fx: &Fixture) -> Vec<String> {
    let mine = user_of(REQUESTER_NUMBER);
    insert(
        &fx.fake,
        TENANT,
        RequestRow {
            state: RequestState::Used,
            ..seeded_row(&id_of(USED), RequestKind::Deployment, &mine, NOW - AGE)
        },
    );
    insert(
        &fx.fake,
        OTHER_TENANT,
        seeded_row(&id_of(FOREIGN), RequestKind::Deployment, &mine, NOW - AGE),
    );
    vec![
        seed(fx, OTHERS, RequestKind::Deployment, SECOND_NUMBER, AGE),
        id_of(USED),
        seed(fx, EXPIRED, RequestKind::Deployment, REQUESTER_NUMBER, REQUEST_LIFETIME_SECONDS),
        id_of(FOREIGN),
        seed(fx, SHELL, RequestKind::Shell, REQUESTER_NUMBER, AGE),
        seed(fx, DESKTOP, RequestKind::Desktop, REQUESTER_NUMBER, AGE),
        seed(fx, COMMAND, RequestKind::Command, REQUESTER_NUMBER, AGE),
        "NOT-AN-ID".to_owned(),
    ]
}


#[tokio::test]
async fn every_unusable_id_is_the_same_404_on_both_steps_with_no_zitadel_session() -> TestResult {
    let fx = fixture()?;
    let unknown = begin(&fx, &id_of(UNKNOWN), REQUESTER_NUMBER).await?;
    assert_eq!((unknown.status, code_of(&unknown.json)), (StatusCode::NOT_FOUND, Some("not_found")));
    for id in seed_unusable(&fx) {
        for reply in [begin(&fx, &id, REQUESTER_NUMBER).await?, complete(&fx, &id, REQUESTER_NUMBER).await?] {
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{id}");
            assert!(reply.no_store && reply.bytes == unknown.bytes, "{id}");
        }
    }
    let targets: Vec<Value> = records_of(&fx, "remote_shell.access")?
        .iter()
        .filter_map(|record| record.get("target").cloned())
        .collect();
    assert!(targets.contains(&json!(TARGET_INVALID)) && !targets.contains(&json!("NOT-AN-ID")));
    assert!(records_of(&fx, "auth.step_up")?.is_empty());
    no_zitadel(&fx)
}


#[tokio::test]
async fn a_deployment_id_is_the_same_404_on_the_shell_and_desktop_routes() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Deployment, REQUESTER_NUMBER, AGE);
    let unknown = begin(&fx, &id_of(UNKNOWN), REQUESTER_NUMBER).await?;
    for (path, body) in [
        (SHELL_STEP_UP_BEGIN_PATH, Vec::new()),
        (SHELL_STEP_UP_COMPLETE_PATH, good_assertion()),
        (DESKTOP_STEP_UP_BEGIN_PATH, Vec::new()),
        (DESKTOP_STEP_UP_COMPLETE_PATH, good_assertion()),
    ] {
        let reply = send(&fx, &path_of(path, &id), REQUESTER_NUMBER, body).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.bytes, unknown.bytes, "{path}");
    }
    no_zitadel(&fx)
}


#[tokio::test]
async fn a_request_used_between_begin_and_complete_is_a_404_before_the_assertion_leaves() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Deployment, REQUESTER_NUMBER, AGE);
    begin(&fx, &id, REQUESTER_NUMBER).await?;
    let sent = calls_of(&fx.zit).len();
    fx.fake
        .rows
        .lock()
        .map_err(|_poisoned| "poisoned")?
        .iter_mut()
        .for_each(|stored| stored.row.state = RequestState::Used);
    assert_eq!(complete(&fx, &id, REQUESTER_NUMBER).await?.status, StatusCode::NOT_FOUND);
    assert_eq!(calls_of(&fx.zit).len(), sent);
    Ok(())
}


#[tokio::test]
async fn password_mode_answers_the_404_of_a_bad_id_first_and_a_503_for_a_good_one() -> TestResult {
    let fx = fixture_options(&Options {
        mode: LoginMode::Password,
        ..default_options()
    })?;
    let id = seed(&fx, 1, RequestKind::Deployment, REQUESTER_NUMBER, AGE);
    for bad in seed_unusable(&fx) {
        assert_eq!(begin(&fx, &bad, REQUESTER_NUMBER).await?.status, StatusCode::NOT_FOUND, "{bad}");
        assert_eq!(complete(&fx, &bad, REQUESTER_NUMBER).await?.status, StatusCode::NOT_FOUND, "{bad}");
    }
    for reply in [begin(&fx, &id, REQUESTER_NUMBER).await?, complete(&fx, &id, REQUESTER_NUMBER).await?] {
        assert_eq!(
            (reply.status, code_of(&reply.json)),
            (StatusCode::SERVICE_UNAVAILABLE, Some("step_up_unavailable"))
        );
    }
    no_zitadel(&fx)
}


#[tokio::test]
async fn a_local_account_is_a_401_step_up_session_and_the_edge_ends_its_session() -> TestResult {
    let fx = fixture()?;
    let id = id_of(1);
    insert(&fx.fake, TENANT, seeded_row(&id, RequestKind::Deployment, LOCAL_USER, NOW - AGE));
    for (step, body) in [(Step::Begin, Vec::new()), (Step::Complete, good_assertion())] {
        let mut input = input_for(&fx, TENANT);
        input.caller.user = LOCAL_USER.to_owned();
        input.bearer = Some(token_of(LOCAL_NUMBER));
        let reply = step_up_flow(input, AccessKind::Deployment, step, Some(id.clone()), Body::from(body)).await;
        assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        reasons_of(&records_of(&fx, "remote_shell.access")?),
        ["step_up_session", "step_up_session"]
    );
    let routed = begin(&fx, &id, LOCAL_NUMBER).await?;
    assert_eq!((routed.status, code_of(&routed.json)), (StatusCode::UNAUTHORIZED, Some("unauthorized")));
    assert_eq!(proof_time(&fx, LOCAL_USER, &id), None);
    no_zitadel(&fx)
}


#[tokio::test]
async fn the_run_permission_is_needed_before_any_read() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Deployment, APPROVER_NUMBER, AGE);
    for number in [APPROVER_NUMBER, SECOND_NUMBER] {
        for reply in [begin(&fx, &id, number).await?, complete(&fx, &id, number).await?] {
            assert_eq!((reply.status, code_of(&reply.json)), (StatusCode::FORBIDDEN, Some("forbidden")));
        }
    }
    for path in [DEPLOYMENT_STEP_UP_BEGIN_PATH, DEPLOYMENT_STEP_UP_COMPLETE_PATH] {
        let anonymous = send_with(&fx.router, &path_of(path, &id), None, Vec::new(), (peer_v4(), &[])).await?;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    }
    let stranger = send_with(
        &fx.router,
        &path_of(DEPLOYMENT_STEP_UP_BEGIN_PATH, &id),
        Some(&token_of(u32::MAX)),
        Vec::new(),
        (peer_v4(), &[]),
    )
    .await?;
    assert_eq!(stranger.status, StatusCode::UNAUTHORIZED);
    assert_eq!(read_count(&fx), 0);
    no_zitadel(&fx)
}


#[tokio::test]
async fn a_begin_body_and_an_oversized_complete_body_are_refused_before_any_call() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Deployment, REQUESTER_NUMBER, AGE);
    let with_body = send(&fx, &path_of(DEPLOYMENT_STEP_UP_BEGIN_PATH, &id), REQUESTER_NUMBER, b"{}".to_vec()).await?;
    assert_eq!(with_body.status, StatusCode::BAD_REQUEST);
    let over = send(
        &fx,
        &path_of(DEPLOYMENT_STEP_UP_COMPLETE_PATH, &id),
        REQUESTER_NUMBER,
        vec![b'a'; OVERSIZED],
    )
    .await?;
    assert_eq!(over.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(read_count(&fx), 0);
    no_zitadel(&fx)
}
