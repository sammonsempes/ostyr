use crate::fixture::{
    default_options, fixture, fixture_options, other_tenant, Fixture, Options, ANALYST_NUMBER, COMMAND_APPROVER_NUMBER, NOW, OTHER_TENANT,
    POLICY_NUMBER, REQUESTER_NUMBER, SECOND_NUMBER, TENANT, UPDATER_NUMBER,
};
use crate::rows::{id_of, insert, seeded_row};
use crate::types::{TestError, TestResult};
use crate::zit::{calls_of, count_of, lock, CEREMONY_CAP, CHALLENGE};
use crate::{
    assertion_with, code_of, good_assertion, no_zitadel, path_of, peer_v4, read_count, reasons_of, records_of, seed, send, send_with, token_of,
    user_of, Reply, AGE, ATTEMPT_CAP, FLAGS_GOOD, FLOOD,
};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode};
use core_api::mfa_step_up::{mfa_proof_of, StepUpCaller, MAX_PROOFS_PER_SUBJECT};
use core_api::model::Requirement;
use core_api::zitadel_login::LoginMode;
use core_auth::random::os_random;
use core_auth::store::update_store_file;
use remote_shell::access_api::{access_requests_access, access_requests_document, COMMAND_APPROVE_PATH, COMMAND_PENDING_PATH};
use remote_shell::request::REQUEST_LIFETIME_SECONDS;
use remote_shell::request_model::{RequestKind, RequestRow, RequestState};
use remote_shell::step_up_api::{
    COMMAND_CHANGE_POLICY_STEP_UP_BEGIN_PATH, COMMAND_CHANGE_POLICY_STEP_UP_COMPLETE_PATH, COMMAND_UPDATE_STEP_UP_BEGIN_PATH,
    COMMAND_UPDATE_STEP_UP_COMPLETE_PATH, DEPLOYMENT_STEP_UP_BEGIN_PATH, DEPLOYMENT_STEP_UP_COMPLETE_PATH, DESKTOP_STEP_UP_BEGIN_PATH,
    DESKTOP_STEP_UP_COMPLETE_PATH, OP_STEP_UP_BEGIN, OP_STEP_UP_COMPLETE, SHELL_STEP_UP_BEGIN_PATH, SHELL_STEP_UP_COMPLETE_PATH, TARGET_INVALID,
};
use serde_json::{json, Value};
use tower::ServiceExt;


const OTHERS: usize = 2;


const USED: usize = 3;


const EXPIRED: usize = 4;


const FOREIGN: usize = 5;


const SHELL: usize = 6;


const DESKTOP: usize = 7;


const DEPLOYMENT: usize = 8;


const UNKNOWN: usize = 99;


const OVERSIZED: usize = 16_385;


const PAIR: usize = 2;


struct Pair {
    begin: &'static str,
    complete: &'static str,
    permission: &'static str,
    holder: u32,
}


const PAIRS: [Pair; PAIR] = [
    Pair {
        begin: COMMAND_UPDATE_STEP_UP_BEGIN_PATH,
        complete: COMMAND_UPDATE_STEP_UP_COMPLETE_PATH,
        permission: "command.update",
        holder: UPDATER_NUMBER,
    },
    Pair {
        begin: COMMAND_CHANGE_POLICY_STEP_UP_BEGIN_PATH,
        complete: COMMAND_CHANGE_POLICY_STEP_UP_COMPLETE_PATH,
        permission: "command.change_policy",
        holder: POLICY_NUMBER,
    },
];


const OTHER_KINDS: [(RequestKind, &str, &str); 3] = [
    (RequestKind::Shell, SHELL_STEP_UP_BEGIN_PATH, SHELL_STEP_UP_COMPLETE_PATH),
    (RequestKind::Desktop, DESKTOP_STEP_UP_BEGIN_PATH, DESKTOP_STEP_UP_COMPLETE_PATH),
    (RequestKind::Deployment, DEPLOYMENT_STEP_UP_BEGIN_PATH, DEPLOYMENT_STEP_UP_COMPLETE_PATH),
];


async fn begin(fx: &Fixture, pair: &Pair, id: &str, number: u32) -> Result<Reply, TestError> {
    send(fx, &path_of(pair.begin, id), number, Vec::new()).await
}


async fn complete(fx: &Fixture, pair: &Pair, id: &str, number: u32) -> Result<Reply, TestError> {
    send(fx, &path_of(pair.complete, id), number, good_assertion()).await
}


fn proof_time(fx: &Fixture, number: u32, id: &str) -> Option<i64> {
    let caller = StepUpCaller {
        tenant: TENANT.to_owned(),
        user: user_of(number),
        binding: None,
    };
    mfa_proof_of(&fx.state, &caller, id).map(|proof| proof.verified_at)
}


fn refused(reply: &Reply) -> (StatusCode, Option<&str>) {
    (reply.status, code_of(&reply.json))
}


#[tokio::test]
async fn a_begin_then_a_complete_proves_this_request_and_is_audited_as_a_command() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture()?;
        let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
        let started = begin(&fx, pair, &id, REQUESTER_NUMBER).await?;
        assert_eq!(started.status, StatusCode::OK, "{}", pair.begin);
        assert_eq!(started.json.get("request_id"), Some(&json!(id)));
        assert_eq!(started.json.pointer("/options/publicKey/challenge"), Some(&json!(CHALLENGE)));
        assert_eq!(proof_time(&fx, REQUESTER_NUMBER, &id), None);
        let done = complete(&fx, pair, &id, REQUESTER_NUMBER).await?;
        assert_eq!(done.status, StatusCode::OK, "{}", pair.complete);
        assert_eq!(done.json, json!({"request_id": id, "verified_at": "2027-01-15T08:00:00Z"}));
        assert!(started.no_store && done.no_store);
        assert_eq!(proof_time(&fx, REQUESTER_NUMBER, &id), Some(NOW));
        let access = records_of(&fx, "remote_shell.access")?;
        let parameters: Vec<Value> = access.iter().filter_map(|record| record.get("parameters").cloned()).collect();
        assert_eq!(
            parameters,
            [
                json!({"op": OP_STEP_UP_BEGIN, "kind": "command", "reason": "ok"}),
                json!({"op": OP_STEP_UP_COMPLETE, "kind": "command", "reason": "ok"}),
            ]
        );
        assert!(access.iter().all(|record| record.get("target") == Some(&json!(id))));
        assert_eq!(reasons_of(&records_of(&fx, "auth.step_up")?), ["begun", "verified"]);
    }
    Ok(())
}


#[tokio::test]
async fn a_completed_ceremony_cannot_be_replayed() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture()?;
        let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
        begin(&fx, pair, &id, REQUESTER_NUMBER).await?;
        assert_eq!(complete(&fx, pair, &id, REQUESTER_NUMBER).await?.status, StatusCode::OK);
        let replay = complete(&fx, pair, &id, REQUESTER_NUMBER).await?;
        assert_eq!(refused(&replay), (StatusCode::FORBIDDEN, Some("step_up_refused")));
        assert_eq!(count_of(&fx.zit, "PATCH"), 1);
    }
    Ok(())
}


#[tokio::test]
async fn a_second_begin_replaces_the_first_ceremony_and_leaves_one_proof() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture()?;
        let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
        begin(&fx, pair, &id, REQUESTER_NUMBER).await?;
        assert_eq!(begin(&fx, pair, &id, REQUESTER_NUMBER).await?.status, StatusCode::OK);
        assert_eq!(count_of(&fx.zit, "POST"), PAIR);
        assert_eq!(complete(&fx, pair, &id, REQUESTER_NUMBER).await?.status, StatusCode::OK);
        let patched: Vec<String> = calls_of(&fx.zit).into_iter().filter(|call| call.starts_with("PATCH")).collect();
        assert_eq!(patched, ["PATCH /v2/sessions/1001"]);
        let second = complete(&fx, pair, &id, REQUESTER_NUMBER).await?;
        assert_eq!(refused(&second), (StatusCode::FORBIDDEN, Some("step_up_refused")));
    }
    Ok(())
}


#[tokio::test]
async fn a_ceremony_of_another_kind_never_completes_a_command_request_nor_the_reverse() -> TestResult {
    for pair in &PAIRS {
        for (kind, other_begin, other_complete) in OTHER_KINDS {
            let fx = fixture()?;
            let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
            let other = seed(&fx, OTHERS, kind, REQUESTER_NUMBER, AGE);
            let started = send(&fx, &path_of(other_begin, &other), REQUESTER_NUMBER, Vec::new()).await?;
            assert_eq!(started.status, StatusCode::OK, "{other_begin}");
            let crossed = complete(&fx, pair, &id, REQUESTER_NUMBER).await?;
            assert_eq!(refused(&crossed), (StatusCode::FORBIDDEN, Some("step_up_refused")));
            let done = send(&fx, &path_of(other_complete, &other), REQUESTER_NUMBER, good_assertion()).await?;
            assert_eq!(done.status, StatusCode::OK);
            assert_eq!(proof_time(&fx, REQUESTER_NUMBER, &id), None);

            let back = fixture()?;
            seed(&back, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
            seed(&back, OTHERS, kind, REQUESTER_NUMBER, AGE);
            assert_eq!(begin(&back, pair, &id, REQUESTER_NUMBER).await?.status, StatusCode::OK);
            let reversed = send(&back, &path_of(other_complete, &other), REQUESTER_NUMBER, good_assertion()).await?;
            assert_eq!(refused(&reversed), (StatusCode::FORBIDDEN, Some("step_up_refused")));
            assert_eq!(proof_time(&back, REQUESTER_NUMBER, &other), None);
            assert_eq!(count_of(&back.zit, "PATCH"), 0);
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_command_id_is_the_same_404_on_the_routes_of_the_other_kinds() -> TestResult {
    let fx = fixture()?;
    let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
    for (_kind, other_begin, other_complete) in OTHER_KINDS {
        let unknown = send(&fx, &path_of(other_begin, &id_of(UNKNOWN)), REQUESTER_NUMBER, Vec::new()).await?;
        for (path, body) in [(other_begin, Vec::new()), (other_complete, good_assertion())] {
            let reply = send(&fx, &path_of(path, &id), REQUESTER_NUMBER, body).await?;
            assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(reply.bytes, unknown.bytes, "{path}");
        }
    }
    no_zitadel(&fx)
}


fn seed_unusable(fx: &Fixture) -> Vec<String> {
    let mine = user_of(REQUESTER_NUMBER);
    insert(
        &fx.fake,
        TENANT,
        RequestRow {
            state: RequestState::Used,
            ..seeded_row(&id_of(USED), RequestKind::Command, &mine, NOW - AGE)
        },
    );
    insert(
        &fx.fake,
        OTHER_TENANT,
        seeded_row(&id_of(FOREIGN), RequestKind::Command, &mine, NOW - AGE),
    );
    vec![
        seed(fx, OTHERS, RequestKind::Command, SECOND_NUMBER, AGE),
        id_of(USED),
        seed(fx, EXPIRED, RequestKind::Command, REQUESTER_NUMBER, REQUEST_LIFETIME_SECONDS),
        id_of(FOREIGN),
        seed(fx, SHELL, RequestKind::Shell, REQUESTER_NUMBER, AGE),
        seed(fx, DESKTOP, RequestKind::Desktop, REQUESTER_NUMBER, AGE),
        seed(fx, DEPLOYMENT, RequestKind::Deployment, REQUESTER_NUMBER, AGE),
        "NOT-AN-ID".to_owned(),
    ]
}


#[tokio::test]
async fn every_unusable_id_is_the_same_404_on_both_steps_with_no_zitadel_session() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture()?;
        let unknown = begin(&fx, pair, &id_of(UNKNOWN), REQUESTER_NUMBER).await?;
        assert_eq!(refused(&unknown), (StatusCode::NOT_FOUND, Some("not_found")));
        for id in seed_unusable(&fx) {
            for reply in [
                begin(&fx, pair, &id, REQUESTER_NUMBER).await?,
                complete(&fx, pair, &id, REQUESTER_NUMBER).await?,
            ] {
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
        no_zitadel(&fx)?;
    }
    Ok(())
}


#[tokio::test]
async fn a_malformed_id_is_refused_before_any_read() -> TestResult {
    let good = id_of(1);
    let short: String = good.chars().skip(1).collect();
    let malformed = [short, format!("{good}0"), "A".repeat(good.len()), "%2e%2e".to_owned(), "%ff".to_owned()];
    for pair in &PAIRS {
        let fx = fixture()?;
        for id in &malformed {
            for reply in [
                begin(&fx, pair, id, REQUESTER_NUMBER).await?,
                complete(&fx, pair, id, REQUESTER_NUMBER).await?,
            ] {
                assert_eq!(refused(&reply), (StatusCode::NOT_FOUND, Some("not_found")), "{id}");
            }
        }
        assert_eq!(read_count(&fx), 0);
        no_zitadel(&fx)?;
    }
    Ok(())
}


#[tokio::test]
async fn another_tenants_server_does_not_find_the_request() -> TestResult {
    for pair in &PAIRS {
        let acme = fixture()?;
        let globex = other_tenant(&acme.fake)?;
        let id = seed(&acme, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
        for reply in [
            begin(&globex, pair, &id, REQUESTER_NUMBER).await?,
            complete(&globex, pair, &id, REQUESTER_NUMBER).await?,
        ] {
            assert_eq!(refused(&reply), (StatusCode::NOT_FOUND, Some("not_found")));
        }
        no_zitadel(&globex)?;
    }
    Ok(())
}


#[tokio::test]
async fn each_pair_needs_the_right_of_its_own_order_before_any_read() -> TestResult {
    let [update, policy] = &PAIRS;
    for (held, denied) in [(update, policy), (policy, update)] {
        let fx = fixture()?;
        let id = seed(&fx, 1, RequestKind::Command, held.holder, AGE);
        for reply in [
            begin(&fx, denied, &id, held.holder).await?,
            complete(&fx, denied, &id, held.holder).await?,
        ] {
            assert_eq!(refused(&reply), (StatusCode::FORBIDDEN, Some("forbidden")), "{}", denied.begin);
        }
        assert_eq!(read_count(&fx), 0);
        no_zitadel(&fx)?;
        assert_eq!(begin(&fx, held, &id, held.holder).await?.status, StatusCode::OK);
        assert_eq!(complete(&fx, held, &id, held.holder).await?.status, StatusCode::OK);
        assert_eq!(proof_time(&fx, held.holder, &id), Some(NOW));
    }
    Ok(())
}


#[tokio::test]
async fn the_approve_and_request_rights_an_analyst_and_no_token_never_reach_the_register() -> TestResult {
    let fx = fixture()?;
    for (index, number) in [COMMAND_APPROVER_NUMBER, ANALYST_NUMBER].into_iter().enumerate() {
        let id = seed(&fx, index + 1, RequestKind::Command, number, AGE);
        for pair in &PAIRS {
            for reply in [begin(&fx, pair, &id, number).await?, complete(&fx, pair, &id, number).await?] {
                assert_eq!(refused(&reply), (StatusCode::FORBIDDEN, Some("forbidden")), "{number}");
            }
        }
    }
    for path in PAIRS.iter().flat_map(|pair| [pair.begin, pair.complete]) {
        let anonymous = send_with(&fx.router, &path_of(path, &id_of(1)), None, Vec::new(), (peer_v4(), &[])).await?;
        assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    assert_eq!(read_count(&fx), 0);
    no_zitadel(&fx)
}


#[test]
fn each_command_step_up_rule_names_the_right_of_the_order_and_is_sensitive() -> TestResult {
    let table = access_requests_access();
    for pair in &PAIRS {
        for path in [pair.begin, pair.complete] {
            let rule = table.get(&format!("POST {path}")).ok_or("no rule")?;
            assert_eq!(rule.requirement, Requirement::Permission(pair.permission.to_owned()), "{path}");
            assert!(rule.sensitive, "{path}");
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_right_removed_between_begin_and_complete_is_a_403_and_leaves_no_proof() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture()?;
        let id = seed(&fx, 1, RequestKind::Command, pair.holder, AGE);
        assert_eq!(begin(&fx, pair, &id, pair.holder).await?.status, StatusCode::OK);
        let reads = read_count(&fx);
        update_store_file(&fx.dir.path().join("accounts.json"), os_random, |stored, _| {
            stored.values_mut().for_each(|account| account.roles.clear());
            Ok(())
        })?
        .saved?;
        let late = complete(&fx, pair, &id, pair.holder).await?;
        assert_eq!(refused(&late), (StatusCode::FORBIDDEN, Some("forbidden")));
        assert_eq!(read_count(&fx), reads);
        assert_eq!(count_of(&fx.zit, "PATCH"), 0);
        assert_eq!(proof_time(&fx, pair.holder, &id), None);
    }
    Ok(())
}


#[tokio::test]
async fn a_request_used_between_begin_and_complete_is_a_404_before_the_assertion_leaves() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture()?;
        let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
        begin(&fx, pair, &id, REQUESTER_NUMBER).await?;
        let sent = calls_of(&fx.zit).len();
        fx.fake
            .rows
            .lock()
            .map_err(|_poisoned| "poisoned")?
            .iter_mut()
            .for_each(|stored| stored.row.state = RequestState::Used);
        assert_eq!(complete(&fx, pair, &id, REQUESTER_NUMBER).await?.status, StatusCode::NOT_FOUND);
        assert_eq!(calls_of(&fx.zit).len(), sent);
    }
    Ok(())
}


#[tokio::test]
async fn an_assertion_with_another_origin_is_refused_before_zitadel() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture()?;
        let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
        begin(&fx, pair, &id, REQUESTER_NUMBER).await?;
        let foreign = assertion_with(CHALLENGE, "https://evil.example", FLAGS_GOOD);
        let reply = send(&fx, &path_of(pair.complete, &id), REQUESTER_NUMBER, foreign).await?;
        assert_eq!(refused(&reply), (StatusCode::FORBIDDEN, Some("step_up_refused")));
        assert_eq!(count_of(&fx.zit, "PATCH"), 0);
        assert_eq!(proof_time(&fx, REQUESTER_NUMBER, &id), None);
    }
    Ok(())
}


#[tokio::test]
async fn the_attempts_of_one_request_and_the_open_ceremonies_are_capped() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture()?;
        let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
        for _attempt in 0..ATTEMPT_CAP {
            assert_eq!(begin(&fx, pair, &id, REQUESTER_NUMBER).await?.status, StatusCode::OK);
        }
        let sixth = begin(&fx, pair, &id, REQUESTER_NUMBER).await?;
        assert_eq!(refused(&sixth), (StatusCode::TOO_MANY_REQUESTS, Some("too_many_attempts")));

        let flooded = fixture()?;
        for number in 1..=FLOOD {
            let next = seed(&flooded, number, RequestKind::Command, REQUESTER_NUMBER, AGE);
            let reply = begin(&flooded, pair, &next, REQUESTER_NUMBER).await?;
            let expected = if number <= CEREMONY_CAP {
                (StatusCode::OK, None)
            } else {
                (StatusCode::TOO_MANY_REQUESTS, Some("too_many_ceremonies"))
            };
            assert_eq!(refused(&reply), expected, "{number}");
        }
        assert_eq!(count_of(&flooded.zit, "POST"), CEREMONY_CAP);
    }
    Ok(())
}


#[tokio::test]
async fn a_ninth_proof_of_one_user_is_a_429_across_both_pairs() -> TestResult {
    let fx = fixture()?;
    for (number, pair) in (1..=MAX_PROOFS_PER_SUBJECT + 1).zip(PAIRS.iter().cycle()) {
        let id = seed(&fx, number, RequestKind::Command, REQUESTER_NUMBER, AGE);
        lock(&fx.zit.signatures).clear();
        assert_eq!(begin(&fx, pair, &id, REQUESTER_NUMBER).await?.status, StatusCode::OK, "{number}");
        let reply = complete(&fx, pair, &id, REQUESTER_NUMBER).await?;
        let expected = if number <= MAX_PROOFS_PER_SUBJECT {
            (StatusCode::OK, None)
        } else {
            (StatusCode::TOO_MANY_REQUESTS, Some("proofs_full"))
        };
        assert_eq!(refused(&reply), expected, "{number}");
        assert_eq!(proof_time(&fx, REQUESTER_NUMBER, &id).is_some(), number <= MAX_PROOFS_PER_SUBJECT);
    }
    Ok(())
}


#[tokio::test]
async fn password_mode_answers_the_404_of_a_bad_id_first_and_a_503_for_a_good_one() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture_options(&Options {
            mode: LoginMode::Password,
            ..default_options()
        })?;
        let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
        for bad in seed_unusable(&fx) {
            assert_eq!(begin(&fx, pair, &bad, REQUESTER_NUMBER).await?.status, StatusCode::NOT_FOUND, "{bad}");
            assert_eq!(complete(&fx, pair, &bad, REQUESTER_NUMBER).await?.status, StatusCode::NOT_FOUND, "{bad}");
        }
        for reply in [
            begin(&fx, pair, &id, REQUESTER_NUMBER).await?,
            complete(&fx, pair, &id, REQUESTER_NUMBER).await?,
        ] {
            assert_eq!(refused(&reply), (StatusCode::SERVICE_UNAVAILABLE, Some("step_up_unavailable")));
        }
        no_zitadel(&fx)?;
    }
    Ok(())
}


#[tokio::test]
async fn a_begin_body_and_an_oversized_complete_body_are_refused_before_any_call() -> TestResult {
    for pair in &PAIRS {
        let fx = fixture()?;
        let id = seed(&fx, 1, RequestKind::Command, REQUESTER_NUMBER, AGE);
        let with_body = send(&fx, &path_of(pair.begin, &id), REQUESTER_NUMBER, b"{}".to_vec()).await?;
        assert_eq!(with_body.status, StatusCode::BAD_REQUEST);
        let over = send(&fx, &path_of(pair.complete, &id), REQUESTER_NUMBER, vec![b'a'; OVERSIZED]).await?;
        assert_eq!(over.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(read_count(&fx), 0);
        no_zitadel(&fx)?;
    }
    Ok(())
}


#[tokio::test]
async fn the_approve_and_pending_routes_still_answer_beside_the_fixed_segments() -> TestResult {
    let fx = fixture()?;
    for id in [id_of(1), "update".to_owned(), "change_policy".to_owned()] {
        let reply = send(&fx, &path_of(COMMAND_APPROVE_PATH, &id), COMMAND_APPROVER_NUMBER, Vec::new()).await?;
        assert_eq!(refused(&reply), (StatusCode::NOT_FOUND, Some("not_found")), "{id}");
    }
    let approvals = records_of(&fx, "remote_shell.access")?;
    assert!(approvals.iter().all(|record| record.pointer("/parameters/op") == Some(&json!("approve"))));
    assert_eq!(approvals.len(), PAIR + 1);
    let mut listing = Request::builder()
        .uri(COMMAND_PENDING_PATH)
        .header("authorization", format!("Bearer {}", token_of(COMMAND_APPROVER_NUMBER)))
        .body(Body::empty())?;
    listing.extensions_mut().insert(ConnectInfo(peer_v4()));
    let listed = fx.router.clone().oneshot(listing).await?;
    assert_eq!(listed.status(), StatusCode::OK);
    no_zitadel(&fx)
}


#[test]
fn the_document_holds_the_four_paths() -> TestResult {
    let document = access_requests_document();
    for path in PAIRS.iter().flat_map(|pair| [pair.begin, pair.complete]) {
        let item = document.paths.paths.get(path);
        assert!(item.is_some_and(|found| found.post.is_some()), "{path}");
    }
    Ok(())
}
