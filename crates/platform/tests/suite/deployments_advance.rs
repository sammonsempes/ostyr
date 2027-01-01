use crate::commands_site::{capture, logged};
use crate::deployments_site::{
    advance_body, advance_while, audit_lines, code_of, confirm, confirmed_advance, digest_in, digest_now, example_with, held, locked, log_of,
    order_of, parsed, prove, send, set_file, set_roles, site, site_in, states_of, token_of, used, user_of, Site, ADVANCE, ANALYST, DEPLOYER, EXAMPLE,
    NAME, NOW, ORDER_LIFETIME, OTHER_DEPLOYER, POOL, READER, REQUEST, SECOND_REQUEST,
};
use crate::fixture::call;
use crate::types::{IssueOutcome, RequestCase, TestError, TestResult};
use axum::body::{Body, Bytes};
use axum::extract::{Path as UrlPath, RawQuery, State};
use axum::Extension;
use command_issue::error::IssueError;
use command_issue::issue::{IssueAction, Issued};
use command_issue::order::PublishRefusal;
use core_api::mfa_step_up::STEP_UP_PROOF_SECONDS;
use core_api::model::{Authenticated, RequestId};
use core_api::zitadel_login::LoginMode;
use core_pg::settings::MAX_DEADLINE_SECS;
use patch_rollout::types::DeploymentFile;
use platform::commands::{refusal_of, NO_KEY};
use platform::deployments::{advance_endpoint, BAD_REQUEST as MALFORMED};
use platform::deployments_advance::{
    advance_parameters, denied, issue_failure, mfa_word, numbers_of, plan_of, prefix_of, request_refusal, target_of, AdvanceView,
    ADVANCE_BUDGET_SECONDS, ADVANCE_DECLARED_KEYS, DEPLOY_MFA_MAX_AGE_SECONDS, ISSUING_GRACE_SECONDS, MAX_ISSUE_PER_ADVANCE,
};
use platform::deployments_outcome::SettleReport;
use platform::deployments_store::StartCaps;
use remote_shell::error::{RequestError, StoreError};
use remote_shell::open::{OpenRefusal, MAX_CLOCK_SKEW_SECONDS};
use remote_shell::policy::{policy_of, ValidatedPolicy};
use remote_shell::request::REQUEST_LIFETIME_SECONDS;
use serde_json::{json, Value};
use siem_ingest::nats_settings::LIMIT_NATS_MS;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;


const HANG_GUARD: Duration = Duration::from_secs(30);


const OK: u16 = 200;


const BAD_REQUEST: u16 = 400;


const UNAUTHORIZED: u16 = 401;


const FORBIDDEN: u16 = 403;


const NOT_FOUND: u16 = 404;


const CONFLICT: u16 = 409;


const TOO_LARGE: u16 = 413;


const TOO_MANY: u16 = 429;


const ERROR: u16 = 500;


const UNAVAILABLE: u16 = 503;


const TWO: usize = 2;


const THREE: usize = 3;


const ISSUE_CASES: usize = 9;


const REQUEST_CASES: usize = 8;


const YOUNG: i64 = 10;


const BEFORE_REQUEST: i64 = 11;


const BEYOND_SKEW: i64 = 6;


const REQUEST_AGE: i64 = 600;


const ROOM: i64 = 10;


const SOAK_SECONDS: i64 = 3_600;


const SETTLE_SECONDS: u32 = 30;


const SEQUENCE: u64 = 7;


const FIRST_SEQUENCE: i64 = 101;


const SECOND_SEQUENCE: i64 = 102;


const MILLIS: u64 = 1_000;


const DIGEST_CHARS: usize = 64;


const TAKEN: usize = 2;


const OVER_CAP: usize = 3;


const OVER_BODY_LIMIT: usize = 1_025;


const OVER_LONG_NAME: usize = 65;


pub fn names(body: &Value, field: &str) -> Vec<String> {
    body.get(field)
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |list| list.iter().filter_map(Value::as_str).map(str::to_owned).collect())
}


pub fn issues(site: &Site) -> Vec<String> {
    log_of(site).into_iter().filter(|line| line.starts_with("issue ")).collect()
}


fn sql_free(site: &Site) -> bool {
    log_of(site).is_empty()
}


/// Nothing was ordered, the confirmation still stands and the refusal is audited with its reason.
pub fn refused_unburnt(site: &Site, id: &str, reason: &str) -> TestResult {
    assert!(issues(site).is_empty(), "{:?}", log_of(site));
    assert!(!used(site, id));
    let last = audit_lines(site, "deployment.advance")?.pop().ok_or("no record")?.to_string();
    assert!(last.contains(&format!("\"{reason}\"")) && last.contains("denied"), "{reason}: {last}");
    Ok(())
}


/// A file whose first wave holds `count` devices.
pub fn wide(count: usize) -> Result<DeploymentFile, TestError> {
    let devices: String = (0..count).map(|index| format!("          - dev-{index:03}\n")).collect();
    parsed(&format!(
        "tenant: acme\ndeployments:\n  - name: nginx-security\n    manager: apt\n    package: nginx\n    version: 1.2.3\n    waves:\n      - devices:\n{devices}"
    ))
}


#[tokio::test]
async fn an_advance_orders_exactly_the_first_wave_each_row_before_its_order_and_the_confirmation_before_both() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(status, OK, "{body}");
    assert_eq!(
        body,
        json!({
            "digest": digest, "issued": ["pilot-1", "pilot-2"], "deferred": [], "absent": [], "failed": [], "already_taken": [], "stopped": null, "stopped_by": null,
            "settled_succeeded": [], "settled_failed": [], "waiting": 0, "unread": 0, "outcome_unreadable": 0, "raced": 0, "closed": 0
        })
    );
    assert_eq!(
        log_of(&site),
        [
            "read",
            "open",
            "older",
            "late",
            "run",
            "presence 2",
            "consume",
            "start pilot-1",
            "issue pilot-1",
            "issued pilot-1",
            "start pilot-2",
            "issue pilot-2",
            "issued pilot-2"
        ]
    );
    let rows = locked(&site.world.rows).clone();
    assert!(rows.iter().all(|row| row.state == "issued"
        && row.digest == digest
        && row.deployment == NAME
        && row.tenant == "acme"
        && row.started_at == NOW));
    assert_eq!(
        rows.iter().filter_map(|row| row.sequence).collect::<Vec<_>>(),
        [FIRST_SEQUENCE, SECOND_SEQUENCE]
    );
    assert_eq!(*locked(&site.world.file_reads), 1 + rows.len());
    let actions = locked(&site.world.actions).clone();
    assert!(actions.iter().all(|action| *action
        == IssueAction::DeployPackage {
            manager: agent_command::model::PackageManager::Apt,
            package: "nginx".to_owned(),
            version: "1.26.3-3+deb13u1".to_owned(),
            service: Some("nginx.service".to_owned()),
            settle_seconds: SETTLE_SECONDS,
        }));
    Ok(())
}


pub fn last_record(site: &Site, action: &str) -> Result<Value, TestError> {
    Ok(audit_lines(site, action)?.pop().ok_or("no record")?)
}


pub fn field<'held>(record: &'held Value, key: &str) -> Option<&'held str> {
    record.pointer(&format!("/parameters/{key}")).and_then(Value::as_str)
}


/// Every field a caller of the append fills, beside those of the request record of the same call.
fn assert_envelope(site: &Site, record: &Value, target: &str, outcome: &str) -> TestResult {
    let request = last_record(site, "api.request")?;
    for key in ["timestamp", "request_id"] {
        assert_eq!(record.get(key), request.get(key), "{key}");
        assert!(record.get(key).and_then(Value::as_str).is_some_and(|held| !held.is_empty()), "{key}");
    }
    let identity = site.state.identity.load_full();
    for (key, value) in [
        ("actor_kind", json!("user")),
        ("actor_id", json!(user_of(DEPLOYER))),
        ("tenant", json!("acme")),
        ("module", json!(identity.module)),
        ("action", json!("deployment.advance")),
        ("target", json!(target)),
        ("outcome", json!(outcome)),
        ("justification", Value::Null),
    ] {
        assert_eq!(record.get(key), Some(&value), "{key}: {record}");
    }
    Ok(())
}


#[tokio::test]
async fn the_record_names_the_install_the_devices_in_order_and_the_request() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    let file_digest = parsed(EXAMPLE)?.file_digest;
    assert_ne!(prefix_of(&file_digest), prefix_of(&digest));
    confirmed_advance(&site, REQUEST).await?;
    let records = audit_lines(&site, "deployment.advance")?;
    assert_eq!(records.len(), 1);
    let record = records.first().ok_or("no record")?;
    assert_eq!(
        record.get("parameters"),
        Some(&json!({
            "deployment": NAME,
            "deployment_request": REQUEST,
            "entry_digest": prefix_of(&digest),
            "file_digest": prefix_of(&file_digest),
            "manager": "apt",
            "package": "nginx",
            "version": "1.26.3-3+deb13u1",
            "service": "nginx.service",
            "issued": "2",
            "devices": "pilot-1,pilot-2",
            "deferred": "0",
            "absent": "",
            "failed": "",
            "already_taken": "0",
            "stopped": "-",
            "stopped_by": "-",
            "settled_succeeded": "",
            "settled_failed": "",
            "waiting": "0",
            "unread": "0",
            "outcome_unreadable": "0",
            "raced": "0",
            "closed": "0",
            "closed_orders": "",
        }))
    );
    assert_envelope(&site, record, NAME, "success")
}


#[tokio::test]
async fn a_record_of_an_entry_without_a_service_or_with_nothing_to_order_says_so() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, "7zip")?;
    confirm(&site, REQUEST, DEPLOYER, "7zip", &digest)?;
    let (status, body) = send(
        &site,
        "POST",
        "/deployments/7zip/advance",
        Some(DEPLOYER),
        &advance_body(&digest, REQUEST),
    )
    .await?;
    assert_eq!(status, OK, "{body}");
    let record = last_record(&site, "deployment.advance")?;
    assert_eq!(
        (field(&record, "manager"), field(&record, "package"), field(&record, "service")),
        (Some("winget"), Some("7zip.7zip"), Some("-"))
    );
    assert_envelope(&site, &record, "7zip", "success")?;

    let waiting = crate::deployments_site::site()?;
    confirmed_advance(&waiting, REQUEST).await?;
    confirmed_advance(&waiting, SECOND_REQUEST).await?;
    let second = last_record(&waiting, "deployment.advance")?;
    assert_eq!(
        (field(&second, "stopped"), field(&second, "issued"), field(&second, "devices")),
        (Some("waiting"), Some("0"), Some(""))
    );
    assert_envelope(&waiting, &second, NAME, "success")
}


#[tokio::test]
async fn a_call_whose_only_failure_is_a_full_agent_is_recorded_as_a_failure() -> TestResult {
    let site = site()?;
    let mut elsewhere = held("pilot-1", "issued", None, &"0".repeat(DIGEST_CHARS));
    elsewhere.deployment = "other".to_owned();
    *locked(&site.world.rows) = vec![elsewhere];
    *locked(&site.world.caps) = StartCaps { rows: ROOM, device: 1 };
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!((status, body.get("stopped")), (OK, Some(&Value::Null)));
    let record = last_record(&site, "deployment.advance")?;
    assert_eq!(
        (field(&record, "failed"), field(&record, "devices"), field(&record, "stopped")),
        (Some("agent_unconfirmed_full:pilot-1"), Some("pilot-2"), Some("-"))
    );
    assert_envelope(&site, &record, NAME, "failure")
}


#[tokio::test]
async fn two_devices_at_the_agent_cap_are_both_named_in_order_with_their_reasons() -> TestResult {
    let site = site()?;
    let rows = ["pilot-1", "pilot-2"].map(|device| {
        let mut elsewhere = held(device, "issued", None, &"0".repeat(DIGEST_CHARS));
        elsewhere.deployment = "other".to_owned();
        elsewhere
    });
    *locked(&site.world.rows) = rows.into();
    *locked(&site.world.caps) = StartCaps { rows: ROOM, device: 1 };
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(status, OK, "{body}");
    assert_eq!(
        body.get("failed"),
        Some(&json!([
            {"device": "pilot-1", "reason": "agent_unconfirmed_full"},
            {"device": "pilot-2", "reason": "agent_unconfirmed_full"},
        ]))
    );
    assert!(issues(&site).is_empty(), "{:?}", log_of(&site));
    let record = last_record(&site, "deployment.advance")?;
    assert_eq!(
        field(&record, "failed"),
        Some("agent_unconfirmed_full:pilot-1,agent_unconfirmed_full:pilot-2")
    );
    assert_envelope(&site, &record, NAME, "failure")
}


#[tokio::test]
async fn the_record_counts_the_already_taken_apart_from_the_deferred() -> TestResult {
    let site = site()?;
    set_file(&site, Some(wide(MAX_ISSUE_PER_ADVANCE + OVER_CAP)?));
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let gate = Arc::new(Semaphore::new(0));
    *locked(&site.world.gate) = Some(Arc::clone(&gate));
    let router = site.router.clone();
    let token = token_of(DEPLOYER);
    let body = advance_body(&digest, REQUEST);
    let running = tokio::spawn(async move {
        let response = call(&router, "POST", ADVANCE, Some(&token), Body::from(body))
            .await
            .map_err(|error| error.to_string())?;
        crate::fixture::body_json(response).await.map_err(|error| error.to_string())
    });
    timeout(HANG_GUARD, site.world.entered.acquire()).await??.forget();
    locked(&site.world.rows).extend(["dev-001", "dev-002"].map(|device| held(device, "issued", None, &digest)));
    *locked(&site.world.gate) = None;
    gate.add_permits(1);
    let answer = timeout(HANG_GUARD, running).await???;
    assert_eq!(names(&answer, "already_taken"), ["dev-001", "dev-002"]);
    assert_eq!(names(&answer, "deferred").len(), OVER_CAP);
    let record = last_record(&site, "deployment.advance")?;
    let issued = (MAX_ISSUE_PER_ADVANCE - TAKEN).to_string();
    assert_eq!(
        (field(&record, "already_taken"), field(&record, "deferred"), field(&record, "issued")),
        (Some("2"), Some("3"), Some(issued.as_str()))
    );
    Ok(())
}


#[tokio::test]
async fn a_denial_record_holds_only_what_was_accepted_of_the_call() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    let good = advance_body(&digest, REQUEST);
    for (path, body, target, parameters) in [
        (
            ADVANCE,
            good.as_str(),
            NAME,
            json!({"reason": "no_request", "deployment": NAME, "deployment_request": REQUEST}),
        ),
        (ADVANCE, "{}", NAME, json!({"reason": "bad_request", "deployment": NAME})),
        (
            "/deployments/a%2Fb/advance",
            good.as_str(),
            "<invalid>",
            json!({"reason": "bad_request", "deployment_request": REQUEST}),
        ),
    ] {
        send(&site, "POST", path, Some(DEPLOYER), body).await?;
        let record = last_record(&site, "deployment.advance")?;
        assert_eq!(record.get("parameters"), Some(&parameters), "{path} {body}");
        assert_envelope(&site, &record, target, "denied")?;
    }
    Ok(())
}


#[tokio::test]
async fn both_stored_times_of_an_order_are_the_ones_it_was_signed_with() -> TestResult {
    let signed = (Some(NOW), Some(NOW + i64::try_from(ORDER_LIFETIME)?));
    for unconfirmed in [false, true] {
        let site = site()?;
        if unconfirmed {
            locked(&site.world.outcomes).insert("pilot-1".to_owned(), |order| IssueError::Publish {
                issued: Box::new(order),
                refusal: PublishRefusal::TimedOut,
            });
        }
        confirmed_advance(&site, REQUEST).await?;
        let row = locked(&site.world.rows).first().cloned().ok_or("no row")?;
        assert_eq!((row.issued_at, row.expires_at), signed, "{unconfirmed}");
        assert_eq!((row.sequence, row.started_at), (Some(FIRST_SEQUENCE), NOW));
        assert_eq!(row.reason.as_deref(), unconfirmed.then_some("publish_unconfirmed"));
    }
    Ok(())
}


#[tokio::test]
async fn a_request_made_exactly_the_clock_skew_ahead_still_confirms() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let ahead = NOW + MAX_CLOCK_SKEW_SECONDS;
    locked(&site.world.requests).iter_mut().for_each(|cells| cells.created_at = ahead);
    prove(&site, REQUEST, DEPLOYER, ahead)?;
    let (status, body) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
    assert_eq!(status, OK, "{body}");
    assert_eq!(names(&body, "issued"), ["pilot-1", "pilot-2"]);
    Ok(())
}


#[tokio::test]
async fn a_second_confirmation_orders_nothing_more_and_a_used_one_is_refused() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirmed_advance(&site, REQUEST).await?;
    let (status, body) = confirmed_advance(&site, SECOND_REQUEST).await?;
    assert_eq!((status, body.get("stopped").and_then(Value::as_str)), (OK, Some("waiting")));
    assert!(names(&body, "issued").is_empty());
    assert_eq!(issues(&site), ["issue pilot-1", "issue pilot-2"]);
    prove(&site, REQUEST, DEPLOYER, NOW)?;
    let (again, refused) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
    assert_eq!((again, code_of(&refused)), (NOT_FOUND, "request_not_available"));
    let last = audit_lines(&site, "deployment.advance")?.pop().ok_or("no record")?.to_string();
    assert!(last.contains("request_used"), "{last}");
    assert_eq!(issues(&site).len(), TWO);
    Ok(())
}


#[tokio::test]
async fn the_proof_leaves_with_the_confirmation_it_was_made_for() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirmed_advance(&site, REQUEST).await?;
    for cells in locked(&site.world.requests).iter_mut() {
        cells.used = false;
    }
    let (status, body) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
    assert_eq!((status, code_of(&body)), (FORBIDDEN, "mfa_missing"));
    Ok(())
}


#[tokio::test]
async fn a_soaking_wave_a_complete_run_and_an_open_second_wave_are_told_apart() -> TestResult {
    for (soak_over, rest, word, ordered) in [
        (false, false, Some("soaking"), 0),
        (true, false, None, THREE),
        (true, true, Some("complete"), 0),
    ] {
        let site = site()?;
        let digest = digest_now(&site, NAME)?;
        let mut rows = vec![held("pilot-1", "succeeded", None, &digest), held("pilot-2", "succeeded", None, &digest)];
        if rest {
            rows.extend(["srv-1", "srv-2", "srv-3"].map(|device| held(device, "succeeded", None, &digest)));
        }
        if soak_over {
            rows.iter_mut().for_each(|row| row.finished_at = Some(NOW - SOAK_SECONDS));
        }
        *locked(&site.world.rows) = rows;
        let (status, body) = confirmed_advance(&site, REQUEST).await?;
        assert_eq!(status, OK);
        assert_eq!(body.get("stopped").and_then(Value::as_str), word);
        assert_eq!(names(&body, "issued").len(), ordered);
        assert!(used(&site, REQUEST));
    }
    Ok(())
}


#[tokio::test]
async fn a_changed_entry_is_a_new_run_and_a_change_beside_it_is_not() -> TestResult {
    let site = site()?;
    let before = digest_now(&site, NAME)?;
    confirmed_advance(&site, REQUEST).await?;
    set_file(&site, Some(example_with("24.09", "24.10")?));
    assert_eq!(digest_now(&site, NAME)?, before);
    let (_status, waiting) = confirmed_advance(&site, SECOND_REQUEST).await?;
    assert_eq!(waiting.get("stopped").and_then(Value::as_str), Some("waiting"));
    set_file(&site, Some(example_with("1.26.3-3+deb13u1", "1.26.4")?));
    let after = digest_now(&site, NAME)?;
    assert_ne!(after, before);
    let third = "a".repeat(REQUEST.len());
    let (status, body) = confirmed_advance(&site, &third).await?;
    assert_eq!((status, names(&body, "issued").len()), (OK, TWO));
    assert_eq!(locked(&site.world.rows).iter().filter(|row| row.digest == after).count(), TWO);
    Ok(())
}


#[tokio::test]
async fn the_file_is_read_once_so_a_swap_after_the_digest_never_changes_the_devices() -> TestResult {
    let site = site()?;
    let (status, body) = advance_while(&site, &|| {
        set_file(&site, Some(example_with("pilot-2", "victim-2")?));
        Ok(())
    })
    .await?;
    assert_eq!((status, names(&body, "issued")), (OK, vec!["pilot-1".to_owned()]), "{body}");
    assert_eq!(names(&body, "deferred"), ["pilot-2"]);
    assert_eq!(body.get("stopped"), Some(&json!("digest_changed")));
    assert_eq!(issues(&site), ["issue pilot-1"]);
    Ok(())
}


#[tokio::test]
async fn a_malformed_request_is_a_400_and_reads_nothing() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    let good = advance_body(&digest, REQUEST);
    let (upper, short) = (digest.to_uppercase(), digest.get(1..).ok_or("short digest")?.to_owned());
    for body in [
        String::new(),
        "{}".to_owned(),
        format!("[\"{digest}\",\"{REQUEST}\"]"),
        json!({"digest": digest}).to_string(),
        json!({"digest": digest, "request_id": REQUEST, "device": "srv-1"}).to_string(),
        advance_body(&upper, REQUEST),
        advance_body(&short, REQUEST),
        advance_body(&digest, "0123"),
        advance_body(&digest, &REQUEST.to_uppercase()),
    ] {
        let (status, answer) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &body).await?;
        assert_eq!((status, code_of(&answer)), (BAD_REQUEST, "bad_request"), "{body}");
    }
    let (query, _answer) = send(&site, "POST", &format!("{ADVANCE}?force=1"), Some(DEPLOYER), &good).await?;
    assert_eq!(query, BAD_REQUEST);
    let (large, _too_large) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &" ".repeat(OVER_BODY_LIMIT)).await?;
    assert_eq!(large, TOO_LARGE);
    let (spaced, _unknown) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &format!("\n {good}")).await?;
    assert_eq!(spaced, NOT_FOUND);
    assert_eq!(log_of(&site), ["read"]);
    Ok(())
}


#[tokio::test]
async fn a_name_that_is_no_deployment_is_a_404_and_a_path_a_400_and_nothing_is_burnt() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    let long = "a".repeat(OVER_LONG_NAME);
    for name in ["A", "absent", "Nginx-Security", long.as_str()] {
        locked(&site.world.requests).clear();
        confirm(&site, REQUEST, DEPLOYER, name, &digest)?;
        let (status, body) = send(
            &site,
            "POST",
            &format!("/deployments/{name}/advance"),
            Some(DEPLOYER),
            &advance_body(&digest, REQUEST),
        )
        .await?;
        assert_eq!((status, code_of(&body)), (NOT_FOUND, "deployment_not_found"), "{name}");
        refused_unburnt(&site, REQUEST, "deployment_not_found")?;
    }
    for path in ["%2e%2e", "a%2Fb", "a%0Ab", "%FF", "caf%C3%A9"] {
        let (status, body) = send(
            &site,
            "POST",
            &format!("/deployments/{path}/advance"),
            Some(DEPLOYER),
            &advance_body(&digest, REQUEST),
        )
        .await?;
        assert_eq!((status, code_of(&body)), (BAD_REQUEST, "bad_request"), "{path}");
        refused_unburnt(&site, REQUEST, "bad_request")?;
    }
    assert!(sql_free(&site));
    Ok(())
}


#[tokio::test]
async fn only_a_holder_of_deployment_run_advances_and_a_lost_role_burns_nothing() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let body = advance_body(&digest, REQUEST);
    for (number, expected) in [(None, UNAUTHORIZED), (Some(ANALYST), FORBIDDEN), (Some(READER), FORBIDDEN)] {
        assert_eq!(send(&site, "POST", ADVANCE, number, &body).await?.0, expected);
    }
    set_roles(&site.state, &site.dir, DEPLOYER, &["viewer"])?;
    assert_eq!(send(&site, "POST", ADVANCE, Some(DEPLOYER), &body).await?.0, FORBIDDEN);
    assert!(sql_free(&site) && !used(&site, REQUEST));
    set_roles(&site.state, &site.dir, DEPLOYER, &["deployer"])?;
    assert_eq!(send(&site, "POST", ADVANCE, Some(DEPLOYER), &body).await?.0, OK);
    Ok(())
}


#[tokio::test]
async fn a_changed_digest_a_missing_file_and_a_file_of_another_tenant_are_refused_before_any_statement() -> TestResult {
    let site = site()?;
    let old = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &old)?;
    let body = advance_body(&old, REQUEST);
    for (file, status, code) in [
        (Some(example_with("1.26.3-3+deb13u1", "1.26.4")?), CONFLICT, "digest_changed"),
        (None, UNAVAILABLE, "deployments_not_loaded"),
        (
            Some(example_with("tenant: acme", "tenant: other")?),
            UNAVAILABLE,
            "deployment_tenant_mismatch",
        ),
    ] {
        set_file(&site, file);
        let (answered, refusal) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &body).await?;
        assert_eq!((answered, code_of(&refusal)), (status, code));
        refused_unburnt(&site, REQUEST, code)?;
    }
    assert!(sql_free(&site));
    Ok(())
}


#[tokio::test]
async fn a_device_no_order_can_reach_refuses_the_whole_call_before_any_statement() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let too_long_for_the_gateway = "a".repeat(OVER_LONG_NAME);
    for bad in ["srv.corp", "a/b", "", "*", too_long_for_the_gateway.as_str()] {
        let mut file = parsed(EXAMPLE)?;
        file.deployments
            .iter_mut()
            .flat_map(|entry| entry.waves.iter_mut())
            .flat_map(|wave| wave.devices.iter_mut())
            .filter(|device| *device == "srv-3")
            .for_each(|device| *device = bad.to_owned());
        set_file(&site, Some(file));
        let (status, body) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
        assert_eq!((status, code_of(&body)), (UNAVAILABLE, "invalid_device"), "{bad}");
        refused_unburnt(&site, REQUEST, "invalid_device")?;
    }
    assert!(sql_free(&site));
    Ok(())
}


#[tokio::test]
async fn without_a_passkey_login_the_route_is_a_503_and_asks_the_store_nothing() -> TestResult {
    let site = site_in(LoginMode::Password)?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let (status, body) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
    assert_eq!((status, code_of(&body)), (UNAVAILABLE, "step_up_unavailable"));
    refused_unburnt(&site, REQUEST, "step_up_unavailable")?;
    assert!(sql_free(&site));
    assert_eq!(*locked(&site.world.file_reads), 0);
    Ok(())
}


#[tokio::test]
async fn every_request_that_does_not_confirm_this_advance_is_refused_with_its_reason_and_kept() -> TestResult {
    let digest = digest_in(&parsed(EXAMPLE)?, NAME)?;
    let other = digest_in(&parsed(EXAMPLE)?, "7zip")?;
    let edits: [RequestCase; REQUEST_CASES] = [
        ("no_request", NOT_FOUND, "request_not_available", |cells| {
            cells.id = SECOND_REQUEST.to_owned()
        }),
        ("no_request", NOT_FOUND, "request_not_available", |cells| {
            cells.tenant = "other".to_owned()
        }),
        ("other_requester", NOT_FOUND, "request_not_available", |cells| {
            cells.requester = "oidc:12".to_owned()
        }),
        ("request_expired", NOT_FOUND, "request_not_available", |cells| {
            cells.created_at = NOW - REQUEST_LIFETIME_SECONDS;
        }),
        ("request_expired", NOT_FOUND, "request_not_available", |cells| {
            cells.created_at = NOW + BEYOND_SKEW
        }),
        ("other_deployment", FORBIDDEN, "request_mismatch", |cells| {
            cells.deployment = "7zip".to_owned()
        }),
        ("other_digest", FORBIDDEN, "request_mismatch", |cells| {
            cells.digest = "0".repeat(DIGEST_CHARS)
        }),
        ("request_used", NOT_FOUND, "request_not_available", |cells| cells.used = true),
    ];
    assert_ne!(digest, other);
    for (reason, status, code, edit) in edits {
        let site = site()?;
        confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
        locked(&site.world.requests).iter_mut().for_each(edit);
        let (answered, body) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
        assert_eq!((answered, code_of(&body)), (status, code), "{reason}");
        assert_eq!(log_of(&site), ["read"], "{reason}");
        let last = audit_lines(&site, "deployment.advance")?.pop().ok_or("no record")?.to_string();
        assert!(last.contains(&format!("\"{reason}\"")) && last.contains(REQUEST), "{last}");
        assert!(!body.to_string().contains(reason), "{body}");
    }
    let site = site()?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    locked(&site.world.requests)
        .iter_mut()
        .for_each(|cells| cells.created_at = NOW - REQUEST_LIFETIME_SECONDS + 1);
    let (last_second, _body) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
    assert_eq!(last_second, OK);
    Ok(())
}


#[tokio::test]
async fn a_proof_that_is_absent_too_old_or_older_than_the_request_is_a_403_by_name() -> TestResult {
    let max_age = i64::try_from(DEPLOY_MFA_MAX_AGE_SECONDS)?;
    for (created, verified, code) in [
        (NOW - YOUNG, None, "mfa_missing"),
        (NOW - YOUNG, Some(NOW - BEFORE_REQUEST), "mfa_not_fresh"),
        (NOW - REQUEST_AGE, Some(NOW - max_age - 1), "mfa_expired"),
        (NOW - YOUNG, Some(NOW + BEYOND_SKEW), "mfa_not_fresh"),
    ] {
        let site = site()?;
        let digest = digest_now(&site, NAME)?;
        confirm(&site, REQUEST, OTHER_DEPLOYER, NAME, &digest)?;
        for cells in locked(&site.world.requests).iter_mut() {
            cells.requester = "oidc:9".to_owned();
            cells.created_at = created;
        }
        if let Some(at) = verified {
            prove(&site, REQUEST, DEPLOYER, at)?;
        }
        let (status, body) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
        assert_eq!((status, code_of(&body)), (FORBIDDEN, code));
        refused_unburnt(&site, REQUEST, code)?;
    }
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    locked(&site.world.requests)
        .iter_mut()
        .for_each(|cells| cells.created_at = NOW - REQUEST_AGE);
    prove(&site, REQUEST, DEPLOYER, NOW - max_age)?;
    assert_eq!(send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?.0, OK);
    Ok(())
}


#[test]
fn the_ages_and_the_grace_hold_their_relations() -> TestResult {
    let defaults = ValidatedPolicy::default();
    assert_eq!(policy_of(&defaults).mfa_max_age_seconds, DEPLOY_MFA_MAX_AGE_SECONDS);
    assert!(i64::try_from(DEPLOY_MFA_MAX_AGE_SECONDS)? <= STEP_UP_PROOF_SECONDS);
    let nats_seconds = i64::try_from(LIMIT_NATS_MS / MILLIS)?;
    assert!(ISSUING_GRACE_SECONDS > nats_seconds + nats_seconds + i64::try_from(MAX_DEADLINE_SECS)?);
    Ok(())
}


#[tokio::test]
async fn a_failed_device_holds_the_deployment_and_the_refusal_says_what_starts_it_again() -> TestResult {
    for (rows, reason) in [
        (vec![("pilot-1", "install_failed")], "waiting_on_failure"),
        (vec![("pilot-1", "install_failed"), ("pilot-2", "install_failed")], "too_many_failures"),
        (vec![("pilot-1", "interrupted_issue")], "interrupted"),
        (vec![("pilot-1", "outcome_conflict")], "interrupted"),
        (vec![("pilot-1", "install_failed"), ("pilot-2", "rollback_failed")], "rollback_failed"),
        (vec![("pilot-1", "rollback_failed")], "rollback_failed"),
        (vec![("pilot-1", "protected_package_lost")], "protected_package_lost"),
    ] {
        let site = site()?;
        let digest = digest_now(&site, NAME)?;
        *locked(&site.world.rows) = [held("pilot-1", "issued", None, &digest), held("pilot-2", "issued", None, &digest)]
            .into_iter()
            .map(|row| {
                rows.iter()
                    .find(|(device, _word)| *device == row.device)
                    .map_or(row.clone(), |(device, word)| held(device, "failed", Some(word), &digest))
            })
            .collect();
        let (status, body) = confirmed_advance(&site, REQUEST).await?;
        assert_eq!((status, code_of(&body)), (CONFLICT, "deployment_stopped"), "{reason}");
        assert!(body.to_string().contains("starts again only with a changed value in its entry"), "{body}");
        let machine = rows.last().ok_or("no machine")?.0;
        assert!(body.to_string().contains(&format!("({machine}: {reason})")), "{body}");
        let record = last_record(&site, "deployment.advance")?;
        assert_eq!(field(&record, "stopped_by"), Some(machine), "{record}");
        refused_unburnt(&site, REQUEST, reason)?;
    }
    Ok(())
}


#[tokio::test]
async fn a_row_left_issuing_waits_while_young_and_stops_the_run_once_nobody_can_own_it() -> TestResult {
    for (age, status, word, state) in [
        (0, OK, "waiting", "issuing"),
        (ISSUING_GRACE_SECONDS, OK, "waiting", "issuing"),
        (ISSUING_GRACE_SECONDS + 1, CONFLICT, "deployment_stopped", "failed"),
    ] {
        let site = site()?;
        let digest = digest_now(&site, NAME)?;
        let mut stuck = held("pilot-1", "issuing", None, &digest);
        stuck.started_at = NOW - age;
        *locked(&site.world.rows) = vec![stuck, held("pilot-2", "issued", None, &digest)];
        let (answered, body) = confirmed_advance(&site, REQUEST).await?;
        assert_eq!(answered, status, "{age}");
        assert!(body.to_string().contains(word), "{body}");
        assert!(issues(&site).is_empty());
        let first = states_of(&site).into_iter().next().ok_or("no row")?;
        assert_eq!(first.1, state);
        assert_eq!(first.2.as_deref(), (state == "failed").then_some("interrupted_issue"));
        assert_eq!(states_of(&site).pop().ok_or("no row")?.1, "issued");
    }
    Ok(())
}


#[tokio::test]
async fn a_stale_row_another_call_moved_first_is_read_as_it_was() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    let mut stuck = held("pilot-1", "issuing", None, &digest);
    stuck.started_at = 0;
    *locked(&site.world.rows) = vec![stuck];
    locked(&site.world.answers).insert("interrupt", Vec::new());
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!((status, names(&body, "issued")), (OK, vec!["pilot-2".to_owned()]));
    Ok(())
}


#[tokio::test]
async fn each_failed_issue_leaves_its_word_on_the_row_and_stops_the_rest_by_name() -> TestResult {
    let cases: [(IssueOutcome, &str, bool); ISSUE_CASES] = [
        (|_order| IssueError::NoKey, "no_key", false),
        (|_order| IssueError::SequenceGap, "sequence_gap", false),
        (|_order| IssueError::AgentLimit, "agent_limit", false),
        (|_order| IssueError::Range, "command_unavailable", false),
        (
            |order| IssueError::Publish {
                issued: Box::new(order),
                refusal: PublishRefusal::Full,
            },
            "agent_queue_full",
            false,
        ),
        (
            |order| IssueError::Publish {
                issued: Box::new(order),
                refusal: PublishRefusal::Unavailable,
            },
            "orders_unavailable",
            false,
        ),
        (
            |order| IssueError::Publish {
                issued: Box::new(order),
                refusal: PublishRefusal::Duplicate,
            },
            "orders_unavailable",
            false,
        ),
        (
            |order| IssueError::Publish {
                issued: Box::new(order),
                refusal: PublishRefusal::TimedOut,
            },
            "publish_unconfirmed",
            true,
        ),
        (
            |order| IssueError::Publish {
                issued: Box::new(order),
                refusal: PublishRefusal::Unconfirmed,
            },
            "publish_unconfirmed",
            true,
        ),
    ];
    for (outcome, word, may_have_left) in cases {
        let site = site()?;
        locked(&site.world.outcomes).insert("pilot-1".to_owned(), outcome);
        let (status, body) = confirmed_advance(&site, REQUEST).await?;
        assert_eq!(status, OK, "{word}");
        assert_eq!(body.get("failed"), Some(&json!([{"device": "pilot-1", "reason": word}])));
        assert_eq!(body.get("stopped").and_then(Value::as_str), Some(word));
        assert_eq!(body.get("stopped_by"), Some(&json!("pilot-1")));
        assert_eq!(names(&body, "deferred"), ["pilot-2"]);
        let row = locked(&site.world.rows).first().cloned().ok_or("no row")?;
        assert_eq!((row.state.as_str(), row.reason.as_deref()), ("failed", Some(word)));
        assert_eq!(row.sequence, may_have_left.then_some(FIRST_SEQUENCE));
        let expires = NOW + i64::try_from(ORDER_LIFETIME)?;
        assert_eq!((row.issued_at, row.expires_at), may_have_left.then_some((NOW, expires)).unzip(), "{word}");
        assert_eq!(issues(&site), ["issue pilot-1"]);
        let record = audit_lines(&site, "deployment.advance")?.pop().ok_or("no record")?.to_string();
        assert!(record.contains(&format!("{word}:pilot-1")) && record.contains("\"failure\""), "{record}");
    }
    Ok(())
}


#[tokio::test]
async fn an_order_whose_row_cannot_be_updated_is_named_and_stops_the_call() -> TestResult {
    let (_guard, buffer) = capture();
    for moved in [true, false] {
        let site = site()?;
        if moved {
            locked(&site.world.answers).insert("issued", Vec::new());
        } else {
            *locked(&site.world.failing) = Some("issued");
        }
        let (status, body) = confirmed_advance(&site, REQUEST).await?;
        assert_eq!((status, body.get("stopped").and_then(Value::as_str)), (OK, Some("issue_unrecorded")));
        assert_eq!(body.get("failed"), Some(&json!([{"device": "pilot-1", "reason": "issue_unrecorded"}])));
        assert_eq!(names(&body, "deferred"), ["pilot-2"]);
        assert_eq!(states_of(&site).first().ok_or("no row")?.1, "issuing");
    }
    let site = site()?;
    *locked(&site.world.failing) = Some("failed");
    locked(&site.world.outcomes).insert("pilot-1".to_owned(), |_order| IssueError::NoKey);
    let (_status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(body.get("stopped").and_then(Value::as_str), Some("no_key"));
    let text = logged(&buffer);
    assert!(
        text.contains("its row was not updated") && text.contains("a failed deployment order was not recorded"),
        "{text}"
    );
    Ok(())
}


#[tokio::test]
async fn the_caps_of_one_call_of_one_agent_and_of_the_tenant_each_have_their_word() -> TestResult {
    let site = site()?;
    set_file(&site, Some(wide(MAX_ISSUE_PER_ADVANCE + TWO)?));
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!((status, names(&body, "issued").len()), (OK, MAX_ISSUE_PER_ADVANCE));
    assert_eq!(names(&body, "deferred"), ["dev-064", "dev-065"]);
    assert_eq!(body.get("stopped"), Some(&Value::Null));
    let (_status, rest) = confirmed_advance(&site, SECOND_REQUEST).await?;
    assert_eq!(names(&rest, "issued"), ["dev-064", "dev-065"]);

    let busy = crate::deployments_site::site()?;
    let mut elsewhere = held("pilot-1", "issued", None, &"0".repeat(DIGEST_CHARS));
    elsewhere.deployment = "other".to_owned();
    *locked(&busy.world.rows) = vec![elsewhere];
    *locked(&busy.world.caps) = StartCaps { rows: ROOM, device: 1 };
    let (_ok, partial) = confirmed_advance(&busy, REQUEST).await?;
    assert_eq!(
        partial.get("failed"),
        Some(&json!([{"device": "pilot-1", "reason": "agent_unconfirmed_full"}]))
    );
    assert_eq!(names(&partial, "issued"), ["pilot-2"]);
    assert_eq!(issues(&busy), ["issue pilot-2"]);

    let full = crate::deployments_site::site()?;
    *locked(&full.world.caps) = StartCaps { rows: 1, device: 1 };
    let (refused, answer) = confirmed_advance(&full, REQUEST).await?;
    assert_eq!((refused, code_of(&answer)), (UNAVAILABLE, "run_rows_full"));
    assert_eq!(issues(&full), ["issue pilot-1"]);
    let record = audit_lines(&full, "deployment.advance")?.pop().ok_or("no record")?.to_string();
    assert!(
        record.contains("\"devices\":\"pilot-1\"") && record.contains("run_rows_full") && record.contains("\"failure\""),
        "{record}"
    );
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_spent_budget_defers_the_rest_by_name() -> TestResult {
    for (each, ordered) in [(ADVANCE_BUDGET_SECONDS, 1), (ADVANCE_BUDGET_SECONDS - 1, TWO)] {
        let site = site()?;
        set_file(&site, Some(wide(THREE)?));
        *locked(&site.world.slow) = Some(Duration::from_secs(each));
        let (status, body) = confirmed_advance(&site, REQUEST).await?;
        assert_eq!((status, names(&body, "issued").len()), (OK, ordered));
        assert_eq!(names(&body, "deferred").len(), THREE - ordered);
        assert_eq!(body.get("stopped"), Some(&Value::Null));
    }
    Ok(())
}


/// The handler is called without core-api's own detached write around it: the module never leans on it.
#[tokio::test]
async fn a_client_that_leaves_in_the_middle_leaves_every_device_ordered_and_recorded() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let gate = Arc::new(Semaphore::new(0));
    *locked(&site.world.gate) = Some(Arc::clone(&gate));
    let session = Authenticated {
        user: crate::deployments_site::user_of(DEPLOYER),
        token: token_of(DEPLOYER).into(),
    };
    let client = tokio::spawn(advance_endpoint(
        State(Arc::clone(&site.state)),
        Extension(site.state.identity.load_full()),
        (Extension(RequestId("r-1".to_owned())), Extension(session)),
        Extension(site.backend.clone()),
        Ok(UrlPath(NAME.to_owned())),
        RawQuery(None),
        Ok(Bytes::from(advance_body(&digest, REQUEST))),
    ));
    timeout(HANG_GUARD, site.world.entered.acquire()).await??.forget();
    assert_eq!(site.world.pool.available_permits(), POOL - 1);
    client.abort();
    assert!(client.await.err().is_some_and(|error| error.is_cancelled()));
    gate.add_permits(POOL);
    timeout(HANG_GUARD, site.world.settled.acquire_many(u32::try_from(TWO)?)).await??.forget();
    assert!(states_of(&site).iter().all(|(_device, state, _reason)| state == "issued"));
    assert_eq!(states_of(&site).len(), TWO);
    Ok(())
}


#[tokio::test]
async fn a_second_advance_never_waits_on_the_publish_of_the_first_and_each_device_is_ordered_once() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let gate = Arc::new(Semaphore::new(0));
    *locked(&site.world.gate) = Some(Arc::clone(&gate));
    let router = site.router.clone();
    let token = token_of(DEPLOYER);
    let body = advance_body(&digest, REQUEST);
    let first = tokio::spawn(async move {
        let response = call(&router, "POST", ADVANCE, Some(&token), Body::from(body))
            .await
            .map_err(|error| error.to_string())?;
        crate::fixture::body_json(response).await.map_err(|error| error.to_string())
    });
    timeout(HANG_GUARD, site.world.entered.acquire()).await??.forget();
    *locked(&site.world.gate) = None;
    let (status, second) = timeout(HANG_GUARD, confirmed_advance(&site, SECOND_REQUEST)).await??;
    assert_eq!((status, names(&second, "issued")), (OK, vec!["pilot-2".to_owned()]));
    gate.add_permits(1);
    let answer = timeout(HANG_GUARD, first).await???;
    assert_eq!(names(&answer, "issued"), ["pilot-1"]);
    assert_eq!(names(&answer, "already_taken"), ["pilot-2"]);
    assert_eq!(issues(&site), ["issue pilot-1", "issue pilot-2"]);
    Ok(())
}


#[tokio::test]
async fn a_full_pool_refuses_before_any_statement_and_an_advance_holds_one_place() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let all = Arc::clone(&site.world.pool).acquire_many_owned(u32::try_from(POOL)?).await?;
    let (status, body) = send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?;
    assert_eq!((status, code_of(&body)), (TOO_MANY, "too_many_requests"));
    assert!(sql_free(&site));
    refused_unburnt(&site, REQUEST, "too_many_requests")?;
    drop(all);
    assert_eq!(send(&site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, REQUEST)).await?.0, OK);
    assert_eq!(site.world.pool.available_permits(), POOL);
    Ok(())
}


#[tokio::test]
async fn a_store_failure_at_each_step_is_a_refusal_before_the_first_order_and_a_named_stop_after() -> TestResult {
    for step in ["read", "open", "older", "late", "run", "consume"] {
        let site = site()?;
        *locked(&site.world.failing) = Some(step);
        let (status, body) = confirmed_advance(&site, REQUEST).await?;
        assert_eq!((status, code_of(&body)), (UNAVAILABLE, "deployments_unavailable"), "{step}");
        refused_unburnt(&site, REQUEST, "deployments_unavailable")?;
    }
    let raced = site()?;
    locked(&raced.world.answers).insert("consume", Vec::new());
    let (status, body) = confirmed_advance(&raced, REQUEST).await?;
    assert_eq!((status, code_of(&body)), (NOT_FOUND, "request_not_available"));
    refused_unburnt(&raced, REQUEST, "request_used")?;
    let stale = site()?;
    let mut stuck = held("pilot-1", "issuing", None, &digest_now(&stale, NAME)?);
    stuck.started_at = 0;
    *locked(&stale.world.rows) = vec![stuck];
    *locked(&stale.world.failing) = Some("interrupt");
    assert_eq!(confirmed_advance(&stale, REQUEST).await?.0, UNAVAILABLE);
    let late = site()?;
    *locked(&late.world.failing) = Some("start");
    let (answered, view) = confirmed_advance(&late, REQUEST).await?;
    assert_eq!((answered, view.get("stopped").and_then(Value::as_str)), (OK, Some("store_unavailable")));
    assert_eq!(names(&view, "deferred"), ["pilot-1", "pilot-2"]);
    assert!(issues(&late).is_empty());
    let record = audit_lines(&late, "deployment.advance")?.pop().ok_or("no record")?.to_string();
    assert!(record.contains("\"failure\"") && record.contains("store_unavailable"), "{record}");
    Ok(())
}


#[tokio::test]
async fn a_tenant_no_scope_or_no_order_subject_takes_is_refused_before_any_statement() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    let caller = |tenant: &str| platform::commands::Caller {
        app: Arc::clone(&site.state),
        identity: Arc::new(core_api::model::ApiIdentity {
            module: "platform".to_owned(),
            tenant: tenant.to_owned(),
            generation: 1,
        }),
        request_id: "r-1".to_owned(),
        user: "oidc:9".to_owned(),
        append: platform::deployments::append_advance,
        note: Vec::new(),
    };
    let refused = target_of(&caller("no tenant"), &site.backend, NAME, &digest).err().ok_or("admitted")?;
    assert_eq!(refused.reason, "internal");
    assert_eq!(*locked(&site.world.file_reads), 0);
    let mut file = parsed(EXAMPLE)?;
    file.tenant = "acme.corp".to_owned();
    set_file(&site, Some(file));
    let dotted = target_of(&caller("acme.corp"), &site.backend, NAME, &digest).err().ok_or("admitted")?;
    assert_eq!(dotted.reason, "invalid_device");
    assert!(sql_free(&site));
    Ok(())
}


#[tokio::test]
async fn an_audit_that_cannot_be_written_is_logged_and_the_answer_still_goes_out() -> TestResult {
    let (_guard, buffer) = capture();
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    let caller = |append| platform::commands::Caller {
        app: Arc::clone(&site.state),
        identity: site.state.identity.load_full(),
        request_id: "r-1".to_owned(),
        user: "oidc:9".to_owned(),
        append,
        note: Vec::new(),
    };
    let broken: platform::types::AppendFn = |_app, _entry| Err("the disk is full".into());
    platform::deployments_advance::record_denied(
        &caller(broken),
        "deployment.advance",
        Some(NAME),
        None,
        (&denied(MALFORMED, "bad_request"), &SettleReport::default()),
    );
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let target = target_of(&caller(broken), &site.backend, NAME, &digest).map_err(|denied| denied.reason)?;
    platform::deployments_advance::record_advance(&caller(broken), &target, REQUEST, None, &AdvanceView::default());
    let text = logged(&buffer);
    assert!(
        text.contains("deployment denial audit failed") && text.contains("deployment advance audit failed"),
        "{text}"
    );
    let keys: Vec<&str> = advance_parameters(&target, REQUEST, &AdvanceView::default())
        .iter()
        .map(|(key, _value)| *key)
        .chain(["reason"])
        .collect();
    assert_eq!(keys.len(), ADVANCE_DECLARED_KEYS.len());
    assert!(keys.iter().all(|key| ADVANCE_DECLARED_KEYS.contains(key)));
    Ok(())
}


#[test]
fn a_deployment_that_names_a_device_twice_is_an_internal_refusal() -> TestResult {
    let mut file = parsed(EXAMPLE)?;
    let entry = file.deployments.first_mut().ok_or("no entry")?;
    entry.waves.first_mut().ok_or("no wave")?.devices.push("srv-1".to_owned());
    let refused = plan_of(entry, &[], crate::deployments_site::fixed_clock()).err().ok_or("accepted")?;
    assert_eq!((refused.refusal.status.as_u16(), refused.reason), (ERROR, "internal"));
    Ok(())
}


#[test]
fn every_word_of_a_refusal_is_fixed() -> TestResult {
    for (refusal, word) in [
        (OpenRefusal::MfaMissing, "mfa_missing"),
        (OpenRefusal::MfaOtherRequest, "mfa_other_request"),
        (OpenRefusal::MfaOtherTenant, "mfa_other_tenant"),
        (OpenRefusal::MfaOtherSubject, "mfa_other_subject"),
        (OpenRefusal::MfaNotFresh, "mfa_not_fresh"),
        (OpenRefusal::MfaExpired, "mfa_expired"),
    ] {
        assert_eq!(mfa_word(refusal), word);
        assert_eq!(refusal.to_string(), word);
    }
    assert_eq!(request_refusal(&RequestError::NotAvailable).code, "request_not_available");
    assert_eq!(request_refusal(&RequestError::Invalid { field: "x" }).code, "internal");
    assert_eq!(
        request_refusal(&RequestError::Store(StoreError::BadCursor)).code,
        "deployments_unavailable"
    );
    assert_eq!(refusal_of(&IssueError::NoKey), NO_KEY);
    let order: Issued = order_of("acme", "pilot-1", IssueAction::Ping, SEQUENCE);
    let (word, numbers) = issue_failure(&IssueError::Publish {
        issued: Box::new(order.clone()),
        refusal: PublishRefusal::TimedOut,
    });
    assert_eq!((word, numbers), ("publish_unconfirmed", Some(numbers_of(&order))));
    assert_eq!(numbers_of(&order).expires_at, order.expires_at);
    Ok(())
}
