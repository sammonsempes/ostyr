//! The outcomes of the orders of a deployment: what each reply becomes, the bounds of one call and the updates.
use crate::commands_site::{capture, logged};
use crate::deployments_site::{
    audit_lines, code_of, confirmed_advance, digest_now, example_with, held, locked, log_of, parsed, plant, reads_of, send, set_file, site, site_in,
    states_of, used, Held, Site, ADVANCE, ANALYST, DEPLOYER, NAME, NOW, ORDER_LIFETIME, POOL, READER, REFRESH, REQUEST, SECOND_REQUEST,
};
use crate::software::open_both;
use crate::types::{TestError, TestResult};
use agent_command::deploy::{DEPLOY_FAILURE_WORDS, DEPLOY_MAX_RUN_SECONDS};
use command_issue::error::{IssueError, KeyRefusal};
use command_issue::issue::IssueAction;
use command_issue::limits::DEPLOY_ACTIONS;
use command_issue::order::PublishRefusal;
use core_api::zitadel_login::LoginMode;
use core_pg::scope::tenant_scope;
use hunt_packs::command_outcome::{OutcomePair, OutcomeReadError, OutcomeRows, CLOCK_SKEW_SECONDS, OUTCOME_SETTLE_SECONDS};
use platform::commands::Caller;
use platform::deployments::append_advance;
use platform::deployments_advance::{issue_failure, run_refresh, FailedDevice, ISSUING_GRACE_SECONDS};
use platform::deployments_outcome::{
    deadline_of, leave_seconds, pair_verdict, patience_seconds, read_verdict, reading_order, rows_verdict, seconds_of, settle_parameters, step_of,
    SettleReport, Step, Verdict, DEPLOY_KIND, MAX_OUTCOME_READS_PER_CALL, NO_OUTCOME, OUTCOME_CALL_BUDGET_SECONDS, OUTCOME_CONFLICT,
    OUTCOME_WAIT_SECONDS,
};
use platform::deployments_store::{decode_open, OpenRun, OrderNumbers, RunKey, INTERRUPTED_ISSUE};
use remote_shell::store_model::Cell;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;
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


const UNAVAILABLE: u16 = 503;


const OVER_BODY_LIMIT: usize = 1_025;


const READ_CAP: usize = 32;


const CALL_BUDGET: u64 = 15;


const WAIT_SECONDS: u64 = 3_600;


/// An order this old has just reached the end of its patience: its life, the longest run, the wait.
const PATIENCE: i64 = 60 + 4_500 + 3_600;


const LEAVE: i64 = 7_200 + 60;


const DIGEST_CHARS: usize = 64;


const SEQUENCE: i64 = 7;


const OLD_SEQUENCE: i64 = 3;


const CROWD: usize = 70;


const TWO: usize = 2;


const THREE: usize = 3;


const PAIR: u64 = 2;


const CLOSED: u64 = 5;


const DIGEST_CUT: usize = 12;


const THIRD: i64 = 2;


const ROOM: i64 = 10;


const LATE_MARK: i64 = 100;


/// The words the platform itself stores beside those of the agents, as `web-ui` lists them.
const PLATFORM_WORDS: [&str; 12] = [
    "no_outcome",
    "outcome_conflict",
    "interrupted_issue",
    "publish_unconfirmed",
    "no_key",
    "invalid_agent",
    "signing_key_unusable",
    "agent_queue_full",
    "orders_unavailable",
    "sequence_gap",
    "agent_limit",
    "command_unavailable",
];


/// An order given `age` seconds ago, in the words of the table.
fn ordered(device: &str, sequence: i64, age: i64, digest: &str) -> Held {
    Held {
        sequence: Some(sequence),
        started_at: NOW - age,
        issued_at: Some(NOW - age),
        expires_at: Some(NOW - age + seconds_of(ORDER_LIFETIME)),
        ..held(device, "issued", None, digest)
    }
}


/// The same order after its publish was not confirmed: it may have left.
fn unconfirmed(device: &str, sequence: i64, age: i64, digest: &str) -> Held {
    Held {
        state: "failed".to_owned(),
        reason: Some("publish_unconfirmed".to_owned()),
        ..ordered(device, sequence, age, digest)
    }
}


fn interrupted(device: &str, age: i64, digest: &str) -> Held {
    Held {
        started_at: NOW - age,
        ..held(device, "failed", Some(INTERRUPTED_ISSUE), digest)
    }
}


async fn refresh(site: &Site) -> Result<(u16, Value), TestError> {
    timeout(HANG_GUARD, send(site, "POST", REFRESH, Some(DEPLOYER), "")).await?
}


fn count(body: &Value, field: &str) -> Option<u64> {
    body.get(field).and_then(Value::as_u64)
}


fn row_of(site: &Site, device: &str) -> Result<Held, TestError> {
    Ok(locked(&site.world.rows)
        .iter()
        .find(|row| row.device == device)
        .cloned()
        .ok_or("no such row")?)
}


fn state_of(site: &Site, device: &str) -> Result<(String, Option<String>), TestError> {
    row_of(site, device).map(|row| (row.state, row.reason))
}


fn no_order(site: &Site) -> bool {
    locked(&site.world.actions).is_empty() && !log_of(site).iter().any(|line| line.starts_with("start ") || line.starts_with("issue "))
}


/// The first wave ordered `age` seconds ago, and what the store says of its first device.
fn reported(age: i64, lines: &str) -> Result<Site, TestError> {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = vec![ordered("pilot-1", SEQUENCE, age, &digest), ordered("pilot-2", SEQUENCE + 1, age, &digest)];
    plant(&site, "pilot-1", SEQUENCE, lines)?;
    Ok(site)
}


#[tokio::test]
async fn each_reply_becomes_one_state_and_only_a_known_word_is_stored() -> TestResult {
    let agent_failures: Vec<(String, &str, Option<&str>)> = DEPLOY_FAILURE_WORDS
        .iter()
        .map(|word| (format!("{NOW} failure {word}\n"), "failed", Some(*word)))
        .collect();
    let cases = [
        (format!("{NOW} success ok\n"), "succeeded", None),
        (
            format!("{NOW} success ok\n{NOW} failure install_failed\n"),
            "failed",
            Some("outcome_conflict"),
        ),
        (format!("{NOW} success ok\n{NOW} success nice\n"), "failed", Some("outcome_conflict")),
        (String::new(), "issued", None),
        (format!("{NOW} success already_installed\n"), "issued", None),
        (format!("{NOW} success install_failed\n"), "issued", None),
        (format!("{NOW} failure ok\n"), "issued", None),
        (format!("{NOW} failure nice\n"), "issued", None),
        (format!("{NOW} failure install_failed\u{1b}[2J\n"), "issued", None),
        (format!("{NOW} failure no_outcome\n"), "issued", None),
        (format!("{NOW} done ok\n"), "issued", None),
        ("!malformed\n".to_owned(), "issued", None),
        ("!down\n".to_owned(), "issued", None),
    ];
    for (lines, state, reason) in cases.into_iter().chain(agent_failures) {
        let site = reported(0, &lines)?;
        let (status, body) = refresh(&site).await?;
        assert_eq!(status, OK, "{lines}: {body}");
        let row = row_of(&site, "pilot-1")?;
        assert_eq!((row.state.as_str(), row.reason.as_deref()), (state, reason), "{lines}");
        assert_eq!(row.finished_at, (state != "issued").then_some(NOW), "{lines}");
        let named = |field: &str| body.get(field).cloned().unwrap_or(Value::Null);
        assert_eq!(
            named("settled_succeeded"),
            json!(if state == "succeeded" { vec!["pilot-1"] } else { Vec::new() }),
            "{lines}"
        );
        assert_eq!(
            named("settled_failed"),
            reason.map_or(json!([]), |word| json!([{"device": "pilot-1", "reason": word}])),
            "{lines}"
        );
        let unreadable = u64::from(state == "issued" && !lines.is_empty());
        assert_eq!(count(&body, "outcome_unreadable"), Some(unreadable), "{lines}");
        assert_eq!(count(&body, "waiting"), Some(1 + u64::from(lines.is_empty())), "{lines}");
        assert!(!body.to_string().contains("nice") && !body.to_string().contains("[2J"), "{body}");
    }
    Ok(())
}


#[tokio::test]
async fn a_read_names_the_device_and_the_numbers_of_its_row_the_tenant_of_the_caller_and_one_snapshot() -> TestResult {
    let site = reported(0, "")?;
    fs::write(site.dir.path().join(format!("other-pilot-1-{SEQUENCE}")), format!("{NOW} success ok\n"))?;
    plant(&site, "pilot-2", SEQUENCE, &format!("{NOW} success ok\n"))?;
    let (_status, body) = refresh(&site).await?;
    assert_eq!(count(&body, "waiting"), Some(PAIR), "{body}");
    let until = NOW + seconds_of(ORDER_LIFETIME) + seconds_of(DEPLOY_MAX_RUN_SECONDS);
    assert_eq!(
        reads_of(&site),
        [
            format!("acme deploy_package pilot-1 {SEQUENCE} {NOW} {until}"),
            format!("acme deploy_package pilot-2 {} {NOW} {until}", SEQUENCE + 1),
        ]
    );
    assert_eq!(*locked(&site.world.snapshots), 1);
    assert_eq!([DEPLOY_KIND], DEPLOY_ACTIONS);
    assert_eq!(site.world.reads.available_permits(), POOL);
    assert_eq!(site.world.pool.available_permits(), POOL);
    Ok(())
}


/// The slowest honest install: 4 499 s after its order ended, far past the 900 s of a common command.
#[tokio::test]
async fn an_install_that_reports_long_after_its_order_expired_is_read_as_it_ended() -> TestResult {
    const LATE: i64 = 4_499;
    const COMMON: i64 = 900;
    assert_eq!(seconds_of(CLOCK_SKEW_SECONDS + OUTCOME_SETTLE_SECONDS), COMMON);
    const { assert!(LATE > COMMON) };
    let age = seconds_of(ORDER_LIFETIME) + LATE + 1;
    let site = reported(age, &format!("{} success ok\n", NOW - 1))?;
    let (_status, body) = refresh(&site).await?;
    assert_eq!(body.get("settled_succeeded"), Some(&json!(["pilot-1"])), "{body}");
    assert_eq!(state_of(&site, "pilot-1")?, ("succeeded".to_owned(), None));
    Ok(())
}


#[tokio::test]
async fn silence_is_a_failure_one_second_after_the_patience_and_never_before() -> TestResult {
    for (age, lines, expected) in [
        (PATIENCE, "", ("issued", None)),
        (PATIENCE + 1, "", ("failed", Some("no_outcome"))),
        (PATIENCE + 1, "!malformed\n", ("failed", Some("no_outcome"))),
        (PATIENCE + 1, "!down\n", ("issued", None)),
    ] {
        let site = reported(age, lines)?;
        let (_status, body) = refresh(&site).await?;
        let (state, reason) = state_of(&site, "pilot-1")?;
        assert_eq!((state.as_str(), reason.as_deref()), expected, "{age} {lines}: {body}");
        assert_eq!(body.get("settled_succeeded"), Some(&json!([])));
        let named = body.get("settled_failed").map(Value::to_string).ok_or("no list")?;
        assert_eq!(named.contains("pilot-1"), expected.0 == "failed", "{named}");
    }
    let stopped = reported(PATIENCE + 1, "")?;
    let (status, body) = confirmed_advance(&stopped, REQUEST).await?;
    assert_eq!((status, code_of(&body)), (CONFLICT, "deployment_stopped"));
    assert!(no_order(&stopped));
    Ok(())
}


#[tokio::test]
async fn a_failed_device_stops_the_next_wave_in_the_call_that_reads_it() -> TestResult {
    for word in ["install_failed", "rollback_failed", "interrupted", "protected_package_lost"] {
        let site = reported(0, &format!("{NOW} failure {word}\n"))?;
        plant(&site, "pilot-2", SEQUENCE + 1, &format!("{NOW} success ok\n"))?;
        let (status, body) = confirmed_advance(&site, REQUEST).await?;
        assert_eq!((status, code_of(&body)), (CONFLICT, "deployment_stopped"), "{word}");
        assert!(no_order(&site) && !used(&site, REQUEST), "{word}");
        assert_eq!(state_of(&site, "pilot-1")?.1.as_deref(), Some(word));
        let record = audit_lines(&site, "deployment.advance")?.pop().ok_or("no record")?;
        for (key, value) in [("settled_failed", format!("{word}:pilot-1")), ("settled_succeeded", "pilot-2".to_owned())] {
            assert_eq!(record.pointer(&format!("/parameters/{key}")), Some(&json!(value)), "{record}");
        }
        let (_ok, detail) = send(&site, "GET", "/deployments/nginx-security", Some(READER), "").await?;
        let stop = if word == "install_failed" { "waiting_on_failure" } else { word };
        assert_eq!(detail.get("stopped"), Some(&json!(stop)));
    }
    Ok(())
}


#[tokio::test]
async fn the_next_wave_opens_only_once_every_device_reported_a_success() -> TestResult {
    let site = reported(0, &format!("{NOW} success ok\n"))?;
    let (_status, waiting) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(waiting.get("stopped"), Some(&json!("waiting")), "{waiting}");
    assert_eq!((count(&waiting, "waiting"), waiting.get("issued")), (Some(1), Some(&json!([]))));
    assert!(no_order(&site));
    set_file(&site, Some(example_with("        soak_seconds: 3600\n", "")?));
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = vec![ordered("pilot-1", SEQUENCE, 0, &digest), ordered("pilot-2", SEQUENCE + 1, 0, &digest)];
    plant(&site, "pilot-2", SEQUENCE + 1, &format!("{NOW} success ok\n"))?;
    let (status, opened) = confirmed_advance(&site, SECOND_REQUEST).await?;
    assert_eq!(status, OK, "{opened}");
    assert_eq!(opened.get("settled_succeeded"), Some(&json!(["pilot-1", "pilot-2"])));
    assert_eq!(opened.get("issued"), Some(&json!(["srv-1", "srv-2", "srv-3"])));
    let first_start = log_of(&site).iter().position(|line| line.starts_with("start ")).ok_or("no start")?;
    let last_settled = log_of(&site)
        .iter()
        .rposition(|line| line.starts_with("succeeded "))
        .ok_or("nothing settled")?;
    assert!(last_settled < first_start);
    Ok(())
}


/// A wave of `CROWD` devices, all ordered and silent.
fn crowd() -> Result<Site, TestError> {
    let site = site()?;
    let devices: String = (0..CROWD).map(|index| format!("          - dev-{index:03}\n")).collect();
    set_file(
        &site,
        Some(parsed(&format!(
            "tenant: acme\ndeployments:\n  - name: {NAME}\n    manager: apt\n    package: nginx\n    version: 1.2.3\n    waves:\n      - devices:\n{devices}"
        ))?),
    );
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = (0..CROWD)
        .map(|index| ordered(&format!("dev-{index:03}"), SEQUENCE, 0, &digest))
        .collect();
    Ok(site)
}


fn devices_read(site: &Site) -> Vec<String> {
    reads_of(site)
        .iter()
        .filter_map(|line| line.split(' ').nth(TWO).map(str::to_owned))
        .collect()
}


#[tokio::test]
async fn one_call_reads_32_devices_and_the_next_ones_go_on_with_the_others() -> TestResult {
    assert_eq!(MAX_OUTCOME_READS_PER_CALL, READ_CAP);
    let site = crowd()?;
    let left = u64::try_from(CROWD - READ_CAP)?;
    for call in 1..=THREE {
        let (_status, body) = refresh(&site).await?;
        assert_eq!(
            (count(&body, "waiting"), count(&body, "unread")),
            (Some(u64::try_from(READ_CAP)?), Some(left)),
            "{body}"
        );
        assert_eq!(devices_read(&site).len(), READ_CAP * call);
    }
    let seen: BTreeSet<String> = devices_read(&site).into_iter().collect();
    assert_eq!(seen.len(), CROWD, "a silent device hides another one");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_spent_budget_leaves_the_rest_unread_and_refuses_the_advance_before_its_confirmation() -> TestResult {
    assert_eq!(OUTCOME_CALL_BUDGET_SECONDS, CALL_BUDGET);
    for (slow, waiting) in [(CALL_BUDGET, 1), (CALL_BUDGET - 1, PAIR)] {
        let site = reported(0, &format!("!slow {slow}\n"))?;
        let (_status, body) = send(&site, "POST", REFRESH, Some(DEPLOYER), "").await?;
        assert_eq!(
            (count(&body, "waiting"), count(&body, "unread")),
            (Some(waiting), Some(PAIR - waiting)),
            "{slow}"
        );
    }
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = vec![ordered("pilot-1", SEQUENCE, 0, &digest)];
    plant(&site, "pilot-1", SEQUENCE, "!slow 20\n")?;
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!((status, code_of(&body)), (UNAVAILABLE, "advance_too_slow"), "{body}");
    assert!(no_order(&site) && !used(&site, REQUEST));
    Ok(())
}


#[tokio::test]
async fn a_full_events_pool_is_unread_and_never_waited_for() -> TestResult {
    let site = reported(0, &format!("{NOW} success ok\n"))?;
    let all = Arc::clone(&site.world.reads).acquire_many_owned(u32::try_from(POOL)?).await?;
    let (status, body) = refresh(&site).await?;
    assert_eq!((status, count(&body, "unread")), (OK, Some(PAIR)), "{body}");
    assert!(reads_of(&site).is_empty());
    assert_eq!(state_of(&site, "pilot-1")?.0, "issued");
    drop(all);
    assert_eq!(refresh(&site).await?.1.get("settled_succeeded"), Some(&json!(["pilot-1"])));
    Ok(())
}


/// The read is held while another call settles the same row: nothing of the first one is written.
#[tokio::test]
async fn a_row_another_call_settled_during_the_read_keeps_its_value_and_no_connection_waits() -> TestResult {
    for state in ["succeeded", "failed"] {
        let site = reported(0, "!hold\n")?;
        locked(&site.world.rows).truncate(1);
        fs::write(
            site.dir.path().join(format!("acme-pilot-1-{SEQUENCE}")),
            format!("!hold\n{NOW} failure install_failed\n"),
        )?;
        let mut release = open_both(site.dir.path())?;
        let mut entered = release.entered.try_clone()?;
        let router = site.router.clone();
        let token = crate::deployments_site::token_of(DEPLOYER);
        let first = tokio::spawn(async move {
            let response = crate::fixture::call(&router, "POST", REFRESH, Some(&token), axum::body::Body::empty())
                .await
                .map_err(|error| error.to_string())?;
            crate::fixture::body_json(response).await.map_err(|error| error.to_string())
        });
        timeout(HANG_GUARD, tokio::task::spawn_blocking(move || entered.read_exact(&mut [0; 1]))).await???;
        assert_eq!(site.world.reads.available_permits(), POOL - 1);
        assert_eq!(log_of(&site), ["open", "older", "late"]);
        assert_eq!(site.world.pool.available_permits(), POOL - 1);
        for row in locked(&site.world.rows).iter_mut() {
            row.state = state.to_owned();
            row.reason = (state == "failed").then(|| "busy".to_owned());
            row.finished_at = Some(1);
        }
        release.gate.write_all(&[1])?;
        let body = timeout(HANG_GUARD, first).await???;
        assert_eq!((count(&body, "raced"), body.get("settled_failed")), (Some(1), Some(&json!([]))), "{body}");
        let row = row_of(&site, "pilot-1")?;
        assert_eq!((row.state.as_str(), row.finished_at), (state, Some(1)));
        assert_ne!(row.reason.as_deref(), Some("install_failed"));
    }
    Ok(())
}


#[tokio::test]
async fn an_order_that_may_have_left_is_settled_by_its_outcome_or_by_its_age() -> TestResult {
    for (age, lines, state, reason, finished) in [
        (0, format!("{NOW} success ok\n"), "succeeded", None, true),
        (0, format!("{NOW} failure rollback_failed\n"), "failed", Some("rollback_failed"), true),
        (0, String::new(), "failed", Some("publish_unconfirmed"), false),
        (PATIENCE, String::new(), "failed", Some("publish_unconfirmed"), false),
        (PATIENCE + 1, String::new(), "failed", Some("publish_unconfirmed"), true),
        (PATIENCE + 1, "!malformed\n".to_owned(), "failed", Some("publish_unconfirmed"), true),
        (PATIENCE + 1, "!down\n".to_owned(), "failed", Some("publish_unconfirmed"), false),
    ] {
        let site = site()?;
        let digest = digest_now(&site, NAME)?;
        *locked(&site.world.rows) = vec![unconfirmed("pilot-1", SEQUENCE, age, &digest)];
        plant(&site, "pilot-1", SEQUENCE, &lines)?;
        let (_status, body) = refresh(&site).await?;
        let row = row_of(&site, "pilot-1")?;
        assert_eq!((row.state.as_str(), row.reason.as_deref()), (state, reason), "{age} {lines}");
        assert_eq!(row.finished_at.is_some(), finished, "{age} {lines}");
        let closed = finished && reason == Some("publish_unconfirmed");
        assert_eq!(count(&body, "closed"), Some(u64::from(closed)), "{body}");
        let (_again, second) = refresh(&site).await?;
        assert_eq!(second.get("settled_failed"), Some(&json!([])));
        assert_eq!(count(&second, "closed"), Some(0), "a settled row is settled once: {second}");
    }
    Ok(())
}


#[tokio::test]
async fn an_order_without_numbers_only_ages_and_is_never_read() -> TestResult {
    let limit = LEAVE + PATIENCE - seconds_of(ORDER_LIFETIME);
    for (age, finished) in [(limit, None), (limit + 1, Some(NOW))] {
        let site = site()?;
        let digest = digest_now(&site, NAME)?;
        *locked(&site.world.rows) = vec![interrupted("pilot-1", age, &digest)];
        let (_status, body) = refresh(&site).await?;
        let row = row_of(&site, "pilot-1")?;
        assert_eq!((row.finished_at, row.reason.as_deref()), (finished, Some(INTERRUPTED_ISSUE)));
        assert_eq!(
            (count(&body, "closed"), count(&body, "unread"), count(&body, "waiting")),
            (Some(u64::from(finished.is_some())), Some(0), Some(0))
        );
        assert!(reads_of(&site).is_empty());
    }
    let raced = site()?;
    *locked(&raced.world.rows) = vec![interrupted("pilot-1", limit + 1, &digest_now(&raced, NAME)?)];
    locked(&raced.world.answers).insert("closed", Vec::new());
    assert_eq!(count(&refresh(&raced).await?.1, "raced"), Some(1));
    Ok(())
}


/// The orders of earlier entries and of other deployments leave the 32 places of their device, and no word of theirs is told as one of this deployment.
#[tokio::test]
async fn what_other_runs_left_on_a_device_stops_counting_once_it_is_old() -> TestResult {
    let old = "0".repeat(DIGEST_CHARS);
    let other = |row: Held| Held {
        deployment: "other".to_owned(),
        ..row
    };
    let site = site()?;
    let far = PATIENCE + LEAVE + 1;
    *locked(&site.world.rows) = vec![
        ordered("pilot-1", OLD_SEQUENCE, PATIENCE + 1, &old),
        other(ordered("pilot-1", OLD_SEQUENCE + 1, PATIENCE + 1, &old)),
        other(ordered("pilot-2", OLD_SEQUENCE, PATIENCE + 1, &old)),
        unconfirmed("pilot-2", OLD_SEQUENCE + 1, PATIENCE + 1, &old),
        interrupted("srv-1", far, &old),
        Held {
            started_at: NOW - far,
            ..held("srv-2", "issuing", None, &old)
        },
        ordered("srv-3", OLD_SEQUENCE, PATIENCE, &old),
        ordered("stranger", OLD_SEQUENCE, PATIENCE + 1, &old),
        Held {
            tenant: "other".to_owned(),
            ..ordered("pilot-1", OLD_SEQUENCE, PATIENCE + 1, &old)
        },
    ];
    plant(&site, "pilot-1", OLD_SEQUENCE, &format!("{} success ok\n", NOW - PATIENCE))?;
    plant(&site, "pilot-1", OLD_SEQUENCE + 1, "!down\n")?;
    let (_status, body) = refresh(&site).await?;
    let record = audit_lines(&site, "deployment.refresh")?.pop().ok_or("no record")?;
    let cut = "0".repeat(DIGEST_CUT);
    assert_eq!(
        record.pointer("/parameters/closed_orders"),
        Some(&json!(format!(
            "aged:{NAME}/{cut}/srv-1,aged:{NAME}/{cut}/srv-2,succeeded:{NAME}/{cut}/pilot-1,no_outcome:other/{cut}/pilot-2,aged:{NAME}/{cut}/pilot-2"
        )))
    );
    assert_eq!(
        body,
        json!({
            "digest": digest_now(&site, NAME)?, "settled_succeeded": [], "settled_failed": [],
            "waiting": 0, "unread": 0, "outcome_unreadable": 0, "raced": 0, "closed": CLOSED
        })
    );
    let ends: Vec<(String, Option<String>, bool)> = locked(&site.world.rows)
        .iter()
        .map(|row| (row.state.clone(), row.reason.clone(), row.finished_at.is_some()))
        .collect();
    let end = |state: &str, reason: Option<&str>, finished: bool| (state.to_owned(), reason.map(str::to_owned), finished);
    assert_eq!(
        ends,
        [
            end("succeeded", None, true),
            end("issued", None, false),
            end("failed", Some("no_outcome"), true),
            end("failed", Some("publish_unconfirmed"), true),
            end("failed", Some("interrupted_issue"), true),
            end("failed", Some("interrupted_issue"), true),
            end("issued", None, false),
            end("issued", None, false),
            end("issued", None, false),
        ]
    );
    Ok(())
}


/// What this deployment could not read is its own business only: an old order of another run is tried again later, and not counted.
#[tokio::test]
async fn an_old_order_of_another_run_that_is_not_read_is_neither_counted_nor_changed() -> TestResult {
    let site = site()?;
    *locked(&site.world.rows) = vec![ordered("pilot-1", OLD_SEQUENCE, PATIENCE + 1, &"0".repeat(DIGEST_CHARS))];
    let all = Arc::clone(&site.world.reads).acquire_many_owned(u32::try_from(POOL)?).await?;
    let (_status, body) = refresh(&site).await?;
    assert_eq!((count(&body, "unread"), count(&body, "closed")), (Some(0), Some(0)), "{body}");
    assert_eq!(state_of(&site, "pilot-1")?.0, "issued");
    drop(all);
    assert_eq!(count(&refresh(&site).await?.1, "closed"), Some(1));
    Ok(())
}


/// Without the settling the device would stay `agent_unconfirmed_full` for good.
#[tokio::test]
async fn a_device_full_of_old_orders_takes_a_new_one_after_the_settling_of_the_same_call() -> TestResult {
    let site = site()?;
    let old = "0".repeat(DIGEST_CHARS);
    *locked(&site.world.rows) = vec![unconfirmed("pilot-1", OLD_SEQUENCE, PATIENCE + 1, &old)];
    *locked(&site.world.caps) = platform::deployments_store::StartCaps { rows: ROOM, device: 1 };
    let (_status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(body.get("issued"), Some(&json!(["pilot-1", "pilot-2"])), "{body}");
    assert_eq!(body.get("failed"), Some(&json!([])));
    Ok(())
}


#[tokio::test]
async fn a_refresh_needs_the_run_permission_and_an_empty_body_and_never_orders() -> TestResult {
    let site = reported(0, &format!("{NOW} success ok\n"))?;
    for (user, status) in [(None, UNAUTHORIZED), (Some(READER), FORBIDDEN), (Some(ANALYST), FORBIDDEN)] {
        assert_eq!(send(&site, "POST", REFRESH, user, "").await?.0, status);
    }
    let long = "x".repeat(OVER_BODY_LIMIT);
    for (path, body, status, code) in [
        (REFRESH, "{}", BAD_REQUEST, "bad_request"),
        (REFRESH, long.as_str(), TOO_LARGE, "payload_too_large"),
        ("/deployments/nginx-security/refresh?tenant=other", "", BAD_REQUEST, "bad_request"),
        ("/deployments/%2e%2e/refresh", "", BAD_REQUEST, "bad_request"),
        ("/deployments/absent/refresh", "", NOT_FOUND, "deployment_not_found"),
    ] {
        let (answered, text) = send(&site, "POST", path, Some(DEPLOYER), body).await?;
        assert_eq!((answered, code_of(&text)), (status, code), "{path}");
        let record = audit_lines(&site, "deployment.refresh")?.pop().ok_or("no record")?;
        assert_eq!(record.pointer("/parameters/reason"), Some(&json!(code)), "{record}");
        assert_eq!(record.get("outcome"), Some(&json!("denied")));
        assert!(record.pointer("/parameters/settled_failed").is_none(), "{record}");
    }
    assert!(log_of(&site).is_empty() && reads_of(&site).is_empty());
    let all = Arc::clone(&site.world.pool).acquire_many_owned(u32::try_from(POOL)?).await?;
    let (busy, full) = refresh(&site).await?;
    assert_eq!((busy, code_of(&full)), (TOO_MANY, "too_many_requests"));
    drop(all);
    let (status, body) = refresh(&site).await?;
    let digest = digest_now(&site, NAME)?;
    assert_eq!(status, OK);
    assert_eq!(
        body,
        json!({
            "digest": digest, "settled_succeeded": ["pilot-1"], "settled_failed": [],
            "waiting": 1, "unread": 0, "outcome_unreadable": 0, "raced": 0, "closed": 0
        })
    );
    assert_eq!(log_of(&site), ["open", "older", "late", "succeeded pilot-1"]);
    assert!(no_order(&site));
    let record = audit_lines(&site, "deployment.refresh")?.pop().ok_or("no record")?;
    assert_eq!(
        (record.get("outcome"), record.get("target"), record.get("parameters")),
        (
            Some(&json!("success")),
            Some(&json!(NAME)),
            Some(&json!({
                "deployment": NAME, "entry_digest": digest.get(..DIGEST_CUT), "settled_succeeded": "pilot-1", "settled_failed": "",
                "waiting": "1", "unread": "0", "outcome_unreadable": "0", "raced": "0", "closed": "0", "closed_orders": ""
            }))
        )
    );
    Ok(())
}


/// With every device reported, a refresh still orders nothing, and it needs no passkey login.
#[tokio::test]
async fn a_refresh_after_the_last_success_of_a_wave_leaves_the_next_one_closed() -> TestResult {
    let site = site_in(LoginMode::Password)?;
    set_file(&site, Some(example_with("        soak_seconds: 3600\n", "")?));
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = vec![ordered("pilot-1", SEQUENCE, 0, &digest), ordered("pilot-2", SEQUENCE + 1, 0, &digest)];
    plant(&site, "pilot-1", SEQUENCE, &format!("{NOW} success ok\n"))?;
    plant(&site, "pilot-2", SEQUENCE + 1, &format!("{NOW} success ok\n"))?;
    let (status, body) = refresh(&site).await?;
    assert_eq!((status, body.get("settled_succeeded")), (OK, Some(&json!(["pilot-1", "pilot-2"]))));
    assert!(no_order(&site));
    assert_eq!(states_of(&site).len(), TWO);
    assert_eq!(send(&site, "POST", ADVANCE, Some(DEPLOYER), "{}").await?.0, BAD_REQUEST);
    Ok(())
}


#[tokio::test]
async fn a_store_failure_ends_the_call_and_what_was_settled_before_it_is_in_the_record() -> TestResult {
    for step in ["open", "older", "late", "succeeded"] {
        let site = reported(0, &format!("{NOW} success ok\n"))?;
        *locked(&site.world.failing) = Some(step);
        let (status, body) = refresh(&site).await?;
        assert_eq!((status, code_of(&body)), (UNAVAILABLE, "deployments_unavailable"), "{step}");
        assert_eq!(state_of(&site, "pilot-1")?.0, "issued");
    }
    let half = reported(0, &format!("{NOW} success ok\n"))?;
    plant(&half, "pilot-2", SEQUENCE + 1, &format!("{NOW} failure install_failed\n"))?;
    *locked(&half.world.failing) = Some("outcome_failed");
    assert_eq!(refresh(&half).await?.0, UNAVAILABLE);
    let record = audit_lines(&half, "deployment.refresh")?.pop().ok_or("no record")?;
    assert_eq!(
        (record.get("outcome"), record.pointer("/parameters/settled_succeeded")),
        (Some(&json!("denied")), Some(&json!("pilot-1")))
    );
    let aged = site()?;
    *locked(&aged.world.rows) = vec![interrupted("pilot-1", PATIENCE + LEAVE + 1, &digest_now(&aged, NAME)?)];
    *locked(&aged.world.failing) = Some("closed");
    assert_eq!(refresh(&aged).await?.0, UNAVAILABLE);
    Ok(())
}


#[tokio::test]
async fn a_refresh_whose_audit_fails_is_logged_and_still_answers() -> TestResult {
    let (_guard, buffer) = capture();
    let site = reported(0, "")?;
    let caller = |append| Caller {
        app: Arc::clone(&site.state),
        identity: site.state.identity.load_full(),
        request_id: "r-1".to_owned(),
        user: "oidc:9".to_owned(),
        append,
        note: Vec::new(),
    };
    let broken: platform::types::AppendFn = |_app, _entry| Err("the disk is full".into());
    let view = run_refresh(caller(broken), site.backend.clone(), Ok(NAME.to_owned()), Ok(())).await;
    assert_eq!(view.map(|answer| answer.settled.waiting), Ok(PAIR));
    assert!(logged(&buffer).contains("deployment refresh audit failed"));
    assert!(run_refresh(caller(append_advance), site.backend.clone(), Ok(NAME.to_owned()), Ok(()))
        .await
        .is_ok());
    Ok(())
}


#[tokio::test]
async fn a_read_that_fails_is_logged_by_category_and_says_nothing_of_the_device() -> TestResult {
    let (_guard, buffer) = capture();
    for error in [
        OutcomeReadError::BadKey,
        OutcomeReadError::Window,
        OutcomeReadError::ProfileChanged(1),
        OutcomeReadError::Unavailable,
        OutcomeReadError::Refused,
        OutcomeReadError::Setup,
    ] {
        assert_eq!(read_verdict(&Ok(Err(error))), Verdict::StoreFailed);
    }
    for error in [OutcomeReadError::MalformedReply, OutcomeReadError::BodyOverCap] {
        assert_eq!(read_verdict(&Ok(Err(error))), Verdict::Unreadable);
    }
    let pending = tokio::spawn(std::future::pending::<Result<OutcomeRows, OutcomeReadError>>());
    pending.abort();
    assert_eq!(read_verdict(&pending.await), Verdict::StoreFailed);
    let text = logged(&buffer);
    assert!(
        text.contains("deployment outcome read failed") && text.contains("malformed_reply") && text.contains("deployment outcome task failed"),
        "{text}"
    );
    Ok(())
}


#[test]
fn a_verdict_is_final_or_waits_by_its_kind_and_its_age() -> TestResult {
    let pair = |outcome: &str, reason: &str| OutcomePair {
        outcome: outcome.to_owned(),
        reason: reason.to_owned(),
    };
    assert_eq!(rows_verdict(&OutcomeRows { pairs: Vec::new() }), Verdict::Waiting);
    assert_eq!(pair_verdict(&pair("success", "ok")), Verdict::Succeeded);
    assert_eq!(
        rows_verdict(&OutcomeRows {
            pairs: vec![pair("failure", "busy"), pair("success", "ok")]
        }),
        Verdict::Failed(OUTCOME_CONFLICT)
    );
    for (one, two, word) in [
        (("failure", "busy"), ("failure", "rollback_failed"), "rollback_failed"),
        (("failure", "interrupted"), ("success", "ok"), "interrupted"),
        (
            ("failure", "protected_package_lost"),
            ("failure", "rollback_failed"),
            "protected_package_lost",
        ),
        (("success", "rollback_failed"), ("success", "ok"), OUTCOME_CONFLICT),
        (("failure", "nice"), ("done", "interrupted"), OUTCOME_CONFLICT),
    ] {
        let pairs = vec![pair(one.0, one.1), pair(two.0, two.1)];
        assert_eq!(rows_verdict(&OutcomeRows { pairs }), Verdict::Failed(word));
    }
    for (verdict, late, issued, step) in [
        (Verdict::Succeeded, true, true, Step::Succeed),
        (Verdict::Failed("busy"), true, false, Step::Fail("busy")),
        (Verdict::Waiting, false, true, Step::Wait),
        (Verdict::Waiting, true, true, Step::Fail(NO_OUTCOME)),
        (Verdict::Waiting, true, false, Step::Close),
        (Verdict::Unreadable, false, false, Step::Unreadable),
        (Verdict::Unreadable, true, true, Step::Fail(NO_OUTCOME)),
        (Verdict::Unreadable, true, false, Step::Close),
        (Verdict::StoreFailed, true, true, Step::Unreadable),
        (Verdict::StoreFailed, true, false, Step::Unreadable),
    ] {
        assert_eq!(step_of(verdict, late, issued), step, "{verdict:?} {late} {issued}");
    }
    Ok(())
}


#[test]
fn the_times_hold_their_relations_and_a_huge_stored_time_never_wraps() -> TestResult {
    assert_eq!(OUTCOME_WAIT_SECONDS, WAIT_SECONDS);
    assert_eq!(patience_seconds() + seconds_of(ORDER_LIFETIME), PATIENCE);
    assert_eq!(leave_seconds(), LEAVE);
    assert!(leave_seconds() > ISSUING_GRACE_SECONDS);
    const { assert!(OUTCOME_WAIT_SECONDS > CLOCK_SKEW_SECONDS + OUTCOME_SETTLE_SECONDS) };
    let run = |started_at: i64, order: Option<OrderNumbers>| -> Result<OpenRun, TestError> {
        Ok(OpenRun {
            key: RunKey {
                scope: tenant_scope("acme")?,
                deployment: NAME.to_owned(),
                digest: "a".repeat(DIGEST_CHARS),
            },
            device: format!("d-{started_at}"),
            issued: true,
            order,
            started_at,
        })
    };
    let numbers = |expires_at: u64| OrderNumbers {
        sequence: 1,
        issued_at: 1,
        expires_at,
    };
    assert_eq!(deadline_of(&run(i64::MAX, None)?), i64::MAX);
    assert_eq!(deadline_of(&run(0, Some(numbers(u64::MAX)))?), i64::MAX);
    assert_eq!(deadline_of(&run(0, Some(numbers(1)))?), 1 + patience_seconds());
    let own = vec![run(0, None)?, run(1, None)?, run(THIRD, None)?];
    let names = |turn: usize| -> Vec<i64> {
        reading_order(own.clone(), own.iter().take(1).cloned().collect(), own.clone(), (turn, 1))
            .iter()
            .map(|(late, held)| if *late { held.started_at + LATE_MARK } else { held.started_at })
            .collect()
    };
    assert_eq!(names(0), [0, 1, THIRD, 0, LATE_MARK + 1, LATE_MARK + THIRD, LATE_MARK]);
    assert_eq!(names(THREE + 1), [1, THIRD, 0, 0, LATE_MARK + 1, LATE_MARK + THIRD, LATE_MARK]);
    assert!(reading_order(Vec::new(), Vec::new(), Vec::new(), (THREE, THREE)).is_empty());
    Ok(())
}


#[test]
fn a_stored_order_outside_its_bounds_is_refused_by_column() -> TestResult {
    let scope = tenant_scope("acme")?;
    let text = |value: &str| Cell::Text(value.to_owned());
    let row =
        |sequence: Cell, issued: Cell, expires: Cell| vec![text("d"), text("a"), text("pc"), text("issued"), sequence, issued, expires, Cell::Int(1)];
    assert_eq!(decode_open(&scope, &row(Cell::Null, Cell::Null, Cell::Null))?.order, None);
    for cells in [
        row(Cell::Int(-1), Cell::Int(1), Cell::Int(1)),
        row(Cell::Int(1), Cell::Int(-1), Cell::Int(1)),
        row(Cell::Int(1), Cell::Int(1), Cell::Int(-1)),
        row(Cell::Int(1), Cell::Int(1), Cell::Null),
        Vec::new(),
    ] {
        assert!(decode_open(&scope, &cells).is_err(), "{cells:?}");
    }
    let full = row(Cell::Int(1), Cell::Int(1), Cell::Int(1));
    for length in 0..full.len() {
        assert!(decode_open(&scope, &full.iter().take(length).cloned().collect()).is_err(), "{length}");
    }
    Ok(())
}


/// The redaction of the audit reads `token:` as a credential: the word comes first, so a device named so hides nothing after it.
#[tokio::test]
async fn a_device_named_like_a_credential_erases_nothing_of_the_record() -> TestResult {
    let report = SettleReport {
        settled_failed: vec![
            FailedDevice {
                device: "pc-token".to_owned(),
                reason: "busy",
            },
            FailedDevice {
                device: "pc-basic".to_owned(),
                reason: "lock_busy",
            },
        ],
        ..SettleReport::default()
    };
    let written = "busy:pc-token,lock_busy:pc-basic";
    assert!(settle_parameters(&report).contains(&("settled_failed", written.to_owned())));
    let site = site()?;
    set_file(
        &site,
        Some(example_with(
            "          - pilot-1\n          - pilot-2\n",
            "          - pc-token\n          - pc-basic\n",
        )?),
    );
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = vec![ordered("pc-token", SEQUENCE, 0, &digest), ordered("pc-basic", SEQUENCE, 0, &digest)];
    plant(&site, "pc-token", SEQUENCE, &format!("{NOW} failure busy\n"))?;
    plant(&site, "pc-basic", SEQUENCE, &format!("{NOW} failure lock_busy\n"))?;
    refresh(&site).await?;
    let record = audit_lines(&site, "deployment.refresh")?.pop().ok_or("no record")?;
    assert_eq!(record.pointer("/parameters/settled_failed"), Some(&json!(written)), "{record}");
    Ok(())
}


/// Every error an issue can end with, and the words the settling and the grace write: `web-ui` shows these and no others.
#[test]
fn the_failure_words_the_platform_stores_are_the_twelve_of_the_list() -> TestResult {
    let order = || Box::new(crate::deployments_site::order_of("acme", "pilot-1", IssueAction::Ping, 1));
    let published = [
        PublishRefusal::Full,
        PublishRefusal::Unavailable,
        PublishRefusal::TimedOut,
        PublishRefusal::Unconfirmed,
        PublishRefusal::Duplicate,
    ]
    .map(|refusal| IssueError::Publish { issued: order(), refusal });
    let stored: BTreeSet<&str> = [
        IssueError::InvalidAgent,
        IssueError::InvalidTenant,
        IssueError::NoKey,
        IssueError::OrderTooLarge,
        IssueError::KeyUnusable(KeyRefusal::Revoked),
        IssueError::SequenceGap,
        IssueError::AgentLimit,
        IssueError::Range,
        IssueError::Hook("refused".into()),
    ]
    .iter()
    .chain(&published)
    .map(|error| issue_failure(error).0)
    .chain([INTERRUPTED_ISSUE, NO_OUTCOME, OUTCOME_CONFLICT])
    .collect();
    assert_eq!(stored, BTreeSet::from(PLATFORM_WORDS));
    assert!(PLATFORM_WORDS.iter().all(|word| !DEPLOY_FAILURE_WORDS.contains(word)));
    assert!(PLATFORM_WORDS.iter().all(|word| platform::deployments_store::valid_reason(word)));
    Ok(())
}


/// The outcome of an order is read by the one wrapper that owns a permit until the call to ClickHouse ends.
#[test]
fn the_module_has_no_blocking_wrapper_of_its_own() -> TestResult {
    let source = fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/deployments_outcome.rs"))?;
    assert!(source.contains("permitted_read(") && !source.contains("spawn_blocking") && !source.contains("acquire"));
    Ok(())
}
