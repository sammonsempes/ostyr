//! A machine that is not there gets no order: what an advance does with it, what the detail page says of it, and what both do when nobody can tell.
use crate::agents::seen_line;
use crate::command_outcomes::{ok_reply, stand};
use crate::commands_site::{capture, logged};
use crate::deployments_advance::{field, issues, last_record, names, refused_unburnt, wide};
use crate::deployments_site::{
    advance_body, advance_while, all_back, code_of, confirm, confirmed_advance, digest_now, example_with, heard_ago, hearing_began, held,
    hold_hearing, locked, log_of, parsed, plant, prove, send, set_file, silence, site, states_of, token_of, used, Site, ADVANCE, DEPLOYER, EXAMPLE,
    NAME, NOW, POOL, READER, REQUEST, SECOND_REQUEST,
};
use crate::events::{bound_port, write_settings_timed, PATIENT_TIMEOUT_MS};
use crate::fixture::{body_json, call};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use hunt_packs::events::{load_events_settings, EventsError, LimitKind};
use platform::agents::{fetch_seen, AgentSeen, AgentsSource, AgentsView, Asked, MILLIS_PER_SECOND, PRESENCE_FRESH_SECONDS};
use platform::deployments::{deployments_router, heard_times, ADVANCE_TOO_SLOW, NO_MACHINE_PRESENT, PAGE_PRESENCE_WAIT, PRESENCE_UNAVAILABLE};
use platform::deployments_advance::{ADVANCE_BUDGET_SECONDS, DEPLOY_MFA_MAX_AGE_SECONDS, MAX_ISSUE_PER_ADVANCE};
use remote_shell::store_model::Cell;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{advance, timeout, Instant};


const HANG_GUARD: Duration = Duration::from_secs(30);


const OK: u16 = 200;


const FORBIDDEN: u16 = 403;


const CONFLICT: u16 = 409;


const TOO_MANY: u16 = 429;


const DETAIL: &str = "/deployments/nginx-security";


const NOW_TEXT: &str = "2027-01-15T08:00:00Z";


const TWO: usize = 2;


const THREE: usize = 3;


const FULL_WAVE: usize = 256;


const REQUEST_AGE: i64 = 600;


const SOAK_SECONDS: i64 = 3_600;


/// How long the reads of the outcomes last in the tests of the clock.
const SETTLE: u64 = 15;


const SETTLE_TEXT: &str = "!slow 15\n";


const TOO_LONG_TEXT: &str = "!slow 21\n";


const EXACT_TEXT: &str = "!slow 20\n";


const SEQUENCE: i64 = 1;


const PRESSES: usize = 20;


const FAILURE_CATEGORIES: usize = 9;


/// The confirmation already made is sent again.
async fn press(site: &Site, id: &str) -> Result<(u16, Value), TestError> {
    let digest = digest_now(site, NAME)?;
    send(site, "POST", ADVANCE, Some(DEPLOYER), &advance_body(&digest, id)).await
}


async fn page(site: &Site) -> Result<Value, TestError> {
    let (status, body) = send(site, "GET", DETAIL, Some(READER), "").await?;
    assert_eq!(status, OK, "{body}");
    Ok(body)
}


/// The last heartbeats the page shows, by machine.
fn seen_on(body: &Value) -> Vec<(&str, Option<&str>)> {
    body.get("waves")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|wave| wave.get("devices").and_then(Value::as_array))
        .flatten()
        .filter_map(|device| {
            Some((
                device.get("device").and_then(Value::as_str)?,
                device.get("last_seen").and_then(Value::as_str),
            ))
        })
        .collect()
}


fn hears(site: &Site) -> usize {
    log_of(site).iter().filter(|line| line.starts_with("presence ")).count()
}


fn presence_reads(site: &Site) -> Vec<Duration> {
    locked(&site.world.asked).iter().map(|(_tenant, _request, wait)| *wait).collect()
}


/// A refusal of the module before the use of the confirmation: its code, its fixed text, no order, no row, and the request still usable.
fn kept(site: &Site, answer: &(u16, Value), refusal: &platform::commands::Refusal) -> TestResult {
    let (status, body) = answer;
    assert_eq!((*status, code_of(body)), (refusal.status.as_u16(), refusal.code), "{body}");
    assert_eq!(body.pointer("/error/message").and_then(Value::as_str), Some(refusal.message));
    assert!(states_of(site).iter().all(|(_device, state, _reason)| state != "issuing"));
    refused_unburnt(site, REQUEST, refusal.code)
}


#[tokio::test]
async fn an_absent_machine_gets_no_order_and_no_row_and_is_named_in_the_answer_and_the_audit() -> TestResult {
    let site = site()?;
    set_file(&site, Some(wide(THREE)?));
    silence(&site, &["dev-001"]);
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(status, OK, "{body}");
    assert_eq!(names(&body, "issued"), ["dev-000", "dev-002"]);
    assert_eq!(names(&body, "absent"), ["dev-001"]);
    assert_eq!(
        (body.get("failed"), body.get("deferred"), body.get("stopped")),
        (Some(&json!([])), Some(&json!([])), Some(&Value::Null))
    );
    let rows: Vec<String> = states_of(&site).into_iter().map(|(device, _state, _reason)| device).collect();
    assert_eq!(rows, ["dev-000", "dev-002"]);
    assert_eq!(issues(&site), ["issue dev-000", "issue dev-002"]);
    let record = last_record(&site, "deployment.advance")?;
    assert_eq!(field(&record, "absent"), Some("dev-001"));
    assert_eq!((field(&record, "devices"), field(&record, "failed")), (Some("dev-000,dev-002"), Some("")));
    assert_eq!(record.get("outcome"), Some(&json!("success")));
    Ok(())
}


#[tokio::test]
async fn a_machine_is_absent_one_second_after_two_minutes_and_the_page_draws_the_same_line() -> TestResult {
    let site = site()?;
    heard_ago(&site, "pilot-1", PRESENCE_FRESH_SECONDS);
    heard_ago(&site, "pilot-2", PRESENCE_FRESH_SECONDS + 1);
    let shown = page(&site).await?;
    assert_eq!(names(&shown, "held_by"), ["pilot-2"]);
    let (_status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(
        (names(&body, "issued"), names(&body, "absent")),
        (vec!["pilot-1".to_owned()], vec!["pilot-2".to_owned()])
    );
    Ok(())
}


#[tokio::test]
async fn absent_machines_at_the_head_of_the_file_do_not_take_the_places_of_the_others() -> TestResult {
    let site = site()?;
    set_file(&site, Some(wide(MAX_ISSUE_PER_ADVANCE + TWO)?));
    let quiet: Vec<String> = (0..MAX_ISSUE_PER_ADVANCE).map(|index| format!("dev-{index:03}")).collect();
    silence(&site, &quiet.iter().map(String::as_str).collect::<Vec<_>>());
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(status, OK, "{body}");
    assert_eq!(names(&body, "issued"), ["dev-064", "dev-065"]);
    assert_eq!(names(&body, "absent"), quiet);
    assert!(names(&body, "deferred").is_empty());
    let record = last_record(&site, "deployment.advance")?;
    assert_eq!(field(&record, "absent"), Some(quiet.join(",").as_str()));
    Ok(())
}


#[tokio::test]
async fn when_every_machine_is_absent_the_confirmation_waits_for_one_until_its_proof_is_too_old() -> TestResult {
    let max_age = i64::try_from(DEPLOY_MFA_MAX_AGE_SECONDS)?;
    for (age, status) in [(max_age, OK), (max_age + 1, FORBIDDEN)] {
        let site = site()?;
        let digest = digest_now(&site, NAME)?;
        silence(&site, &["pilot-1", "pilot-2"]);
        confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
        locked(&site.world.requests)
            .iter_mut()
            .for_each(|cells| cells.created_at = NOW - REQUEST_AGE);
        kept(&site, &press(&site, REQUEST).await?, &NO_MACHINE_PRESENT)?;
        assert!(states_of(&site).is_empty());
        all_back(&site);
        prove(&site, REQUEST, DEPLOYER, NOW - age)?;
        let (answered, body) = press(&site, REQUEST).await?;
        assert_eq!(answered, status, "{body}");
        if status == OK {
            assert_eq!(names(&body, "issued"), ["pilot-1", "pilot-2"]);
            assert!(used(&site, REQUEST));
        } else {
            assert_eq!(code_of(&body), "mfa_expired");
            refused_unburnt(&site, REQUEST, "mfa_expired")?;
        }
    }
    Ok(())
}


#[tokio::test]
async fn a_reader_that_fails_or_has_no_place_orders_nothing_and_keeps_the_confirmation() -> TestResult {
    let failures = [
        EventsError::BadRequest,
        EventsError::Clock,
        EventsError::ReadLimit(LimitKind::Rows),
        EventsError::Malformed,
        EventsError::ProfileChanged(1),
        EventsError::Unavailable,
        EventsError::Refused,
        EventsError::Setup,
        EventsError::Join,
    ];
    assert_eq!(failures.len(), FAILURE_CATEGORIES);
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let (_guard, buffer) = capture();
    for failure in failures {
        *locked(&site.world.deaf) = Some(failure);
        kept(&site, &press(&site, REQUEST).await?, &PRESENCE_UNAVAILABLE)?;
    }
    assert!(logged(&buffer).contains("the machines of a wave could not be asked for"));
    *locked(&site.world.deaf) = None;
    let all = Arc::clone(&site.world.reads).acquire_many_owned(u32::try_from(POOL)?).await?;
    let before = hears(&site);
    kept(&site, &press(&site, REQUEST).await?, &PRESENCE_UNAVAILABLE)?;
    assert_eq!(hears(&site), before);
    drop(all);
    assert_eq!(press(&site, REQUEST).await?.0, OK);
    Ok(())
}


/// The first machine has an order that is read for `settle`; the second is to be ordered.
fn half_done(settle: &str) -> Result<Site, TestError> {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = vec![held("pilot-1", "issued", None, &digest)];
    plant(&site, "pilot-1", SEQUENCE, settle)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    Ok(site)
}


#[tokio::test(start_paused = true)]
async fn the_presence_read_gets_what_is_left_of_the_budget_and_a_spent_one_keeps_the_confirmation() -> TestResult {
    let left = ADVANCE_BUDGET_SECONDS - SETTLE;
    for (hearing, enough) in [(left + 1, false), (left, false), (left - 1, true)] {
        let site = half_done(SETTLE_TEXT)?;
        *locked(&site.world.slow_hearing) = Some(Duration::from_secs(hearing));
        let answer = press(&site, REQUEST).await?;
        if enough {
            assert_eq!((answer.0, names(&answer.1, "issued")), (OK, vec!["pilot-2".to_owned()]));
        } else {
            kept(&site, &answer, &ADVANCE_TOO_SLOW)?;
        }
        assert_eq!(presence_reads(&site), [Duration::from_secs(left)], "{hearing}");
    }
    let nobody = half_done(SETTLE_TEXT)?;
    silence(&nobody, &["pilot-2"]);
    *locked(&nobody.world.slow_hearing) = Some(Duration::from_secs(left));
    kept(&nobody, &press(&nobody, REQUEST).await?, &NO_MACHINE_PRESENT)?;
    for settle in [EXACT_TEXT, TOO_LONG_TEXT] {
        let site = half_done(settle)?;
        kept(&site, &press(&site, REQUEST).await?, &ADVANCE_TOO_SLOW)?;
        assert!(presence_reads(&site).is_empty(), "{settle}");
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn once_the_confirmation_is_used_the_first_machine_is_tried_whatever_the_clock_says() -> TestResult {
    for (start, word, others) in [(None, "issued", TWO), (Some("taken"), "already_taken", TWO)] {
        let site = site()?;
        set_file(&site, Some(wide(THREE)?));
        *locked(&site.world.slow_use) = Some(Duration::from_secs(ADVANCE_BUDGET_SECONDS));
        if let Some(planted) = start {
            locked(&site.world.answers).insert("start", vec![vec![Cell::Text(planted.to_owned())]]);
        }
        let (status, body) = confirmed_advance(&site, REQUEST).await?;
        assert_eq!((status, names(&body, word)), (OK, vec!["dev-000".to_owned()]), "{body}");
        assert_eq!(names(&body, "deferred").len(), others);
        assert_eq!(issues(&site).len(), usize::from(start.is_none()));
        assert!(used(&site, REQUEST));
    }
    Ok(())
}


#[tokio::test]
async fn a_machine_that_comes_back_is_ordered_once_by_the_next_advance() -> TestResult {
    let site = site()?;
    silence(&site, &["pilot-2"]);
    let (_status, first) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(names(&first, "issued"), ["pilot-1"]);
    all_back(&site);
    let (status, second) = confirmed_advance(&site, SECOND_REQUEST).await?;
    assert_eq!((status, names(&second, "issued")), (OK, vec!["pilot-2".to_owned()]));
    assert!(names(&second, "absent").is_empty());
    assert_eq!(issues(&site), ["issue pilot-1", "issue pilot-2"]);
    Ok(())
}


#[tokio::test]
async fn a_skipped_machine_keeps_the_next_wave_closed_and_is_no_failure() -> TestResult {
    let site = site()?;
    set_file(&site, Some(example_with("stop_after_failures: 1", "stop_after_failures: 0")?));
    let digest = digest_now(&site, NAME)?;
    silence(&site, &["pilot-2"]);
    let (_status, first) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!(
        (names(&first, "issued"), first.get("stopped")),
        (vec!["pilot-1".to_owned()], Some(&Value::Null))
    );
    let mut done = held("pilot-1", "succeeded", None, &digest);
    done.finished_at = Some(NOW - SOAK_SECONDS - 1);
    *locked(&site.world.rows) = vec![done];
    confirm(&site, SECOND_REQUEST, DEPLOYER, NAME, &digest)?;
    let (status, body) = press(&site, SECOND_REQUEST).await?;
    assert_eq!((status, code_of(&body)), (CONFLICT, "no_machine_present"));
    assert!(!used(&site, SECOND_REQUEST));
    assert_eq!(issues(&site), ["issue pilot-1"]);
    let shown = page(&site).await?;
    assert_eq!(
        (shown.get("stopped"), names(&shown, "held_by")),
        (Some(&Value::Null), vec!["pilot-2".to_owned()])
    );
    Ok(())
}


#[tokio::test]
async fn a_full_wave_is_one_read_of_the_tenant_of_the_caller_and_an_empty_plan_is_none() -> TestResult {
    let site = site()?;
    set_file(&site, Some(wide(FULL_WAVE)?));
    let (status, body) = confirmed_advance(&site, REQUEST).await?;
    assert_eq!((status, names(&body, "issued").len()), (OK, MAX_ISSUE_PER_ADVANCE));
    let asked = locked(&site.world.asked).clone();
    let (tenant, request, wait) = asked.first().ok_or("no read")?;
    let every: Vec<String> = (0..FULL_WAVE).map(|index| format!("dev-{index:03}")).collect();
    assert_eq!(asked.len(), 1);
    assert_eq!((tenant.as_str(), &request.asked), ("acme", &Asked::Named(every)));
    assert_eq!(request.now_ms, NOW * MILLIS_PER_SECOND);
    assert!(*wait <= Duration::from_secs(ADVANCE_BUDGET_SECONDS));

    let digest = digest_in_example()?;
    for (rows, word) in [
        (vec![("pilot-1", "issued"), ("pilot-2", "issued")], "waiting"),
        (vec![("pilot-1", "succeeded"), ("pilot-2", "succeeded")], "soaking"),
    ] {
        let idle = crate::deployments_site::site()?;
        silence(&idle, &["srv-1", "srv-2", "srv-3"]);
        *locked(&idle.world.rows) = rows.into_iter().map(|(device, state)| held(device, state, None, &digest)).collect();
        let (_status, answer) = confirmed_advance(&idle, REQUEST).await?;
        assert_eq!(answer.get("stopped"), Some(&json!(word)));
        assert!(names(&answer, "absent").is_empty() && used(&idle, REQUEST));
        assert_eq!(hears(&idle), 0);
        assert!(names(&page(&idle).await?, "held_by").is_empty(), "{word}");
    }
    Ok(())
}


fn digest_in_example() -> Result<String, TestError> {
    crate::deployments_site::digest_in(&parsed(EXAMPLE)?, NAME)
}


#[tokio::test]
async fn the_page_names_who_the_open_wave_waits_for_and_when_each_was_last_heard() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    *locked(&site.world.rows) = vec![held("pilot-1", "issued", None, &digest)];
    heard_ago(&site, "pilot-2", SOAK_SECONDS);
    silence(&site, &["srv-2"]);
    let body = page(&site).await?;
    assert_eq!(
        (body.get("presence"), names(&body, "held_by")),
        (Some(&json!("ok")), vec!["pilot-2".to_owned()])
    );
    assert_eq!(
        seen_on(&body),
        [
            ("pilot-1", None),
            ("pilot-2", Some("2027-01-15T07:00:00Z")),
            ("srv-1", Some(NOW_TEXT)),
            ("srv-2", None),
            ("srv-3", Some(NOW_TEXT)),
        ]
    );
    let asked = locked(&site.world.asked).clone();
    let told: Vec<_> = asked
        .iter()
        .map(|(tenant, request, wait)| (tenant.as_str(), request.asked.clone(), request.now_ms, *wait))
        .collect();
    assert_eq!(told, [("acme", Asked::Everyone, NOW * MILLIS_PER_SECOND, PAGE_PRESENCE_WAIT)]);
    assert_eq!(log_of(&site), ["run", "heard"]);
    Ok(())
}


#[tokio::test]
async fn a_deployment_that_a_failure_holds_waits_for_no_machine() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    silence(&site, &["pilot-2", "srv-1"]);
    *locked(&site.world.rows) = vec![held("pilot-1", "failed", Some("rollback_failed"), &digest)];
    let body = page(&site).await?;
    assert_eq!(
        (body.get("stopped"), body.get("stopped_by")),
        (Some(&json!("rollback_failed")), Some(&json!("pilot-1")))
    );
    assert_eq!((body.get("presence"), names(&body, "held_by")), (Some(&json!("ok")), Vec::new()));
    Ok(())
}


#[tokio::test]
async fn a_page_without_its_heartbeats_is_still_a_page_and_says_so() -> TestResult {
    let site = site()?;
    silence(&site, &["pilot-1"]);
    let (_guard, buffer) = capture();
    let blind = |body: &Value| {
        assert_eq!((body.get("presence"), names(body, "held_by")), (Some(&json!("unavailable")), Vec::new()));
        assert!(seen_on(body).iter().all(|(_device, seen)| seen.is_none()));
        assert_eq!(body.get("package"), Some(&json!("nginx")));
    };
    for failure in [EventsError::Unavailable, EventsError::ReadLimit(LimitKind::Rows), EventsError::Malformed] {
        *locked(&site.world.deaf) = Some(failure);
        blind(&page(&site).await?);
    }
    assert!(logged(&buffer).contains("read_limit"));
    *locked(&site.world.deaf) = None;
    let all = Arc::clone(&site.world.reads).acquire_many_owned(u32::try_from(POOL)?).await?;
    blind(&page(&site).await?);
    drop(all);
    assert_eq!(names(&page(&site).await?, "held_by"), ["pilot-1"]);
    Ok(())
}


#[test]
fn a_time_that_cannot_be_read_is_an_error_and_never_a_machine_left_out() -> TestResult {
    let view = |last_seen: &str| AgentsView {
        agents: vec![AgentSeen {
            agent: "pilot-1".to_owned(),
            last_seen: last_seen.to_owned(),
            version: "1.0.0".to_owned(),
        }],
        now: NOW_TEXT.to_owned(),
        window_hours: 1,
    };
    assert_eq!(
        heard_times(view(NOW_TEXT))?.get("pilot-1"),
        Some(&(NOW_TEXT.to_owned(), NOW * MILLIS_PER_SECOND))
    );
    assert_eq!(heard_times(view("yesterday")), Err(EventsError::Malformed));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_page_whose_reader_hangs_ends_after_two_seconds_with_its_connection_given_back_long_before() -> TestResult {
    let site = site()?;
    let (seen, release) = hold_hearing(&site);
    let (router, token) = (site.router.clone(), token_of(READER));
    let asked_at = Instant::now();
    let running = tokio::spawn(async move {
        let response = call(&router, "GET", DETAIL, Some(&token), Body::empty())
            .await
            .map_err(|error| error.to_string())?;
        body_json(response).await.map_err(|error| error.to_string())
    });
    hearing_began(seen).await?;
    assert_eq!(asked_at.elapsed(), Duration::ZERO);
    assert_eq!(site.world.pool.available_permits(), POOL);
    assert_eq!(site.world.reads.available_permits(), POOL - 1);
    advance(PAGE_PRESENCE_WAIT - Duration::from_millis(1)).await;
    assert!(!running.is_finished());
    advance(Duration::from_millis(1)).await;
    let body = running.await??;
    assert_eq!((body.get("presence"), names(&body, "held_by")), (Some(&json!("unavailable")), Vec::new()));
    release.send(())?;
    Ok(())
}


#[tokio::test]
async fn a_slow_store_refuses_the_other_advances_by_name_and_burns_nothing() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, SECOND_REQUEST, DEPLOYER, NAME, &digest)?;
    let (seen, release) = hold_hearing(&site);
    let (router, token, body) = (site.router.clone(), token_of(DEPLOYER), advance_body(&digest, SECOND_REQUEST));
    let first = tokio::spawn(async move {
        let response = call(&router, "POST", ADVANCE, Some(&token), Body::from(body))
            .await
            .map_err(|error| error.to_string())?;
        body_json(response).await.map_err(|error| error.to_string())
    });
    hearing_began(seen).await?;
    let others = Arc::clone(&site.world.reads).acquire_many_owned(u32::try_from(POOL - 1)?).await?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    for _press in 0..PRESSES {
        kept(&site, &press(&site, REQUEST).await?, &PRESENCE_UNAVAILABLE)?;
    }
    let places = Arc::clone(&site.world.pool).acquire_many_owned(u32::try_from(POOL - 1)?).await?;
    assert_eq!(press(&site, REQUEST).await?.0, TOO_MANY);
    drop((others, places));
    release.send(())?;
    let answer = timeout(HANG_GUARD, first).await???;
    assert_eq!(names(&answer, "issued"), ["pilot-1", "pilot-2"]);
    Ok(())
}


#[tokio::test]
async fn a_machine_removed_from_the_file_after_the_presence_read_gets_no_order() -> TestResult {
    let site = site()?;
    let digest = digest_now(&site, NAME)?;
    confirm(&site, REQUEST, DEPLOYER, NAME, &digest)?;
    let (seen, release) = hold_hearing(&site);
    let (router, token, body) = (site.router.clone(), token_of(DEPLOYER), advance_body(&digest, REQUEST));
    let running = tokio::spawn(async move {
        let response = call(&router, "POST", ADVANCE, Some(&token), Body::from(body))
            .await
            .map_err(|error| error.to_string())?;
        body_json(response).await.map_err(|error| error.to_string())
    });
    hearing_began(seen).await?;
    set_file(&site, Some(example_with("          - pilot-1\n", "")?));
    release.send(())?;
    let answer = timeout(HANG_GUARD, running).await???;
    assert_eq!(answer.get("stopped"), Some(&json!("digest_changed")), "{answer}");
    assert_eq!(names(&answer, "deferred"), ["pilot-1", "pilot-2"]);
    assert!(issues(&site).is_empty() && states_of(&site).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_machine_that_comes_back_between_two_advances_at_once_is_ordered_once() -> TestResult {
    let site = site()?;
    silence(&site, &["pilot-2"]);
    let (status, first) = advance_while(&site, &|| {
        all_back(&site);
        Ok(())
    })
    .await?;
    assert_eq!((status, names(&first, "absent")), (OK, vec!["pilot-2".to_owned()]));
    let digest = digest_now(&site, NAME)?;
    let third = "1".repeat(REQUEST.len());
    confirm(&site, SECOND_REQUEST, DEPLOYER, NAME, &digest)?;
    confirm(&site, &third, DEPLOYER, NAME, &digest)?;
    let (left, right) = tokio::join!(press(&site, SECOND_REQUEST), press(&site, &third));
    assert_eq!((left?.0, right?.0), (OK, OK));
    assert_eq!(issues(&site), ["issue pilot-1", "issue pilot-2"]);
    Ok(())
}


/// The production reader behind the advance: one ClickHouse stand-in, the ids and the tenant in the statement it receives.
#[tokio::test]
async fn the_production_reader_decides_who_is_ordered() -> TestResult {
    let site = site()?;
    let (listener, port) = bound_port()?;
    let settings = load_events_settings(&write_settings_timed(site.dir.path(), port, PATIENT_TIMEOUT_MS)?)?;
    let line = seen_line("pilot-2", NOW * MILLIS_PER_SECOND, "");
    let (running, _done) = stand(listener, ok_reply(&line), None);
    let mut backend = site.backend.clone();
    backend.agents = AgentsSource {
        settings: Arc::new(move || settings.clone()),
        read: Arc::new(fetch_seen),
        ..backend.agents
    };
    let real = Site {
        router: core_api::routes::build_router(Arc::clone(&site.state), deployments_router(backend.clone())),
        backend,
        ..site
    };
    let (status, body) = confirmed_advance(&real, REQUEST).await?;
    assert_eq!(
        (status, names(&body, "issued"), names(&body, "absent")),
        (OK, vec!["pilot-2".to_owned()], vec!["pilot-1".to_owned()]),
        "{body}"
    );
    let seen = running.handle.join().map_err(|_panic| "stand-in panicked")??;
    let statement = seen.get(1).ok_or("no read")?;
    assert!(
        statement.contains("param_tenant=acme&") && statement.contains("pilot-1") && statement.contains("pilot-2"),
        "{statement}"
    );
    Ok(())
}
