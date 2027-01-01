//! An update leaves only for a machine that is there: what the request and the order answer for one that is not, and when nobody can tell.
use crate::binary::{refused_with, run_to_end, write_site, CLOSED_PORT};
use crate::command_approval::caller_of;
use crate::command_confirm::{
    classed, confirm_policy, confirm_update, confirmed, digest_of, frozen_clock, gate_rows, last_issue, last_reason, map_text, mapped, pending,
    pending_at, proof_held, requested, site_now, state_of, update_action, with_request, POLICY_TEXT, REQUEST_ID,
};
use crate::command_outcomes::{ok_reply, stand};
use crate::command_requests::{admin, harness, harness_with, stored_of, update_body as request_body, with_field};
use crate::commands::{audit_text, body_of, code_of, post, published, site_with_clock, site_with_extra, Site, HANG_GUARD};
use crate::commands_sensitive::{admin_post, policies, policy_body, sensitive_lines, session_for, site_of, update_body, FULL};
use crate::commands_site::{
    capture, commands_lines, logged, STATUS_BAD_REQUEST, STATUS_CONFLICT, STATUS_CREATED, STATUS_FORBIDDEN, STATUS_TOO_MANY, STATUS_UNAVAILABLE,
};
use crate::events::{bound_port, write_settings, write_settings_timed, PATIENT_TIMEOUT_MS};
use crate::fixture::{body_json, call, ANALYST, COMMANDER, POLICIER, READER};
use crate::hearing::{began, heard_ago, hold_next, locked, reads};
use crate::types::{PostedLater, TestError, TestResult};
use agent_command::model::PackageManager;
use axum::body::Body;
use command_issue::issue::IssueAction;
use command_issue::limits::Limits;
use core_api::mfa_step_up::lock_tables;
use core_config::reload::{reload, ReloadOutcome};
use core_config::types::SettingsMap;
use hunt_packs::events::{EventsError, LimitKind};
use platform::agents::{Asked, SeenRequest, MILLIS_PER_SECOND, PRESENCE_FRESH_SECONDS};
use platform::commands::{
    append_record, check_present, commands_files_of, needs_presence, run_issue, stub_policy, stub_update, CommandsState, IssueBody, Refusal,
    INTERNAL, MACHINE_ABSENT, POOL_FULL, UPDATE_PRESENCE_UNAVAILABLE,
};
use platform::error::PlatformError;
use platform::events::SETTING_EVENTS_SETTINGS;
use platform::model::Module;
use serde_json::{json, Value};
use std::fs;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Semaphore;
use tokio::time::timeout;


const UPDATE: &str = "/commands/update";


const UPDATE_REQUESTS: &str = "/commands/update/requests";


const POLICY: &str = "/commands/change_policy";


const POLICY_REQUESTS: &str = "/commands/change_policy/requests";


const PING: &str = "/commands/ping";


const AGENT: &str = "agent1";


const TWO: usize = 2;


const THREE_SECONDS: Duration = Duration::from_secs(3);


const PRESSES: usize = 6;


const PLACES: usize = 4;


const SESSION_SECONDS: u32 = 60;


const ABSENT_TEXT: &str =
    "this machine was not heard from in the last two minutes: off, or busy with an installation; nothing was ordered and no request is used";


/// The order of the request already confirmed for `agent1`.
async fn order(site: &Site) -> Result<(u16, Value), TestError> {
    admin_post(site, UPDATE, &with_request(update_body(AGENT), REQUEST_ID)).await
}


fn answered(answer: &(u16, Value), refusal: &Refusal) {
    let (status, body) = answer;
    assert_eq!((*status, code_of(body)), (refusal.status.as_u16(), refusal.code), "{body}");
    assert_eq!(body.pointer("/error/message").and_then(Value::as_str), Some(refusal.message));
}


/// No sequence was taken, nothing was signed or sent, the request and its passkey still serve.
fn kept(site: &Site) -> TestResult {
    assert_eq!(site.script.counter.load(Ordering::SeqCst), 0);
    assert!(published(site).is_empty());
    assert!(!gate_rows(site).seen.contains(&"consume"));
    assert!(proof_held(site, COMMANDER, REQUEST_ID)?);
    Ok(())
}


/// The outcome, target and parameters of the last record of this action.
fn last_record(site: &Site, action: &str) -> Result<Value, TestError> {
    let audit = audit_text(site)?;
    let marker = format!("\"{action}\"");
    let line = audit.lines().rfind(|line| line.contains(&marker)).ok_or("no record")?;
    Ok(serde_json::from_str(line)?)
}


/// The same post from a client of its own, so the test can go on while the server holds it.
fn posted(site: &Site, path: &'static str, body: &Value) -> Result<PostedLater, TestError> {
    let (router, token, text) = (site.router.clone(), session_for(site, COMMANDER)?, body.to_string());
    Ok(tokio::spawn(async move {
        let reply = call(&router, "POST", path, Some(&token), Body::from(text))
            .await
            .map_err(|error| error.to_string())?;
        let status = reply.status().as_u16();
        let json = body_json(reply).await.map_err(|error| error.to_string())?;
        Ok((status, json))
    }))
}


#[tokio::test]
async fn a_request_for_an_absent_machine_is_409_and_makes_no_row_and_one_that_is_there_is_201() -> TestResult {
    let held = harness().await?;
    for age in [Some(PRESENCE_FRESH_SECONDS + 1), None] {
        heard_ago(&held.site.hearing, AGENT, age);
        let answer = admin(&held, UPDATE_REQUESTS, &request_body(AGENT)).await?;
        answered(&answer, &MACHINE_ABSENT);
        assert_eq!(answer.1.pointer("/error/message").and_then(Value::as_str), Some(ABSENT_TEXT));
        assert!(stored_of(&held).is_empty(), "{age:?}");
        let record = last_record(&held.site, "command.request")?;
        assert_eq!(
            (record.get("outcome"), record.get("target")),
            (Some(&json!("denied")), Some(&json!(AGENT)))
        );
        assert_eq!(record.pointer("/parameters/reason"), Some(&json!("machine_absent")));
        assert_eq!(record.pointer("/parameters/action"), Some(&json!("update")));
    }
    heard_ago(&held.site.hearing, AGENT, Some(PRESENCE_FRESH_SECONDS));
    assert_eq!(admin(&held, UPDATE_REQUESTS, &request_body(AGENT)).await?.0, STATUS_CREATED);
    assert_eq!(stored_of(&held).len(), 1);
    assert_eq!(reads(&held.site.hearing), 1 + TWO);
    Ok(())
}


#[tokio::test]
async fn an_order_for_a_machine_gone_since_is_409_and_the_same_request_serves_when_it_is_back() -> TestResult {
    let site = site_of(FULL).await?;
    classed(&site, "high")?;
    confirm_update(&site, COMMANDER, AGENT)?;
    heard_ago(&site.hearing, AGENT, Some(PRESENCE_FRESH_SECONDS + 1));
    answered(&order(&site).await?, &MACHINE_ABSENT);
    kept(&site)?;
    let record = last_record(&site, "command.issue")?;
    assert_eq!(
        (record.get("outcome"), record.get("target")),
        (Some(&json!("denied")), Some(&json!(AGENT)))
    );
    let (_outcome, parameters) = last_issue(&site)?;
    assert_eq!(
        parameters,
        json!({"reason": "machine_absent", "action": "update", "criticality": "high", "criticality_source": "map"})
    );
    heard_ago(&site.hearing, AGENT, Some(0));
    let (status, body) = order(&site).await?;
    assert_eq!((status, body.get("sequence")), (STATUS_CREATED, Some(&json!(1))), "{body}");
    assert_eq!((published(&site).len(), reads(&site.hearing)), (1, TWO));
    Ok(())
}


#[tokio::test]
async fn each_read_asks_for_this_machine_alone_in_the_tenant_of_the_session_for_three_seconds_at_most() -> TestResult {
    let site = site_with_clock(&|dir| sensitive_lines(dir, FULL), frozen_clock).await?;
    confirmed(&site, &pending_at(digest_of(&update_action())?, site_now(&site)?))?;
    assert_eq!(admin_post(&site, UPDATE_REQUESTS, &request_body(AGENT)).await?.0, STATUS_CREATED);
    assert_eq!(order(&site).await?.0, STATUS_CREATED);
    let expected = (
        "acme".to_owned(),
        SeenRequest {
            asked: Asked::Named(vec![AGENT.to_owned()]),
            now_ms: site_now(&site)? * MILLIS_PER_SECOND,
        },
        THREE_SECONDS,
    );
    assert_eq!(*locked(&site.hearing.asked), [expected.clone(), expected]);
    Ok(())
}


#[tokio::test]
async fn a_presence_that_cannot_be_read_is_503_at_both_places_and_uses_nothing() -> TestResult {
    let held = harness().await?;
    let site = &held.site;
    confirm_update(site, COMMANDER, AGENT)?;
    let (guard, buffer) = capture();
    for failure in [
        EventsError::Unavailable,
        EventsError::Malformed,
        EventsError::Refused,
        EventsError::ReadLimit(LimitKind::Time),
        EventsError::Setup,
    ] {
        *locked(&site.hearing.failure) = Some(failure.clone());
        answered(&admin(&held, UPDATE_REQUESTS, &request_body(AGENT)).await?, &UPDATE_PRESENCE_UNAVAILABLE);
        assert_eq!(
            last_record(site, "command.request")?.pointer("/parameters/reason"),
            Some(&json!("presence_unavailable"))
        );
        answered(&order(site).await?, &UPDATE_PRESENCE_UNAVAILABLE);
        assert_eq!(last_reason(site)?, "presence_unavailable");
        assert!(stored_of(&held).is_empty(), "{failure:?}");
        kept(site)?;
    }
    drop(guard);
    assert!(logged(&buffer).contains("ReadLimit(Time)"), "{}", logged(&buffer));
    *locked(&site.hearing.failure) = None;
    assert_eq!(order(site).await?.0, STATUS_CREATED);
    Ok(())
}


#[tokio::test]
async fn a_caller_without_the_right_is_403_and_nobody_is_asked_for() -> TestResult {
    let held = harness().await?;
    heard_ago(&held.site.hearing, AGENT, None);
    for user in [READER, ANALYST, POLICIER] {
        let token = session_for(&held.site, user)?;
        for (path, body) in [(UPDATE, update_body(AGENT)), (UPDATE_REQUESTS, request_body(AGENT))] {
            let answer = post(&held.site, Some(&token), path, body.to_string()).await?;
            assert_eq!((answer.0, code_of(&answer.1)), (STATUS_FORBIDDEN, "forbidden"), "{user} {path}");
        }
    }
    assert_eq!(reads(&held.site.hearing), 0);
    Ok(())
}


#[tokio::test]
async fn a_policy_change_and_the_routine_orders_of_an_absent_machine_leave_as_before() -> TestResult {
    let held = harness().await?;
    let site = &held.site;
    heard_ago(&site.hearing, AGENT, None);
    fs::write(policies(site).join("web.yaml"), POLICY_TEXT)?;
    let asked = with_field(policy_body(AGENT, "web"), "ticket", json!("CHG-1"));
    assert_eq!(admin(&held, POLICY_REQUESTS, &asked).await?.0, STATUS_CREATED);
    confirm_policy(site, COMMANDER, POLICY_TEXT)?;
    let policy = with_request(policy_body(AGENT, "web"), REQUEST_ID);
    assert_eq!(admin_post(site, POLICY, &policy).await?.0, STATUS_CREATED);
    let analyst = session_for(site, ANALYST)?;
    for path in [PING, "/commands/collect_status"] {
        assert_eq!(post(site, Some(&analyst), path, body_of(AGENT)).await?.0, STATUS_CREATED, "{path}");
    }
    assert_eq!(reads(&site.hearing), 0);
    Ok(())
}


#[test]
fn only_an_update_and_a_scan_ask_whether_their_machine_is_there() -> TestResult {
    let desktop = IssueAction::OpenDesktop {
        session_id: "s1".to_owned(),
        requester: "alice".to_owned(),
        max_seconds: SESSION_SECONDS,
    };
    let shell = IssueAction::OpenShell {
        session_id: "s1".to_owned(),
        asset: "web01".to_owned(),
        ticket: "INC-1".to_owned(),
        requester: "alice".to_owned(),
        approvers: Vec::new(),
        max_seconds: SESSION_SECONDS,
        idle_seconds: SESSION_SECONDS,
    };
    let package = IssueAction::DeployPackage {
        manager: PackageManager::Apt,
        package: "nginx".to_owned(),
        version: "1.0".to_owned(),
        service: None,
        settle_seconds: 0,
    };
    let scan = IssueAction::AvScan {
        path: "/srv/a.bin".to_owned(),
    };
    assert!(needs_presence(&stub_update()) && needs_presence(&scan));
    for other in [IssueAction::Ping, IssueAction::CollectStatus, stub_policy(), desktop, shell, package] {
        assert!(!needs_presence(&other), "{other:?}");
    }
    Ok(())
}


#[test]
fn a_release_key_without_the_events_module_refuses_the_start_by_name() -> TestResult {
    let plain = [
        ("commands.nats_file", "/n"),
        ("commands.keys_file", "/k"),
        ("commands.routine_seed_file", "/s"),
    ];
    let of = |more: &[(&str, &str)]| -> SettingsMap {
        plain
            .iter()
            .chain(more)
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    };
    let release = of(&[("commands.release_seed_file", "/r")]);
    let refused = commands_files_of(&release, &[Module::Commands]).err().ok_or("accepted")?;
    assert_eq!(refused, PlatformError::UpdatesNeedEvents);
    assert!(refused.to_string().contains("commands.release_seed_file") && refused.to_string().contains("events module"));
    assert!(commands_files_of(&release, &[Module::Commands, Module::Events])?.is_some());
    for (role, file) in [
        ("commands.policy_seed_file", "/p"),
        ("commands.shell_seed_file", "/h"),
        ("commands.deploy_seed_file", "/d"),
    ] {
        assert!(commands_files_of(&of(&[(role, file)]), &[Module::Commands])?.is_some(), "{role}");
    }
    assert!(commands_files_of(&of(&[]), &[Module::Commands])?.is_some());
    assert!(commands_files_of(&release, &[Module::Alerts])?.is_none());
    Ok(())
}


#[test]
fn the_service_does_not_start_when_it_could_never_tell_who_is_there() -> TestResult {
    let dir = tempdir()?;
    let lines = format!("{}{}", commands_lines(dir.path())?, sensitive_lines(dir.path(), FULL)?);
    let alone = write_site(dir.path(), CLOSED_PORT, "", "commands", &lines)?;
    refused_with(&run_to_end(&[&alone])?, "commands.release_seed_file needs the events module")?;
    let no_file = write_site(dir.path(), CLOSED_PORT, "", "commands, events", &lines)?;
    refused_with(&run_to_end(&[&no_file])?, SETTING_EVENTS_SETTINGS)?;
    let reader = write_settings(dir.path(), CLOSED_PORT)?;
    let both = format!("{lines}  {SETTING_EVENTS_SETTINGS}: {}\n", reader.display());
    let whole = run_to_end(&[&write_site(dir.path(), CLOSED_PORT, "", "commands, events", &both)?])?;
    let said = format!("{}{}", String::from_utf8_lossy(&whole.stdout), String::from_utf8_lossy(&whole.stderr));
    assert!(
        !said.contains("needs the events module") && !said.contains(SETTING_EVENTS_SETTINGS),
        "{said}"
    );
    Ok(())
}


#[tokio::test]
async fn through_the_production_router_the_heartbeats_are_read_with_the_settings_of_the_events_module() -> TestResult {
    let site = site_of(FULL).await?;
    site.hearing.real.store(true, Ordering::SeqCst);
    confirm_update(&site, COMMANDER, AGENT)?;
    let now_ms = site_now(&site)? * MILLIS_PER_SECOND;
    let line = crate::agents::seen_line(AGENT, now_ms, "1.0.0");
    let request = request_body(AGENT);
    let confirmed_order = with_request(update_body(AGENT), REQUEST_ID);
    for (path, body, reply, status) in [
        (UPDATE_REQUESTS, &request, "", STATUS_CONFLICT),
        (UPDATE_REQUESTS, &request, line.as_str(), STATUS_CREATED),
        (UPDATE, &confirmed_order, "", STATUS_CONFLICT),
        (UPDATE, &confirmed_order, line.as_str(), STATUS_CREATED),
    ] {
        let (listener, port) = bound_port()?;
        write_settings_timed(site.dir.path(), port, PATIENT_TIMEOUT_MS)?;
        assert!(matches!(reload(&site.events.settings), ReloadOutcome::Applied { .. }));
        let (running, _done) = stand(listener, ok_reply(reply), None);
        let answer = admin_post(&site, path, body).await?;
        let sent = running.handle.join().map_err(|_panic| "stand-in panicked")??;
        assert_eq!(answer.0, status, "{path} {}", answer.1);
        let statement = sent.get(1).ok_or("no read")?;
        assert!(
            statement.contains("param_tenant=acme&") && statement.contains("param_agents=%5B%27agent1%27%5D"),
            "{statement}"
        );
    }
    assert_eq!(published(&site).len(), 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn while_a_machine_is_asked_for_no_place_of_the_orders_is_held() -> TestResult {
    let held = harness_with(FULL, 1, None, true).await?;
    let site = &held.site;
    confirm_update(site, COMMANDER, AGENT)?;
    let analyst = session_for(site, ANALYST)?;
    let confirmed_order = with_request(update_body(AGENT), REQUEST_ID);
    for (path, body) in [(UPDATE_REQUESTS, request_body(AGENT)), (UPDATE, confirmed_order)] {
        let (asked, release) = hold_next(&site.hearing);
        let waiting = posted(site, path, &body)?;
        began(asked).await?;
        assert!(!gate_rows(site).seen.contains(&"consume"), "{path}");
        let other = post(site, Some(&analyst), PING, body_of("agent2")).await?;
        assert_eq!(other.0, STATUS_CREATED, "{path} {}", other.1);
        release.send(())?;
        let (status, json) = timeout(HANG_GUARD, waiting).await???;
        assert_eq!(status, STATUS_CREATED, "{path} {json}");
    }
    Ok(())
}


#[tokio::test]
async fn a_wrong_request_for_an_absent_machine_is_refused_for_what_is_wrong_with_it() -> TestResult {
    let site = site_of(FULL).await?;
    heard_ago(&site.hearing, AGENT, None);
    let spec = || -> Result<_, TestError> { Ok(pending(digest_of(&update_action())?)) };
    answered_as(&admin_post(&site, UPDATE, &update_body(AGENT)).await?, "approval_required");
    assert_eq!(last_reason(&site)?, "no_request");
    confirm_update(&site, COMMANDER, "agent2")?;
    answered_as(&order(&site).await?, "approval_required");
    assert_eq!(last_reason(&site)?, "request_mismatch");
    let mut used = spec()?;
    used.state = "used";
    confirmed(&site, &used)?;
    answered_as(&order(&site).await?, "approval_required");
    assert_eq!(last_reason(&site)?, "request_used");
    lock_tables(state_of(&site)?).proofs.clear();
    requested(&site, &spec()?);
    answered_as(&order(&site).await?, "step_up_required");
    assert_eq!(last_reason(&site)?, "mfa_missing");
    classed(&site, "critical")?;
    confirmed(&site, &spec()?)?;
    answered_as(&order(&site).await?, "approval_required");
    assert_eq!(last_reason(&site)?, "approval_invalid");
    kept(&site)?;
    let held = harness().await?;
    heard_ago(&held.site.hearing, AGENT, None);
    let wrong = with_field(request_body(AGENT), "ticket", json!("-x"));
    let answer = admin(&held, UPDATE_REQUESTS, &wrong).await?;
    assert_eq!((answer.0, code_of(&answer.1)), (STATUS_BAD_REQUEST, "invalid_ticket"));
    assert_eq!((reads(&site.hearing), reads(&held.site.hearing)), (0, 0));
    Ok(())
}


fn answered_as(answer: &(u16, Value), code: &str) {
    assert_eq!((answer.0, code_of(&answer.1)), (STATUS_FORBIDDEN, code), "{}", answer.1);
}


#[tokio::test]
async fn what_changes_while_a_machine_is_asked_for_is_judged_again_before_the_use() -> TestResult {
    let raised = site_of(FULL).await?;
    confirm_update(&raised, COMMANDER, AGENT)?;
    let approval = raised.runtime.approval.clone().ok_or("no approval runtime")?;
    let raising = map_text("web01", Some("critical"));
    *locked(&raised.hearing.meanwhile) = Some(Arc::new(move || match fs::write(&approval.agent_file, &raising) {
        Ok(()) => drop(reload(&approval.agents)),
        Err(error) => tracing::error!(%error, "the map could not be raised"),
    }));
    answered_as(&order(&raised).await?, "approval_required");
    assert_eq!(last_reason(&raised)?, "approval_invalid");
    kept(&raised)?;
    let gone = site_of(FULL).await?;
    confirm_update(&gone, COMMANDER, AGENT)?;
    let state = Arc::clone(state_of(&gone)?);
    *locked(&gone.hearing.meanwhile) = Some(Arc::new(move || lock_tables(&state).proofs.clear()));
    answered_as(&order(&gone).await?, "step_up_required");
    assert_eq!(last_reason(&gone)?, "mfa_missing");
    assert!(published(&gone).is_empty() && !gate_rows(&gone).seen.contains(&"consume"));
    assert!(matches!(
        mapped(&gone, &map_text("web01", Some("low")))?,
        ReloadOutcome::Applied { .. } | ReloadOutcome::Unchanged
    ));
    Ok(())
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_in_a_loop_for_an_absent_machine_stop_at_the_places_of_the_events_module() -> TestResult {
    let held = harness().await?;
    let site = &held.site;
    heard_ago(&site.hearing, AGENT, None);
    let every = Arc::clone(&site.reads).try_acquire_many_owned(u32::try_from(PLACES)?)?;
    for _press in 0..PRESSES {
        answered(&admin(&held, UPDATE_REQUESTS, &request_body(AGENT)).await?, &UPDATE_PRESENCE_UNAVAILABLE);
    }
    assert_eq!(reads(&site.hearing), 0);
    let analyst = session_for(site, ANALYST)?;
    assert_eq!(post(site, Some(&analyst), PING, body_of(AGENT)).await?.0, STATUS_CREATED);
    drop(every);
    let one_left = Arc::clone(&site.reads).try_acquire_many_owned(u32::try_from(PLACES - 1)?)?;
    let (asked, release) = hold_next(&site.hearing);
    let waiting = posted(site, UPDATE_REQUESTS, &request_body(AGENT))?;
    began(asked).await?;
    answered(&admin(&held, UPDATE_REQUESTS, &request_body(AGENT)).await?, &UPDATE_PRESENCE_UNAVAILABLE);
    release.send(())?;
    answered(&timeout(HANG_GUARD, waiting).await???, &MACHINE_ABSENT);
    drop(one_left);
    answered(&admin(&held, UPDATE_REQUESTS, &request_body(AGENT)).await?, &MACHINE_ABSENT);
    Ok(())
}


#[tokio::test]
async fn without_a_reader_a_tenant_or_a_place_no_update_leaves() -> TestResult {
    let site = site_of(FULL).await?;
    confirm_update(&site, COMMANDER, AGENT)?;
    let commands = |places: usize| CommandsState {
        runtime: site.runtime.clone(),
        engine: Arc::clone(&site.engine),
        permits: Arc::new(Semaphore::new(places)),
        agents: None,
    };
    let caller = platform::commands::Caller {
        user: COMMANDER.to_owned(),
        ..caller_of(&site, "acme")?
    };
    let body = IssueBody { agent_id: AGENT.to_owned() };
    for (places, expected) in [(1, UPDATE_PRESENCE_UNAVAILABLE), (0, POOL_FULL)] {
        let refused = run_issue(&caller, &commands(places), &update_action(), &body, Some(REQUEST_ID))
            .await
            .err();
        assert_eq!(refused, Some(expected));
        assert_eq!(last_reason(&site)?, expected.code);
        kept(&site)?;
    }
    let hearing = CommandsState {
        agents: Some(platform::agents::agents_source(&site.events, &site.reads)),
        ..commands(1)
    };
    assert_eq!(check_present(&caller_of(&site, "-x")?, &hearing, AGENT).await, Err(INTERNAL));
    Ok(())
}


#[tokio::test]
async fn a_full_pool_of_the_orders_is_429_before_anyone_is_asked_for() -> TestResult {
    let site = site_with_extra(Limits::default(), 0, append_record, &|dir| sensitive_lines(dir, FULL)).await?;
    confirm_update(&site, COMMANDER, AGENT)?;
    let (status, json) = order(&site).await?;
    assert_eq!((status, code_of(&json)), (STATUS_TOO_MANY, "too_many_requests"));
    assert_eq!(reads(&site.hearing), 0);
    assert_eq!(STATUS_UNAVAILABLE, UPDATE_PRESENCE_UNAVAILABLE.status.as_u16());
    Ok(())
}
