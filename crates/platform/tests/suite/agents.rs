use crate::command_outcomes::{cut_reply, error_reply, ok_reply, stand};
use crate::commands_site::{capture, logged};
use crate::events::{bound_port, site_timed, status_of, write_settings_timed, Site, FIXED_NOW, GATE_WAIT, PATIENT_TIMEOUT_MS};
use crate::fixture::{body_json, call, login, ANALYST, READER};
use crate::markers::leaks_in_chain;
use crate::types::{ReadsSeen, TestError, TestResult};
use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use core_api::model::{ApiIdentity, Requirement};
use core_api::routes::route_key;
use core_pg::scope::{tenant_of, tenant_scope, TenantScope};
use hunt_packs::command_outcome::MAX_AGENT_BYTES;
use hunt_packs::events::{load_events_settings, EventsError, FetchSettings, LimitKind, MAX_NOW_MS};
use hunt_packs::events_api::events_failure;
use platform::agents::{
    agents_access, agents_document, agents_failure, agents_flow, agents_view, fetch_seen, fetch_seen_timed, heard_agents, joined_seen, longest_wait,
    parse_seen, presence_at, presence_map, presence_of, read_seen_body, seen_statement, window_of, AgentsSource, AgentsState, Asked, Presence,
    PresenceError, SeenRequest, SeenRow, SeenWindow, AGENTS_PATH, AHEAD_SECONDS, LIST_ROWS, LIST_WINDOW_SECONDS, MAX_ASKED_AGENTS, MAX_LISTED_AGENTS,
    MAX_SEEN_LINE_BYTES, PRESENCE_FRESH_SECONDS, PRESENCE_WINDOW_SECONDS, SETTINGS_WAIT, WINDOW_HOURS,
};
use platform::permits::SMALL_CAP;
use platform::types::SeenReadFn;
use std::io::{self, Read};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::Semaphore;


const MARKER: &str = "SECRETMARK-71c4";


const VERSION: &str = "1.4.2+5c6a7dea27a8bf70";


const NOW_TEXT: &str = "2027-01-15T08:00:00Z";


const SECOND_MS: i64 = 1_000;


const DAY_HOURS: u64 = 24;


const TWO_MINUTES: i64 = 120;


const A_THOUSAND: usize = 1_000;


const MOST_ASKED: usize = 256;


const PRESENCE_START_MS: i64 = 1_799_999_700_000;


const WINDOW_END_MS: i64 = 1_800_000_060_000;


const LIST_FROM: &str = "param_from_ms=1799913600000";


const PRESENCE_FROM: &str = "param_from_ms=1799999700000";


const TO: &str = "param_to_ms=1800000060000";


const SHORT_WAIT: Duration = Duration::from_secs(2);


const PAST_SHORT_WAIT: Duration = Duration::from_secs(3);


const OUTAGE_BUDGET: Duration = Duration::from_secs(20);


const BODY_CAP: usize = 65_536;


const PLACES: usize = 4;


pub fn seen_line(agent: &str, seen_ms: i64, version: &str) -> String {
    format!(
        "{}\n",
        serde_json::json!({ "out_agent": agent, "out_seen": seen_ms.to_string(), "out_version": version })
    )
}


fn row(agent: &str, seen_ms: i64, version: &str) -> SeenRow {
    SeenRow {
        agent: agent.to_owned(),
        seen_ms,
        version: version.to_owned(),
    }
}


fn wide() -> SeenWindow {
    SeenWindow {
        from_ms: 0,
        to_ms: MAX_NOW_MS,
    }
}


fn ids(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}


fn numbered(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("pc{index:04}")).collect()
}


fn settings_in(dir: &TempDir, port: u16) -> Result<FetchSettings, TestError> {
    Ok(load_events_settings(&write_settings_timed(dir.path(), port, PATIENT_TIMEOUT_MS)?)?)
}


/// A source over `read`, with its own places.
fn source_of(settings: FetchSettings, read: SeenReadFn) -> AgentsSource {
    AgentsSource {
        settings: Arc::new(move || settings.clone()),
        permits: Arc::new(Semaphore::new(PLACES)),
        read,
    }
}


/// A reader that gives `rows` whatever is asked, and what it was asked.
fn planted(rows: Vec<SeenRow>) -> (SeenReadFn, ReadsSeen) {
    let seen: ReadsSeen = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    let read: SeenReadFn = Arc::new(move |_settings, scope, request, wait| {
        kept.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((tenant_of(scope).to_owned(), request.clone(), wait));
        Ok(rows.clone())
    });
    (read, seen)
}


fn asked_of(seen: &ReadsSeen) -> Vec<(String, SeenRequest, Duration)> {
    seen.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


fn identity(tenant: &str) -> ApiIdentity {
    ApiIdentity {
        module: "platform".to_owned(),
        tenant: tenant.to_owned(),
        generation: 0,
    }
}


struct Listed {
    status: StatusCode,
    text: String,
    json: serde_json::Value,
    statement: String,
    site: Site,
}


async fn listed(reply: Vec<u8>) -> Result<Listed, TestError> {
    let (listener, port) = bound_port()?;
    let site = site_timed("events", port, PATIENT_TIMEOUT_MS)?;
    let (running, _done) = stand(listener, reply, None);
    let token = login(&site.router, ANALYST).await?;
    let response = call(&site.router, "GET", AGENTS_PATH, Some(&token), Body::empty()).await?;
    let status = response.status();
    let text = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await?.to_vec())?;
    let seen = running.handle.join().map_err(|_panic| "stand-in panicked")??;
    Ok(Listed {
        status,
        json: serde_json::from_str(&text)?,
        text,
        statement: seen.get(1).ok_or("no read")?.clone(),
        site,
    })
}


fn code_of(json: &serde_json::Value) -> Option<&str> {
    json.pointer("/error/code").and_then(serde_json::Value::as_str)
}


fn never_connected(listener: &TcpListener) -> TestResult {
    listener.set_nonblocking(true)?;
    let refused = listener.accept().err().ok_or("something connected")?;
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
    Ok(())
}


#[tokio::test]
async fn the_mounted_route_lists_the_machines_heard_with_the_exact_bounds_and_the_tenant_of_the_session() -> TestResult {
    let reply = format!(
        "{}{}",
        seen_line("pc01", FIXED_NOW - SECOND_MS, VERSION),
        seen_line("pc02", FIXED_NOW - LIST_WINDOW_SECONDS * SECOND_MS, "<script>")
    );
    let result = listed(ok_reply(&reply)).await?;
    assert_eq!(result.status, StatusCode::OK, "{}", result.text);
    assert_eq!(
        result.json,
        serde_json::json!({
            "agents": [
                { "agent": "pc01", "last_seen": "2027-01-15T07:59:59Z", "version": VERSION },
                { "agent": "pc02", "last_seen": "2027-01-14T08:00:00Z", "version": "invalid" }
            ],
            "now": NOW_TEXT,
            "window_hours": DAY_HOURS
        })
    );
    for expected in ["param_tenant=acme&", LIST_FROM, TO] {
        assert!(result.statement.contains(expected), "{expected} in {}", result.statement);
    }
    assert!(!result.statement.contains("param_agents"), "{}", result.statement);
    assert!(result.statement.ends_with(&seen_statement(&Asked::Everyone)), "{}", result.statement);
    assert_eq!(result.site.permits.available_permits(), SMALL_CAP);
    Ok(())
}


#[test]
fn both_statements_are_the_measured_ones() -> TestResult {
    assert_eq!(
        format!("{}\n", seen_statement(&Asked::Everyone)),
        include_str!("statements/agents_list.sql")
    );
    assert_eq!(
        format!("{}\n", seen_statement(&Asked::Named(ids(&["pc01"])))),
        include_str!("statements/agents_presence.sql")
    );
    Ok(())
}


#[test]
fn the_figures_of_both_readers_are_the_measured_ones() -> TestResult {
    let hour_seconds = i64::from(u16::try_from(time::Duration::HOUR.whole_seconds())?);
    assert_eq!(LIST_WINDOW_SECONDS, i64::try_from(WINDOW_HOURS)? * hour_seconds);
    assert_eq!(
        window_of(FIXED_NOW, PRESENCE_WINDOW_SECONDS)?,
        SeenWindow {
            from_ms: PRESENCE_START_MS,
            to_ms: WINDOW_END_MS,
        }
    );
    let agent = "\u{1}".repeat(MAX_AGENT_BYTES + 1);
    let version = "\u{1}".repeat(agent_channel::presence::MAX_VERSION_BYTES + 1);
    assert_eq!(seen_line(&agent, MAX_NOW_MS, &version).len(), MAX_SEEN_LINE_BYTES);
    Ok(())
}


#[test]
fn a_clock_the_store_cannot_hold_is_refused() -> TestResult {
    assert_eq!(window_of(-1, 1), Err(EventsError::Clock));
    assert_eq!(window_of(MAX_NOW_MS + 1, 1), Err(EventsError::Clock));
    assert_eq!(
        window_of(0, PRESENCE_WINDOW_SECONDS)?,
        SeenWindow {
            from_ms: 0,
            to_ms: AHEAD_SECONDS * SECOND_MS,
        }
    );
    assert!(window_of(MAX_NOW_MS, 1).is_ok());
    Ok(())
}


#[tokio::test]
async fn each_identity_reads_its_own_tenant_and_a_query_string_chooses_nothing() -> TestResult {
    let dir = tempdir()?;
    let by_tenant: SeenReadFn = Arc::new(|_settings, scope: &TenantScope, _request, _wait| {
        Ok(["1", "2"]
            .iter()
            .map(|place| row(&format!("{}-pc{place}", tenant_of(scope)), FIXED_NOW, VERSION))
            .collect())
    });
    let state = AgentsState {
        source: source_of(settings_in(&dir, 1)?, by_tenant),
        now_ms: Arc::new(|| FIXED_NOW),
    };
    for (tenant, expected) in [("a", ["a-pc1", "a-pc2"]), ("b", ["b-pc1", "b-pc2"])] {
        let view = agents_flow(&identity(tenant), &state, None).await?;
        let names: Vec<&str> = view.agents.iter().map(|seen| seen.agent.as_str()).collect();
        assert_eq!(names, expected);
    }
    let asked = agents_flow(&identity("a"), &state, Some("tenant=b".to_owned())).await;
    assert_eq!(asked, Err(EventsError::BadRequest));
    assert_eq!(agents_flow(&identity("-x"), &state, None).await, Err(EventsError::Tenant));
    Ok(())
}


#[tokio::test]
async fn a_query_string_is_a_400_before_any_connection() -> TestResult {
    let (listener, port) = bound_port()?;
    let site = site_timed("events", port, PATIENT_TIMEOUT_MS)?;
    let token = login(&site.router, ANALYST).await?;
    let status = status_of(&site.router, "GET", "/agents?tenant=b", Some(&token)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    never_connected(&listener)
}


#[tokio::test]
async fn the_route_needs_a_session_and_cmdb_read_and_is_absent_without_the_module() -> TestResult {
    let site = site_timed("events", 1, PATIENT_TIMEOUT_MS)?;
    assert_eq!(status_of(&site.router, "GET", AGENTS_PATH, None).await?, StatusCode::UNAUTHORIZED);
    let reader = login(&site.router, READER).await?;
    assert_eq!(status_of(&site.router, "GET", AGENTS_PATH, Some(&reader)).await?, StatusCode::FORBIDDEN);
    let analyst = login(&site.router, ANALYST).await?;
    for method in ["POST", "PUT", "DELETE", "HEAD"] {
        let status = status_of(&site.router, method, AGENTS_PATH, Some(&analyst)).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}");
    }
    let document = body_json(call(&site.router, "GET", "/openapi.json", Some(&analyst), Body::empty()).await?).await?;
    assert!(document.get("paths").and_then(|paths| paths.get(AGENTS_PATH)).is_some());
    let other = crate::fixture::fixture("alerts")?;
    let token = login(&other.router, ANALYST).await?;
    assert_eq!(status_of(&other.router, "GET", AGENTS_PATH, Some(&token)).await?, StatusCode::FORBIDDEN);
    Ok(())
}


#[test]
fn the_access_table_and_the_document_name_the_route() -> TestResult {
    let access = agents_access();
    let rule = access.get(&route_key("GET", AGENTS_PATH)).ok_or("no rule")?;
    assert_eq!((access.len(), rule.sensitive), (1, true));
    assert!(matches!(&rule.requirement, Requirement::Permission(name) if name == "cmdb.read"));
    let document = serde_json::to_string(&agents_document())?;
    assert!(document.contains("nobody was heard, look at the services first"), "{document}");
    assert!(document.contains("never that the machine is off"), "{document}");
    Ok(())
}


#[tokio::test]
async fn a_thousand_machines_are_listed_and_one_more_is_refused_by_name() -> TestResult {
    let lines = |count: usize| -> String { numbered(count).iter().map(|agent| seen_line(agent, FIXED_NOW, VERSION)).collect() };
    let full = listed(ok_reply(&lines(MAX_LISTED_AGENTS))).await?;
    assert_eq!(full.status, StatusCode::OK);
    let named = full.json.get("agents").and_then(serde_json::Value::as_array).ok_or("no list")?;
    assert_eq!(named.len(), A_THOUSAND);
    let over = listed(ok_reply(&lines(LIST_ROWS))).await?;
    assert_eq!((over.status, code_of(&over.json)), (StatusCode::UNPROCESSABLE_ENTITY, Some("read_limit")));
    assert!(!over.text.contains("pc0001"), "{}", over.text);
    Ok(())
}


#[tokio::test]
async fn the_limit_the_store_itself_reports_is_the_same_refusal() -> TestResult {
    for code in ["158", "307", "159", "396"] {
        let reply =
            format!("HTTP/1.1 500 Internal Server Error\r\nX-ClickHouse-Exception-Code: {code}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let result = listed(reply.into_bytes()).await?;
        assert_eq!(
            (result.status, code_of(&result.json)),
            (StatusCode::UNPROCESSABLE_ENTITY, Some("read_limit")),
            "{code}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn each_failure_of_the_store_is_its_fixed_error_and_never_an_empty_list() -> TestResult {
    let _logs = capture();
    let good = seen_line("pc01", FIXED_NOW, VERSION);
    let refused = format!(
        "HTTP/1.1 403 Forbidden\r\nX-ClickHouse-Exception-Code: 516\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{MARKER}",
        MARKER.len()
    );
    let over_cap = format!("{}\n", MARKER.repeat(LIST_ROWS * MAX_SEEN_LINE_BYTES / MARKER.len() + 1));
    for (reply, status, code) in [
        (
            ok_reply(&format!("{{\"exception\":\"{MARKER}\"}}\n")),
            StatusCode::BAD_GATEWAY,
            "malformed_reply",
        ),
        (
            ok_reply(&format!("{good}Code: 1. {MARKER}\n")),
            StatusCode::BAD_GATEWAY,
            "malformed_reply",
        ),
        (ok_reply(good.trim_end()), StatusCode::BAD_GATEWAY, "malformed_reply"),
        (ok_reply(&over_cap), StatusCode::BAD_GATEWAY, "malformed_reply"),
        (cut_reply(&good), StatusCode::SERVICE_UNAVAILABLE, "reader_unavailable"),
        (refused.into_bytes(), StatusCode::BAD_GATEWAY, "reader_refused"),
        (error_reply(), StatusCode::UNPROCESSABLE_ENTITY, "read_limit"),
    ] {
        let (guard, buffer) = capture();
        let result = listed(reply).await?;
        assert_eq!((result.status, code_of(&result.json)), (status, Some(code)), "{}", result.text);
        assert!(result.json.get("agents").is_none());
        assert!(!result.text.contains(MARKER), "{}", result.text);
        let lines = logged(&buffer);
        assert!(
            lines.contains("list of machines not read") && !lines.contains("search") && !lines.contains(MARKER),
            "{lines}"
        );
        assert_eq!(result.site.permits.available_permits(), SMALL_CAP);
        drop(guard);
    }
    Ok(())
}


#[tokio::test]
async fn a_failed_list_has_its_own_words_and_the_statuses_of_the_event_search() -> TestResult {
    for (error, category) in [
        (EventsError::BadRequest, "request"),
        (EventsError::Tenant, "tenant"),
        (EventsError::Clock, "clock"),
        (EventsError::Setup, "setup"),
        (EventsError::Join, "task"),
        (EventsError::Malformed, "malformed_reply"),
        (EventsError::Refused, "refused"),
        (EventsError::ProfileChanged(1), "reader_profile_changed"),
        (EventsError::Unavailable, "unavailable"),
        (EventsError::ReadLimit(LimitKind::Rows), "read_limit"),
        (EventsError::ReadLimit(LimitKind::Bytes), "read_limit"),
        (EventsError::ReadLimit(LimitKind::Time), "read_limit"),
    ] {
        let search = events_failure(&error);
        let (guard, buffer) = capture();
        let list = agents_failure(&error);
        let lines = logged(&buffer);
        drop(guard);
        assert!(lines.contains(&format!("category=\"{category}\"")), "{lines}");
        assert!(lines.contains("list of machines not read") && !lines.contains("search"), "{lines}");
        assert_eq!(list.status(), search.status(), "{error:?}");
        assert_eq!(list.headers().get("retry-after"), search.headers().get("retry-after"), "{error:?}");
        let (told, expected) = (body_json(list).await?, body_json(search).await?);
        for part in ["/error/code", "/error/kind"] {
            assert_eq!(told.pointer(part), expected.pointer(part), "{error:?}");
        }
        assert!(!told.to_string().contains("window"), "{told}");
    }
    Ok(())
}


#[test]
fn presence_reads_no_text_a_machine_writes_before_the_machines_are_chosen() -> TestResult {
    let statement = seen_statement(&Asked::Named(ids(&["pc01"])));
    let (chosen, after) = statement.split_once("\nWHERE ").ok_or("no filter after the choice")?;
    let (columns, choice) = chosen.split_once("\nPREWHERE ").ok_or("no first filter")?;
    for written in ["package.", "event.", "message"] {
        assert!(!columns.contains(written) && !choice.contains(written), "{written} in {chosen}");
    }
    for first in [
        "tenant = {tenant:String}",
        "{from_ms:Int64}",
        "{to_ms:Int64}",
        "`agent.id` IN {agents:Array(String)}",
    ] {
        assert!(choice.contains(first), "{first} in {choice}");
    }
    assert!(after.starts_with("`event.dataset` = 'ostyr.agent.beat'\nGROUP BY"), "{after}");
    Ok(())
}


#[test]
fn the_list_chooses_the_heartbeats_first_and_cuts_each_version_before_it_is_compared() -> TestResult {
    let list = seen_statement(&Asked::Everyone);
    let (_columns, filters) = list.split_once("\nPREWHERE ").ok_or("no first filter")?;
    let (first, then) = filters.split_once("\nWHERE ").ok_or("no second filter")?;
    assert_eq!(first, "`event.dataset` = 'ostyr.agent.beat'");
    for later in [
        "tenant = {tenant:String}",
        "`package.name` = 'ostyr-agent'",
        "{from_ms:Int64}",
        "{to_ms:Int64}",
    ] {
        assert!(then.contains(later), "{later} in {then}");
    }
    let cut = "substring(`package.version`, 1, 33)";
    assert!(list.contains(cut) && !list.replace(cut, "").contains("package.version"), "{list}");
    Ok(())
}


#[tokio::test]
async fn a_store_that_is_down_is_the_fixed_503_for_the_list() -> TestResult {
    let site = site_timed("events", 1, PATIENT_TIMEOUT_MS)?;
    let token = login(&site.router, ANALYST).await?;
    let response = call(&site.router, "GET", AGENTS_PATH, Some(&token), Body::empty()).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().contains_key("retry-after"));
    assert_eq!(code_of(&body_json(response).await?), Some("reader_unavailable"));
    Ok(())
}


#[tokio::test]
async fn presence_reads_the_named_machines_only_and_a_failure_is_an_error_for_all() -> TestResult {
    let dir = tempdir()?;
    let scope = || tenant_scope("acme");
    let agents = ids(&["pc01", "pc02"]);
    let (listener, port) = bound_port()?;
    let (running, _done) = stand(listener, ok_reply(&seen_line("pc01", FIXED_NOW, VERSION)), None);
    let source = source_of(settings_in(&dir, port)?, Arc::new(fetch_seen));
    let answer = presence_of(&source, scope()?, &agents, FIXED_NOW, OUTAGE_BUDGET).await?;
    assert_eq!(
        answer.into_iter().collect::<Vec<_>>(),
        [("pc01".to_owned(), Presence::There), ("pc02".to_owned(), Presence::NotHeard)]
    );
    let sent = running.handle.join().map_err(|_panic| "stand-in panicked")??;
    let statement = sent.get(1).ok_or("no read")?;
    for expected in ["param_tenant=acme&", PRESENCE_FROM, TO, "param_agents=%5B%27pc01%27%2C%27pc02%27%5D "] {
        assert!(statement.contains(expected), "{expected} in {statement}");
    }
    assert!(statement.ends_with(&seen_statement(&Asked::Named(agents.clone()))), "{statement}");
    let marked = format!("{{\"exception\":\"{MARKER}\"}}\n");
    for (reply, expected) in [
        (ok_reply(&marked), EventsError::Malformed),
        (ok_reply(&seen_line(MARKER, FIXED_NOW, VERSION)), EventsError::Malformed),
        (cut_reply(&seen_line("pc01", FIXED_NOW, VERSION)), EventsError::Unavailable),
        (error_reply(), EventsError::ReadLimit(LimitKind::Time)),
    ] {
        let (door, open_port) = bound_port()?;
        let (held, _finished) = stand(door, reply, None);
        let broken = source_of(settings_in(&dir, open_port)?, Arc::new(fetch_seen));
        let error = presence_of(&broken, scope()?, &agents, FIXED_NOW, OUTAGE_BUDGET)
            .await
            .err()
            .ok_or("answered")?;
        assert_eq!(error, PresenceError::Read(expected));
        assert!(leaks_in_chain(&error, MARKER).is_empty(), "{error:?}");
        held.handle.join().map_err(|_panic| "stand-in panicked")??;
    }
    let down = source_of(settings_in(&dir, 1)?, Arc::new(fetch_seen));
    let error = presence_of(&down, scope()?, &agents, FIXED_NOW, OUTAGE_BUDGET).await;
    assert_eq!(error, Err(PresenceError::Read(EventsError::Unavailable)));
    Ok(())
}


#[tokio::test]
async fn a_bad_count_or_one_bad_id_is_refused_before_any_read() -> TestResult {
    let dir = tempdir()?;
    let (read, seen) = planted(Vec::new());
    let source = source_of(settings_in(&dir, 1)?, read);
    let long = "a".repeat(MAX_AGENT_BYTES + 1);
    for (agents, expected) in [
        (Vec::new(), PresenceError::Count),
        (numbered(MAX_ASKED_AGENTS + 1), PresenceError::Count),
        (ids(&["pc01", ""]), PresenceError::AgentId),
        (ids(&["pc01", "a'b"]), PresenceError::AgentId),
        (ids(&["pc01", "a\\b"]), PresenceError::AgentId),
        (ids(&[long.as_str(), "pc01"]), PresenceError::AgentId),
    ] {
        let refused = presence_of(&source, tenant_scope("acme")?, &agents, FIXED_NOW, OUTAGE_BUDGET).await;
        assert_eq!(refused, Err(expected));
    }
    assert!(asked_of(&seen).is_empty());
    let most = numbered(MOST_ASKED);
    let answer = presence_of(&source, tenant_scope("acme")?, &most, FIXED_NOW, OUTAGE_BUDGET).await?;
    assert_eq!(answer.len(), MAX_ASKED_AGENTS);
    assert!(answer.values().all(|found| *found == Presence::NotHeard));
    let request = SeenRequest {
        asked: Asked::Named(most),
        now_ms: FIXED_NOW,
    };
    assert_eq!(asked_of(&seen), [("acme".to_owned(), request, OUTAGE_BUDGET)]);
    Ok(())
}


#[test]
fn a_machine_is_there_for_two_minutes_after_its_last_heartbeat() -> TestResult {
    let at = |age_seconds: i64| presence_at(FIXED_NOW - age_seconds * SECOND_MS, FIXED_NOW);
    assert_eq!(PRESENCE_FRESH_SECONDS, TWO_MINUTES);
    assert_eq!(at(0), Presence::There);
    assert_eq!(at(TWO_MINUTES), Presence::There);
    assert_eq!(at(TWO_MINUTES + 1), Presence::NotHeard);
    assert_eq!(
        presence_at(FIXED_NOW - PRESENCE_FRESH_SECONDS * SECOND_MS - 1, FIXED_NOW),
        Presence::NotHeard
    );
    assert_eq!(at(-AHEAD_SECONDS), Presence::There);
    Ok(())
}


#[test]
fn every_id_asked_is_in_the_answer_and_a_reply_about_another_is_an_error() -> TestResult {
    let agents = ids(&["pc01", "pc02", "pc03", "pc01"]);
    let old = FIXED_NOW - (PRESENCE_FRESH_SECONDS + 1) * SECOND_MS;
    let answer = presence_map(&agents, vec![row("pc01", FIXED_NOW, VERSION), row("pc02", old, VERSION)], FIXED_NOW)?;
    assert_eq!(
        answer.into_iter().collect::<Vec<_>>(),
        [
            ("pc01".to_owned(), Presence::There),
            ("pc02".to_owned(), Presence::NotHeard),
            ("pc03".to_owned(), Presence::NotHeard)
        ]
    );
    let unknown = presence_map(&agents, vec![row("pc01", FIXED_NOW, VERSION), row("pc09", FIXED_NOW, VERSION)], FIXED_NOW);
    assert_eq!(unknown, Err(EventsError::Malformed));
    let twice = presence_map(&agents, vec![row("pc01", FIXED_NOW, VERSION), row("pc01", old, VERSION)], FIXED_NOW);
    assert_eq!(twice, Err(EventsError::Malformed));
    Ok(())
}


#[test]
fn a_line_that_is_not_the_expected_one_refuses_the_whole_reply() -> TestResult {
    let window = window_of(FIXED_NOW, PRESENCE_WINDOW_SECONDS)?;
    let good = seen_line("pc01", FIXED_NOW, VERSION);
    assert_eq!(parse_seen(b"", window)?, []);
    assert_eq!(parse_seen(good.as_bytes(), window)?, [row("pc01", FIXED_NOW, VERSION)]);
    assert!(parse_seen(seen_line("pc01", window.from_ms, VERSION).as_bytes(), window).is_ok());
    assert!(parse_seen(seen_line("pc01", window.to_ms, VERSION).as_bytes(), window).is_ok());
    for bad in [
        seen_line("pc01", window.from_ms - 1, VERSION),
        seen_line("pc01", window.to_ms + 1, VERSION),
        good.replace(&FIXED_NOW.to_string(), &format!("0{FIXED_NOW}")),
        good.replace("out_version", "out_other"),
        "\n".to_owned(),
        "[\"pc01\",\"1800000000000\",\"1.0\"]\n".to_owned(),
        good.trim_end().to_owned(),
        format!("{good}{good}x\n"),
    ] {
        assert_eq!(parse_seen(bad.as_bytes(), window), Err(EventsError::Malformed), "{bad}");
    }
    assert_eq!(parse_seen(b"\xff\n", window), Err(EventsError::Malformed));
    let unreadable = "x\n".repeat(LIST_ROWS);
    assert_eq!(parse_seen(unreadable.as_bytes(), window), Err(EventsError::ReadLimit(LimitKind::Rows)));
    Ok(())
}


struct Broken;


impl Read for Broken {
    fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other(MARKER))
    }
}


#[test]
fn a_body_is_read_up_to_its_longest_form_and_not_a_byte_more() -> TestResult {
    let most = PLACES * MAX_SEEN_LINE_BYTES;
    assert_eq!(read_seen_body(&mut io::repeat(1).take(most as u64), PLACES)?.len(), most);
    let one_more = most as u64 + 1;
    assert_eq!(read_seen_body(&mut io::repeat(1).take(one_more), PLACES), Err(EventsError::Malformed));
    let mut endless = io::repeat(1);
    assert_eq!(read_seen_body(&mut endless, PLACES), Err(EventsError::Malformed));
    assert_eq!(read_seen_body(&mut Broken, PLACES), Err(EventsError::Unavailable));
    Ok(())
}


#[test]
fn a_version_that_fails_the_grammar_is_invalid_and_a_foreign_id_is_left_out_and_counted() -> TestResult {
    let (_guard, buffer) = capture();
    let rows = vec![
        row("pc01", FIXED_NOW, &"<".repeat(agent_channel::presence::MAX_VERSION_BYTES)),
        row("pc02", FIXED_NOW, "v1.0"),
        row(MARKER.trim_end_matches('4'), FIXED_NOW, VERSION),
    ];
    let view = agents_view(rows.clone(), FIXED_NOW)?;
    let versions: Vec<&str> = view.agents.iter().map(|seen| seen.version.as_str()).collect();
    assert_eq!(versions, ["invalid", "invalid", VERSION]);
    assert!(!logged(&buffer).contains("left out"));
    let mut with_foreign = rows;
    with_foreign.extend([row(&format!("{MARKER}/x"), FIXED_NOW, VERSION), row("", FIXED_NOW, VERSION)]);
    assert_eq!(agents_view(with_foreign, FIXED_NOW)?.agents.len(), versions.len());
    let lines = logged(&buffer);
    assert!(lines.contains("left_out=2") && !lines.contains(MARKER), "{lines}");
    Ok(())
}


fn counted_clock(ends: usize) -> impl Fn() -> Duration {
    let calls = AtomicUsize::new(0);
    move || {
        if calls.fetch_add(1, Ordering::SeqCst) < ends {
            Duration::ZERO
        } else {
            PAST_SHORT_WAIT
        }
    }
}


#[test]
fn the_wait_of_the_caller_is_the_budget_of_the_whole_call() -> TestResult {
    let dir = tempdir()?;
    let scope = tenant_scope("acme")?;
    let request = SeenRequest {
        asked: Asked::Everyone,
        now_ms: FIXED_NOW,
    };
    let (listener, port) = bound_port()?;
    let settings = settings_in(&dir, port)?;
    assert_eq!(longest_wait(&settings, SETTINGS_WAIT), Duration::from_millis(settings.timeout_ms));
    assert_eq!(longest_wait(&settings, SHORT_WAIT), SHORT_WAIT);
    let spent = fetch_seen_timed(&settings, &scope, &request, SHORT_WAIT, &counted_clock(0));
    assert_eq!(spent, Err(EventsError::Unavailable));
    let past_settings = || Duration::from_millis(PATIENT_TIMEOUT_MS);
    assert_eq!(
        fetch_seen_timed(&settings, &scope, &request, SETTINGS_WAIT, &past_settings),
        Err(EventsError::Unavailable)
    );
    assert_eq!(fetch_seen(&settings, &scope, &request, Duration::ZERO), Err(EventsError::Unavailable));
    never_connected(&listener)?;
    let answers = std::thread::spawn(move || -> io::Result<TcpListener> {
        listener.set_nonblocking(false)?;
        let mut check = crate::events::accept_guarded(&listener)?;
        crate::events::read_request(&mut check)?;
        crate::events::respond(&mut check, format!("{}\n", crate::events::CLEAN_NAMES.join("\n")).as_bytes())?;
        Ok(listener)
    });
    let late = fetch_seen_timed(&settings, &scope, &request, SHORT_WAIT, &counted_clock(1));
    assert_eq!(late, Err(EventsError::Unavailable));
    never_connected(&answers.join().map_err(|_panic| "stand-in panicked")??)
}


#[test]
fn unusable_settings_or_clock_send_nothing() -> TestResult {
    let dir = tempdir()?;
    let scope = tenant_scope("acme")?;
    let (listener, port) = bound_port()?;
    let settings = settings_in(&dir, port)?;
    let request = SeenRequest {
        asked: Asked::Everyone,
        now_ms: FIXED_NOW,
    };
    let early = SeenRequest {
        now_ms: -1,
        ..request.clone()
    };
    assert_eq!(fetch_seen(&settings, &scope, &early, OUTAGE_BUDGET), Err(EventsError::Clock));
    let other_database = FetchSettings {
        database: Some("other".to_owned()),
        ..settings.clone()
    };
    let no_ca = FetchSettings {
        ca_file: Some(dir.path().join("absent.pem")),
        ..settings.clone()
    };
    let no_password = FetchSettings {
        password_file: dir.path().join("absent.pass"),
        ..settings
    };
    for unusable in [other_database, no_ca, no_password] {
        assert_eq!(fetch_seen(&unusable, &scope, &request, OUTAGE_BUDGET), Err(EventsError::Setup));
    }
    never_connected(&listener)
}


#[tokio::test]
async fn both_readers_give_the_wait_and_the_clock_they_were_given() -> TestResult {
    let dir = tempdir()?;
    let (read, seen) = planted(Vec::new());
    let source = source_of(settings_in(&dir, 1)?, read);
    let view = heard_agents(&source, tenant_scope("a")?, FIXED_NOW, SHORT_WAIT).await?;
    assert_eq!((view.agents.len(), view.now.as_str(), view.window_hours), (0, NOW_TEXT, DAY_HOURS));
    presence_of(&source, tenant_scope("b")?, &ids(&["pc01"]), FIXED_NOW, PAST_SHORT_WAIT).await?;
    let asked = asked_of(&seen);
    let told: Vec<(&str, i64, Duration)> = asked
        .iter()
        .map(|(tenant, request, wait)| (tenant.as_str(), request.now_ms, *wait))
        .collect();
    assert_eq!(told, [("a", FIXED_NOW, SHORT_WAIT), ("b", FIXED_NOW, PAST_SHORT_WAIT)]);
    Ok(())
}


/// A read that says it began and ends when it is told to.
fn held_read(began: Sender<()>, release: Receiver<()>) -> SeenReadFn {
    let gate = Mutex::new((began, release));
    Arc::new(move |_settings, _scope, _request, _wait| {
        let ends = gate.lock().unwrap_or_else(PoisonError::into_inner);
        ends.0.send(()).map_err(|_gone| EventsError::Setup)?;
        ends.1.recv_timeout(GATE_WAIT).map_err(|_late| EventsError::Setup)?;
        Ok(Vec::new())
    })
}


#[tokio::test]
async fn a_held_read_keeps_its_place_both_readers_are_refused_and_work_again_once_it_ends() -> TestResult {
    let dir = tempdir()?;
    let (began, seen) = channel();
    let (release, gate) = channel();
    let source = AgentsSource {
        permits: Arc::new(Semaphore::new(1)),
        ..source_of(settings_in(&dir, 1)?, held_read(began, gate))
    };
    let agents = ids(&["pc01"]);
    let refused_meanwhile = async {
        let received = tokio::task::spawn_blocking(move || seen.recv_timeout(GATE_WAIT).map(|()| seen)).await??;
        let list = heard_agents(&source, tenant_scope("acme")?, FIXED_NOW, OUTAGE_BUDGET).await;
        let presence = presence_of(&source, tenant_scope("acme")?, &agents, FIXED_NOW, OUTAGE_BUDGET).await;
        release.send(())?;
        Ok::<_, TestError>((list, presence, received))
    };
    let (first, refused) = tokio::join!(heard_agents(&source, tenant_scope("acme")?, FIXED_NOW, OUTAGE_BUDGET), refused_meanwhile);
    let (list, presence, received) = refused?;
    assert_eq!(list, Err(EventsError::Unavailable));
    assert_eq!(presence, Err(PresenceError::Read(EventsError::Unavailable)));
    assert!(first?.agents.is_empty());
    assert_eq!(source.permits.available_permits(), 1);
    release.send(())?;
    let after = presence_of(&source, tenant_scope("acme")?, &agents, FIXED_NOW, OUTAGE_BUDGET).await?;
    assert_eq!(after.get("pc01"), Some(&Presence::NotHeard));
    received.try_recv()?;
    Ok(())
}


#[tokio::test]
async fn the_route_uses_the_places_of_the_events_module() -> TestResult {
    let (listener, port) = bound_port()?;
    let site = site_timed("events", port, PATIENT_TIMEOUT_MS)?;
    let token = login(&site.router, ANALYST).await?;
    let all = Arc::clone(&site.permits).try_acquire_many_owned(u32::try_from(SMALL_CAP)?)?;
    let response = call(&site.router, "GET", AGENTS_PATH, Some(&token), Body::empty()).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers().contains_key("retry-after"));
    let text = String::from_utf8(to_bytes(response.into_body(), BODY_CAP).await?.to_vec())?;
    assert!(text.contains("reader_unavailable"), "{text}");
    never_connected(&listener)?;
    drop(all);
    listener.set_nonblocking(false)?;
    let (running, _done) = stand(listener, ok_reply(""), None);
    assert_eq!(status_of(&site.router, "GET", AGENTS_PATH, Some(&token)).await?, StatusCode::OK);
    running.handle.join().map_err(|_panic| "stand-in panicked")??;
    Ok(())
}


#[tokio::test]
async fn a_read_task_that_is_lost_is_an_error() -> TestResult {
    let pending = tokio::spawn(std::future::pending::<Result<Vec<SeenRow>, EventsError>>());
    pending.abort();
    assert_eq!(joined_seen(pending.await), Err(EventsError::Join));
    assert_eq!(parse_seen(b"", wide())?, []);
    Ok(())
}
