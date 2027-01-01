use crate::command_outcomes::{cut_reply, error_reply, ok_reply};
use crate::commands_site::{capture, logged};
use crate::events::{
    accept_guarded, bound_port, read_request, respond, site_timed, status_of, write_settings_timed, Site, CLEAN_NAMES, FIXED_NOW, GATE_WAIT,
    PATIENT_TIMEOUT_MS,
};
use crate::fixture::{body_json, call, login, ANALYST, READER};
use crate::types::{StandHandle, StatementsAsked, StoreAnswers, TestError, TestResult};
use agent_command::model::PackageManager;
use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use core_api::model::{ApiIdentity, Requirement};
use core_api::routes::route_key;
use core_pg::scope::tenant_scope;
use hunt_packs::events::{load_events_settings, EventsError, FetchSettings, LimitKind, MAX_NOW_MS};
use platform::permits::SMALL_CAP;
use platform::software_list::{
    failed_word, fetch_software, fetch_software_timed, is_shown_text, items_statement, joined_software, read_software, refused_by_deploy,
    search_statement, search_window, software_failure, software_flow, software_list_access, software_list_document, view_of, Kind, ListedItem,
    ProgramItem, SoftwareAnswer, SoftwareList, SoftwareListState, SoftwareRequest, SoftwareView, ITEM_FRAME, MAX_ARCHITECTURE_BYTES,
    MAX_ITEM_LINE_BYTES, MAX_ITEM_TEXT_BYTES, MAX_KIND_BYTES, MAX_PROGRAMS, MAX_REPLY_BYTES, MAX_SEARCH_BODY_BYTES, MAX_UPDATES, REPLY_FRAME_BYTES,
    SOFTWARE_LIST_PATH, SOFTWARE_SKIPS, UPDATE_SKIPS,
};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, Write};
use std::net::TcpListener;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Semaphore;
use vuln_match::source::{COUNTED_SKIPS, IGNORED_SKIPS};


const MARKER: &str = "SECRETMARK-5e20";


const PATH: &str = "/agents/pc01/software";


const PACKAGES: &str = "ostyr.packages.summary";


const SOFTWARE: &str = "ostyr.software.summary";


const UPDATES: &str = "ostyr.updates.summary";


const HOUR_MS: i64 = 3_600_000;


const MINUTE_MS: i64 = 60_000;


const NINE_MINUTES: i64 = 9;


const TEN_MINUTES: i64 = 10;


const ELEVEN_MINUTES: i64 = 11;


const NEAR_FROM: &str = "1799906400000";


const WIDE_FROM: &str = "1799308800000";


const WINDOW_TO: &str = "1800000600000";


const RUN: u64 = 7;


const TWO: u64 = 2;


const THREE: u64 = 3;


const TEN: u64 = 10;


const NINE: usize = 9;


const LISTS_AGE: u64 = 2_592_000;


const FIVE_THOUSAND: usize = 5_000;


const A_THOUSAND: usize = 1_000;


const TWENTY_THOUSAND: u64 = 20_000;


const ONE_HUNDRED: usize = 100;


/// Lines whose names alone keep a list of programs just under its own bound
const FULL_PROGRAMS: usize = 1_900;


/// One summary line of the search whose newest run is complete.
fn complete(dataset: &str, at_ms: i64, count: u64) -> Value {
    json!({
        "out_dataset": dataset, "out_newest_ms": at_ms.to_string(), "out_newest_kept": "1", "out_newest_outcome": "ok",
        "out_newest_complete": "1", "out_complete_runs": "1", "out_stamp_ms": at_ms.to_string(), "out_run_id": RUN.to_string(),
        "out_count": count.to_string(), "out_truncated": "0", "out_skipped": "0",
        "out_winget": if dataset == SOFTWARE { "1" } else { "0" }, "out_lists_age": "0",
    })
}


fn with(line: &Value, changes: &[(&str, &str)]) -> Value {
    let mut changed = line.clone();
    if let Some(fields) = changed.as_object_mut() {
        fields.extend(changes.iter().map(|(key, value)| ((*key).to_owned(), json!(value))));
    }
    changed
}


/// The newest run of `line` is a later one that failed.
fn then_failed(line: &Value, at_ms: i64, outcome: &str) -> Value {
    let at = at_ms.to_string();
    with(
        line,
        &[
            ("out_newest_ms", at.as_str()),
            ("out_newest_outcome", outcome),
            ("out_newest_complete", "0"),
        ],
    )
}


/// A summary line with no complete run at all.
fn only_failed(dataset: &str, at_ms: i64, outcome: &str) -> Value {
    with(
        &then_failed(&complete(dataset, at_ms, 0), at_ms, outcome),
        &[("out_complete_runs", "0"), ("out_stamp_ms", "0"), ("out_run_id", "0")],
    )
}


fn lines(rows: &[Value]) -> String {
    rows.iter().map(|row| format!("{row}\n")).collect()
}


fn item(name: &str, architecture: &str, version: &str) -> Value {
    json!({ "out_name": name, "out_architecture": architecture, "out_version": version, "out_candidate": "", "out_security": "0" })
}


fn offer(name: &str, version: &str, candidate: &str, security: &str) -> Value {
    json!({ "out_name": name, "out_architecture": "amd64", "out_version": version, "out_candidate": candidate, "out_security": security })
}


fn numbered(count: usize) -> Vec<Value> {
    (0..count).map(|index| item(&format!("package{index:05}"), "amd64", "1.0-1")).collect()
}


fn request() -> SoftwareRequest {
    SoftwareRequest {
        agent: "pc01".to_owned(),
        now_ms: FIXED_NOW,
    }
}


struct Store {
    answers: StoreAnswers,
    asked: StatementsAsked,
}


struct Read {
    view: Result<SoftwareView, EventsError>,
    json: Value,
    asked: Vec<(String, BTreeMap<String, String>)>,
}


/// The read over a store that gives `answers` in order; a statement too many is an error.
fn read(answers: Vec<Result<String, EventsError>>) -> Result<Read, TestError> {
    let store = Store {
        answers: RefCell::new(VecDeque::from(answers)),
        asked: RefCell::new(Vec::new()),
    };
    let ask = |statement: &str, own: &[(&str, &str)], longest: usize| {
        let params = own.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect();
        store.asked.borrow_mut().push((statement.to_owned(), params));
        let answer = store.answers.borrow_mut().pop_front().unwrap_or(Err(EventsError::Join))?;
        (answer.len() <= longest).then(|| answer.into_bytes()).ok_or(EventsError::Malformed)
    };
    let view = read_software(&ask, &request());
    assert!(store.answers.borrow().is_empty(), "a statement was not sent");
    Ok(Read {
        json: view.as_ref().map_or(Ok(Value::Null), serde_json::to_value)?,
        view,
        asked: store.asked.into_inner(),
    })
}


fn texts(json: &Value, list: &str, field: &str) -> Vec<Value> {
    json.pointer(&format!("/{list}/items"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|found| found.get(field).cloned())
        .collect()
}


/// Answers the settings check, then each reply to one connection, and gives back the requests after the check.
fn stand_of(listener: TcpListener, replies: Vec<Vec<u8>>, gate: Option<(Sender<()>, Receiver<()>)>) -> StandHandle {
    std::thread::spawn(move || {
        let mut check = accept_guarded(&listener)?;
        read_request(&mut check)?;
        respond(&mut check, format!("{}\n", CLEAN_NAMES.join("\n")).as_bytes())?;
        if let Some((began, release)) = gate {
            began.send(()).map_err(io::Error::other)?;
            release.recv_timeout(GATE_WAIT).map_err(io::Error::other)?;
        }
        replies
            .iter()
            .map(|reply| {
                let mut stream = accept_guarded(&listener)?;
                let seen = read_request(&mut stream)?;
                stream.write_all(reply)?;
                Ok(seen)
            })
            .collect()
    })
}


struct Served {
    status: StatusCode,
    text: String,
    json: Value,
    sent: Vec<String>,
    site: Site,
}


async fn served(replies: Vec<Vec<u8>>) -> Result<Served, TestError> {
    let (listener, port) = bound_port()?;
    let site = site_timed("events", port, PATIENT_TIMEOUT_MS)?;
    let running = stand_of(listener, replies, None);
    let token = login(&site.router, ANALYST).await?;
    let response = call(&site.router, "GET", PATH, Some(&token), Body::empty()).await?;
    let status = response.status();
    let text = String::from_utf8(to_bytes(response.into_body(), usize::MAX).await?.to_vec())?;
    Ok(Served {
        status,
        json: serde_json::from_str(&text)?,
        text,
        sent: running.join().map_err(|_panic| "stand-in panicked")??,
        site,
    })
}


fn code_of(json: &Value) -> Option<&str> {
    json.pointer("/error/code").and_then(Value::as_str)
}


fn never_connected(listener: &TcpListener) -> TestResult {
    listener.set_nonblocking(true)?;
    let refused = listener.accept().err().ok_or("something connected")?;
    assert_eq!(refused.kind(), io::ErrorKind::WouldBlock);
    Ok(())
}


#[tokio::test]
async fn the_mounted_route_answers_both_lists_of_a_linux_machine() -> TestResult {
    let packages = complete(PACKAGES, FIXED_NOW - HOUR_MS, TWO);
    let updates = with(
        &complete(UPDATES, FIXED_NOW - MINUTE_MS, 1),
        &[("out_lists_age", LISTS_AGE.to_string().as_str()), ("out_run_id", "8")],
    );
    let result = served(vec![
        ok_reply(&lines(&[packages, updates])),
        ok_reply(&lines(&[item("libc6", "amd64", "2.36-9"), item("libc6", "i386", "2.36-9")])),
        ok_reply(&lines(&[offer("openssl", "3.0.1-1", "3.0.2-1", "1")])),
    ])
    .await?;
    assert_eq!(result.status, StatusCode::OK, "{}", result.text);
    assert_eq!(
        result.json,
        json!({
            "agent": "pc01",
            "programs": {
                "source": "apt", "run_at": "2027-01-15T07:00:00Z", "newest_failed": null, "newest_failed_at": null,
                "skipped": 0, "truncated": 0, "missing": 0, "refused": 0,
                "items": [
                    { "name": "libc6", "architecture": "amd64", "version": "2.36-9", "refused_by_deploy": false },
                    { "name": "libc6", "architecture": "i386", "version": "2.36-9", "refused_by_deploy": false }
                ]
            },
            "updates": {
                "run_at": "2027-01-15T07:59:00Z", "newest_failed": null, "newest_failed_at": null, "lists_age_seconds": LISTS_AGE,
                "skipped": 0, "truncated": 0, "missing": 0, "refused": 0,
                "items": [
                    { "name": "openssl", "architecture": "amd64", "version": "3.0.1-1", "candidate": "3.0.2-1", "security": true,
                      "refused_by_deploy": false }
                ]
            }
        })
    );
    let expected = [
        (
            search_statement(),
            vec![format!("param_from_ms={NEAR_FROM}&"), format!("param_to_ms={WINDOW_TO} ")],
        ),
        (
            items_statement(Kind::Programs, PackageManager::Apt),
            vec!["param_stamp_ms=1799996400000&".to_owned(), "param_run_id=7 ".to_owned()],
        ),
        (
            items_statement(Kind::Updates, PackageManager::Apt),
            vec!["param_stamp_ms=1799999940000&".to_owned(), "param_run_id=8 ".to_owned()],
        ),
    ];
    assert_eq!(result.sent.len(), expected.len());
    for (sent, (statement, params)) in result.sent.iter().zip(expected) {
        assert!(sent.ends_with(&statement), "{sent}");
        assert!(sent.contains("param_tenant=acme&param_agent=pc01&"), "{sent}");
        assert!(params.iter().all(|param| sent.contains(param)), "{params:?} in {sent}");
    }
    assert_eq!(result.site.permits.available_permits(), SMALL_CAP);
    let audit = std::fs::read_to_string(result.site.dir.path().join("audit.log"))?;
    let records: Vec<&str> = audit.lines().filter(|line| line.contains(SOFTWARE_LIST_PATH)).collect();
    assert_eq!(records.len(), 1, "{audit}");
    assert!(!audit.contains("pc01") && !audit.contains("libc6"), "{audit}");
    Ok(())
}


#[test]
fn every_statement_is_the_measured_one() -> TestResult {
    for (statement, stored) in [
        (search_statement(), include_str!("statements/software_search.sql")),
        (
            items_statement(Kind::Programs, PackageManager::Apt),
            include_str!("statements/software_apt.sql"),
        ),
        (
            items_statement(Kind::Programs, PackageManager::Winget),
            include_str!("statements/software_winget.sql"),
        ),
        (
            items_statement(Kind::Updates, PackageManager::Apt),
            include_str!("statements/software_updates.sql"),
        ),
    ] {
        assert_eq!(format!("{statement}\n"), stored);
    }
    assert_eq!(
        items_statement(Kind::Updates, PackageManager::Winget),
        items_statement(Kind::Updates, PackageManager::Apt)
    );
    Ok(())
}


#[test]
fn every_skip_counter_of_the_store_is_summed_or_left_out_on_purpose() -> TestResult {
    for (prefix, summed, left_out) in [
        ("ostyr.package.skipped.", COUNTED_SKIPS.as_slice(), IGNORED_SKIPS.as_slice()),
        ("ostyr.software.skipped.", SOFTWARE_SKIPS.as_slice(), &[]),
        ("ostyr.update.skipped.", UPDATE_SKIPS.as_slice(), &[]),
    ] {
        let columns = siem_schema::schema::default_columns();
        let stored: BTreeSet<&str> = columns.iter().filter_map(|column| column.name.strip_prefix(prefix)).collect();
        let known: BTreeSet<&str> = summed.iter().chain(left_out).copied().collect();
        assert_eq!(stored, known, "{prefix}");
    }
    Ok(())
}


#[test]
fn a_run_that_failed_after_a_complete_one_is_named_and_the_complete_one_is_shown() -> TestResult {
    let packages = then_failed(&complete(PACKAGES, FIXED_NOW - HOUR_MS, 1), FIXED_NOW - MINUTE_MS, "timed_out");
    let result = read(vec![
        Ok(lines(&[packages, complete(UPDATES, FIXED_NOW, 0)])),
        Ok(lines(&[item("curl", "amd64", "8.0")])),
        Ok(String::new()),
    ])?;
    assert_eq!(texts(&result.json, "programs", "name"), ["curl"]);
    for (field, expected) in [
        ("run_at", "2027-01-15T07:00:00Z"),
        ("newest_failed", "timed_out"),
        ("newest_failed_at", "2027-01-15T07:59:00Z"),
    ] {
        assert_eq!(result.json.pointer(&format!("/programs/{field}")), Some(&json!(expected)));
    }
    let (_, params) = result.asked.get(1).ok_or("no read of the run")?;
    let shown = (FIXED_NOW - HOUR_MS).to_string();
    assert_eq!(params.get("stamp_ms"), Some(&shown));
    assert_eq!(params.get("run_id"), Some(&RUN.to_string()));
    Ok(())
}


#[test]
fn a_run_that_is_not_complete_has_a_word_of_its_own_and_no_text_of_the_machine() -> TestResult {
    for (kept, outcome, expected) in [
        (true, "timed_out", "timed_out"),
        (true, "exit2", "exit2"),
        (true, "ok", "empty"),
        (false, "ok", "moved"),
        (false, "timed_out", "moved"),
        (true, "", "other"),
        (true, "<b>", "other"),
        (true, "Ok", "other"),
    ] {
        assert_eq!(failed_word(kept, outcome), expected, "{outcome}");
    }
    let longest = "a".repeat(platform::software_list::MAX_OUTCOME_BYTES);
    assert_eq!(failed_word(true, &longest), longest);
    assert_eq!(failed_word(true, &format!("{longest}a")), "other");
    Ok(())
}


#[test]
fn no_run_is_null_and_a_run_with_nothing_to_update_is_an_empty_list() -> TestResult {
    let none = read(vec![Ok(String::new()), Ok(String::new())])?;
    assert_eq!(none.json, json!({ "agent": "pc01", "programs": null, "updates": null }));
    let clean = complete(UPDATES, FIXED_NOW, 0);
    let result = read(vec![Ok(lines(std::slice::from_ref(&clean))), Ok(lines(&[clean])), Ok(String::new())])?;
    assert_eq!(result.json.get("programs"), Some(&Value::Null));
    assert_eq!(result.json.pointer("/updates/items"), Some(&json!([])));
    assert_eq!(result.json.pointer("/updates/missing"), Some(&json!(0)));
    assert!(result.json.pointer("/updates/lists_age_seconds").is_none());
    Ok(())
}


#[test]
fn a_machine_whose_runs_all_failed_has_a_refusal_with_the_word() -> TestResult {
    let failed = [
        only_failed(PACKAGES, FIXED_NOW, "spool_full"),
        with(&only_failed(UPDATES, FIXED_NOW, "ok"), &[("out_newest_kept", "0")]),
    ];
    let result = read(vec![Ok(lines(&failed)), Ok(lines(&failed))])?;
    assert_eq!(
        result.json.get("programs"),
        Some(&json!({ "refused": "no_complete_run", "newest_failed": "spool_full", "newest_failed_at": "2027-01-15T08:00:00Z" }))
    );
    assert_eq!(result.json.pointer("/updates/newest_failed"), Some(&json!("moved")));
    Ok(())
}


#[test]
fn the_eight_days_are_read_only_for_a_list_without_a_complete_run_in_the_short_window() -> TestResult {
    let (packages, updates) = (complete(PACKAGES, FIXED_NOW, 1), complete(UPDATES, FIXED_NOW, 0));
    let one = lines(&[item("curl", "amd64", "8.0")]);
    let near = read(vec![Ok(lines(&[packages.clone(), updates.clone()])), Ok(one.clone()), Ok(String::new())])?;
    let froms = |result: &Read| -> Vec<String> { result.asked.iter().filter_map(|(_, params)| params.get("from_ms").cloned()).collect() };
    assert_eq!(froms(&near), [NEAR_FROM]);
    let old = complete(PACKAGES, FIXED_NOW - HOUR_MS * i64::try_from(ONE_HUNDRED)?, 1);
    let newer = only_failed(PACKAGES, FIXED_NOW, "exit");
    let wide = read(vec![
        Ok(lines(&[newer, updates.clone()])),
        Ok(lines(&[then_failed(&old, FIXED_NOW, "exit"), updates])),
        Ok(one),
        Ok(String::new()),
    ])?;
    assert_eq!(froms(&wide), [NEAR_FROM, WIDE_FROM]);
    assert!(wide
        .asked
        .iter()
        .take(TWO as usize)
        .all(|(_, params)| params.get("to_ms").is_some_and(|to| to == WINDOW_TO)));
    assert_eq!(wide.json.pointer("/programs/run_at"), Some(&json!("2027-01-11T04:00:00Z")));
    assert_eq!(wide.json.pointer("/programs/newest_failed"), Some(&json!("exit")));
    Ok(())
}


#[test]
fn a_search_over_its_limits_is_not_read_for_the_lists_it_would_have_settled_only() -> TestResult {
    let not_read = json!({ "refused": "not_read", "newest_failed": null, "newest_failed_at": null });
    for kind in [LimitKind::Rows, LimitKind::Bytes, LimitKind::Time] {
        let both = read(vec![Err(EventsError::ReadLimit(kind))])?;
        assert_eq!(both.json, json!({ "agent": "pc01", "programs": not_read, "updates": not_read }));
        let one = read(vec![
            Ok(lines(&[complete(PACKAGES, FIXED_NOW, 1)])),
            Err(EventsError::ReadLimit(kind)),
            Ok(lines(&[item("curl", "amd64", "8.0")])),
        ])?;
        assert_eq!(texts(&one.json, "programs", "name"), ["curl"]);
        assert_eq!(one.json.get("updates"), Some(&not_read));
        let run = read(vec![
            Ok(lines(&[complete(PACKAGES, FIXED_NOW, 1), complete(UPDATES, FIXED_NOW, 0)])),
            Err(EventsError::ReadLimit(kind)),
            Ok(String::new()),
        ])?;
        assert_eq!(run.json.get("programs"), Some(&not_read));
        assert_eq!(run.json.pointer("/updates/items"), Some(&json!([])));
    }
    Ok(())
}


#[test]
fn any_other_failure_of_a_statement_is_the_whole_answers() -> TestResult {
    let both = lines(&[complete(PACKAGES, FIXED_NOW, 1), complete(UPDATES, FIXED_NOW, 0)]);
    let one = lines(&[item("curl", "amd64", "8.0")]);
    for answers in [
        vec![Err(EventsError::Unavailable)],
        vec![Ok(String::new()), Err(EventsError::Unavailable)],
        vec![Ok(both.clone()), Err(EventsError::Unavailable)],
        vec![Ok(both), Ok(one), Err(EventsError::Unavailable)],
    ] {
        assert_eq!(read(answers)?.view, Err(EventsError::Unavailable));
    }
    Ok(())
}


#[test]
fn the_longest_lists_are_answered_and_one_line_more_is_too_many_of_that_list_only() -> TestResult {
    let search = |programs: u64, updates: u64| lines(&[complete(PACKAGES, FIXED_NOW, programs), complete(UPDATES, FIXED_NOW, updates)]);
    let offers = |count: usize| -> Vec<Value> { (0..count).map(|index| offer(&format!("p{index}"), "1", "2", "0")).collect() };
    let full = read(vec![
        Ok(search(FIVE_THOUSAND as u64, A_THOUSAND as u64)),
        Ok(lines(&numbered(FIVE_THOUSAND))),
        Ok(lines(&offers(A_THOUSAND))),
    ])?;
    assert_eq!((MAX_PROGRAMS, MAX_UPDATES), (FIVE_THOUSAND, A_THOUSAND));
    assert_eq!(texts(&full.json, "programs", "name").len(), FIVE_THOUSAND);
    assert_eq!(texts(&full.json, "updates", "name").len(), A_THOUSAND);
    let too_many = |count: u64| json!({ "refused": "too_many", "count": count, "newest_failed": null, "newest_failed_at": null });
    let over = read(vec![
        Ok(search(1, 1)),
        Ok(lines(&numbered(FIVE_THOUSAND + 1))),
        Ok(lines(&offers(A_THOUSAND + 1))),
    ])?;
    assert_eq!(over.json.get("programs"), Some(&too_many(FIVE_THOUSAND as u64 + 1)));
    assert_eq!(over.json.get("updates"), Some(&too_many(A_THOUSAND as u64 + 1)));
    let updates_only = read(vec![Ok(search(1, A_THOUSAND as u64 + 1)), Ok(lines(&[item("curl", "amd64", "8.0")]))])?;
    assert_eq!(texts(&updates_only.json, "programs", "name"), ["curl"]);
    assert_eq!(updates_only.json.get("updates"), Some(&too_many(A_THOUSAND as u64 + 1)));
    let programs_only = read(vec![Ok(search(TWENTY_THOUSAND, 0)), Ok(String::new())])?;
    assert_eq!(programs_only.json.get("programs"), Some(&too_many(TWENTY_THOUSAND)));
    assert_eq!(programs_only.json.pointer("/updates/items"), Some(&json!([])));
    Ok(())
}


#[test]
fn the_longest_names_never_make_a_reply_over_what_the_pages_read() -> TestResult {
    let long = |index: usize| format!("{index:0>width$}", width = MAX_ITEM_TEXT_BYTES);
    let architecture = "a".repeat(MAX_ARCHITECTURE_BYTES);
    let programs = |count: usize| -> Vec<Value> { (0..count).map(|index| item(&long(index), &architecture, &long(index))).collect() };
    let offers: Vec<Value> = (0..MAX_UPDATES)
        .map(|index| offer(&long(index), &long(index), &long(index), "1"))
        .collect();
    let search = |count: usize| {
        lines(&[
            complete(PACKAGES, FIXED_NOW, count as u64),
            complete(UPDATES, FIXED_NOW, MAX_UPDATES as u64),
        ])
    };
    let over = read(vec![Ok(search(MAX_PROGRAMS)), Ok(lines(&programs(MAX_PROGRAMS))), Ok(lines(&offers))])?;
    assert_eq!(
        over.json.get("programs"),
        Some(&json!({ "refused": "too_large", "count": MAX_PROGRAMS, "newest_failed": null, "newest_failed_at": null }))
    );
    assert_eq!(texts(&over.json, "updates", "name").len(), MAX_UPDATES);
    let full = read(vec![Ok(search(FULL_PROGRAMS)), Ok(lines(&programs(FULL_PROGRAMS))), Ok(lines(&offers))])?;
    assert_eq!(texts(&full.json, "programs", "name").len(), FULL_PROGRAMS);
    assert_eq!(full.json.pointer("/updates/refused"), Some(&json!("too_large")));
    assert_eq!(full.json.pointer("/updates/count"), Some(&json!(MAX_UPDATES)));
    let of_kind = |json: &Value, kind: &str| json.get(kind).map_or(0, |list| list.to_string().len());
    assert!(of_kind(&full.json, "programs") <= MAX_KIND_BYTES);
    assert!(of_kind(&over.json, "updates") + of_kind(&full.json, "programs") > MAX_REPLY_BYTES);
    for result in [over, full] {
        assert!(result.json.to_string().len() <= MAX_REPLY_BYTES);
    }
    Ok(())
}


/// A list of one program whose name alone is `length` bytes long.
fn list_of_one(length: usize) -> SoftwareAnswer {
    SoftwareAnswer::Listed(SoftwareList {
        source: None,
        run_at: String::new(),
        newest_failed: None,
        newest_failed_at: None,
        lists_age_seconds: None,
        skipped: 0,
        truncated: 0,
        missing: 0,
        refused: 0,
        items: vec![ListedItem::Program(ProgramItem {
            name: "x".repeat(length),
            architecture: None,
            version: None,
            refused_by_deploy: false,
        })],
    })
}


#[test]
fn the_updates_take_exactly_what_the_programs_and_the_frame_left() -> TestResult {
    let programs = list_of_one(MAX_REPLY_BYTES / TWO as usize);
    let frame = serde_json::to_string(&list_of_one(0))?.len();
    let room = MAX_REPLY_BYTES - REPLY_FRAME_BYTES - serde_json::to_string(&programs)?.len() - frame;
    for (length, fits) in [(room, true), (room + 1, false)] {
        let agent = "a".repeat(hunt_packs::command_outcome::MAX_AGENT_BYTES);
        let view = view_of(agent, Some(programs.clone()), Some(list_of_one(length)))?;
        assert_eq!(matches!(view.updates, Some(SoftwareAnswer::Listed(_))), fits, "{length}");
        assert!(serde_json::to_string(&view)?.len() <= MAX_REPLY_BYTES);
    }
    Ok(())
}


#[test]
fn a_run_of_the_longest_lines_past_the_bound_is_too_many_and_not_an_error() -> TestResult {
    let text = "\u{1}".repeat(MAX_ITEM_TEXT_BYTES + 1);
    let architecture = "\u{1}".repeat(MAX_ARCHITECTURE_BYTES + 1);
    let line = with(&item(&text, &architecture, &text), &[("out_candidate", text.as_str())]);
    let search = lines(&[complete(UPDATES, FIXED_NOW, MAX_UPDATES as u64)]);
    let result = read(vec![Ok(search.clone()), Ok(search), Ok(lines(&vec![line; MAX_UPDATES + 1]))])?;
    assert_eq!(result.json.pointer("/updates/refused"), Some(&json!("too_many")));
    Ok(())
}


#[test]
fn lines_the_machine_could_not_read_and_lines_it_left_out_are_told_beside_the_list() -> TestResult {
    let programs = with(
        &complete(SOFTWARE, FIXED_NOW, TEN),
        &[("out_skipped", TWO.to_string().as_str()), ("out_truncated", THREE.to_string().as_str())],
    );
    let result = read(vec![
        Ok(lines(&[programs, complete(UPDATES, FIXED_NOW, 0)])),
        Ok(lines(&numbered(NINE))),
        Ok(String::new()),
    ])?;
    assert_eq!(texts(&result.json, "programs", "name").len(), NINE);
    for (field, expected) in [("skipped", TWO), ("truncated", THREE), ("missing", 1), ("refused", 0)] {
        assert_eq!(result.json.pointer(&format!("/programs/{field}")), Some(&json!(expected)), "{field}");
    }
    Ok(())
}


#[test]
fn the_name_of_a_windows_program_is_refused_or_accepted_as_a_deployment_does() -> TestResult {
    for (manager, name, version, refused) in [
        (PackageManager::Winget, "Mozilla.Firefox", "128.0", false),
        (PackageManager::Winget, "{0A1B2C3D-0000-0000-0000-000000000000}", "1.0", true),
        (PackageManager::Winget, "7-Zip", "24.08", true),
        (PackageManager::Winget, "Microsoft.WindowsAppRuntime.2", "2.0.1", false),
        (PackageManager::Winget, "Mozilla.Firefox", "", true),
        (PackageManager::Apt, "openssl", "3.0.2-1", false),
        (PackageManager::Apt, "Mozilla.Firefox", "128.0", true),
        (PackageManager::Apt, "openssl", "latest", true),
    ] {
        assert_eq!(refused_by_deploy(manager, name, version), refused, "{name} {version}");
    }
    let result = read(vec![
        Ok(lines(&[
            complete(SOFTWARE, FIXED_NOW, TWO),
            with(&complete(UPDATES, FIXED_NOW, 1), &[("out_winget", "1"), ("out_lists_age", "9")]),
        ])),
        Ok(lines(&[item("Mozilla.Firefox", "", "128.0"), item("{0A1B}", "", "")])),
        Ok(lines(&[with(
            &offer("Mozilla.Firefox", "128.0", "latest", "0"),
            &[("out_architecture", "")],
        )])),
    ])?;
    assert_eq!(
        result.json.pointer("/programs/items"),
        Some(&json!([
            { "name": "Mozilla.Firefox", "version": "128.0", "refused_by_deploy": false },
            { "name": "{0A1B}", "version": null, "refused_by_deploy": true }
        ]))
    );
    assert_eq!(result.json.pointer("/programs/source"), Some(&json!("winget")));
    assert_eq!(
        result.json.pointer("/updates/items"),
        Some(&json!([{ "name": "Mozilla.Firefox", "version": "128.0", "candidate": "latest", "security": null, "refused_by_deploy": true }]))
    );
    let (statement, _) = result.asked.get(1).ok_or("no read of the programs")?;
    assert_eq!(statement, &items_statement(Kind::Programs, PackageManager::Winget));
    Ok(())
}


#[test]
fn a_linux_update_says_if_it_is_a_security_one() -> TestResult {
    let result = read(vec![
        Ok(lines(&[complete(PACKAGES, FIXED_NOW, 1), complete(UPDATES, FIXED_NOW, TWO)])),
        Ok(lines(&[item("curl", "amd64", "8.0")])),
        Ok(lines(&[offer("curl", "8.0", "8.1", "0"), offer("openssl", "", "3.0.2", "1")])),
    ])?;
    assert_eq!(texts(&result.json, "updates", "security"), [json!(false), json!(true)]);
    assert_eq!(texts(&result.json, "updates", "version"), [json!("8.0"), Value::Null]);
    Ok(())
}


#[test]
fn a_machine_that_changed_its_system_shows_the_programs_it_sent_last() -> TestResult {
    let result = read(vec![
        Ok(lines(&[
            complete(PACKAGES, FIXED_NOW - HOUR_MS, 1),
            complete(SOFTWARE, FIXED_NOW, 1),
            complete(UPDATES, FIXED_NOW, 0),
        ])),
        Ok(lines(&[item("Mozilla.Firefox", "", "128.0")])),
        Ok(String::new()),
    ])?;
    assert_eq!(result.json.pointer("/programs/source"), Some(&json!("winget")));
    Ok(())
}


#[test]
fn a_text_no_package_manager_writes_is_refused_alone_and_counted() -> TestResult {
    let longest = "x".repeat(MAX_ITEM_TEXT_BYTES);
    let over = format!("{longest}x");
    let bad = [
        item("a\nb", "", "1"),
        item(&over, "", "1"),
        item("", "", "1"),
        item("a\u{202e}b", "", "1"),
        item(" a", "", "1"),
        item("a ", "", "1"),
        item("a", "", &over),
        item("a", "\u{1b}[0m", "1"),
        item("a", &"x".repeat(MAX_ARCHITECTURE_BYTES + 1), "1"),
    ];
    let good = [item("<script>", "", "1"), item(&longest, "", &longest)];
    let rows: Vec<Value> = bad.iter().chain(&good).cloned().collect();
    let result = read(vec![
        Ok(lines(&[
            complete(PACKAGES, FIXED_NOW, rows.len() as u64),
            complete(UPDATES, FIXED_NOW, TWO),
        ])),
        Ok(lines(&rows)),
        Ok(lines(&[offer("curl", "1", "", "0"), offer("curl", "1", "2\r", "0")])),
    ])?;
    assert_eq!(texts(&result.json, "programs", "name"), [json!("<script>"), json!(longest)]);
    assert_eq!(texts(&result.json, "programs", "refused_by_deploy"), [json!(true), json!(true)]);
    assert_eq!(result.json.pointer("/programs/refused"), Some(&json!(bad.len())));
    assert_eq!(result.json.pointer("/programs/missing"), Some(&json!(0)));
    assert_eq!(result.json.pointer("/updates/refused"), Some(&json!(TWO)));
    assert!(is_shown_text("Some Program", MAX_ITEM_TEXT_BYTES));
    Ok(())
}


#[test]
fn a_run_dated_nine_minutes_ahead_is_taken_and_one_of_eleven_is_not_asked_for() -> TestResult {
    let window = search_window(FIXED_NOW, 1)?;
    assert_eq!(window.to_ms, FIXED_NOW + TEN_MINUTES * MINUTE_MS);
    let ahead = |minutes: i64| lines(&[complete(PACKAGES, FIXED_NOW + minutes * MINUTE_MS, 1), complete(UPDATES, FIXED_NOW, 0)]);
    let near = read(vec![
        Ok(ahead(NINE_MINUTES)),
        Ok(lines(&[item("curl", "amd64", "8.0")])),
        Ok(String::new()),
    ])?;
    assert_eq!(near.json.pointer("/programs/run_at"), Some(&json!("2027-01-15T08:09:00Z")));
    assert_eq!(read(vec![Ok(ahead(ELEVEN_MINUTES))])?.view, Err(EventsError::Malformed));
    assert_eq!(search_window(-1, 1), Err(EventsError::Clock));
    assert_eq!(search_window(MAX_NOW_MS + 1, 1), Err(EventsError::Clock));
    assert_eq!(search_window(0, 1)?.from_ms, 0);
    Ok(())
}


#[test]
fn a_reply_that_is_not_the_expected_one_refuses_the_whole_answer() -> TestResult {
    let good = complete(PACKAGES, FIXED_NOW, 1);
    let old = (FIXED_NOW - HOUR_MS * i64::try_from(ONE_HUNDRED)?).to_string();
    for changes in [
        ("out_newest_ms", "x"),
        ("out_newest_ms", old.as_str()),
        ("out_newest_complete", "-1"),
        ("out_complete_runs", ""),
        ("out_stamp_ms", "0"),
        ("out_run_id", "18446744073709551616"),
        ("out_count", "01"),
        ("out_truncated", " 1"),
        ("out_skipped", "1.0"),
        ("out_lists_age", MARKER),
        ("out_other", "1"),
    ] {
        let answer = read(vec![Ok(lines(&[with(&good, &[changes])]))])?;
        assert_eq!(answer.view, Err(EventsError::Malformed), "{changes:?}");
    }
    let four = lines(&[good.clone(), good.clone(), good.clone(), good.clone()]);
    for body in ["{}".to_owned(), "\n".to_owned(), good.to_string(), four] {
        assert_eq!(read(vec![Ok(body.clone())])?.view, Err(EventsError::Malformed), "{body}");
    }
    let search = lines(&[good, complete(UPDATES, FIXED_NOW, 0)]);
    let two_too_many = lines(&numbered(FIVE_THOUSAND + TWO as usize));
    for body in ["x\n".to_owned(), item("a", "", "1").to_string(), two_too_many] {
        assert_eq!(read(vec![Ok(search.clone()), Ok(body)])?.view, Err(EventsError::Malformed));
    }
    Ok(())
}


#[test]
fn the_longest_line_of_each_reply_is_read_whole() -> TestResult {
    let text = "\u{1}".repeat(MAX_ITEM_TEXT_BYTES + 1);
    let architecture = "\u{1}".repeat(MAX_ARCHITECTURE_BYTES + 1);
    let line = with(&item(&text, &architecture, &text), &[("out_candidate", text.as_str())]);
    assert_eq!(lines(&[line]).len(), MAX_ITEM_LINE_BYTES);
    assert_eq!(item("", "", "").to_string().len(), ITEM_FRAME.len());
    let most = u64::MAX.to_string();
    let outcome = "\u{1}".repeat(platform::software_list::MAX_OUTCOME_BYTES + 1);
    let numbers = [
        "out_newest_ms",
        "out_complete_runs",
        "out_stamp_ms",
        "out_run_id",
        "out_count",
        "out_truncated",
        "out_skipped",
        "out_lists_age",
    ];
    let changes: Vec<(&str, &str)> = numbers
        .iter()
        .map(|name| (*name, most.as_str()))
        .chain([("out_newest_outcome", outcome.as_str())])
        .collect();
    let longest: Vec<Value> = [PACKAGES, SOFTWARE, UPDATES]
        .iter()
        .map(|dataset| with(&complete(dataset, FIXED_NOW, 0), &changes))
        .collect();
    assert!(lines(&longest).len() <= MAX_SEARCH_BODY_BYTES);
    Ok(())
}


#[tokio::test]
async fn an_id_outside_the_grammar_or_a_query_is_a_400_before_any_connection() -> TestResult {
    let (listener, port) = bound_port()?;
    let site = site_timed("events", port, PATIENT_TIMEOUT_MS)?;
    let token = login(&site.router, ANALYST).await?;
    let long = "a".repeat(hunt_packs::command_outcome::MAX_AGENT_BYTES + 1);
    for agent in ["a'b", "a%27b", "a%2Fb", "%2e", "%2e%2e", "a%00", "%FF", "a%20b", long.as_str()] {
        let status = status_of(&site.router, "GET", &format!("/agents/{agent}/software"), Some(&token)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{agent}");
    }
    let status = status_of(&site.router, "GET", "/agents/pc01/software?tenant=b", Some(&token)).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    never_connected(&listener)
}


#[tokio::test]
async fn an_analyst_reads_it_a_reader_does_not_and_nobody_without_a_session() -> TestResult {
    let result = served(vec![ok_reply(""), ok_reply("")]).await?;
    assert_eq!(result.status, StatusCode::OK, "{}", result.text);
    let router = &result.site.router;
    assert_eq!(status_of(router, "GET", PATH, None).await?, StatusCode::UNAUTHORIZED);
    let reader = login(router, READER).await?;
    assert_eq!(status_of(router, "GET", PATH, Some(&reader)).await?, StatusCode::FORBIDDEN);
    let access = software_list_access();
    let rule = access.get(&route_key("GET", SOFTWARE_LIST_PATH)).ok_or("no rule")?;
    assert_eq!((access.len(), rule.sensitive), (1, true));
    assert!(matches!(&rule.requirement, Requirement::Permission(name) if name == "software.read"));
    let document = serde_json::to_string(&software_list_document())?;
    assert!(
        document.contains("no such machine") && document.contains("never that the package exists"),
        "{document}"
    );
    let analyst = login(router, ANALYST).await?;
    let mounted = body_json(call(router, "GET", "/openapi.json", Some(&analyst), Body::empty()).await?).await?;
    assert!(mounted.get("paths").and_then(|paths| paths.get(SOFTWARE_LIST_PATH)).is_some());
    Ok(())
}


fn state_for(settings: FetchSettings, permits: &Arc<Semaphore>) -> SoftwareListState {
    SoftwareListState {
        settings: Arc::new(move || settings.clone()),
        permits: Arc::clone(permits),
        now_ms: Arc::new(|| FIXED_NOW),
    }
}


fn identity(tenant: &str) -> ApiIdentity {
    ApiIdentity {
        module: "platform".to_owned(),
        tenant: tenant.to_owned(),
        generation: 0,
    }
}


#[tokio::test]
async fn a_machine_of_another_tenant_is_answered_as_one_that_does_not_exist() -> TestResult {
    let dir = tempdir()?;
    let permits = Arc::new(Semaphore::new(1));
    let mut answers = Vec::new();
    for tenant in ["a", "b"] {
        let (listener, port) = bound_port()?;
        let settings = load_events_settings(&write_settings_timed(dir.path(), port, PATIENT_TIMEOUT_MS)?)?;
        let running = stand_of(listener, vec![ok_reply(""), ok_reply("")], None);
        answers.push(software_flow(&identity(tenant), &state_for(settings, &permits), "pc01".to_owned()).await?);
        let sent = running.join().map_err(|_panic| "stand-in panicked")??;
        assert!(
            sent.iter().all(|text| text.contains(&format!("param_tenant={tenant}&param_agent=pc01&"))),
            "{sent:?}"
        );
    }
    assert!(answers.iter().all(|view| view.programs.is_none() && view.updates.is_none()));
    for statement in [
        search_statement(),
        items_statement(Kind::Programs, PackageManager::Apt),
        items_statement(Kind::Programs, PackageManager::Winget),
        items_statement(Kind::Updates, PackageManager::Apt),
    ] {
        assert!(statement.contains("\nPREWHERE tenant = {tenant:String}\n"), "{statement}");
    }
    let settings = load_events_settings(&write_settings_timed(dir.path(), 1, PATIENT_TIMEOUT_MS)?)?;
    let refused = software_flow(&identity("-x"), &state_for(settings, &permits), "pc01".to_owned()).await;
    assert_eq!(refused, Err(EventsError::Tenant));
    Ok(())
}


#[tokio::test]
async fn a_failure_of_the_store_is_a_fixed_error_that_repeats_nothing() -> TestResult {
    let _logs = capture();
    let refused = format!(
        "HTTP/1.1 403 Forbidden\r\nX-ClickHouse-Exception-Code: 516\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{MARKER}",
        MARKER.len()
    );
    let over_cap = format!("{}\n", MARKER.repeat(MAX_SEARCH_BODY_BYTES));
    for (reply, status, code) in [
        (
            ok_reply(&format!("{{\"exception\":\"{MARKER}\"}}\n")),
            StatusCode::BAD_GATEWAY,
            "malformed_reply",
        ),
        (ok_reply(&over_cap), StatusCode::BAD_GATEWAY, "malformed_reply"),
        (cut_reply("{"), StatusCode::SERVICE_UNAVAILABLE, "reader_unavailable"),
        (refused.into_bytes(), StatusCode::BAD_GATEWAY, "reader_refused"),
    ] {
        let (guard, buffer) = capture();
        let result = served(vec![reply]).await?;
        assert_eq!((result.status, code_of(&result.json)), (status, Some(code)), "{}", result.text);
        let told = logged(&buffer);
        assert!(told.contains("software of a machine not read"), "{told}");
        assert!(!result.text.contains(MARKER) && !told.contains(MARKER), "{told}");
        assert_eq!(result.site.permits.available_permits(), SMALL_CAP);
        drop(guard);
    }
    let limited = served(vec![error_reply()]).await?;
    assert_eq!(limited.status, StatusCode::OK);
    assert_eq!(limited.json.pointer("/programs/refused"), Some(&json!("not_read")));
    let whole = body_json(software_failure(&EventsError::ReadLimit(LimitKind::Rows))).await?;
    assert!(whole.to_string().contains("of this machine"), "{whole}");
    Ok(())
}


#[tokio::test]
async fn one_place_is_held_until_the_last_statement_and_a_full_pool_is_a_503() -> TestResult {
    let (listener, port) = bound_port()?;
    let site = site_timed("events", port, PATIENT_TIMEOUT_MS)?;
    let token = login(&site.router, ANALYST).await?;
    let kept = Arc::clone(&site.permits).try_acquire_many_owned(u32::try_from(SMALL_CAP - 1)?)?;
    let (began, seen) = channel();
    let (release, gate) = channel();
    let running = stand_of(listener, vec![ok_reply(""), ok_reply("")], Some((began, gate)));
    let meanwhile = async {
        tokio::task::spawn_blocking(move || seen.recv_timeout(GATE_WAIT)).await??;
        let refused = call(&site.router, "GET", PATH, Some(&token), Body::empty()).await?;
        release.send(())?;
        Ok::<_, TestError>(refused)
    };
    let (first, second) = tokio::join!(call(&site.router, "GET", PATH, Some(&token), Body::empty()), meanwhile);
    let refused = second?;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.headers().contains_key("retry-after"));
    assert_eq!(first?.status(), StatusCode::OK);
    running.join().map_err(|_panic| "stand-in panicked")??;
    assert_eq!(site.permits.available_permits(), 1);
    drop(kept);
    Ok(())
}


#[test]
fn the_time_of_the_settings_is_the_budget_of_all_the_statements_together() -> TestResult {
    let dir = tempdir()?;
    let scope = tenant_scope("acme")?;
    let (listener, port) = bound_port()?;
    let settings = load_events_settings(&write_settings_timed(dir.path(), port, PATIENT_TIMEOUT_MS)?)?;
    let spent = || Duration::from_millis(PATIENT_TIMEOUT_MS);
    assert_eq!(fetch_software_timed(&settings, &scope, &request(), &spent), Err(EventsError::Unavailable));
    never_connected(&listener)?;
    listener.set_nonblocking(false)?;
    let guard = listener.try_clone()?;
    let running = stand_of(listener, vec![ok_reply("")], None);
    let calls = std::sync::atomic::AtomicUsize::new(0);
    let after_two = || {
        if calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < TWO as usize {
            Duration::ZERO
        } else {
            spent()
        }
    };
    assert_eq!(
        fetch_software_timed(&settings, &scope, &request(), &after_two),
        Err(EventsError::Unavailable)
    );
    assert_eq!(running.join().map_err(|_panic| "stand-in panicked")??.len(), 1);
    never_connected(&guard)
}


#[test]
fn unusable_settings_or_clock_send_nothing() -> TestResult {
    let dir = tempdir()?;
    let scope = tenant_scope("acme")?;
    let (listener, port) = bound_port()?;
    let settings = load_events_settings(&write_settings_timed(dir.path(), port, PATIENT_TIMEOUT_MS)?)?;
    let early = SoftwareRequest { now_ms: -1, ..request() };
    assert_eq!(fetch_software(&settings, &scope, &early), Err(EventsError::Clock));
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
        assert_eq!(fetch_software(&unusable, &scope, &request()), Err(EventsError::Setup));
    }
    never_connected(&listener)
}


#[tokio::test]
async fn a_read_task_that_is_lost_is_an_error() -> TestResult {
    let pending = tokio::spawn(std::future::pending::<Result<SoftwareView, EventsError>>());
    pending.abort();
    assert_eq!(joined_software(pending.await), Err(EventsError::Join));
    Ok(())
}
