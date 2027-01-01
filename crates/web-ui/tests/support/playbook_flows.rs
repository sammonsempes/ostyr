use super::{assert_hardened, assert_no_hidden_characters, set_mode};
use crate::harness::{fire, get_with, harness, location_of, sign_in, without_tokens, Harness, Req};
use crate::stub::{
    id_of, playbook_default_trace, playbook_item, playbook_run_json, report_hostile_text, Mode, LEAK, PLAYBOOK_CURSOR, PLAYBOOK_MAX_LIMIT,
};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use serde_json::{json, Value};
use web_ui::api::{PLAYBOOK_LIST_LIMIT, PLAYBOOK_RUN_BODY_LIMIT, PLAYBOOK_TRACE_ELEMENTS};


const HOSTILE_ESCAPED: &str = "&lt;script&gt;alert(1)&lt;/script&gt;&quot;&gt;&lt;img src=x onerror=alert(2)&gt;\u{fffd}[31m\u{fffd}\u{fffd}";


const NO_CALLS: usize = 0;


const ONE_CALL: usize = 1;


const TWO_CALLS: usize = 2;


const EXTRA_ELEMENTS: usize = 1;


const UNREADABLE_STEPS: usize = 6;


const UNREADABLE_ROWS: usize = 2;


const LIST_ROW_FIELDS: usize = 4;


const RUN_FIELDS: usize = 4;


const TRACE_FIELDS: usize = 6;


const PARAM_TEXTS: usize = 2;


const ID_LENGTH: usize = 64;


fn set_reply(rig: &Harness, reply: Option<String>) -> TestResult {
    *rig.stub.state.playbook_reply.lock().map_err(|_| "poisoned")? = reply;
    Ok(())
}


fn playbook_requests(rig: &Harness) -> Result<Vec<String>, TestError> {
    Ok(rig.stub.state.playbook_paths.lock().map_err(|_| "poisoned")?.clone())
}


fn run_path(fill: char) -> String {
    format!("/playbooks/{}", id_of(fill))
}


fn forged_run(trace: Value) -> String {
    playbook_run_json(&id_of('a'), "nightly", trace).to_string()
}


fn hostile_trace() -> Value {
    let hostile = report_hostile_text();
    json!([{
        "kind": hostile, "outcome": hostile, "path": hostile, "action": hostile, "connector": hostile, "step": hostile,
        "params": {hostile.clone(): hostile}
    }])
}


#[tokio::test]
async fn the_list_shows_rows_the_next_page_and_both_languages() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let alerts = fire(&rig, get_with("/alerts", &session)).await?;
    assert!(alerts.body.contains("action=\"/playbooks\""));
    let list = fire(&rig, get_with("/playbooks?limit=5&tenant=b", &session)).await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_hardened(&list);
    for expected in [
        "Playbook runs",
        &format!("action=\"/playbooks/{}\"", id_of('a')),
        &format!("action=\"/playbooks/{}\"", id_of('b')),
        "<td>nightly</td>",
        "<td>3</td>",
        "<td>2026-03-01T00:00:00Z</td>",
        "action=\"/playbooks\" class=\"go\"",
        &format!("name=\"cursor\" value=\"{PLAYBOOK_CURSOR}\""),
        "Older runs",
    ] {
        assert!(list.body.contains(expected), "{expected}: {}", list.body);
    }
    let older = fire(&rig, get_with(&format!("/playbooks?cursor={PLAYBOOK_CURSOR}&limit=1"), &session)).await?;
    assert_eq!(older.status, StatusCode::OK);
    let empty_cursor = fire(&rig, get_with("/playbooks?cursor=", &session)).await?;
    assert_eq!(empty_cursor.status, StatusCode::OK);
    let french_request = Req {
        language: Some("fr".to_owned()),
        ..get_with("/playbooks", &session)
    };
    let french = fire(&rig, french_request).await?;
    for expected in ["Exécutions de playbooks", "Exécutions plus anciennes", "Alerte"] {
        assert!(french.body.contains(expected), "{expected}");
    }
    set_reply(&rig, Some(json!({"items": [], "next_cursor": null}).to_string()))?;
    let empty = fire(&rig, get_with("/playbooks", &session)).await?;
    assert!(empty.body.contains("No playbook run.") && !empty.body.contains("<table") && !empty.body.contains("name=\"cursor\""));
    let anonymous = fire(&rig, crate::harness::get("/playbooks")).await?;
    assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    let first = format!("/playbooks/runs?limit={PLAYBOOK_LIST_LIMIT}");
    assert_eq!(
        playbook_requests(&rig)?,
        [
            first.clone(),
            format!("{first}&cursor={PLAYBOOK_CURSOR}"),
            first.clone(),
            first.clone(),
            first
        ]
    );
    assert_eq!(PLAYBOOK_LIST_LIMIT, PLAYBOOK_MAX_LIMIT);
    Ok(())
}


#[tokio::test]
async fn a_cursor_outside_the_grammar_is_refused_before_any_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for path in [
        "/playbooks?cursor=abc",
        "/playbooks?cursor=0",
        "/playbooks?cursor=01",
        "/playbooks?cursor=-1",
        "/playbooks?cursor=1%3Bx",
        "/playbooks?cursor=1%26tenant%3Db",
        "/playbooks?cursor=12345678901234567890",
        "/playbooks?cursor=9223372036854775808",
    ] {
        let reply = fire(&rig, get_with(path, &session)).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        assert_hardened(&reply);
    }
    assert_eq!(playbook_requests(&rig)?.len(), NO_CALLS);
    let largest = fire(&rig, get_with("/playbooks?cursor=9223372036854775807", &session)).await?;
    assert_eq!(largest.status, StatusCode::OK);
    assert_eq!(playbook_requests(&rig)?.len(), ONE_CALL);
    Ok(())
}


#[tokio::test]
async fn a_hostile_list_is_escaped_and_a_bad_id_or_time_is_one_fixed_row() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let hostile = report_hostile_text();
    let mut late = playbook_item(&id_of('c'), "late");
    late.as_object_mut().ok_or("not an object")?.insert("created".to_owned(), json!(i64::MAX));
    let body = json!({
        "items": [playbook_item(&id_of('a'), &hostile), playbook_item("../x", "bad-id"), playbook_item(&hostile, "bad-id-two"), late],
        "next_cursor": null
    });
    set_reply(&rig, Some(body.to_string()))?;
    let list = fire(&rig, get_with("/playbooks", &session)).await?;
    assert_eq!(list.status, StatusCode::OK);
    let page = without_tokens(&list.body);
    assert_eq!(page.matches(HOSTILE_ESCAPED).count(), LIST_ROW_FIELDS, "{page}");
    assert!(page.contains("omitted]"));
    for forbidden in ["<script", "<img", &hostile, "onerror=alert(2)>", "\u{3164}", "../x", "bad-id"] {
        assert!(!page.contains(forbidden), "{forbidden}");
    }
    assert_no_hidden_characters(&list.body);
    assert_eq!(list.body.matches("Unreadable row.").count(), UNREADABLE_ROWS);
    assert!(page.contains("<td>unknown</td>") && page.contains("<td>late</td>"));
    assert!(!list.body.contains("name=\"cursor\""));
    Ok(())
}


#[tokio::test]
async fn a_list_over_the_cap_or_with_a_bad_next_cursor_is_refused_whole() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let items = |count: usize| (0..count).map(|_| playbook_item(&id_of('a'), "x")).collect::<Vec<_>>();
    set_reply(&rig, Some(json!({"items": items(PLAYBOOK_LIST_LIMIT), "next_cursor": null}).to_string()))?;
    assert_eq!(fire(&rig, get_with("/playbooks", &session)).await?.status, StatusCode::OK);
    set_reply(
        &rig,
        Some(json!({"items": items(PLAYBOOK_LIST_LIMIT + 1), "next_cursor": null}).to_string()),
    )?;
    let many = fire(&rig, get_with("/playbooks", &session)).await?;
    assert_eq!(many.status, StatusCode::BAD_GATEWAY);
    assert!(!many.body.contains("<table"));
    for cursor in ["0", "01", "-1", "9223372036854775808", "1;x"] {
        set_reply(&rig, Some(json!({"items": items(1), "next_cursor": cursor}).to_string()))?;
        let reply = fire(&rig, get_with("/playbooks", &session)).await?;
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{cursor}");
        assert!(!reply.body.contains("<table"));
    }
    set_reply(&rig, Some(json!({"items": [{"id": true}], "next_cursor": null}).to_string()))?;
    assert_eq!(fire(&rig, get_with("/playbooks", &session)).await?.status, StatusCode::BAD_GATEWAY);
    Ok(())
}


#[tokio::test]
async fn a_run_shows_its_facts_and_its_trace_and_refuses_a_bad_id_before_any_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let detail = fire(&rig, get_with(&run_path('a'), &session)).await?;
    assert_eq!(detail.status, StatusCode::OK);
    assert_hardened(&detail);
    for expected in [
        &format!("Playbook run {}", id_of('a')),
        "<th>Playbook</th><td>nightly</td>",
        "<th>Steps</th><td>3</td>",
        "<th>Created</th><td>2026-03-01T00:00:00Z</td>",
        "<td>step</td><td>ok</td><td>p/1</td><td>isolate</td><td>edr</td><td>s1</td><td><div>host: asset</div><div>reason: text</div></td>",
        "<td>omitted</td><td>-</td><td>-</td><td>-</td><td>-</td><td>-</td><td><div>12 more events omitted</div></td>",
        "action=\"/playbooks\"",
    ] {
        assert!(detail.body.contains(expected), "{expected}: {}", detail.body);
    }
    let french_request = Req {
        language: Some("fr".to_owned()),
        ..get_with(&run_path('a'), &session)
    };
    let french = fire(&rig, french_request).await?;
    assert!(french.body.contains("12 événements de plus omis") && french.body.contains("Paramètres"));
    let id = id_of('a');
    assert_eq!(
        playbook_requests(&rig)?,
        [format!("/playbooks/runs/{id}"), format!("/playbooks/runs/{id}")]
    );
    let upper = id_of('A');
    let short = "a".repeat(ID_LENGTH - 1);
    let long = "a".repeat(ID_LENGTH + 1);
    for path in [
        format!("/playbooks/{upper}"),
        format!("/playbooks/{short}"),
        format!("/playbooks/{long}"),
        "/playbooks/..%2Fx".to_owned(),
        format!("/playbooks/{id}%0A"),
    ] {
        let reply = fire(&rig, get_with(&path, &session)).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_hardened(&reply);
    }
    assert_eq!(playbook_requests(&rig)?.len(), TWO_CALLS);
    let other = fire(&rig, get_with(&run_path('b'), &session)).await?;
    assert_eq!(other.status, StatusCode::OK);
    set_reply(&rig, Some(playbook_run_json(&id_of('c'), "x", playbook_default_trace()).to_string()))?;
    let mismatch = fire(&rig, get_with(&run_path('b'), &session)).await?;
    assert_eq!(mismatch.status, StatusCode::BAD_GATEWAY);
    assert!(!mismatch.body.contains("<table"));
    Ok(())
}


#[tokio::test]
async fn a_hostile_run_is_inert_in_every_text_of_the_run_and_of_each_trace_element() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let hostile = report_hostile_text();
    set_reply(&rig, Some(playbook_run_json(&id_of('a'), &hostile, hostile_trace()).to_string()))?;
    let reply = fire(&rig, get_with(&run_path('a'), &session)).await?;
    assert_eq!(reply.status, StatusCode::OK);
    let page = without_tokens(&reply.body);
    assert_eq!(page.matches(HOSTILE_ESCAPED).count(), RUN_FIELDS + TRACE_FIELDS + PARAM_TEXTS, "{page}");
    for forbidden in ["<script", "<img", &hostile, "onerror=alert(2)>", "\u{3164}"] {
        assert!(!page.contains(forbidden), "{forbidden}");
    }
    assert_no_hidden_characters(&reply.body);
    Ok(())
}


#[tokio::test]
async fn an_unreadable_element_is_one_fixed_row_and_the_others_still_show() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let trace = json!([
        {"kind": "step", "path": "good/one"},
        {"path": {"nested": 1}},
        {"unknown_key": 1},
        {"params": {"a": 1}},
        {"events": "x"},
        null,
        "text",
        {"kind": "step", "path": "good/two"}
    ]);
    set_reply(&rig, Some(forged_run(trace)))?;
    let reply = fire(&rig, get_with(&run_path('a'), &session)).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body.matches("Unreadable step.").count(), UNREADABLE_STEPS, "{}", reply.body);
    assert!(reply.body.contains("good/one") && reply.body.contains("good/two"));
    assert!(!reply.body.contains("nested"));
    Ok(())
}


#[tokio::test]
async fn a_trace_over_the_element_cap_is_one_fixed_line_and_the_cap_itself_shows() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let empty_row = "<td>-</td><td>-</td><td>-</td><td>-</td><td>-</td><td>-</td><td></td>";
    let at_cap: Vec<Value> = (0..PLAYBOOK_TRACE_ELEMENTS).map(|_| json!({})).collect();
    set_reply(&rig, Some(forged_run(Value::Array(at_cap))))?;
    let shown = fire(&rig, get_with(&run_path('a'), &session)).await?;
    assert_eq!(shown.status, StatusCode::OK);
    assert_eq!(shown.body.matches(empty_row).count(), PLAYBOOK_TRACE_ELEMENTS);
    let over: Vec<Value> = (0..PLAYBOOK_TRACE_ELEMENTS + EXTRA_ELEMENTS).map(|_| json!({})).collect();
    set_reply(&rig, Some(forged_run(Value::Array(over))))?;
    let refused = fire(&rig, get_with(&run_path('a'), &session)).await?;
    assert_eq!(refused.status, StatusCode::OK);
    assert!(refused.body.contains("Trace too large to show (2049 steps)."), "{}", refused.body);
    assert!(!refused.body.contains(empty_row) && refused.body.contains("<th>Playbook</th><td>nightly</td>"));
    Ok(())
}


#[tokio::test]
async fn a_run_body_over_the_cap_is_refused_and_one_at_the_cap_is_read() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let base = forged_run(json!([]));
    let padded = |total: usize| format!("{base}{}", " ".repeat(total - base.len()));
    set_reply(&rig, Some(padded(PLAYBOOK_RUN_BODY_LIMIT)))?;
    assert_eq!(fire(&rig, get_with(&run_path('a'), &session)).await?.status, StatusCode::OK);
    set_reply(&rig, Some(padded(PLAYBOOK_RUN_BODY_LIMIT + 1)))?;
    let refused = fire(&rig, get_with(&run_path('a'), &session)).await?;
    assert_eq!(refused.status, StatusCode::BAD_GATEWAY);
    assert!(!refused.body.contains("<table"));
    set_reply(&rig, Some("{\"id\": true}".to_owned()))?;
    assert_eq!(fire(&rig, get_with(&run_path('a'), &session)).await?.status, StatusCode::BAD_GATEWAY);
    Ok(())
}


#[tokio::test]
async fn playbook_api_failures_render_our_own_text() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let detail = run_path('a');
    for path in ["/playbooks", detail.as_str()] {
        for (mode, status) in [
            (Mode::Status(StatusCode::FORBIDDEN), StatusCode::FORBIDDEN),
            (Mode::Status(StatusCode::TOO_MANY_REQUESTS), StatusCode::TOO_MANY_REQUESTS),
            (Mode::Status(StatusCode::NOT_FOUND), StatusCode::NOT_FOUND),
            (Mode::Status(StatusCode::INTERNAL_SERVER_ERROR), StatusCode::BAD_GATEWAY),
            (Mode::Status(StatusCode::SERVICE_UNAVAILABLE), StatusCode::BAD_GATEWAY),
        ] {
            set_mode(&rig, mode)?;
            let reply = fire(&rig, get_with(path, &session)).await?;
            assert_eq!(reply.status, status, "{path}");
            assert!(!reply.body.contains(LEAK));
            assert_hardened(&reply);
        }
    }
    for path in ["/playbooks", detail.as_str()] {
        set_mode(&rig, Mode::Normal)?;
        let second = sign_in(&rig).await?;
        set_mode(&rig, Mode::Status(StatusCode::UNAUTHORIZED))?;
        let ended = fire(&rig, get_with(path, &second)).await?;
        assert_eq!(location_of(&ended).as_deref(), Some("/login"), "{path}");
    }
    Ok(())
}
