use super::{assert_hardened, assert_no_hidden_characters, set_mode};
use crate::harness::{fire, get, get_with, harness, location_of, sign_in, without_tokens, Harness, Req};
use crate::stub::{Mode, CSV_STUB_BODY, LEAK, REPORT_HOSTILE_TEXT, SLA_ID, SLA_OLDER_ID};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use web_ui::api::{valid_sla_cursor, valid_sla_report_id};


fn sla_requests(rig: &Harness) -> Result<Vec<String>, TestError> {
    Ok(rig.stub.state.report_paths.lock().map_err(|_| "poisoned")?.clone())
}


const NO_CALLS: usize = 0;


const ONE_CALL: usize = 1;


const TWO_CALLS: usize = 2;


const UNREADABLE_ROWS: usize = 2;


const HOSTILE_LINE_FIELDS: usize = 4;


const HOSTILE_ESCAPED: &str = "&lt;script&gt;alert(1)&lt;/script&gt;&quot;&gt;&lt;img src=x onerror=alert(2)&gt;\u{fffd}[31m\u{fffd}\u{fffd}";


const MAX_HEAD: usize = 64;


const MAX_CURSOR: &str = "9223372036854775807";


#[test]
fn the_sla_grammars_are_the_modules_rules() -> TestResult {
    for good in [SLA_ID, "a_20260301T000000Z", "A.b-c_d_20260301T000000Z"] {
        assert!(valid_sla_report_id(good), "{good}");
    }
    let long_head = "a".repeat(MAX_HEAD);
    let too_long_head = "a".repeat(MAX_HEAD + 1);
    assert!(valid_sla_report_id(&format!("{long_head}_20260301T000000Z")));
    for bad in [
        "",
        "../x",
        "weekly",
        "_20260301T000000Z",
        "-a_20260301T000000Z",
        "weekly_20260301T000000",
        "weekly_20260301t000000Z",
        "weekly_20260301T000000X",
        "weekly_2026030AT000000Z",
        "weekly-20260301T000000Z",
        "we/ekly_20260301T000000Z",
        "w\u{e9}_20260301T000000Z",
        "weekly_20260301T000000Z\n",
        &format!("{too_long_head}_20260301T000000Z"),
    ] {
        assert!(!valid_sla_report_id(bad), "{bad:?}");
    }
    for good in ["1", "42", MAX_CURSOR] {
        assert!(valid_sla_cursor(good), "{good}");
    }
    for bad in [
        "",
        "0",
        "01",
        "-1",
        "+1",
        "1 ",
        "a",
        "9223372036854775808",
        "12345678901234567890",
        "\u{661}",
    ] {
        assert!(!valid_sla_cursor(bad), "{bad:?}");
    }
    Ok(())
}


#[tokio::test]
async fn the_sla_list_shows_rows_the_next_page_and_both_languages() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let alerts = fire(&rig, get_with("/alerts", &session)).await?;
    assert!(alerts.body.contains("action=\"/sla\""));
    let list = fire(&rig, get_with("/sla?limit=5&tenant=b", &session)).await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_hardened(&list);
    for expected in [
        "SLA reports",
        &format!("action=\"/sla/{SLA_ID}\""),
        &format!("action=\"/sla/{SLA_OLDER_ID}\""),
        "<td>weekly</td>",
        "<td>2026-03-01T00:00:00Z</td>",
        "<td>2026-03-08T00:00:00Z</td>",
        "<td>321</td>",
        "<td>2026-02-25T",
        "action=\"/sla\" class=\"go\"",
        "name=\"cursor\" value=\"42\"",
        "Older reports",
    ] {
        assert!(list.body.contains(expected), "{expected}: {}", list.body);
    }
    let older = fire(&rig, get_with("/sla?cursor=42&limit=1", &session)).await?;
    assert_eq!(older.status, StatusCode::OK);
    let empty_cursor = fire(&rig, get_with("/sla?cursor=", &session)).await?;
    assert_eq!(empty_cursor.status, StatusCode::OK);
    let french_request = Req {
        language: Some("fr".to_owned()),
        ..get_with("/sla", &session)
    };
    let french = fire(&rig, french_request).await?;
    for expected in ["Rapports SLA", "Définition", "Début de période", "Rapports plus anciens"] {
        assert!(french.body.contains(expected), "{expected}");
    }
    set_mode(&rig, Mode::Chunked)?;
    let empty = fire(&rig, get_with("/sla", &session)).await?;
    assert!(empty.body.contains("No stored report.") && !empty.body.contains("<table") && !empty.body.contains("name=\"cursor\""));
    let anonymous = fire(&rig, get("/sla")).await?;
    assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    assert_eq!(
        sla_requests(&rig)?,
        [
            "/sla/reports?limit=200",
            "/sla/reports?limit=200&cursor=42",
            "/sla/reports?limit=200",
            "/sla/reports?limit=200",
            "/sla/reports?limit=200",
        ]
    );
    Ok(())
}


#[tokio::test]
async fn a_cursor_outside_the_grammar_is_refused_before_any_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for path in [
        "/sla?cursor=abc",
        "/sla?cursor=0",
        "/sla?cursor=01",
        "/sla?cursor=-1",
        "/sla?cursor=1%2F2",
        "/sla?cursor=1%26tenant%3Db",
        "/sla?cursor=1%0A",
        "/sla?cursor=%27",
        "/sla?cursor=12345678901234567890",
        "/sla?cursor=9223372036854775808",
    ] {
        let reply = fire(&rig, get_with(path, &session)).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        assert_hardened(&reply);
    }
    assert_eq!(sla_requests(&rig)?.len(), NO_CALLS);
    let largest = fire(&rig, get_with(&format!("/sla?cursor={MAX_CURSOR}"), &session)).await?;
    assert_eq!(largest.status, StatusCode::OK);
    assert_eq!(sla_requests(&rig)?.len(), ONE_CALL);
    Ok(())
}


#[tokio::test]
async fn a_hostile_sla_list_is_escaped_clipped_and_a_bad_id_is_unreadable() -> TestResult {
    let rig = harness(Mode::Hostile).await?;
    let session = sign_in(&rig).await?;
    let list = fire(&rig, get_with("/sla", &session)).await?;
    assert_eq!(list.status, StatusCode::OK);
    let page = without_tokens(&list.body);
    assert!(page.contains(HOSTILE_ESCAPED), "{page}");
    assert!(page.contains("omitted]"));
    for forbidden in ["<script", "<img", REPORT_HOSTILE_TEXT, "onerror=alert(2)>", "\u{3164}", "../x", "bad-id"] {
        assert!(!page.contains(forbidden), "{forbidden}");
    }
    assert_no_hidden_characters(&list.body);
    assert_eq!(list.body.matches("Unreadable row.").count(), UNREADABLE_ROWS);
    assert!(!list.body.contains("name=\"cursor\""));
    Ok(())
}


#[tokio::test]
async fn a_list_with_a_bad_next_cursor_or_too_many_items_is_refused_whole() -> TestResult {
    let rig = harness(Mode::BadId).await?;
    let session = sign_in(&rig).await?;
    let bad_next = fire(&rig, get_with("/sla", &session)).await?;
    assert_eq!(bad_next.status, StatusCode::BAD_GATEWAY);
    assert!(!bad_next.body.contains(SLA_ID));
    set_mode(&rig, Mode::TooMany)?;
    let many = fire(&rig, get_with("/sla", &session)).await?;
    assert_eq!(many.status, StatusCode::BAD_GATEWAY);
    assert!(!many.body.contains(SLA_ID));
    set_mode(&rig, Mode::StoredValue)?;
    let malformed = fire(&rig, get_with("/sla", &session)).await?;
    assert_eq!(malformed.status, StatusCode::BAD_GATEWAY);
    assert!(!malformed.body.contains("<table"));
    Ok(())
}


#[tokio::test]
async fn the_sla_report_shows_its_figures_and_refuses_a_bad_id_before_any_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let detail = fire(&rig, get_with(&format!("/sla/{SLA_ID}"), &session)).await?;
    assert_eq!(detail.status, StatusCode::OK);
    assert_hardened(&detail);
    for expected in [
        &format!("SLA report {SLA_ID}"),
        "<th>Period start</th><td>2026-03-01T00:00:00Z</td>",
        "<th>Period end</th><td>2026-03-08T00:00:00Z</td>",
        "<th>Services</th><td>2</td>",
        "<th>Budget used (s)</th><td>9</td>",
        "<th>Down (s)</th><td>10</td>",
        "<th>Unknown (s)</th><td>11</td>",
        "<td>web</td><td>99.900</td><td>99.990</td><td>5</td><td>604</td><td>6</td><td>7</td><td>uptime</td>",
        "<td>db</td><td>99.900</td><td>-</td>",
        &format!("action=\"/sla/{SLA_ID}/csv\""),
        "action=\"/sla\"",
    ] {
        assert!(detail.body.contains(expected), "{expected}: {}", detail.body);
    }
    assert!(!detail.body.contains("tenant"));
    let french_request = Req {
        language: Some("fr".to_owned()),
        ..get_with(&format!("/sla/{SLA_ID}"), &session)
    };
    assert!(fire(&rig, french_request).await?.body.contains(&format!("Rapport SLA {SLA_ID}")));
    assert_eq!(sla_requests(&rig)?, [format!("/sla/reports/{SLA_ID}"), format!("/sla/reports/{SLA_ID}")]);
    for path in [
        "/sla/..%2Fx",
        "/sla/weekly",
        "/sla/weekly_20260301T000000Z%0A",
        "/sla/a%20b_20260301T000000Z",
        "/sla/1%2F..%2F2",
        "/sla/w%C3%A9_20260301T000000Z",
    ] {
        let reply = fire(&rig, get_with(path, &session)).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_hardened(&reply);
    }
    assert_eq!(sla_requests(&rig)?.len(), TWO_CALLS);
    Ok(())
}


#[tokio::test]
async fn a_hostile_sla_report_is_inert_and_too_many_lines_are_refused_whole() -> TestResult {
    let rig = harness(Mode::Hostile).await?;
    let session = sign_in(&rig).await?;
    let hostile = fire(&rig, get_with(&format!("/sla/{SLA_ID}"), &session)).await?;
    assert_eq!(hostile.status, StatusCode::OK);
    let page = without_tokens(&hostile.body);
    assert!(page.contains(HOSTILE_ESCAPED), "{page}");
    assert_eq!(page.matches(HOSTILE_ESCAPED).count(), HOSTILE_LINE_FIELDS, "{page}");
    assert!(page.contains("omitted]"));
    for forbidden in ["<script", "<img", REPORT_HOSTILE_TEXT, "onerror=alert(2)>", "\u{3164}"] {
        assert!(!page.contains(forbidden), "{forbidden}");
    }
    assert_no_hidden_characters(&hostile.body);
    set_mode(&rig, Mode::TooMany)?;
    let many = fire(&rig, get_with(&format!("/sla/{SLA_ID}"), &session)).await?;
    assert_eq!(many.status, StatusCode::BAD_GATEWAY);
    assert!(!many.body.contains("<table"));
    set_mode(&rig, Mode::StoredValue)?;
    let malformed = fire(&rig, get_with(&format!("/sla/{SLA_ID}"), &session)).await?;
    assert_eq!(malformed.status, StatusCode::BAD_GATEWAY);
    assert!(!malformed.body.contains("<table"));
    Ok(())
}


#[tokio::test]
async fn sla_api_failures_render_our_own_text() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let detail = format!("/sla/{SLA_ID}");
    let csv = format!("/sla/{SLA_ID}/csv");
    for path in ["/sla", detail.as_str(), csv.as_str()] {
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
    for path in ["/sla", detail.as_str()] {
        for mode in [Mode::Oversize, Mode::BadCursor] {
            set_mode(&rig, mode)?;
            assert_eq!(fire(&rig, get_with(path, &session)).await?.status, StatusCode::BAD_GATEWAY, "{path}");
        }
    }
    for path in ["/sla", detail.as_str(), csv.as_str()] {
        set_mode(&rig, Mode::Normal)?;
        let second = sign_in(&rig).await?;
        set_mode(&rig, Mode::Status(StatusCode::UNAUTHORIZED))?;
        let ended = fire(&rig, get_with(path, &second)).await?;
        assert_eq!(location_of(&ended).as_deref(), Some("/login"), "{path}");
        assert!(ended.headers.get("set-cookie").is_some());
    }
    Ok(())
}


#[tokio::test]
async fn the_sla_csv_is_served_as_an_attachment_with_our_fixed_headers() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let download = fire(&rig, get_with(&format!("/sla/{SLA_ID}/csv"), &session)).await?;
    assert_eq!(download.status, StatusCode::OK);
    let header = |name: &str| download.headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("");
    assert_eq!(header("content-type"), "text/csv; charset=utf-8");
    assert_eq!(header("content-disposition"), "attachment; filename=\"sla-report.csv\"");
    assert_eq!(header("cache-control"), "no-store");
    assert_eq!(header("x-content-type-options"), "nosniff");
    assert_eq!(download.body, CSV_STUB_BODY);
    assert_eq!(sla_requests(&rig)?, [format!("/sla/reports/{SLA_ID}/csv")]);
    Ok(())
}


#[tokio::test]
async fn a_bad_csv_id_is_a_404_without_a_call_and_an_oversized_csv_is_refused() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for path in ["/sla/..%2Fx/csv", "/sla/weekly/csv", "/sla/a%20b_20260301T000000Z/csv"] {
        assert_eq!(fire(&rig, get_with(path, &session)).await?.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(sla_requests(&rig)?.len(), NO_CALLS);
    let anonymous = fire(&rig, get(&format!("/sla/{SLA_ID}/csv"))).await?;
    assert_eq!(anonymous.status, StatusCode::SEE_OTHER);
    set_mode(&rig, Mode::Oversize)?;
    let oversized = fire(&rig, get_with(&format!("/sla/{SLA_ID}/csv"), &session)).await?;
    assert_eq!(oversized.status, StatusCode::BAD_GATEWAY);
    assert!(!oversized.body.contains("xxxx"));
    Ok(())
}
