use super::{assert_hardened, assert_no_hidden_characters, forwarded_seen, login_from, session_value, set_mode, HUGE_CURSOR_CHARS, SECOND};
use crate::harness::{fire, get, get_with, harness, location_of, sign_in, without_tokens, Harness, Req};
use crate::stub::{Mode, DESKTOP_HOSTILE_REQUESTER, DESKTOP_NEXT_CURSOR, LEAK};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use web_ui::api::{DESKTOP_ID_CHARS, MAX_DESKTOP_CURSOR_BYTES};


fn desktop_requests(rig: &Harness) -> Result<Vec<String>, TestError> {
    Ok(rig.stub.state.desktop_paths.lock().map_err(|_| "poisoned")?.clone())
}


const DESKTOP_UNREADABLE_ROWS: usize = 17;


const THIRD_PAGE: &str = "/remote-desktop?cursor=1772000000.0123456789abcdef0123456789abcdef&requester=other&tenant=b&limit=1&state=issued&asset=x";


#[tokio::test]
async fn the_desktop_list_shows_rows_notices_and_the_next_page_in_both_languages() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let alerts = fire(&rig, get_with("/alerts", &session)).await?;
    assert!(alerts.body.contains("action=\"/remote-desktop\""));
    let list = fire(&rig, get_with("/remote-desktop", &session)).await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_hardened(&list);
    for expected in [
        "Remote desktop sessions",
        "<td>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</td>",
        "<td>auth0|a+b/c=d</td>",
        "<td>host/1</td>",
        "<td>Requested</td>",
        "<td>Closed</td>",
        "<td>2026-03-01T09:00:00Z</td>",
        "<td>2026-03-01T10:05:00Z</td>",
        "<td>2026-03-01T09:04:00Z</td>",
        "<td>-</td>",
        "No connection link yet.",
        "1 row could not be read.",
        "name=\"cursor\" value=\"1772000000.0123456789abcdef0123456789abcdef\"",
        "Next sessions",
    ] {
        assert!(list.body.contains(expected), "{expected}: {}", list.body);
    }
    let french_request = Req {
        language: Some("fr".to_owned()),
        ..get_with("/remote-desktop", &session)
    };
    let french = fire(&rig, french_request).await?;
    for expected in [
        "Sessions de bureau distant",
        "Demandée",
        "Fermée",
        "Sessions suivantes",
        "1 ligne n'a pas pu être lue.",
    ] {
        assert!(french.body.contains(expected), "{expected}");
    }
    let walked = fire(&rig, get_with(THIRD_PAGE, &session)).await?;
    assert_eq!(walked.status, StatusCode::OK);
    assert_eq!(
        desktop_requests(&rig)?,
        [
            "/remote-desktop/sessions?limit=100".to_owned(),
            "/remote-desktop/sessions?limit=100".to_owned(),
            format!("/remote-desktop/sessions?limit=100&cursor={DESKTOP_NEXT_CURSOR}"),
        ]
    );
    let anonymous = fire(&rig, get("/remote-desktop")).await?;
    assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    set_mode(&rig, Mode::Chunked)?;
    let empty = fire(&rig, get_with("/remote-desktop", &session)).await?;
    assert!(empty.body.contains("No session found.") && !empty.body.contains("could not be read") && !empty.body.contains("Next sessions"));
    set_mode(&rig, Mode::BadId)?;
    let none_readable = fire(&rig, get_with("/remote-desktop", &session)).await?;
    assert!(none_readable.body.contains("No readable session on this page.") && none_readable.body.contains("1 row could not be read."));
    set_mode(&rig, Mode::BadSeverity)?;
    let many = fire(&rig, get_with("/remote-desktop", &session)).await?;
    assert!(many.body.contains("3 rows could not be read."));
    Ok(())
}


#[tokio::test]
async fn a_hostile_row_is_an_unreadable_row_and_the_others_still_render() -> TestResult {
    let rig = harness(Mode::Hostile).await?;
    let session = sign_in(&rig).await?;
    let list = fire(&rig, get_with("/remote-desktop", &session)).await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_no_hidden_characters(&list.body);
    let page = without_tokens(&list.body);
    for forbidden in [
        DESKTOP_HOSTILE_REQUESTER,
        "evil",
        "\u{3164}",
        "not a time",
        "-x",
        "bogus",
        "ABCDEF",
        "10000-01-01",
    ] {
        assert!(!page.contains(forbidden), "{forbidden}");
    }
    assert_eq!(list.body.matches("Unreadable row.").count(), DESKTOP_UNREADABLE_ROWS);
    assert!(list.body.contains("<td>bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb</td>") && list.body.contains("1 row could not be read."));
    Ok(())
}


#[tokio::test]
async fn a_bad_browser_cursor_is_refused_before_any_api_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let long_cursor = format!("/remote-desktop?cursor={}", "1".repeat(HUGE_CURSOR_CHARS));
    let just_over = format!(
        "/remote-desktop?cursor={}.{}",
        "1".repeat(MAX_DESKTOP_CURSOR_BYTES - DESKTOP_ID_CHARS),
        "a".repeat(DESKTOP_ID_CHARS)
    );
    for query in [
        "/remote-desktop?cursor=",
        "/remote-desktop?cursor=zz",
        "/remote-desktop?cursor=1772000000",
        "/remote-desktop?cursor=1772000000.",
        "/remote-desktop?cursor=1772000000.s-1",
        "/remote-desktop?cursor=-1.0123456789abcdef0123456789abcdef",
        "/remote-desktop?cursor=%2B1.0123456789abcdef0123456789abcdef",
        "/remote-desktop?cursor=01.0123456789abcdef0123456789abcdef",
        "/remote-desktop?cursor=9223372036854775808.0123456789abcdef0123456789abcdef",
        "/remote-desktop?cursor=1.0123456789ABCDEF0123456789abcdef",
        "/remote-desktop?cursor=1.0123456789abcdef0123456789abcde",
        "/remote-desktop?cursor=1.0123456789abcdef0123456789abcdef0",
        "/remote-desktop?cursor=1.0123456789abcdef0123456789abcde%00",
        "/remote-desktop?cursor=1.0123456789abcdef0123456789abcde%27",
        long_cursor.as_str(),
        just_over.as_str(),
    ] {
        let reply = fire(&rig, get_with(query, &session)).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", query.len());
        assert!(!reply.body.contains(LEAK));
    }
    assert!(desktop_requests(&rig)?.is_empty());
    let largest = format!("/remote-desktop?cursor=9223372036854775807.{}", "a".repeat(DESKTOP_ID_CHARS));
    assert_eq!(fire(&rig, get_with(&largest, &session)).await?.status, StatusCode::OK);
    assert_eq!(desktop_requests(&rig)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn desktop_api_failures_render_our_own_text_and_a_bad_next_cursor_is_a_502() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for (mode, status) in [
        (Mode::Status(StatusCode::FORBIDDEN), StatusCode::FORBIDDEN),
        (Mode::Status(StatusCode::INTERNAL_SERVER_ERROR), StatusCode::BAD_GATEWAY),
        (Mode::StoredValue, StatusCode::BAD_GATEWAY),
        (Mode::Oversize, StatusCode::BAD_GATEWAY),
        (Mode::TooMany, StatusCode::BAD_GATEWAY),
        (Mode::BadCursor, StatusCode::BAD_GATEWAY),
    ] {
        set_mode(&rig, mode)?;
        let reply = fire(&rig, get_with("/remote-desktop", &session)).await?;
        assert_eq!(reply.status, status);
        assert!(!reply.body.contains(LEAK) && !reply.body.contains("stored_value") && !reply.body.contains("bad cursor"));
        assert_hardened(&reply);
    }
    set_mode(&rig, Mode::Status(StatusCode::UNAUTHORIZED))?;
    let ended = fire(&rig, get_with("/remote-desktop", &session)).await?;
    assert_eq!(location_of(&ended).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn the_desktop_list_carries_the_browser_peer_and_never_calls_credentials_or_pending() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let reply = login_from(&rig, SECOND, Vec::new(), "alice", "secret").await?;
    let session = session_value(&reply)?;
    let list = fire(
        &rig,
        Req {
            source: SECOND,
            ..get_with("/remote-desktop", &session)
        },
    )
    .await?;
    assert_eq!(list.status, StatusCode::OK);
    let seen = forwarded_seen(&rig);
    assert_eq!(seen.last().cloned().flatten().as_deref(), Some("for=127.0.0.2"));
    assert_eq!(desktop_requests(&rig)?, ["/remote-desktop/sessions?limit=100".to_owned()]);
    assert!(!list.body.contains("credentials") && !list.body.contains("pending"));
    Ok(())
}
