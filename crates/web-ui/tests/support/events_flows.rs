use super::{assert_hardened, assert_no_hidden_characters, set_mode};
use crate::harness::{fire, get, get_with, harness, location_of, sign_in, without_tokens, Harness, Req};
use crate::stub::{Mode, EVENTS_HOSTILE_HOST, EVENTS_HOSTILE_OMITTED, EVENTS_NEXT_CURSOR, LEAK};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use web_ui::api::{MAX_EVENTS_CURSOR_BYTES, MAX_EVENTS_HOST_BYTES};


const ACCEPTED_QUERIES: usize = 5;


fn events_requests(rig: &Harness) -> Result<Vec<String>, TestError> {
    Ok(rig.stub.state.events_paths.lock().map_err(|_| "poisoned")?.clone())
}


#[tokio::test]
async fn the_events_page_shows_rows_the_filter_and_the_next_page_in_both_languages() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let alerts = fire(&rig, get_with("/alerts", &session)).await?;
    assert_eq!(alerts.body.matches("action=\"/events\"").count(), 1);
    let list = fire(&rig, get_with("/events", &session)).await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_hardened(&list);
    for expected in [
        "Event search",
        "<td>2026-02-25T06:13:20.123Z</td>",
        "<td>2026-02-25T06:13:20.122Z</td>",
        "<td>srv-1</td>",
        "<td>srv-2</td>",
        "<td>authentication, network</td>",
        "<td>logon</td>",
        "<td>alice</td>",
        "<td>10.0.0.2</td>",
        "<td>443</td>",
        "<td>sshd</td>",
        "From 2026-02-25T05:13:20.000Z to 2026-02-25T06:13:20.123Z (UTC).",
        "<option value=\"1h\" selected>Last hour</option>",
        "<option value=\"15m\">Last 15 minutes</option>",
        "name=\"host\" maxlength=\"128\"",
        "a longer host cannot be filtered",
        "name=\"cursor\" value=\"1771996400000.1772000000123.1\"",
        "<input type=\"hidden\" name=\"window\" value=\"1h\">",
        "Older events",
    ] {
        assert!(list.body.contains(expected), "{expected}: {}", list.body);
    }
    assert!(!list.body.contains("type=\"hidden\" name=\"host\""));
    assert!(!list.body.contains("Too many events at the same instant"));
    let french_request = Req {
        language: Some("fr".to_owned()),
        ..get_with("/events", &session)
    };
    let french = fire(&rig, french_request).await?;
    for expected in [
        "Recherche d'événements",
        "Événements plus anciens",
        "Dernière heure",
        "IP destination",
        "Rechercher",
    ] {
        assert!(french.body.contains(expected), "{expected}");
    }
    assert!(!french.body.contains("???"));
    assert!(!list.body.contains("???"));
    let walked = fire(
        &rig,
        get_with(
            &format!("/events?window=24h&host=srv-1&cursor={EVENTS_NEXT_CURSOR}&limit=500&tenant=b&expiring=30"),
            &session,
        ),
    )
    .await?;
    assert_eq!(walked.status, StatusCode::OK);
    for expected in [
        "<option value=\"24h\" selected>",
        "value=\"srv-1\"",
        "<input type=\"hidden\" name=\"host\" value=\"srv-1\">",
        "<input type=\"hidden\" name=\"window\" value=\"24h\">",
    ] {
        assert!(walked.body.contains(expected), "{expected}: {}", walked.body);
    }
    let blank_host = fire(&rig, get_with("/events?host=&window=15m", &session)).await?;
    assert_eq!(blank_host.status, StatusCode::OK);
    let anonymous = fire(&rig, get("/events")).await?;
    assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    assert_eq!(
        events_requests(&rig)?,
        [
            "/events/search?window=1h".to_owned(),
            "/events/search?window=1h".to_owned(),
            format!("/events/search?cursor={EVENTS_NEXT_CURSOR}&host=srv-1"),
            "/events/search?window=15m".to_owned(),
        ]
    );
    set_mode(&rig, Mode::Chunked)?;
    let empty = fire(&rig, get_with("/events", &session)).await?;
    assert!(empty.body.contains("No event in this window.") && !empty.body.contains("Older events") && !empty.body.contains("<table"));
    Ok(())
}


#[tokio::test]
async fn a_tie_overflow_is_a_visible_notice() -> TestResult {
    let rig = harness(Mode::BadId).await?;
    let session = sign_in(&rig).await?;
    let list = fire(&rig, get_with("/events", &session)).await?;
    assert!(list.body.contains("Too many events at the same instant: this list is not complete."));
    assert!(list.body.contains("Older events"));
    let french = Req {
        language: Some("fr".to_owned()),
        ..get_with("/events", &session)
    };
    assert!(fire(&rig, french)
        .await?
        .body
        .contains("Trop d'événements au même instant : cette liste n'est pas complète."));
    Ok(())
}


#[tokio::test]
async fn hostile_rows_render_escaped_cut_and_marked() -> TestResult {
    let rig = harness(Mode::Hostile).await?;
    let session = sign_in(&rig).await?;
    let list = fire(&rig, get_with("/events", &session)).await?;
    assert_eq!(list.status, StatusCode::OK);
    assert_no_hidden_characters(&list.body);
    let page = without_tokens(&list.body);
    for forbidden in [EVENTS_HOSTILE_HOST, "<script>", "\u{3164}", "\u{202e}", "\u{1b}"] {
        assert!(!page.contains(forbidden), "{forbidden}");
    }
    assert!(list.body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(list.body.contains("evil\u{fffd}[31m") && list.body.contains("run\u{fffd}txt") && list.body.contains("adm\u{fffd}in"));
    assert!(list.body.contains(&format!(
        "{} <span class=\"notice\">[{EVENTS_HOSTILE_OMITTED} bytes omitted]</span>",
        "h".repeat(MAX_EVENTS_HOST_BYTES)
    )));
    assert!(list
        .body
        .contains("a, b, c, d, e, f, g, h <span class=\"notice\">[2 cut]</span> <span class=\"notice\">[1 more]</span>"));
    assert!(list.body.contains("<td>unknown</td>"));
    assert!(list.body.contains("<td>unknown</td><td>srv-1</td><td>event</td><td>-</td>"));
    assert!(list.body.contains("<td>-</td>"));
    let french = Req {
        language: Some("fr".to_owned()),
        ..get_with("/events", &session)
    };
    let in_french = fire(&rig, french).await?;
    assert!(in_french.body.contains("[9872 octets omis]") && in_french.body.contains("[1 de plus]") && in_french.body.contains("[2 tronquées]"));
    Ok(())
}


#[tokio::test]
async fn a_bad_window_host_or_cursor_is_refused_before_any_api_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let long_host = format!("/events?host={}", "a".repeat(MAX_EVENTS_HOST_BYTES + 1));
    let long_cursor = format!("/events?cursor={}", "1".repeat(MAX_EVENTS_CURSOR_BYTES + 1));
    for query in [
        "/events?window=2h",
        "/events?window=",
        "/events?window=1H",
        "/events?host=-x",
        "/events?host=a%20b",
        "/events?host=a%2Fb",
        "/events?host=h%C3%A9",
        "/events?host=%EF%BC%A1",
        "/events?cursor=",
        "/events?cursor=0.0",
        "/events?cursor=01.2.3",
        "/events?cursor=-1.2.3",
        "/events?cursor=%2B1.2.3",
        "/events?cursor=1.2.%203",
        "/events?cursor=%D9%A1.2.3",
        "/events?cursor=5.4.0",
        "/events?cursor=0.86400001.0",
        "/events?cursor=0.1.1001",
        "/events?cursor=0.1.12345",
        "/events?cursor=1.2.3.4",
        "/events?cursor=12345678901234.12345678901234.0",
        "/events?window=1h&cursor=bad",
        long_host.as_str(),
        long_cursor.as_str(),
    ] {
        let reply = fire(&rig, get_with(query, &session)).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{query}");
    }
    assert!(events_requests(&rig)?.is_empty());
    let longest_host = format!("/events?host={}", "a".repeat(MAX_EVENTS_HOST_BYTES));
    for query in [
        longest_host.as_str(),
        "/events?cursor=0.0.0",
        "/events?cursor=0.86400000.1000",
        "/events?cursor=1771996400000.1772000000123.0&host=a.b_c-d",
        "/events?window=6h",
    ] {
        assert_eq!(fire(&rig, get_with(query, &session)).await?.status, StatusCode::OK, "{query}");
    }
    assert_eq!(events_requests(&rig)?.len(), ACCEPTED_QUERIES);
    Ok(())
}


#[tokio::test]
async fn event_api_failures_render_our_own_text() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for (mode, status) in [
        (Mode::Status(StatusCode::FORBIDDEN), StatusCode::FORBIDDEN),
        (Mode::Status(StatusCode::INTERNAL_SERVER_ERROR), StatusCode::BAD_GATEWAY),
        (Mode::Status(StatusCode::SERVICE_UNAVAILABLE), StatusCode::BAD_GATEWAY),
        (Mode::Status(StatusCode::UNPROCESSABLE_ENTITY), StatusCode::BAD_GATEWAY),
        (Mode::Oversize, StatusCode::BAD_GATEWAY),
        (Mode::TooMany, StatusCode::BAD_GATEWAY),
        (Mode::PostureWorst, StatusCode::BAD_GATEWAY),
        (Mode::BadCursor, StatusCode::BAD_GATEWAY),
        (Mode::UnreadableAlert, StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        set_mode(&rig, mode)?;
        let reply = fire(&rig, get_with("/events", &session)).await?;
        assert_eq!(reply.status, status);
        assert!(!reply.body.contains(LEAK) && !reply.body.contains("rows"));
        assert_hardened(&reply);
    }
    let limit = fire(&rig, get_with("/events", &session)).await?;
    assert!(limit.body.contains("Choose a shorter period or a single machine."));
    let french = Req {
        language: Some("fr".to_owned()),
        ..get_with("/events", &session)
    };
    assert!(fire(&rig, french)
        .await?
        .body
        .contains("Choisissez une période plus courte ou une seule machine."));
    set_mode(&rig, Mode::Status(StatusCode::UNAUTHORIZED))?;
    let ended = fire(&rig, get_with("/events", &session)).await?;
    assert_eq!(location_of(&ended).as_deref(), Some("/login"));
    Ok(())
}
