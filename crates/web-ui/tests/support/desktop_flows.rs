use super::{
    assert_hardened, assert_no_hidden_characters, csrf_of, encoded, forwarded_seen, login_from, requests_of, session_value, set_mode, write_form,
    writes_of, HUGE_CURSOR_CHARS, SECOND, SESSION_COOKIE,
};
use crate::harness::{fire, get, get_with, harness, location_of, post_form, sign_in, without_tokens, Harness, Req};
use crate::stub::{Mode, DESKTOP_CREATED_ID, DESKTOP_HOSTILE_REQUESTER, DESKTOP_NEXT_CURSOR, LEAK};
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


const REQUEST_PATH: &str = "/remote-desktop/requests";


const OPEN_PATH: &str = "/remote-desktop/open";


const CREATE_WRITE: &str = "/access-requests/desktop ";


const OPEN_WRITE: &str = "/remote-desktop/sessions ";


const OPEN_FORBIDDEN_TEXTS: [(&str, &str); 15] = [
    ("tenant", "The open was refused: the tenant does not match."),
    ("requester", "The open was refused: the request belongs to another user."),
    ("request_id", "The open was refused: the request id is not valid."),
    ("asset", "The open was refused: the asset does not match the request."),
    ("role", "The open was refused: your role does not allow a remote desktop on this asset."),
    ("ticket", "The open was refused: the ticket is not valid."),
    ("mfa_missing", "Multi-factor proof required."),
    (
        "mfa_other_request",
        "The open was refused: the multi-factor proof belongs to another request.",
    ),
    (
        "mfa_other_tenant",
        "The open was refused: the multi-factor proof belongs to another tenant.",
    ),
    (
        "mfa_other_subject",
        "The open was refused: the multi-factor proof belongs to another user.",
    ),
    ("mfa_not_fresh", "The open was refused: the multi-factor proof is too old."),
    ("mfa_expired", "The open was refused: the multi-factor proof has expired."),
    ("too_many_approvals", "The open was refused: too many approvals."),
    ("approval_required", "The open needs an approval first."),
    ("identity_refused", "The open was refused: your identity is not accepted."),
];


const OPEN_UNAVAILABLE_TEXTS: [(&str, &str); 5] = [
    ("no_key", "The service cannot sign the order now. Try again later."),
    ("sequence_gap", "Too many orders are waiting for this device. Try again later."),
    ("order_unavailable", "The order could not be sent. Try again later."),
    ("unavailable", "The service is not available. Try again later."),
    ("busy", "The service is busy. Try again later."),
];


const OPEN_UNIQUE_TEXTS: usize = 20;


const WRITE_CALLS: usize = 2;


fn set_open_reply(rig: &Harness, reply: Option<(StatusCode, String)>) -> TestResult {
    *rig.stub.state.desktop_open_reply.lock().map_err(|_| "poisoned")? = reply;
    Ok(())
}


fn set_create_reply(rig: &Harness, reply: Option<String>) -> TestResult {
    *rig.stub.state.desktop_create_reply.lock().map_err(|_| "poisoned")? = reply;
    Ok(())
}


async fn post_with(rig: &Harness, session: &str, token: &str, path: &str, fields: &[(&str, &str)]) -> Result<crate::harness::Reply, TestError> {
    let mut all = vec![("csrf", token)];
    all.extend_from_slice(fields);
    fire(rig, post_form(path, vec![format!("{SESSION_COOKIE}={session}")], &encoded(&all))).await
}


fn error_body(code: &str) -> String {
    format!("{{\"error\":{{\"code\":\"{code}\",\"message\":\"{LEAK}\"}}}}")
}


#[tokio::test]
async fn the_list_page_offers_the_request_form_and_a_created_request_offers_the_open_form() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let list = fire(&rig, get_with("/remote-desktop", &session)).await?;
    for expected in [
        "action=\"/remote-desktop/requests\"",
        "name=\"asset\"",
        "name=\"ticket\"",
        "Request access",
    ] {
        assert!(list.body.contains(expected), "{expected}");
    }
    let created = write_form(
        &rig,
        &session,
        REQUEST_PATH,
        &[
            ("asset", "host/1"),
            ("ticket", "T-1"),
            ("tenant", "other"),
            ("peer", "p"),
            ("agent_id", "a"),
        ],
    )
    .await?;
    assert_eq!(created.status, StatusCode::OK);
    assert_hardened(&created);
    for expected in [
        DESKTOP_CREATED_ID,
        "Request created:",
        "2026-03-01T09:30:00Z",
        "action=\"/remote-desktop/open\"",
        "name=\"request_id\"",
        "Open the session",
    ] {
        assert!(created.body.contains(expected), "{expected}");
    }
    assert_eq!(
        writes_of(&rig)?,
        vec![format!("{CREATE_WRITE}{{\"asset\":\"host/1\",\"ticket\":\"T-1\"}}")]
    );
    let french = fire(
        &rig,
        Req {
            language: Some("fr".to_owned()),
            ..post_form(
                REQUEST_PATH,
                vec![format!("{SESSION_COOKIE}={session}")],
                &encoded(&[("csrf", &csrf_of(&rig, &session).await?), ("asset", "host/1"), ("ticket", "T-1")]),
            )
        },
    )
    .await?;
    assert!(french.body.contains("Demande créée") && french.body.contains("Ouvrir la session"));
    Ok(())
}


#[tokio::test]
async fn a_malformed_create_form_is_a_400_with_no_api_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let long = "a".repeat(web_ui::api::MAX_SHELL_REFERENCE_BYTES + 1);
    let token = csrf_of(&rig, &session).await?;
    let before = requests_of(&rig);
    for (asset, ticket) in [
        ("<b>x</b>", "T-1"),
        ("-x", "T-1"),
        ("", "T-1"),
        ("host", ""),
        ("host", "-1"),
        ("host", "a b"),
        (long.as_str(), "T-1"),
        ("host", long.as_str()),
    ] {
        let reply = post_with(&rig, &session, &token, REQUEST_PATH, &[("asset", asset), ("ticket", ticket)]).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{asset} {ticket}");
        assert!(!reply.body.contains("<b>x</b>"));
    }
    let missing = post_with(&rig, &session, &token, REQUEST_PATH, &[]).await?;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
    assert!(writes_of(&rig)?.is_empty());
    assert_eq!(requests_of(&rig) - before, 0);
    Ok(())
}


#[tokio::test]
async fn a_bad_create_answer_is_a_502_and_the_api_refusals_are_our_own_pages() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let token = csrf_of(&rig, &session).await?;
    for body in [
        "{\"request_id\":\"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC\",\"created_at\":\"2026-03-01T09:00:00Z\",\"expires_at\":\"2026-03-01T09:30:00Z\"}",
        "{\"request_id\":\"cccc\",\"created_at\":\"2026-03-01T09:00:00Z\",\"expires_at\":\"2026-03-01T09:30:00Z\"}",
        "{\"request_id\":\"cccccccccccccccccccccccccccccccc\",\"created_at\":\"nope\",\"expires_at\":\"2026-03-01T09:30:00Z\"}",
        "{\"request_id\":\"cccccccccccccccccccccccccccccccc\",\"created_at\":\"2026-03-01T09:00:00Z\",\"expires_at\":\"10000-01-01T00:00:00Z\"}",
        "{\"request_id\":\"cccccccccccccccccccccccccccccccc\"}",
        "not json",
    ] {
        set_create_reply(&rig, Some(body.to_owned()))?;
        let reply = post_with(&rig, &session, &token, REQUEST_PATH, &[("asset", "host"), ("ticket", "T")]).await?;
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(!reply.body.contains("CCCC") && !reply.body.contains("nope"));
    }
    set_create_reply(&rig, None)?;
    for (status, expected) in [
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS),
        (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_GATEWAY),
    ] {
        set_mode(&rig, Mode::Status(status))?;
        let reply = post_with(&rig, &session, &token, REQUEST_PATH, &[("asset", "host"), ("ticket", "T")]).await?;
        assert_eq!(reply.status, expected);
        assert!(!reply.body.contains(LEAK));
    }
    set_mode(&rig, Mode::Status(StatusCode::UNAUTHORIZED))?;
    let ended = post_with(&rig, &session, &token, REQUEST_PATH, &[("asset", "host"), ("ticket", "T")]).await?;
    assert_eq!(location_of(&ended).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn a_form_without_a_valid_csrf_token_or_session_makes_no_api_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let other = session_value(&login_from(&rig, SECOND, Vec::new(), "multi", "secret").await?)?;
    let foreign = csrf_of(&rig, &other).await?;
    let id = DESKTOP_CREATED_ID;
    let before = requests_of(&rig);
    for (path, fields) in [
        (REQUEST_PATH, vec![("asset", "host"), ("ticket", "T")]),
        (OPEN_PATH, vec![("request_id", id)]),
    ] {
        for token in [None, Some(""), Some("wrong"), Some(foreign.as_str())] {
            let mut all = token.map(|value| ("csrf", value)).into_iter().collect::<Vec<_>>();
            all.extend(fields.iter().copied());
            let reply = fire(&rig, post_form(path, vec![format!("{SESSION_COOKIE}={session}")], &encoded(&all))).await?;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path} {token:?}");
        }
        let anonymous = fire(&rig, post_form(path, Vec::new(), &encoded(&fields))).await?;
        assert_eq!(location_of(&anonymous).as_deref(), Some("/login"));
    }
    assert!(writes_of(&rig)?.is_empty());
    assert_eq!(requests_of(&rig) - before, 0);
    Ok(())
}


#[tokio::test]
async fn an_open_posts_only_the_request_id_and_redirects_to_the_list() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let id = DESKTOP_CREATED_ID;
    let reply = write_form(
        &rig,
        &session,
        OPEN_PATH,
        &[("request_id", id), ("tenant", "other"), ("asset", "x"), ("peer", "p"), ("agent_id", "a")],
    )
    .await?;
    assert_eq!(reply.status, StatusCode::SEE_OTHER);
    assert_eq!(location_of(&reply).as_deref(), Some("/remote-desktop?done=sent"));
    assert_eq!(writes_of(&rig)?, vec![format!("{OPEN_WRITE}{{\"request_id\":\"{id}\"}}")]);
    let paths = desktop_requests(&rig)?;
    assert!(
        paths.iter().all(|path| !path.contains("credentials") && !path.contains("pending")),
        "{paths:?}"
    );
    Ok(())
}


#[tokio::test]
async fn a_malformed_request_id_is_a_400_with_no_api_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let token = csrf_of(&rig, &session).await?;
    let before = requests_of(&rig);
    for id in [
        "",
        "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
        "ccccccccccccccccccccccccccccccc",
        "ccccccccccccccccccccccccccccccccc",
        "cccccccccccccccccccccccccccccccg",
        "cccccccccccccccccccccccccccccc\"}",
    ] {
        let reply = post_with(&rig, &session, &token, OPEN_PATH, &[("request_id", id)]).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{id}");
    }
    let missing = post_with(&rig, &session, &token, OPEN_PATH, &[("tenant", "x")]).await?;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
    assert!(writes_of(&rig)?.is_empty());
    assert_eq!(requests_of(&rig) - before, 0);
    Ok(())
}


#[tokio::test]
async fn an_open_answer_is_checked_against_the_request() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let id = DESKTOP_CREATED_ID;
    for body in [
        "{\"session_id\":\"dddddddddddddddddddddddddddddddd\",\"state\":\"requested\"}".to_owned(),
        format!("{{\"session_id\":\"{id}\",\"state\":\"issued\"}}"),
        format!("{{\"session_id\":\"{id}\"}}"),
        "not json".to_owned(),
    ] {
        set_open_reply(&rig, Some((StatusCode::CREATED, body.clone())))?;
        let reply = write_form(&rig, &session, OPEN_PATH, &[("request_id", id)]).await?;
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{body}");
    }
    Ok(())
}


#[tokio::test]
async fn every_open_refusal_code_has_its_own_fixed_text() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let id = DESKTOP_CREATED_ID;
    let mut seen = Vec::new();
    for (status, table) in [
        (StatusCode::FORBIDDEN, OPEN_FORBIDDEN_TEXTS.as_slice()),
        (StatusCode::SERVICE_UNAVAILABLE, OPEN_UNAVAILABLE_TEXTS.as_slice()),
    ] {
        for (code, expected) in table {
            set_open_reply(&rig, Some((status, error_body(code))))?;
            let reply = write_form(&rig, &session, OPEN_PATH, &[("request_id", id)]).await?;
            assert_eq!(reply.status, status, "{code}");
            assert!(reply.body.contains(expected), "{code}: {}", reply.body);
            assert!(!reply.body.contains(LEAK), "{code}");
            assert_hardened(&reply);
            seen.push(*expected);
        }
    }
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(seen.len(), OPEN_UNIQUE_TEXTS);
    for code in ["forbidden", "mfa_enrolment_required"] {
        set_open_reply(&rig, Some((StatusCode::FORBIDDEN, error_body(code))))?;
        let reply = write_form(&rig, &session, OPEN_PATH, &[("request_id", id)]).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert!(
            reply
                .body
                .contains("Your account has no access to this page. Ask the Ostyr administrator for this right."),
            "{code}"
        );
    }
    let french = {
        set_open_reply(&rig, Some((StatusCode::FORBIDDEN, error_body("mfa_missing"))))?;
        let token = csrf_of(&rig, &session).await?;
        let request = post_form(
            OPEN_PATH,
            vec![format!("{SESSION_COOKIE}={session}")],
            &encoded(&[("csrf", &token), ("request_id", id)]),
        );
        fire(
            &rig,
            Req {
                language: Some("fr".to_owned()),
                ..request
            },
        )
        .await?
    };
    assert!(french.body.contains("Preuve multifacteur requise."));
    Ok(())
}


#[tokio::test]
async fn an_unknown_or_unreadable_open_refusal_is_the_plain_502_page() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let id = DESKTOP_CREATED_ID;
    for (status, body) in [
        (StatusCode::FORBIDDEN, error_body("surprise")),
        (StatusCode::FORBIDDEN, "not json".to_owned()),
        (StatusCode::SERVICE_UNAVAILABLE, error_body("surprise")),
        (StatusCode::SERVICE_UNAVAILABLE, error_body("mfa_missing")),
        (StatusCode::FORBIDDEN, error_body("no_key")),
        (StatusCode::CONFLICT, error_body("already_approved")),
        (StatusCode::INTERNAL_SERVER_ERROR, error_body("internal")),
    ] {
        set_open_reply(&rig, Some((status, body.clone())))?;
        let reply = write_form(&rig, &session, OPEN_PATH, &[("request_id", id)]).await?;
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{status} {body}");
        assert!(!reply.body.contains(LEAK) && !reply.body.contains("surprise"));
    }
    for (status, expected) in [
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS),
        (StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST),
    ] {
        set_open_reply(&rig, Some((status, error_body("x"))))?;
        let reply = write_form(&rig, &session, OPEN_PATH, &[("request_id", id)]).await?;
        assert_eq!(reply.status, expected);
        assert!(!reply.body.contains(LEAK));
    }
    set_open_reply(&rig, Some((StatusCode::UNAUTHORIZED, error_body("x"))))?;
    let ended = write_form(&rig, &session, OPEN_PATH, &[("request_id", id)]).await?;
    assert_eq!(location_of(&ended).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn the_create_and_open_calls_carry_the_browser_peer() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = session_value(&login_from(&rig, SECOND, Vec::new(), "alice", "secret").await?)?;
    let token = csrf_of(&rig, &session).await?;
    let cookies = vec![format!("{SESSION_COOKIE}={session}")];
    let before = forwarded_seen(&rig).len();
    for (path, fields) in [
        (REQUEST_PATH, vec![("csrf", token.as_str()), ("asset", "host"), ("ticket", "T")]),
        (OPEN_PATH, vec![("csrf", token.as_str()), ("request_id", DESKTOP_CREATED_ID)]),
    ] {
        let request = Req {
            source: SECOND,
            ..post_form(path, cookies.clone(), &encoded(&fields))
        };
        fire(&rig, request).await?;
    }
    let seen = forwarded_seen(&rig);
    let added = seen.get(before..).ok_or("no calls")?;
    assert_eq!(added.len(), WRITE_CALLS);
    assert!(added.iter().all(|value| value.as_deref() == Some("for=127.0.0.2")), "{added:?}");
    Ok(())
}
