use super::{csrf_of, encoded, requests_of, set_conflict, set_mode, writes_of, SESSION_COOKIE};
use crate::harness::{csrf_in, fire, get, get_with, harness, location_of, login_csrf, post_form, sign_in, without_tokens, Harness, Reply, WALL_NOW};
use crate::stub::{Mode, LEAK};
use crate::types::TestResult;
use axum::http::StatusCode;
use serde_json::{json, Value};
use web_ui::api::{checked_status_incident, MAX_STATUS_NOTE_CHARS, MAX_STATUS_SERVICE_CHARS, MAX_STATUS_TITLE_CHARS};
use web_ui::routes::{status_limits, STATUS_FORM_BYTES};


const PATH: &str = "/status-incidents";


const WRITE_PREFIX: &str = "/status/incidents ";


const ESCAPE: &str = "a\u{1b}b";


const OVERRIDE: &str = "a\u{202e}b";


const TEN_MEGABYTES: usize = 10_485_760;


const COMBINING_RUN: usize = 7;


const TWO_CALLS: usize = 2;


const FOUR_CALLS: usize = 4;


const PAD_BYTES: usize = 2_048;


fn valid() -> Vec<(&'static str, String)> {
    vec![
        ("service", "web".to_owned()),
        ("title", "Login is slow".to_owned()),
        ("published", "on".to_owned()),
        ("internal_note", "line one".to_owned()),
    ]
}


async fn submit(rig: &Harness, session: &str, fields: &[(&str, String)]) -> Result<Reply, crate::types::TestError> {
    let borrowed: Vec<(&str, &str)> = fields.iter().map(|(name, value)| (*name, value.as_str())).collect();
    let page = fire(rig, get_with(PATH, session)).await?;
    let token = csrf_in(&page.body).ok_or("no token in the page")?;
    let mut all = vec![("csrf", token.as_str())];
    all.extend_from_slice(&borrowed);
    fire(rig, post_form(PATH, vec![format!("{SESSION_COOKIE}={session}")], &encoded(&all))).await
}


fn bodies_of(rig: &Harness) -> Result<Vec<Value>, crate::types::TestError> {
    writes_of(rig)?
        .iter()
        .map(|line| {
            let text = line.strip_prefix(WRITE_PREFIX).ok_or("not a status write")?;
            Ok(serde_json::from_str(text)?)
        })
        .collect()
}


fn with_field(name: &str, value: String) -> Vec<(&'static str, String)> {
    valid()
        .into_iter()
        .map(|(key, held)| if key == name { (key, value.clone()) } else { (key, held) })
        .collect()
}


#[tokio::test]
async fn the_form_is_shown_without_an_api_call_and_warns_about_the_public_text() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let before = requests_of(&rig);
    let page = fire(&rig, get_with(PATH, &session)).await?;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(requests_of(&rig), before);
    assert!(page.body.contains("action=\"/status-incidents\"") && page.body.contains("name=\"csrf\""));
    assert!(page.body.contains("shown on the public status page") && page.body.contains("never shown there"));
    assert!(!page.body.contains("name=\"tenant\"") && !page.body.contains("name=\"started_at\""));
    let french = fire(
        &rig,
        crate::harness::Req {
            language: Some("fr".to_owned()),
            ..get_with(PATH, &session)
        },
    )
    .await?;
    assert!(french.body.contains("jamais affichée") && !french.body.contains("???"));
    let other = fire(&rig, get_with("/alerts", &session)).await?;
    assert!(other.body.contains("action=\"/status-incidents\" class=\"go\""));
    Ok(())
}


#[tokio::test]
async fn no_session_redirects_to_login_for_both_methods() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let token = login_csrf(&rig).await?;
    let page = fire(&rig, get(PATH)).await?;
    assert_eq!(location_of(&page).as_deref(), Some("/login"));
    let posted = fire(&rig, post_form(PATH, vec![], &format!("csrf={token}&service=web&title=x"))).await?;
    assert_eq!(location_of(&posted).as_deref(), Some("/login"));
    assert!(writes_of(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_happy_path_sends_exactly_the_five_keys_and_shows_the_digits() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let mut fields = valid();
    fields.push(("tenant", "b".to_owned()));
    fields.push(("actor", "mallory".to_owned()));
    fields.push(("started_at", "5".to_owned()));
    let reply = submit(&rig, &session, &fields).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.contains("Incident 1 opened, version 0"));
    assert!(!reply.body.contains("<form method=\"post\" action=\"/status-incidents\""));
    let expected = json!({"service": "web", "title": "Login is slow", "published": true, "started_at": WALL_NOW, "internal_note": "line one"});
    assert_eq!(bodies_of(&rig)?, vec![expected]);
    let sent = writes_of(&rig)?.join("");
    assert!(!sent.contains("tenant") && !sent.contains("mallory"));
    Ok(())
}


#[tokio::test]
async fn published_is_true_only_for_on() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let absent: Vec<(&str, String)> = valid().into_iter().filter(|(name, _)| *name != "published").collect();
    assert_eq!(submit(&rig, &session, &absent).await?.status, StatusCode::OK);
    for value in ["yes", "true", "ON", "1", "", "on "] {
        assert_eq!(
            submit(&rig, &session, &with_field("published", value.to_owned())).await?.status,
            StatusCode::OK
        );
    }
    assert_eq!(submit(&rig, &session, &valid()).await?.status, StatusCode::OK);
    let published: Vec<bool> = bodies_of(&rig)?.iter().map(|body| body["published"] == json!(true)).collect();
    assert_eq!(published, vec![false, false, false, false, false, false, false, true]);
    Ok(())
}


#[tokio::test]
async fn the_note_is_sent_with_lf_line_breaks_and_a_lone_cr_is_refused() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let reply = submit(&rig, &session, &with_field("internal_note", "a\r\nb\r\nc".to_owned())).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(bodies_of(&rig)?.first().map(|body| body["internal_note"].clone()), Some(json!("a\nb\nc")));
    let lone = submit(&rig, &session, &with_field("internal_note", "a\rb".to_owned())).await?;
    assert_eq!(lone.status, StatusCode::BAD_REQUEST);
    let crlf_limit = "\r\n".repeat(MAX_STATUS_NOTE_CHARS);
    assert_eq!(
        submit(&rig, &session, &with_field("internal_note", crlf_limit)).await?.status,
        StatusCode::OK
    );
    let over = "\r\n".repeat(MAX_STATUS_NOTE_CHARS + 1);
    assert_eq!(
        submit(&rig, &session, &with_field("internal_note", over)).await?.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(bodies_of(&rig)?.len(), TWO_CALLS);
    Ok(())
}


#[tokio::test]
async fn every_text_bound_and_unsafe_character_is_a_400_with_no_api_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let refused = [
        ("service", "s".repeat(MAX_STATUS_SERVICE_CHARS + 1)),
        ("service", String::new()),
        ("service", ESCAPE.to_owned()),
        ("service", OVERRIDE.to_owned()),
        ("title", "t".repeat(MAX_STATUS_TITLE_CHARS + 1)),
        ("title", String::new()),
        ("title", ESCAPE.to_owned()),
        ("title", OVERRIDE.to_owned()),
        ("title", "a\nb".to_owned()),
        ("internal_note", "n".repeat(MAX_STATUS_NOTE_CHARS + 1)),
        ("internal_note", ESCAPE.to_owned()),
        ("internal_note", OVERRIDE.to_owned()),
    ];
    for (name, value) in refused {
        let reply = submit(&rig, &session, &with_field(name, value.clone())).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{name} {value:?}");
        assert!(reply.body.contains("class=\"notice\""));
    }
    assert!(writes_of(&rig)?.is_empty());
    let edges = [
        ("service", "s".repeat(MAX_STATUS_SERVICE_CHARS)),
        ("title", "t".repeat(MAX_STATUS_TITLE_CHARS)),
        ("internal_note", "n".repeat(MAX_STATUS_NOTE_CHARS)),
        ("internal_note", String::new()),
    ];
    for (name, value) in edges {
        assert_eq!(submit(&rig, &session, &with_field(name, value)).await?.status, StatusCode::OK, "{name}");
    }
    assert_eq!(writes_of(&rig)?.len(), FOUR_CALLS);
    Ok(())
}


#[tokio::test]
async fn a_hostile_title_is_refused_and_a_markup_title_is_escaped_in_no_page() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let hostile = "<script>alert(1)</script>\u{202e}";
    let reply = submit(&rig, &session, &with_field("title", hostile.to_owned())).await?;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(!without_tokens(&reply.body).contains("<script>alert"));
    let markup = submit(&rig, &session, &with_field("title", "<script>alert(1)</script>".to_owned())).await?;
    assert_eq!(markup.status, StatusCode::OK);
    assert!(!without_tokens(&markup.body).contains("<script>alert"));
    Ok(())
}


#[tokio::test]
async fn a_wrong_csrf_is_refused_before_any_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let other = sign_in(&rig).await?;
    let foreign = csrf_of(&rig, &other).await?;
    let login_token = login_csrf(&rig).await?;
    let cookie = vec![format!("{SESSION_COOKIE}={session}")];
    for token in [String::new(), "wrong".to_owned(), foreign, login_token] {
        let body = encoded(&[("csrf", &token), ("service", "web"), ("title", "x")]);
        let reply = fire(&rig, post_form(PATH, cookie.clone(), &body)).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert!(reply.body.contains("no longer valid"));
    }
    let missing = fire(&rig, post_form(PATH, cookie, "service=web&title=x")).await?;
    assert_eq!(missing.status, StatusCode::FORBIDDEN);
    assert!(writes_of(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_form_reader_bound_is_the_status_bound() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    assert!(status_limits(&rig.state.limits).form_bytes >= STATUS_FORM_BYTES);
    let token = csrf_of(&rig, &session).await?;
    let cookie = vec![format!("{SESSION_COOKIE}={session}")];
    let huge = format!("csrf={token}&service=web&title={}", "a".repeat(TEN_MEGABYTES));
    let refused = fire(&rig, post_form(PATH, cookie.clone(), &huge)).await?;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    let four_byte = "\u{1f600}";
    let maximal = [
        ("csrf", token.as_str()),
        ("service", &four_byte.repeat(MAX_STATUS_SERVICE_CHARS)),
        ("title", &four_byte.repeat(MAX_STATUS_TITLE_CHARS)),
        ("internal_note", &four_byte.repeat(MAX_STATUS_NOTE_CHARS)),
    ];
    let accepted = fire(&rig, post_form(PATH, cookie, &encoded(&maximal))).await?;
    assert_eq!(accepted.status, StatusCode::OK);
    assert_eq!(bodies_of(&rig)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn api_failures_render_our_own_pages() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for (status, expected, text) in [
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN, "has no access"),
        (
            StatusCode::BAD_REQUEST,
            StatusCode::BAD_REQUEST,
            "The platform refused one of the values.",
        ),
        (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_GATEWAY, "not answering"),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS, ""),
    ] {
        set_mode(&rig, Mode::Status(status))?;
        let reply = submit(&rig, &session, &valid()).await?;
        assert_eq!(reply.status, expected);
        assert!(reply.body.contains(text) && !reply.body.contains(LEAK));
    }
    set_mode(&rig, Mode::Normal)?;
    set_conflict(&rig, Some("conflict"))?;
    let conflict = submit(&rig, &session, &valid()).await?;
    assert_eq!(conflict.status, StatusCode::BAD_GATEWAY);
    assert!(!conflict.body.contains(LEAK));
    set_conflict(&rig, None)?;
    set_mode(&rig, Mode::Status(StatusCode::UNAUTHORIZED))?;
    let expired = submit(&rig, &session, &valid()).await?;
    assert_eq!(location_of(&expired).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn a_malformed_or_oversized_reply_is_never_a_success() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let oversized = format!("{{\"id\":1,\"version\":1,\"pad\":\"{}\"}}", "x".repeat(PAD_BYTES));
    for body in [
        "not json",
        "{\"id\":0,\"version\":1}",
        "{\"id\":1,\"version\":-1}",
        "{\"id\":-3,\"version\":1}",
        "{\"id\":1}",
        oversized.as_str(),
    ] {
        *rig.stub.state.status_body.lock().map_err(|_| "poisoned")? = Some(body.to_owned());
        let reply = submit(&rig, &session, &valid()).await?;
        assert_eq!(reply.status, StatusCode::BAD_GATEWAY, "{body}");
        assert!(!reply.body.contains("opened, version"));
    }
    *rig.stub.state.status_body.lock().map_err(|_| "poisoned")? = Some("{\"id\":9,\"version\":2,\"extra\":true}".to_owned());
    let extra = submit(&rig, &session, &valid()).await?;
    assert!(extra.body.contains("Incident 9 opened, version 2"));
    Ok(())
}


#[tokio::test]
async fn the_apis_readability_refusals_render_our_400() -> TestResult {
    let rig = harness(Mode::Status(StatusCode::BAD_REQUEST)).await?;
    let session = sign_in(&rig).await?;
    let combining = format!("a{}", "\u{301}".repeat(COMBINING_RUN));
    for title in [combining, "...".to_owned()] {
        let reply = submit(&rig, &session, &with_field("title", title)).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(reply.body.contains("The platform refused one of the values.") && !reply.body.contains(LEAK));
    }
    assert_eq!(writes_of(&rig)?.len(), TWO_CALLS);
    Ok(())
}


#[test]
fn the_pre_check_pins_the_three_bounds() -> TestResult {
    let fields = |service: &str, title: &str, note: &str| checked_status_incident((service, title, "on", note), 1).is_some();
    assert!(fields(&"s".repeat(MAX_STATUS_SERVICE_CHARS), "t", ""));
    assert!(!fields(&"s".repeat(MAX_STATUS_SERVICE_CHARS + 1), "t", ""));
    assert!(fields("s", &"t".repeat(MAX_STATUS_TITLE_CHARS), ""));
    assert!(!fields("s", &"t".repeat(MAX_STATUS_TITLE_CHARS + 1), ""));
    assert!(fields("s", "t", &"n".repeat(MAX_STATUS_NOTE_CHARS)));
    assert!(!fields("s", "t", &"n".repeat(MAX_STATUS_NOTE_CHARS + 1)));
    assert!(!fields("", "t", "") && !fields("s", "", ""));
    Ok(())
}
