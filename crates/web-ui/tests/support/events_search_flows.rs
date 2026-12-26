use super::{assert_hardened, csrf_of, encoded, logged_text, requests_of, write_form, LogBuffer, SESSION_COOKIE};
use crate::harness::{csrf_in, fire, get_with, harness, location_of, post_form, sign_in, without_tokens, Harness, Reply, Req};
use crate::logging::ANCHOR;
use crate::stub::{event_fields, event_item, events_reply, Mode, EVENTS_BEFORE_MS, EVENTS_NEXT_CURSOR, EVENTS_PAGE_ITEMS, LEAK};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use serde_json::{json, Value};
use std::sync::LazyLock;
use tracing::Dispatch;
use web_ui::model::Language;
use web_ui::routes::SEARCH_FORM_BYTES;
use web_ui::strings::{text, MISSING_TEXT};


const MARKER: &str = "LG2B-MARKER-5c1e";


const HOSTILE_TEXT: &str = "\"><script>alert(1)</script>";


const HOSTILE_SHOWN: &str = "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;";


const FILTER: [(&str, &str); 4] = [("window", "6h"), ("host", "srv-1"), ("dataset", "linux.auth"), ("text", MARKER)];


const MAX_TEXT: usize = 128;


const MAX_DATASET: usize = 64;


/// The most a posted search may weigh: the three typed fields at their caps, 12 bytes a character, and 1 024 bytes for the rest.
const SEARCH_BODY_BYTES: usize = 4_864;


const ACCENT_BYTES: usize = 2;


const TWO_FORMS: usize = 2;


/// What a page may say about a search: exactly one is true of an answer without a row.
const OUTCOMES: [&str; 6] = [
    "events_empty",
    "events_search_empty",
    "events_older_empty",
    "events_too_heavy",
    "events_busy",
    "events_search_blank",
];


fn bodies(rig: &Harness) -> Result<Vec<Value>, TestError> {
    let kept = rig.stub.state.events_bodies.lock().map_err(|_| "poisoned")?.clone();
    Ok(kept.iter().map(|body| serde_json::from_str(body)).collect::<Result<_, _>>()?)
}


fn plant(rig: &Harness, status: StatusCode, reply: Value) -> TestResult {
    *rig.stub.state.events_planted.lock().map_err(|_| "poisoned")? = Some((status, reply));
    Ok(())
}


fn refusal_body(code: &str, kind: Option<&str>) -> Value {
    json!({"error": {"code": code, "message": LEAK, "kind": kind}})
}


async fn search_in(rig: &Harness, session: &str, fields: &[(&str, &str)], language: &str) -> Result<Reply, TestError> {
    let token = csrf_of(rig, session).await?;
    let all: Vec<(&str, &str)> = std::iter::once(("csrf", token.as_str())).chain(fields.iter().copied()).collect();
    let request = Req {
        language: Some(language.to_owned()),
        ..post_form("/events", vec![format!("{SESSION_COOKIE}={session}")], &encoded(&all))
    };
    fire(rig, request).await
}


/// The sentences of `OUTCOMES` a page holds.
fn said(language: Language, body: &str) -> Vec<&'static str> {
    OUTCOMES.into_iter().filter(|key| body.contains(text(language, key))).collect()
}


#[tokio::test]
async fn a_search_without_the_token_of_its_session_never_reaches_the_api() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let other = sign_in(&rig).await?;
    let foreign = csrf_of(&rig, &other).await?;
    let before = requests_of(&rig);
    let cookie = || vec![format!("{SESSION_COOKIE}={session}")];
    for token in [None, Some(""), Some("x"), Some(foreign.as_str())] {
        let fields: Vec<(&str, &str)> = token.map(|value| ("csrf", value)).into_iter().chain(FILTER).collect();
        let reply = fire(&rig, post_form("/events", cookie(), &encoded(&fields))).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{token:?}");
        assert!(!reply.body.contains(MARKER));
    }
    assert_eq!(requests_of(&rig), before);
    assert!(bodies(&rig)?.is_empty());
    assert_eq!(write_form(&rig, &session, "/events", &FILTER).await?.status, StatusCode::OK);
    assert_eq!(bodies(&rig)?.len(), 1);
    Ok(())
}


#[tokio::test]
async fn a_text_or_a_source_outside_the_grammar_is_named_without_a_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let long_text = "a".repeat(MAX_TEXT + 1);
    let accents = "\u{e9}".repeat(MAX_TEXT / ACCENT_BYTES + 1);
    let long_dataset = "a".repeat(MAX_DATASET + 1);
    for (name, value, rule, max) in [
        ("text", "ab", "rule_search", "128"),
        ("text", long_text.as_str(), "rule_search", "128"),
        ("text", accents.as_str(), "rule_search", "128"),
        ("text", "ab\u{fffd}cd", "rule_search", "128"),
        ("text", "ab\u{200b}cd", "rule_search", "128"),
        ("text", "one\r\ntwo", "rule_search", "128"),
        ("dataset", "-x", "rule_dataset", "64"),
        ("dataset", "linux auth", "rule_dataset", "64"),
        ("dataset", long_dataset.as_str(), "rule_dataset", "64"),
    ] {
        let reply = write_form(&rig, &session, "/events", &[(name, value)]).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{name} {value:?}");
        assert_hardened(&reply);
        let sentence = text(Language::English, rule).replace("{max}", max);
        assert!(reply.body.contains(&sentence), "{name} {value:?}: {}", reply.body);
        assert!(said(Language::English, &reply.body).is_empty());
    }
    let cursor = write_form(&rig, &session, "/events", &[("text", MARKER), ("cursor", "1.2.3x")]).await?;
    assert_eq!(cursor.status, StatusCode::BAD_REQUEST);
    assert!(bodies(&rig)?.is_empty());
    let (longest, widest) = ("a".repeat(MAX_TEXT), "a".repeat(MAX_DATASET));
    for fields in [[("text", "abc")], [("text", longest.as_str())], [("dataset", widest.as_str())]] {
        assert_eq!(write_form(&rig, &session, "/events", &fields).await?.status, StatusCode::OK);
    }
    assert_eq!(
        bodies(&rig)?,
        [
            json!({"window": "1h", "text": "abc"}),
            json!({"window": "1h", "text": longest}),
            json!({"window": "1h", "dataset": widest}),
        ]
    );
    Ok(())
}


#[tokio::test]
async fn a_search_of_nothing_says_so_without_a_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for fields in [vec![], vec![("text", ""), ("dataset", ""), ("host", "srv-1"), ("window", "24h")]] {
        for (language, code) in [(Language::English, "en"), (Language::French, "fr")] {
            let reply = search_in(&rig, &session, &fields, code).await?;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST);
            assert_eq!(said(language, &reply.body), ["events_search_blank"]);
            assert!(!reply.body.contains(text(language, "events_again")));
        }
    }
    assert!(bodies(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_next_page_and_the_forms_carry_the_same_search() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let first = write_form(&rig, &session, "/events", &FILTER).await?;
    assert_eq!((first.status, location_of(&first)), (StatusCode::OK, None));
    assert_hardened(&first);
    let page = without_tokens(&first.body);
    let walk = format!(
        "<form method=\"post\" action=\"/events\" class=\"go\" autocomplete=\"off\"><input type=\"hidden\" name=\"csrf\" value=\"\">\
         <input type=\"hidden\" name=\"cursor\" value=\"{EVENTS_NEXT_CURSOR}\"><input type=\"hidden\" name=\"window\" value=\"6h\">\
         <input type=\"hidden\" name=\"host\" value=\"srv-1\"><input type=\"hidden\" name=\"dataset\" value=\"linux.auth\">\
         <input type=\"hidden\" name=\"text\" value=\"{MARKER}\"><button type=\"submit\">Older events</button></form>"
    );
    assert!(page.contains(&walk), "{page}");
    let field = format!("<input type=\"text\" name=\"text\" maxlength=\"128\" autocomplete=\"off\" value=\"{MARKER}\">");
    assert!(page.contains(&field), "{page}");
    assert!(page.contains("name=\"dataset\" maxlength=\"64\" value=\"linux.auth\""));
    assert_eq!(page.matches("name=\"host\" maxlength=\"128\" value=\"srv-1\"").count(), TWO_FORMS);
    assert_eq!(page.matches("<option value=\"6h\" selected>").count(), TWO_FORMS);
    assert!(page.contains("<form method=\"get\" action=\"/events\"><label>Window"));
    for hint in ["events_dataset_hint", "events_text_hint"] {
        assert!(page.contains(text(Language::English, hint)), "{hint}");
    }
    assert!(page.contains("<form method=\"post\" action=\"/events\" autocomplete=\"off\">"));
    let older: Vec<(&str, &str)> = FILTER.into_iter().chain([("cursor", EVENTS_NEXT_CURSOR)]).collect();
    assert_eq!(write_form(&rig, &session, "/events", &older).await?.status, StatusCode::OK);
    assert_eq!(
        bodies(&rig)?,
        [
            json!({"window": "6h", "host": "srv-1", "dataset": "linux.auth", "text": MARKER}),
            json!({"cursor": EVENTS_NEXT_CURSOR, "host": "srv-1", "dataset": "linux.auth", "text": MARKER}),
        ]
    );
    let paths = rig.stub.state.events_paths.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(paths, ["/events/search", "/events/search"]);
    let one = write_form(&rig, &session, "/events", &[("dataset", "linux.auth")]).await?;
    assert!(one.body.contains("type=\"hidden\" name=\"dataset\"") && !one.body.contains("type=\"hidden\" name=\"text\""));
    let alone = write_form(&rig, &session, "/events", &[("text", MARKER)]).await?;
    let text_page = without_tokens(&alone.body);
    let text_walk = format!(
        "<form method=\"post\" action=\"/events\" class=\"go\" autocomplete=\"off\"><input type=\"hidden\" name=\"csrf\" value=\"\">\
         <input type=\"hidden\" name=\"cursor\" value=\"{EVENTS_NEXT_CURSOR}\"><input type=\"hidden\" name=\"window\" value=\"1h\">\
         <input type=\"hidden\" name=\"text\" value=\"{MARKER}\"><button type=\"submit\">Older events</button></form>"
    );
    assert!(text_page.contains(&text_walk), "{text_page}");
    assert!(
        text_page.contains("<form method=\"post\" action=\"/events\" autocomplete=\"off\">"),
        "{text_page}"
    );
    for part in ["action=\"", "href=\""].iter().flat_map(|open| text_page.split(open).skip(1)) {
        let end = part.find('"').ok_or("no end")?;
        assert!(!part.get(..end).ok_or("no part")?.contains(MARKER), "{text_page}");
    }
    Ok(())
}


/// One answer of the API and the only sentence the page may say for it.
struct Outcome {
    status: StatusCode,
    reply: Value,
    older: bool,
    shown: StatusCode,
    key: &'static str,
}


fn outcomes() -> Vec<Outcome> {
    let outcome = |status, reply, older, shown, key| Outcome {
        status,
        reply,
        older,
        shown,
        key,
    };
    let empty = || events_reply(vec![], None, false);
    let (stopped, refused) = (StatusCode::UNPROCESSABLE_ENTITY, StatusCode::SERVICE_UNAVAILABLE);
    let mut all = vec![
        outcome(StatusCode::OK, empty(), false, StatusCode::OK, "events_search_empty"),
        outcome(StatusCode::OK, empty(), true, StatusCode::OK, "events_older_empty"),
        outcome(refused, refusal_body("reader_unavailable", None), false, refused, "events_busy"),
        outcome(refused, refusal_body("busy", None), true, refused, "events_busy"),
        outcome(refused, json!("full"), false, refused, "events_busy"),
    ];
    for kind in ["rows", "bytes", "time"] {
        for older in [false, true] {
            all.push(outcome(
                stopped,
                refusal_body("read_limit", Some(kind)),
                older,
                stopped,
                "events_too_heavy",
            ));
        }
    }
    all
}


#[tokio::test]
async fn nothing_found_is_never_said_of_a_search_that_was_stopped_or_refused() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for case in outcomes() {
        plant(&rig, case.status, case.reply)?;
        let cursor = case.older.then_some(("cursor", EVENTS_NEXT_CURSOR));
        let fields: Vec<(&str, &str)> = FILTER.into_iter().chain(cursor).collect();
        for (language, code) in [(Language::English, "en"), (Language::French, "fr")] {
            let reply = search_in(&rig, &session, &fields, code).await?;
            let label = format!("{} {} {code}", case.status, case.key);
            assert_eq!(reply.status, case.shown, "{label}");
            assert_hardened(&reply);
            assert_eq!(said(language, &reply.body), [case.key], "{label}: {}", reply.body);
            assert!(!reply.body.contains(LEAK) && !reply.body.contains(MISSING_TEXT), "{label}");
            assert!(reply.body.contains(&format!("autocomplete=\"off\" value=\"{MARKER}\"")), "{label}");
            assert!(reply.body.contains("name=\"dataset\" maxlength=\"64\" value=\"linux.auth\""), "{label}");
            let again = format!("<button type=\"submit\">{}</button>", text(language, "events_again"));
            let offered = case.older && case.key == "events_busy";
            assert_eq!(reply.body.contains(&again), offered, "{label}");
            assert_eq!(
                reply.body.contains(&format!("name=\"cursor\" value=\"{EVENTS_NEXT_CURSOR}\"")),
                offered,
                "{label}"
            );
        }
    }
    Ok(())
}


#[tokio::test]
async fn every_other_failure_of_a_search_is_an_error_page_and_never_an_empty_one() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for (status, shown) in [
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS),
        (StatusCode::BAD_GATEWAY, StatusCode::BAD_GATEWAY),
        (StatusCode::UNPROCESSABLE_ENTITY, StatusCode::BAD_GATEWAY),
        (StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST),
    ] {
        plant(&rig, status, refusal_body("other", None))?;
        let reply = write_form(&rig, &session, "/events", &FILTER).await?;
        assert_eq!(reply.status, shown, "{status}");
        assert!(said(Language::English, &reply.body).is_empty() && !reply.body.contains(LEAK), "{status}");
        let platform = reply.body.contains("The platform refused one of the values.");
        assert_eq!(platform, status == StatusCode::BAD_REQUEST, "{status}");
    }
    Ok(())
}


#[tokio::test]
async fn a_page_of_fifty_events_without_a_next_one_says_at_least_fifty() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let items = |count: usize| vec![event_item(EVENTS_BEFORE_MS, &event_fields()); count];
    let notice = text(Language::English, "events_full");
    for (count, next, expected) in [
        (EVENTS_PAGE_ITEMS, None, true),
        (EVENTS_PAGE_ITEMS, Some(EVENTS_NEXT_CURSOR), false),
        (EVENTS_PAGE_ITEMS - 1, None, false),
    ] {
        plant(&rig, StatusCode::OK, events_reply(items(count), next, false))?;
        let reply = write_form(&rig, &session, "/events", &FILTER).await?;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.body.contains(notice), expected, "{count} {next:?}");
        assert!(said(Language::English, &reply.body).is_empty());
    }
    Ok(())
}


#[tokio::test]
async fn markup_in_the_text_is_inert_in_the_field_and_in_the_next_form() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let reply = write_form(&rig, &session, "/events", &[("text", HOSTILE_TEXT)]).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(!reply.body.contains("<script>"), "{}", reply.body);
    assert!(reply.body.contains(&format!("autocomplete=\"off\" value=\"{HOSTILE_SHOWN}\">")));
    assert!(reply.body.contains(&format!("type=\"hidden\" name=\"text\" value=\"{HOSTILE_SHOWN}\">")));
    assert_eq!(reply.body.matches(HOSTILE_SHOWN).count(), TWO_FORMS);
    assert_eq!(bodies(&rig)?, [json!({"window": "1h", "text": HOSTILE_TEXT})]);
    Ok(())
}


#[tokio::test]
async fn a_field_given_twice_is_refused_and_never_the_last_one_searched() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let token = csrf_of(&rig, &session).await?;
    for twice in [
        ("csrf", token.as_str()),
        ("window", "24h"),
        ("host", "b"),
        ("dataset", "b"),
        ("text", "other"),
        ("text", MARKER),
    ] {
        let fields: Vec<(&str, &str)> = std::iter::once(("csrf", token.as_str())).chain(FILTER).chain([twice]).collect();
        let reply = fire(&rig, post_form("/events", vec![format!("{SESSION_COOKIE}={session}")], &encoded(&fields))).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{twice:?}");
        assert!(!reply.body.contains(MARKER));
    }
    assert!(bodies(&rig)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_body_over_the_bound_is_refused_without_a_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let token = csrf_of(&rig, &session).await?;
    let before = requests_of(&rig);
    assert_eq!(SEARCH_FORM_BYTES, SEARCH_BODY_BYTES);
    for (size, status) in [
        (SEARCH_FORM_BYTES, StatusCode::BAD_REQUEST),
        (SEARCH_FORM_BYTES + 1, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let head = format!("csrf={token}&text=");
        let body = format!("{head}{}", "a".repeat(size - head.len()));
        let reply = fire(&rig, post_form("/events", vec![format!("{SESSION_COOKIE}={session}")], &body)).await?;
        assert_eq!(reply.status, status, "{size}");
    }
    assert_eq!(requests_of(&rig), before);
    Ok(())
}


#[tokio::test]
async fn a_session_that_ended_leads_to_the_sign_in_page_without_the_text() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let anonymous = fire(&rig, post_form("/events", vec![], &encoded(&FILTER))).await?;
    let session = sign_in(&rig).await?;
    plant(&rig, StatusCode::UNAUTHORIZED, refusal_body("unauthorized", None))?;
    let ended = write_form(&rig, &session, "/events", &FILTER).await?;
    for reply in [anonymous, ended] {
        assert_eq!(reply.status, StatusCode::SEE_OTHER);
        assert_eq!(location_of(&reply).as_deref(), Some("/login"));
        assert!(!format!("{:?}{}", reply.headers, reply.body).contains(MARKER));
    }
    let after = fire(&rig, get_with("/alerts", &session)).await?;
    assert_eq!(location_of(&after).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn a_text_or_a_source_in_an_address_is_never_read() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let reply = fire(&rig, get_with(&format!("/events?window=6h&dataset=linux.auth&text={MARKER}"), &session)).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(!reply.body.contains(MARKER) && !reply.body.contains("value=\"linux.auth\""));
    assert!(csrf_in(&reply.body).is_some());
    assert!(reply
        .body
        .contains("<form method=\"get\" action=\"/events\" class=\"go\"><input type=\"hidden\" name=\"cursor\""));
    let paths = rig.stub.state.events_paths.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(paths, ["/events/search?window=6h"]);
    Ok(())
}


fn trace_dispatch(buffer: &LogBuffer) -> Dispatch {
    LazyLock::force(&ANCHOR);
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    Dispatch::new(subscriber)
}


/// Every target at the lowest level built (`log`'s and `tracing`'s own cap is DEBUG), the HTTP client and the server of the double included: all of them run on this one thread.
#[tokio::test]
async fn the_searched_text_is_in_no_link_title_header_or_log_of_any_target() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let buffer = LogBuffer::default();
    let guard = tracing::dispatcher::set_default(&trace_dispatch(&buffer));
    let mut replies = vec![write_form(&rig, &session, "/events", &FILTER).await?];
    let short: Vec<(&str, &str)> = FILTER.into_iter().chain([("cursor", "x")]).collect();
    replies.push(write_form(&rig, &session, "/events", &short).await?);
    for status in [
        StatusCode::UNPROCESSABLE_ENTITY,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::BAD_REQUEST,
        StatusCode::BAD_GATEWAY,
    ] {
        plant(&rig, status, refusal_body("read_limit", Some("time")))?;
        replies.push(write_form(&rig, &session, "/events", &FILTER).await?);
    }
    drop(guard);
    let logs = logged_text(&buffer);
    assert!(logs.contains("DEBUG hyper_util::client"), "{logs}");
    assert!(!logs.contains(MARKER), "{logs}");
    assert_eq!(bodies(&rig)?.len(), replies.len() - 1);
    for reply in replies {
        assert!(!format!("{:?}", reply.headers).contains(MARKER));
        for part in ["<title>", "action=\"", "href=\""].iter().flat_map(|open| reply.body.split(open).skip(1)) {
            let end = part.find(['<', '"']).ok_or("no end")?;
            assert!(!part.get(..end).ok_or("no part")?.contains(MARKER));
        }
        assert_eq!(
            reply.body.matches(MARKER).count(),
            reply.body.matches(&format!("value=\"{MARKER}\"")).count()
        );
    }
    Ok(())
}
