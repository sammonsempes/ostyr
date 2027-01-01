use crate::flows::{capture_logs, logged_text, LogBuffer};
use crate::harness::{menu, terminal_switched};
use crate::orders::one_shot_api;
use crate::step_up::{
    answer_with, calls, open, rig, rig_at, rig_timed, send, shared_with, shot, Answer, Call, Gate, Reply, Rig, Shot, DIGEST, ID, MARKER, TOKEN,
};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use core_auth::random::random_array;
use data_encoding::BASE64URL_NOPAD;
use futures_util::future::join_all;
use secrecy::{ExposeSecret, SecretString};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use tokio::net::TcpSocket;
use tokio::time::timeout;
use web_ui::api::{opened_terminal, valid_attach_ticket};
use web_ui::client::build_client;
use web_ui::error::HandleRefusal;
use web_ui::model::{ApiSection, Language, WebState};
use web_ui::routes::build_router;
use web_ui::server::new_state;
use web_ui::session::session_key;
use web_ui::strings::{text, MISSING_TEXT};
use web_ui::terminal::{fill, reserve, take, HANDLES_MAX};
use web_ui::terminal_page::{open_failure_markup, opened_page, place_refused, TerminalView, OPEN_CODES, TERMINAL_ENDS};
use web_ui::terminal_relay::{REASON_SESSION_ENDED, REASON_SLOW_CLIENT, REASON_UNKNOWN};


pub const OPEN: &str = "/terminal/open";


const OPEN_CALL: &str = "/remote-shell/sessions";


const BODY: &str = "{\"request_id\":\"0123456789abcdef0123456789abcdef\"}";


const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";


pub const FIELDS: [(&str, &str); 3] = [("request_id", ID), ("asset", "srv-1.lan"), ("ticket", "CHG-9")];


/// A ticket of the platform's grammar that a search finds anywhere.
const TICKET: &str = "SECRET-MARKER-51c7-attach_ticket-AAAAAAAAAA";


const TICKET_CHARS: usize = 43;


const HANDLE_CHARS: usize = 32;


const SECONDS_MAX: u32 = 43_200;


const LONGEST: u32 = 14_400;


const IDLE: u32 = 900;


const REPLY_MAX: usize = 4_096;


const MEBIBYTE: usize = 1_048_576;


const REFERENCE_MAX: usize = 128;


const API_TIMEOUT: u64 = 5;


const PATIENT_TIMEOUT: u64 = 60;


const ANSWERED_AT: u64 = 20;


const LAST_ALIVE: u64 = 24;


const DEAD_AT: u64 = 25;


const AT_ONCE: usize = 10;


const PLACES: usize = 2;


const HANG_GUARD: Duration = Duration::from_secs(120);


const EVIL: &str = "https://evil.example";


const MARKUP: &str = "\"><script>alert(1)</script>";


const ESCAPED: &str = "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;";


const NONE_OPENED: &str = "This confirmation opened no terminal.";


const UNKNOWN: &str = "A terminal may have opened. Nobody can enter it, and it ends by itself within a few minutes. \
                       The list of sessions, for those who may read it, can show it open for longer.";


const USED: &str = "This request was used. If you already confirmed it, that first confirmation may have opened a terminal. Ask again.";


const NO_MACHINE: &str = "This machine has no terminal, or the platform does not know it.";


const PASSKEY: &str = "The confirmation with the passkey is missing or too old. Ask again.";


const APPROVAL: &str =
    "This machine is critical: another person must approve the request. Ask again, and keep the confirmation page open until that is done.";


const UNSIGNED: &str = "The platform cannot sign the opening of a terminal on this machine now. This request is spent: ask again later.";


const REFUSED: &str = "The platform refused to open this terminal.";


/// The platform's own sources: the refusals of the route, the words of the decision, the 201, the bytes of an end.
const PLATFORM_ROUTE: &str = include_str!("../../../remote-shell/src/open_api.rs");


const PLATFORM_DECISION: &str = include_str!("../../../remote-shell/src/open.rs");


const PLATFORM_SHARED: &str = include_str!("../../../remote-shell/src/access_api.rs");


const PLATFORM_REPLY: &str = include_str!("../../../remote-shell/src/open_api_model.rs");


const PLATFORM_WIRE: &str = include_str!("../../../platform/src/terminal_wire.rs");


const NAMED: [(&str, &str); 26] = [
    ("already_used", USED),
    ("asset", NO_MACHINE),
    ("asset_unavailable", NO_MACHINE),
    ("mfa_missing", PASSKEY),
    ("mfa_other_request", PASSKEY),
    ("mfa_other_tenant", PASSKEY),
    ("mfa_other_subject", PASSKEY),
    ("mfa_not_fresh", PASSKEY),
    ("mfa_expired", PASSKEY),
    ("approval_required", APPROVAL),
    ("too_many_approvals", APPROVAL),
    (
        "tenant_full",
        "Too many terminals are about to start. This request is spent: ask again later.",
    ),
    ("busy", "Too many terminals are waiting, or the platform is busy. Wait, then ask again."),
    ("no_key", UNSIGNED),
    ("sequence_gap", UNSIGNED),
    ("not_found", "This request is unknown or older than 15 minutes. Ask again."),
    ("not_requester", REFUSED),
    ("requester", REFUSED),
    ("request_id", REFUSED),
    ("tenant", REFUSED),
    ("role", REFUSED),
    ("ticket", REFUSED),
    ("identity_refused", REFUSED),
    ("forbidden", REFUSED),
    ("mfa_enrolment_required", REFUSED),
    ("bad_request", REFUSED),
];


/// The codes after which a terminal may have opened, then codes the platform does not have.
const MAY_HAVE_OPENED: [&str; 14] = [
    "publish_unconfirmed",
    "ticket_unavailable",
    "issue_failed",
    "unavailable",
    "internal",
    "too_many",
    "payload_too_large",
    "self_approval",
    "already_approved",
    "too_many_requests",
    "Already_used",
    "already_used ",
    "",
    MARKER,
];


fn opened_reply(id: &str, ticket: &str, max_seconds: u32, idle_seconds: u32) -> String {
    format!(
        "{{\"session_id\":\"{id}\",\"attach_ticket\":\"{ticket}\",\"expires_at\":\"2026-12-28T08:00:00Z\",\"max_seconds\":{max_seconds},\
         \"idle_seconds\":{idle_seconds}}}"
    )
}


pub fn good_reply() -> String {
    opened_reply(ID, TICKET, LONGEST, IDLE)
}


pub fn created(text: String) -> Answer {
    Answer::Text(StatusCode::CREATED, text)
}


fn refusal_of(status: StatusCode, code: &str) -> Answer {
    Answer::Text(status, format!("{{\"error\":{{\"code\":\"{code}\",\"message\":\"{MARKER}\"}}}}"))
}


pub async fn rig_on(answer: Answer) -> Result<Rig, TestError> {
    let made = rig(answer).await?;
    terminal_switched(&made.state, true);
    Ok(made)
}


pub fn body_of(csrf: &str, fields: &[(&str, &str)]) -> Body {
    Body::from(
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf", csrf)
            .extend_pairs(fields)
            .finish(),
    )
}


async fn confirm(rig: &Rig, fields: &[(&str, &str)]) -> Result<Reply, TestError> {
    send(rig, "POST", &shot(rig, OPEN), body_of(&rig.csrf, fields)).await
}


pub fn header<'reply>(reply: &'reply Reply, name: &str) -> &'reply str {
    reply.headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("none")
}


fn asked_call() -> Call {
    Call {
        method: "POST".to_owned(),
        path: OPEN_CALL.to_owned(),
        authorization: Some(format!("Bearer {TOKEN}")),
        forwarded: Some("for=192.0.2.7".to_owned()),
        body: BODY.to_owned(),
    }
}


/// The handle of the page, `None` when it is not exactly 32 lowercase hexadecimal digits.
fn handle_in(body: &str) -> Option<String> {
    let (_, after) = body.split_once("<div id=\"terminal\" data-handle=\"")?;
    let (handle, _) = after.split_once("\"></div>")?;
    let shaped = handle.len() == HANDLE_CHARS && handle.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    shaped.then(|| handle.to_owned())
}


/// The places taken in the store, the reservations included.
fn places(state: &WebState) -> usize {
    state.handles.lock().unwrap_or_else(PoisonError::into_inner).len()
}


/// The ticket and the session that the handle stands for, spent.
fn spent(rig: &Rig, handle: &str, now: u64) -> Option<(String, String)> {
    take(&rig.state.handles, handle, &session_key(&rig.session), now).map(|opening| (opening.ticket.expose_secret().to_owned(), opening.session_id))
}


/// One sentence that names the reason, or the unknown; no page of a terminal, no place kept, nothing the platform wrote.
fn refused(rig: &Rig, reply: &Reply, status: StatusCode, sentences: &[&str], what: &str) {
    assert_eq!(reply.status, status, "{what}");
    let shown: Vec<&str> = reply
        .body
        .split("<div class=\"notice\">")
        .skip(1)
        .filter_map(|part| part.split_once("</div>").map(|(sentence, _)| sentence))
        .collect();
    assert_eq!(shown, sentences, "{what}");
    assert!(!reply.body.contains(MARKER) && !reply.body.contains("data-handle"), "{what}");
    assert!(!reply.body.contains("<script") && !reply.body.contains("/xterm"), "{what}");
    assert_eq!(
        reply
            .body
            .contains("action=\"/remote-shell\" class=\"go\"><button type=\"submit\">Remote shell sessions"),
        sentences == [UNKNOWN],
        "{what}"
    );
    assert!(reply.body.contains("Back to Terminal"), "{what}");
    assert_eq!(places(&rig.state), 0, "{what}");
}


#[tokio::test]
async fn a_good_open_is_one_call_and_a_page_with_a_handle_for_the_ticket() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let reply = confirm(&rig, &FIELDS).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(header(&reply, "cache-control"), "no-store");
    assert_eq!(calls(&rig), [asked_call()]);
    let head = format!(
        "<main><h1>Machine asked for: srv-1.lan</h1><table><tr><th>Session</th><td>{ID}</td></tr>\
         <tr><th>Longest duration, in seconds</th><td>14400</td></tr>\
         <tr><th>Ends without a key pressed for, in seconds</th><td>900</td></tr></table>"
    );
    assert!(reply.body.contains(&head), "{}", reply.body);
    let waiting = "<div class=\"notice\" id=\"terminal-waiting\">The terminal is opening. If this line stays, this browser cannot show it, and the \
                   session ends by itself within a few minutes.</div>";
    assert!(reply.body.contains(waiting), "{}", reply.body);
    assert!(!reply.body.contains("CHG-9") && !reply.body.contains("???"));
    let handle = handle_in(&reply.body).ok_or("no handle")?;
    assert_eq!(spent(&rig, &handle, 0), Some((TICKET.to_owned(), ID.to_owned())));
    assert_eq!(spent(&rig, &handle, 0), None);
    let mut asked = shot(&rig, OPEN);
    asked.cookies.push("__Host-ostyr_lang=fr".to_owned());
    let french = send(&rig, "POST", &asked, body_of(&rig.csrf, &FIELDS)).await?;
    assert!(french.body.contains("<h1>Machine demandée: srv-1.lan</h1>") && !french.body.contains("???"));
    Ok(())
}


#[tokio::test]
async fn two_opens_each_name_their_own_machine() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let first = confirm(&rig, &FIELDS).await?;
    answer_with(&rig, created(opened_reply(OTHER_ID, TICKET, SECONDS_MAX, 1)));
    let second = confirm(&rig, &[("request_id", OTHER_ID), ("asset", "srv-2.lan"), ("ticket", "CHG-9")]).await?;
    for (reply, own, other) in [(&first, "srv-1.lan", "srv-2.lan"), (&second, "srv-2.lan", "srv-1.lan")] {
        assert_eq!(reply.status, StatusCode::OK);
        assert!(reply.body.contains(&format!("<h1>Machine asked for: {own}</h1>")) && !reply.body.contains(other));
    }
    let first_handle = handle_in(&first.body).ok_or("none")?;
    let second_handle = handle_in(&second.body).ok_or("none")?;
    assert_eq!(spent(&rig, &first_handle, 0).map(|found| found.1), Some(ID.to_owned()));
    assert_eq!(spent(&rig, &second_handle, 0).map(|found| found.1), Some(OTHER_ID.to_owned()));
    Ok(())
}


/// Every form of a bad field, before a place is taken and before any call.
#[tokio::test]
async fn a_bad_field_opens_nothing() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let long = "a".repeat(REFERENCE_MAX + 1);
    let upper = ID.to_uppercase();
    let wide = format!("{ID}0");
    for (name, values) in [
        ("request_id", ["", "../../x", "0123456789abcdef", upper.as_str(), wide.as_str(), MARKUP]),
        ("asset", ["", "-x", "srv 1", "$(id)", long.as_str(), MARKUP]),
        ("ticket", ["", "-x", "srv 1", "$(id)", long.as_str(), MARKUP]),
    ] {
        for value in values {
            let fields = FIELDS.map(|(known, good)| (known, if known == name { value } else { good }));
            let reply = confirm(&rig, &fields).await?;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{name} {value}");
            assert!(
                reply.body.contains("Back to Terminal") && !reply.body.contains("data-handle"),
                "{name} {value}"
            );
        }
        let missing: Vec<(&str, &str)> = FIELDS.into_iter().filter(|(known, _)| *known != name).collect();
        assert_eq!(confirm(&rig, &missing).await?.status, StatusCode::BAD_REQUEST, "{name}");
    }
    assert_eq!((calls(&rig), places(&rig.state)), (Vec::new(), 0));
    let widest = "a".repeat(REFERENCE_MAX);
    let accepted = confirm(&rig, &[("request_id", ID), ("asset", &widest), ("ticket", &widest)]).await?;
    assert!(accepted.status == StatusCode::OK && accepted.body.contains(&format!("<h1>Machine asked for: {widest}</h1>")));
    Ok(())
}


/// A field the browser adds goes nowhere.
#[tokio::test]
async fn only_the_id_of_the_request_leaves() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let extra = [
        ("tenant", "b"),
        ("digest", DIGEST),
        ("requester", "bob"),
        ("handle", ID),
        ("max_seconds", "1"),
    ];
    let fields: Vec<(&str, &str)> = extra.into_iter().chain(FIELDS).collect();
    assert_eq!(confirm(&rig, &fields).await?.status, StatusCode::OK);
    assert_eq!(calls(&rig), [asked_call()]);
    Ok(())
}


/// The bad token comes with bad fields and a full store: the token is judged first.
#[tokio::test]
async fn a_post_without_the_session_or_its_token_takes_no_place() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let (_, foreign) = open(&rig.state, "bob")?;
    for token in ["", "x", foreign.as_str()] {
        for fields in [FIELDS, FIELDS.map(|(name, _)| (name, "-"))] {
            let reply = send(&rig, "POST", &shot(&rig, OPEN), body_of(token, &fields)).await?;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{token}");
            assert!(reply.body.contains("Back to Terminal"));
        }
    }
    let anonymous = Shot {
        cookies: Vec::new(),
        ..shot(&rig, OPEN)
    };
    let nobody = send(&rig, "POST", &anonymous, body_of(&rig.csrf, &FIELDS)).await?;
    assert_eq!((nobody.status, header(&nobody, "location")), (StatusCode::SEE_OTHER, "/login"));
    assert_eq!((calls(&rig), places(&rig.state)), (Vec::new(), 0));
    Ok(())
}


#[tokio::test]
async fn without_an_origin_nothing_opens() -> TestResult {
    let rig = rig(created(good_reply())).await?;
    for token in [rig.csrf.as_str(), "x"] {
        let reply = send(&rig, "POST", &shot(&rig, OPEN), body_of(token, &FIELDS)).await?;
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert!(!reply.body.contains("Back to") && reply.body.contains("action=\"/\""), "{}", reply.body);
    }
    let anonymous = Shot {
        cookies: Vec::new(),
        ..shot(&rig, OPEN)
    };
    let nobody = send(&rig, "POST", &anonymous, body_of(&rig.csrf, &FIELDS)).await?;
    assert_eq!((nobody.status, header(&nobody, "location")), (StatusCode::SEE_OTHER, "/login"));
    assert_eq!((calls(&rig), places(&rig.state)), (Vec::new(), 0));
    Ok(())
}


/// A read of the address is the page above it, and no other method does anything.
#[tokio::test]
async fn another_site_and_another_method_open_nothing() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let read = send(&rig, "GET", &shot(&rig, OPEN), Body::empty()).await?;
    assert_eq!((read.status, header(&read, "location")), (StatusCode::SEE_OTHER, "/terminal"));
    for method in ["PUT", "DELETE", "OPTIONS", "PATCH"] {
        let reply = send(&rig, method, &shot(&rig, OPEN), body_of(&rig.csrf, &FIELDS)).await?;
        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
    let foreign = axum::http::Request::builder()
        .method("POST")
        .uri(OPEN)
        .header("cookie", format!("__Host-ostyr_session={}", rig.session))
        .header("origin", EVIL)
        .extension(axum::extract::ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1)))
        .body(Body::from(format!("request_id={ID}&asset=srv-1.lan&ticket=CHG-9")))?;
    let answer = tower::ServiceExt::oneshot(rig.router.clone(), foreign).await?;
    assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    assert!(answer.headers().get("access-control-allow-origin").is_none());
    assert_eq!((calls(&rig), places(&rig.state)), (Vec::new(), 0));
    Ok(())
}


/// Two places a session: the third open is refused before the platform is asked, and a spent handle gives its place back.
#[tokio::test]
async fn the_third_open_of_a_session_is_refused_before_the_call() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let first = confirm(&rig, &FIELDS).await?;
    assert_eq!(confirm(&rig, &FIELDS).await?.status, StatusCode::OK);
    let third = confirm(&rig, &FIELDS).await?;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
    let sentences = format!(
        "<div class=\"notice\">Too many terminals are being opened at once. Wait half a minute, then ask again.</div>\
         <div class=\"notice\">{NONE_OPENED}</div>"
    );
    assert!(
        third.body.contains(&sentences) && third.body.contains("Back to Terminal"),
        "{}",
        third.body
    );
    assert_eq!((calls(&rig).len(), places(&rig.state)), (PLACES, PLACES));
    spent(&rig, &handle_in(&first.body).ok_or("none")?, 0).ok_or("not taken")?;
    assert_eq!(confirm(&rig, &FIELDS).await?.status, StatusCode::OK);
    Ok(())
}


/// Many posts of one request at once: two places, so two calls at most, and the platform makes one shell of them.
#[tokio::test]
async fn ten_posts_at_once_make_two_calls() -> TestResult {
    let gate = Arc::new(Gate::default());
    let rig = rig_timed(Answer::Held(gate.clone(), good_reply()), PATIENT_TIMEOUT).await?;
    terminal_switched(&rig.state, true);
    let release = async {
        for _ in 0..PLACES {
            gate.entered.notified().await;
            gate.release.notify_one();
        }
    };
    let (replies, ()) = timeout(
        HANG_GUARD,
        futures_util::future::join(join_all((0..AT_ONCE).map(|_| confirm(&rig, &FIELDS))), release),
    )
    .await?;
    let statuses = replies
        .into_iter()
        .map(|reply| reply.map(|found| found.status))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(statuses.iter().filter(|status| **status == StatusCode::OK).count(), PLACES);
    assert_eq!(
        statuses.iter().filter(|status| **status == StatusCode::TOO_MANY_REQUESTS).count(),
        AT_ONCE - PLACES
    );
    assert_eq!(calls(&rig).len(), PLACES);
    Ok(())
}


/// The other refusals come first: a full store hides neither a bad token nor a bad field.
#[tokio::test]
async fn a_full_store_refuses_everybody_before_the_call() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    for index in 0..HANDLES_MAX {
        let guard = reserve(&rig.state.handles, rig.state.random, &format!("holder-{index}"), 0)?;
        fill(guard, SecretString::from(TICKET), ID.to_owned(), 0)?;
    }
    assert_eq!(confirm(&rig, &FIELDS).await?.status, StatusCode::TOO_MANY_REQUESTS);
    let markup = [("request_id", ID), ("asset", MARKUP), ("ticket", "CHG-9")];
    assert_eq!(confirm(&rig, &markup).await?.status, StatusCode::BAD_REQUEST);
    let foreign = send(&rig, "POST", &shot(&rig, OPEN), body_of("x", &markup)).await?;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);
    assert_eq!((calls(&rig), places(&rig.state)), (Vec::new(), HANDLES_MAX));
    Ok(())
}


fn no_random(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


#[tokio::test]
async fn without_randomness_the_platform_is_not_asked() -> TestResult {
    let good = rig_on(created(good_reply())).await?;
    let client = build_client(&ApiSection {
        base_url: good.state.api.load_full().base.to_string(),
        ca: None,
        timeout_seconds: API_TIMEOUT,
        max_connections: 1,
    })?;
    let limits = good.state.limits;
    let mut state = new_state(client, limits, Box::new(|| 0), Box::new(|| 0), good.state.random);
    let (session, csrf) = open(&state, "alice")?;
    state.random = no_random;
    terminal_switched(&state, true);
    let shared_state = Arc::new(state);
    let rig = Rig {
        router: build_router(shared_state.clone()),
        state: shared_state,
        shared: good.shared.clone(),
        clock: good.clock.clone(),
        task: tokio::spawn(std::future::ready(())),
        session,
        csrf,
    };
    let sentences = ["The service is not available. Try again later.", NONE_OPENED];
    refused(
        &rig,
        &confirm(&rig, &FIELDS).await?,
        StatusCode::SERVICE_UNAVAILABLE,
        &sentences,
        "random",
    );
    assert_eq!(calls(&rig), []);
    let failed = random_array::<HANDLE_CHARS>(no_random).err().ok_or("random")?;
    for (refusal, status) in [
        (HandleRefusal::Random(failed), StatusCode::SERVICE_UNAVAILABLE),
        (HandleRefusal::Gone, StatusCode::SERVICE_UNAVAILABLE),
        (HandleRefusal::Full, StatusCode::TOO_MANY_REQUESTS),
        (HandleRefusal::PerSession, StatusCode::TOO_MANY_REQUESTS),
    ] {
        assert_eq!(place_refused(Language::English, &refusal).status(), status, "{refusal}");
    }
    Ok(())
}


/// The answer comes when the clock says `answered`; the handle lives 25 s from the place, not from the answer.
async fn answered_at(answered: u64) -> Result<(Rig, Reply), TestError> {
    let gate = Arc::new(Gate::default());
    let rig = rig_timed(Answer::Held(gate.clone(), good_reply()), PATIENT_TIMEOUT).await?;
    terminal_switched(&rig.state, true);
    let late = async {
        gate.entered.notified().await;
        assert_eq!(places(&rig.state), 1);
        rig.clock.store(answered, Ordering::SeqCst);
        gate.release.notify_one();
    };
    let (reply, ()) = timeout(HANG_GUARD, futures_util::future::join(confirm(&rig, &FIELDS), late)).await?;
    let shown = reply?;
    Ok((rig, shown))
}


#[tokio::test]
async fn a_late_answer_shortens_the_life_of_the_handle() -> TestResult {
    for (now, alive) in [(LAST_ALIVE, true), (DEAD_AT, false)] {
        let (rig, reply) = answered_at(ANSWERED_AT).await?;
        assert_eq!(reply.status, StatusCode::OK);
        let handle = handle_in(&reply.body).ok_or("none")?;
        assert_eq!(spent(&rig, &handle, now).is_some(), alive, "{now}");
    }
    let (rig, reply) = answered_at(DEAD_AT).await?;
    refused(&rig, &reply, StatusCode::BAD_GATEWAY, &[UNKNOWN], "too late");
    Ok(())
}


/// The web session ends during the call: the ticket is wiped and no handle is shown.
#[tokio::test]
async fn a_session_that_ends_during_the_call_gets_no_handle() -> TestResult {
    let gate = Arc::new(Gate::default());
    let rig = rig_timed(Answer::Held(gate.clone(), good_reply()), PATIENT_TIMEOUT).await?;
    terminal_switched(&rig.state, true);
    let gone = async {
        gate.entered.notified().await;
        web_ui::session::drop_session(&rig.state, &session_key(&rig.session));
        gate.release.notify_one();
    };
    let (reply, ()) = timeout(HANG_GUARD, futures_util::future::join(confirm(&rig, &FIELDS), gone)).await?;
    let shown = reply?;
    assert_eq!((shown.status, places(&rig.state)), (StatusCode::BAD_GATEWAY, 0));
    assert!(shown.body.contains(UNKNOWN) && !shown.body.contains("data-handle") && !shown.body.contains(MARKER));
    Ok(())
}


/// The browser that leaves takes its place with it, although the platform may still open the shell.
#[tokio::test]
async fn a_browser_that_leaves_during_the_call_frees_its_place() -> TestResult {
    let gate = Arc::new(Gate::default());
    let rig = rig_timed(Answer::Held(gate.clone(), good_reply()), PATIENT_TIMEOUT).await?;
    terminal_switched(&rig.state, true);
    let left = timeout(
        HANG_GUARD,
        futures_util::future::select(Box::pin(confirm(&rig, &FIELDS)), Box::pin(gate.entered.notified())),
    )
    .await?;
    assert!(matches!(left, futures_util::future::Either::Right(_)));
    assert_eq!(places(&rig.state), 1);
    drop(left);
    assert_eq!(places(&rig.state), 0);
    Ok(())
}


#[tokio::test]
async fn an_answer_that_is_not_this_terminal_gives_the_unknown_text() -> TestResult {
    let rig = rig_on(created(String::new())).await?;
    let good = good_reply();
    let short: String = TICKET.chars().skip(1).collect();
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    for answer in [
        opened_reply(OTHER_ID, TICKET, SECONDS_MAX, 1),
        opened_reply("", TICKET, SECONDS_MAX, 1),
        opened_reply(MARKER, TICKET, SECONDS_MAX, 1),
        opened_reply(ID, &short, SECONDS_MAX, 1),
        opened_reply(ID, &format!("{TICKET}A"), SECONDS_MAX, 1),
        opened_reply(ID, &format!("{short}+"), SECONDS_MAX, 1),
        opened_reply(ID, &format!("{short}B"), SECONDS_MAX, 1),
        opened_reply(ID, "", SECONDS_MAX, 1),
        opened_reply(ID, TICKET, 0, 1),
        opened_reply(ID, TICKET, 1, 0),
        opened_reply(ID, TICKET, SECONDS_MAX + 1, 1),
        opened_reply(ID, TICKET, 1, SECONDS_MAX + 1),
        good.replace("14400", &format!("\"{MARKER}\"")),
        good.replace("14400", "-1"),
        good.replace(&format!("\"{TICKET}\""), "7"),
        good.replace("attach_ticket", MARKER),
        good.replace('}', &format!(",\"attach_ticket\":\"{TICKET}\"}}")),
        format!("{good}{MARKER}"),
        MARKER.to_owned(),
        String::new(),
        format!("{good}{}", " ".repeat(REPLY_MAX + 1 - good.len())),
        format!("{good}{}", " ".repeat(MEBIBYTE)),
    ] {
        answer_with(&rig, created(answer.clone()));
        let what: String = answer.chars().take(REFERENCE_MAX).collect();
        refused(&rig, &confirm(&rig, &FIELDS).await?, StatusCode::BAD_GATEWAY, &[UNKNOWN], &what);
    }
    answer_with(&rig, Answer::Endless);
    refused(&rig, &confirm(&rig, &FIELDS).await?, StatusCode::BAD_GATEWAY, &[UNKNOWN], "endless");
    drop(guard);
    let logged = logged_text(&buffer);
    for words in [
        "terminal session",
        "terminal ticket",
        "terminal limits",
        "not valid JSON: data at line 1 column",
        "call=\"terminal_open\" outcome=\"Unknown\"",
    ] {
        assert!(logged.contains(words), "{words}: {logged}");
    }
    assert!(!logged.contains(MARKER) && !logged.contains(ID), "{logged}");
    for (longest, idle) in [(SECONDS_MAX, SECONDS_MAX), (1, 1)] {
        answer_with(&rig, created(opened_reply(ID, TICKET, longest, idle)));
        assert_eq!(confirm(&rig, &FIELDS).await?.status, StatusCode::OK, "{longest}");
    }
    Ok(())
}


/// The ticket and the handle are in no log of a good open either, and the parsed answer does not print its ticket.
#[tokio::test]
async fn the_ticket_and_the_handle_are_said_nowhere() -> TestResult {
    let rig = rig_on(created(good_reply())).await?;
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    let reply = confirm(&rig, &FIELDS).await?;
    drop(guard);
    let handle = handle_in(&reply.body).ok_or("none")?;
    let logged = logged_text(&buffer);
    assert!(!logged.contains(MARKER) && !logged.contains(&handle), "{logged}");
    assert!(!reply.body.contains(MARKER) && reply.body.matches(&handle).count() == 1);
    assert!(reply
        .headers
        .iter()
        .all(|(_, value)| !value.as_bytes().windows(HANDLE_CHARS).any(|part| part == handle.as_bytes())));
    assert!(!format!("{:?}", reply.headers).contains(MARKER));
    let parsed = opened_terminal(good_reply().as_bytes(), ID)?;
    assert!(!format!("{parsed:?}").contains(MARKER));
    let failure = opened_terminal(good_reply().replace("14400", "\"x\"").as_bytes(), ID)
        .err()
        .ok_or("accepted")?;
    assert!(!format!("{failure} {failure:?}").contains(MARKER));
    Ok(())
}


/// Each refusal frees its place at once: the loop makes far more of them than there are places.
#[tokio::test]
async fn each_refusal_of_the_platform_has_its_sentence_and_frees_its_place() -> TestResult {
    let rig = rig_on(created(String::new())).await?;
    let listed: Vec<&str> = OPEN_CODES.iter().map(|(code, _)| *code).collect();
    assert_eq!(listed, NAMED.map(|(code, _)| code));
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    for upstream in [StatusCode::FORBIDDEN, StatusCode::SERVICE_UNAVAILABLE] {
        for (code, reason) in NAMED {
            answer_with(&rig, refusal_of(upstream, code));
            let sentences: &[&str] = if code == "already_used" { &[USED] } else { &[reason, NONE_OPENED] };
            refused(&rig, &confirm(&rig, &FIELDS).await?, StatusCode::CONFLICT, sentences, code);
        }
        for code in MAY_HAVE_OPENED {
            answer_with(&rig, refusal_of(upstream, code));
            refused(&rig, &confirm(&rig, &FIELDS).await?, StatusCode::BAD_GATEWAY, &[UNKNOWN], code);
        }
    }
    drop(guard);
    assert!(!logged_text(&buffer).contains(MARKER));
    answer_with(&rig, created(good_reply()));
    assert_eq!(confirm(&rig, &FIELDS).await?.status, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn an_answer_cut_or_never_given_may_have_opened_a_terminal_and_is_not_asked_again() -> TestResult {
    let cut = "HTTP/1.1 201 Created\r\ncontent-length: 900\r\n\r\n{";
    let cut_refusal = "HTTP/1.1 409 Conflict\r\ncontent-length: 900\r\n\r\n{\"error\":{\"code\":\"already_used\"}}";
    for answer in ["", cut, cut_refusal] {
        let (rig, was_read) = one_shot_api(answer, false).await?;
        terminal_switched(&rig.state, true);
        let reply = timeout(HANG_GUARD, confirm(&rig, &FIELDS)).await??;
        refused(&rig, &reply, StatusCode::BAD_GATEWAY, &[UNKNOWN], answer);
        timeout(HANG_GUARD, was_read).await??;
    }
    let (silent, was_read) = one_shot_api("", true).await?;
    terminal_switched(&silent.state, true);
    let deadline = async {
        timeout(HANG_GUARD, was_read).await??;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(API_TIMEOUT + 1)).await;
        tokio::time::resume();
        Ok::<(), TestError>(())
    };
    let (reply, reached) = tokio::join!(confirm(&silent, &FIELDS), deadline);
    reached?;
    refused(&silent, &reply?, StatusCode::BAD_GATEWAY, &[UNKNOWN], "silent");
    Ok(())
}


#[tokio::test]
async fn a_call_that_never_left_opened_nothing() -> TestResult {
    let held = TcpSocket::new_v4()?;
    held.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    let idle = tokio::spawn(std::future::ready(()));
    let dead = rig_at(format!("http://{}/", held.local_addr()?), API_TIMEOUT, shared_with(Answer::Silent), idle).await?;
    terminal_switched(&dead.state, true);
    let unreachable = ["The platform cannot be reached.", NONE_OPENED];
    refused(&dead, &confirm(&dead, &FIELDS).await?, StatusCode::CONFLICT, &unreachable, "dead");
    let full = rig_on(created(good_reply())).await?;
    full.state.api.load_full().permits.close();
    let busy = ["Too many pages are being read at once. Wait, then try again.", NONE_OPENED];
    refused(&full, &confirm(&full, &FIELDS).await?, StatusCode::CONFLICT, &busy, "full");
    assert_eq!(calls(&full), []);
    Ok(())
}


#[tokio::test]
async fn an_api_401_ends_the_session() -> TestResult {
    let rig = rig_on(refusal_of(StatusCode::UNAUTHORIZED, "already_used")).await?;
    let reply = confirm(&rig, &FIELDS).await?;
    assert_eq!((reply.status, header(&reply, "location")), (StatusCode::SEE_OTHER, "/login"));
    let after = send(&rig, "GET", &shot(&rig, "/terminal"), Body::empty()).await?;
    assert_eq!((after.status, places(&rig.state)), (StatusCode::SEE_OTHER, 0));
    Ok(())
}


/// The parts between two marks of a source, one for each place.
fn quoted<'text>(source: &'text str, before: &str, after: &str) -> Vec<&'text str> {
    source
        .lines()
        .filter_map(|line| line.trim().strip_prefix(before)?.strip_suffix(after))
        .collect()
}


/// The stand-in is held to the source of the platform: a new code, field, limit or route there turns this red.
#[test]
fn the_stand_in_answers_like_the_platform() -> TestResult {
    let (_, decision) = PLATFORM_DECISION.split_once("pub enum OpenRefusal {").ok_or("no decision")?;
    let (words, _) = decision.split_once("\n}\n").ok_or("no end")?;
    let refusals = quoted(words, "#[error(\"", "\")]");
    let codes: Vec<&str> = [
        quoted(PLATFORM_ROUTE, "code: \"", "\","),
        quoted(PLATFORM_SHARED, "code: \"", "\","),
        refusals.clone(),
    ]
    .concat();
    assert!(codes.contains(&"publish_unconfirmed") && codes.contains(&"not_found") && codes.contains(&"mfa_expired"));
    assert_eq!(refusals.len(), words.matches("#[error").count());
    for code in codes {
        assert!(NAMED.iter().any(|(known, _)| *known == code) != MAY_HAVE_OPENED.contains(&code), "{code}");
    }
    assert!(PLATFORM_ROUTE.contains(&format!("pub const OPEN_PATH: &str = \"{OPEN_CALL}\";")));
    assert!(PLATFORM_ROUTE.contains("(StatusCode::CREATED, Json(view))"));
    let (_, after) = PLATFORM_REPLY.split_once("pub struct OpenedView {").ok_or("no reply")?;
    let (inside, _) = after.split_once('}').ok_or("no end")?;
    let declared: BTreeSet<&str> = inside
        .lines()
        .filter_map(|line| line.trim().strip_prefix("pub ")?.split_once(':').map(|(name, _)| name))
        .collect();
    let played: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&good_reply())?;
    assert_eq!(played.keys().map(String::as_str).collect::<BTreeSet<_>>(), declared);
    Ok(())
}


/// The grammar without a decoder accepts exactly what the platform's own decoder accepts.
#[test]
fn a_ticket_has_the_grammar_of_the_platform() -> TestResult {
    let stem: String = TICKET.chars().take(TICKET_CHARS - 1).collect();
    let platform = |ticket: &str| ticket.len() == TICKET_CHARS && BASE64URL_NOPAD.decode(ticket.as_bytes()).is_ok();
    let mut accepted = 0;
    for ticket in [stem.clone(), format!("{TICKET}A"), format!("{TICKET}AAAAAAAA"), String::new()] {
        assert!(!valid_attach_ticket(&ticket) && !platform(&ticket), "{ticket:?}");
    }
    for code in 0..=u8::MAX {
        for ticket in [
            format!("{stem}{}", char::from(code)),
            format!("{}{}", char::from(code), TICKET.chars().skip(1).collect::<String>()),
        ] {
            assert_eq!(valid_attach_ticket(&ticket), platform(&ticket), "{ticket:?}");
            accepted += usize::from(platform(&ticket));
        }
    }
    const LAST_CHARACTERS: usize = 16;
    const FIRST_CHARACTERS: usize = 64;
    assert_eq!(accepted, LAST_CHARACTERS + FIRST_CHARACTERS);
    Ok(())
}


/// The ends no byte says.
const OF_THE_SCRIPT: [&str; 4] = ["general", "refused", "lost", "flood"];


#[test]
fn the_page_has_a_hidden_line_for_each_end_and_no_other() -> TestResult {
    let platform: Vec<String> = PLATFORM_WIRE
        .lines()
        .filter_map(|line| line.strip_prefix("pub const REASON_")?.split_once("u8 = 0x")?.1.strip_suffix(';'))
        .map(str::to_owned)
        .collect();
    let own = [REASON_SLOW_CLIENT, REASON_SESSION_ENDED].map(|byte| format!("{byte:02x}"));
    let expected: Vec<String> = platform.into_iter().chain(own).chain(OF_THE_SCRIPT.map(str::to_owned)).collect();
    assert_eq!(TERMINAL_ENDS.map(|(end, _)| end.to_owned()).to_vec(), expected);
    assert!(!expected.contains(&format!("{REASON_UNKNOWN:02x}")));
    for language in [Language::English, Language::French] {
        let page = page_with(language, "srv-1");
        let mut sentences = BTreeSet::new();
        for (end, key) in TERMINAL_ENDS {
            let sentence = text(language, key);
            let line = maud::html! { div class="notice" id=(format!("terminal-end-{end}")) data-end hidden { (sentence) } }.0;
            assert_eq!(page.matches(&line).count(), 1, "{end}: {page}");
            sentences.insert(sentence);
        }
        assert_eq!(page.matches("data-end").count(), TERMINAL_ENDS.len());
        assert!(sentences.len() == TERMINAL_ENDS.len() && !sentences.contains(MISSING_TEXT));
    }
    Ok(())
}


pub fn page_with(language: Language, asset: &str) -> String {
    let view = TerminalView {
        asset,
        session_id: ID,
        max_seconds: 1,
        idle_seconds: 1,
        handle: ID,
    };
    opened_page(language, menu("csrf"), &view).0
}


/// The grammar refuses markup before the page is made: the page itself must hold without it.
#[test]
fn markup_in_the_machine_is_text_on_the_page() -> TestResult {
    let page = page_with(Language::English, MARKUP);
    assert!(!page.contains("<script>") && page.contains(&format!("<h1>Machine asked for: {ESCAPED}</h1>")));
    Ok(())
}


#[test]
fn every_sentence_exists_in_both_languages_and_none_says_order() -> TestResult {
    for language in [Language::English, Language::French] {
        for (code, key) in OPEN_CODES {
            let shown = open_failure_markup(language, web_ui::orders::OrderFailure::Named(key)).0;
            assert!(!shown.contains(MISSING_TEXT), "{code}");
            assert!(
                !shown.to_lowercase().contains("order") && !shown.to_lowercase().contains("ordre"),
                "{shown}"
            );
        }
        let unknown = open_failure_markup(language, web_ui::orders::OrderFailure::Unknown).0;
        assert!(!unknown.contains(MISSING_TEXT) && unknown.contains("/remote-shell"));
        assert!(!page_with(language, "srv-1").contains(MISSING_TEXT));
    }
    Ok(())
}
