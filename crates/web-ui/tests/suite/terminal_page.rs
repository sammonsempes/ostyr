use crate::flows::{capture_logs, logged_text, LogBuffer};
use crate::harness::{menu, terminal_switched};
use crate::orders::one_shot_api;
use crate::step_up::{
    answer_with, begun, calls, completed, open, rig, rig_at, rig_timed, send, shared_with, shot, Answer, Call, Reply, Rig, Shot, DIGEST, ID, MARKER,
    TOKEN,
};
use crate::types::{TestError, TestResult};
use axum::body::Body;
use axum::http::StatusCode;
use futures_util::future::join_all;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpSocket;
use tokio::time::timeout;
use web_ui::model::Language;
use web_ui::pages::step_up_page;
use web_ui::session::find_session;
use web_ui::terminal_page::{shell_summary, SHELL_CODES};
use web_ui::types::Form;


const CONFIRM: &str = "/step-up/shell";


const PAGE: &str = "/terminal";


const REQUEST_PATH: &str = "/access-requests/shell";


const ASSET: &str = "srv-1.lan";


const REFERENCE: &str = "CHG-9";


const FIELDS: [(&str, &str); 2] = [("asset", ASSET), ("ticket", REFERENCE)];


const BODY: &str = "{\"asset\":\"srv-1.lan\",\"ticket\":\"CHG-9\"}";


const NOT_OPENED: &str = "<div class=\"notice\">The request was not confirmed. No terminal was opened.</div>";


const CSP_PLAIN: &str = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";


const CSP_SCRIPT: &str =
    "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'; script-src 'self'; connect-src 'self'";


const EVIL: &str = "https://evil.example";


const MARKUP: &str = "\"><script>alert(1)</script>";


const ESCAPED: &str = "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;";


const REFERENCE_MAX: usize = 128;


const REPLY_MAX: usize = 4_096;


const MEBIBYTE: usize = 1_048_576;


const API_TIMEOUT: u64 = 5;


/// Ten calls share four connections, on a loaded host too.
const PATIENT_TIMEOUT: u64 = 60;


const AT_ONCE: usize = 10;


const HANG_GUARD: Duration = Duration::from_secs(120);


/// The routes and the types of the platform that the stand-in plays.
const PLATFORM_ROUTES: &str = include_str!("../../../remote-shell/src/access_api.rs");


const PLATFORM_TYPES: &str = include_str!("../../../remote-shell/src/access_api_model.rs");


fn created_reply(id: &str) -> String {
    format!("{{\"request_id\":\"{id}\",\"created_at\":\"2026-12-27T08:00:00Z\",\"expires_at\":\"2026-12-27T08:15:00Z\"}}")
}


fn created(text: String) -> Answer {
    Answer::Text(StatusCode::CREATED, text)
}


fn refusal_of(status: StatusCode, code: &str) -> Answer {
    Answer::Text(status, format!("{{\"error\":{{\"code\":\"{code}\",\"message\":\"{MARKER}\"}}}}"))
}


async fn rig_on(answer: Answer) -> Result<Rig, TestError> {
    let made = rig(answer).await?;
    terminal_switched(&made.state, true);
    Ok(made)
}


fn body_of(csrf: &str, fields: &[(&str, &str)]) -> Body {
    Body::from(
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf", csrf)
            .extend_pairs(fields)
            .finish(),
    )
}


async fn ask(rig: &Rig, fields: &[(&str, &str)]) -> Result<Reply, TestError> {
    send(rig, "POST", &shot(rig, CONFIRM), body_of(&rig.csrf, fields)).await
}


async fn read(rig: &Rig, path: &str) -> Result<Reply, TestError> {
    send(rig, "GET", &shot(rig, path), Body::empty()).await
}


fn in_french(rig: &Rig, path: &str) -> Shot {
    let mut asked = shot(rig, path);
    asked.cookies.push("__Host-ostyr_lang=fr".to_owned());
    asked
}


fn header<'reply>(reply: &'reply Reply, name: &str) -> &'reply str {
    reply.headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("none")
}


fn asked_call() -> Call {
    Call {
        method: "POST".to_owned(),
        path: REQUEST_PATH.to_owned(),
        authorization: Some(format!("Bearer {TOKEN}")),
        forwarded: Some("for=192.0.2.7".to_owned()),
        body: BODY.to_owned(),
    }
}


/// No page to confirm, the general sentence, and nothing the platform wrote.
fn refused(reply: &Reply, status: StatusCode, reason: Option<&str>, what: &str) {
    assert_eq!(reply.status, status, "{what}");
    assert!(reply.body.contains(NOT_OPENED), "{what}: {}", reply.body);
    let named = reason.map(|sentence| format!("<div class=\"notice\">{sentence}</div>"));
    assert!(named.is_none_or(|line| reply.body.contains(&line)), "{what}: {}", reply.body);
    assert_eq!(
        reply.body.matches("class=\"notice\"").count(),
        1 + usize::from(reason.is_some()),
        "{what}"
    );
    assert!(!reply.body.contains(MARKER) && !reply.body.contains("step-up-confirm"), "{what}");
    assert!(reply.body.contains("Back to Terminal"), "{what}");
    assert!(FIELDS.iter().all(|(_, value)| reply.body.contains(&format!("value=\"{value}\""))));
}


#[tokio::test]
async fn the_form_asks_for_a_machine_and_a_ticket_and_reads_nothing_from_its_address() -> TestResult {
    let rig = rig_on(created(created_reply(ID))).await?;
    let page = read(&rig, PAGE).await?;
    assert_eq!((page.status, header(&page, "content-security-policy")), (StatusCode::OK, CSP_PLAIN));
    for part in [
        "<h1>Terminal</h1><div>This opens a terminal on one machine.",
        "<form method=\"post\" action=\"/step-up/shell\">",
        "name=\"asset\" required",
        "name=\"ticket\" required",
        "<form method=\"get\" action=\"/remote-shell\" class=\"go\"><button type=\"submit\">Remote shell sessions</button></form>",
    ] {
        assert!(page.body.contains(part), "{part}: {}", page.body);
    }
    assert!(!page.body.contains("<script"));
    for name in ["asset", "ticket"] {
        let blank = format!("name=\"{name}\" required maxlength=\"128\" value=\"\">");
        assert!(page.body.contains(&blank), "{blank}: {}", page.body);
    }
    let filled = read(&rig, "/terminal?asset=srv-9&ticket=CHG-9&request_id=x&done=saved").await?;
    assert_eq!((filled.status, &filled.body), (StatusCode::OK, &page.body));
    let french = send(&rig, "GET", &in_french(&rig, PAGE), Body::empty()).await?;
    assert!(french.body.contains("Cette page ouvre un terminal sur une machine.") && !french.body.contains("???"));
    assert_eq!(calls(&rig), []);
    Ok(())
}


#[tokio::test]
async fn the_confirmation_names_the_machine_the_ticket_and_the_act_and_has_no_digest() -> TestResult {
    let rig = rig_on(created(created_reply(ID))).await?;
    let reply = ask(&rig, &FIELDS).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(header(&reply, "content-security-policy"), CSP_SCRIPT);
    assert_eq!(header(&reply, "cache-control"), "no-store");
    let rows = "<table><tr><th>Machine</th><td>srv-1.lan</td></tr><tr><th>Ticket</th><td>CHG-9</td></tr>\
                <tr><th>Action</th><td>Open a terminal as ostyr-shell, an ordinary account</td></tr></table>";
    assert!(reply.body.contains(rows), "{}", reply.body);
    assert!(!reply.body.contains("Digest") && !reply.body.contains("name=\"digest\""));
    assert!(reply
        .body
        .contains(&format!("data-kind=\"shell\" data-id=\"{ID}\" data-csrf=\"{}\"", rig.csrf)));
    let hidden = format!(
        "<form method=\"post\" action=\"/terminal/open\" id=\"step-up-form\" hidden><input type=\"hidden\" name=\"csrf\" value=\"{}\">\
         <input type=\"hidden\" name=\"request_id\" value=\"{ID}\"><input type=\"hidden\" name=\"asset\" value=\"srv-1.lan\">\
         <input type=\"hidden\" name=\"ticket\" value=\"CHG-9\"></form><script src=\"/step-up.js\"></script></main>",
        rig.csrf
    );
    assert!(reply.body.contains(&hidden), "{}", reply.body);
    assert_eq!(reply.body.matches("<script").count(), 1);
    assert_eq!(calls(&rig), [asked_call()]);
    let french = send(&rig, "POST", &in_french(&rig, CONFIRM), body_of(&rig.csrf, &FIELDS)).await?;
    assert!(french.body.contains("<td>Ouvrir un terminal sous ostyr-shell, un compte ordinaire</td>"));
    assert!(french.status == StatusCode::OK && !french.body.contains("???"));
    Ok(())
}


/// A field the browser adds goes nowhere; of a name given twice the page shows the value that was sent.
#[tokio::test]
async fn only_the_two_fields_leave_and_what_is_shown_is_what_was_sent() -> TestResult {
    let rig = rig_on(created(created_reply(ID))).await?;
    let extra = [
        ("asset", "srv-0"),
        ("asset", ASSET),
        ("ticket", REFERENCE),
        ("tenant", "b"),
        ("requester", "bob"),
        ("request_id", DIGEST),
        ("digest", DIGEST),
        ("kind", "deployment"),
    ];
    let reply = ask(&rig, &extra).await?;
    assert!(reply.body.contains("<td>srv-1.lan</td>") && !reply.body.contains("srv-0") && !reply.body.contains(DIGEST));
    assert_eq!(calls(&rig), [asked_call()]);
    Ok(())
}


#[tokio::test]
async fn a_bad_field_is_named_and_the_platform_is_not_asked() -> TestResult {
    let rig = rig_on(created(created_reply(ID))).await?;
    let long = "a".repeat(REFERENCE_MAX + 1);
    for (name, label) in [("asset", "Machine"), ("ticket", "Ticket")] {
        for value in ["", "-x", "srv 1", "srv\n1", "srv\u{e9}", "a;id", "$(id)", MARKUP, long.as_str()] {
            let fields = FIELDS.map(|(known, good)| (known, if known == name { value } else { good }));
            let reply = ask(&rig, &fields).await?;
            assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{name} {value}");
            assert_eq!(header(&reply, "content-security-policy"), CSP_SCRIPT);
            assert!(
                reply.body.contains(&format!("<div class=\"notice\">{label}: at most 128 characters:")),
                "{name} {value}"
            );
            assert!(
                !reply.body.contains("step-up-confirm") && !reply.body.contains("<script"),
                "{name} {value}"
            );
        }
        let missing: Vec<(&str, &str)> = FIELDS.into_iter().filter(|(known, _)| *known != name).collect();
        assert_eq!(ask(&rig, &missing).await?.status, StatusCode::BAD_REQUEST);
    }
    assert_eq!(calls(&rig), []);
    let widest = "a".repeat(REFERENCE_MAX);
    let reply = ask(&rig, &[("asset", &widest), ("ticket", &widest)]).await?;
    assert_eq!(
        (reply.status, reply.body.matches(&format!("<td>{widest}</td>")).count()),
        (StatusCode::OK, FIELDS.len())
    );
    Ok(())
}


/// The bad token comes with bad fields: the token is judged first.
#[tokio::test]
async fn a_post_without_the_session_or_its_token_asks_nothing() -> TestResult {
    let rig = rig_on(created(created_reply(ID))).await?;
    let (_, foreign) = open(&rig.state, "bob")?;
    for token in ["", "x", foreign.as_str()] {
        for fields in [FIELDS, [("asset", "-"), ("ticket", "-")]] {
            let reply = send(&rig, "POST", &shot(&rig, CONFIRM), body_of(token, &fields)).await?;
            assert_eq!(reply.status, StatusCode::FORBIDDEN, "{token}");
        }
    }
    for cookies in [Vec::new(), vec!["__Host-ostyr_session=unknown".to_owned()]] {
        for (method, path) in [("POST", CONFIRM), ("GET", PAGE)] {
            let anonymous = Shot {
                cookies: cookies.clone(),
                ..shot(&rig, path)
            };
            let reply = send(&rig, method, &anonymous, body_of(&rig.csrf, &FIELDS)).await?;
            assert_eq!((reply.status, header(&reply, "location")), (StatusCode::SEE_OTHER, "/login"), "{path}");
        }
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}


/// The sentence of each refusal that has one.
const NAMED: [(&str, &str); 8] = [
    (
        "identity_refused",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    ),
    (
        "forbidden",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    ),
    (
        "mfa_enrolment_required",
        "Your account has no access to this page. Ask the Ostyr administrator for this right.",
    ),
    (
        "too_many",
        "Too many requests are open or were made today, or the platform is busy. Wait, then try again.",
    ),
    ("bad_request", "The platform refused one of the values."),
    ("busy", "The platform is busy. Wait, then try again."),
    ("too_many_requests", "The platform is busy. Wait, then try again."),
    ("unavailable", "The service is not available. Try again later."),
];


/// Codes of the same routes of the platform that have the general sentence alone, and codes it does not have.
const GENERAL: [&str; 9] = [
    "payload_too_large",
    "internal",
    "not_found",
    "self_approval",
    "already_approved",
    "internal_error",
    "Too_many",
    "too_many ",
    "",
];


#[tokio::test]
async fn each_refusal_of_the_platform_has_its_text_and_none_of_its_own_words() -> TestResult {
    let rig = rig_on(created(String::new())).await?;
    let listed: Vec<&str> = SHELL_CODES.iter().map(|(code, _)| *code).collect();
    assert_eq!(listed, NAMED.map(|(code, _)| code));
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    for upstream in [
        StatusCode::BAD_REQUEST,
        StatusCode::FORBIDDEN,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::SERVICE_UNAVAILABLE,
    ] {
        for (code, reason) in NAMED {
            answer_with(&rig, refusal_of(upstream, code));
            let status = if reason.contains("no access") {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::CONFLICT
            };
            refused(&ask(&rig, &FIELDS).await?, status, Some(reason), code);
        }
        for code in GENERAL.into_iter().chain([MARKER]) {
            answer_with(&rig, refusal_of(upstream, code));
            refused(&ask(&rig, &FIELDS).await?, StatusCode::BAD_GATEWAY, None, code);
        }
    }
    drop(guard);
    let logged = logged_text(&buffer);
    assert!(
        logged.contains("call=\"request\" outcome=\"Unknown\"") && !logged.contains(MARKER),
        "{logged}"
    );
    Ok(())
}


/// The stand-in is held to the source of the platform: a new code, field or route there turns this red.
#[test]
fn the_stand_in_answers_like_the_platform() -> TestResult {
    let codes: Vec<&str> = PLATFORM_ROUTES
        .lines()
        .filter_map(|line| line.trim().strip_prefix("code: \"")?.strip_suffix("\","))
        .collect();
    assert!(codes.contains(&"too_many") && codes.contains(&"internal"));
    for code in codes {
        assert!(NAMED.iter().any(|(known, _)| *known == code) || GENERAL.contains(&code), "{code}");
    }
    assert!(PLATFORM_ROUTES.contains(&format!("pub const SHELL_PATH: &str = \"{REQUEST_PATH}\";")));
    assert!(PLATFORM_ROUTES.contains("(StatusCode::CREATED, Json(view))"));
    for (name, text) in [("CreatedView", created_reply(ID)), ("CreateBody", BODY.to_owned())] {
        let (_, after) = PLATFORM_TYPES.split_once(&format!("pub struct {name} {{")).ok_or(name)?;
        let (inside, _) = after.split_once('}').ok_or(name)?;
        let mut declared: Vec<&str> = inside
            .lines()
            .filter_map(|line| line.trim().strip_prefix("pub ")?.strip_suffix(": String,"))
            .collect();
        declared.sort_unstable();
        let played: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&text)?;
        assert_eq!(played.keys().collect::<Vec<_>>(), declared, "{name}");
    }
    Ok(())
}


#[tokio::test]
async fn a_success_of_another_shape_gives_no_page_to_confirm() -> TestResult {
    let rig = rig_on(created(String::new())).await?;
    let good = created_reply(ID);
    let short: String = ID.chars().skip(1).collect();
    for text in [
        created_reply(&short),
        created_reply(&format!("{ID}0")),
        created_reply(&ID.to_uppercase()),
        created_reply(&ID.replacen('a', "g", 1)),
        created_reply(""),
        created_reply("../../x"),
        created_reply(MARKER),
        good.replace(&format!("\"{ID}\""), "7"),
        good.replace("\"request_id\"", "\"other\""),
        "<html>".to_owned(),
        String::new(),
        format!("{good}{}", " ".repeat(REPLY_MAX + 1 - good.len())),
        format!("{good}{}", " ".repeat(MEBIBYTE)),
    ] {
        answer_with(&rig, created(text.clone()));
        let what: String = text.chars().take(REFERENCE_MAX).collect();
        refused(&ask(&rig, &FIELDS).await?, StatusCode::BAD_GATEWAY, None, &what);
    }
    answer_with(&rig, Answer::Endless);
    refused(&ask(&rig, &FIELDS).await?, StatusCode::BAD_GATEWAY, None, "endless");
    answer_with(&rig, created(format!("{good}{}", " ".repeat(REPLY_MAX - good.len()))));
    assert_eq!(ask(&rig, &FIELDS).await?.status, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn an_answer_cut_or_never_given_opened_nothing_and_is_not_asked_again() -> TestResult {
    let cut = "HTTP/1.1 201 Created\r\ncontent-length: 900\r\n\r\n{";
    for answer in ["", cut] {
        let (rig, was_read) = one_shot_api(answer, false).await?;
        terminal_switched(&rig.state, true);
        refused(&timeout(HANG_GUARD, ask(&rig, &FIELDS)).await??, StatusCode::BAD_GATEWAY, None, answer);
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
    let (reply, reached) = tokio::join!(ask(&silent, &FIELDS), deadline);
    reached?;
    refused(&reply?, StatusCode::BAD_GATEWAY, None, "silent");
    Ok(())
}


#[tokio::test]
async fn a_call_that_never_left_says_why() -> TestResult {
    let held = TcpSocket::new_v4()?;
    held.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    let idle = tokio::spawn(std::future::ready(()));
    let dead = rig_at(format!("http://{}/", held.local_addr()?), API_TIMEOUT, shared_with(Answer::Silent), idle).await?;
    terminal_switched(&dead.state, true);
    refused(
        &ask(&dead, &FIELDS).await?,
        StatusCode::CONFLICT,
        Some("The platform cannot be reached."),
        "dead",
    );
    let full = rig_on(created(created_reply(ID))).await?;
    full.state.api.load_full().permits.close();
    let busy = "Too many pages are being read at once. Wait, then try again.";
    refused(&ask(&full, &FIELDS).await?, StatusCode::CONFLICT, Some(busy), "full");
    assert_eq!(calls(&full), []);
    Ok(())
}


#[tokio::test]
async fn an_api_401_ends_the_session() -> TestResult {
    let rig = rig_on(refusal_of(StatusCode::UNAUTHORIZED, "unauthorized")).await?;
    let reply = ask(&rig, &FIELDS).await?;
    assert_eq!((reply.status, header(&reply, "location")), (StatusCode::SEE_OTHER, "/login"));
    assert_eq!(read(&rig, PAGE).await?.status, StatusCode::SEE_OTHER);
    Ok(())
}


/// Each kind of the table goes to its own two addresses of the platform, and what is no kind goes nowhere.
#[tokio::test]
async fn the_proxies_reach_the_two_addresses_of_the_kind_and_no_other() -> TestResult {
    let rig = rig_on(created(String::new())).await?;
    for (kind, base) in [
        ("shell", "shell"),
        ("deployment", "deployment"),
        ("update", "command/update"),
        ("change_policy", "command/change_policy"),
    ] {
        for (part, text) in [("begin", begun()), ("complete", completed(ID))] {
            answer_with(&rig, Answer::Text(StatusCode::OK, text));
            let reply = send(&rig, "POST", &shot(&rig, &format!("/step-up/{kind}/{ID}/{part}")), Body::from("{}")).await?;
            assert_eq!(reply.status, StatusCode::OK, "{kind} {part}");
            let last = calls(&rig).pop().ok_or("no call")?;
            assert_eq!(last.path, format!("/access-requests/{base}/{ID}/step-up/{part}"));
        }
    }
    let before = calls(&rig).len();
    for path in [
        format!("/step-up/Shell/{ID}/begin"),
        format!("/step-up/shell//{ID}/begin"),
        format!("/step-up/shell%2F/{ID}/begin"),
        format!("/step-up/../{ID}/begin"),
        format!("/step-up/%2e%2e/{ID}/begin"),
        format!("/step-up/desktop/{ID}/begin"),
        format!("/step-up/shell/{}/begin", ID.to_uppercase()),
        "/step-up/shell/pending/begin".to_owned(),
    ] {
        assert_eq!(
            send(&rig, "POST", &shot(&rig, &path), Body::empty()).await?.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    assert_eq!(calls(&rig).len(), before);
    answer_with(&rig, refusal_of(StatusCode::NOT_FOUND, "not_found"));
    let foreign = send(&rig, "POST", &shot(&rig, &format!("/step-up/shell/{ID}/begin")), Body::empty()).await?;
    assert_eq!(
        (foreign.status, foreign.body.as_str()),
        (StatusCode::NOT_FOUND, "{\"error\":\"refused\"}")
    );
    Ok(())
}


/// Off: the session is judged first, then the setting, before the form and its token.
#[tokio::test]
async fn without_an_origin_the_two_addresses_do_not_exist_and_nothing_leads_there() -> TestResult {
    let rig = rig(created(created_reply(ID))).await?;
    let link = "action=\"/terminal\"";
    let good = body_of(&rig.csrf, &FIELDS);
    let posted = send(&rig, "POST", &shot(&rig, CONFIRM), good).await?;
    let untokened = send(&rig, "POST", &shot(&rig, CONFIRM), body_of("x", &[("asset", "-")])).await?;
    for reply in [&posted, &untokened, &read(&rig, PAGE).await?] {
        assert_eq!(reply.status, StatusCode::NOT_FOUND);
        assert!(!reply.body.contains(link) && !reply.body.contains("Back to"), "{}", reply.body);
        assert!(reply.body.contains("action=\"/\""));
    }
    let anonymous = Shot {
        cookies: Vec::new(),
        ..shot(&rig, PAGE)
    };
    let nobody = send(&rig, "GET", &anonymous, Body::empty()).await?;
    assert_eq!((nobody.status, header(&nobody, "location")), (StatusCode::SEE_OTHER, "/login"));
    assert!(!read(&rig, "/orders").await?.body.contains(link));
    assert_eq!(calls(&rig), []);
    terminal_switched(&rig.state, true);
    assert_eq!(read(&rig, PAGE).await?.status, StatusCode::OK);
    assert!(read(&rig, "/orders").await?.body.contains(link));
    assert_eq!(ask(&rig, &FIELDS).await?.status, StatusCode::OK);
    terminal_switched(&rig.state, false);
    assert_eq!(read(&rig, PAGE).await?.status, StatusCode::NOT_FOUND);
    Ok(())
}


#[tokio::test]
async fn the_menu_settings_know_the_terminal() -> TestResult {
    let rig = rig(refusal_of(StatusCode::FORBIDDEN, "forbidden")).await?;
    let page = Arc::new(vec![PAGE.to_owned()]);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("cookie", format!("__Host-ostyr_session={}", rig.session).parse()?);
    let hidden = || find_session(&rig.state, &headers).map(|principal| principal.hidden.as_ref().clone());
    rig.state.hidden_links.store(Arc::new(vec!["/backups".to_owned()]));
    assert_eq!(hidden(), Some(vec!["/backups".to_owned(), PAGE.to_owned()]));
    terminal_switched(&rig.state, true);
    assert_eq!(hidden(), Some(vec!["/backups".to_owned()]));
    rig.state.hidden_links.store(page.clone());
    let shown = read(&rig, PAGE).await?;
    assert!(shown.status == StatusCode::OK && !shown.body.contains("action=\"/terminal\""));
    rig.state.absent_pages.store(page);
    let absent = ask(&rig, &FIELDS).await?;
    assert_eq!(absent.status, StatusCode::FORBIDDEN);
    assert!(absent.body.contains("This page is not switched on.") && !absent.body.contains("has no access"));
    Ok(())
}


/// A reload of the confirmation page is another request; nothing is opened by any of them.
#[tokio::test]
async fn each_post_is_one_request_of_its_own() -> TestResult {
    let rig = rig_timed(created(created_reply(ID)), PATIENT_TIMEOUT).await?;
    terminal_switched(&rig.state, true);
    let replies = join_all((0..AT_ONCE).map(|_| ask(&rig, &FIELDS))).await;
    for reply in replies {
        assert_eq!(reply?.status, StatusCode::OK);
    }
    assert_eq!(calls(&rig), vec![asked_call(); AT_ONCE]);
    Ok(())
}


/// The grammar refuses markup before the page is made: the page itself must hold without it.
#[test]
fn markup_in_the_two_values_is_text_on_the_page() -> TestResult {
    let form: Form = ["asset", "ticket"].map(|name| (name.to_owned(), MARKUP.to_owned())).into();
    let summary = shell_summary(Language::English, &form, ID.to_owned());
    let body = step_up_page(Language::English, menu("csrf"), &summary)?.0;
    assert!(!body.contains("<script>alert"));
    assert_eq!(body.matches(&format!("<td>{ESCAPED}</td>")).count(), FIELDS.len());
    assert_eq!(body.matches(&format!("value=\"{ESCAPED}\"")).count(), FIELDS.len());
    Ok(())
}


/// A page of another site has the cookie at best, never the token; the addresses take a POST and a GET of their own only.
#[tokio::test]
async fn another_site_and_another_method_ask_nothing() -> TestResult {
    let rig = rig_on(created(created_reply(ID))).await?;
    let bare = Body::from("asset=srv-1.lan&ticket=CHG-9");
    let foreign = axum::http::Request::builder()
        .method("POST")
        .uri(CONFIRM)
        .header("cookie", format!("__Host-ostyr_session={}", rig.session))
        .header("origin", EVIL)
        .header("referer", EVIL)
        .extension(axum::extract::ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1)))
        .body(bare)?;
    let answer = tower::ServiceExt::oneshot(rig.router.clone(), foreign).await?;
    assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    assert!(answer.headers().get("access-control-allow-origin").is_none());
    for (method, path) in [
        ("GET", CONFIRM),
        ("PUT", CONFIRM),
        ("DELETE", CONFIRM),
        ("OPTIONS", CONFIRM),
        ("POST", PAGE),
    ] {
        let reply = send(&rig, method, &shot(&rig, path), body_of(&rig.csrf, &FIELDS)).await?;
        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
    }
    assert_eq!(calls(&rig), []);
    Ok(())
}
