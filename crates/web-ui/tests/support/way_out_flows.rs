use super::{
    assert_hardened, assert_headers, csrf_of, encoded, requests_of, set_conflict, set_mode, write_form, writes_of, LIMITS, LOGIN_COOKIE,
    MANY_ATTEMPTS, SESSION_COOKIE,
};
use crate::harness::{
    fire, get, get_with, harness, harness_custom, location_of, login_body, login_csrf, post_form, post_login, set_cookie_of, sign_in,
    terminal_switched, without_tokens, Harness, Reply, Req,
};
use crate::stub::{id_of, Mode, DESKTOP_CREATED_ID, LEAK};
use crate::types::TestResult;
use axum::http::StatusCode;
use core_auth::random::os_random;
use secrecy::SecretString;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use web_ui::api::{MAX_COMMENT_CHARS, RUN_CHANGED_KEY};
use web_ui::error::ApiFailure;
use web_ui::forms::{
    action_spec, choice, faults_of, form_markup, text_lost, Control, Draft, FormField, FormSpec, CLOSE_FORM, COMMENT_FORM, DESKTOP_FORM, EVENTS_FORM,
    LEASE_AT_FORM, LEASE_MAC_FORM, LINK_FORM, OBSERVABLE_FORM, POST, POSTURE_FORM, REOPEN_FORM, REPORT_FORM, SEARCH_FORM, SHELL_FORM, START_FORM,
    STATE_FORM, STATUS_FORM, TRIAGE_CHOICES, TRIAGE_FORM,
};
use web_ui::model::{Language, Principal, WebLimits};
use web_ui::orders::{POLICY_FORM, UPDATE_FORM};
use web_ui::pages::{NAV, PASSKEY_OUTCOMES, PASSKEY_SCRIPT};
use web_ui::passkey::refusal_status;
use web_ui::routes::{posture_failure, CSP, LOGIN_CSP, LOGIN_CSP_PATHS};
use web_ui::strings::{text, MISSING_TEXT};
use web_ui::terminal::TERMINAL_PATH;
use web_ui::terminal_page::TERMINAL_FORM;
use web_ui::types::Form;
use web_ui::way_out::{list_of, location_value, object_address, object_of, parent_of, redirect_to, ObjectPage, Refusal, DONE_WORDS, OBJECT_ROUTES};


const ROUTES_SOURCE: &str = include_str!("../../src/routes.rs");


/// The writes that answer with the page of their object.
const REDIRECTED: [&str; 8] = [
    "/alerts/{id}/triage",
    "/cases/{id}/action",
    "/cases/{id}/comment",
    "/cases/{id}/alerts",
    "/cases/{id}/observables",
    "/oncall/{id}/acknowledge",
    "/oncall/{id}/resolve",
    "/remote-desktop/open",
];


/// The posts whose answer is shown once: a reload would lose what it says, and the search of events must not be in an address.
const IN_PLACE: [&str; 12] = [
    "/remote-desktop/requests",
    "/status-incidents",
    "/events",
    "/step-up/update",
    "/orders/update",
    "/step-up/change_policy",
    "/orders/change_policy",
    "/step-up/deployment",
    "/step-up/shell",
    "/terminal/open",
    "/deployments/{name}/advance",
    "/deployments/{name}/refresh",
];


/// The posts that redirect to a page of their own, named by the reply: `suite/scan.rs` holds their tests.
const OWN_PAGE: [&str; 1] = ["/orders/av_scan"];


/// The writes of the session itself, which keep their own answers.
const SESSION_WRITES: [&str; 7] = [
    "/login",
    "/logout",
    "/language/{code}",
    "/login/passkey/start",
    "/login/passkey/finish",
    "/step-up/{kind}/{id}/begin",
    "/step-up/{kind}/{id}/complete",
];


/// The routes that never draw a page.
pub const NOT_PAGES: [&str; 9] = [
    "/",
    "/style.css",
    "/health",
    "/passkey.js",
    "/step-up.js",
    "/xterm.js",
    "/xterm.css",
    "/terminal.js",
    "/login",
];


const EVIL: &str = "https://evil.example/x";


const MARKUP: &str = "\"><script>alert(1)</script>";


const ESCAPED: &str = "&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;";


const FOUR_KIB: usize = 4096;


const FAILED_PAGES: usize = 30;


const PASSKEY_PORT_STATUSES: [u16; 6] = [400, 401, 403, 429, 502, 503];


/// The path and the methods of every route of the router.
pub fn routes() -> Vec<(&'static str, &'static str)> {
    ROUTES_SOURCE
        .lines()
        .filter_map(|line| line.trim().strip_prefix(".route(\"")?.split_once("\", "))
        .collect()
}


fn post_routes() -> BTreeSet<&'static str> {
    routes()
        .into_iter()
        .filter(|(_, methods)| methods.starts_with("post(") || methods.contains(".post("))
        .map(|(path, _)| path)
        .collect()
}


/// An address of the route that the checks of this crate accept.
pub fn sample(route: &str) -> String {
    let id = if route.starts_with("/alerts/") {
        id_of('a')
    } else if route.starts_with("/certificates/") {
        "a".repeat(super::ID_LENGTH)
    } else if route.starts_with("/remote-shell/") {
        DESKTOP_CREATED_ID.to_owned()
    } else if route.starts_with("/cases/") {
        "case-1".to_owned()
    } else {
        "7".to_owned()
    };
    route
        .replace("{kind}", "user")
        .replace("{id}", &id)
        .replace("{asset}", "srv-1")
        .replace("{account}", "acc-1")
        .replace("{agent}", "pc01")
        .replace("{name}", "agent")
        .replace("{sequence}", "7")
        .replace("{issued_at}", "7")
        .replace("{fingerprint}", &id)
}


/// The addresses behind the buttons after the title of a refused page.
fn ways_out(body: &str) -> Vec<String> {
    let page = body.split("<h1>").nth(1).unwrap_or("");
    page.split("<form method=\"get\" action=\"")
        .skip(1)
        .filter_map(|part| part.split_once('"').map(|(address, _)| address.to_owned()))
        .collect()
}


/// The deployments of the stub do not follow its mode.
pub fn plant_deployments(rig: &Harness, status: StatusCode) -> TestResult {
    *rig.stub.state.deployment_reply.lock().map_err(|_| "poisoned")? = Some((status, "{\"deployments\":[]}".to_owned()));
    Ok(())
}


async fn assert_way_out(rig: &Harness, session: &str, route: &str, reply: &Reply) -> TestResult {
    let links = ways_out(&reply.body);
    assert!(links.contains(&"/".to_owned()), "{route} {}: no way home", reply.status);
    let (list, _) = list_of(route).ok_or(format!("{route} has no list"))?;
    assert!(links.iter().any(|link| link.starts_with(&list)), "{route} {}: {links:?}", reply.status);
    set_mode(rig, Mode::Normal)?;
    plant_deployments(rig, StatusCode::OK)?;
    for link in links {
        let answer = fire(rig, get_with(&link, session)).await?;
        assert!(
            [StatusCode::OK, StatusCode::SEE_OTHER].contains(&answer.status),
            "{route}: {link} {}",
            answer.status
        );
    }
    Ok(())
}


#[tokio::test]
async fn every_read_route_made_to_fail_has_links_that_answer() -> TestResult {
    every_failed_read_has_links(true).await?;
    every_failed_read_has_links(false).await
}


/// While the terminal is off its page is missing, so no refusal may send there.
async fn every_failed_read_has_links(terminal: bool) -> TestResult {
    let rig = harness(Mode::Normal).await?;
    terminal_switched(&rig.state, terminal);
    let session = sign_in(&rig).await?;
    let mut failed = 0;
    for (route, methods) in routes() {
        let reads = methods.starts_with("get(") && !methods.contains("show_parent") && !NOT_PAGES.contains(&route);
        for status in [
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::BAD_REQUEST,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            if reads {
                set_mode(&rig, Mode::Status(status))?;
                plant_deployments(&rig, status)?;
                let hostile = Req {
                    headers: vec![("referer".to_owned(), EVIL.to_owned())],
                    ..get_with(&sample(route), &session)
                };
                let reply = fire(&rig, hostile).await?;
                assert!(!reply.body.contains("evil.example") && !reply.body.contains(LEAK), "{route}");
                if reply.status.as_u16() >= StatusCode::BAD_REQUEST.as_u16() {
                    failed += 1;
                    assert_hardened(&reply);
                    if route == TERMINAL_PATH {
                        assert_eq!((terminal, reply.status), (false, StatusCode::NOT_FOUND));
                        assert_eq!(ways_out(&reply.body), ["/"]);
                    } else {
                        assert_way_out(&rig, &session, route, &reply).await?;
                    }
                }
                assert_eq!(reply.body.contains("action=\"/terminal\""), terminal, "{route} {status}");
            }
        }
    }
    assert!(failed >= FAILED_PAGES, "{failed}");
    set_mode(&rig, Mode::Normal)?;
    let unknown = fire(&rig, get_with("/nothing/here", &session)).await?;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(ways_out(&unknown.body), ["/"]);
    Ok(())
}


#[tokio::test]
async fn every_write_route_made_to_fail_goes_back_to_its_object_or_its_list() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for case in good_posts() {
        let route = case.route;
        let path = sample(route);
        for status in [
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::BAD_REQUEST,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let token = csrf_of(&rig, &session).await?;
            set_mode(&rig, Mode::Status(status))?;
            let mut fields = vec![("csrf", token.as_str())];
            fields.extend(case.fields.iter().copied());
            let reply = fire(&rig, post_form(&path, vec![format!("{SESSION_COOKIE}={session}")], &encoded(&fields))).await?;
            let object = OBJECT_ROUTES.iter().any(|(known, _)| *known == route) && status != StatusCode::NOT_FOUND;
            let parent = path.rsplit_once('/').map_or("", |(found, _)| found);
            assert_eq!(
                ways_out(&reply.body).iter().any(|link| link == parent),
                object || parent == "/remote-desktop",
                "{route} {status}"
            );
            assert_way_out(&rig, &session, route, &reply).await?;
        }
        let expired = fire(&rig, post_form(&path, vec![format!("{SESSION_COOKIE}={session}")], "csrf=old")).await?;
        assert_eq!(expired.status, StatusCode::FORBIDDEN, "{route}");
        assert_way_out(&rig, &session, route, &expired).await?;
        set_mode(&rig, Mode::Normal)?;
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_page_without_a_session_offers_only_the_sign_in_page() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    for request in [
        get("/nothing"),
        post_form("/login", vec![], &"x".repeat(FOUR_KIB)),
        get("/alerts/%FF"),
        get("/passkey.js"),
    ] {
        let path = request.path.clone();
        let reply = fire(&rig, request).await?;
        assert!(reply.status.is_client_error(), "{path}");
        assert_eq!(ways_out(&reply.body), ["/login"], "{path}");
        assert!(!reply.body.contains("action=\"/logout\""), "{path}");
    }
    let session = sign_in(&rig).await?;
    let undecodable = fire(&rig, get_with("/cases/%FF", &session)).await?;
    assert_eq!(undecodable.status, StatusCode::BAD_REQUEST);
    assert_eq!(ways_out(&undecodable.body), ["/cases", "/"]);
    Ok(())
}


fn login_limits() -> WebLimits {
    WebLimits {
        login_max: MANY_ATTEMPTS,
        ..LIMITS
    }
}


#[tokio::test]
async fn every_refusal_of_the_credentials_is_the_same_page() -> TestResult {
    let rig = harness_custom(Mode::Normal, os_random, login_limits()).await?;
    let mut pages = BTreeSet::new();
    for user in ["bob", "mfa", "enrol", "shape", "", "nobody<b>"] {
        let reply = post_login(&rig, user, "x").await?;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{user}");
        assert!(set_cookie_of(&reply, SESSION_COOKIE).is_none());
        pages.insert(without_tokens(&reply.body));
    }
    assert_eq!(pages.len(), 1);
    let limited = post_login(&rig, "limited", "x").await?;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(ways_out(&limited.body), ["/login"]);
    Ok(())
}


#[tokio::test]
async fn the_first_of_two_sign_in_tabs_gets_the_page_again_and_can_then_sign_in() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let first = login_csrf(&rig).await?;
    let second = login_csrf(&rig).await?;
    let sent = login_body(&first, "alice", "secret");
    let expired = fire(&rig, post_form("/login", vec![format!("{LOGIN_COOKIE}={second}")], &sent)).await?;
    assert_eq!(expired.status, StatusCode::FORBIDDEN);
    assert!(expired.body.contains("The page was open too long; try again."));
    assert!(expired.body.contains("type=\"password\"") && !expired.body.contains("secret") && !expired.body.contains("alice"));
    assert!(set_cookie_of(&expired, SESSION_COOKIE).is_none());
    assert_eq!(rig.stub.state.logins.load(Ordering::SeqCst), 0);
    let fresh = set_cookie_of(&expired, LOGIN_COOKIE).ok_or("no new cookie")?;
    let token = crate::harness::csrf_in(&expired.body).ok_or("no token")?;
    assert!(fresh.contains(&token) && token != first && token != second);
    let again = login_body(&token, "alice", "secret");
    let signed = fire(&rig, post_form("/login", vec![format!("{LOGIN_COOKIE}={token}")], &again)).await?;
    assert_eq!(signed.status, StatusCode::SEE_OTHER);
    assert!(set_cookie_of(&signed, SESSION_COOKIE).is_some());
    Ok(())
}


#[tokio::test]
async fn a_sign_in_sent_by_another_site_is_refused_before_any_call() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let held = login_csrf(&rig).await?;
    for (cookies, token) in [
        (vec![], String::new()),
        (vec![], held.clone()),
        (vec![format!("{LOGIN_COOKIE}={held}")], String::new()),
        (vec![format!("{LOGIN_COOKIE}={held}")], "guess".to_owned()),
        (vec![format!("{LOGIN_COOKIE}=")], String::new()),
    ] {
        let foreign = Req {
            headers: vec![("origin".to_owned(), EVIL.to_owned())],
            ..post_form("/login", cookies, &login_body(&token, "alice", "secret"))
        };
        let reply = fire(&rig, foreign).await?;
        assert_eq!(reply.status, StatusCode::FORBIDDEN);
        assert!(set_cookie_of(&reply, SESSION_COOKIE).is_none());
    }
    assert_eq!(rig.stub.state.logins.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn the_passkey_page_has_one_text_for_each_cause() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    rig.state.passkey.store(true, Ordering::SeqCst);
    let page = fire(&rig, get("/login?done=stored")).await?;
    assert!(page.body.contains("What you sent was stored. Sign in to continue."));
    let expected = [
        ("400 401", "The platform refused this sign-in."),
        ("403", "This page was open for too long. Reload it and try again."),
        ("429", "Too many tries. Wait a minute"),
        ("502 503", "The sign-in service does not answer."),
        ("network", "No answer from the server."),
        ("unsupported", "This browser has no passkeys."),
        ("SecurityError", "Open this page with the address given at the installation."),
        ("NotAllowedError", "No passkey was used"),
    ];
    assert_eq!(PASSKEY_OUTCOMES.len(), expected.len());
    for (causes, shown) in expected {
        let line = format!("<div class=\"notice\" data-causes=\"{causes}\" hidden>{shown}");
        assert!(page.body.contains(&line), "{causes}");
    }
    let all: Vec<&str> = PASSKEY_OUTCOMES.iter().flat_map(|(causes, _)| causes.split(' ')).collect();
    assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len());
    for language in [Language::English, Language::French] {
        let texts: BTreeSet<&str> = PASSKEY_OUTCOMES.iter().map(|(_, key)| text(language, key)).collect();
        assert_eq!(texts.len(), expected.len());
    }
    assert!(PASSKEY_PORT_STATUSES.iter().all(|status| all.contains(&status.to_string().as_str())));
    assert!(page.body.contains("id=\"passkey-error\" hidden>The sign-in did not work."));
    Ok(())
}


#[test]
fn the_script_tells_the_causes_apart_without_the_text_of_an_answer() -> TestResult {
    for line in [
        "throw failed(String(reply.status));",
        "throw failed(\"network\");",
        "window.PublicKeyCredential ? Promise.resolve() : Promise.reject(failed(\"unsupported\"))",
        "line.dataset.causes.split(\" \").includes(cause)",
        "(known || failure).hidden = false;",
        "show(error.name);",
    ] {
        assert!(PASSKEY_SCRIPT.contains(line), "{line}");
    }
    let refused = refusal_status(&ApiFailure::Unauthorized);
    for failure in [ApiFailure::Forbidden, ApiFailure::NotFound] {
        assert_eq!(refusal_status(&failure), refused);
    }
    Ok(())
}


/// One write with fields the platform accepts.
struct GoodPost {
    route: &'static str,
    fields: Vec<(&'static str, &'static str)>,
    word: &'static str,
}


const ALERT_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";


const SIGNATURE: &str = concat!(
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
);


fn observable_fields() -> Vec<(&'static str, &'static str)> {
    vec![
        ("kind", "domain"),
        ("value", "evil.example.com"),
        ("tlp", "red"),
        ("pap", "green"),
        ("ioc", "confirmed"),
        ("source", "edr"),
    ]
}


fn good_posts() -> Vec<GoodPost> {
    let good = |route, fields, word| GoodPost { route, fields, word };
    vec![
        good("/alerts/{id}/triage", vec![("status", "closed"), ("note", "n")], "saved"),
        good("/cases/{id}/action", vec![("action", "close"), ("resolution", "benign")], "saved"),
        good("/cases/{id}/comment", vec![("text", "hello")], "commented"),
        good("/cases/{id}/alerts", vec![("alert_id", ALERT_ID)], "linked"),
        good("/cases/{id}/observables", observable_fields(), "added"),
        good("/oncall/{id}/acknowledge", vec![], "saved"),
        good("/oncall/{id}/resolve", vec![], "saved"),
        good("/remote-desktop/open", vec![("request_id", DESKTOP_CREATED_ID)], "sent"),
    ]
}


#[test]
fn every_write_route_is_in_one_list() -> TestResult {
    let listed: Vec<&str> = [&REDIRECTED[..], &IN_PLACE[..], &OWN_PAGE[..], &SESSION_WRITES[..]].concat();
    let known: BTreeSet<&str> = listed.iter().copied().collect();
    assert_eq!(known.len(), listed.len());
    assert_eq!(post_routes(), known);
    let tested: Vec<&str> = good_posts().iter().map(|case| case.route).collect();
    assert_eq!(tested, REDIRECTED);
    Ok(())
}


#[tokio::test]
async fn a_write_that_worked_redirects_to_a_page_that_can_be_reloaded() -> TestResult {
    for case in good_posts() {
        let rig = harness(Mode::Normal).await?;
        *rig.stub.state.oncall_state.lock().map_err(|_| "poisoned")? = Some("open".to_owned());
        let session = sign_in(&rig).await?;
        let path = sample(case.route);
        let reply = write_form(&rig, &session, &path, &case.fields).await?;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{path}");
        assert!(reply.body.is_empty());
        let parent = path.rsplit_once('/').map_or("", |(found, _)| found);
        let target = location_of(&reply).ok_or("no target")?;
        assert_eq!(target, format!("{parent}?done={}", case.word));
        let (_, key) = DONE_WORDS.iter().find(|(word, _)| *word == case.word).ok_or("unknown word")?;
        for _ in 0..REDIRECTED.len() {
            let page = fire(&rig, get_with(&target, &session)).await?;
            assert_eq!(page.status, StatusCode::OK, "{target}");
            let note = format!("<div class=\"done\">{}</div>", text(Language::English, key));
            assert_eq!(page.body.matches(&note).count(), 1, "{target}");
        }
        assert_eq!(writes_of(&rig)?.len(), 1, "{path}");
    }
    Ok(())
}


#[tokio::test]
async fn the_answers_shown_once_stay_in_place() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let request = write_form(&rig, &session, "/remote-desktop/requests", &[("asset", "host"), ("ticket", "T")]).await?;
    assert_eq!(request.status, StatusCode::OK);
    assert!(request.body.contains(DESKTOP_CREATED_ID));
    let incident = write_form(&rig, &session, "/status-incidents", &[("service", "web"), ("title", "t")]).await?;
    assert_eq!(incident.status, StatusCode::OK);
    assert!(incident.body.contains("Incident 1 opened"));
    let search = write_form(&rig, &session, "/events", &[("text", "Failed password")]).await?;
    assert_eq!((search.status, location_of(&search)), (StatusCode::OK, None));
    Ok(())
}


#[tokio::test]
async fn an_unknown_word_draws_nothing_and_no_word_reaches_the_page() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let long = "saved".repeat(FOUR_KIB);
    for word in [
        "",
        "nope",
        "SAVED",
        "saved%20",
        "%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        long.as_str(),
        "done_saved",
    ] {
        for path in ["/cases/case-1", "/oncall/7", "/remote-desktop", "/cases/missing"] {
            let page = fire(&rig, get_with(&format!("{path}?done={word}"), &session)).await?;
            assert!(!page.body.contains("class=\"done\"") && !page.body.contains("alert(1)"), "{path} {word}");
        }
        let login = fire(&rig, get(&format!("/login?done={word}"))).await?;
        assert!(!login.body.contains("class=\"notice\"") && !login.body.contains("alert(1)"));
    }
    let missing = fire(&rig, get_with("/cases/missing?done=commented", &session)).await?;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    assert_eq!(missing.body.matches("Your comment was stored.").count(), 1);
    let post = fire(
        &rig,
        post_form(
            "/cases/case-1/comment?done=commented",
            vec![format!("{SESSION_COOKIE}={session}")],
            "csrf=x",
        ),
    )
    .await?;
    assert_eq!(post.status, StatusCode::FORBIDDEN);
    assert!(!post.body.contains("Your comment was stored."));
    let ended = fire(&rig, post_form("/cases/case-1/comment?done=commented", vec![], "csrf=x")).await?;
    assert_eq!(location_of(&ended).as_deref(), Some("/login"));
    Ok(())
}


#[tokio::test]
async fn a_read_of_a_write_address_goes_to_the_page_above_it() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let before = requests_of(&rig);
    for route in [&REDIRECTED[..], &["/remote-desktop/requests"]].concat() {
        let path = sample(route);
        let reply = fire(&rig, get_with(&format!("{path}?next={EVIL}&done=saved"), &session)).await?;
        assert_eq!(reply.status, StatusCode::SEE_OTHER, "{path}");
        assert_eq!(location_of(&reply).as_deref(), path.rsplit_once('/').map(|(parent, _)| parent), "{path}");
    }
    for (path, target) in [
        ("/cases/-x/comment", "/cases"),
        ("/cases/%2F%2Fevil.example/comment", "/cases"),
        ("/alerts/short/triage", "/alerts"),
        ("/oncall/%0d%0aX/resolve", "/oncall"),
    ] {
        let reply = fire(&rig, get_with(path, &session)).await?;
        assert_eq!(location_of(&reply).as_deref(), Some(target), "{path}");
    }
    for path in [
        "/logout",
        "/language/fr",
        "/login/passkey/start",
        "/login/passkey/finish",
        "/step-up/case/7/begin",
    ] {
        let reply = fire(&rig, get_with(path, &session)).await?;
        assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
    }
    assert_eq!(requests_of(&rig), before);
    Ok(())
}


#[tokio::test]
async fn an_id_outside_its_grammar_never_reaches_the_platform_nor_a_target() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for case in good_posts() {
        for bad in ["%2F%2Fevil.example", "..%2F..%2Flogin", "-x", "a%0d%0ab", "x%3Fdone%3Dsaved"] {
            let path = case.route.replace("{id}", bad);
            let reply = write_form(&rig, &session, &path, &case.fields).await?;
            let expected = if path == case.route {
                StatusCode::SEE_OTHER
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(reply.status, expected, "{path}");
            assert!(location_of(&reply).is_none_or(|target| target == "/remote-desktop?done=sent"));
        }
    }
    assert!(writes_of(&rig)?.iter().all(|line| line.starts_with("/remote-desktop/")));
    Ok(())
}


#[test]
fn an_address_is_a_fixed_prefix_and_a_checked_id() -> TestResult {
    for (object, good, bad) in [
        (ObjectPage::Alert, ALERT_ID, "case-1"),
        (ObjectPage::Case, "case-1", "//evil.example"),
        (ObjectPage::Oncall, "7", "07x"),
    ] {
        assert!(object_address(object, good)?.ends_with(&format!("/{good}")));
        assert!(object_address(object, bad).is_err() && object_address(object, "").is_err());
    }
    assert_eq!(list_of("/cases/{id}/comment"), Some(("/cases".to_owned(), "nav_cases")));
    assert_eq!(list_of("/step-up/update"), Some(("/orders".to_owned(), "nav_orders")));
    assert_eq!(list_of("/step-up/shell"), Some(("/terminal".to_owned(), "nav_terminal")));
    assert_eq!(list_of("/terminal/open"), Some(("/terminal".to_owned(), "nav_terminal")));
    assert!(list_of("/step-up/{kind}/{id}/begin").is_none());
    assert!(list_of("").is_none() && list_of("/nothing").is_none() && list_of("//evil.example").is_none());
    assert!(object_of("/cases/{id}", "/cases/case-1").is_none());
    assert!(object_of("/cases/{id}/comment", "/cases").is_none());
    let gone = parent_of("/cases/{id}/comment", "/cases/case-1/comment", StatusCode::NOT_FOUND);
    assert_eq!(gone, Some(("/cases".to_owned(), "nav_cases")));
    assert_eq!(location_value("/cases/case-1"), "/cases/case-1");
    assert_eq!(location_value("/cases/a\r\nb"), "/");
    assert_eq!(redirect_to("/cases").status(), StatusCode::SEE_OTHER);
    assert!(NAV.iter().all(|(path, _)| path.starts_with('/') && !path.starts_with("//")));
    Ok(())
}


/// One field refused by a check of this crate.
struct BadField {
    path: String,
    spec: &'static FormSpec,
    good: Vec<(&'static str, &'static str)>,
    name: &'static str,
    value: String,
}


fn bad_fields() -> Vec<BadField> {
    let case = |leaf: &str| format!("/cases/case-1/{leaf}");
    let bad = |path: String, spec, good, name, value: &str| BadField {
        path,
        spec,
        good,
        name,
        value: value.to_owned(),
    };
    let status = || vec![("service", "web"), ("title", "Slow"), ("published", "on"), ("internal_note", "one\ntwo")];
    let desktop = || vec![("asset", "host/1"), ("ticket", "T-1")];
    let shell = || vec![("asset", "host/1"), ("requester", "auth0|a"), ("open", "true")];
    let mac = || vec![("mac", "00:11:22:AA:BB:CC"), ("from", "1000"), ("to", "2000")];
    let triage = format!("/alerts/{}/triage", id_of('a'));
    let mut all = vec![
        bad(
            triage.clone(),
            &TRIAGE_FORM,
            vec![("status", "closed"), ("note", "kept")],
            "status",
            MARKUP,
        ),
        bad(
            triage,
            &TRIAGE_FORM,
            vec![("status", "closed"), ("note", "kept")],
            "note",
            &"n".repeat(MAX_COMMENT_CHARS),
        ),
        bad(
            case("action"),
            &CLOSE_FORM,
            vec![("action", "close"), ("resolution", "benign")],
            "resolution",
            MARKUP,
        ),
        bad(
            case("comment"),
            &COMMENT_FORM,
            vec![("text", "x")],
            "text",
            &"n".repeat(MAX_COMMENT_CHARS + 1),
        ),
        bad(case("alerts"), &LINK_FORM, vec![("alert_id", ALERT_ID)], "alert_id", MARKUP),
    ];
    for name in ["kind", "tlp", "pap", "ioc"] {
        all.push(bad(case("observables"), &OBSERVABLE_FORM, observable_fields(), name, MARKUP));
    }
    for name in ["value", "source"] {
        all.push(bad(case("observables"), &OBSERVABLE_FORM, observable_fields(), name, "a\u{202e}b"));
    }
    for name in ["service", "title", "internal_note"] {
        all.push(bad("/status-incidents".to_owned(), &STATUS_FORM, status(), name, "a\u{202e}b"));
    }
    for name in ["asset", "ticket"] {
        all.push(bad("/remote-desktop/requests".to_owned(), &DESKTOP_FORM, desktop(), name, MARKUP));
        all.push(bad("/step-up/shell".to_owned(), &TERMINAL_FORM, desktop(), name, MARKUP));
    }
    let update = || {
        vec![
            ("agent", "pc01"),
            ("version", "1.4.0"),
            ("sha256", ALERT_ID),
            ("size", "1000"),
            ("release_signature", SIGNATURE),
            ("ticket", "T-1"),
        ]
    };
    for name in ["agent", "version", "sha256", "size", "release_signature", "ticket"] {
        all.push(bad("/step-up/update".to_owned(), &UPDATE_FORM, update(), name, MARKUP));
    }
    let policy = || vec![("agent", "pc01"), ("policy_name", "family"), ("version", "7"), ("ticket", "T-1")];
    for name in ["agent", "policy_name", "version", "ticket"] {
        all.push(bad("/step-up/change_policy".to_owned(), &POLICY_FORM, policy(), name, MARKUP));
    }
    let events = || vec![("window", "6h"), ("host", "srv-1")];
    let state = || vec![("verdict", "pass"), ("baseline", "cis")];
    all.push(bad("/events".to_owned(), &EVENTS_FORM, events(), "window", MARKUP));
    all.push(bad("/events".to_owned(), &EVENTS_FORM, events(), "host", MARKUP));
    let search = || vec![("window", "6h"), ("host", "srv-1"), ("dataset", "linux.auth"), ("text", "Failed")];
    for name in ["window", "host", "dataset"] {
        all.push(bad("/events".to_owned(), &SEARCH_FORM, search(), name, MARKUP));
    }
    all.push(bad("/events".to_owned(), &SEARCH_FORM, search(), "text", "a\u{202e}b"));
    all.push(bad("/compliance".to_owned(), &STATE_FORM, state(), "verdict", MARKUP));
    all.push(bad("/compliance".to_owned(), &STATE_FORM, state(), "baseline", MARKUP));
    all.push(bad("/remote-shell".to_owned(), &SHELL_FORM, shell(), "asset", MARKUP));
    all.push(bad("/remote-shell".to_owned(), &SHELL_FORM, shell(), "requester", MARKUP));
    all.push(bad("/remote-shell".to_owned(), &SHELL_FORM, shell(), "open", MARKUP));
    all.push(bad("/grc".to_owned(), &REPORT_FORM, vec![("framework", "nis2")], "framework", MARKUP));
    all.push(bad("/posture".to_owned(), &POSTURE_FORM, vec![("account", "a")], "account", MARKUP));
    let lease = || vec![("address", "192.0.2.1"), ("at", "1000")];
    all.push(bad("/dhcp".to_owned(), &LEASE_AT_FORM, lease(), "address", MARKUP));
    all.push(bad("/dhcp".to_owned(), &LEASE_AT_FORM, lease(), "at", "soon"));
    all.push(bad("/dhcp".to_owned(), &LEASE_MAC_FORM, mac(), "mac", MARKUP));
    all.push(bad("/dhcp".to_owned(), &LEASE_MAC_FORM, mac(), "from", "soon"));
    all.push(bad("/dhcp".to_owned(), &LEASE_MAC_FORM, mac(), "to", "999"));
    all
}


fn escaped(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}


/// The markup of a value put back in its field.
fn put_back(control: Control, name: &str, value: &str) -> Vec<String> {
    match control {
        Control::Area => vec![format!("<textarea name=\"{name}\""), format!(">\n{}</textarea>", escaped(value))],
        Control::Check => vec![format!("name=\"{name}\" checked>")],
        Control::Choice { .. } => vec![format!("<select name=\"{name}\""), format!("<option value=\"{value}\" selected>")],
        Control::Hidden | Control::Private | Control::Line { .. } => vec![format!("name=\"{name}\""), format!(" value=\"{}\">", escaped(value))],
    }
}


#[tokio::test]
async fn a_refused_field_is_named_with_its_rule_and_the_other_values_come_back() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    terminal_switched(&rig.state, true);
    let session = sign_in(&rig).await?;
    let mut tested = BTreeSet::new();
    for case in bad_fields() {
        let label = format!("{} {}", case.path, case.name);
        let fields: Vec<(&str, &str)> = case
            .good
            .iter()
            .map(|(name, value)| {
                if *name == case.name {
                    (*name, case.value.as_str())
                } else {
                    (*name, *value)
                }
            })
            .collect();
        let reply = if case.spec.method == POST {
            write_form(&rig, &session, &case.path, &fields).await?
        } else {
            fire(&rig, get_with(&format!("{}?{}", case.path, encoded(&fields)), &session)).await?
        };
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{label}");
        assert_headers(&reply, if LOGIN_CSP_PATHS.contains(&case.path.as_str()) { LOGIN_CSP } else { CSP });
        assert!(!reply.body.contains("<script>alert") && !reply.body.contains('\u{202e}'), "{label}");
        assert!(!reply.body.contains("The platform refused one of the values"), "{label}");
        let page = reply.body.split("<h1>").nth(1).ok_or("no page")?;
        for field in case.spec.fields {
            let rule = text(Language::English, field.rule).replace("{max}", &field.max.to_string());
            let named = format!("<div class=\"notice\">{}: {rule}</div>", text(Language::English, field.label));
            assert_eq!(page.contains(&named), field.name == case.name, "{label}: {named}");
            let submitted = case.good.iter().find(|(name, _)| *name == field.name);
            if let Some((_, value)) = submitted.filter(|_| field.name != case.name) {
                for part in put_back(field.control, field.name, value) {
                    assert!(page.contains(&part), "{label}: {part}: {page}");
                }
            }
            tested.extend(
                submitted
                    .filter(|_| field.name == case.name)
                    .map(|_| (case.spec.title, case.spec.submit, field.name)),
            );
        }
        let lost = page.matches("is not put back").count();
        let refused = case.spec.fields.iter().find(|field| field.name == case.name).ok_or("no field")?;
        let typed = matches!(refused.control, Control::Line { .. } | Control::Private | Control::Area);
        let unshowable = case.value.contains('\u{202e}') || case.value.chars().count() > refused.max;
        assert_eq!(lost, usize::from(typed && unshowable), "{label}");
        assert_eq!(page.contains(&escaped(&case.value)), typed && !unshowable, "{label}");
    }
    assert!(writes_of(&rig)?.is_empty());
    let checked: usize = [
        &TRIAGE_FORM,
        &CLOSE_FORM,
        &COMMENT_FORM,
        &LINK_FORM,
        &OBSERVABLE_FORM,
        &STATUS_FORM,
        &DESKTOP_FORM,
        &EVENTS_FORM,
        &SEARCH_FORM,
        &STATE_FORM,
        &SHELL_FORM,
        &REPORT_FORM,
        &POSTURE_FORM,
        &LEASE_AT_FORM,
        &LEASE_MAC_FORM,
        &UPDATE_FORM,
        &POLICY_FORM,
        &TERMINAL_FORM,
    ]
    .iter()
    .flat_map(|spec| spec.fields)
    .filter(|field| !matches!(field.control, Control::Hidden | Control::Check))
    .count();
    assert_eq!(tested.len(), checked);
    Ok(())
}


#[tokio::test]
async fn markup_in_a_refused_form_comes_back_exact_and_escaped() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let fields = [
        ("service", MARKUP),
        ("title", ""),
        ("internal_note", "\r\n</textarea><script>alert(1)</script>\r\ntwo"),
    ];
    let reply = write_form(&rig, &session, "/status-incidents", &fields).await?;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert!(reply.body.contains(&format!("value=\"{ESCAPED}\"")));
    assert!(reply
        .body
        .contains(">\n\n&lt;/textarea&gt;&lt;script&gt;alert(1)&lt;/script&gt;\ntwo</textarea>"));
    assert!(!reply.body.contains("<script>alert") && !reply.body.contains(" checked"));
    let token = crate::harness::csrf_in(&reply.body).ok_or("no token")?;
    let cookies = vec![format!("{SESSION_COOKIE}={session}")];
    let body = encoded(&[("csrf", token.as_str()), ("service", "web"), ("title", "t")]);
    assert_eq!(fire(&rig, post_form("/status-incidents", cookies, &body)).await?.status, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_400_of_the_platform_keeps_the_values_and_names_no_field() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for case in good_posts()
        .into_iter()
        .filter(|case| case.route.starts_with("/cases") || case.route.starts_with("/alerts"))
    {
        let token = csrf_of(&rig, &session).await?;
        set_mode(&rig, Mode::Status(StatusCode::BAD_REQUEST))?;
        let mut fields = vec![("csrf", token.as_str())];
        fields.extend(case.fields.iter().copied());
        let path = sample(case.route);
        let reply = fire(&rig, post_form(&path, vec![format!("{SESSION_COOKIE}={session}")], &encoded(&fields))).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(reply.body.matches("class=\"notice\"").count(), 1, "{path}");
        assert!(
            reply.body.contains("The platform refused one of the values.") && !reply.body.contains(LEAK),
            "{path}"
        );
        assert!(reply.body.contains(&format!("action=\"{path}\"")), "{path}");
        for (_, value) in &case.fields {
            assert!(reply.body.contains(value), "{path} {value}");
        }
        set_mode(&rig, Mode::Normal)?;
    }
    Ok(())
}


#[tokio::test]
async fn a_value_only_our_page_writes_gives_the_plain_refusal() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    let triage = sample("/alerts/{id}/triage");
    for (path, fields) in [
        (triage.as_str(), vec![("status", "closed"), ("version", "x")]),
        (triage.as_str(), vec![("status", "bad"), ("version", "x")]),
        ("/cases/case-1/action", vec![("action", "delete")]),
        ("/cases/case-1/action", vec![("action", "start"), ("resolution", "benign")]),
    ] {
        let reply = write_form(&rig, &session, path, &fields).await?;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
        assert!(
            reply.body.contains("The request is not valid.") && !reply.body.contains("class=\"notice\""),
            "{path}"
        );
    }
    let cursor = fire(&rig, get_with("/remote-shell?cursor=x%20y&asset=host", &session)).await?;
    assert_eq!(cursor.status, StatusCode::BAD_REQUEST);
    assert!(!cursor.body.contains("The platform refused"));
    Ok(())
}


#[tokio::test]
async fn a_conflict_keeps_its_own_text_and_its_ways_out() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    set_conflict(&rig, Some("case_changed"))?;
    let reply = write_form(&rig, &session, "/cases/case-1/action", &[("action", "reopen")]).await?;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(ways_out(&reply.body), ["/cases/case-1", "/"]);
    Ok(())
}


#[test]
fn a_text_with_a_tab_or_a_replaced_character_is_not_put_back() -> TestResult {
    let field = COMMENT_FORM.fields.first().ok_or("no field")?;
    for (value, lost) in [("a\tb", true), ("a\u{0}b", true), ("a\u{202e}b", true), ("a\r\nb", false), ("", false)] {
        let values = Form::from([("text".to_owned(), value.to_owned())]);
        assert_eq!(text_lost(field, &values), lost, "{value:?}");
        let draft = Draft {
            spec: &COMMENT_FORM,
            action: String::new(),
            values: &values,
        };
        assert_eq!(faults_of(&draft).len(), usize::from(value.is_empty()), "{value:?}");
    }
    Ok(())
}


#[test]
fn a_list_keeps_its_options_its_first_choice_and_its_wording() -> TestResult {
    let Control::Choice { options, preset, translated } = choice(&TRIAGE_CHOICES, "closed", true) else {
        Err("not a list")?
    };
    assert_eq!((options, preset, translated), (&TRIAGE_CHOICES[..], "closed", true));
    Ok(())
}


/// The fields of one form as the browser gets them: name, limit, asked for.
struct FormRow {
    spec: &'static FormSpec,
    fields: &'static [(&'static str, usize, bool)],
}


const fn row(spec: &'static FormSpec, fields: &'static [(&'static str, usize, bool)]) -> FormRow {
    FormRow { spec, fields }
}


/// Every field of every form: its name, its limit, whether the browser asks for it.
const FIELDS: [FormRow; 19] = [
    row(&TRIAGE_FORM, &[("status", 0, true), ("note", 2_048, false)]),
    row(&START_FORM, &[]),
    row(&REOPEN_FORM, &[]),
    row(&CLOSE_FORM, &[("resolution", 0, true)]),
    row(&COMMENT_FORM, &[("text", 8_192, true)]),
    row(&LINK_FORM, &[("alert_id", 64, true)]),
    row(
        &OBSERVABLE_FORM,
        &[
            ("kind", 0, true),
            ("value", 2_048, true),
            ("tlp", 0, true),
            ("pap", 0, true),
            ("ioc", 0, true),
            ("source", 256, true),
        ],
    ),
    row(
        &STATUS_FORM,
        &[
            ("service", 128, true),
            ("title", 200, true),
            ("published", 0, false),
            ("internal_note", 2_000, false),
        ],
    ),
    row(&DESKTOP_FORM, &[("asset", 128, true), ("ticket", 128, true)]),
    row(&EVENTS_FORM, &[("window", 0, false), ("host", 128, false)]),
    row(
        &SEARCH_FORM,
        &[("window", 0, false), ("host", 128, false), ("dataset", 64, false), ("text", 128, false)],
    ),
    row(&STATE_FORM, &[("verdict", 0, false), ("baseline", 50, false)]),
    row(&SHELL_FORM, &[("asset", 128, false), ("requester", 255, false), ("open", 0, false)]),
    row(&REPORT_FORM, &[("framework", 64, false)]),
    row(&POSTURE_FORM, &[("account", 256, true)]),
    row(&LEASE_AT_FORM, &[("address", 64, true), ("at", 20, true)]),
    row(&LEASE_MAC_FORM, &[("mac", 64, true), ("from", 20, true), ("to", 20, true)]),
    row(
        &UPDATE_FORM,
        &[
            ("agent", 64, true),
            ("version", 29, true),
            ("sha256", 64, true),
            ("size", 20, true),
            ("release_signature", 128, true),
            ("ticket", 128, true),
        ],
    ),
    row(
        &POLICY_FORM,
        &[
            ("agent", 64, true),
            ("policy_name", 64, true),
            ("version", 20, true),
            ("ticket", 128, true),
        ],
    ),
];


#[test]
fn every_field_has_its_words_its_limit_and_its_need() -> TestResult {
    for FormRow { spec, fields: expected } in FIELDS {
        let page = form_markup(Language::English, "token", spec, "/x", &Form::new()).into_string();
        let shown = |field: &&FormField| !matches!(field.control, Control::Hidden);
        let found: Vec<(&str, usize)> = spec.fields.iter().filter(shown).map(|field| (field.name, field.max)).collect();
        assert_eq!(
            found,
            expected.iter().map(|(name, max, _)| (*name, *max)).collect::<Vec<_>>(),
            "{}",
            spec.title
        );
        for (name, max, required) in expected {
            let limit = if *max == 0 { String::new() } else { format!(" maxlength=\"{max}\"") };
            let asked = format!("name=\"{name}\" required{limit}");
            assert_eq!(page.contains(&asked), *required, "{} {name}: {page}", spec.title);
            assert!(
                page.contains(&format!("name=\"{name}\"")) && page.contains(&limit),
                "{} {name}",
                spec.title
            );
        }
        for field in spec.fields.iter().filter(shown) {
            for language in [Language::English, Language::French] {
                assert_ne!(text(language, field.label), MISSING_TEXT, "{}", field.name);
                let ruled = !matches!(field.control, Control::Check);
                assert_eq!(text(language, field.rule) != MISSING_TEXT, ruled, "{}", field.name);
            }
        }
        for field in spec.fields.iter().filter(|field| matches!(field.control, Control::Hidden)) {
            let forged = Form::from([(field.name.to_owned(), "forged".to_owned())]);
            assert!(!(field.valid)(&forged), "{} {}", spec.title, field.name);
        }
    }
    let areas: Vec<&str> = FIELDS
        .iter()
        .flat_map(|form| form.spec.fields)
        .filter(|field| matches!(field.control, Control::Area))
        .map(|field| field.name)
        .collect();
    assert_eq!(areas, ["note", "text", "internal_note"]);
    let link = form_markup(Language::English, "token", &LINK_FORM, "/x", &Form::new()).into_string();
    assert!(link.contains("pattern=\"[0-9a-f]{64}\""));
    let host = form_markup(Language::English, "token", &EVENTS_FORM, "/x", &Form::new()).into_string();
    assert!(host.contains(text(Language::English, "events_host_hint")) && !host.contains("csrf"));
    Ok(())
}


#[tokio::test]
async fn a_400_of_the_platform_on_a_search_blames_the_form_only_on_its_first_page() -> TestResult {
    let rig = harness(Mode::Status(StatusCode::BAD_REQUEST)).await?;
    let session = sign_in(&rig).await?;
    for (path, cursor) in [
        ("/remote-shell?asset=host", "&cursor=1772000000.s-1"),
        ("/posture?account=acc-1", ""),
        ("/dhcp?address=192.0.2.1&at=1000", ""),
    ] {
        let first = fire(&rig, get_with(path, &session)).await?;
        assert_eq!(first.status, StatusCode::BAD_REQUEST, "{path}");
        assert!(first.body.contains("The platform refused one of the values."), "{path}");
        let next = fire(&rig, get_with(&format!("{path}{cursor}"), &session)).await?;
        assert_eq!(next.status, StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(next.body.contains("The platform refused one of the values."), cursor.is_empty(), "{path}");
    }
    Ok(())
}


#[tokio::test]
async fn the_way_back_says_where_it_goes() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let session = sign_in(&rig).await?;
    for (route, name) in [
        ("/alerts/{id}/triage", "Alert"),
        ("/cases/{id}/comment", "Case"),
        ("/oncall/{id}/resolve", "On-call alert"),
    ] {
        let cookies = vec![format!("{SESSION_COOKIE}={session}")];
        let reply = fire(&rig, post_form(&sample(route), cookies, "csrf=old")).await?;
        assert!(reply.body.contains(&format!("Back to {name}</button>")), "{route}: {}", reply.body);
    }
    Ok(())
}


#[test]
fn each_case_action_has_its_own_form() -> TestResult {
    for (action, submit, resolution) in [
        ("start", "action_start", false),
        ("reopen", "action_reopen", false),
        ("close", "action_close", true),
    ] {
        let spec = action_spec(action);
        let asked = spec.fields.iter().any(|field| field.name == "resolution");
        assert_eq!((spec.submit, asked), (submit, resolution), "{action}");
    }
    Ok(())
}


#[tokio::test]
async fn only_a_replaced_run_links_to_the_first_page_of_findings() -> TestResult {
    let rig = harness(Mode::Normal).await?;
    let principal = Principal {
        token: SecretString::from("tok-x".to_owned()),
        csrf: "token".to_owned(),
        hidden: Arc::default(),
        key: String::new(),
    };
    let values = Form::from([("account".to_owned(), "acc-1".to_owned())]);
    let draft = Draft {
        spec: &POSTURE_FORM,
        action: "/posture".to_owned(),
        values: &values,
    };
    for (key, title) in [(RUN_CHANGED_KEY, "title_posture"), ("error_case_changed", "title_error")] {
        let answer = posture_failure(&rig.state, &principal, Language::English, (&draft, true), &ApiFailure::Conflict(key));
        assert_eq!(answer.status(), StatusCode::CONFLICT);
        let refusal = answer.extensions().get::<Refusal>().ok_or("no refusal")?;
        assert_eq!(refusal.title, title, "{key}");
        assert_eq!(refusal.body.0.contains("/posture/acc-1"), key == RUN_CHANGED_KEY, "{key}");
    }
    Ok(())
}
