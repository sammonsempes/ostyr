use crate::endpoint::{ask, asked};
use crate::exchange::{cookies, entry, expect_refused, header, held, put, redeem_code, req, with, without, Req, CODE};
use crate::fixture::{runtime_of, service_text, session_keys_of, world, LIFETIME, NOW, WIKI};
use crate::login_lab::{audit_text, call, cookie_value, lab_over, send, set_cookies, with_header, Endpoint, Lab, AUTH_HOST};
use crate::login_sso::{finish_with, query, DOCS, DOCS_RD, WIKI_RD};
use crate::types::TestResult;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use core_api::model::ApiError;
use core_auth::random::os_random;
use core_config::reload::{current_config, reload};
use forward_auth::codes::{lock_codes, mint_code, take_code, CodeRefusal, NewCode};
use forward_auth::exchange::WORD_BAD_CODE;
use forward_auth::limits::{CODE_SECONDS, MAX_CLOCK_SKEW_SECONDS, MAX_SESSION_SECONDS};
use forward_auth::login::issue_code;
use forward_auth::session::{mint_cookie, set_cookie_text, verify_cookie, COOKIE_NAME};
use forward_auth::types::{Claims, ClockFn, CodeEntry, MintRequest, RdTarget, SessionSettings};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::sync::{Arc, Mutex};


pub const API: &str = "api.example.org";


pub const API_RD: &str = "https%3A%2F%2Fapi%2Eexample%2Eorg%2F";


pub const SECOND: u64 = 1;


pub const MIDDLE: u64 = LIFETIME / 2;


pub const LAST: u64 = LIFETIME - 1;


pub const SITES: usize = 3;


pub const SOON: u64 = 10;


pub const LOWERED: u64 = 600;


pub const END: u64 = NOW + LIFETIME;


pub fn after<const SECONDS: u64>() -> u64 {
    NOW + SECONDS
}


pub fn before<const SECONDS: u64>() -> u64 {
    NOW - SECONDS
}


pub fn three_hosts() -> String {
    let open = |name: &str, host: &str| crate::common::service(name, &[host], &[], &["soc-analysts"]);
    crate::common::file(&[open("wiki", WIKI), open("docs", DOCS), open("api", API)])
}


pub fn set_clock(lab: &mut Lab, clock: ClockFn) -> TestResult {
    Arc::get_mut(&mut lab.runtime).ok_or("the runtime is still shared")?.clock = clock;
    Ok(())
}


pub fn set_lifetime(lab: &Lab, seconds: u64) -> TestResult {
    let text = service_text(lab.world.dir.path()).replace(&format!("session_seconds: {LIFETIME}"), &format!("session_seconds: {seconds}"));
    fs::write(&lab.world.service_file, text)?;
    let engine = lab.runtime.service.as_ref().ok_or("no service engine")?;
    reload(engine);
    assert_eq!(current_config(engine).session_seconds, seconds);
    Ok(())
}


/// The claims of the session cookie an answer sets, read at the second it was made under the longest setting, so its own end shows.
pub fn claims_of(lab: &Lab, response: &Response, host: &str) -> Result<Claims, Box<dyn Error>> {
    let value = cookie_value(response, COOKIE_NAME).ok_or("no session cookie")?;
    let now = (lab.runtime.clock)();
    let longest = SessionSettings {
        session_seconds: MAX_SESSION_SECONDS,
    };
    Ok(verify_cookie(&session_keys_of(&lab.world)?, &longest, host, &value, &move || now)?)
}


pub fn max_age_of(response: &Response) -> Result<u64, Box<dyn Error>> {
    let text = cookies(response)
        .into_iter()
        .find(|cookie| cookie.starts_with(&format!("{COOKIE_NAME}=")))
        .ok_or("no session cookie")?;
    Ok(text.rsplit_once("Max-Age=").ok_or("no Max-Age")?.1.parse()?)
}


pub async fn sign_in(lab: &Lab) -> Result<String, Box<dyn Error>> {
    let response = finish_with(lab, WIKI_RD).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(claims_of(lab, &response, AUTH_HOST)?.expires_at, END);
    assert_eq!(max_age_of(&response)?, LIFETIME);
    assert!(lock_codes(&lab.runtime.codes).values().all(|code| code.session_end == END));
    Ok(cookie_value(&response, COOKIE_NAME).ok_or("no session cookie")?)
}


pub async fn login_again(lab: &Lab, cookie: &str, rd: &str) -> Result<Response, Box<dyn Error>> {
    let asking = with_header(
        call(Method::GET, &format!("/login{}", query(rd))),
        "cookie",
        &format!("{COOKIE_NAME}={cookie}"),
    );
    send(lab, Endpoint::Login, asking).await
}


pub async fn code_for(lab: &Lab, cookie: &str, rd: &str) -> Result<String, Box<dyn Error>> {
    let response = login_again(lab, cookie, rd).await?;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(set_cookies(&response).is_empty());
    let location = header(&response, "location").ok_or("no location")?;
    Ok(location.split_once("?code=").ok_or("no code")?.1.to_owned())
}


pub fn on_host(code: &str, host: &str) -> Req {
    with(without(req(code), "x-forwarded-host"), "x-forwarded-host", host)
}


pub async fn redeemed(lab: &Lab, code: &str, host: &str) -> Result<Response, Box<dyn Error>> {
    let response = redeem_code(&lab.runtime, on_host(code, host)).await?;
    assert_eq!(response.status(), StatusCode::FOUND);
    Ok(response)
}


pub async fn site_answer(lab: &Lab, cookie: &str, host: &str) -> Result<Response, Box<dyn Error>> {
    let pair = format!("{COOKIE_NAME}={cookie}");
    let headers = [
        ("x-forwarded-host", host),
        ("x-forwarded-uri", "/"),
        ("x-forwarded-method", "GET"),
        ("cookie", pair.as_str()),
    ];
    ask(&lab.runtime, asked(&headers)?).await
}


#[tokio::test]
async fn every_site_of_a_chain_ends_with_the_sign_in_whenever_it_is_opened() -> TestResult {
    let mut lab = lab_over(&three_hosts())?;
    let signed_in = sign_in(&lab).await?;
    let steps: [(ClockFn, u64, &str, &str); SITES] = [
        (after::<SECOND>, SECOND, WIKI, WIKI_RD),
        (after::<MIDDLE>, MIDDLE, DOCS, DOCS_RD),
        (after::<LAST>, LAST, API, API_RD),
    ];
    let mut sites = Vec::new();
    for (clock, elapsed, host, rd) in steps {
        set_clock(&mut lab, clock)?;
        let code = code_for(&lab, &signed_in, rd).await?;
        let response = redeemed(&lab, &code, host).await?;
        assert_eq!(claims_of(&lab, &response, host)?.expires_at, END, "{host}");
        assert_eq!(max_age_of(&response)?, LIFETIME - elapsed, "{host}");
        let cookie = cookie_value(&response, COOKIE_NAME).ok_or("no site cookie")?;
        let allowed = site_answer(&lab, &cookie, host).await?;
        assert_eq!(allowed.status(), StatusCode::OK, "{host}");
        assert!(cookies(&allowed).is_empty(), "{host}");
        let refused = login_again(&lab, &cookie, DOCS_RD).await?;
        assert_eq!(refused.status(), StatusCode::OK, "{host}: the sign-in page, never a code");
        sites.push((host, cookie));
    }
    set_clock(&mut lab, after::<LIFETIME>)?;
    for (host, cookie) in &sites {
        assert_eq!(site_answer(&lab, cookie, host).await?.status(), StatusCode::FOUND, "{host}");
    }
    let page = login_again(&lab, &signed_in, DOCS_RD).await?;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(header(&page, "location"), None);
    assert_eq!(cookie_value(&page, COOKIE_NAME), None);
    Ok(())
}


#[tokio::test]
async fn the_code_of_the_passkey_itself_ends_with_the_sign_in_too() -> TestResult {
    let mut lab = lab_over(&three_hosts())?;
    let response = finish_with(&lab, WIKI_RD).await?;
    let body = crate::login_lab::json_of(response).await?;
    let next = body.get("next").and_then(serde_json::Value::as_str).ok_or("no next")?.to_owned();
    let code = next.split_once("?code=").ok_or("no code")?.1;
    set_clock(&mut lab, after::<SOON>)?;
    let site = redeemed(&lab, code, WIKI).await?;
    assert_eq!(claims_of(&lab, &site, WIKI)?.expires_at, END);
    assert_eq!(max_age_of(&site)?, LIFETIME - SOON);
    Ok(())
}


#[tokio::test]
async fn a_sign_in_that_ends_before_the_code_is_redeemed_gives_the_dead_code_refusal() -> TestResult {
    let mut lab = lab_over(&three_hosts())?;
    let signed_in = sign_in(&lab).await?;
    set_clock(&mut lab, after::<LAST>)?;
    let code = code_for(&lab, &signed_in, WIKI_RD).await?;
    set_clock(&mut lab, after::<LIFETIME>)?;
    assert!(lock_codes(&lab.runtime.codes).values().any(|entry| entry.expires > END));
    expect_refused(&lab.runtime, req(&code), StatusCode::FORBIDDEN, WORD_BAD_CODE).await?;
    Ok(())
}


#[tokio::test]
async fn an_end_of_zero_or_already_reached_is_refused_and_the_largest_is_cut_to_the_setting() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    for session_end in [0, NOW - 1, NOW] {
        put(
            &runtime,
            CODE,
            CodeEntry {
                session_end,
                ..entry(WIKI, "/")
            },
        );
        expect_refused(&runtime, req(CODE), StatusCode::FORBIDDEN, WORD_BAD_CODE).await?;
        assert_eq!(held(&runtime), 0);
    }
    for (session_end, left) in [(NOW + 1, 1), (END, LIFETIME), (END + 1, LIFETIME), (u64::MAX, LIFETIME)] {
        put(
            &runtime,
            CODE,
            CodeEntry {
                session_end,
                ..entry(WIKI, "/")
            },
        );
        let response = redeem_code(&runtime, req(CODE)).await?;
        assert_eq!(max_age_of(&response)?, left, "{session_end}");
        let value = cookie_value(&response, COOKIE_NAME).ok_or("no cookie")?;
        let longest = SessionSettings {
            session_seconds: MAX_SESSION_SECONDS,
        };
        let claims = verify_cookie(&session_keys_of(&world)?, &longest, WIKI, &value, &|| NOW)?;
        assert_eq!(claims.expires_at, NOW + left, "{session_end}");
    }
    Ok(())
}


#[tokio::test]
async fn a_lowered_setting_shortens_the_sign_in_and_every_site_opened_from_it() -> TestResult {
    let mut lab = lab_over(&three_hosts())?;
    let signed_in = sign_in(&lab).await?;
    set_clock(&mut lab, after::<SOON>)?;
    let early = code_for(&lab, &signed_in, WIKI_RD).await?;
    set_lifetime(&lab, LOWERED)?;
    let in_flight = redeemed(&lab, &early, WIKI).await?;
    assert_eq!(claims_of(&lab, &in_flight, WIKI)?.expires_at, NOW + SOON + LOWERED);
    assert_eq!(max_age_of(&in_flight)?, LOWERED);
    let late = code_for(&lab, &signed_in, DOCS_RD).await?;
    let site = redeemed(&lab, &late, DOCS).await?;
    assert_eq!(claims_of(&lab, &site, DOCS)?.expires_at, NOW + LOWERED);
    assert_eq!(max_age_of(&site)?, LOWERED - SOON);
    set_clock(&mut lab, after::<LOWERED>)?;
    let page = login_again(&lab, &signed_in, API_RD).await?;
    assert_eq!(page.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_raised_setting_lengthens_nothing_that_comes_from_an_older_sign_in() -> TestResult {
    let mut lab = lab_over(&three_hosts())?;
    let signed_in = sign_in(&lab).await?;
    set_clock(&mut lab, after::<SOON>)?;
    set_lifetime(&lab, MAX_SESSION_SECONDS)?;
    let code = code_for(&lab, &signed_in, DOCS_RD).await?;
    let site = redeemed(&lab, &code, DOCS).await?;
    assert_eq!(claims_of(&lab, &site, DOCS)?.expires_at, END);
    assert_eq!(max_age_of(&site)?, LIFETIME - SOON);
    set_clock(&mut lab, after::<LIFETIME>)?;
    assert_eq!(login_again(&lab, &signed_in, API_RD).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_clock_that_goes_back_never_makes_a_cookie_longer_than_the_setting() -> TestResult {
    let mut lab = lab_over(&three_hosts())?;
    let signed_in = sign_in(&lab).await?;
    let held_code = code_for(&lab, &signed_in, API_RD).await?;
    set_clock(&mut lab, before::<MAX_CLOCK_SKEW_SECONDS>)?;
    let code = code_for(&lab, &signed_in, DOCS_RD).await?;
    let within = redeemed(&lab, &code, DOCS).await?;
    assert_eq!(claims_of(&lab, &within, DOCS)?.expires_at, END - MAX_CLOCK_SKEW_SECONDS);
    assert_eq!(max_age_of(&within)?, LIFETIME);
    set_clock(&mut lab, before::<LIFETIME>)?;
    assert_eq!(login_again(&lab, &signed_in, DOCS_RD).await?.status(), StatusCode::OK);
    let far = redeemed(&lab, &held_code, API).await?;
    assert_eq!(claims_of(&lab, &far, API)?.expires_at, NOW);
    assert_eq!(max_age_of(&far)?, LIFETIME);
    Ok(())
}


#[test]
fn a_code_is_never_minted_for_a_session_that_has_ended_and_dies_with_it() -> TestResult {
    let codes = Mutex::new(BTreeMap::new());
    let groups = vec!["staff".to_owned()];
    let mint = |session_end: u64| {
        let new = NewCode {
            host: WIKI,
            subject: "alice",
            groups: &groups,
            binding: "b",
            target: "/",
            source: "203.0.113.9",
            session_end,
        };
        mint_code(&codes, os_random, NOW, &new)
    };
    assert_eq!(mint(0), Err(CodeRefusal::SessionEnded));
    assert_eq!(mint(NOW), Err(CodeRefusal::SessionEnded));
    assert!(lock_codes(&codes).is_empty());
    let short = mint(NOW + SOON)?;
    let taken = take_code(&codes, &short, NOW + SOON - 1).ok_or("not live")?;
    assert_eq!((taken.session_end, taken.expires), (NOW + SOON, NOW + CODE_SECONDS));
    let dead = mint(NOW + SOON)?;
    assert_eq!(take_code(&codes, &dead, NOW + SOON), None);
    Ok(())
}


#[test]
fn issuing_for_an_ended_session_is_an_audited_401() -> TestResult {
    let lab = lab_over(&three_hosts())?;
    let rights = current_config(lab.runtime.rights.as_ref().ok_or("no rights")?);
    let rd = RdTarget {
        host: WIKI.to_owned(),
        target: "/".to_owned(),
        sb: "b".to_owned(),
    };
    let groups = vec!["soc-analysts".to_owned()];
    let issued = issue_code(&lab.app, &lab.runtime, &rights, ("req-1", "203.0.113.9"), (&rd, "alice", &groups, NOW));
    assert!(matches!(issued, Err(ApiError::Unauthorized)));
    assert!(audit_text(&lab)?.contains("session_ended"));
    assert!(lock_codes(&lab.runtime.codes).is_empty());
    Ok(())
}


#[test]
fn a_minted_cookie_ends_at_the_earlier_of_the_sign_in_and_the_setting_and_max_age_says_so() -> TestResult {
    let world = world()?;
    let keys = session_keys_of(&world)?;
    let settings = SessionSettings { session_seconds: LIFETIME };
    let cases = [
        (None, LIFETIME),
        (Some(u64::MAX), LIFETIME),
        (Some(END + 1), LIFETIME),
        (Some(END - 1), LIFETIME - 1),
        (Some(NOW + 1), 1),
        (Some(NOW), 0),
    ];
    for (sign_in_end, left) in cases {
        let request = MintRequest {
            subject: "alice",
            groups: &[],
            host: WIKI,
            sign_in_end,
        };
        let minted = mint_cookie(&keys, &settings, &request, &|| NOW, os_random)?;
        assert_eq!((minted.ends_at, minted.max_age), (NOW + left, left), "{sign_in_end:?}");
        assert!(set_cookie_text(&minted).ends_with(&format!("; Max-Age={left}")), "{sign_in_end:?}");
    }
    let past = MintRequest {
        subject: "alice",
        groups: &[],
        host: WIKI,
        sign_in_end: Some(0),
    };
    let dead = mint_cookie(&keys, &settings, &past, &|| NOW, os_random)?;
    assert_eq!((dead.ends_at, dead.max_age), (0, 0));
    assert!(verify_cookie(&keys, &settings, WIKI, &dead.value, &|| NOW).is_err());
    Ok(())
}
