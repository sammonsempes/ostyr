use crate::codes::{filled, SOURCE};
use crate::endpoint::{ask, asked, forwarded, Asked};
use crate::exchange::{cookies, header, redeem_code, req, START};
use crate::fixture::{cookie_for, NOW, WIKI};
use crate::login::{finish_call, good_assertion, open_page, start_id};
use crate::login_lab::{
    audit_text, failing_random, json_of, lab_over, lab_with_random, rights_text, send, set_cookies, with_header, Call, Endpoint, Lab, AUTH_HOST,
};
use crate::login_zit::calls_of;
use crate::types::TestResult;
use axum::http::{Method, StatusCode};
use axum::response::Response;
use forward_auth::codes::{digest_text, lock_codes};
use forward_auth::limits::{CODES_MAX, CODES_PER_SOURCE_MAX, CODE_ENCODED, CODE_SECONDS};
use forward_auth::login::rd_target;
use forward_auth::session::COOKIE_NAME;
use serde_json::{json, Value};
use url::Url;


pub const DOCS: &str = "docs.example.org";


pub const WIKI_RD: &str = "https%3A%2F%2Fwiki%2Eexample%2Eorg%2Fpath%3Fq%3D1";


pub const DOCS_RD: &str = "https%3A%2F%2Fdocs%2Eexample%2Eorg%2F";


pub const EXCHANGE_PREFIX: &str = "https://wiki.example.org/.ostyr/sso/exchange?code=";


pub fn sb() -> String {
    digest_text(START)
}


pub fn query(rd: &str) -> String {
    format!("?rd={rd}&sb={}", sb())
}


pub fn two_hosts() -> String {
    crate::common::file(&[
        crate::common::service("wiki", &[WIKI], &[], &["soc-analysts"]),
        crate::common::service("docs", &[DOCS], &[], &["readers"]),
    ])
}


pub fn session_call(lab: &Lab, groups: &[&str], rd: &str) -> Result<Call, Box<dyn std::error::Error>> {
    let cookie = cookie_for(&lab.world, "alice", groups, AUTH_HOST, NOW)?;
    Ok(with_header(
        crate::login_lab::call(Method::GET, &format!("/login{}", query(rd))),
        "cookie",
        &format!("{COOKIE_NAME}={cookie}"),
    ))
}


pub fn code_of_location(location: &str) -> Result<String, Box<dyn std::error::Error>> {
    let code = location.strip_prefix(EXCHANGE_PREFIX).ok_or("not an exchange address")?;
    assert_eq!(code.len(), CODE_ENCODED);
    Ok(code.to_owned())
}


pub async fn finish_with(lab: &Lab, rd: &str) -> Result<Response, Box<dyn std::error::Error>> {
    let (binding, _) = open_page(lab, &query(rd)).await?;
    let id = start_id(lab, &binding, "alice").await?;
    send(lab, Endpoint::Finish, finish_call(&binding, &id, &good_assertion())).await
}


#[tokio::test]
async fn a_passkey_login_with_rd_ends_in_a_code_for_the_target_host_and_the_exchange_redeems_it() -> TestResult {
    let lab = lab_over(&rights_text(&["soc-analysts"]))?;
    let response = finish_with(&lab, WIKI_RD).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(&response, "cache-control").as_deref(), Some("no-store"));
    assert_eq!(header(&response, "referrer-policy").as_deref(), Some("no-referrer"));
    let sessions = set_cookies(&response);
    assert!(sessions.iter().any(|cookie| cookie.starts_with("__Host-ostyr-sso=")));
    let body: Value = json_of(response).await?;
    let next = body.get("next").and_then(Value::as_str).ok_or("no next")?.to_owned();
    let code = code_of_location(&next)?;
    {
        let held = lock_codes(&lab.runtime.codes);
        let stored = held.get(&digest_text(&code)).ok_or("no entry")?;
        assert_eq!(
            (stored.host.as_str(), stored.target.as_str(), stored.binding.as_str()),
            (WIKI, "/path?q=1", sb().as_str())
        );
        assert_eq!(stored.groups, vec!["soc-analysts".to_owned()]);
        assert!(stored.expires > NOW && stored.expires <= NOW + CODE_SECONDS);
        assert!(!audit_text(&lab)?.contains(&code));
    }
    let redeemed = redeem_code(&lab.runtime, req(&code)).await?;
    assert_eq!(redeemed.status(), StatusCode::FOUND);
    assert_eq!(header(&redeemed, "location").as_deref(), Some("/path?q=1"));
    let cookie = cookies(&redeemed).into_iter().next().ok_or("no cookie")?;
    let value = cookie
        .strip_prefix(&format!("{COOKIE_NAME}="))
        .and_then(|rest| rest.split(';').next())
        .ok_or("no value")?
        .to_owned();
    let verified = ask(
        &lab.runtime,
        Asked {
            headers: forwarded(&[("cookie", &format!("{COOKIE_NAME}={value}"))]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(verified.status(), StatusCode::OK);
    assert_eq!(redeem_code(&lab.runtime, req(&code)).await?.status(), StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn a_login_without_rd_keeps_next_at_the_root_and_adds_no_code() -> TestResult {
    let lab = lab_over(&rights_text(&["soc-analysts"]))?;
    let (binding, _) = open_page(&lab, "").await?;
    let id = start_id(&lab, &binding, "alice").await?;
    let response = send(&lab, Endpoint::Finish, finish_call(&binding, &id, &good_assertion())).await?;
    assert_eq!(header(&response, "referrer-policy"), None);
    assert_eq!(json_of(response).await?, json!({"next": "/"}));
    assert!(lock_codes(&lab.runtime.codes).is_empty());
    Ok(())
}


#[tokio::test]
async fn an_rd_without_sb_and_an_sb_without_rd_are_a_fixed_400_on_both_branches() -> TestResult {
    let lab = lab_over(&rights_text(&["soc-analysts"]))?;
    let cookie = cookie_for(&lab.world, "alice", &["soc-analysts"], AUTH_HOST, NOW)?;
    for suffix in [format!("?rd={WIKI_RD}"), format!("?sb={}", sb()), format!("?rd={WIKI_RD}&sb=short")] {
        let plain = send(&lab, Endpoint::Login, crate::login_lab::call(Method::GET, &format!("/login{suffix}"))).await?;
        assert_eq!(plain.status(), StatusCode::BAD_REQUEST, "{suffix}");
        let signed = with_header(
            crate::login_lab::call(Method::GET, &format!("/login{suffix}")),
            "cookie",
            &format!("{COOKIE_NAME}={cookie}"),
        );
        let answer = send(&lab, Endpoint::Login, signed).await?;
        assert_eq!(answer.status(), StatusCode::BAD_REQUEST, "{suffix}");
        assert!(set_cookies(&answer).is_empty());
    }
    assert!(lock_codes(&lab.runtime.codes).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_valid_auth_cookie_and_rd_give_the_code_redirect_with_no_passkey_and_no_zitadel_call() -> TestResult {
    let lab = lab_over(&two_hosts())?;
    let response = send(&lab, Endpoint::Login, session_call(&lab, &["soc-analysts", "readers"], WIKI_RD)?).await?;
    assert_eq!(response.status(), StatusCode::FOUND);
    let location = header(&response, "location").ok_or("no location")?;
    let code = code_of_location(&location)?;
    assert_eq!(header(&response, "cache-control").as_deref(), Some("no-store"));
    assert_eq!(header(&response, "referrer-policy").as_deref(), Some("no-referrer"));
    assert!(set_cookies(&response).is_empty());
    assert!(calls_of(&lab.zit).is_empty());
    assert_eq!(crate::login::contexts_len(&lab), 0);
    let held = lock_codes(&lab.runtime.codes);
    let stored = held.get(&digest_text(&code)).ok_or("no entry")?;
    assert_eq!(stored.groups, vec!["soc-analysts".to_owned()]);
    assert_eq!(stored.target, "/path?q=1");
    assert_eq!(stored.source, SOURCE);
    assert_eq!(stored.subject, "alice");
    Ok(())
}


#[tokio::test]
async fn a_cookie_whose_groups_no_longer_reach_the_rd_host_is_the_audited_403() -> TestResult {
    let lab = lab_over(&two_hosts())?;
    let response = send(&lab, Endpoint::Login, session_call(&lab, &["soc-analysts"], DOCS_RD)?).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(set_cookies(&response).is_empty());
    assert_eq!(header(&response, "location"), None);
    assert!(audit_text(&lab)?.contains("no_group"));
    assert!(lock_codes(&lab.runtime.codes).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_cookie_that_is_not_the_auth_hosts_gets_the_page_not_a_code() -> TestResult {
    let lab = lab_over(&rights_text(&["soc-analysts"]))?;
    let foreign = cookie_for(&lab.world, "alice", &["soc-analysts"], WIKI, NOW)?;
    let asked_call = with_header(
        crate::login_lab::call(Method::GET, &format!("/login{}", query(WIKI_RD))),
        "cookie",
        &format!("{COOKIE_NAME}={foreign}"),
    );
    let response = send(&lab, Endpoint::Login, asked_call).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(set_cookies(&response).iter().any(|cookie| cookie.starts_with("__Host-ostyr-login=")));
    assert!(lock_codes(&lab.runtime.codes).is_empty());
    assert_eq!(crate::login::contexts_len(&lab), 1);
    Ok(())
}


#[tokio::test]
async fn the_per_source_cap_is_a_429_and_the_global_cap_a_503_before_any_cookie() -> TestResult {
    let lab = lab_over(&rights_text(&["soc-analysts"]))?;
    for _ in 0..CODES_PER_SOURCE_MAX {
        let response = send(&lab, Endpoint::Login, session_call(&lab, &["soc-analysts"], WIKI_RD)?).await?;
        assert_eq!(response.status(), StatusCode::FOUND);
    }
    let capped = send(&lab, Endpoint::Login, session_call(&lab, &["soc-analysts"], WIKI_RD)?).await?;
    assert_eq!(capped.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(set_cookies(&capped).is_empty());
    assert!(audit_text(&lab)?.contains("codes_source_full"));
    let finish = finish_with(&lab, WIKI_RD).await?;
    assert_eq!(finish.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(set_cookies(&finish).is_empty());
    lock_codes(&lab.runtime.codes).clear();
    for index in 0..CODES_MAX {
        lock_codes(&lab.runtime.codes).insert(format!("k{index}"), filled(&format!("s{index}"), NOW + CODE_SECONDS));
    }
    let full = send(&lab, Endpoint::Login, session_call(&lab, &["soc-analysts"], WIKI_RD)?).await?;
    assert_eq!(full.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(set_cookies(&full).is_empty());
    let refused_finish = finish_with(&lab, WIKI_RD).await?;
    assert_eq!(refused_finish.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(set_cookies(&refused_finish).is_empty());
    assert!(audit_text(&lab)?.contains("codes_full"));
    assert_eq!(lock_codes(&lab.runtime.codes).len(), CODES_MAX);
    Ok(())
}


#[tokio::test]
async fn a_passkey_login_whose_groups_do_not_reach_the_rd_host_gets_no_cookie_at_all() -> TestResult {
    let lab = lab_over(&two_hosts())?;
    let response = finish_with(&lab, DOCS_RD).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(set_cookies(&response).is_empty());
    assert!(lock_codes(&lab.runtime.codes).is_empty());
    assert!(audit_text(&lab)?.contains("no_group"));
    Ok(())
}


#[tokio::test]
async fn a_failing_random_source_mints_no_code_and_gives_no_redirect() -> TestResult {
    let lab = lab_with_random(failing_random)?;
    let response = send(&lab, Endpoint::Login, session_call(&lab, &["soc-analysts"], WIKI_RD)?).await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(header(&response, "location"), None);
    assert!(lock_codes(&lab.runtime.codes).is_empty());
    assert!(audit_text(&lab)?.contains("random_failed"));
    Ok(())
}


#[test]
fn the_target_of_an_rd_is_its_host_path_and_query_and_nothing_else() -> TestResult {
    let found = rd_target(&Url::parse("https://wiki.example.org/a/b?x=1&y=%20z")?, "sb".to_owned());
    assert_eq!(
        (found.host.as_str(), found.target.as_str(), found.sb.as_str()),
        (WIKI, "/a/b?x=1&y=%20z", "sb")
    );
    assert_eq!(rd_target(&Url::parse("https://wiki.example.org")?, String::new()).target, "/");
    assert_eq!(rd_target(&Url::parse("mailto:someone@example.org")?, String::new()).host, "");
    Ok(())
}
