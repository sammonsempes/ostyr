use crate::types::TestResult;
use axum::http::{HeaderMap, HeaderValue};
use forward_auth::limits::{LOGIN_BINDING_ENCODED, LOGIN_CONTEXTS_MAX, LOGIN_CONTEXTS_PER_SOURCE, MAX_HEADER_BYTES};
use forward_auth::login_state::{
    attach_challenge, clear_login_cookie_text, encoded_cookie, has_context, insert_context, login_cookie_text, login_cookie_value, prune_contexts,
    refusal_reason, take_context, ContextRefusal,
};
use forward_auth::types::LoginContext;
use std::collections::BTreeMap;
use std::sync::Mutex;
use time::{Duration, OffsetDateTime};


pub const ELAPSED: i64 = 601;


pub const COOKIE_LENGTH: usize = 43;


pub fn context(source: &str, now: OffsetDateTime) -> LoginContext {
    LoginContext {
        rd: None,
        source: source.to_owned(),
        created: now,
        challenge_id: None,
    }
}


pub fn headers(values: &[&str]) -> Result<HeaderMap, Box<dyn std::error::Error>> {
    let mut map = HeaderMap::new();
    for value in values {
        map.append("cookie", HeaderValue::from_str(value)?);
    }
    Ok(map)
}


#[test]
fn the_cookie_texts_have_the_fixed_attributes() -> TestResult {
    assert_eq!(
        login_cookie_text("v"),
        "__Host-ostyr-login=v; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=600"
    );
    assert_eq!(
        clear_login_cookie_text(),
        "__Host-ostyr-login=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax"
    );
    Ok(())
}


#[test]
fn only_one_well_formed_cookie_is_read() -> TestResult {
    let good = "A".repeat(COOKIE_LENGTH);
    assert_eq!(
        login_cookie_value(&headers(&[&format!("a=b; __Host-ostyr-login={good}")])?),
        Some(good.as_str())
    );
    assert_eq!(
        login_cookie_value(&headers(&[&format!("__Host-ostyr-login ={good}")])?),
        Some(good.as_str())
    );
    assert_eq!(
        login_cookie_value(&headers(&[&format!("__Host-ostyr-login={good}"), &format!("__Host-ostyr-login={good}")])?),
        None
    );
    assert_eq!(login_cookie_value(&headers(&["__Host-ostyr-login=short"])?), None);
    assert_eq!(login_cookie_value(&headers(&["other=1"])?), None);
    assert_eq!(login_cookie_value(&HeaderMap::new()), None);
    let mut odd = HeaderMap::new();
    odd.append("cookie", HeaderValue::from_bytes(b"__Host-ostyr-login=\xe9")?);
    assert_eq!(login_cookie_value(&odd), None);
    Ok(())
}


#[test]
fn a_context_is_single_use_and_expires() -> TestResult {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::days(1);
    let contexts = Mutex::new(BTreeMap::new());
    assert_eq!(insert_context(&contexts, now, ("k".to_owned(), context("s", now)), None), Ok(Vec::new()));
    assert!(has_context(&contexts, "k", now));
    assert!(!has_context(&contexts, "other", now));
    assert!(!has_context(&contexts, "k", now + Duration::seconds(ELAPSED)));
    assert_eq!(attach_challenge(&contexts, "k", now, "one"), Some(None));
    assert_eq!(attach_challenge(&contexts, "k", now, "two"), Some(Some("one".to_owned())));
    assert_eq!(attach_challenge(&contexts, "none", now, "x"), None);
    assert_eq!(attach_challenge(&contexts, "k", now + Duration::seconds(ELAPSED), "x"), None);
    assert!(take_context(&contexts, "k", now).is_some());
    assert!(take_context(&contexts, "k", now).is_none());
    assert!(insert_context(&contexts, now, ("k".to_owned(), context("s", now)), None).is_ok());
    assert!(take_context(&contexts, "k", now + Duration::seconds(ELAPSED)).is_none());
    Ok(())
}


#[test]
fn the_bounds_name_which_one_refused_and_pruning_reports_the_ceremonies() -> TestResult {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::days(1);
    let contexts = Mutex::new(BTreeMap::new());
    for index in 0..LOGIN_CONTEXTS_PER_SOURCE {
        assert!(insert_context(&contexts, now, (format!("k{index}"), context("s", now)), None).is_ok());
    }
    assert_eq!(
        insert_context(&contexts, now, ("x".to_owned(), context("s", now)), None),
        Err(ContextRefusal::Source)
    );
    assert_eq!(
        insert_context(&contexts, now, ("y".to_owned(), context("t", now)), Some("k0")).map(|ended| ended.len()),
        Ok(0)
    );
    assert_eq!(refusal_reason(ContextRefusal::Source), "login_source_full");
    assert_eq!(refusal_reason(ContextRefusal::Table), "login_table_full");
    let full = Mutex::new(
        (0..LOGIN_CONTEXTS_MAX)
            .map(|index| (format!("k{index}"), context(&format!("s{index}"), now)))
            .collect(),
    );
    assert_eq!(
        insert_context(&full, now, ("x".to_owned(), context("z", now)), None),
        Err(ContextRefusal::Table)
    );
    let mut map = BTreeMap::new();
    map.insert(
        "old".to_owned(),
        LoginContext {
            challenge_id: Some("c".to_owned()),
            ..context("s", now - Duration::seconds(ELAPSED))
        },
    );
    map.insert("new".to_owned(), context("s", now));
    assert_eq!(prune_contexts(&mut map, now), ["c".to_owned()]);
    assert_eq!(map.len(), 1);
    Ok(())
}


#[test]
fn cookie_fields_over_the_header_bound_are_never_parsed() -> TestResult {
    let good = "A".repeat(LOGIN_BINDING_ENCODED);
    let padded = format!("pad={}; __Host-ostyr-login={good}", "x".repeat(MAX_HEADER_BYTES));
    assert_eq!(login_cookie_value(&headers(&[&padded])?), None);
    assert_eq!(
        encoded_cookie(&headers(&[&format!("__Host-ostyr-sso-start={good}")])?, "__Host-ostyr-sso-start"),
        Some(good.as_str())
    );
    assert_eq!(
        encoded_cookie(&headers(&[&format!("__Host-ostyr-sso-start={good}")])?, "__Host-ostyr-login"),
        None
    );
    Ok(())
}
