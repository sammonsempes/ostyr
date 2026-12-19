use crate::common::{base, names, rights};
use crate::types::TestResult;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use core_auth::random::os_random;
use forward_auth::key::session_keys;
use forward_auth::session::{mint_cookie, seal_payload, COOKIE_NAME};
use forward_auth::types::{
    Claims, Context, Decision, MintRequest, Payload, Reason, Rights, SessionKey, SessionKeys, SessionSettings, Target, Verdict,
};
use forward_auth::verify::{
    denied_reason, encoded_separator, forwarded_host, forwarded_uri, granted_groups, identity, login_location, navigates, single, target_of, verdict,
    FORWARDED_HOST, FORWARDED_METHOD, FORWARDED_URI,
};
use secrecy::SecretSlice;
use std::error::Error;


const ODD_BYTE: u8 = 0xff;


const BODY_BYTE: u8 = 1;


const QUERY_START: usize = 2;


const NOW: u64 = 1_800_000_000;


const LIFETIME: u64 = 3_600;


const WIKI: &str = "wiki.example.org";


const API: &str = "api.example.org";


const LOGIN: &str = "https://auth.example.org/login";


const KEY_BYTES: [u8; 32] = [7; 32];


const OTHER_KEY_BYTES: [u8; 32] = [9; 32];


const HOST_MAX: usize = 253;


const URI_MAX: usize = 2_048;


const SHORT_KEY: usize = 5;


const BODY_FILL: usize = 40;


fn key(id: &str, bytes: &[u8]) -> SessionKey {
    SessionKey {
        id: id.to_owned(),
        key: SecretSlice::from(bytes.to_vec()),
        identity: String::new(),
    }
}


fn keys() -> Result<SessionKeys, Box<dyn Error>> {
    Ok(session_keys(key("cur", &KEY_BYTES), None)?)
}


fn settings() -> SessionSettings {
    SessionSettings { session_seconds: LIFETIME }
}


fn cookie_at(subject: &str, groups: &[&str], host: &str, now: u64) -> Result<String, Box<dyn Error>> {
    let member_of = names(groups);
    let request = MintRequest {
        subject,
        groups: &member_of,
        host,
    };
    Ok(mint_cookie(&keys()?, &settings(), &request, &move || now, os_random)?)
}


fn cookie(groups: &[&str]) -> Result<String, Box<dyn Error>> {
    cookie_at("alice", groups, WIKI, NOW)
}


fn header(pairs: &[(&str, &str)]) -> Result<HeaderMap, Box<dyn Error>> {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.append(HeaderName::from_bytes(name.as_bytes())?, HeaderValue::from_str(value)?);
    }
    Ok(map)
}


fn request(extra: &[(&str, &str)]) -> Result<HeaderMap, Box<dyn Error>> {
    let mut map = header(&[("x-forwarded-host", WIKI), ("x-forwarded-uri", "/"), ("x-forwarded-method", "GET")])?;
    for (name, value) in extra {
        map.append(HeaderName::from_bytes(name.as_bytes())?, HeaderValue::from_str(value)?);
    }
    Ok(map)
}


fn with_cookie(text: &str) -> Result<HeaderMap, Box<dyn Error>> {
    request(&[("cookie", &format!("{COOKIE_NAME}={text}"))])
}


fn decide_over(rights_text: &Rights, key_set: &SessionKeys, headers: &HeaderMap) -> Verdict {
    let context = Context {
        rights: rights_text,
        keys: key_set,
        session: &settings(),
        login: LOGIN,
        clock: &|| NOW,
    };
    verdict(&context, headers)
}


fn run(headers: &HeaderMap) -> Result<Verdict, Box<dyn Error>> {
    Ok(decide_over(&rights(&base())?, &keys()?, headers))
}


fn forbidden(word: &'static str) -> Verdict {
    Verdict::Forbidden(word)
}


fn login_for(uri: &str) -> String {
    login_location(
        LOGIN,
        &Target {
            host: WIKI.to_owned(),
            path: uri.to_owned(),
            uri: uri.to_owned(),
        },
    )
}


#[test]
fn a_valid_session_of_a_right_group_is_allowed_with_the_deciding_groups_only() -> TestResult {
    let allowed = run(&with_cookie(&cookie(&["staff", "other"])?)?)?;
    assert_eq!(
        allowed,
        Verdict::Allow {
            user: "alice".to_owned(),
            groups: "staff".to_owned()
        }
    );
    let admin = request(&[("cookie", &format!("{COOKIE_NAME}={}", cookie(&["staff", "admins", "z"])?))])?;
    let mut headers = admin;
    headers.insert(FORWARDED_URI, HeaderValue::from_static("/admin/panel?x=1"));
    assert_eq!(
        run(&headers)?,
        Verdict::Allow {
            user: "alice".to_owned(),
            groups: "admins".to_owned()
        }
    );
    Ok(())
}


#[test]
fn a_valid_session_outside_the_groups_is_a_named_403() -> TestResult {
    assert_eq!(run(&with_cookie(&cookie(&["dev"])?)?)?, forbidden("no_right"));
    assert_eq!(run(&with_cookie(&cookie(&[])?)?)?, forbidden("no_group"));
    let mut admin_only = with_cookie(&cookie(&["staff"])?)?;
    admin_only.insert(FORWARDED_URI, HeaderValue::from_static("/admin"));
    assert_eq!(run(&admin_only)?, forbidden("no_right"));
    Ok(())
}


#[test]
fn a_host_or_path_no_rule_covers_is_a_403_before_any_cookie_or_redirect() -> TestResult {
    let mut unknown = request(&[])?;
    unknown.insert(FORWARDED_HOST, HeaderValue::from_static("other.example.org"));
    assert_eq!(run(&unknown)?, forbidden("no_service"));
    let mut api_only = request(&[])?;
    api_only.insert(FORWARDED_HOST, HeaderValue::from_static(API));
    api_only.insert(FORWARDED_URI, HeaderValue::from_static("/private"));
    assert_eq!(run(&api_only)?, forbidden("no_service"));
    let mut spaced = request(&[])?;
    spaced.insert(FORWARDED_URI, HeaderValue::from_static("/a b"));
    assert_eq!(run(&spaced)?, forbidden("bad_path"));
    Ok(())
}


#[test]
fn no_or_a_bad_session_is_a_redirect_for_a_navigation_and_a_401_for_the_rest() -> TestResult {
    assert_eq!(run(&request(&[])?)?, Verdict::Login(login_for("/")));
    let mut head = request(&[])?;
    head.insert(FORWARDED_METHOD, HeaderValue::from_static("HEAD"));
    assert_eq!(run(&head)?, Verdict::Login(login_for("/")));
    for method in ["POST", "get", "OPTIONS"] {
        let mut other = request(&[])?;
        other.insert(FORWARDED_METHOD, HeaderValue::from_str(method)?);
        assert_eq!(run(&other)?, Verdict::Unauthorized(LOGIN.to_owned()), "{method}");
    }
    let mut missing = request(&[])?;
    missing.remove(FORWARDED_METHOD);
    assert_eq!(run(&missing)?, Verdict::Unauthorized(LOGIN.to_owned()));
    let mut twice = request(&[("x-forwarded-method", "GET")])?;
    assert_eq!(run(&twice)?, Verdict::Unauthorized(LOGIN.to_owned()));
    twice.remove(FORWARDED_METHOD);
    assert_eq!(run(&twice)?, Verdict::Unauthorized(LOGIN.to_owned()));
    Ok(())
}


#[test]
fn the_redirect_names_the_checked_host_and_the_raw_uri_percent_encoded() -> TestResult {
    let mut headers = request(&[])?;
    headers.insert(FORWARDED_URI, HeaderValue::from_static("/docs/a?x=1&y=https://evil"));
    match run(&headers)? {
        Verdict::Login(location) => {
            assert_eq!(
                location,
                format!("{LOGIN}?rd=https%3A%2F%2Fwiki%2Eexample%2Eorg%2Fdocs%2Fa%3Fx%3D1%26y%3Dhttps%3A%2F%2Fevil")
            );
            Ok(())
        }
        other => Err(format!("{other:?}").into()),
    }
}


#[test]
fn every_cookie_failure_is_no_session_never_an_allow() -> TestResult {
    let good = cookie(&["staff"])?;
    let other_key = session_keys(key("cur", &OTHER_KEY_BYTES), None)?;
    let forged = mint_cookie(
        &other_key,
        &settings(),
        &MintRequest {
            subject: "alice",
            groups: &names(&["staff"]),
            host: WIKI,
        },
        &|| NOW,
        os_random,
    )?;
    let expired = cookie_at("alice", &["staff"], WIKI, NOW - LIFETIME - 1)?;
    let other_host = cookie_at("alice", &["staff"], API, NOW)?;
    for text in [forged, expired, other_host, "garbage".to_owned(), String::new()] {
        assert_eq!(run(&with_cookie(&text)?)?, Verdict::Login(login_for("/")), "{text}");
    }
    let two_fields = request(&[("cookie", "a=b"), ("cookie", &format!("{COOKIE_NAME}={good}"))])?;
    assert!(matches!(run(&two_fields)?, Verdict::Allow { .. }));
    let duplicate = request(&[
        ("cookie", &format!("{COOKIE_NAME}={good}")),
        ("cookie", &format!("x=1; {COOKIE_NAME}={good}")),
    ])?;
    assert_eq!(run(&duplicate)?, Verdict::Login(login_for("/")));
    let spaced = request(&[
        ("cookie", &format!("{COOKIE_NAME}={good}")),
        ("cookie", &format!("{COOKIE_NAME} ={good}")),
    ])?;
    assert_eq!(run(&spaced)?, Verdict::Login(login_for("/")));
    let mut odd = request(&[])?;
    odd.append("cookie", HeaderValue::from_bytes(&[ODD_BYTE])?);
    assert_eq!(run(&odd)?, Verdict::Login(login_for("/")));
    Ok(())
}


#[test]
fn a_subject_with_a_line_break_never_reaches_a_header() -> TestResult {
    let key_set = keys()?;
    let payload = Payload {
        sub: "bob\r\nSet-Cookie: x=1".to_owned(),
        groups: names(&["staff"]),
        iat: NOW,
        exp: NOW + LIFETIME,
        host: WIKI.to_owned(),
    };
    let sealed = seal_payload(&key_set.current, &payload, os_random)?;
    assert_eq!(
        decide_over(&rights(&base())?, &key_set, &with_cookie(&sealed)?),
        Verdict::Login(login_for("/"))
    );
    let claims = Claims {
        subject: "a b".to_owned(),
        groups: names(&["staff"]),
        issued_at: NOW,
        expires_at: NOW,
        key_id: "cur".to_owned(),
    };
    assert_eq!(identity(&rights(&base())?, "wiki", &claims), forbidden("bad_subject"));
    Ok(())
}


#[test]
fn a_crypto_failure_of_our_own_is_a_503_not_a_login() -> TestResult {
    let short = session_keys_unchecked(key("cur", &KEY_BYTES[..SHORT_KEY]));
    let body = data_encoding::BASE64URL_NOPAD.encode(&[BODY_BYTE; BODY_FILL]);
    let headers = with_cookie(&format!("v1.cur.{body}"))?;
    assert_eq!(decide_over(&rights(&base())?, &short, &headers), Verdict::Unavailable);
    Ok(())
}


fn session_keys_unchecked(current: SessionKey) -> SessionKeys {
    SessionKeys { current, previous: None }
}


#[test]
fn the_host_header_is_one_checked_value_with_only_443_stripped() -> TestResult {
    let host = |value: &str| -> Result<Result<String, Reason>, Box<dyn Error>> { Ok(forwarded_host(&header(&[("x-forwarded-host", value)])?)) };
    assert_eq!(host("Wiki.Example.Org")?, Ok(WIKI.to_owned()));
    assert_eq!(host("wiki.example.org:443")?, Ok(WIKI.to_owned()));
    for bad in [
        "wiki.example.org:8443",
        "wiki.example.org:443:443",
        "wiki.example.org:",
        "",
        "bad host",
        &"a".repeat(HOST_MAX + 1),
    ] {
        assert_eq!(host(bad)?, Err(Reason::BadHost), "{bad}");
    }
    assert_eq!(forwarded_host(&HeaderMap::new()), Err(Reason::BadHost));
    let twice = header(&[("x-forwarded-host", WIKI), ("x-forwarded-host", WIKI)])?;
    assert_eq!(forwarded_host(&twice), Err(Reason::BadHost));
    let mut raw = HeaderMap::new();
    raw.insert(FORWARDED_HOST, HeaderValue::from_bytes(&[ODD_BYTE])?);
    assert_eq!(forwarded_host(&raw), Err(Reason::BadHost));
    assert_eq!(single(&raw, &FORWARDED_HOST), None);
    let long_label = format!("{}.example.org", "a".repeat(HOST_MAX));
    assert_eq!(host(&long_label)?, Err(Reason::BadHost));
    Ok(())
}


#[test]
fn the_uri_header_is_one_bounded_value_starting_with_a_single_slash() -> TestResult {
    let uri =
        |value: &str| -> Result<Result<(String, String), Reason>, Box<dyn Error>> { Ok(forwarded_uri(&header(&[("x-forwarded-uri", value)])?)) };
    assert_eq!(uri("/a/b?x=%2f")?, Ok(("/a/b".to_owned(), "/a/b?x=%2f".to_owned())));
    assert_eq!(uri("/")?, Ok(("/".to_owned(), "/".to_owned())));
    let exact = format!("/?{}", "q".repeat(URI_MAX - QUERY_START));
    assert_eq!(uri(&exact)?, Ok(("/".to_owned(), exact.clone())));
    let over = format!("/?{}", "q".repeat(URI_MAX - 1));
    for bad in [
        "a/b",
        "",
        "//evil.example/x",
        "http://wiki.example.org/",
        "/a%2fb",
        "/a%2Fb",
        "/a%5cb",
        "/a%5Cb",
        &over,
    ] {
        assert_eq!(uri(bad)?, Err(Reason::BadPath), "{bad}");
    }
    assert_eq!(forwarded_uri(&HeaderMap::new()), Err(Reason::BadPath));
    let twice = header(&[("x-forwarded-uri", "/"), ("x-forwarded-uri", "/")])?;
    assert_eq!(forwarded_uri(&twice), Err(Reason::BadPath));
    assert!(encoded_separator("/x%2F") && encoded_separator("/x%5c") && !encoded_separator("/x%2e"));
    Ok(())
}


#[test]
fn an_encoded_slash_is_refused_before_the_decision_even_with_a_right_session() -> TestResult {
    let session = cookie(&["staff"])?;
    for path in ["/public%2fx", "/public%5cx", "/PUBLIC%2Fx"] {
        let mut headers = with_cookie(&session)?;
        headers.insert(FORWARDED_URI, HeaderValue::from_str(path)?);
        assert_eq!(run(&headers)?, forbidden("bad_path"), "{path}");
    }
    let mut fine = with_cookie(&session)?;
    fine.insert(FORWARDED_URI, HeaderValue::from_static("/public/x%20y"));
    assert_eq!(run(&fine)?, forbidden("bad_path"));
    fine.insert(FORWARDED_URI, HeaderValue::from_static("/public/x?next=%2f"));
    assert!(matches!(run(&fine)?, Verdict::Allow { .. }));
    Ok(())
}


#[test]
fn a_header_that_does_not_name_a_host_or_path_is_refused_first() -> TestResult {
    let mut no_host = with_cookie(&cookie(&["staff"])?)?;
    no_host.remove(FORWARDED_HOST);
    assert_eq!(run(&no_host)?, forbidden("bad_host"));
    let mut duplicated = with_cookie(&cookie(&["staff"])?)?;
    duplicated.append(FORWARDED_HOST, HeaderValue::from_static("evil.example.org"));
    assert_eq!(run(&duplicated)?, forbidden("bad_host"));
    let mut no_uri = with_cookie(&cookie(&["staff"])?)?;
    no_uri.remove(FORWARDED_URI);
    assert_eq!(run(&no_uri)?, forbidden("bad_path"));
    let target = target_of(&request(&[])?);
    assert_eq!(
        target,
        Ok(Target {
            host: WIKI.to_owned(),
            path: "/".to_owned(),
            uri: "/".to_owned()
        })
    );
    Ok(())
}


#[test]
fn a_port_443_host_is_one_value_for_the_cookie_and_the_decision() -> TestResult {
    let mut headers = with_cookie(&cookie(&["staff"])?)?;
    headers.insert(FORWARDED_HOST, HeaderValue::from_static("WIKI.example.org:443"));
    assert!(matches!(run(&headers)?, Verdict::Allow { .. }));
    headers.insert(FORWARDED_HOST, HeaderValue::from_static("wiki.example.org:444"));
    assert_eq!(run(&headers)?, forbidden("bad_host"));
    Ok(())
}


#[test]
fn the_pure_helpers_pin_their_branches() -> TestResult {
    assert_eq!(denied_reason(&Decision::Allow { service: "x".to_owned() }), Reason::NoGroup);
    assert_eq!(denied_reason(&Decision::Deny(Reason::NoRight)), Reason::NoRight);
    assert!(navigates(&request(&[])?));
    assert!(!navigates(&header(&[])?));
    let claims = Claims {
        subject: "alice".to_owned(),
        groups: names(&["b", "staff", "a"]),
        issued_at: NOW,
        expires_at: NOW,
        key_id: "cur".to_owned(),
    };
    let rule_set = rights(&base())?;
    assert_eq!(granted_groups(&rule_set, "wiki", &claims), "staff");
    assert_eq!(granted_groups(&rule_set, "missing", &claims), "");
    assert_eq!(login_for("/x?a=b"), format!("{LOGIN}?rd=https%3A%2F%2Fwiki%2Eexample%2Eorg%2Fx%3Fa%3Db"));
    Ok(())
}
