use crate::fixture::{cookie_for, runtime_of, world, LOGIN, NOW, WIKI};
use crate::types::TestResult;
use axum::body::Body;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::Extension;
use core_api::model::{ForwardedBy, Requirement};
use forward_auth::admission::{admit, new_admission, note_word, warn_due, Busy};
use forward_auth::codes::digest_text;
use forward_auth::endpoint::{
    build_response, busy_verdict, parts_of, unread_body, verify_endpoint, word_of, Runtime, REMOTE_GROUPS, REMOTE_USER, WORD_UNAVAILABLE,
};
use forward_auth::serve::{verify_access, verify_router, VERIFY_PATH};
use forward_auth::session::COOKIE_NAME;
use forward_auth::types::Verdict;
use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio_stream::StreamExt;


const TWO: u64 = 2;


const TWO_PERMITS: usize = 2;


const FOUR_PERMITS: usize = 4;


const THREE: u64 = 3;


const FOUR: u64 = 4;


const FIVE: u64 = 5;


const FIVE_COUNT: u64 = 5;


const CLIENT: &str = "203.0.113.9";


const OTHER_CLIENT: &str = "203.0.113.77";


const FORWARDER: &str = "127.0.0.1";


const PORT: u16 = 4_000;


fn address(text: &str) -> Result<SocketAddr, Box<dyn Error>> {
    Ok(SocketAddr::new(text.parse()?, PORT))
}


pub struct Asked {
    pub headers: Vec<(String, String)>,
    pub trusted: bool,
    pub client: Option<SocketAddr>,
    pub body: Body,
}


pub fn asked(headers: &[(&str, &str)]) -> Result<Asked, Box<dyn Error>> {
    Ok(Asked {
        headers: headers.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect(),
        trusted: true,
        client: Some(address(CLIENT)?),
        body: Body::empty(),
    })
}


pub fn build(asking: Asked) -> Result<Request, Box<dyn Error>> {
    let mut builder = Request::builder().method(Method::GET).uri(VERIFY_PATH);
    for (name, value) in &asking.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    if asking.trusted {
        builder = builder.extension(ForwardedBy(FORWARDER.parse()?));
    }
    if let Some(client) = asking.client {
        builder = builder.extension(ConnectInfo(client));
    }
    Ok(builder.body(asking.body)?)
}


pub fn forwarded(extra: &[(&str, &str)]) -> Vec<(String, String)> {
    [("x-forwarded-host", WIKI), ("x-forwarded-uri", "/"), ("x-forwarded-method", "GET")]
        .iter()
        .chain(extra.iter())
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}


pub async fn ask(runtime: &Arc<Runtime>, asking: Asked) -> Result<Response, Box<dyn Error>> {
    Ok(verify_endpoint(Extension(Arc::clone(runtime)), build(asking)?).await)
}


pub fn header_of(response: &Response, name: &str) -> Option<String> {
    response.headers().get(name).and_then(|value| value.to_str().ok()).map(str::to_owned)
}


pub fn cookie_header(text: &str) -> String {
    format!("{COOKIE_NAME}={text}")
}


pub fn count_of(runtime: &Runtime, word: &str) -> u64 {
    let counts = runtime.counts.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    counts.get(word).copied().unwrap_or(0)
}


#[tokio::test]
async fn an_allow_carries_both_identity_headers_and_no_store() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    let cookie = cookie_for(&world, "alice", &["staff", "other"], WIKI, NOW)?;
    let text = cookie_header(&cookie);
    let response = ask(
        &runtime,
        Asked {
            headers: forwarded(&[("cookie", &text)]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header_of(&response, "remote-user").as_deref(), Some("alice"));
    assert_eq!(header_of(&response, "remote-groups").as_deref(), Some("staff"));
    assert_eq!(header_of(&response, "cache-control").as_deref(), Some("no-store"));
    assert_eq!(count_of(&runtime, "no_session"), 0);
    Ok(())
}


#[tokio::test]
async fn the_other_answers_are_counted_and_all_carry_no_store() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    let redirect = ask(
        &runtime,
        Asked {
            headers: forwarded(&[]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(redirect.status(), StatusCode::FOUND);
    let location = header_of(&redirect, "location").ok_or("no location")?;
    let (head, binding) = location.split_once("&sb=").ok_or("no sb")?;
    assert_eq!(head, format!("{LOGIN}?rd=https%3A%2F%2Fwiki%2Eexample%2Eorg%2F"));
    let start = header_of(&redirect, "set-cookie").ok_or("no start cookie")?;
    let started = start
        .strip_prefix("__Host-ostyr-sso-start=")
        .and_then(|rest| rest.split(';').next())
        .ok_or("bad start cookie")?;
    assert_eq!(digest_text(started), binding);
    assert!(start.ends_with("; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600"));
    let only_post: Vec<(String, String)> = [("x-forwarded-host", WIKI), ("x-forwarded-uri", "/"), ("x-forwarded-method", "POST")]
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let unauthorized = ask(
        &runtime,
        Asked {
            headers: only_post,
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(header_of(&unauthorized, "x-auth-login").as_deref(), Some(LOGIN));
    let cookie = cookie_for(&world, "alice", &["dev"], WIKI, NOW)?;
    let denied = ask(
        &runtime,
        Asked {
            headers: forwarded(&[("cookie", &cookie_header(&cookie))]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    for response in [&redirect, &unauthorized, &denied] {
        assert_eq!(header_of(response, "cache-control").as_deref(), Some("no-store"));
        assert!(response.headers().get(REMOTE_USER).is_none() && response.headers().get(REMOTE_GROUPS).is_none());
    }
    assert_eq!(count_of(&runtime, "no_session"), TWO);
    assert_eq!(count_of(&runtime, "no_right"), 1);
    Ok(())
}


#[tokio::test]
async fn a_source_that_is_not_a_trusted_forwarder_gets_a_bodyless_403_with_every_header_set() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    let cookie = cookie_for(&world, "alice", &["staff"], WIKI, NOW)?;
    let text = cookie_header(&cookie);
    let response = ask(
        &runtime,
        Asked {
            headers: forwarded(&[("cookie", &text), ("forwarded", "for=203.0.113.9")]),
            trusted: false,
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(REMOTE_USER).is_none());
    assert_eq!(count_of(&runtime, "untrusted_source"), 1);
    assert_eq!(count_of(&runtime, "no_session"), 0);
    Ok(())
}


#[tokio::test]
async fn a_request_with_no_client_address_is_a_503() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    let response = ask(
        &runtime,
        Asked {
            headers: forwarded(&[]),
            client: None,
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(count_of(&runtime, WORD_UNAVAILABLE), 1);
    Ok(())
}


#[tokio::test]
async fn a_body_is_refused_and_never_read() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    let polled = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&polled);
    let watched = Body::from_stream(
        tokio_stream::iter(vec![Ok::<Bytes, std::io::Error>(Bytes::from_static(b"hello"))]).map(move |item| {
            seen.store(true, Ordering::SeqCst);
            item
        }),
    );
    let response = ask(
        &runtime,
        Asked {
            headers: forwarded(&[("content-length", "5")]),
            body: watched,
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(!polled.load(Ordering::SeqCst));
    let chunked = ask(
        &runtime,
        Asked {
            headers: forwarded(&[("transfer-encoding", "chunked")]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(chunked.status(), StatusCode::BAD_REQUEST);
    let zero = ask(
        &runtime,
        Asked {
            headers: forwarded(&[("content-length", "0")]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(zero.status(), StatusCode::FOUND);
    assert_eq!(count_of(&runtime, "body_refused"), TWO);
    Ok(())
}


#[tokio::test]
async fn a_rights_or_key_engine_that_never_loaded_answers_503_for_every_request() -> TestResult {
    let world = world()?;
    let full = runtime_of(&world)?;
    let cookie = cookie_for(&world, "alice", &["staff"], WIKI, NOW)?;
    let text = cookie_header(&cookie);
    let no_rights = Arc::new(Runtime {
        rights: None,
        keys: full.keys.clone(),
        service: full.service.clone(),
        ..full_parts(&full)
    });
    let no_keys = Arc::new(Runtime {
        keys: None,
        rights: full.rights.clone(),
        service: full.service.clone(),
        ..full_parts(&full)
    });
    let no_service = Arc::new(Runtime {
        service: None,
        rights: full.rights.clone(),
        keys: full.keys.clone(),
        ..full_parts(&full)
    });
    for runtime in [&no_rights, &no_keys, &no_service] {
        let response = ask(
            runtime,
            Asked {
                headers: forwarded(&[("cookie", &text)]),
                ..asked(&[])?
            },
        )
        .await?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().get(REMOTE_USER).is_none());
        assert_eq!(header_of(&response, "cache-control").as_deref(), Some("no-store"));
        assert_eq!(count_of(runtime, WORD_UNAVAILABLE), 1);
    }
    Ok(())
}


fn full_parts(full: &Runtime) -> Runtime {
    Runtime {
        service: full.service.clone(),
        rights: None,
        keys: None,
        admission: new_admission(1, 1),
        counts: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        clock: full.clock,
        random: full.random,
        codes: std::sync::Mutex::new(std::collections::BTreeMap::new()),
    }
}


#[tokio::test]
async fn the_caps_are_per_client_address_and_in_all_and_free_when_released() -> TestResult {
    let world = world()?;
    let mut parts = runtime_of(&world)?;
    parts.admission = new_admission(TWO_PERMITS, 1);
    let runtime = Arc::new(parts);
    let client: IpAddr = CLIENT.parse()?;
    let other: IpAddr = OTHER_CLIENT.parse()?;
    let held = admit(&runtime.admission, client).map_err(|_| "no slot")?;
    let blocked = ask(
        &runtime,
        Asked {
            headers: forwarded(&[]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(count_of(&runtime, "busy_source"), 1);
    let spoofed = ask(
        &runtime,
        Asked {
            headers: forwarded(&[("x-forwarded-for", OTHER_CLIENT)]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(spoofed.status(), StatusCode::TOO_MANY_REQUESTS);
    let other_client = ask(
        &runtime,
        Asked {
            headers: forwarded(&[]),
            client: Some(address(OTHER_CLIENT)?),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(other_client.status(), StatusCode::FOUND);
    let second = admit(&runtime.admission, other).map_err(|_| "no second slot")?;
    let third_source: IpAddr = "203.0.113.78".parse()?;
    assert_eq!(admit(&runtime.admission, third_source).err(), Some(Busy::Global));
    let full = ask(
        &runtime,
        Asked {
            headers: forwarded(&[]),
            client: Some(SocketAddr::new(third_source, PORT)),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(full.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(count_of(&runtime, "busy_global"), 1);
    drop((held, second));
    let freed = ask(
        &runtime,
        Asked {
            headers: forwarded(&[]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(freed.status(), StatusCode::FOUND);
    assert_eq!(busy_verdict(Busy::Source), Verdict::TooMany("busy_source"));
    Ok(())
}


#[test]
fn the_caps_fold_a_source_and_count_each_slot_once() -> TestResult {
    let admission = new_admission(FOUR_PERMITS, TWO_PERMITS);
    let first: IpAddr = "2001:db8:1:2::1".parse()?;
    let same_64: IpAddr = "2001:db8:1:2::ffff".parse()?;
    let one = admit(&admission, first).map_err(|_| "first")?;
    let two = admit(&admission, same_64).map_err(|_| "second")?;
    assert_eq!(admit(&admission, first).err(), Some(Busy::Source));
    drop(one);
    let again = admit(&admission, first).map_err(|_| "after one release")?;
    drop((two, again));
    assert!(admission.sources.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(admit(&admission, first).is_ok());
    Ok(())
}


#[test]
fn a_word_is_warned_at_powers_of_two_and_counted_every_time() -> TestResult {
    let runtime_counts = std::sync::Mutex::new(std::collections::BTreeMap::new());
    let totals: Vec<u64> = (0..FIVE_COUNT).map(|_| note_word(&runtime_counts, "x")).collect();
    assert_eq!(totals, vec![1, TWO, THREE, FOUR, FIVE]);
    assert_eq!((1..=FIVE_COUNT).map(warn_due).collect::<Vec<_>>(), vec![true, true, false, true, false]);
    Ok(())
}


#[test]
fn every_answer_has_its_status_and_a_bad_header_value_is_a_503() -> TestResult {
    let cases = [
        (
            Verdict::Allow {
                user: "a".to_owned(),
                groups: "g".to_owned(),
            },
            StatusCode::OK,
        ),
        (
            Verdict::Login {
                location: "https://x".to_owned(),
                cookie: "a=b".to_owned(),
            },
            StatusCode::FOUND,
        ),
        (Verdict::NotAllowed("w"), StatusCode::METHOD_NOT_ALLOWED),
        (
            Verdict::Redeemed {
                location: "/a".to_owned(),
                cookies: ["a=b".to_owned(), "c=d".to_owned()],
            },
            StatusCode::FOUND,
        ),
        (Verdict::Unauthorized("https://x".to_owned()), StatusCode::UNAUTHORIZED),
        (Verdict::Forbidden("w"), StatusCode::FORBIDDEN),
        (Verdict::BadRequest("w"), StatusCode::BAD_REQUEST),
        (Verdict::TooMany("w"), StatusCode::TOO_MANY_REQUESTS),
        (Verdict::Unavailable, StatusCode::SERVICE_UNAVAILABLE),
    ];
    for (answer, status) in &cases {
        assert_eq!(parts_of(answer).0, *status);
        assert_eq!(
            word_of(answer).is_none(),
            matches!(answer, Verdict::Allow { .. } | Verdict::Redeemed { .. })
        );
    }
    let broken = build_response(StatusCode::OK, &[(REMOTE_USER, "a\nb")]);
    assert_eq!(broken.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(header_of(&broken, "cache-control").as_deref(), Some("no-store"));
    assert!(broken.headers().get(REMOTE_USER).is_none());
    Ok(())
}


#[test]
fn a_length_of_zero_is_the_only_length_a_verify_request_may_carry() -> TestResult {
    let mut headers = axum::http::HeaderMap::new();
    assert!(unread_body(&headers).is_ok());
    headers.insert("content-length", HeaderValue::from_static("0"));
    assert!(unread_body(&headers).is_ok());
    headers.append("content-length", HeaderValue::from_static("1"));
    assert!(unread_body(&headers).is_err());
    Ok(())
}


#[test]
fn the_route_is_public_for_get_and_head_only() -> TestResult {
    let table = verify_access();
    let mut keys: Vec<_> = table.keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, vec![format!("GET {VERIFY_PATH}"), format!("HEAD {VERIFY_PATH}")]);
    assert!(table.values().all(|rule| rule.requirement == Requirement::Public && !rule.sensitive));
    let _router = verify_router();
    Ok(())
}


#[tokio::test]
async fn only_the_302_sets_a_cookie_and_every_other_answer_sets_none() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    let good = cookie_header(&cookie_for(&world, "alice", &["staff"], WIKI, NOW)?);
    let other = cookie_header(&cookie_for(&world, "alice", &["other"], WIKI, NOW)?);
    let post: Vec<(String, String)> = [("x-forwarded-host", WIKI), ("x-forwarded-uri", "/"), ("x-forwarded-method", "POST")]
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let cases = [
        (forwarded(&[("cookie", &good)]), StatusCode::OK),
        (forwarded(&[("cookie", &other)]), StatusCode::FORBIDDEN),
        (post, StatusCode::UNAUTHORIZED),
        (forwarded(&[]), StatusCode::FOUND),
    ];
    for (headers, status) in cases {
        let response = ask(&runtime, Asked { headers, ..asked(&[])? }).await?;
        assert_eq!(response.status(), status);
        assert_eq!(response.headers().get("set-cookie").is_some(), status == StatusCode::FOUND, "{status}");
    }
    let mut failing = runtime_of(&world)?;
    failing.rights = None;
    let unavailable = ask(
        &Arc::new(failing),
        Asked {
            headers: forwarded(&[]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(unavailable.headers().get("set-cookie").is_none());
    Ok(())
}
