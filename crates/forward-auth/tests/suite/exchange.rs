use crate::endpoint::{ask, asked, forwarded, Asked};
use crate::fixture::{runtime_of, session_keys_of, world, World, NOW, WIKI};
use crate::login_lab::failing_random;
use crate::types::TestResult;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request};
use axum::http::{HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::Extension;
use core_api::model::{ForwardedBy, Requirement};
use forward_auth::admission::{admit, new_admission};
use forward_auth::codes::{clear_start_cookie_text, digest_text, lock_codes, mint_code, take_code, NewCode};
use forward_auth::endpoint::Runtime;
use forward_auth::exchange::{
    bound, checked, code_of, exchange_endpoint, exchange_mint_refusal, hardened, redeem_request, safe_target, WORD_BAD_BINDING, WORD_BAD_CODE,
    WORD_BAD_HOST, WORD_BAD_QUERY, WORD_BAD_TARGET, WORD_METHOD, WORD_MINT, WORD_NO_GROUP,
};
use forward_auth::limits::CODE_SECONDS;
use forward_auth::serve::{exchange_access, exchange_router};
use forward_auth::session::{verify_cookie, COOKIE_NAME};
use forward_auth::session_error::SessionError;
use forward_auth::types::{CodeEntry, SessionSettings, Verdict};
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;


pub const PATH: &str = "/.ostyr/sso/exchange";


pub const CODE: &str = "Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9";


pub const OTHER_CODE: &str = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY";


pub const START: &str = "S1RBUlRTVEFSVFNUQVJUU1RBUlRTVEFSVFNUQVJUU1Q";


pub const OTHER_START: &str = "T1RIRVJPVEhFUk9USEVST1RIRVJPVEhFUk9USEVSTzA";


pub const CLIENT: &str = "203.0.113.9";


pub const FORWARDER: &str = "127.0.0.1";


pub const PORT: u16 = 4_000;


pub const LIFETIME: u64 = 3_600;


pub const API: &str = "api.example.org";


pub const FIRST_COOKIE: usize = 0;


pub const RACERS: usize = 8;


pub const PERCENT_TAIL: usize = 41;


pub const TWO: usize = 2;


pub const LONG_HOST: usize = 254;


pub const LONG_TAIL: usize = 32;


pub struct Req {
    pub method: Method,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub trusted: bool,
    pub body: Body,
}


pub fn req(code: &str) -> Req {
    Req {
        method: Method::GET,
        query: format!("code={code}"),
        headers: vec![
            ("x-forwarded-host".to_owned(), WIKI.to_owned()),
            ("cookie".to_owned(), format!("__Host-ostyr-sso-start={START}")),
        ],
        trusted: true,
        body: Body::empty(),
    }
}


pub fn without(mut asking: Req, name: &str) -> Req {
    asking.headers.retain(|(found, _)| found != name);
    asking
}


pub fn with(mut asking: Req, name: &str, value: &str) -> Req {
    asking.headers.push((name.to_owned(), value.to_owned()));
    asking
}


pub fn build(asking: Req) -> Result<Request, Box<dyn Error>> {
    let uri = if asking.query.is_empty() {
        PATH.to_owned()
    } else {
        format!("{PATH}?{}", asking.query)
    };
    let mut builder = Request::builder().method(asking.method).uri(uri);
    for (name, value) in &asking.headers {
        builder = builder.header(name.as_str(), HeaderValue::from_str(value)?);
    }
    if asking.trusted {
        builder = builder.extension(ForwardedBy(FORWARDER.parse()?));
    }
    builder = builder.extension(ConnectInfo(SocketAddr::new(CLIENT.parse()?, PORT)));
    Ok(builder.body(asking.body)?)
}


pub async fn redeem_code(runtime: &Arc<Runtime>, asking: Req) -> Result<Response, Box<dyn Error>> {
    Ok(exchange_endpoint(Extension(Arc::clone(runtime)), build(asking)?).await)
}


pub fn entry(host: &str, target: &str) -> CodeEntry {
    CodeEntry {
        host: host.to_owned(),
        subject: "alice".to_owned(),
        groups: vec!["staff".to_owned()],
        binding: digest_text(START),
        target: target.to_owned(),
        source: CLIENT.to_owned(),
        expires: NOW + CODE_SECONDS,
        session_end: u64::MAX,
    }
}


pub fn put(runtime: &Runtime, code: &str, held: CodeEntry) {
    lock_codes(&runtime.codes).insert(digest_text(code), held);
}


pub fn held(runtime: &Runtime) -> usize {
    lock_codes(&runtime.codes).len()
}


pub fn header(response: &Response, name: &str) -> Option<String> {
    response.headers().get(name).and_then(|value| value.to_str().ok()).map(str::to_owned)
}


pub fn cookies(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_owned))
        .collect()
}


pub fn count(runtime: &Runtime, word: &str) -> u64 {
    runtime
        .counts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(word)
        .copied()
        .unwrap_or(0)
}


pub fn ready(world: &World) -> Result<Arc<Runtime>, Box<dyn Error>> {
    let runtime = Arc::new(runtime_of(world)?);
    put(&runtime, CODE, entry(WIKI, "/a?b=c"));
    Ok(runtime)
}


pub async fn expect_refused(runtime: &Arc<Runtime>, asking: Req, status: StatusCode, word: &str) -> TestResult {
    let response = redeem_code(runtime, asking).await?;
    assert_eq!(response.status(), status, "{word}");
    assert!(cookies(&response).is_empty(), "{word}");
    assert_eq!(header(&response, "location"), None, "{word}");
    assert_eq!(header(&response, "cache-control").as_deref(), Some("no-store"));
    assert_eq!(header(&response, "referrer-policy").as_deref(), Some("no-referrer"));
    assert_eq!(header(&response, "x-content-type-options").as_deref(), Some("nosniff"));
    assert!(axum::body::to_bytes(response.into_body(), 1).await?.is_empty());
    assert!(count(runtime, word) >= 1, "{word}");
    Ok(())
}


#[tokio::test]
async fn a_good_code_with_the_start_cookie_gives_the_hosts_cookie_and_the_stored_path() -> TestResult {
    let world = world()?;
    let runtime = ready(&world)?;
    let response = redeem_code(&runtime, req(CODE)).await?;
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(header(&response, "location").as_deref(), Some("/a?b=c"));
    assert_eq!(header(&response, "cache-control").as_deref(), Some("no-store"));
    assert_eq!(header(&response, "referrer-policy").as_deref(), Some("no-referrer"));
    assert_eq!(header(&response, "x-content-type-options").as_deref(), Some("nosniff"));
    let set = cookies(&response);
    assert_eq!(set.len(), TWO);
    let session = set.get(FIRST_COOKIE).ok_or("no session cookie")?;
    assert!(session.starts_with(&format!("{COOKIE_NAME}=v1.cur.")));
    assert!(session.ends_with("; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=3600"));
    assert!(!session.contains("Domain"));
    assert_eq!(set.get(1), Some(&clear_start_cookie_text()));
    assert_eq!(held(&runtime), 0);
    let value = session
        .strip_prefix(&format!("{COOKIE_NAME}="))
        .and_then(|rest| rest.split(';').next())
        .ok_or("no value")?;
    let accepted = ask(
        &runtime,
        Asked {
            headers: forwarded(&[("cookie", &format!("{COOKIE_NAME}={value}"))]),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(header(&accepted, "remote-user").as_deref(), Some("alice"));
    let other_host = ask(
        &runtime,
        Asked {
            headers: [
                ("x-forwarded-host", API),
                ("x-forwarded-uri", "/api"),
                ("x-forwarded-method", "GET"),
                ("cookie", &format!("{COOKIE_NAME}={value}")),
            ]
            .iter()
            .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
            .collect(),
            ..asked(&[])?
        },
    )
    .await?;
    assert_eq!(other_host.status(), StatusCode::FOUND);
    Ok(())
}


#[tokio::test]
async fn the_cookie_carries_only_the_groups_the_current_rights_still_list_for_the_host() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    put(
        &runtime,
        CODE,
        CodeEntry {
            groups: vec!["staff".to_owned(), "dev".to_owned(), "admins".to_owned()],
            ..entry(WIKI, "/")
        },
    );
    let response = redeem_code(&runtime, req(CODE)).await?;
    let set = cookies(&response);
    let value = set
        .first()
        .and_then(|text| text.strip_prefix(&format!("{COOKIE_NAME}=")))
        .and_then(|rest| rest.split(';').next())
        .ok_or("no cookie")?;
    let claims = verify_cookie(
        &session_keys_of(&world)?,
        &SessionSettings { session_seconds: LIFETIME },
        WIKI,
        value,
        &|| NOW,
    )?;
    assert_eq!(claims.groups, vec!["staff".to_owned(), "admins".to_owned()]);
    assert_eq!(claims.subject, "alice");
    Ok(())
}


#[tokio::test]
async fn no_group_left_is_the_fixed_403_and_the_start_cookie_stays() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    put(
        &runtime,
        CODE,
        CodeEntry {
            groups: vec!["gone".to_owned()],
            ..entry(WIKI, "/")
        },
    );
    expect_refused(&runtime, req(CODE), StatusCode::FORBIDDEN, WORD_NO_GROUP).await?;
    assert_eq!(held(&runtime), 0);
    Ok(())
}


#[tokio::test]
async fn a_replayed_code_is_refused_and_a_wrong_cookie_burns_it() -> TestResult {
    let world = world()?;
    let runtime = ready(&world)?;
    assert_eq!(redeem_code(&runtime, req(CODE)).await?.status(), StatusCode::FOUND);
    expect_refused(&runtime, req(CODE), StatusCode::FORBIDDEN, WORD_BAD_CODE).await?;
    put(&runtime, OTHER_CODE, entry(WIKI, "/"));
    let wrong = with(
        without(req(OTHER_CODE), "cookie"),
        "cookie",
        &format!("__Host-ostyr-sso-start={OTHER_START}"),
    );
    expect_refused(&runtime, wrong, StatusCode::FORBIDDEN, WORD_BAD_BINDING).await?;
    assert_eq!(held(&runtime), 0);
    expect_refused(&runtime, req(OTHER_CODE), StatusCode::FORBIDDEN, WORD_BAD_CODE).await?;
    Ok(())
}


#[tokio::test]
async fn an_expired_code_is_unknown_and_removed() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    put(
        &runtime,
        CODE,
        CodeEntry {
            expires: NOW,
            ..entry(WIKI, "/")
        },
    );
    expect_refused(&runtime, req(CODE), StatusCode::FORBIDDEN, WORD_BAD_CODE).await?;
    assert_eq!(held(&runtime), 0);
    Ok(())
}


#[tokio::test]
async fn a_code_minted_for_another_host_is_refused_on_this_one_and_burned() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    put(&runtime, CODE, entry(API, "/"));
    expect_refused(&runtime, req(CODE), StatusCode::FORBIDDEN, WORD_BAD_HOST).await?;
    assert_eq!(held(&runtime), 0);
    Ok(())
}


#[tokio::test]
async fn the_start_cookie_must_be_exactly_one_and_the_right_one() -> TestResult {
    let world = world()?;
    let runtime = ready(&world)?;
    let good = format!("__Host-ostyr-sso-start={START}");
    let cases = [
        without(req(CODE), "cookie"),
        with(without(req(CODE), "cookie"), "cookie", "other=1"),
        with(without(req(CODE), "cookie"), "cookie", &format!("__Host-ostyr-sso-start={OTHER_START}")),
        with(with(without(req(CODE), "cookie"), "cookie", &good), "cookie", &good),
        with(without(req(CODE), "cookie"), "cookie", &format!("{good}; {good}")),
        with(
            with(without(req(CODE), "cookie"), "cookie", &good),
            "cookie",
            &format!("__Host-ostyr-sso-start ={START}"),
        ),
        with(without(req(CODE), "cookie"), "cookie", "__Host-ostyr-sso-start=short"),
        with(without(req(CODE), "cookie"), "cookie", &format!("__Host-ostyr-sso={START}")),
    ];
    for (index, asking) in cases.into_iter().enumerate() {
        put(&runtime, CODE, entry(WIKI, "/"));
        expect_refused(&runtime, asking, StatusCode::FORBIDDEN, WORD_BAD_BINDING)
            .await
            .map_err(|error| format!("case {index}: {error}"))?;
        assert_eq!(held(&runtime), 0, "case {index}");
    }
    Ok(())
}


#[tokio::test]
async fn a_victims_own_other_cookie_does_not_redeem_an_attackers_code() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    put(
        &runtime,
        CODE,
        CodeEntry {
            binding: digest_text(OTHER_START),
            ..entry(WIKI, "/evil")
        },
    );
    expect_refused(&runtime, req(CODE), StatusCode::FORBIDDEN, WORD_BAD_BINDING).await?;
    put(
        &runtime,
        CODE,
        CodeEntry {
            binding: digest_text(OTHER_START),
            ..entry(WIKI, "/evil")
        },
    );
    expect_refused(&runtime, without(req(CODE), "cookie"), StatusCode::FORBIDDEN, WORD_BAD_BINDING).await?;
    Ok(())
}


#[tokio::test]
async fn a_stored_target_that_could_change_the_host_is_refused_at_the_last_line() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    for target in [
        "//evil.example/x",
        "/\\evil.example",
        "evil",
        "",
        "https://evil.example/",
        "/a\r\nSet-Cookie: x=1",
        "/a b",
        "/é",
    ] {
        put(&runtime, CODE, entry(WIKI, target));
        expect_refused(&runtime, req(CODE), StatusCode::FORBIDDEN, WORD_BAD_TARGET)
            .await
            .map_err(|error| format!("{target:?}: {error}"))?;
    }
    for target in ["/", "/a?b=c", "/docs/x%20y?z=1"] {
        put(&runtime, CODE, entry(WIKI, target));
        let response = redeem_code(&runtime, req(CODE)).await?;
        assert_eq!(header(&response, "location").as_deref(), Some(target));
    }
    assert!(safe_target("/") && !safe_target("//") && !safe_target("/\\") && !safe_target("a"));
    Ok(())
}


#[tokio::test]
async fn a_bad_query_is_a_400_before_any_table_access() -> TestResult {
    let world = world()?;
    let runtime = ready(&world)?;
    let long = format!("code={CODE}{}", "a".repeat(LONG_TAIL));
    let queries = [
        String::new(),
        "code=".to_owned(),
        "code=short".to_owned(),
        format!("code={CODE}&x=1"),
        format!("x=1&code={CODE}"),
        format!("code={CODE}&code={CODE}"),
        format!("other={CODE}"),
        format!("code={CODE}a"),
        format!("code=%41{}", "A".repeat(PERCENT_TAIL)),
        format!("code=a{}", "/".repeat(PERCENT_TAIL + 1)),
        long,
    ];
    for query in queries {
        let asking = Req {
            query: query.clone(),
            ..req(CODE)
        };
        expect_refused(&runtime, asking, StatusCode::BAD_REQUEST, WORD_BAD_QUERY)
            .await
            .map_err(|error| format!("{query}: {error}"))?;
        assert_eq!(held(&runtime), 1, "{query}");
    }
    assert!(code_of(Some(&format!("code={CODE}"))).is_ok());
    assert!(matches!(code_of(None), Err(Verdict::BadRequest(WORD_BAD_QUERY))));
    Ok(())
}


#[tokio::test]
async fn only_get_without_a_body_from_a_trusted_forwarder_reaches_the_table() -> TestResult {
    let world = world()?;
    let runtime = ready(&world)?;
    for method in [Method::HEAD, Method::POST, Method::PUT, Method::DELETE] {
        let asking = Req {
            method: method.clone(),
            ..req(CODE)
        };
        expect_refused(&runtime, asking, StatusCode::METHOD_NOT_ALLOWED, WORD_METHOD)
            .await
            .map_err(|error| format!("{method}: {error}"))?;
    }
    expect_refused(
        &runtime,
        with(req(CODE), "content-length", "5"),
        StatusCode::BAD_REQUEST,
        forward_auth::endpoint::WORD_BODY,
    )
    .await?;
    expect_refused(
        &runtime,
        with(req(CODE), "transfer-encoding", "chunked"),
        StatusCode::BAD_REQUEST,
        forward_auth::endpoint::WORD_BODY,
    )
    .await?;
    expect_refused(
        &runtime,
        Req { trusted: false, ..req(CODE) },
        StatusCode::FORBIDDEN,
        forward_auth::endpoint::WORD_UNTRUSTED,
    )
    .await?;
    assert_eq!(held(&runtime), 1);
    Ok(())
}


#[tokio::test]
async fn the_host_is_one_forwarded_host_of_the_rights_and_never_the_auth_host() -> TestResult {
    let world = world()?;
    let runtime = ready(&world)?;
    let doubled = with(req(CODE), "x-forwarded-host", WIKI);
    let cases = [
        without(req(CODE), "x-forwarded-host"),
        doubled,
        with(without(req(CODE), "x-forwarded-host"), "x-forwarded-host", "wiki.example.org:8080"),
        with(without(req(CODE), "x-forwarded-host"), "x-forwarded-host", "evil.example.org"),
        with(without(req(CODE), "x-forwarded-host"), "x-forwarded-host", "auth.example.org"),
        with(without(req(CODE), "x-forwarded-host"), "x-forwarded-host", &"a".repeat(LONG_HOST)),
    ];
    for (index, asking) in cases.into_iter().enumerate() {
        let response = redeem_code(&runtime, asking).await?;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "case {index}");
        assert_eq!(held(&runtime), 1, "case {index}");
    }
    let with_port = with(without(req(CODE), "x-forwarded-host"), "x-forwarded-host", "wiki.example.org:443");
    assert_eq!(redeem_code(&runtime, with_port).await?.status(), StatusCode::FOUND);
    Ok(())
}


#[tokio::test]
async fn an_engine_that_never_loaded_is_a_503_and_the_code_survives() -> TestResult {
    let world = world()?;
    let mut parts = runtime_of(&world)?;
    parts.rights = None;
    let runtime = Arc::new(parts);
    put(&runtime, CODE, entry(WIKI, "/"));
    assert_eq!(redeem_code(&runtime, req(CODE)).await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(held(&runtime), 1);
    Ok(())
}


#[tokio::test]
async fn a_busy_source_is_a_429_with_no_table_access() -> TestResult {
    let world = world()?;
    let mut parts = runtime_of(&world)?;
    parts.admission = new_admission(1, 1);
    let runtime = Arc::new(parts);
    put(&runtime, CODE, entry(WIKI, "/"));
    let _held = admit(&runtime.admission, CLIENT.parse()?).map_err(|_| "no slot")?;
    expect_refused(
        &runtime,
        req(CODE),
        StatusCode::TOO_MANY_REQUESTS,
        forward_auth::admission::WORD_BUSY_SOURCE,
    )
    .await?;
    assert_eq!(held(&runtime), 1);
    Ok(())
}


#[tokio::test]
async fn a_request_without_the_folded_client_address_is_a_503() -> TestResult {
    let world = world()?;
    let runtime = ready(&world)?;
    let mut request = build(req(CODE))?;
    request.extensions_mut().remove::<ConnectInfo<SocketAddr>>();
    let response = exchange_endpoint(Extension(Arc::clone(&runtime)), request).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(held(&runtime), 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn two_concurrent_redemptions_of_one_code_have_exactly_one_winner() -> TestResult {
    let world = world()?;
    let runtime = ready(&world)?;
    let tasks: Vec<_> = (0..RACERS)
        .map(|_| {
            let shared = Arc::clone(&runtime);
            tokio::spawn(async move {
                let request = build(req(CODE)).map_err(|error| error.to_string())?;
                Ok::<StatusCode, String>(exchange_endpoint(Extension(shared), request).await.status())
            })
        })
        .collect();
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(tokio::time::timeout(crate::serve::HANG_GUARD, task).await???);
    }
    assert_eq!(statuses.iter().filter(|status| **status == StatusCode::FOUND).count(), 1);
    assert_eq!(
        statuses.iter().filter(|status| **status == StatusCode::FORBIDDEN).count(),
        statuses.len() - 1
    );
    Ok(())
}


#[tokio::test]
async fn a_failing_random_source_is_a_503_and_the_code_is_already_burned() -> TestResult {
    let world = world()?;
    let mut parts = runtime_of(&world)?;
    parts.random = failing_random;
    let runtime = Arc::new(parts);
    put(&runtime, CODE, entry(WIKI, "/"));
    assert_eq!(redeem_code(&runtime, req(CODE)).await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(held(&runtime), 0);
    Ok(())
}


#[tokio::test]
async fn a_subject_outside_the_grammar_is_the_fixed_403() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    put(
        &runtime,
        CODE,
        CodeEntry {
            subject: "a b".to_owned(),
            ..entry(WIKI, "/")
        },
    );
    expect_refused(&runtime, req(CODE), StatusCode::FORBIDDEN, WORD_MINT).await?;
    assert!(matches!(exchange_mint_refusal(&SessionError::Crypto), Verdict::Unavailable));
    assert!(matches!(exchange_mint_refusal(&SessionError::Random), Verdict::Unavailable));
    assert!(matches!(exchange_mint_refusal(&SessionError::BadSubject), Verdict::Forbidden(WORD_MINT)));
    Ok(())
}


#[tokio::test]
async fn a_minted_code_redeems_through_the_whole_exchange_with_the_matching_start_cookie() -> TestResult {
    let world = world()?;
    let runtime = Arc::new(runtime_of(&world)?);
    let groups = vec!["staff".to_owned()];
    let code = mint_code(
        &runtime.codes,
        runtime.random,
        (runtime.clock)(),
        &NewCode {
            host: WIKI,
            subject: "alice",
            groups: &groups,
            binding: &digest_text(START),
            target: "/p",
            source: CLIENT,
            session_end: u64::MAX,
        },
    )?;
    let response = redeem_code(&runtime, req(&code)).await?;
    assert_eq!(header(&response, "location").as_deref(), Some("/p"));
    assert_eq!(take_code(&runtime.codes, &code, NOW), None);
    Ok(())
}


#[tokio::test]
async fn the_pure_checks_name_their_reason_and_the_cookie_value_is_never_counted() -> TestResult {
    let world = world()?;
    let runtime = ready(&world)?;
    let request = build(req(CODE))?;
    assert!(redeem_request(&runtime, &request).is_ok());
    let bound_entry = entry(WIKI, "/");
    assert!(checked(&bound_entry, WIKI, request.headers()).is_ok());
    assert!(bound(request.headers(), &bound_entry));
    assert!(matches!(
        checked(&bound_entry, API, request.headers()),
        Err(Verdict::Forbidden(WORD_BAD_HOST))
    ));
    assert!(matches!(
        checked(
            &CodeEntry {
                binding: "x".to_owned(),
                ..bound_entry
            },
            WIKI,
            request.headers()
        ),
        Err(Verdict::Forbidden(WORD_BAD_BINDING))
    ));
    let answer = hardened(Response::new(Body::empty()));
    assert_eq!(header(&answer, "referrer-policy").as_deref(), Some("no-referrer"));
    let keys: Vec<String> = runtime
        .counts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .keys()
        .map(|key| (*key).to_owned())
        .collect();
    assert!(keys.iter().all(|key| !key.contains(CODE) && !key.contains(START)));
    Ok(())
}


#[test]
fn the_route_is_public_sensitive_and_get_only() -> TestResult {
    let table = exchange_access();
    let mut keys: Vec<_> = table.keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, vec![format!("GET {PATH}")]);
    assert!(table.values().all(|rule| rule.requirement == Requirement::Public && rule.sensitive));
    assert_eq!(waf::limits::SSO_EXCHANGE_PATH, PATH);
    let _router = exchange_router();
    Ok(())
}
