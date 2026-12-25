#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/http.rs"]
mod http;
#[path = "support/limits.rs"]
mod limits;
#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use axum::routing::{get, post};
use axum::Router;
use core_api::config::{anonymous_limit, MAX_RATE_REQUESTS};
use core_api::middleware::{is_anonymous, note_anonymous_refused, rate_key};
use core_api::model::{ApiError, ApiState, Decision, Requirement, Rule};
use core_api::routes::{build_router, route_key, PUBLIC_RULE};
use core_api::state::{build_state_from_files, lock_auth, replace_senders, MAX_TRACE_DECODES};
use core_api::types::{KeyedLimiter, SharedState};
use core_auth::random::os_random;
use core_auth::session::mark_sessions_revoked;
use core_auth::store::update_store_file;
use core_config::model::ModuleConfig;
use data_encoding::HEXLOWER;
use fixture::{config_in, extra_access, extra_router, fixture, fixture_with, keep, seed_reader, Fixture, READER};
use http::{audit_lines, body_json, call, client, login_body, login_token, request, send_from};
use limits::with_limits;
use logging::capture_dispatch;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::{tempdir, NamedTempFile};
use time::{Duration, OffsetDateTime};
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::{TestError, TestResult};


const ANONYMOUS_LIMIT: u32 = 30;


const GENERAL_LIMIT: u32 = 600;


const WIDE_LIMIT: u32 = 6000;


const FROZEN_SECONDS: i64 = 1_800_000_000;


const PAST_WINDOW_SECONDS: i64 = 61;


const INSIDE_WINDOW_SECONDS: i64 = 40;


const SIGNED_IN_REQUESTS: usize = 100;


const REPEATS: usize = 40;


const REVOKED_LIMIT: u32 = 2;


const SMALL_GENERAL: u32 = 2;


const SMALL_TABLE: usize = 2;


const FRESH_SOURCE: u8 = 9;


const REFUSALS: u64 = 5;


const WARNINGS: usize = 3;


const CEILING: usize = 1024;


const TOKEN_REPEATS: usize = 4;


const INGEST: &str = "/ingest/v1";


const OPEN: &str = "/open";


const PROTECTED: &str = "/example/events";


const FORBIDDEN: &str = "/example/secret";


const WARNING: &str = "requests without a session refused";


fn frozen_clock() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + Duration::seconds(FROZEN_SECONDS)
}


fn limited(state: ApiState, general: u32, anonymous: Option<u32>) -> ApiState {
    let bounded = with_limits(state, |limits| limits.rate_max_requests = general);
    bounded.anonymous_limit.store(anonymous.map(Arc::new));
    ApiState {
        clock: frozen_clock,
        ..bounded
    }
}


fn limited_fixture(general: u32, anonymous: Option<u32>) -> Result<Fixture, TestError> {
    fixture_with(|state| Ok(limited(state, general, anonymous)))
}


async fn statuses(router: &Router, count: usize, path: &str, token: Option<&str>) -> Result<Vec<StatusCode>, TestError> {
    let mut found = Vec::new();
    for _ in 0..count {
        found.push(call(router, "GET", path, token).await?.status());
    }
    Ok(found)
}


fn all_are(found: &[StatusCode], status: StatusCode) -> bool {
    !found.is_empty() && found.iter().all(|seen| *seen == status)
}


fn requests_audited(fx: &Fixture) -> Result<usize, TestError> {
    Ok(audit_lines(fx)?
        .iter()
        .filter(|line| line.get("action") == Some(&json!("api.request")))
        .count())
}


fn count_in(table: &KeyedLimiter, source: SocketAddr) -> Result<Option<u32>, TestError> {
    Ok(table
        .lock()
        .map_err(|_| "poisoned")?
        .get(&rate_key(source.ip()))
        .map(|window| window.count))
}


#[tokio::test]
async fn past_the_limit_an_anonymous_request_is_refused_before_the_audit() -> TestResult {
    let fx = limited_fixture(GENERAL_LIMIT, Some(ANONYMOUS_LIMIT))?;
    let allowed = usize::try_from(ANONYMOUS_LIMIT)?;
    assert!(all_are(&statuses(&fx.router, allowed, PROTECTED, None).await?, StatusCode::UNAUTHORIZED));
    assert_eq!(requests_audited(&fx)?, allowed);
    let refused = call(&fx.router, "GET", PROTECTED, None).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body_json(refused).await?.pointer("/error/code"), Some(&json!("too_many_requests")));
    let more = statuses(&fx.router, SIGNED_IN_REQUESTS, PROTECTED, Some("wrong")).await?;
    assert!(all_are(&more, StatusCode::TOO_MANY_REQUESTS));
    assert_eq!(requests_audited(&fx)?, allowed);
    Ok(())
}


#[tokio::test]
async fn a_signed_in_person_is_served_from_an_address_whose_anonymous_limit_is_spent() -> TestResult {
    let fx = limited_fixture(GENERAL_LIMIT, Some(ANONYMOUS_LIMIT))?;
    let token = login_token(&fx.router).await?;
    let spent = statuses(&fx.router, usize::try_from(ANONYMOUS_LIMIT)?, PROTECTED, None).await?;
    assert_eq!(spent.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    let served = statuses(&fx.router, SIGNED_IN_REQUESTS, PROTECTED, Some(&token)).await?;
    assert!(all_are(&served, StatusCode::OK));
    let again = send_from(
        &fx.router,
        client(1),
        request("POST", "/auth/login", None, login_body(READER, fixture::PASSWORD))?,
    )
    .await?;
    assert_eq!(again.status(), StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[tokio::test]
async fn a_signed_in_person_refused_for_a_permission_is_never_counted() -> TestResult {
    let fx = limited_fixture(GENERAL_LIMIT, Some(ANONYMOUS_LIMIT))?;
    let token = login_token(&fx.router).await?;
    let before = requests_audited(&fx)?;
    let counted = count_in(&fx.state.anonymous_limiter, client(1))?;
    let refused = statuses(&fx.router, REPEATS, FORBIDDEN, Some(&token)).await?;
    assert!(all_are(&refused, StatusCode::FORBIDDEN));
    assert_eq!(requests_audited(&fx)?, before + REPEATS);
    assert_eq!(count_in(&fx.state.anonymous_limiter, client(1))?, counted);
    assert_eq!(call(&fx.router, "GET", PROTECTED, None).await?.status(), StatusCode::UNAUTHORIZED);
    Ok(())
}


#[tokio::test]
async fn a_revoked_session_counts_although_the_refusal_names_its_user() -> TestResult {
    let fx = limited_fixture(GENERAL_LIMIT, Some(REVOKED_LIMIT))?;
    let token = login_token(&fx.router).await?;
    update_store_file(&fx.config.accounts_store, os_random, |accounts, _| {
        mark_sessions_revoked(accounts, READER, frozen_clock());
        Ok(())
    })?
    .saved?;
    let revoked = call(&fx.router, "GET", PROTECTED, Some(&token)).await?;
    assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    let named = audit_lines(&fx)?.last().and_then(|line| line.get("actor_id").cloned());
    assert_eq!(named, Some(json!(READER)));
    assert!(lock_auth(&fx.state).sessions.is_empty());
    assert_eq!(count_in(&fx.state.anonymous_limiter, client(1))?, Some(REVOKED_LIMIT));
    assert_eq!(
        call(&fx.router, "GET", PROTECTED, Some(&token)).await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    Ok(())
}


fn sender_token() -> String {
    "0123456789abcdef".repeat(TOKEN_REPEATS)
}


fn sender_fixture() -> Result<Fixture, TestError> {
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_reader(&config)?;
    let access = [(
        route_key("POST", INGEST),
        Rule {
            requirement: Requirement::Sender(CEILING),
            sensitive: false,
        },
    )]
    .into_iter()
    .collect();
    let built = limited(build_state_from_files(&config, access, Vec::new())?, GENERAL_LIMIT, Some(ANONYMOUS_LIMIT));
    let digest = HEXLOWER.encode(&Sha256::digest(sender_token().as_bytes()));
    replace_senders(&built, [(digest, "alpha".to_owned())].into_iter().collect());
    let state: SharedState = Arc::new(built);
    let router = build_router(state.clone(), Router::new().route(INGEST, post(|| async { "taken" })));
    Ok(Fixture { dir, state, router, config })
}


async fn ingest(fx: &Fixture, token: &str, media: &str) -> Result<Response<Body>, TestError> {
    let built = Request::builder()
        .method("POST")
        .uri(INGEST)
        .header("content-type", media)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())?;
    send_from(&fx.router, client(1), built).await
}


async fn ingest_all(fx: &Fixture, count: usize, token: &str, media: &str) -> Result<Vec<StatusCode>, TestError> {
    let mut found = Vec::new();
    for _ in 0..count {
        found.push(ingest(fx, token, media).await?.status());
    }
    Ok(found)
}


const PROTOBUF: &str = "application/x-protobuf";


#[tokio::test]
async fn an_accepted_sender_is_never_counted() -> TestResult {
    let fx = sender_fixture()?;
    let served = ingest_all(&fx, REPEATS, &sender_token(), PROTOBUF).await?;
    assert!(all_are(&served, StatusCode::OK));
    assert_eq!(count_in(&fx.state.anonymous_limiter, client(1))?, None);
    Ok(())
}


#[tokio::test]
async fn a_known_sender_refused_for_another_reason_is_not_locked_out() -> TestResult {
    let fx = sender_fixture()?;
    let wrong_media = ingest_all(&fx, REPEATS, &sender_token(), "text/plain").await?;
    assert!(all_are(&wrong_media, StatusCode::UNSUPPORTED_MEDIA_TYPE));
    let held = fx
        .state
        .sender_pool
        .permits
        .clone()
        .acquire_many_owned(u32::from(MAX_TRACE_DECODES))
        .await?;
    for _ in 0..SIGNED_IN_REQUESTS {
        assert!(ingest(&fx, &sender_token(), PROTOBUF).await?.headers().contains_key("retry-after"));
    }
    drop(held);
    assert_eq!(ingest(&fx, &sender_token(), PROTOBUF).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn an_unknown_sender_token_is_counted() -> TestResult {
    let fx = sender_fixture()?;
    let allowed = usize::try_from(ANONYMOUS_LIMIT)?;
    let found = ingest_all(&fx, allowed + 1, "wrong", PROTOBUF).await?;
    assert_eq!(found.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    assert_eq!(found.iter().filter(|status| **status == StatusCode::UNAUTHORIZED).count(), allowed);
    assert_eq!(requests_audited(&fx)?, allowed);
    assert_eq!(ingest(&fx, &sender_token(), PROTOBUF).await?.status(), StatusCode::OK);
    Ok(())
}


fn public_fixture(general: u32, anonymous: Option<u32>) -> Result<(Fixture, Arc<AtomicUsize>), TestError> {
    let handled = Arc::new(AtomicUsize::new(0));
    let counter = handled.clone();
    let dir = tempdir()?;
    let config = config_in(&dir)?;
    seed_reader(&config)?;
    let access = extra_access().into_iter().chain([(route_key("GET", OPEN), PUBLIC_RULE)]).collect();
    let state: SharedState = Arc::new(limited(build_state_from_files(&config, access, Vec::new())?, general, anonymous));
    let open = get(move || {
        counter.fetch_add(1, Ordering::SeqCst);
        async { "open" }
    });
    let router = build_router(state.clone(), extra_router().route(OPEN, open));
    Ok((Fixture { dir, state, router, config }, handled))
}


#[tokio::test]
async fn a_public_route_past_the_limit_never_reaches_its_handler() -> TestResult {
    let (fx, handled) = public_fixture(GENERAL_LIMIT, Some(ANONYMOUS_LIMIT))?;
    let allowed = usize::try_from(ANONYMOUS_LIMIT)?;
    assert!(all_are(&statuses(&fx.router, allowed, OPEN, None).await?, StatusCode::OK));
    assert_eq!(call(&fx.router, "GET", OPEN, None).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(handled.load(Ordering::SeqCst), allowed);
    Ok(())
}


#[tokio::test]
async fn without_the_setting_a_module_of_public_routes_keeps_the_general_limit() -> TestResult {
    let (fx, handled) = public_fixture(WIDE_LIMIT, None)?;
    assert!(all_are(&statuses(&fx.router, SIGNED_IN_REQUESTS, OPEN, None).await?, StatusCode::OK));
    assert_eq!(handled.load(Ordering::SeqCst), SIGNED_IN_REQUESTS);
    let (small, _) = public_fixture(SMALL_GENERAL, None)?;
    let found = statuses(&small.router, usize::try_from(SMALL_GENERAL)? + 1, OPEN, None).await?;
    assert_eq!(found, [StatusCode::OK, StatusCode::OK, StatusCode::TOO_MANY_REQUESTS]);
    Ok(())
}


#[tokio::test]
async fn a_state_built_from_files_has_no_anonymous_limit() -> TestResult {
    let (plain, kept) = (fixture()?, fixture_with(keep)?);
    call(&plain.router, "GET", PROTECTED, None).await?;
    assert!(plain.state.anonymous_limiter.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(kept.state.anonymous_limit.load().is_none() && kept.dir.path().exists());
    Ok(())
}


fn elapse(state: &ApiState, seconds: i64) -> TestResult {
    for table in [&state.limiter, &state.anonymous_limiter] {
        for window in table.lock().map_err(|_| "poisoned")?.values_mut() {
            window.started -= Duration::seconds(seconds);
        }
    }
    Ok(())
}


#[tokio::test]
async fn without_the_setting_a_later_first_anonymous_request_changes_nothing() -> TestResult {
    let fx = limited_fixture(SMALL_GENERAL, None)?;
    let token = login_token(&fx.router).await?;
    assert_eq!(call(&fx.router, "GET", PROTECTED, Some(&token)).await?.status(), StatusCode::OK);
    elapse(&fx.state, PAST_WINDOW_SECONDS)?;
    assert_eq!(call(&fx.router, "GET", PROTECTED, Some(&token)).await?.status(), StatusCode::OK);
    elapse(&fx.state, PAST_WINDOW_SECONDS - SKEWED_START)?;
    assert_eq!(call(&fx.router, "GET", PROTECTED, None).await?.status(), StatusCode::UNAUTHORIZED);
    elapse(&fx.state, SKEWED_START)?;
    let next = statuses(&fx.router, usize::try_from(SMALL_GENERAL)?, PROTECTED, None).await?;
    assert!(all_are(&next, StatusCode::UNAUTHORIZED));
    Ok(())
}


const SKEWED_START: i64 = 5;


#[tokio::test]
async fn a_request_the_general_limit_refuses_is_not_counted_again() -> TestResult {
    let fx = limited_fixture(SMALL_GENERAL, Some(ANONYMOUS_LIMIT))?;
    let found = statuses(&fx.router, usize::try_from(SMALL_GENERAL)? + 1, PROTECTED, None).await?;
    assert_eq!(found, [StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS]);
    assert_eq!(count_in(&fx.state.anonymous_limiter, client(1))?, Some(SMALL_GENERAL));
    assert_eq!(fx.state.anonymous_refused.load(Ordering::SeqCst), 0);
    Ok(())
}


#[tokio::test]
async fn two_addresses_of_one_ipv6_network_share_the_count() -> TestResult {
    let fx = limited_fixture(GENERAL_LIMIT, Some(1))?;
    let (first, neighbour, other): (SocketAddr, SocketAddr, SocketAddr) = (
        "[2001:db8:0:1::1]:9".parse()?,
        "[2001:db8:0:1:ffff::2]:9".parse()?,
        "[2001:db8:0:2::1]:9".parse()?,
    );
    let mut found = Vec::new();
    for source in [first, neighbour, other] {
        found.push(
            send_from(&fx.router, source, request("GET", PROTECTED, None, Body::empty())?)
                .await?
                .status(),
        );
    }
    assert_eq!(found, [StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS, StatusCode::UNAUTHORIZED]);
    Ok(())
}


#[tokio::test]
async fn the_window_ends_and_the_address_is_answered_again() -> TestResult {
    let fx = limited_fixture(GENERAL_LIMIT, Some(1))?;
    let first = statuses(&fx.router, SMALL_TABLE, PROTECTED, None).await?;
    assert_eq!(first, [StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS]);
    elapse(&fx.state, INSIDE_WINDOW_SECONDS)?;
    assert_eq!(call(&fx.router, "GET", PROTECTED, None).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    elapse(&fx.state, PAST_WINDOW_SECONDS - INSIDE_WINDOW_SECONDS)?;
    let second = statuses(&fx.router, SMALL_TABLE, PROTECTED, None).await?;
    assert_eq!(second, [StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS]);
    Ok(())
}


#[tokio::test]
async fn a_full_table_refuses_new_addresses_only_and_never_a_session() -> TestResult {
    let fx = limited_fixture(GENERAL_LIMIT, Some(ANONYMOUS_LIMIT))?;
    let token = login_token(&fx.router).await?;
    let mut limits = *fx.state.limits.load_full();
    limits.max_sources = SMALL_TABLE;
    let ask = |offset: u8, held: Option<String>| {
        let router = fx.router.clone();
        async move { send_from(&router, client(offset), request("GET", PROTECTED, held.as_deref(), Body::empty())?).await }
    };
    assert_eq!(ask(FRESH_SOURCE, Some(token.clone())).await?.status(), StatusCode::OK);
    assert_eq!(ask(SMALL_TABLE.try_into()?, None).await?.status(), StatusCode::UNAUTHORIZED);
    fx.state.limits.store(Arc::new(limits));
    assert_eq!(ask(1, None).await?.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(ask(FRESH_SOURCE, None).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(fx.state.anonymous_refused.load(Ordering::SeqCst), 1);
    assert_eq!(ask(FRESH_SOURCE, Some(token)).await?.status(), StatusCode::OK);
    Ok(())
}


#[test]
fn the_warning_comes_at_powers_of_two_and_names_no_address() -> TestResult {
    let output = NamedTempFile::new()?;
    let writer = output.reopen()?;
    let dispatch = capture_dispatch(BoxMakeWriter::new(std::sync::Mutex::new(writer)));
    let fx = fixture_with(|state| Ok(ApiState { dispatch, ..state }))?;
    let counts: Vec<u64> = (0..REFUSALS).map(|_| note_anonymous_refused(&fx.state)).collect();
    assert_eq!(counts, (1..=REFUSALS).collect::<Vec<u64>>());
    let text = fs::read_to_string(output.path())?;
    assert_eq!(text.lines().filter(|line| line.contains(WARNING)).count(), WARNINGS);
    assert!(!text.contains("127.0.0"));
    Ok(())
}


fn decision(error: Option<ApiError>) -> Decision {
    Decision {
        actor: READER.to_owned(),
        session: None,
        error,
        identity: None,
        reason: None,
    }
}


#[test]
fn only_an_unknown_token_makes_a_sender_anonymous() -> TestResult {
    let mail = Requirement::MailSender(CEILING);
    assert!(is_anonymous(Some(&mail), &decision(Some(ApiError::Unauthorized))));
    assert!(!is_anonymous(Some(&mail), &decision(Some(ApiError::SenderNotAllowed))));
    assert!(!is_anonymous(Some(&mail), &decision(None)));
    assert!(is_anonymous(Some(&Requirement::Public), &decision(None)));
    assert!(is_anonymous(None, &decision(Some(ApiError::Unauthorized))));
    Ok(())
}


fn module(setting: Option<&str>) -> ModuleConfig {
    ModuleConfig {
        name: "example".to_owned(),
        version: "1.0.0".to_owned(),
        tenant: None,
        listen: None,
        secrets: Default::default(),
        settings: setting
            .iter()
            .map(|value| ("rate_max_anonymous_requests".to_owned(), (*value).to_owned()))
            .collect(),
    }
}


#[test]
fn the_setting_is_optional_and_has_the_range_of_the_general_limit() -> TestResult {
    assert_eq!(anonymous_limit(&module(None))?, None);
    assert_eq!(anonymous_limit(&module(Some("30")))?, Some(ANONYMOUS_LIMIT));
    assert_eq!(anonymous_limit(&module(Some("1")))?, Some(1));
    assert_eq!(anonymous_limit(&module(Some("1000000")))?, Some(MAX_RATE_REQUESTS));
    ["0", "-1", "1000001", "many", ""]
        .iter()
        .for_each(|text| assert!(anonymous_limit(&module(Some(text))).is_err(), "{text}"));
    Ok(())
}
