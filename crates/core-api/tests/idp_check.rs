#[path = "support/fixture.rs"]
mod fixture;
#[path = "idp_check/held.rs"]
mod held;
#[path = "support/http.rs"]
mod http;
#[path = "idp_check/roles.rs"]
mod roles;
#[path = "support/types.rs"]
mod types;


use arc_swap::ArcSwapOption;
use axum::body::Body;
use axum::Router;
use core_api::idp_check::{
    await_verdict, read_status, reason_of, run_flight, verify_reply, BoundSession, BoundUser, IdpVerdict, IDP_CHECK_DEADLINE_SECONDS,
    IDP_CHECK_LIMITS, IDP_JOIN_GRACE_SECONDS, IDP_PRIVILEGED_FRESH_SECONDS, REASON_IDP_CLIENT_REFUSED, REASON_IDP_ENDED, REASON_IDP_UNBOUND,
    REASON_IDP_UNREACHABLE,
};
use core_api::idp_roles::GRANTS_PATH;
use core_api::model::{ApiState, OidcRuntime, Requirement, Rule};
use core_api::state::{detached_pool, lock_auth};
use core_api::zitadel_login::{CallLimits, LoginMode, ZitadelConfig, ZitadelError, ZitadelRuntime};
use core_auth::model::IdpBinding;
use core_auth::random::os_random;
use core_auth::rbac::builtin_catalog;
use core_auth::session::{bind_idp, create_session, hash_token};
use core_auth::types::PendingMap;
use fixture::{fixture, fixture_with, keep, Fixture, READER};
use http::{audit_lines, call, client, login_token, request, send_from};
use openidconnect::http::Response;
use openidconnect::{HttpRequest, HttpResponse};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;
use tokio::time::timeout;
use types::{TestError, TestResult};


const CONFIG_TEXT: &str = "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\nrole_map:\n  soc-analysts: [analyst]\n";


const ISSUER: &str = "https://idp.example";


const ORGANISATION: &str = "123";


const SESSION: &str = "918273645501234567";


const SUBJECT: &str = "user-9";


const FINGERPRINT: &str = "zitadel";


const FUTURE: &str = "2999-01-01T00:00:00Z";


const PAST: &str = "1970-01-01T00:00:01Z";


const HANG_GUARD: Duration = Duration::from_secs(60);


const DUE_SECONDS: i64 = 120;


const BETWEEN_SECONDS: i64 = 30;


const CONCURRENT: usize = 20;


const FLOOD: usize = 25;


const REPLY_GUARD: Duration = Duration::from_secs(60);


const WAIT_ATTEMPTS: usize = 100_000;


const NOT_FOUND_CODE: u8 = 5;


const THREE_DEFERRALS: u64 = 3;


const TWO_CALLS: usize = 2;


const OTHER_REQUESTS: usize = 2;


const SMALL_POOL: u16 = 2;


const STATUS_OK: u16 = 200;


const STATUS_NO_CONTENT: u16 = 204;


const DELETE_BODY_BYTES: usize = 2;


const STATUS_UNAUTHORISED: u16 = 401;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_THROTTLED: u16 = 429;


const STATUS_ERROR: u16 = 500;


const STATUS_UNAVAILABLE: u16 = 503;


const LOGIN_CLIENT_BEARER: &str = "Bearer LOGINCLIENTTOKEN";


static LOGGING: LazyLock<()> = LazyLock::new(|| {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(std::io::sink)
        .try_init()
        .inspect_err(|error| tracing::warn!(%error, "a subscriber was already set"))
        .ok();
});


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Good,
    Gone,
    ClientRefused,
    Forbidden,
    Down,
    ServerError,
    Throttled,
    OtherSession,
    OtherUser,
    OtherOrganisation,
    Expired,
    NoExpiry,
    BadExpiry,
    Garbage,
    Panics,
    NoToken,
}


struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}


struct Zit {
    calls: AtomicUsize,
    arrivals: AtomicUsize,
    mode: Mutex<Mode>,
    gated: Mutex<bool>,
    arrived: Notify,
    gate: Gate,
    seen: Mutex<Vec<(String, String, usize)>>,
    deadlines: Mutex<Vec<Duration>>,
    grants: Mutex<Grants>,
    grants_gated: Mutex<bool>,
    bodies: Mutex<Vec<Value>>,
    session_seconds: Mutex<i64>,
    passed: Mutex<i64>,
}


/// What the stand-in answers to the grant call.
#[derive(Debug, Clone)]
enum Grants {
    Answer(u16, String),
    Down,
    Panics,
}


fn lock<Value>(mutex: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn new_zit() -> Arc<Zit> {
    LazyLock::force(&LOGGING);
    Arc::new(Zit {
        calls: AtomicUsize::new(0),
        arrivals: AtomicUsize::new(0),
        mode: Mutex::new(Mode::Good),
        gated: Mutex::new(false),
        arrived: Notify::new(),
        gate: Gate {
            open: Mutex::new(false),
            changed: Condvar::new(),
        },
        seen: Mutex::new(Vec::new()),
        deadlines: Mutex::new(Vec::new()),
        grants: Mutex::new(Grants::Down),
        grants_gated: Mutex::new(false),
        bodies: Mutex::new(Vec::new()),
        session_seconds: Mutex::new(0),
        passed: Mutex::new(0),
    })
}


fn set_mode(zit: &Zit, mode: Mode) {
    *lock(&zit.mode) = mode;
}


fn hold(zit: &Zit) {
    *lock(&zit.gated) = true;
    *lock(&zit.gate.open) = false;
}


fn release(zit: &Zit) {
    *lock(&zit.gate.open) = true;
    zit.gate.changed.notify_all();
}


fn calls(zit: &Zit) -> usize {
    zit.calls.load(Ordering::SeqCst)
}


fn answer(status: u16, body: &Value) -> Result<HttpResponse, io::Error> {
    Response::builder()
        .status(status)
        .body(body.to_string().into_bytes())
        .map_err(io::Error::other)
}


fn session_reply(mode: Mode) -> Value {
    let id = if mode == Mode::OtherSession { "999" } else { SESSION };
    let user = if mode == Mode::OtherUser { "user-1" } else { SUBJECT };
    let organisation = if mode == Mode::OtherOrganisation { "999" } else { ORGANISATION };
    let expiry = match mode {
        Mode::Expired => Some(PAST),
        Mode::NoExpiry => None,
        Mode::BadExpiry => Some("yesterday"),
        _ => Some(FUTURE),
    };
    json!({"session": {"id": id, "expirationDate": expiry, "factors": {
        "user": {"id": user, "organizationId": organisation, "loginName": "alice"},
        "password": {"verifiedAt": PAST},
    }}})
}


fn wait_open(gate: &Gate) {
    let guard = lock(&gate.open);
    drop(
        gate.changed
            .wait_timeout_while(guard, HANG_GUARD, |open| !*open)
            .unwrap_or_else(PoisonError::into_inner),
    );
}


fn stand_in(zit: &Zit, request: HttpRequest) -> Result<HttpResponse, io::Error> {
    let authorisation = request
        .headers()
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_owned();
    lock(&zit.seen).push((
        format!("{} {}", request.method(), request.uri().path()),
        authorisation,
        request.body().len(),
    ));
    zit.calls.fetch_add(1, Ordering::SeqCst);
    let asks_grants = request.uri().path() == GRANTS_PATH;
    if *lock(&zit.gated) || (asks_grants && *lock(&zit.grants_gated)) {
        zit.arrivals.fetch_add(1, Ordering::SeqCst);
        zit.arrived.notify_one();
        wait_open(&zit.gate);
    }
    if asks_grants {
        lock(&zit.bodies).push(serde_json::from_slice(request.body())?);
        roles::answer_grants(&lock(&zit.grants).clone())
    } else {
        *lock(&zit.passed) = *lock(&zit.session_seconds);
        answer_session(*lock(&zit.mode))
    }
}


fn answer_session(mode: Mode) -> Result<HttpResponse, io::Error> {
    match mode {
        Mode::Down => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        Mode::Gone => answer(
            STATUS_NOT_FOUND,
            &json!({"code": NOT_FOUND_CODE, "message": "Errors.Session.NotFound", "details": [{"id": "QUERY-SFeaa"}]}),
        ),
        Mode::ClientRefused => answer(STATUS_UNAUTHORISED, &json!({})),
        Mode::Forbidden => answer(STATUS_FORBIDDEN, &json!({})),
        Mode::ServerError => answer(STATUS_ERROR, &json!({})),
        Mode::Throttled => answer(STATUS_THROTTLED, &json!({})),
        Mode::Garbage => answer(STATUS_OK, &json!("not a session")),
        Mode::Panics => {
            let zero = std::hint::black_box(u16::MIN);
            answer(STATUS_OK / zero, &json!({}))
        }
        _ => answer(STATUS_OK, &session_reply(mode)),
    }
}


fn zitadel_config() -> ZitadelConfig {
    ZitadelConfig {
        base_url: ISSUER.to_owned(),
        login_base_uri: "https://login.example/login".to_owned(),
        organisation_id: ORGANISATION.to_owned(),
        tenant: "acme".to_owned(),
        login_domain: None,
        login_client_token_file: "/nonexistent".into(),
        decoy_user: "decoy".to_owned(),
        ca_file: None,
        rp_id: None,
        rp_origin: None,
        roles_project: None,
    }
}


fn runtime_with(zit: Option<&Arc<Zit>>, fingerprint: &str) -> Result<OidcRuntime, TestError> {
    let zitadel = zit.map(|shared| {
        let login = shared.clone();
        let tokens = shared.clone();
        ZitadelRuntime {
            config: zitadel_config(),
            origin: ISSUER.to_owned(),
            login_prefix: "https://login.example/login/login?authRequest=".to_owned(),
            http: Box::new(move |request, limits: CallLimits| {
                lock(&login.deadlines).push(limits.deadline);
                stand_in(&login, request)
            }),
            token: Box::new(move || {
                if *lock(&tokens.mode) == Mode::NoToken {
                    Err(ZitadelError::TokenFile)
                } else {
                    Ok(SecretString::from("LOGINCLIENTTOKEN"))
                }
            }),
            delete_failures: AtomicU64::new(0),
            unknown_refusals: AtomicU64::new(0),
            fingerprint: fingerprint.to_owned(),
            rp_origin: None,
            mode: LoginMode::Password,
        }
    });
    Ok(OidcRuntime {
        zitadel,
        fingerprint: "test".to_owned(),
        config: core_auth::oidc::parse_oidc_config(CONFIG_TEXT, "oidc.yaml", &builtin_catalog())?,
        http: Box::new(|_| Err(io::Error::from(io::ErrorKind::ConnectionRefused))),
        resolve: Box::new(|_| Ok(SecretString::from("secret"))),
        pending: Mutex::new(PendingMap::default()),
        generations: Default::default(),
        refresh: Default::default(),
    })
}


fn privileged_access(mut state: ApiState) -> ApiState {
    state.access.insert(
        "POST /example/change".to_owned(),
        Rule {
            requirement: Requirement::Permission("events.read".to_owned()),
            sensitive: false,
        },
    );
    state.access.insert(
        "GET /example/events".to_owned(),
        Rule {
            requirement: Requirement::Permission("events.read".to_owned()),
            sensitive: true,
        },
    );
    state
}


fn zitadel_fixture_sized(zit: &Arc<Zit>, pool: Option<u16>) -> Result<Fixture, TestError> {
    let runtime = runtime_with(Some(zit), FINGERPRINT)?;
    fixture_with(move |state| {
        let swapped = ApiState {
            oidc: ArcSwapOption::from_pointee(runtime),
            idp_pool: pool.map_or_else(|| detached_pool(core_api::idp_check::MAX_IDP_CHECKS), detached_pool),
            ..state
        };
        Ok(privileged_access(swapped))
    })
}


fn zitadel_fixture(zit: &Arc<Zit>) -> Result<Fixture, TestError> {
    zitadel_fixture_sized(zit, None)
}


fn binding(session_id: &str, age_seconds: i64) -> IdpBinding {
    IdpBinding {
        session_id: session_id.to_owned(),
        subject: SUBJECT.to_owned(),
        runtime_fingerprint: FINGERPRINT.to_owned(),
        last_checked: OffsetDateTime::now_utc() - TimeDuration::seconds(age_seconds),
    }
}


fn mint(fx: &Fixture, bound: Option<IdpBinding>) -> Result<String, TestError> {
    let mut auth = lock_auth(&fx.state);
    let token = create_session(&mut auth.sessions, READER, OffsetDateTime::now_utc(), os_random)?;
    let text = token.expose_secret().to_owned();
    bound.into_iter().for_each(|found| bind_idp(&mut auth.sessions, &text, found));
    Ok(text)
}


fn session_exists(fx: &Fixture, token: &str) -> bool {
    lock_auth(&fx.state).sessions.contains_key(&hash_token(token))
}


fn last_checked(fx: &Fixture, token: &str) -> Result<OffsetDateTime, TestError> {
    lock_auth(&fx.state)
        .sessions
        .get(&hash_token(token))
        .and_then(|session| session.idp.as_ref().map(|held| held.last_checked))
        .ok_or_else(|| TestError::from("no binding"))
}


fn reasons(fx: &Fixture) -> Result<Vec<String>, TestError> {
    Ok(audit_lines(fx)?
        .iter()
        .filter(|line| line.get("action") == Some(&json!("api.request")))
        .filter_map(|line| line.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


async fn status_of(router: &Router, path: &str, token: &str) -> Result<u16, TestError> {
    Ok(call(router, "GET", path, Some(token)).await?.status().as_u16())
}


async fn ended_by(zit: &Arc<Zit>, mode: Mode, reason: &str) -> TestResult {
    set_mode(zit, mode);
    let fx = zitadel_fixture(zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_UNAUTHORISED, "{mode:?}");
    assert!(!session_exists(&fx, &token), "{mode:?}");
    assert_eq!(reasons(&fx)?, [reason], "{mode:?}");
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_UNAUTHORISED);
    assert_eq!(calls(zit), 1, "{mode:?}");
    let text = std::fs::read_to_string(&fx.config.audit_log)?;
    assert!(!text.contains(SESSION) && !text.contains("LOGINCLIENTTOKEN"));
    Ok(())
}


#[tokio::test]
async fn a_session_checked_within_the_interval_makes_no_call() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, 1)))?;
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_OK);
    assert_eq!(calls(&zit), 0);
    Ok(())
}


#[tokio::test]
async fn a_due_session_is_read_once_with_the_login_client_and_is_then_fresh() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let before = last_checked(&fx, &token)?;
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_OK);
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_OK);
    assert_eq!(calls(&zit), 1);
    assert_eq!(
        lock(&zit.seen).clone(),
        [(format!("GET /v2/sessions/{SESSION}"), LOGIN_CLIENT_BEARER.to_owned(), 0)]
    );
    assert!(last_checked(&fx, &token)? > before + TimeDuration::seconds(DUE_SECONDS - 1));
    assert!(reasons(&fx)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_session_that_is_gone_ends_with_its_reason_and_never_works_again() -> TestResult {
    ended_by(&new_zit(), Mode::Gone, REASON_IDP_ENDED).await
}


#[tokio::test]
async fn a_reply_naming_another_session_user_organisation_or_an_expired_one_ends_the_session() -> TestResult {
    for mode in [
        Mode::OtherSession,
        Mode::OtherUser,
        Mode::OtherOrganisation,
        Mode::Expired,
        Mode::NoExpiry,
    ] {
        ended_by(&new_zit(), mode, REASON_IDP_ENDED).await?;
    }
    Ok(())
}


#[tokio::test]
async fn an_outage_a_throttle_and_a_malformed_reply_end_the_session_as_unreachable() -> TestResult {
    for mode in [
        Mode::Down,
        Mode::ServerError,
        Mode::Throttled,
        Mode::Garbage,
        Mode::BadExpiry,
        Mode::Panics,
    ] {
        ended_by(&new_zit(), mode, REASON_IDP_UNREACHABLE).await?;
    }
    Ok(())
}


#[tokio::test]
async fn a_refused_login_client_ends_the_session_with_its_own_reason() -> TestResult {
    for mode in [Mode::ClientRefused, Mode::Forbidden] {
        ended_by(&new_zit(), mode, REASON_IDP_CLIENT_REFUSED).await?;
    }
    Ok(())
}


#[tokio::test]
async fn an_unbound_session_ends_at_its_next_request_while_zitadel_is_active() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, None)?;
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_UNAUTHORISED);
    assert!(!session_exists(&fx, &token));
    assert_eq!(reasons(&fx)?, [REASON_IDP_UNBOUND]);
    assert_eq!(calls(&zit), 0);
    Ok(())
}


#[tokio::test]
async fn without_zitadel_an_unbound_session_is_untouched() -> TestResult {
    let fx = fixture_with(|state| Ok(privileged_access(keep(state)?)))?;
    let token = mint(&fx, None)?;
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_OK);
    assert!(session_exists(&fx, &token));
    let plain = fixture()?;
    let logged_in = login_token(&plain.router).await?;
    assert_eq!(status_of(&plain.router, "/auth/me", &logged_in).await?, STATUS_OK);
    assert!(plain.dir.path().exists());
    Ok(())
}


#[tokio::test]
async fn a_bound_session_ends_when_zitadel_login_is_removed_or_replaced() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let removed = mint(&fx, Some(binding(SESSION, 1)))?;
    fx.state.oidc.store(Some(Arc::new(runtime_with(None, FINGERPRINT)?)));
    assert_eq!(status_of(&fx.router, "/auth/me", &removed).await?, STATUS_UNAUTHORISED);
    assert!(!session_exists(&fx, &removed));
    fx.state.oidc.store(Some(Arc::new(runtime_with(Some(&zit), "another")?)));
    let replaced = mint(&fx, Some(binding(SESSION, 1)))?;
    assert_eq!(status_of(&fx.router, "/auth/me", &replaced).await?, STATUS_UNAUTHORISED);
    assert!(!session_exists(&fx, &replaced));
    assert_eq!(reasons(&fx)?, ["reloaded", "reloaded"]);
    assert_eq!(calls(&zit), 0);
    Ok(())
}


#[tokio::test]
async fn a_flood_of_invalid_tokens_and_public_routes_make_no_call() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    for index in 0..FLOOD {
        assert_eq!(status_of(&fx.router, "/auth/me", &format!("{index:064}")).await?, STATUS_UNAUTHORISED);
    }
    assert_eq!(status_of(&fx.router, "/health", "x").await?, STATUS_OK);
    assert_eq!(calls(&zit), 0);
    assert!(reasons(&fx)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_privileged_route_wants_a_check_no_older_than_the_fresh_limit() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, BETWEEN_SECONDS)))?;
    assert!(last_checked(&fx, &token)? < OffsetDateTime::now_utc() - TimeDuration::seconds(IDP_PRIVILEGED_FRESH_SECONDS));
    assert_eq!(status_of(&fx.router, "/example/ping", &token).await?, STATUS_OK);
    assert_eq!(calls(&zit), 0);
    assert_eq!(status_of(&fx.router, "/example/events", &token).await?, STATUS_OK);
    assert_eq!(calls(&zit), 1);
    assert_eq!(status_of(&fx.router, "/example/events", &token).await?, STATUS_OK);
    assert_eq!(calls(&zit), 1);
    let writer = mint(&fx, Some(binding(SESSION, BETWEEN_SECONDS)))?;
    let posted = send_from(&fx.router, client(1), request("POST", "/example/change", Some(&writer), Body::empty())?).await?;
    assert_eq!(posted.status().as_u16(), STATUS_OK);
    assert_eq!(calls(&zit), TWO_CALLS);
    let session_writer = mint(&fx, Some(binding(SESSION, BETWEEN_SECONDS)))?;
    let read = status_of(&fx.router, "/example/ping", &session_writer).await?;
    assert_eq!(read, STATUS_OK);
    assert_eq!(calls(&zit), TWO_CALLS);
    Ok(())
}


async fn drain(set: &mut JoinSet<Result<u16, String>>) -> Result<Vec<u16>, TestError> {
    let total = set.len();
    let mut found = Vec::new();
    for _ in 0..total {
        let joined = timeout(HANG_GUARD, set.join_next()).await?.ok_or("no task left")?;
        found.push(joined?.map_err(TestError::from)?);
    }
    Ok(found)
}


fn spawn_get(set: &mut JoinSet<Result<u16, String>>, router: &Router, path: &'static str, token: String) {
    spawn_get_from(set, router, path, (token, 1));
}


fn spawn_get_from(set: &mut JoinSet<Result<u16, String>>, router: &Router, path: &'static str, (token, offset): (String, u8)) {
    let owned = router.clone();
    set.spawn(async move {
        let sent = request("GET", path, Some(&token), Body::empty()).map_err(|error| error.to_string())?;
        send_from(&owned, client(offset), sent)
            .await
            .map(|response| response.status().as_u16())
            .map_err(|error| error.to_string())
    });
}


fn spawn_release_after(set: &mut JoinSet<Result<u16, String>>, zit: &Arc<Zit>, arrivals: usize, then: Option<Box<dyn FnOnce() + Send>>) {
    let shared = zit.clone();
    set.spawn(async move {
        let mut attempts = 0;
        while shared.arrivals.load(Ordering::SeqCst) < arrivals && attempts < WAIT_ATTEMPTS {
            timeout(HANG_GUARD, shared.arrived.notified()).await.map_err(|error| error.to_string())?;
            attempts += 1;
        }
        then.into_iter().for_each(|run| run());
        release(&shared);
        Ok(0)
    });
}


#[tokio::test]
async fn twenty_concurrent_privileged_requests_on_one_session_make_one_call() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let other = mint(&fx, Some(binding(SESSION, 1)))?;
    let mut set = JoinSet::new();
    for index in 0..CONCURRENT {
        spawn_get_from(&mut set, &fx.router, "/example/events", (token.clone(), u8::try_from(index)?));
    }
    spawn_get(&mut set, &fx.router, "/auth/me", other);
    spawn_get(&mut set, &fx.router, "/health", String::new());
    spawn_release_after(&mut set, &zit, 1, None);
    let statuses = drain(&mut set).await?;
    assert_eq!(
        statuses.iter().filter(|status| **status == STATUS_OK).count(),
        CONCURRENT + OTHER_REQUESTS
    );
    assert_eq!(calls(&zit), 1);
    flights_done(&fx).await?;
    Ok(())
}


async fn flights_done(fx: &Fixture) -> TestResult {
    let flights = std::mem::take(&mut *fx.state.idp_flights.lock().unwrap_or_else(PoisonError::into_inner));
    for mut flight in flights.into_values() {
        let ended = timeout(HANG_GUARD, flight.wait_for(|_| false)).await?;
        assert!(ended.is_err());
    }
    assert!(lock_flights_empty(fx));
    Ok(())
}


fn lock_flights_empty(fx: &Fixture) -> bool {
    fx.state.idp_flights.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
}


#[tokio::test]
async fn at_the_pool_cap_the_reply_is_a_503_and_the_session_is_kept() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    let fx = zitadel_fixture_sized(&zit, Some(SMALL_POOL))?;
    let tokens: Vec<String> = (0..=usize::from(SMALL_POOL))
        .map(|_| mint(&fx, Some(binding(SESSION, DUE_SECONDS))))
        .collect::<Result<_, _>>()?;
    let mut set = JoinSet::new();
    tokens
        .iter()
        .for_each(|token| spawn_get_from(&mut set, &fx.router, "/auth/me", (token.clone(), 1)));
    spawn_release_after(&mut set, &zit, usize::from(SMALL_POOL), None);
    let mut statuses = drain(&mut set).await?;
    statuses.sort_unstable();
    assert_eq!(statuses, [0, STATUS_OK, STATUS_OK, STATUS_UNAVAILABLE]);
    assert_eq!(calls(&zit), usize::from(SMALL_POOL));
    assert!(tokens.iter().all(|token| session_exists(&fx, token)));
    assert_eq!(fx.state.idp_deferred.load(Ordering::SeqCst), 1);
    assert!(reasons(&fx)?.is_empty());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_check_past_its_deadline_ends_the_session_and_frees_the_pool_when_the_thread_ends() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let mut set = JoinSet::new();
    spawn_get(&mut set, &fx.router, "/auth/me", token.clone());
    timeout(HANG_GUARD, zit.arrived.notified()).await?;
    tokio::time::advance(Duration::from_secs(IDP_CHECK_DEADLINE_SECONDS + IDP_JOIN_GRACE_SECONDS + 1)).await;
    assert_eq!(drain(&mut set).await?, [STATUS_UNAUTHORISED]);
    assert!(!session_exists(&fx, &token));
    assert_eq!(reasons(&fx)?, [REASON_IDP_UNREACHABLE]);
    assert_eq!(
        fx.state.idp_pool.permits.available_permits() + 1,
        usize::from(core_api::idp_check::MAX_IDP_CHECKS)
    );
    release(&zit);
    let all = u32::from(core_api::idp_check::MAX_IDP_CHECKS);
    let freed = timeout(HANG_GUARD, fx.state.idp_pool.permits.acquire_many(all)).await;
    assert!(freed.is_ok());
    Ok(())
}


#[tokio::test]
async fn a_reload_during_a_check_discards_it_with_a_503_and_no_end() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    set_mode(&zit, Mode::Gone);
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let state = fx.state.clone();
    let replacement = Arc::new(runtime_with(Some(&zit), FINGERPRINT)?);
    let mut set = JoinSet::new();
    spawn_get_from(&mut set, &fx.router, "/auth/me", (token.clone(), 1));
    spawn_release_after(&mut set, &zit, 1, Some(Box::new(move || state.oidc.store(Some(replacement)))));
    let mut statuses = drain(&mut set).await?;
    statuses.sort_unstable();
    assert_eq!(statuses, [0, STATUS_UNAVAILABLE]);
    assert!(session_exists(&fx, &token));
    assert!(reasons(&fx)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_session_rebound_or_revoked_during_a_check_is_not_touched_by_its_result() -> TestResult {
    for revoke in [false, true] {
        let zit = new_zit();
        hold(&zit);
        set_mode(&zit, Mode::Gone);
        let fx = zitadel_fixture(&zit)?;
        let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
        let (state, held) = (fx.state.clone(), token.clone());
        let change = move || {
            let mut auth = lock_auth(&state);
            if revoke {
                auth.sessions.remove(&hash_token(&held));
            } else {
                bind_idp(&mut auth.sessions, &held, binding("777", 1));
            }
        };
        let mut set = JoinSet::new();
        spawn_get_from(&mut set, &fx.router, "/auth/me", (token.clone(), 1));
        spawn_release_after(&mut set, &zit, 1, Some(Box::new(change)));
        let mut statuses = drain(&mut set).await?;
        statuses.sort_unstable();
        assert_eq!(statuses, [0, STATUS_UNAVAILABLE], "revoke {revoke}");
        assert_eq!(session_exists(&fx, &token), !revoke);
        assert!(reasons(&fx)?.is_empty());
    }
    Ok(())
}


#[tokio::test]
async fn a_flight_that_ends_without_a_verdict_is_deferred() -> TestResult {
    LazyLock::force(&LOGGING);
    let (sender, receiver) = watch::channel(None);
    drop(sender);
    assert_eq!(await_verdict(receiver).await, IdpVerdict::Deferred);
    let (kept, running) = watch::channel(Some(IdpVerdict::Fresh));
    assert_eq!(await_verdict(running).await, IdpVerdict::Fresh);
    drop(kept);
    Ok(())
}


#[tokio::test]
async fn a_check_task_without_a_zitadel_runtime_ends_the_session_as_unreachable() -> TestResult {
    LazyLock::force(&LOGGING);
    let fx = fixture_with(Ok)?;
    let plain = Arc::new(runtime_with(None, FINGERPRINT)?);
    fx.state.oidc.store(Some(plain.clone()));
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let permit = fx.state.idp_pool.permits.clone().try_acquire_owned()?;
    let verdict = run_flight(
        &fx.state,
        (plain, binding(SESSION, DUE_SECONDS), SecretString::from(token.clone())),
        permit,
        "req",
    )
    .await;
    assert_eq!(verdict, IdpVerdict::Ended(REASON_IDP_UNREACHABLE));
    assert!(!session_exists(&fx, &token));
    Ok(())
}


#[test]
fn a_refused_call_maps_to_a_fixed_reason() -> TestResult {
    assert_eq!(reason_of(ZitadelError::ClientRejected), REASON_IDP_CLIENT_REFUSED);
    assert_eq!(reason_of(ZitadelError::Refused), REASON_IDP_ENDED);
    assert_eq!(reason_of(ZitadelError::TokenFile), REASON_IDP_UNREACHABLE);
    Ok(())
}


#[test]
fn the_status_of_a_read_decides_the_error() -> TestResult {
    let reply = |status: u16| answer(status, &json!({}));
    assert!(read_status(reply(STATUS_OK)?).is_ok());
    assert_eq!(read_status(reply(STATUS_NOT_FOUND)?).err(), Some(ZitadelError::Refused));
    assert_eq!(read_status(reply(STATUS_UNAUTHORISED)?).err(), Some(ZitadelError::ClientRejected));
    assert_eq!(read_status(reply(STATUS_FORBIDDEN)?).err(), Some(ZitadelError::ClientRejected));
    assert_eq!(read_status(reply(STATUS_THROTTLED)?).err(), Some(ZitadelError::Unavailable));
    assert_eq!(read_status(reply(STATUS_ERROR)?).err(), Some(ZitadelError::Unavailable));
    Ok(())
}


#[test]
fn each_comparison_of_a_reply_is_checked_on_its_own() -> TestResult {
    let bound = binding(SESSION, 0);
    let now = OffsetDateTime::now_utc();
    let session = |id: Option<&str>, user: Option<(&str, &str)>, expiry: Option<&str>| BoundSession {
        id: id.map(str::to_owned),
        factors: core_api::idp_check::BoundFactors {
            user: user.map(|(found, organisation)| BoundUser {
                id: Some(found.to_owned()),
                organization_id: Some(organisation.to_owned()),
            }),
        },
        expiration_date: expiry.map(str::to_owned),
    };
    let good = || session(Some(SESSION), Some((SUBJECT, ORGANISATION)), Some(FUTURE));
    assert_eq!(verify_reply(&good(), &bound, ORGANISATION, now), Ok(()));
    let refused = ZitadelError::Refused;
    assert_eq!(
        verify_reply(
            &session(Some("1"), Some((SUBJECT, ORGANISATION)), Some(FUTURE)),
            &bound,
            ORGANISATION,
            now
        ),
        Err(refused)
    );
    assert_eq!(
        verify_reply(&session(None, Some((SUBJECT, ORGANISATION)), Some(FUTURE)), &bound, ORGANISATION, now),
        Err(refused)
    );
    assert_eq!(
        verify_reply(
            &session(Some(SESSION), Some(("1", ORGANISATION)), Some(FUTURE)),
            &bound,
            ORGANISATION,
            now
        ),
        Err(refused)
    );
    assert_eq!(
        verify_reply(&session(Some(SESSION), None, Some(FUTURE)), &bound, ORGANISATION, now),
        Err(refused)
    );
    assert_eq!(
        verify_reply(&session(Some(SESSION), Some((SUBJECT, "1")), Some(FUTURE)), &bound, ORGANISATION, now),
        Err(refused)
    );
    assert_eq!(
        verify_reply(
            &session(Some(SESSION), Some((SUBJECT, ORGANISATION)), Some(PAST)),
            &bound,
            ORGANISATION,
            now
        ),
        Err(refused)
    );
    assert_eq!(
        verify_reply(&session(Some(SESSION), Some((SUBJECT, ORGANISATION)), None), &bound, ORGANISATION, now),
        Err(refused)
    );
    assert_eq!(
        verify_reply(
            &session(Some(SESSION), Some((SUBJECT, ORGANISATION)), Some("soon")),
            &bound,
            ORGANISATION,
            now
        ),
        Err(ZitadelError::BadReply)
    );
    Ok(())
}


#[tokio::test]
async fn an_unreadable_login_client_token_ends_the_session_as_unreachable_without_a_call() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::NoToken);
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_UNAUTHORISED);
    assert!(!session_exists(&fx, &token));
    assert_eq!(reasons(&fx)?, [REASON_IDP_UNREACHABLE]);
    assert_eq!(calls(&zit), 0);
    Ok(())
}


#[test]
fn deferred_checks_are_counted_and_warned_only_at_powers_of_two() -> TestResult {
    LazyLock::force(&LOGGING);
    let fx = fixture()?;
    let counts: Vec<u64> = (0..THREE_DEFERRALS).map(|_| core_api::idp_check::note_deferred(&fx.state)).collect();
    assert_eq!(counts, (1..=THREE_DEFERRALS).collect::<Vec<u64>>());
    Ok(())
}


async fn pool_free(fx: &Fixture) -> TestResult {
    let all = u32::from(core_api::idp_check::MAX_IDP_CHECKS);
    drop(timeout(HANG_GUARD, fx.state.idp_pool.permits.acquire_many(all)).await??);
    Ok(())
}


fn delete_failures(fx: &Fixture) -> u64 {
    fx.state
        .oidc
        .load_full()
        .and_then(|runtime| runtime.zitadel.as_ref().map(|zitadel| zitadel.delete_failures.load(Ordering::SeqCst)))
        .unwrap_or(u64::MAX)
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logout_revokes_first_and_deletes_the_zitadel_session_without_waiting_for_it() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let (router, owned) = (fx.router.clone(), token.clone());
    let logout = tokio::spawn(async move {
        let sent = request("POST", "/auth/logout", Some(&owned), Body::empty()).map_err(|error| error.to_string())?;
        send_from(&router, client(1), sent)
            .await
            .map(|response| response.status().as_u16())
            .map_err(|error| error.to_string())
    });
    timeout(HANG_GUARD, zit.arrived.notified()).await?;
    let replied = timeout(REPLY_GUARD, logout)
        .await
        .map_err(|_| "the reply waited for the Zitadel delete")?;
    assert_eq!(replied?, Ok(STATUS_NO_CONTENT));
    assert!(!session_exists(&fx, &token));
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_UNAUTHORISED);
    release(&zit);
    pool_free(&fx).await?;
    assert_eq!(
        lock(&zit.seen).clone(),
        [(
            format!("DELETE /v2/sessions/{SESSION}"),
            LOGIN_CLIENT_BEARER.to_owned(),
            DELETE_BODY_BYTES
        )]
    );
    assert_eq!(delete_failures(&fx), 0);
    assert_eq!(lock(&zit.deadlines).clone(), [IDP_CHECK_LIMITS.deadline]);
    Ok(())
}


#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_logout_burst_holds_permits_for_no_longer_than_a_check_deadline() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    let fx = zitadel_fixture(&zit)?;
    let tokens = (0..usize::from(core_api::idp_check::MAX_IDP_CHECKS))
        .map(|_| mint(&fx, Some(binding(SESSION, DUE_SECONDS))))
        .collect::<Result<Vec<_>, _>>()?;
    for token in &tokens {
        assert_eq!(
            call(&fx.router, "POST", "/auth/logout", Some(token)).await?.status().as_u16(),
            STATUS_NO_CONTENT
        );
    }
    let other = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    assert_eq!(status_of(&fx.router, "/auth/me", &other).await?, STATUS_UNAVAILABLE);
    release(&zit);
    pool_free(&fx).await?;
    assert!(!lock(&zit.deadlines).is_empty());
    assert!(lock(&zit.deadlines).iter().all(|deadline| *deadline == IDP_CHECK_LIMITS.deadline));
    Ok(())
}


#[tokio::test]
async fn a_failed_delete_after_logout_is_counted_and_the_reply_is_unchanged() -> TestResult {
    for mode in [Mode::Down, Mode::NoToken] {
        let zit = new_zit();
        set_mode(&zit, mode);
        let fx = zitadel_fixture(&zit)?;
        let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
        assert_eq!(
            call(&fx.router, "POST", "/auth/logout", Some(&token)).await?.status().as_u16(),
            STATUS_NO_CONTENT
        );
        pool_free(&fx).await?;
        assert_eq!(delete_failures(&fx), 1, "{mode:?}");
        assert!(!session_exists(&fx, &token));
    }
    Ok(())
}


#[tokio::test]
async fn logout_at_the_pool_cap_still_ends_the_session_and_counts_the_skipped_delete() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture_sized(&zit, Some(0))?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    assert_eq!(status_of(&fx.router, "/auth/me", &token).await?, STATUS_UNAVAILABLE);
    assert_eq!(
        call(&fx.router, "POST", "/auth/logout", Some(&token)).await?.status().as_u16(),
        STATUS_NO_CONTENT
    );
    assert!(!session_exists(&fx, &token));
    assert_eq!(delete_failures(&fx), 1);
    assert_eq!(calls(&zit), 0);
    Ok(())
}


#[tokio::test]
async fn logout_makes_no_delete_for_an_unbound_session_or_a_runtime_that_is_gone() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let unbound = mint(&fx, None)?;
    assert_eq!(
        call(&fx.router, "POST", "/auth/logout", Some(&unbound)).await?.status().as_u16(),
        STATUS_NO_CONTENT
    );
    let replaced = mint(&fx, Some(binding(SESSION, 1)))?;
    fx.state.oidc.store(Some(Arc::new(runtime_with(Some(&zit), "another")?)));
    assert_eq!(
        call(&fx.router, "POST", "/auth/logout", Some(&replaced)).await?.status().as_u16(),
        STATUS_NO_CONTENT
    );
    let removed = mint(&fx, Some(binding(SESSION, 1)))?;
    fx.state.oidc.store(Some(Arc::new(runtime_with(None, FINGERPRINT)?)));
    assert_eq!(
        call(&fx.router, "POST", "/auth/logout", Some(&removed)).await?.status().as_u16(),
        STATUS_NO_CONTENT
    );
    assert_eq!(calls(&zit), 0);
    assert!(![&unbound, &replaced, &removed].iter().any(|token| session_exists(&fx, token)));
    Ok(())
}


#[tokio::test]
async fn a_check_whose_requester_left_still_audits_the_end_it_caused() -> TestResult {
    let zit = new_zit();
    hold(&zit);
    set_mode(&zit, Mode::Gone);
    let fx = zitadel_fixture(&zit)?;
    let token = mint(&fx, Some(binding(SESSION, DUE_SECONDS)))?;
    let mut set = JoinSet::new();
    spawn_get(&mut set, &fx.router, "/auth/me", token.clone());
    timeout(HANG_GUARD, zit.arrived.notified()).await?;
    set.abort_all();
    assert!(set.join_next().await.is_some_and(|joined| joined.is_err()));
    release(&zit);
    pool_free(&fx).await?;
    flights_done(&fx).await?;
    assert!(!session_exists(&fx, &token));
    assert_eq!(reasons(&fx)?, [REASON_IDP_ENDED]);
    Ok(())
}


#[tokio::test]
async fn a_logout_whose_revoke_failed_makes_no_delete() -> TestResult {
    let zit = new_zit();
    let runtime = runtime_with(Some(&zit), FINGERPRINT)?;
    let fx = fixture_with(move |state| {
        Ok(ApiState {
            oidc: ArcSwapOption::from_pointee(runtime),
            audit: core_audit::log::new_log(
                std::fs::File::open("/dev/null")?,
                core_audit::model::GENESIS_HASH,
                core_audit::log::sync_file,
            ),
            ..state
        })
    })?;
    let token = mint(&fx, Some(binding(SESSION, 1)))?;
    let reply = call(&fx.router, "POST", "/auth/logout", Some(&token)).await?;
    assert_ne!(reply.status().as_u16(), STATUS_NO_CONTENT);
    pool_free(&fx).await?;
    assert_eq!(calls(&zit), 0);
    Ok(())
}


#[tokio::test]
async fn an_unseen_end_whose_audit_fails_is_logged_and_never_panics() -> TestResult {
    LazyLock::force(&LOGGING);
    let fx = fixture_with(|state| {
        Ok(ApiState {
            audit: core_audit::log::new_log(
                std::fs::File::open("/dev/null")?,
                core_audit::model::GENESIS_HASH,
                core_audit::log::sync_file,
            ),
            ..state
        })
    })?;
    let origin = core_api::idp_check::Origin {
        request_id: "req".to_owned(),
        actor: "oidc:user".to_owned(),
        route: "GET /auth/me".to_owned(),
        source: "10.0.0.1".to_owned(),
        forwarded_by: Some("10.0.0.2".to_owned()),
    };
    core_api::idp_check::note_unseen_end(&fx.state, &origin, IdpVerdict::Ended(REASON_IDP_ENDED), 1);
    core_api::idp_check::note_unseen_end(&fx.state, &origin, IdpVerdict::Fresh, 1);
    core_api::idp_check::note_unseen_end(&fx.state, &origin, IdpVerdict::Ended(REASON_IDP_ENDED), TWO_CALLS);
    assert!(audit_lines(&fx)?.is_empty());
    Ok(())
}
