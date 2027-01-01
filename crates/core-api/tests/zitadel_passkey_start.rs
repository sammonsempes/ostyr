#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/http.rs"]
mod http;
#[path = "support/oidc_provider.rs"]
mod oidc_provider;
#[path = "support/oidc/types.rs"]
mod oidc_types;
#[path = "support/types.rs"]
mod types;


use arc_swap::ArcSwapOption;
use axum::body::Body;
use axum::http::{Response as AxumResponse, StatusCode};
use axum::Router;
use core_api::model::{ApiIdentity, ApiState, Ceremony, OidcRuntime, Opened, Stage};
use core_api::oidc::{count_callback_failure, PENDING_PER_SOURCE_MAX};
use core_api::zitadel_flow::admit_zitadel;
use core_api::zitadel_login::{AuthRequest, CallLimits, LoginMode, OpenSession, ZitadelConfig, ZitadelError, ZitadelRuntime};
use core_api::zitadel_passkey::PasskeyChallenge;
use core_api::zitadel_passkey_flow::{
    end_all, end_in_background, hold_to_floor, take_stale, CHALLENGE_ENCODED_LEN, PAIR_BYTES, PASSKEY_PENDING_MAX, PASSKEY_PENDING_PER_SOURCE,
    PASSKEY_START_FLOOR_MILLIS,
};
use core_auth::limiter::SOURCE_MAX_FAILURES;
use core_auth::model::PendingLogin;
use core_auth::rbac::builtin_catalog;
use core_auth::types::PendingMap;
use fixture::{fixture, fixture_with, Fixture};
use http::{audit_lines, body_json, call, client, login_token, request, send_from};
use oidc_provider::{make_jwt, respond, CLIENT_SECRET, ISSUER};
use oidc_types::TokenCell;
use openidconnect::http::Response;
use openidconnect::{HttpRequest, HttpResponse};
use secrecy::SecretString;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::time::timeout;
use types::{TestError, TestResult};


const CONFIG_TEXT: &str =
    "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\n\
    groups_claim: urn:zitadel:iam:org:project:roles\norganisation_id: \"123\"\nmfa_amr: [mfa]\nrole_map:\n  soc-analysts: [analyst]\n";


const LOGIN_PREFIX: &str = "https://login.example/login/login?authRequest=";


const CHALLENGE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";


const SHORT_CHALLENGE: &str = "abcdefghijklmnopqrstuvwxyz";


const CREDENTIAL_ID: &str = "CREDENTIALIDOFTHEUSER";


const RP_ID: &str = "ostyr.example";


const RP_ORIGIN: &str = "https://ostyr.example";


const HANG_GUARD: Duration = Duration::from_secs(60);


const FIRST_SESSION: u64 = 1_000;


const TIMEOUT_MILLIS: u64 = 120_000;


const HOUR_SECONDS: u64 = 3_600;


const SOURCE_ONE: &str = "127.0.0.2";


const ENDPOINT: &str = "/auth/passkey/start";


const INVALID_ARGUMENT: u8 = 3;


const STATUS_OK: u16 = 200;


const STATUS_CREATED: u16 = 201;


const STATUS_FOUND: u16 = 302;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_ERROR: u16 = 500;


const PROVIDER_TIMEOUT_MILLIS: u64 = 300_000;


const SECOND_SOURCE: u8 = 2;


const THIRD_SOURCE: u8 = 3;


const FOURTH_SOURCE: u8 = 4;


const FIFTH_SOURCE: u8 = 5;


const SIXTH_SOURCE: u8 = 6;


const NOT_TEXT: u8 = 5;


const JWT_PARTS: usize = 3;


const SESSION_CALLS: usize = 2;


const START_CALLS: usize = 3;


const MISSES: u64 = 3;


const SWEPT_ENTRIES: usize = 2;


const FILLED_SOURCES: usize = 255;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Party {
    Full,
    IdOnly,
    Absent,
}


struct Flags {
    decoy_missing: bool,
    decoy_down: bool,
    none_exists: bool,
    authorize_fails: bool,
    token_fails: bool,
    panic_on_authorize: bool,
}


struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}


struct Zit {
    calls: Mutex<Vec<String>>,
    flags: Mutex<Flags>,
    sessions: AtomicU64,
    authorizes: AtomicU64,
    deletes: Mutex<Vec<String>>,
    deleted: Condvar,
    gate: Gate,
    gated: AtomicBool,
    hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    floors: Mutex<Vec<usize>>,
}


fn lock<Value>(mutex: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn answer(status: u16, body: &Value, location: Option<&str>) -> Result<HttpResponse, io::Error> {
    let builder = Response::builder().status(status);
    let located = location.iter().fold(builder, |built, value| built.header("location", *value));
    located.body(body.to_string().into_bytes()).map_err(io::Error::other)
}


fn refusal(status: u16, id: &str) -> Result<HttpResponse, io::Error> {
    answer(
        status,
        &json!({"code": INVALID_ARGUMENT, "message": "text", "details": [{"id": id, "message": "text"}]}),
        None,
    )
}


fn session_reply(zit: &Zit, challenge: &str) -> Result<HttpResponse, io::Error> {
    let id = zit.sessions.fetch_add(1, Ordering::SeqCst);
    answer(
        STATUS_CREATED,
        &json!({"sessionId": id.to_string(), "sessionToken": "SESSIONTOKEN", "challenges": {"webAuthN": {
            "publicKeyCredentialRequestOptions": {"publicKey": {
                "challenge": challenge,
                "rpId": RP_ID,
                "timeout": PROVIDER_TIMEOUT_MILLIS,
                "userVerification": "required",
                "allowCredentials": [{"type": "public-key", "id": CREDENTIAL_ID}],
            }}
        }}}),
        None,
    )
}


fn user_of(request: &HttpRequest) -> String {
    let body: Value = serde_json::from_slice(request.body()).unwrap_or(Value::Null);
    body.pointer("/checks/user/loginName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_end_matches("@acme.example")
        .to_owned()
}


fn wait_open(gate: &Gate) {
    let guard = lock(&gate.open);
    drop(
        gate.changed
            .wait_timeout_while(guard, HANG_GUARD, |open| !*open)
            .unwrap_or_else(PoisonError::into_inner),
    );
}


fn create_session(zit: &Zit, request: &HttpRequest) -> Result<HttpResponse, io::Error> {
    let name = user_of(request);
    lock(&zit.calls).push(format!("POST /v2/sessions {name}"));
    let (missing, down, exists) = {
        let flags = lock(&zit.flags);
        (flags.decoy_missing, flags.decoy_down, flags.none_exists)
    };
    match name.as_str() {
        "decoy-none" if exists => session_reply(zit, CHALLENGE),
        "decoy" if down => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        "decoy" if missing => refusal(STATUS_ERROR, "WEBAU-4G8sw"),
        "alice" | "decoy" => session_reply(zit, CHALLENGE),
        "short" => session_reply(zit, SHORT_CHALLENGE),
        "inactive" => refusal(STATUS_BAD_REQUEST, "SESSION-Gj4ko"),
        "nopass" => refusal(STATUS_ERROR, "WEBAU-4G8sw"),
        "down" => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        _ => refusal(STATUS_NOT_FOUND, "QUERY-Dfbg2"),
    }
}


fn stand_in(zit: &Zit, request: HttpRequest) -> Result<HttpResponse, io::Error> {
    let path = request.uri().path().to_owned();
    match (request.method().as_str(), path.as_str()) {
        ("GET", "/authorize") => {
            lock(&zit.calls).push("GET /authorize".to_owned());
            let (fails, panics) = {
                let flags = lock(&zit.flags);
                (flags.authorize_fails, flags.panic_on_authorize)
            };
            let hook = lock(&zit.hook).clone();
            hook.iter().for_each(|run| run());
            if panics {
                let zero = std::hint::black_box(u16::MIN);
                answer(STATUS_OK / zero, &json!({}), None)
            } else if fails {
                answer(STATUS_ERROR, &json!({}), None)
            } else {
                let id = format!("V2_{}", zit.authorizes.fetch_add(1, Ordering::SeqCst) + 1);
                answer(STATUS_FOUND, &json!({}), Some(&format!("{LOGIN_PREFIX}{id}")))
            }
        }
        ("GET", "/floor") => {
            let reached = lock(&zit.calls).len();
            lock(&zit.floors).push(reached);
            answer(STATUS_OK, &json!({}), None)
        }
        ("POST", "/v2/sessions") => create_session(zit, &request),
        ("DELETE", session) => {
            lock(&zit.calls).push(format!("DELETE {session}"));
            if zit.gated.load(Ordering::SeqCst) {
                wait_open(&zit.gate);
            }
            lock(&zit.deletes).push(session.trim_start_matches("/v2/sessions/").to_owned());
            zit.deleted.notify_all();
            answer(STATUS_OK, &json!({}), None)
        }
        _ => answer(STATUS_NOT_FOUND, &json!({}), None),
    }
}


fn new_zit() -> Arc<Zit> {
    LazyLock::force(&LOGGING);
    Arc::new(Zit {
        calls: Mutex::new(Vec::new()),
        flags: Mutex::new(Flags {
            decoy_missing: false,
            decoy_down: false,
            none_exists: false,
            authorize_fails: false,
            token_fails: false,
            panic_on_authorize: false,
        }),
        sessions: AtomicU64::new(FIRST_SESSION),
        authorizes: AtomicU64::new(0),
        deletes: Mutex::new(Vec::new()),
        deleted: Condvar::new(),
        gate: Gate {
            open: Mutex::new(false),
            changed: Condvar::new(),
        },
        gated: AtomicBool::new(false),
        hook: Mutex::new(None),
        floors: Mutex::new(Vec::new()),
    })
}


fn zitadel_config(party: Party) -> ZitadelConfig {
    ZitadelConfig {
        base_url: ISSUER.to_owned(),
        login_base_uri: "https://login.example/login".to_owned(),
        organisation_id: "123".to_owned(),
        tenant: "acme".to_owned(),
        login_domain: Some("acme.example".to_owned()),
        login_client_token_file: "/nonexistent".into(),
        decoy_user: "decoy".to_owned(),
        ca_file: None,
        rp_id: (party != Party::Absent).then(|| RP_ID.to_owned()),
        rp_origin: (party == Party::Full).then(|| RP_ORIGIN.to_owned()),
        roles_project: None,
    }
}


fn runtime_for(zit: &Arc<Zit>, mode: LoginMode, party: Party) -> Result<OidcRuntime, TestError> {
    let (calls, tokens) = (zit.clone(), zit.clone());
    let cell = TokenCell::default();
    Ok(OidcRuntime {
        zitadel: Some(ZitadelRuntime {
            config: zitadel_config(party),
            origin: ISSUER.to_owned(),
            login_prefix: LOGIN_PREFIX.to_owned(),
            http: Box::new(move |request, _limits: CallLimits| stand_in(&calls, request)),
            token: Box::new(move || {
                if lock(&tokens.flags).token_fails {
                    Err(ZitadelError::TokenFile)
                } else {
                    Ok(SecretString::from("LOGINCLIENTTOKEN"))
                }
            }),
            delete_failures: AtomicU64::new(0),
            unknown_refusals: AtomicU64::new(0),
            fingerprint: "zitadel".to_owned(),
            rp_origin: (party == Party::Full).then(|| RP_ORIGIN.to_owned()),
            mode,
        }),
        fingerprint: "test".to_owned(),
        config: core_auth::oidc::parse_oidc_config(CONFIG_TEXT, "oidc.yaml", &builtin_catalog())?,
        http: Box::new(move |request| respond(&cell, request)),
        resolve: Box::new(|_| Ok(SecretString::from(CLIENT_SECRET))),
        pending: Mutex::new(PendingMap::default()),
        generations: Default::default(),
        refresh: Default::default(),
    })
}


static LOGGING: LazyLock<()> = LazyLock::new(|| {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(std::io::sink)
        .try_init()
        .inspect_err(|error| tracing::warn!(%error, "a subscriber was already set"))
        .ok();
});


fn recording_floor(runtime: &OidcRuntime, _started: Instant) {
    let marker = openidconnect::http::Request::builder()
        .method("GET")
        .uri("https://idp.example/floor")
        .body(Vec::new());
    let limits = CallLimits {
        max_bytes: 1,
        deadline: HANG_GUARD,
    };
    runtime
        .zitadel
        .iter()
        .zip(marker)
        .for_each(|(zitadel, request)| drop((zitadel.http)(request, limits)));
}


fn floors_of(zit: &Zit) -> Vec<usize> {
    lock(&zit.floors).clone()
}


fn passkey_fixture(zit: &Arc<Zit>) -> Result<Fixture, TestError> {
    fixture_over(runtime_for(zit, LoginMode::Passkey, Party::Full)?)
}


fn fixture_over(runtime: OidcRuntime) -> Result<Fixture, TestError> {
    LazyLock::force(&LOGGING);
    fixture_with(move |state| {
        Ok(ApiState {
            oidc: ArcSwapOption::from_pointee(runtime),
            passkey_floor: recording_floor,
            ..state
        })
    })
}


const ANONYMOUS_LIMIT: usize = 30;


const GENERAL_LIMIT: u32 = 600;


#[tokio::test]
async fn a_start_past_the_anonymous_limit_never_reaches_the_provider_or_the_audit() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let mut limits = *fx.state.limits.load_full();
    limits.rate_max_requests = GENERAL_LIMIT;
    limits.rate_window_seconds = core_api::config::MAX_WINDOW_SECONDS;
    fx.state.limits.store(Arc::new(limits));
    fx.state.anonymous_limit.store(Some(Arc::new(u32::try_from(ANONYMOUS_LIMIT)?)));
    for _ in 0..ANONYMOUS_LIMIT {
        start_user(&fx.router, 1, "alice").await?;
    }
    let (calls, records) = (calls_of(&zit).len(), audit_lines(&fx)?.len());
    let handled = fx.state.ceremony_source_refused.load(Ordering::SeqCst);
    assert!(handled > 0);
    assert!(zit.authorizes.load(Ordering::SeqCst) <= u64::try_from(ANONYMOUS_LIMIT)?);
    let refused = start_user(&fx.router, 1, "alice").await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!((calls_of(&zit).len(), audit_lines(&fx)?.len()), (calls, records));
    assert_eq!(fx.state.ceremony_source_refused.load(Ordering::SeqCst), handled);
    let started = start_user(&fx.router, SECOND_SOURCE, "alice").await?;
    assert_eq!(started.status(), StatusCode::OK);
    Ok(())
}


fn calls_of(zit: &Zit) -> Vec<String> {
    lock(&zit.calls).clone()
}


fn clear_calls(zit: &Zit) {
    lock(&zit.calls).clear();
}


async fn start_as(router: &Router, offset: u8, body: &Value) -> Result<AxumResponse<Body>, TestError> {
    send_from(router, client(offset), request("POST", ENDPOINT, None, Body::from(body.to_string()))?).await
}


async fn start_user(router: &Router, offset: u8, name: &str) -> Result<AxumResponse<Body>, TestError> {
    start_as(router, offset, &json!({"username": name})).await
}


#[derive(Debug, PartialEq)]
struct Shape {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Value,
}


async fn shape(response: AxumResponse<Body>) -> Result<Shape, TestError> {
    let status = response.status();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .filter(|(name, _)| name.as_str() != "x-request-id")
        .map(|(name, value)| (name.to_string(), format!("{value:?}")))
        .collect();
    let mut body = body_json(response).await?;
    if let Some(id) = body.get_mut("challenge_id") {
        *id = json!("ID");
    }
    Ok(Shape { status, headers, body })
}


fn reasons(fx: &Fixture) -> Result<Vec<String>, TestError> {
    Ok(audit_lines(fx)?
        .iter()
        .filter(|line| line.get("action") == Some(&json!("auth.login")))
        .filter_map(|line| line.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn summary(fx: &Fixture) -> Vec<String> {
    core_api::zitadel_passkey_flow::lock_ceremonies(&fx.state)
        .values()
        .map(|entry| match &entry.stage {
            Stage::Reserved => "reserved".to_owned(),
            Stage::Open(opened) => format!("open decoy={} session={}", opened.decoy, opened.challenge.is_some()),
        })
        .collect()
}


fn pending_len(fx: &Fixture) -> Result<usize, TestError> {
    let runtime = fx.state.oidc.load_full().ok_or("no runtime")?;
    let held = lock(&runtime.pending).len();
    Ok(held)
}


fn live_runtime(fx: &Fixture) -> Result<Arc<OidcRuntime>, TestError> {
    fx.state.oidc.load_full().ok_or_else(|| TestError::from("no runtime"))
}


fn entry(runtime: &Arc<OidcRuntime>, source: &str, session: Option<&str>, expires: OffsetDateTime) -> Ceremony {
    Ceremony {
        runtime: runtime.clone(),
        source: source.to_owned(),
        expires,
        stage: Stage::Open(Box::new(Opened {
            challenge: session.map(|id| PasskeyChallenge {
                session: OpenSession {
                    id: id.to_owned(),
                    token: SecretString::from("T"),
                },
                challenge: CHALLENGE.to_owned(),
            }),
            request: AuthRequest {
                id: "V2_9".to_owned(),
                state: format!("state-{source}"),
            },
            username: None,
            decoy: false,
        })),
    }
}


fn wait_deletes(zit: &Zit, count: usize) -> Result<Vec<String>, TestError> {
    let guard = lock(&zit.deletes);
    let (done, _) = zit
        .deleted
        .wait_timeout_while(guard, HANG_GUARD, |found| found.len() < count)
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut found = done.clone();
    found.sort();
    Ok(found)
}


fn release_deletes(zit: &Zit) {
    *lock(&zit.gate.open) = true;
    zit.gate.changed.notify_all();
}


fn in_an_hour() -> OffsetDateTime {
    OffsetDateTime::now_utc() + Duration::from_secs(HOUR_SECONDS)
}


fn long_ago() -> OffsetDateTime {
    OffsetDateTime::now_utc() - Duration::from_secs(HOUR_SECONDS)
}


#[tokio::test]
async fn a_real_user_gets_rebuilt_options_and_one_ceremony() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let response = start_user(&fx.router, 1, "Alice").await?;
    assert_eq!(response.status(), StatusCode::OK);
    let text = body_json(response).await?;
    let id = text.get("challenge_id").and_then(Value::as_str).ok_or("no id")?;
    assert_eq!(id.len(), CHALLENGE_ENCODED_LEN);
    assert_eq!(
        text.get("options"),
        Some(&json!({"publicKey": {"challenge": CHALLENGE, "rpId": RP_ID, "timeout": TIMEOUT_MILLIS, "userVerification": "required"}}))
    );
    assert!(!text.to_string().contains(CREDENTIAL_ID) && !text.to_string().contains("allowCredentials"));
    assert_eq!(
        calls_of(&zit),
        ["GET /authorize", "POST /v2/sessions alice", "POST /v2/sessions decoy-none"]
    );
    assert_eq!(summary(&fx), ["open decoy=false session=true"]);
    assert_eq!(pending_len(&fx)?, 1);
    assert!(lock(&zit.deletes).is_empty());
    Ok(())
}


#[tokio::test]
async fn every_kind_of_start_costs_the_same_calls_and_replies_the_same_bytes() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let mut shapes = Vec::new();
    let mut costs = Vec::new();
    for (offset, name) in [
        (1, "alice"),
        (SECOND_SOURCE, "ghost"),
        (THIRD_SOURCE, "inactive"),
        (FOURTH_SOURCE, "nopass"),
        (FIFTH_SOURCE, "Bad Name!"),
        (SIXTH_SOURCE, "-x"),
    ] {
        clear_calls(&zit);
        shapes.push(shape(start_user(&fx.router, offset, name).await?).await?);
        let calls = calls_of(&zit);
        costs.push((
            calls.iter().filter(|call| call.starts_with("GET /authorize")).count(),
            calls.iter().filter(|call| call.starts_with("POST /v2/sessions")).count(),
        ));
    }
    let first = shapes.first().ok_or("no shape")?;
    assert_eq!(first.status, StatusCode::OK);
    shapes.iter().for_each(|other| assert_eq!(other, first));
    costs.iter().for_each(|cost| assert_eq!(*cost, (1, SESSION_CALLS)));
    assert_eq!(
        summary(&fx).iter().filter(|line| line.as_str() == "open decoy=true session=true").count(),
        shapes.len() - 1
    );
    assert!(lock(&zit.deletes).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_bad_name_makes_a_failing_lookup_and_stores_no_name() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    assert_eq!(start_user(&fx.router, 1, "Bad Name!").await?.status(), StatusCode::OK);
    assert_eq!(
        calls_of(&zit),
        ["GET /authorize", "POST /v2/sessions decoy-none", "POST /v2/sessions decoy"]
    );
    let held = core_api::zitadel_passkey_flow::lock_ceremonies(&fx.state)
        .values()
        .map(|found| matches!(&found.stage, Stage::Open(opened) if opened.username.is_none() && opened.decoy))
        .collect::<Vec<_>>();
    assert_eq!(held, [true]);
    assert!(reasons(&fx)?.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_missing_decoy_gets_a_random_challenge_counted_and_a_session_less_entry() -> TestResult {
    let zit = new_zit();
    lock(&zit.flags).decoy_missing = true;
    let fx = passkey_fixture(&zit)?;
    let real = shape(start_user(&fx.router, 1, "alice").await?).await?;
    let ghost = shape(start_user(&fx.router, SECOND_SOURCE, "ghost").await?).await?;
    start_user(&fx.router, THIRD_SOURCE, "ghost").await?;
    start_user(&fx.router, FOURTH_SOURCE, "ghost").await?;
    assert_eq!(real.status, ghost.status);
    assert_eq!(real.headers, ghost.headers);
    let shown = ghost
        .body
        .pointer("/options/publicKey/challenge")
        .and_then(Value::as_str)
        .ok_or("no challenge")?;
    assert_ne!(shown, CHALLENGE);
    assert_eq!(shown.len(), CHALLENGE_ENCODED_LEN);
    assert_eq!(fx.state.zitadel_decoy_misses.load(Ordering::SeqCst), MISSES);
    let mut kinds = summary(&fx);
    kinds.sort();
    assert_eq!(kinds.len(), MISSES as usize + 1);
    assert_eq!(kinds.first().map(String::as_str), Some("open decoy=false session=true"));
    assert_eq!(kinds.last().map(String::as_str), Some("open decoy=true session=false"));
    Ok(())
}


#[tokio::test]
async fn provider_failures_are_the_503_and_leave_nothing_behind() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    assert_eq!(start_user(&fx.router, 1, "down").await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    lock(&zit.flags).decoy_down = true;
    assert_eq!(
        start_user(&fx.router, SECOND_SOURCE, "ghost").await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    lock(&zit.flags).decoy_down = false;
    lock(&zit.flags).token_fails = true;
    assert_eq!(
        start_user(&fx.router, THIRD_SOURCE, "alice").await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    lock(&zit.flags).token_fails = false;
    lock(&zit.flags).authorize_fails = true;
    let refused = start_user(&fx.router, FOURTH_SOURCE, "alice").await?;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        body_json(refused).await?.pointer("/error/code"),
        Some(&json!("identity_provider_unavailable"))
    );
    assert!(summary(&fx).is_empty());
    assert_eq!(pending_len(&fx)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_challenge_of_another_length_is_refused_and_its_session_deleted() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    assert_eq!(start_user(&fx.router, 1, "short").await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(lock(&zit.deletes).len(), 1);
    assert!(summary(&fx).is_empty());
    assert_eq!(pending_len(&fx)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_stray_balance_session_is_deleted() -> TestResult {
    let zit = new_zit();
    lock(&zit.flags).none_exists = true;
    let fx = passkey_fixture(&zit)?;
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::OK);
    assert_eq!(lock(&zit.deletes).len(), 1);
    Ok(())
}


#[tokio::test]
async fn the_reservation_is_taken_before_the_first_zitadel_call() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (state, record) = (fx.state.clone(), seen.clone());
    *lock(&zit.hook) = Some(Arc::new(move || {
        let held = core_api::zitadel_passkey_flow::lock_ceremonies(&state)
            .values()
            .map(|found| matches!(found.stage, Stage::Reserved))
            .collect::<Vec<_>>();
        lock(&record).push(held);
    }));
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::OK);
    assert_eq!(*lock(&seen), [vec![true]]);
    Ok(())
}


#[tokio::test]
async fn a_source_holds_four_ceremonies_and_the_fifth_is_refused_before_any_call() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    for _ in 0..PASSKEY_PENDING_PER_SOURCE {
        assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::OK);
    }
    clear_calls(&zit);
    let refused = start_user(&fx.router, 1, "alice").await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body_json(refused).await?.pointer("/error/code"), Some(&json!("too_many_requests")));
    for _ in 1..MISSES {
        assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    assert!(calls_of(&zit).is_empty());
    assert_eq!(fx.state.ceremony_source_refused.load(Ordering::SeqCst), MISSES);
    assert_eq!(reasons(&fx)?, ["pending_source_full"; MISSES as usize]);
    assert_eq!(start_user(&fx.router, SECOND_SOURCE, "alice").await?.status(), StatusCode::OK);
    assert_eq!(summary(&fx).len(), PASSKEY_PENDING_PER_SOURCE + 1);
    Ok(())
}


#[tokio::test]
async fn the_global_cap_refuses_with_busy_before_any_call_and_never_evicts() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let runtime = live_runtime(&fx)?;
    {
        let mut map = core_api::zitadel_passkey_flow::lock_ceremonies(&fx.state);
        (0..FILLED_SOURCES).for_each(|index| {
            map.insert(format!("held-{index}"), entry(&runtime, &format!("s{index}"), Some("5"), in_an_hour()));
        });
    }
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::OK);
    clear_calls(&zit);
    let refused = start_user(&fx.router, SECOND_SOURCE, "alice").await?;
    assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(refused).await?.pointer("/error/code"), Some(&json!("busy")));
    assert!(calls_of(&zit).is_empty());
    assert_eq!(summary(&fx).len(), PASSKEY_PENDING_MAX);
    assert_eq!(fx.state.ceremony_refused.load(Ordering::SeqCst), 1);
    assert_eq!(reasons(&fx)?, ["busy"]);
    Ok(())
}


#[tokio::test]
async fn expired_and_swapped_runtime_entries_are_deleted_off_the_request() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let runtime = live_runtime(&fx)?;
    let other = Arc::new(runtime_for(&zit, LoginMode::Passkey, Party::Full)?);
    {
        let mut map = core_api::zitadel_passkey_flow::lock_ceremonies(&fx.state);
        map.insert("old".to_owned(), entry(&runtime, "a", Some("777"), long_ago()));
        map.insert("swapped".to_owned(), entry(&other, "b", Some("888"), in_an_hour()));
        map.insert(
            "reserved".to_owned(),
            Ceremony {
                runtime: runtime.clone(),
                source: "c".to_owned(),
                expires: long_ago(),
                stage: Stage::Reserved,
            },
        );
        map.insert("kept".to_owned(), entry(&runtime, "d", Some("999"), in_an_hour()));
    }
    zit.gated.store(true, Ordering::SeqCst);
    let started = timeout(HANG_GUARD, start_user(&fx.router, 1, "alice")).await??;
    assert_eq!(started.status(), StatusCode::OK);
    assert!(lock(&zit.deletes).is_empty());
    release_deletes(&zit);
    assert_eq!(wait_deletes(&zit, SWEPT_ENTRIES)?, ["777", "888"]);
    let mut kinds = summary(&fx);
    kinds.sort();
    assert_eq!(kinds, ["open decoy=false session=true", "open decoy=false session=true"]);
    Ok(())
}


#[test]
fn without_a_runtime_the_deletes_run_inline_and_a_missing_token_is_counted() -> TestResult {
    let zit = new_zit();
    let runtime = Arc::new(runtime_for(&zit, LoginMode::Passkey, Party::Full)?);
    end_in_background(Vec::new());
    assert!(lock(&zit.deletes).is_empty());
    end_in_background(vec![entry(&runtime, "a", Some("555"), long_ago())]);
    assert_eq!(*lock(&zit.deletes), ["555"]);
    lock(&zit.flags).token_fails = true;
    end_all(vec![
        entry(&runtime, "a", Some("556"), long_ago()),
        entry(&runtime, "a", None, long_ago()),
    ]);
    assert_eq!(*lock(&zit.deletes), ["555"]);
    let failures = runtime.zitadel.as_ref().ok_or("no zitadel")?.delete_failures.load(Ordering::SeqCst);
    assert_eq!(failures, 1);
    let mut map = BTreeMap::new();
    map.insert("x".to_owned(), entry(&runtime, "a", None, in_an_hour()));
    assert_eq!(take_stale(&mut map, Some(&runtime), OffsetDateTime::now_utc()).len(), 0);
    assert_eq!(take_stale(&mut map, None, OffsetDateTime::now_utc()).len(), 1);
    assert!(map.is_empty());
    Ok(())
}


#[tokio::test]
async fn the_routes_are_unavailable_unless_passkey_mode_with_a_relying_party() -> TestResult {
    for (mode, party) in [
        (LoginMode::Password, Party::Full),
        (LoginMode::Passkey, Party::Absent),
        (LoginMode::Passkey, Party::IdOnly),
    ] {
        let zit = new_zit();
        let fx = fixture_over(runtime_for(&zit, mode, party)?)?;
        let response = start_user(&fx.router, 1, "alice").await?;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE, "{mode:?} {party:?}");
        assert_eq!(body_json(response).await?.pointer("/error/code"), Some(&json!("passkeys_unavailable")));
        assert!(calls_of(&zit).is_empty());
    }
    Ok(())
}


#[tokio::test]
async fn the_password_route_is_closed_in_passkey_mode_and_open_in_password_mode() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let body = json!({"username": "alice", "password": "a password", "totp_code": "123456"});
    let closed = send_from(&fx.router, client(1), request("POST", "/auth/login", None, Body::from(body.to_string()))?).await?;
    assert_eq!(closed.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(closed).await?.pointer("/error/code"), Some(&json!("invalid_credentials")));
    assert!(calls_of(&zit).is_empty());
    assert_eq!(reasons(&fx)?, ["password_disabled"]);
    let password_zit = new_zit();
    let password = fixture_over(runtime_for(&password_zit, LoginMode::Password, Party::Full)?)?;
    send_from(
        &password.router,
        client(1),
        request("POST", "/auth/login", None, Body::from(body.to_string()))?,
    )
    .await?;
    assert_eq!(calls_of(&password_zit).first().map(String::as_str), Some("GET /authorize"));
    Ok(())
}


#[tokio::test]
async fn a_bad_body_is_a_400_before_any_call() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    for body in [
        json!({}),
        json!({"username": "a", "extra": 1}),
        json!({"username": NOT_TEXT}),
        json!("text"),
    ] {
        assert_eq!(start_as(&fx.router, 1, &body).await?.status(), StatusCode::BAD_REQUEST, "{body}");
    }
    assert!(calls_of(&zit).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_locked_source_a_held_slot_and_a_full_pending_table_refuse_before_any_call() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let held = admit_zitadel(&fx.state, "held", "127.0.0.3".parse::<IpAddr>()?, "127.0.0.3");
    assert!(held.is_ok());
    assert_eq!(
        start_user(&fx.router, SECOND_SOURCE, "alice").await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    drop(held);
    (0..SOURCE_MAX_FAILURES).for_each(|_| count_callback_failure(&fx.state, "locking", SOURCE_ONE));
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::TOO_MANY_REQUESTS);
    let runtime = live_runtime(&fx)?;
    (0..PENDING_PER_SOURCE_MAX).for_each(|index| {
        lock(&runtime.pending).insert(
            format!("held-{index}"),
            PendingLogin {
                nonce: "n".to_owned(),
                verifier: SecretString::from("v"),
                created_at: OffsetDateTime::now_utc(),
                source: "127.0.0.5".to_owned(),
            },
        );
    });
    assert_eq!(
        start_user(&fx.router, FOURTH_SOURCE, "alice").await?.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(calls_of(&zit).is_empty());
    assert!(summary(&fx).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_login_is_served_while_the_step_up_pool_is_empty() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let pool = &fx.state.step_up_pool;
    let _held = pool.permits.clone().try_acquire_many_owned(pool.size)?;
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_changed_identity_during_the_authorize_call_refuses_and_leaves_nothing() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let state = fx.state.clone();
    *lock(&zit.hook) = Some(Arc::new(move || {
        let current = state.identity.load_full();
        state.identity.store(Arc::new(ApiIdentity {
            generation: current.generation + 1,
            ..(*current).clone()
        }));
    }));
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::UNAUTHORIZED);
    assert!(summary(&fx).is_empty());
    assert_eq!(pending_len(&fx)?, 0);
    Ok(())
}


fn limited_random(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    if buffer.len() == PAIR_BYTES {
        Err(getrandom::Error::UNSUPPORTED)
    } else {
        core_auth::random::os_random(buffer)
    }
}


#[tokio::test]
async fn a_failing_random_source_is_a_500_before_any_call() -> TestResult {
    let zit = new_zit();
    let runtime = runtime_for(&zit, LoginMode::Passkey, Party::Full)?;
    let fx = fixture_with(move |state| {
        Ok(ApiState {
            oidc: ArcSwapOption::from_pointee(runtime),
            random: limited_random,
            ..state
        })
    })?;
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(calls_of(&zit).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_panicking_worker_is_a_500() -> TestResult {
    let zit = new_zit();
    lock(&zit.flags).panic_on_authorize = true;
    let fx = passkey_fixture(&zit)?;
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}


#[tokio::test]
async fn without_zitadel_the_start_is_the_local_flow() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    assert_eq!(call(&fx.router, "GET", "/auth/me", Some(&token)).await?.status(), StatusCode::OK);
    assert_eq!(call(&fx.router, "POST", ENDPOINT, None).await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(fx.dir.path().exists());
    assert_eq!(make_jwt(&json!({"sub": "user"}))?.split('.').count(), JWT_PARTS);
    Ok(())
}


#[tokio::test]
async fn every_start_waits_for_the_floor_after_its_zitadel_calls() -> TestResult {
    let zit = new_zit();
    lock(&zit.flags).none_exists = false;
    let fx = passkey_fixture(&zit)?;
    for (offset, name) in [(1, "alice"), (SECOND_SOURCE, "nobody"), (THIRD_SOURCE, "Bad Name")] {
        clear_calls(&zit);
        lock(&zit.floors).clear();
        assert_eq!(start_user(&fx.router, offset, name).await?.status(), StatusCode::OK);
        assert_eq!(floors_of(&zit), [calls_of(&zit).len()]);
        assert_eq!(calls_of(&zit).len(), START_CALLS);
    }
    Ok(())
}


#[tokio::test]
async fn a_refusal_after_a_zitadel_call_is_floored_and_a_cap_refusal_or_one_before_admission_is_not() -> TestResult {
    let zit = new_zit();
    lock(&zit.flags).authorize_fails = true;
    let fx = passkey_fixture(&zit)?;
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(floors_of(&zit), [1]);
    lock(&zit.flags).authorize_fails = false;
    lock(&zit.floors).clear();
    let runtime = live_runtime(&fx)?;
    core_api::zitadel_passkey_flow::lock_ceremonies(&fx.state)
        .extend((0..PASSKEY_PENDING_PER_SOURCE).map(|i| (format!("held-{i}"), entry(&runtime, SOURCE_ONE, None, in_an_hour()))));
    clear_calls(&zit);
    assert_eq!(start_user(&fx.router, 1, "alice").await?.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(floors_of(&zit).is_empty());
    assert!(calls_of(&zit).is_empty());
    let global = live_runtime(&fx)?;
    core_api::zitadel_passkey_flow::lock_ceremonies(&fx.state)
        .extend((0..FILLED_SOURCES).map(|i| (format!("full-{i}"), entry(&global, &format!("s{i}"), None, in_an_hour()))));
    assert_eq!(
        start_user(&fx.router, SECOND_SOURCE, "alice").await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(floors_of(&zit).is_empty());
    assert_eq!(start_as(&fx.router, 1, &json!({"extra": 1})).await?.status(), StatusCode::BAD_REQUEST);
    assert!(floors_of(&zit).is_empty());
    Ok(())
}


#[test]
fn the_real_floor_sleeps_out_the_rest_and_a_late_start_replies_at_once() -> TestResult {
    let zit = new_zit();
    let runtime = runtime_for(&zit, LoginMode::Passkey, Party::Full)?;
    let floor = Duration::from_millis(PASSKEY_START_FLOOR_MILLIS);
    let started = Instant::now();
    hold_to_floor(&runtime, started);
    assert!(started.elapsed() >= floor);
    let late = Instant::now().checked_sub(Duration::from_secs(HOUR_SECONDS)).ok_or("no instant")?;
    hold_to_floor(&runtime, late);
    Ok(())
}
