#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/http.rs"]
mod http;
#[path = "support/limits.rs"]
mod limits;
#[path = "support/logging.rs"]
mod logging;
#[path = "support/oidc_provider.rs"]
mod oidc_provider;
#[path = "support/oidc/types.rs"]
mod oidc_types;
#[path = "support/passkey.rs"]
mod passkey;
#[path = "support/sink.rs"]
mod sink;
#[path = "support/types.rs"]
mod types;


use arc_swap::ArcSwapOption;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Response as AxumResponse, StatusCode};
use axum::Router;
use core_api::middleware::rate_key;
use core_api::model::{ApiError, ApiIdentity, ApiState, OidcRuntime};
use core_api::oidc::PENDING_PER_SOURCE_MAX;
use core_api::reload::check_credential_free_store;
use core_api::state::lock_auth;
use core_api::zitadel_flow::{
    admit_zitadel, checked_credentials, classify_error, count_account_failure, login_name, needed_login_room, note_decoy, note_provider, pair_key,
    run_flow, uniform_denial, valid_domain, valid_username, FlowRequest, LOGIN_ENTRIES_NEEDED, ZITADEL_LOGINS_PER_SOURCE,
};
use core_api::zitadel_login::{
    CallLimits, LoginMode, ZitadelConfig, ZitadelError, ZitadelRuntime, MACHINE_USER_ID, NO_PASSWORD_ID, PASSWORD_WRONG_ID, REFUSED_CODE,
    SECOND_FACTOR_IDS, USER_INACTIVE_ID, USER_UNKNOWN_ID,
};
use core_audit::log::{new_log, sync_file};
use core_audit::model::GENESIS_HASH;
use core_auth::limiter::{account_key, ACCOUNT_MAX_FAILURES, SOURCE_MAX_FAILURES};
use core_auth::model::PendingLogin;
use core_auth::rbac::builtin_catalog;
use core_auth::types::PendingMap;
use fixture::{fixture, fixture_with, private_file, Fixture, PASSWORD, READER};
use http::{audit_lines, body_json, call, client, login_token, request, send_from};
use limits::with_limits;
use oidc_provider::{make_jwt, respond, CLIENT_ID, ISSUER};
use oidc_types::TokenCell;
use openidconnect::http::Response;
use openidconnect::{HttpRequest, HttpResponse};
use secrecy::SecretString;
use serde_json::{json, Value};
use sink::{captured, locked_lines, warned};
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use tempfile::tempdir;
use time::OffsetDateTime;
use tokio::sync::Notify;
use tokio::time::timeout;
use tower::ServiceExt;
use types::{TestError, TestResult};


const CONFIG_TEXT: &str =
    "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\n\
    groups_claim: urn:zitadel:iam:org:project:roles\norganisation_id: \"123\"\nmfa_amr: [pwd, otp]\nrole_map:\n  soc-analysts: [analyst]\n";


const ORGANISATION: &str = "123";


const TIGHT_TABLE: usize = 2;


const LOGIN_PREFIX: &str = "https://login.example/login/login?authRequest=";


const FUTURE: &str = "2999-01-01T00:00:00Z";


const PAST: &str = "1970-01-01T00:00:01Z";


const HANG_GUARD: Duration = Duration::from_secs(60);


const TOKEN_TTL: i64 = 3600;


const FLOOD: usize = 22;


const GLOBAL_POOL: u8 = 4;


const OTHER_SOURCE: u8 = 9;


const STATUS_OK: u16 = 200;


const STATUS_CREATED: u16 = 201;


const STATUS_FOUND: u16 = 302;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_ERROR: u16 = 500;


const STATUS_UNAUTHORISED: u16 = 401;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_THROTTLED: u16 = 429;


const REFUSED_IN_A_ROW: u64 = 3;


const OFFSET_SECOND: u8 = 2;


const OFFSET_THIRD: u8 = 3;


const OFFSET_FOURTH: u8 = 4;


const OFFSET_FIFTH: u8 = 5;


const FRESH_SOURCE: u8 = 100;


const LOCKED_SOURCE: u8 = 50;


const OTHER_ACCOUNT_SOURCE: u8 = 51;


const LATER_SOURCE: u8 = 52;


const INVALID_ARGUMENT: u8 = 3;


const USERNAME_MAX: usize = 64;


const DOMAIN_MAX: usize = 253;


const CODE: &str = "123456";


const DECOY_LOGIN: &str = "decoy@acme.example";


const TWICE: u64 = 2;


const SESSION_CALLS: usize = 2;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Good,
    SessionRefused,
    Down,
    AuthorizeFails,
    StaleTotp,
    SessionOtherOrganisation,
    TokenOtherOrganisation,
    TokenWithoutOtp,
    TokenEndpointDown,
    TokenBadNonce,
    SessionPanics,
    WrongPassword,
    SecondFactor,
    SessionDown,
    UserUnknown,
    UserInactive,
    DecoyMissing,
    DecoyAccepts,
    DecoyDown,
    Machine,
    NoPassword,
    OtherId,
    Garbage,
    NotFoundWithPasswordId,
    Throttled,
    ServerError,
    Unauthorized,
    Forbidden,
    CallbackRefused,
    SessionReadRefused,
}


struct Gate {
    open: Mutex<bool>,
    changed: Condvar,
}


struct Zit {
    calls: Mutex<Vec<String>>,
    bodies: Mutex<Vec<String>>,
    mode: Mutex<Mode>,
    token: TokenCell,
    issued: Mutex<BTreeMap<String, (String, String)>>,
    token_lock: Mutex<()>,
    gated: AtomicBool,
    arrived: Notify,
    gate: Gate,
    deletes: AtomicU64,
    on_authorize: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}


fn lock<Value>(mutex: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn answer(status: u16, body: &Value, location: Option<&str>) -> Result<HttpResponse, io::Error> {
    let builder = Response::builder().status(status);
    let located = location.iter().fold(builder, |built, value| built.header("location", *value));
    located.body(body.to_string().into_bytes()).map_err(io::Error::other)
}


fn query_value(query: &str, name: &str) -> String {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
        .unwrap_or("")
        .to_owned()
}


fn token_for(mode: Mode, nonce: &str) -> Result<String, TestError> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let amr = if mode == Mode::TokenWithoutOtp {
        json!(["pwd", "mfa"])
    } else {
        json!(["pwd", "otp", "mfa"])
    };
    let owner = if mode == Mode::TokenOtherOrganisation { "999" } else { ORGANISATION };
    let claims = json!({
        "iss": ISSUER,
        "aud": [CLIENT_ID],
        "sub": "user-1",
        "exp": now + TOKEN_TTL,
        "iat": now,
        "nonce": if mode == Mode::TokenBadNonce { "another" } else { nonce },
        "amr": amr,
        "urn:zitadel:iam:user:resourceowner:id": owner,
        "urn:zitadel:iam:org:project:roles": {"soc-analysts": {ORGANISATION: "acme.example"}},
    });
    make_jwt(&claims).map_err(|error| TestError::from(error.to_string()))
}


fn session_reply(mode: Mode) -> Value {
    let totp = if mode == Mode::StaleTotp { PAST } else { FUTURE };
    let organisation = if mode == Mode::SessionOtherOrganisation { "999" } else { ORGANISATION };
    json!({"session": {"id": "555", "factors": {
        "user": {"verifiedAt": FUTURE, "id": "9", "loginName": "alice", "organizationId": organisation},
        "password": {"verifiedAt": FUTURE},
        "totp": {"verifiedAt": totp},
    }}})
}


fn refusal_body(id: &str) -> Value {
    json!({"code": INVALID_ARGUMENT, "message": "text of the provider", "details": [{"id": id, "message": "text"}]})
}


fn cheap_reply(mode: Mode, decoy: bool) -> Option<(u16, Value)> {
    let refused = |status: u16, id: &str| Some((status, refusal_body(id)));
    match (mode, decoy) {
        (
            Mode::Machine
            | Mode::NoPassword
            | Mode::OtherId
            | Mode::Garbage
            | Mode::NotFoundWithPasswordId
            | Mode::Throttled
            | Mode::ServerError
            | Mode::Unauthorized
            | Mode::Forbidden,
            true,
        ) => refused(STATUS_BAD_REQUEST, PASSWORD_WRONG_ID),
        (Mode::Machine, false) => refused(STATUS_BAD_REQUEST, MACHINE_USER_ID),
        (Mode::NoPassword, false) => refused(STATUS_BAD_REQUEST, NO_PASSWORD_ID),
        (Mode::OtherId, false) => refused(STATUS_BAD_REQUEST, "OTHER-1"),
        (Mode::Garbage, false) => Some((STATUS_BAD_REQUEST, json!("not a details object"))),
        (Mode::NotFoundWithPasswordId, false) => refused(STATUS_NOT_FOUND, PASSWORD_WRONG_ID),
        (Mode::Throttled, false) => refused(STATUS_THROTTLED, PASSWORD_WRONG_ID),
        (Mode::ServerError, false) => refused(STATUS_ERROR, PASSWORD_WRONG_ID),
        (Mode::Unauthorized, false) => refused(STATUS_UNAUTHORISED, PASSWORD_WRONG_ID),
        (Mode::Forbidden, false) => refused(STATUS_FORBIDDEN, PASSWORD_WRONG_ID),
        _ => None,
    }
}


fn session_refusal_for(mode: Mode, decoy: bool) -> Result<HttpResponse, io::Error> {
    match (mode, decoy) {
        (Mode::UserUnknown | Mode::UserInactive, true) => answer(STATUS_BAD_REQUEST, &refusal_body(PASSWORD_WRONG_ID), None),
        (Mode::UserInactive, false) => answer(STATUS_BAD_REQUEST, &refusal_body(USER_INACTIVE_ID), None),
        (Mode::UserUnknown, false) => answer(STATUS_NOT_FOUND, &refusal_body(USER_UNKNOWN_ID), None),
        (Mode::DecoyAccepts, true) => answer(STATUS_CREATED, &json!({"sessionId": "555", "sessionToken": "SESSIONTOKEN"}), None),
        (Mode::DecoyDown, true) => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        _ => cheap_reply(mode, decoy).map_or_else(
            || answer(STATUS_NOT_FOUND, &json!({}), None),
            |(status, body)| answer(status, &body, None),
        ),
    }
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
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    lock(&zit.calls).push(format!("{} {path}", request.method()));
    lock(&zit.bodies).push(String::from_utf8_lossy(request.body()).into_owned());
    let mode = *lock(&zit.mode);
    if path == "/v2/sessions" && request.method() == "POST" && zit.gated.load(Ordering::SeqCst) {
        zit.arrived.notify_one();
        wait_open(&zit.gate);
    }
    match (mode, request.method().as_str(), path.as_str()) {
        (Mode::Down, _, _) => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        (Mode::AuthorizeFails, "GET", "/authorize") => answer(STATUS_ERROR, &json!({}), None),
        (_, "GET", "/authorize") => {
            let hook = lock(&zit.on_authorize).clone();
            hook.iter().for_each(|run| run());
            let jwt = token_for(mode, &query_value(&query, "nonce")).map_err(|error| io::Error::other(error.to_string()))?;
            let mut issued = lock(&zit.issued);
            let id = format!("V2_{}", issued.len() + 1);
            issued.insert(id.clone(), (query_value(&query, "state"), jwt));
            answer(STATUS_FOUND, &json!({}), Some(&format!("{LOGIN_PREFIX}{id}")))
        }
        (Mode::SessionPanics, "POST", "/v2/sessions") => {
            let zero = std::hint::black_box(u16::MIN);
            answer(STATUS_OK / zero, &json!({}), None)
        }
        (Mode::SessionRefused, "POST", "/v2/sessions") => answer(STATUS_BAD_REQUEST, &json!({}), None),
        (Mode::SessionDown, "POST", "/v2/sessions") => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        (Mode::WrongPassword, "POST", "/v2/sessions") => answer(STATUS_BAD_REQUEST, &refusal_body(PASSWORD_WRONG_ID), None),
        (Mode::SecondFactor, "POST", "/v2/sessions") => answer(STATUS_BAD_REQUEST, &refusal_body(SECOND_FACTOR_IDS[0]), None),
        (
            Mode::UserUnknown
            | Mode::UserInactive
            | Mode::DecoyMissing
            | Mode::DecoyAccepts
            | Mode::DecoyDown
            | Mode::Machine
            | Mode::NoPassword
            | Mode::OtherId
            | Mode::Garbage
            | Mode::NotFoundWithPasswordId
            | Mode::Throttled
            | Mode::ServerError
            | Mode::Unauthorized
            | Mode::Forbidden,
            "POST",
            "/v2/sessions",
        ) => session_refusal_for(mode, String::from_utf8_lossy(request.body()).contains(DECOY_LOGIN)),
        (_, "POST", "/v2/sessions") => answer(STATUS_CREATED, &json!({"sessionId": "555", "sessionToken": "SESSIONTOKEN"}), None),
        (Mode::SessionReadRefused, "GET", "/v2/sessions/555") => answer(STATUS_NOT_FOUND, &refusal_body("OTHER-1"), None),
        (_, "GET", "/v2/sessions/555") => answer(STATUS_OK, &session_reply(mode), None),
        (Mode::CallbackRefused, "POST", callback) if callback.starts_with("/v2/oidc/auth_requests/") => {
            answer(STATUS_BAD_REQUEST, &refusal_body("OTHER-1"), None)
        }
        (_, "POST", callback) if callback.starts_with("/v2/oidc/auth_requests/") => {
            let id = callback.trim_start_matches("/v2/oidc/auth_requests/");
            let state = lock(&zit.issued).get(id).map_or_else(String::new, |(state, _)| state.clone());
            let url = format!("https://ostyr.example/auth/oidc/callback?code=CODE_{id}&state={state}");
            answer(STATUS_OK, &json!({"callbackUrl": url}), None)
        }
        (_, "DELETE", "/v2/sessions/555") => {
            zit.deletes.fetch_add(1, Ordering::SeqCst);
            answer(STATUS_OK, &json!({}), None)
        }
        (Mode::TokenEndpointDown, _, "/token") => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        _ => answer(STATUS_NOT_FOUND, &json!({}), None),
    }
}


fn new_zit() -> Arc<Zit> {
    Arc::new(Zit {
        calls: Mutex::new(Vec::new()),
        bodies: Mutex::new(Vec::new()),
        mode: Mutex::new(Mode::Good),
        token: TokenCell::default(),
        issued: Mutex::new(BTreeMap::new()),
        token_lock: Mutex::new(()),
        gated: AtomicBool::new(false),
        arrived: Notify::new(),
        gate: Gate {
            open: Mutex::new(false),
            changed: Condvar::new(),
        },
        deletes: AtomicU64::new(0),
        on_authorize: Mutex::new(None),
    })
}


fn zitadel_config() -> ZitadelConfig {
    ZitadelConfig {
        base_url: ISSUER.to_owned(),
        login_base_uri: "https://login.example/login".to_owned(),
        organisation_id: ORGANISATION.to_owned(),
        tenant: "acme".to_owned(),
        login_domain: Some("acme.example".to_owned()),
        login_client_token_file: "/nonexistent".into(),
        decoy_user: "decoy".to_owned(),
        ca_file: None,
        rp_id: None,
        rp_origin: None,
        roles_project: None,
    }
}


fn runtime_for(zit: &Arc<Zit>) -> Result<OidcRuntime, TestError> {
    let (login, provider) = (zit.clone(), zit.clone());
    let zitadel = ZitadelRuntime {
        config: zitadel_config(),
        origin: ISSUER.to_owned(),
        login_prefix: LOGIN_PREFIX.to_owned(),
        http: Box::new(move |request, _limits: CallLimits| stand_in(&login, request)),
        token: Box::new(|| Ok(SecretString::from("LOGINCLIENTTOKEN"))),
        delete_failures: AtomicU64::new(0),
        unknown_refusals: AtomicU64::new(0),
        fingerprint: "zitadel".to_owned(),
        rp_origin: None,
        mode: LoginMode::Password,
    };
    Ok(OidcRuntime {
        zitadel: Some(zitadel),
        fingerprint: "test".to_owned(),
        config: core_auth::oidc::parse_oidc_config(CONFIG_TEXT, "oidc.yaml", &builtin_catalog())?,
        http: Box::new(move |request| {
            let _serial = lock(&provider.token_lock);
            if request.uri().path() == "/token" && *lock(&provider.mode) == Mode::TokenEndpointDown {
                Err(io::Error::from(io::ErrorKind::ConnectionRefused))
            } else {
                let body = String::from_utf8_lossy(request.body()).into_owned();
                let id = query_value(&body, "code").trim_start_matches("CODE_").to_owned();
                let jwt = lock(&provider.issued).get(&id).map(|(_, jwt)| jwt.clone());
                *lock(&provider.token) = jwt;
                respond(&provider.token, request)
            }
        }),
        resolve: Box::new(|_| Ok(SecretString::from(oidc_provider::CLIENT_SECRET))),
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


fn zitadel_fixture(zit: &Arc<Zit>) -> Result<Fixture, TestError> {
    LazyLock::force(&LOGGING);
    let runtime = runtime_for(zit)?;
    fixture_with(move |state| {
        Ok(ApiState {
            oidc: ArcSwapOption::from_pointee(runtime),
            ..state
        })
    })
}


fn set_mode(zit: &Zit, mode: Mode) {
    *lock(&zit.mode) = mode;
}


fn call_count(zit: &Zit) -> usize {
    lock(&zit.calls).len()
}


async fn login_as(router: &Router, offset: u8, body: &Value) -> Result<AxumResponse<Body>, TestError> {
    send_from(
        router,
        client(offset),
        request("POST", "/auth/login", None, Body::from(body.to_string()))?,
    )
    .await
}


fn good_body() -> Value {
    json!({"username": "Alice", "password": PASSWORD, "totp_code": CODE})
}


async fn login(router: &Router, offset: u8) -> Result<AxumResponse<Body>, TestError> {
    login_as(router, offset, &good_body()).await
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
    Ok(Shape {
        status,
        headers,
        body: body_json(response).await?,
    })
}


fn pending_empty(fx: &Fixture) -> Result<bool, TestError> {
    let runtime = fx.state.oidc.load_full().ok_or("no runtime")?;
    let empty = lock(&runtime.pending).is_empty();
    Ok(empty)
}


fn reasons(fx: &Fixture) -> Result<Vec<String>, TestError> {
    Ok(audit_lines(fx)?
        .iter()
        .filter(|line| line.get("action") == Some(&json!("auth.login")))
        .filter_map(|line| line.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


#[tokio::test]
async fn a_good_login_settles_through_core_auth_and_the_session_works() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let response = login(&fx.router, 1).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let token = body_json(response)
        .await?
        .get("token")
        .and_then(Value::as_str)
        .ok_or("no token")?
        .to_owned();
    let me = send_from(&fx.router, client(1), request("GET", "/auth/me", Some(&token), Body::empty())?).await?;
    assert_eq!(me.status(), StatusCode::OK);
    let calls = lock(&zit.calls).clone();
    assert_eq!(
        calls,
        [
            "GET /authorize",
            "POST /v2/sessions",
            "GET /v2/sessions/555",
            "POST /v2/oidc/auth_requests/V2_1"
        ]
    );
    assert_eq!(zit.deletes.load(Ordering::SeqCst), 0);
    let session_body = lock(&zit.bodies).get(1).cloned().ok_or("no session body")?;
    assert!(session_body.contains("\"lifetime\":\"28860s\""), "{session_body}");
    let bound = lock_auth(&fx.state)
        .sessions
        .values()
        .map(|session| session.idp.clone())
        .collect::<Vec<_>>();
    assert_eq!(bound.len(), 1);
    let binding = bound.first().cloned().flatten().ok_or("no binding")?;
    assert_eq!(binding.session_id, "555");
    assert!(!binding.subject.is_empty() && !binding.runtime_fingerprint.is_empty());
    let sent = lock(&zit.bodies)
        .iter()
        .any(|body| body.contains("alice@acme.example") && body.contains(CODE));
    assert!(sent);
    assert!(pending_empty(&fx)?);
    Ok(())
}


#[tokio::test]
async fn the_local_store_is_never_read_and_a_local_password_is_no_login() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::SessionRefused);
    let fx = zitadel_fixture(&zit)?;
    std::fs::remove_file(&fx.config.accounts_store)?;
    let body = json!({"username": READER, "password": PASSWORD, "totp_code": CODE});
    let response = login_as(&fx.router, 1, &body).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(lock(&zit.calls).iter().any(|call| call == "POST /v2/sessions"));
    assert!(!fx.config.accounts_store.exists());
    Ok(())
}


#[tokio::test]
async fn every_refusal_is_the_same_401_and_is_audited_by_category_only() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let cases = [
        (Mode::SessionRefused, good_body()),
        (Mode::StaleTotp, good_body()),
        (Mode::SessionOtherOrganisation, good_body()),
        (Mode::TokenOtherOrganisation, good_body()),
        (Mode::TokenWithoutOtp, good_body()),
        (Mode::Good, json!({"username": "a@b", "password": PASSWORD, "totp_code": CODE})),
        (Mode::Good, json!({"username": "alice", "password": PASSWORD})),
    ];
    let mut shapes = Vec::new();
    for (index, (mode, body)) in cases.iter().enumerate() {
        set_mode(&zit, *mode);
        let offset = u8::try_from(index)? + 1;
        shapes.push(shape(login_as(&fx.router, offset, body).await?).await?);
    }
    let first = shapes.first().ok_or("no shape")?;
    assert_eq!(first.status, StatusCode::UNAUTHORIZED);
    assert_eq!(first.body.pointer("/error/code"), Some(&json!("invalid_credentials")));
    assert!(shapes.iter().all(|other| other == first), "{shapes:?}");
    let found = reasons(&fx)?;
    for reason in [
        "refused",
        "factor_missing",
        "wrong_organisation",
        "mfa_missing",
        "bad_username",
        "no_code",
    ] {
        assert!(found.iter().any(|seen| seen == reason), "{reason} in {found:?}");
    }
    let text = std::fs::read_to_string(&fx.config.audit_log)?;
    assert!(!text.contains(PASSWORD) && !text.contains(CODE) && !text.contains("SESSIONTOKEN") && !text.contains("LOGINCLIENTTOKEN"));
    Ok(())
}


#[tokio::test]
async fn a_bad_username_or_a_missing_code_makes_no_provider_call() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let before = call_count(&zit);
    let bad = login_as(&fx.router, 1, &json!({"username": "-x", "password": PASSWORD, "totp_code": CODE})).await?;
    let missing = login_as(&fx.router, OFFSET_SECOND, &json!({"username": "alice", "password": PASSWORD})).await?;
    assert_eq!((bad.status(), missing.status()), (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED));
    assert_eq!(call_count(&zit), before);
    Ok(())
}


#[tokio::test]
async fn an_outage_is_a_503_with_a_fixed_body_counted_once_per_state_change() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    set_mode(&zit, Mode::Down);
    let first = shape(login(&fx.router, 1).await?).await?;
    let second = shape(login(&fx.router, OFFSET_SECOND).await?).await?;
    assert_eq!(first.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(first, second);
    assert_eq!(first.body.pointer("/error/code"), Some(&json!("identity_provider_unavailable")));
    assert_eq!(fx.state.zitadel_outages.load(Ordering::SeqCst), 1);
    set_mode(&zit, Mode::Good);
    assert_eq!(login(&fx.router, OFFSET_THIRD).await?.status(), StatusCode::OK);
    assert!(!fx.state.zitadel_down.load(Ordering::SeqCst));
    set_mode(&zit, Mode::Down);
    assert_eq!(login(&fx.router, OFFSET_FOURTH).await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(fx.state.zitadel_outages.load(Ordering::SeqCst), TWICE);
    assert!(reasons(&fx)?.iter().any(|reason| reason == "provider_unavailable"));
    Ok(())
}


#[tokio::test]
async fn an_outage_of_the_token_endpoint_after_the_session_is_a_503_and_counts_no_failure() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::TokenEndpointDown);
    let fx = zitadel_fixture(&zit)?;
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(fx.state.zitadel_down.load(Ordering::SeqCst));
    assert_eq!(zit.deletes.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn a_flood_of_failed_authorizes_leaves_no_pending_login() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::AuthorizeFails);
    let fx = zitadel_fixture(&zit)?;
    for _ in 0..FLOOD {
        assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    assert!(pending_empty(&fx)?);
    set_mode(&zit, Mode::Good);
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_locked_source_is_refused_before_any_provider_call() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::SessionRefused);
    let fx = zitadel_fixture(&zit)?;
    for _ in 0..SOURCE_MAX_FAILURES {
        assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::UNAUTHORIZED);
    }
    let before = call_count(&zit);
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(call_count(&zit), before);
    assert!(reasons(&fx)?.iter().any(|reason| reason == "locked"));
    Ok(())
}


async fn login_owned(router: Router, offset: u8) -> Result<AxumResponse<Body>, String> {
    let mut built = request("POST", "/auth/login", None, Body::from(good_body().to_string())).map_err(|error| error.to_string())?;
    built.extensions_mut().insert(ConnectInfo(client(offset)));
    router.oneshot(built).await.map_err(|never| match never {})
}


async fn held_logins(
    zit: &Arc<Zit>,
    router: &Router,
    offsets: &[u8],
) -> Result<Vec<tokio::task::JoinHandle<Result<AxumResponse<Body>, String>>>, TestError> {
    zit.gated.store(true, Ordering::SeqCst);
    let mut handles = Vec::new();
    for offset in offsets {
        let (held, owned) = (router.clone(), *offset);
        handles.push(tokio::spawn(async move { login_owned(held, owned).await }));
        timeout(HANG_GUARD, zit.arrived.notified()).await?;
    }
    Ok(handles)
}


fn release(zit: &Zit) {
    *lock(&zit.gate.open) = true;
    zit.gate.changed.notify_all();
}


#[tokio::test]
async fn the_per_source_cap_refuses_without_a_provider_call_and_never_queues() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let offsets = vec![1; ZITADEL_LOGINS_PER_SOURCE];
    let handles = held_logins(&zit, &fx.router, &offsets).await?;
    let before = call_count(&zit);
    for _ in 0..REFUSED_IN_A_ROW {
        assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    assert_eq!(call_count(&zit), before);
    assert_eq!(login_as(&fx.router, 1, &json!("not an object")).await?.status(), StatusCode::BAD_REQUEST);
    release(&zit);
    for handle in handles {
        assert_eq!(handle.await?.map_err(TestError::from)?.status(), StatusCode::OK);
    }
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::OK);
    assert!(reasons(&fx)?.iter().any(|reason| reason == "busy"));
    assert_eq!(fx.state.zitadel_refused.load(Ordering::SeqCst), REFUSED_IN_A_ROW);
    Ok(())
}


#[tokio::test]
async fn one_held_login_fills_the_slot_of_its_source() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let handles = held_logins(&zit, &fx.router, &[1]).await?;
    let before = call_count(&zit);
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(call_count(&zit), before);
    release(&zit);
    for handle in handles {
        assert_eq!(handle.await?.map_err(TestError::from)?.status(), StatusCode::OK);
    }
    Ok(())
}


#[tokio::test]
async fn the_global_cap_refuses_a_fresh_source_without_a_provider_call() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let offsets: Vec<u8> = (1..=GLOBAL_POOL).collect();
    let handles = held_logins(&zit, &fx.router, &offsets).await?;
    assert_eq!(fx.state.zitadel_pool.permits.available_permits(), 0);
    assert_eq!(fx.state.hashing.available_permits(), core_api::state::MAX_CONCURRENT_HASHES);
    let before = call_count(&zit);
    assert_eq!(login(&fx.router, GLOBAL_POOL + 1).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(call_count(&zit), before);
    release(&zit);
    for handle in handles {
        assert_eq!(handle.await?.map_err(TestError::from)?.status(), StatusCode::OK);
    }
    Ok(())
}


#[tokio::test]
async fn the_local_login_routes_answer_401_on_this_path() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let before = call_count(&zit);
    let start = send_from(&fx.router, client(1), request("POST", "/auth/passkey/start", None, Body::from("{}"))?).await?;
    assert_eq!(start.status(), StatusCode::SERVICE_UNAVAILABLE);
    let finish = send_from(&fx.router, client(1), request("POST", "/auth/passkey/finish", None, Body::from("{}"))?).await?;
    assert_eq!(finish.status(), StatusCode::SERVICE_UNAVAILABLE);
    let hosted = send_from(&fx.router, client(1), request("GET", "/auth/oidc/start", None, Body::from("{}"))?).await?;
    assert_eq!(hosted.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(call_count(&zit), before);
    assert!(pending_empty(&fx)?);
    Ok(())
}


#[tokio::test]
async fn a_login_in_flight_across_a_pending_drop_or_an_identity_change_is_refused() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let runtime = fx.state.oidc.load_full().ok_or("no runtime")?;
    let handles = held_logins(&zit, &fx.router, &[1]).await?;
    lock(&runtime.pending).clear();
    release(&zit);
    for handle in handles {
        assert_eq!(handle.await?.map_err(TestError::from)?.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(zit.deletes.load(Ordering::SeqCst), 1);
    Ok(())
}


#[tokio::test]
async fn a_login_in_flight_across_a_swap_of_the_runtime_is_refused_as_reloaded() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let handles = held_logins(&zit, &fx.router, &[1]).await?;
    fx.state.oidc.store(Some(Arc::new(runtime_for(&zit)?)));
    release(&zit);
    for handle in handles {
        assert_eq!(handle.await?.map_err(TestError::from)?.status(), StatusCode::UNAUTHORIZED);
    }
    assert!(reasons(&fx)?.iter().any(|reason| reason == "reloaded"));
    assert_eq!(zit.deletes.load(Ordering::SeqCst), 1);
    assert_eq!(login(&fx.router, OTHER_SOURCE).await?.status(), StatusCode::OK);
    Ok(())
}


fn test_request(username: &str, code: Option<&str>) -> FlowRequest {
    FlowRequest {
        username: username.to_owned(),
        password: SecretString::from(PASSWORD),
        code: code.map(SecretString::from),
        source: "127.0.0.2".to_owned(),
    }
}


#[tokio::test]
async fn the_pure_helpers_decide_as_documented() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    for name in ["a", "alice", "1a", "a1", "a.b_c-d", &"a".repeat(USERNAME_MAX)] {
        assert!(valid_username(name), "{name}");
    }
    for name in ["", "-a", ".a", "_a", "A", "a@b", "a b", &"a".repeat(USERNAME_MAX + 1)] {
        assert!(!valid_username(name), "{name}");
    }
    assert!(valid_domain("acme.example") && valid_domain("a-b.c") && valid_domain("acme1.example"));
    for domain in ["", ".a", "-a", "A.b", "a b", &"a".repeat(DOMAIN_MAX + 1)] {
        assert!(!valid_domain(domain), "{domain}");
    }
    let runtime = fx.state.oidc.load_full().ok_or("no runtime")?;
    let zitadel_runtime = runtime.zitadel.as_ref().ok_or("no zitadel")?;
    assert_eq!(login_name(zitadel_runtime, "alice"), "alice@acme.example");
    let bare = ZitadelRuntime {
        config: ZitadelConfig {
            login_domain: None,
            ..zitadel_config()
        },
        origin: String::new(),
        login_prefix: String::new(),
        http: Box::new(|_, _| Err(io::Error::other("unused"))),
        token: Box::new(|| Err(ZitadelError::TokenFile)),
        delete_failures: AtomicU64::new(0),
        unknown_refusals: AtomicU64::new(0),
        fingerprint: String::new(),
        rp_origin: None,
        mode: LoginMode::Password,
    };
    assert_eq!(login_name(&bare, "alice"), "alice");
    assert_eq!(classify_error(ZitadelError::Refused), ("refused", false));
    for refused in [ZitadelError::UnknownUser, ZitadelError::PasswordWrong, ZitadelError::SecondFactorWrong] {
        assert_eq!(classify_error(refused), ("refused", false));
    }
    assert_eq!(classify_error(ZitadelError::FactorMissing), ("factor_missing", false));
    assert_eq!(classify_error(ZitadelError::WrongOrganisation), ("wrong_organisation", false));
    assert_eq!(classify_error(ZitadelError::Unavailable), ("provider_unavailable", true));
    assert!(matches!(uniform_denial(ApiError::Internal), ApiError::Internal));
    assert!(matches!(uniform_denial(ApiError::TooManyRequests), ApiError::TooManyRequests));
    assert!(matches!(uniform_denial(ApiError::MfaRequired), ApiError::InvalidCredentials));
    note_provider(&fx.state, true);
    assert!(!fx.state.zitadel_down.load(Ordering::SeqCst));
    assert!(checked_credentials(&fx.state, "r1", &test_request("alice", Some(CODE))).is_ok());
    assert!(checked_credentials(&fx.state, "r2", &test_request("-", Some(CODE))).is_err());
    assert!(checked_credentials(&fx.state, "r3", &test_request("alice", None)).is_err());
    let granted = admit_zitadel(&fx.state, "r4", client(1).ip(), "127.0.0.2").map_err(|_| "refused")?;
    drop(granted);
    Ok(())
}


fn write_store(path: &std::path::Path, accounts: &Value, credentials: &Value) -> TestResult {
    let store = json!({"version": passkey::STORE_VERSION, "accounts": accounts, "credentials": credentials});
    private_file(&path.to_path_buf(), store.to_string().as_bytes())
}


#[test]
fn a_store_with_a_local_credential_refuses_the_zitadel_path() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("accounts.json");
    let stub = json!({"username": "oidc:u1", "password_hash": "!external", "roles": [], "totp": null});
    write_store(&path, &json!([stub]), &json!([]))?;
    check_credential_free_store(&path)?;
    let password = json!({"username": READER, "password_hash": "$argon2id$x", "roles": ["reader"], "totp": null});
    write_store(&path, &json!([stub, password]), &json!([]))?;
    assert!(check_credential_free_store(&path).is_err());
    let totp = json!({"username": "oidc:u2", "password_hash": "!external", "roles": [], "totp": {
        "encrypted_secret": "x", "last_step": 0, "backup_code_hashes": []}});
    write_store(&path, &json!([totp]), &json!([]))?;
    assert!(check_credential_free_store(&path).is_err());
    let holder = json!({"username": READER, "password_hash": "!external", "roles": [], "totp": null});
    write_store(&path, &json!([holder]), &json!([passkey::stored_passkey()]))?;
    assert!(check_credential_free_store(&path).is_err());
    assert!(check_credential_free_store(&dir.path().join("absent.json")).is_err());
    Ok(())
}


#[tokio::test]
async fn without_the_setting_the_local_login_is_unchanged_and_the_route_set_is_open() -> TestResult {
    let fx = fixture()?;
    assert!(!core_api::zitadel_flow::zitadel_active(&fx.state));
    let token = login_token(&fx.router).await?;
    assert_eq!(call(&fx.router, "GET", "/auth/me", Some(&token)).await?.status(), StatusCode::OK);
    let start = call(&fx.router, "POST", "/auth/passkey/start", None).await?;
    assert_eq!(start.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(fx.dir.path().join("accounts.json").exists());
    let with_passkey = passkey::fixture_with_passkey()?;
    assert!(check_credential_free_store(&with_passkey.config.accounts_store).is_err());
    Ok(())
}


#[tokio::test]
async fn a_token_that_fails_verification_is_the_one_401_and_a_panicking_call_is_a_500() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    set_mode(&zit, Mode::TokenBadNonce);
    let refused = shape(login(&fx.router, 1).await?).await?;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.body.pointer("/error/code"), Some(&json!("invalid_credentials")));
    assert!(reasons(&fx)?.iter().any(|reason| reason == "bad_nonce"));
    set_mode(&zit, Mode::SessionPanics);
    let internal = login(&fx.router, OFFSET_SECOND).await?;
    assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}


#[tokio::test]
async fn a_full_pending_table_or_a_changed_identity_stops_the_flow() -> TestResult {
    let zit = new_zit();
    let fx = zitadel_fixture(&zit)?;
    let runtime = fx.state.oidc.load_full().ok_or("no runtime")?;
    let source = "127.0.0.2";
    for index in 0..PENDING_PER_SOURCE_MAX {
        lock(&runtime.pending).insert(
            format!("held-{index}"),
            PendingLogin {
                nonce: "n".to_owned(),
                verifier: SecretString::from("v"),
                created_at: OffsetDateTime::now_utc(),
                source: source.to_owned(),
            },
        );
    }
    let before = call_count(&zit);
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(call_count(&zit), before);
    lock(&runtime.pending).clear();
    let state = fx.state.clone();
    *lock(&zit.on_authorize) = Some(Arc::new(move || {
        let current = state.identity.load_full();
        state.identity.store(Arc::new(ApiIdentity {
            generation: current.generation + 1,
            ..(*current).clone()
        }));
    }));
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(zit.deletes.load(Ordering::SeqCst), 0);
    assert!(pending_empty(&fx)?);
    Ok(())
}


fn source_of(offset: u8) -> String {
    rate_key(client(offset).ip()).to_string()
}


async fn login_user(router: &Router, offset: u8, username: &str) -> Result<AxumResponse<Body>, TestError> {
    login_as(router, offset, &json!({"username": username, "password": PASSWORD, "totp_code": CODE})).await
}


fn session_bodies(zit: &Zit) -> Vec<String> {
    let calls = lock(&zit.calls).clone();
    let bodies = lock(&zit.bodies).clone();
    calls
        .iter()
        .zip(bodies)
        .filter(|(call, _)| call.as_str() == "POST /v2/sessions")
        .map(|(_, body)| body)
        .collect()
}


fn attempt_keys(fx: &Fixture) -> Vec<String> {
    lock_auth(&fx.state).attempts.keys().cloned().collect()
}


fn lock_of(fx: &Fixture, key: &str) -> Option<OffsetDateTime> {
    lock_auth(&fx.state).attempts.get(key).and_then(|entry| entry.locked_until)
}


#[tokio::test]
async fn an_unknown_or_inactive_user_is_checked_against_the_decoy_and_answers_like_a_wrong_password() -> TestResult {
    let reference = new_zit();
    set_mode(&reference, Mode::WrongPassword);
    let wrong = shape(login(&zitadel_fixture(&reference)?.router, 1).await?).await?;
    let balanced = session_bodies(&reference);
    assert_eq!(u64::try_from(balanced.len())?, TWICE);
    let lookup = balanced.get(1).ok_or("no balance lookup")?;
    assert!(lookup.contains("decoy-none@acme.example") && lookup.contains(REFUSED_CODE) && !lookup.contains(PASSWORD) && !lookup.contains(CODE));
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    for mode in [Mode::UserUnknown, Mode::UserInactive] {
        let zit = new_zit();
        set_mode(&zit, mode);
        let fx = zitadel_fixture(&zit)?;
        let other = shape(login(&fx.router, 1).await?).await?;
        assert_eq!(other, wrong, "{mode:?}");
        assert_eq!(lock(&zit.calls).clone(), ["GET /authorize", "POST /v2/sessions", "POST /v2/sessions"]);
        let bodies = session_bodies(&zit);
        let first = bodies.first().ok_or("no first body")?;
        let second = bodies.get(1).ok_or("no second body")?;
        assert!(first.contains("alice@acme.example") && !first.contains(DECOY_LOGIN));
        assert!(second.contains(DECOY_LOGIN) && second.contains(PASSWORD) && second.contains(CODE) && !second.contains("alice"));
        assert!(attempt_keys(&fx).contains(&pair_key("alice", &source_of(1))));
        assert_eq!(fx.state.zitadel_decoy_misses.load(Ordering::SeqCst), 0);
        assert!(pending_empty(&fx)?);
    }
    Ok(())
}


#[tokio::test]
async fn a_wrong_password_counts_against_the_source_and_the_pair_never_the_global_account() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::WrongPassword);
    let fx = zitadel_fixture(&zit)?;
    let sources = u8::try_from(ACCOUNT_MAX_FAILURES + 1)?;
    for offset in 1..=sources {
        assert_eq!(login(&fx.router, offset).await?.status(), StatusCode::UNAUTHORIZED);
    }
    let keys = attempt_keys(&fx);
    assert!(!keys.contains(&account_key("alice")));
    assert!(keys.contains(&pair_key("alice", &source_of(1))));
    set_mode(&zit, Mode::Good);
    assert_eq!(login(&fx.router, FRESH_SOURCE).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn too_many_wrong_passwords_from_one_source_lock_that_pair_and_the_locked_path_costs_the_same_calls() -> TestResult {
    let reference = new_zit();
    assert_eq!(login(&zitadel_fixture(&reference)?.router, 1).await?.status(), StatusCode::OK);
    let zit = new_zit();
    set_mode(&zit, Mode::WrongPassword);
    let fx = zitadel_fixture(&zit)?;
    let wrong = shape(login(&fx.router, 1).await?).await?;
    for _ in 1..ACCOUNT_MAX_FAILURES {
        assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::UNAUTHORIZED);
    }
    assert!(lock_of(&fx, &pair_key("alice", &source_of(1))).is_some());
    set_mode(&zit, Mode::SecondFactor);
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::UNAUTHORIZED);
    assert!(reasons(&fx)?.iter().any(|reason| reason == "locked"));
    set_mode(&zit, Mode::SessionDown);
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    set_mode(&zit, Mode::Good);
    lock(&zit.calls).clear();
    lock(&zit.bodies).clear();
    let locked = shape(login(&fx.router, 1).await?).await?;
    assert_eq!(locked, wrong);
    let kinds = |calls: &Zit| -> Vec<String> {
        lock(&calls.calls)
            .iter()
            .map(|call| call.split("V2_").next().unwrap_or("").to_owned())
            .collect()
    };
    let with_delete: Vec<String> = kinds(&reference).into_iter().chain(["DELETE /v2/sessions/555".to_owned()]).collect();
    assert_eq!(kinds(&zit), with_delete);
    let bodies = session_bodies(&zit);
    let sent = bodies.first().ok_or("no body")?;
    assert!(sent.contains(REFUSED_CODE) && !sent.contains(CODE));
    assert_eq!(zit.deletes.load(Ordering::SeqCst), 1);
    assert!(reasons(&fx)?.iter().any(|reason| reason == "locked"));
    assert!(pending_empty(&fx)?);
    assert_eq!(login(&fx.router, OFFSET_SECOND).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_second_factor_failure_after_the_password_locks_the_global_account_for_every_source() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::SecondFactor);
    let fx = zitadel_fixture(&zit)?;
    let sources = u8::try_from(ACCOUNT_MAX_FAILURES)?;
    for offset in 1..=sources {
        assert_eq!(login(&fx.router, offset).await?.status(), StatusCode::UNAUTHORIZED);
    }
    let keys = attempt_keys(&fx);
    assert!(keys.contains(&account_key("alice")) && !keys.contains(&pair_key("alice", &source_of(1))));
    let until = lock_of(&fx, &account_key("alice")).ok_or("not locked")?;
    set_mode(&zit, Mode::Good);
    lock(&zit.bodies).clear();
    lock(&zit.calls).clear();
    let locked = login(&fx.router, LOCKED_SOURCE).await?;
    assert_eq!(locked.status(), StatusCode::UNAUTHORIZED);
    assert!(session_bodies(&zit).iter().all(|body| body.contains(REFUSED_CODE)));
    assert_eq!(login_user(&fx.router, OTHER_ACCOUNT_SOURCE, "bob").await?.status(), StatusCode::OK);
    set_mode(&zit, Mode::SecondFactor);
    for offset in LATER_SOURCE..LATER_SOURCE + sources {
        assert_eq!(login(&fx.router, offset).await?.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(lock_of(&fx, &account_key("alice")), Some(until));
    Ok(())
}


#[tokio::test]
async fn a_good_login_clears_the_counters_of_its_account() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::WrongPassword);
    let fx = zitadel_fixture(&zit)?;
    let almost = ACCOUNT_MAX_FAILURES - 1;
    for _ in 0..almost {
        assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::UNAUTHORIZED);
    }
    set_mode(&zit, Mode::SecondFactor);
    assert_eq!(login(&fx.router, OFFSET_SECOND).await?.status(), StatusCode::UNAUTHORIZED);
    set_mode(&zit, Mode::Good);
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::OK);
    let keys = attempt_keys(&fx);
    assert!(!keys.contains(&account_key("alice")) && !keys.contains(&pair_key("alice", &source_of(1))));
    set_mode(&zit, Mode::WrongPassword);
    for _ in 0..almost {
        assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::UNAUTHORIZED);
    }
    set_mode(&zit, Mode::Good);
    assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_decoy_that_does_not_fail_on_its_password_is_counted_and_never_hides_an_outage() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::DecoyMissing);
    let fx = zitadel_fixture(&zit)?;
    for offset in 1..=OFFSET_THIRD {
        assert_eq!(login(&fx.router, offset).await?.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(fx.state.zitadel_decoy_misses.load(Ordering::SeqCst), u64::from(OFFSET_THIRD));
    set_mode(&zit, Mode::DecoyAccepts);
    let accepted = shape(login(&fx.router, OFFSET_FOURTH).await?).await?;
    assert_eq!(accepted.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(zit.deletes.load(Ordering::SeqCst), 1);
    set_mode(&zit, Mode::DecoyDown);
    assert_eq!(login(&fx.router, OFFSET_FIFTH).await?.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(fx.state.zitadel_down.load(Ordering::SeqCst));
    note_decoy(&fx.state, ZitadelError::PasswordWrong);
    Ok(())
}


#[tokio::test]
async fn the_table_must_have_room_for_the_account_entries_before_any_provider_call() -> TestResult {
    let zit = new_zit();
    set_mode(&zit, Mode::WrongPassword);
    let state_zit = zit.clone();
    let tight = fixture_with(move |state| {
        Ok(ApiState {
            oidc: ArcSwapOption::from_pointee(runtime_for(&state_zit)?),
            ..with_limits(state, |limits| limits.max_attempts = TIGHT_TABLE)
        })
    })?;
    let before = call_count(&zit);
    assert_eq!(login(&tight.router, 1).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(call_count(&zit), before);
    assert!(reasons(&tight)?.iter().any(|reason| reason == "table_full"));
    let roomy = fixture_with(move |state| Ok(with_limits(state, |limits| limits.max_attempts = 1)))?;
    count_account_failure(&roomy.state, "r1", &source_of(1), &pair_key("alice", &source_of(1)));
    assert!(attempt_keys(&roomy).is_empty());
    assert_eq!(needed_login_room(&lock_auth(&roomy.state), &source_of(1)), LOGIN_ENTRIES_NEEDED + 1);
    Ok(())
}


#[tokio::test]
async fn an_account_lockout_is_audited_and_a_failing_audit_never_stops_the_count() -> TestResult {
    let fx = fixture()?;
    let (source, key) = (source_of(1), pair_key("alice", &source_of(1)));
    (0..ACCOUNT_MAX_FAILURES).for_each(|_| count_account_failure(&fx.state, "r1", &source, &key));
    let lockouts: Vec<Value> = audit_lines(&fx)?
        .into_iter()
        .filter(|line| line.get("action") == Some(&json!("auth.lockout")))
        .collect();
    assert_eq!(lockouts.len(), 1);
    assert_eq!(
        lockouts.first().and_then(|line| line.pointer("/parameters/scope")),
        Some(&json!("account"))
    );
    let silent = fixture_with(|state| {
        Ok(ApiState {
            audit: new_log(std::fs::File::open("/dev/null")?, GENESIS_HASH, sync_file),
            ..state
        })
    })?;
    (0..ACCOUNT_MAX_FAILURES).for_each(|_| count_account_failure(&silent.state, "r1", &source, &key));
    assert!(lock_of(&silent, &key).is_some());
    Ok(())
}


fn refused_logins(mode: Mode, name: &str, times: usize) -> Result<String, TestError> {
    let zit = new_zit();
    set_mode(&zit, mode);
    let fx = zitadel_fixture(&zit)?;
    let runtime = fx.state.oidc.load_full().ok_or("no runtime")?;
    let zitadel = runtime.zitadel.as_ref().ok_or("no zitadel")?;
    let attempts = test_request(name, Some(CODE));
    let refused = |_: &usize| matches!(run_flow(&fx.state, &runtime, zitadel, "r1", &attempts), Err(ApiError::InvalidCredentials));
    let mut count = 0;
    let text = captured(|| count = (0..times).filter(refused).count());
    assert_eq!(count, times);
    Ok(text)
}


#[test]
fn a_locked_name_writes_the_same_line_whether_it_exists_or_not() -> TestResult {
    for (mode, name) in [
        (Mode::WrongPassword, "alice"),
        (Mode::UserUnknown, "invented"),
        (Mode::UserInactive, "inactive"),
        (Mode::SecondFactor, "alice"),
    ] {
        let before = refused_logins(mode, name, ACCOUNT_MAX_FAILURES - 1)?;
        assert!(locked_lines(&before)?.is_empty(), "{mode:?}");
        let text = refused_logins(mode, name, ACCOUNT_MAX_FAILURES)?;
        assert_eq!(locked_lines(&text)?, [warned("account", "127.0.0.2")], "{mode:?}");
    }
    Ok(())
}


#[test]
fn a_typed_name_is_in_no_line_when_the_name_and_the_address_are_locked() -> TestResult {
    for mode in [Mode::WrongPassword, Mode::UserUnknown, Mode::SecondFactor] {
        let text = refused_logins(mode, "typed-marker", SOURCE_MAX_FAILURES)?;
        let expected = [warned("account", "127.0.0.2"), warned("source", "127.0.0.2")];
        assert_eq!(locked_lines(&text)?, expected, "{mode:?}");
        assert!(!text.contains("typed-marker"), "{text}");
    }
    Ok(())
}


fn unknown_refusals(fx: &Fixture) -> Result<u64, TestError> {
    let runtime = fx.state.oidc.load_full().ok_or("no runtime")?;
    let zitadel = runtime.zitadel.as_ref().ok_or("no zitadel")?;
    Ok(zitadel.unknown_refusals.load(Ordering::SeqCst))
}


fn decoy_ran(zit: &Zit) -> bool {
    session_bodies(zit).iter().any(|body| body.contains(DECOY_LOGIN))
}


#[tokio::test]
async fn every_cheap_refusal_runs_the_decoy_and_answers_like_a_wrong_password() -> TestResult {
    let reference = new_zit();
    set_mode(&reference, Mode::WrongPassword);
    let wrong = shape(login(&zitadel_fixture(&reference)?.router, 1).await?).await?;
    assert!(!decoy_ran(&reference));
    let cases = [
        (Mode::Machine, 0),
        (Mode::NoPassword, 0),
        (Mode::UserUnknown, 0),
        (Mode::UserInactive, 0),
        (Mode::OtherId, 1),
        (Mode::Garbage, 1),
        (Mode::NotFoundWithPasswordId, 1),
    ];
    for (mode, unknown) in cases {
        let zit = new_zit();
        set_mode(&zit, mode);
        let fx = zitadel_fixture(&zit)?;
        assert_eq!(shape(login(&fx.router, 1).await?).await?, wrong, "{mode:?}");
        assert!(decoy_ran(&zit), "{mode:?}");
        assert_eq!(session_bodies(&zit).len(), SESSION_CALLS, "{mode:?}");
        assert!(attempt_keys(&fx).contains(&pair_key("alice", &source_of(1))), "{mode:?}");
        assert!(reasons(&fx)?.iter().any(|reason| reason == "refused"), "{mode:?}");
        assert_eq!(fx.state.zitadel_decoy_misses.load(Ordering::SeqCst), 0, "{mode:?}");
        assert_eq!(unknown_refusals(&fx)?, unknown, "{mode:?}");
        assert!(pending_empty(&fx)?);
    }
    Ok(())
}


#[tokio::test]
async fn a_password_or_second_factor_refusal_runs_no_decoy_and_counts_no_unknown_id() -> TestResult {
    for mode in [Mode::WrongPassword, Mode::SecondFactor] {
        let zit = new_zit();
        set_mode(&zit, mode);
        let fx = zitadel_fixture(&zit)?;
        assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::UNAUTHORIZED);
        assert!(!decoy_ran(&zit), "{mode:?}");
        assert_eq!(unknown_refusals(&fx)?, 0);
        assert_eq!(fx.state.zitadel_decoy_misses.load(Ordering::SeqCst), 0);
    }
    Ok(())
}


#[tokio::test]
async fn a_refusal_of_a_later_step_keeps_the_balance_lookup_and_runs_no_decoy() -> TestResult {
    for mode in [Mode::CallbackRefused, Mode::SessionReadRefused] {
        let zit = new_zit();
        set_mode(&zit, mode);
        let fx = zitadel_fixture(&zit)?;
        assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::UNAUTHORIZED);
        assert!(!decoy_ran(&zit), "{mode:?}");
        let bodies = session_bodies(&zit);
        assert_eq!(bodies.len(), SESSION_CALLS, "{mode:?}");
        assert!(bodies.get(1).ok_or("no lookup")?.contains("decoy-none@acme.example"));
        assert!(attempt_keys(&fx).contains(&pair_key("alice", &source_of(1))), "{mode:?}");
        assert_eq!(unknown_refusals(&fx)?, 0);
    }
    Ok(())
}


#[tokio::test]
async fn throttling_an_outage_and_a_rejected_client_run_no_decoy_and_count_no_pair() -> TestResult {
    for mode in [Mode::Throttled, Mode::ServerError, Mode::Unauthorized, Mode::Forbidden, Mode::SessionDown] {
        let zit = new_zit();
        set_mode(&zit, mode);
        let fx = zitadel_fixture(&zit)?;
        assert_eq!(login(&fx.router, 1).await?.status(), StatusCode::SERVICE_UNAVAILABLE, "{mode:?}");
        assert_eq!(session_bodies(&zit).len(), 1, "{mode:?}");
        assert!(!decoy_ran(&zit), "{mode:?}");
        assert!(!attempt_keys(&fx).contains(&pair_key("alice", &source_of(1))), "{mode:?}");
        assert_eq!(unknown_refusals(&fx)?, 0, "{mode:?}");
        assert!(pending_empty(&fx)?);
    }
    Ok(())
}
