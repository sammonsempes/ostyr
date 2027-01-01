#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/http.rs"]
mod http;
#[path = "support/logging.rs"]
mod logging;
#[path = "support/oidc_provider.rs"]
mod oidc_provider;
#[path = "support/oidc/types.rs"]
mod oidc_types;
#[path = "support/sink.rs"]
mod sink;
#[path = "support/types.rs"]
mod types;


use arc_swap::ArcSwapOption;
use axum::body::Body;
use axum::http::{Response as AxumResponse, StatusCode};
use axum::Router;
use core_api::model::{ApiState, Ceremony, OidcRuntime, Opened, Stage};
use core_api::zitadel_flow::admit_zitadel;
use core_api::zitadel_login::{AuthRequest, CallLimits, LoginMode, OpenSession, ZitadelConfig, ZitadelError, ZitadelRuntime};
use core_api::zitadel_passkey::PasskeyChallenge;
use core_api::zitadel_passkey_flow::{expire_stale, lock_ceremonies, run_finish, ID_ENCODED_LEN};
use core_auth::limiter::{source_key, SOURCE_MAX_FAILURES};
use core_auth::rbac::builtin_catalog;
use core_auth::types::PendingMap;
use data_encoding::BASE64URL_NOPAD;
use fixture::{fixture_with, Fixture};
use http::{audit_lines, body_json, call, client, login_token, request, send_from};
use oidc_provider::{make_jwt, respond, CLIENT_ID, CLIENT_SECRET, ISSUER};
use oidc_types::TokenCell;
use openidconnect::http::Response;
use openidconnect::{HttpRequest, HttpResponse};
use secrecy::SecretString;
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use sink::{captured, locked_lines, warned};
use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use types::{TestError, TestResult};


const CONFIG_TEXT: &str =
    "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\n\
    groups_claim: urn:zitadel:iam:org:project:roles\norganisation_id: \"123\"\nmfa_amr: [mfa]\nrole_map:\n  soc-analysts: [analyst]\n";


const LOGIN_PREFIX: &str = "https://login.example/login/login?authRequest=";


const CHALLENGE: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";


const CREDENTIAL_ID: &str = "CREDENTIALIDOFTHEUSER";


const RP_ID: &str = "ostyr.example";


const RP_ORIGIN: &str = "https://ostyr.example";


const ORGANISATION: &str = "123";


const FUTURE: &str = "2999-01-01T00:00:00Z";


const START_ENDPOINT: &str = "/auth/passkey/start";


const FINISH_ENDPOINT: &str = "/auth/passkey/finish";


const HANG_GUARD: Duration = Duration::from_secs(60);


const FIRST_SESSION: u64 = 1_000;


const HOUR_SECONDS: u64 = 3_600;


const TOKEN_TTL: i64 = 3_600;


const FLAGS_GOOD: u8 = 0x05;


const FLAGS_NO_UV: u8 = 0x01;


const COUNTER: [u8; 4] = [0, 0, 0, 1];


const INVALID_ARGUMENT: u8 = 3;


const STATUS_OK: u16 = 200;


const STATUS_CREATED: u16 = 201;


const STATUS_FOUND: u16 = 302;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_ERROR: u16 = 500;


const SECOND_SOURCE: u8 = 2;


const THIRD_SOURCE: u8 = 3;


const FOURTH_SOURCE: u8 = 4;


const POOL: u8 = 4;


const REFUSED_SESSIONS: usize = 5;


const BOTH_SESSIONS: usize = 2;


const ID_BYTES: usize = 32;


const UNKNOWN_FILL: u8 = 7;


const RESERVED_FILL: u8 = 2;


const PLAIN_FILL: u8 = 3;


const NOT_TEXT: u8 = 5;


fn id_of(fill: u8) -> String {
    BASE64URL_NOPAD.encode(&[fill; ID_BYTES])
}


const REFUSED_FINISHES_BEFORE_LOCK: usize = SOURCE_MAX_FAILURES;


const SESSIONS_FOR_REAL_FINISH: usize = 3;


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Patch {
    Good,
    Refused,
    Expired,
    Down,
    Panics,
    NoToken,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    Good,
    OtherOrganisation,
    NoUserVerification,
}


struct Flags {
    patch: Patch,
    read: Read,
    decoy_missing: bool,
    token_fails: bool,
}


struct Zit {
    calls: Mutex<Vec<String>>,
    flags: Mutex<Flags>,
    sessions: AtomicU64,
    issued: Mutex<BTreeMap<String, (String, String)>>,
    deletes: Mutex<Vec<String>>,
    deleted: Condvar,
    token_lock: Mutex<()>,
    token: TokenCell,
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


fn query_value(query: &str, name: &str) -> String {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
        .unwrap_or("")
        .to_owned()
}


fn token_for(nonce: &str) -> Result<String, TestError> {
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let claims = json!({
        "iss": ISSUER,
        "aud": [CLIENT_ID],
        "sub": "user-1",
        "exp": now + TOKEN_TTL,
        "iat": now,
        "nonce": nonce,
        "amr": ["user", "mfa"],
        "urn:zitadel:iam:user:resourceowner:id": ORGANISATION,
        "urn:zitadel:iam:org:project:roles": {"soc-analysts": {ORGANISATION: "acme.example"}},
    });
    make_jwt(&claims).map_err(|error| TestError::from(error.to_string()))
}


fn user_of(request: &HttpRequest) -> String {
    let body: Value = serde_json::from_slice(request.body()).unwrap_or(Value::Null);
    body.pointer("/checks/user/loginName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_end_matches("@acme.example")
        .to_owned()
}


fn session_reply(zit: &Zit) -> Result<HttpResponse, io::Error> {
    let id = zit.sessions.fetch_add(1, Ordering::SeqCst);
    answer(
        STATUS_CREATED,
        &json!({"sessionId": id.to_string(), "sessionToken": "SESSIONTOKEN", "challenges": {"webAuthN": {
            "publicKeyCredentialRequestOptions": {"publicKey": {
                "challenge": CHALLENGE,
                "rpId": RP_ID,
                "timeout": FIRST_SESSION,
                "userVerification": "required",
                "allowCredentials": [{"type": "public-key", "id": CREDENTIAL_ID}],
            }}
        }}}),
        None,
    )
}


fn create_session(zit: &Zit, request: &HttpRequest) -> Result<HttpResponse, io::Error> {
    let name = user_of(request);
    lock(&zit.calls).push(format!("POST /v2/sessions {name}"));
    let missing = lock(&zit.flags).decoy_missing;
    match name.as_str() {
        "decoy" if missing => refusal(STATUS_ERROR, "WEBAU-4G8sw"),
        "alice" | "decoy" => session_reply(zit),
        _ => refusal(STATUS_NOT_FOUND, "QUERY-Dfbg2"),
    }
}


fn patch_session(zit: &Zit) -> Result<HttpResponse, io::Error> {
    let patch = lock(&zit.flags).patch;
    match patch {
        Patch::Good => answer(STATUS_OK, &json!({"sessionToken": "NEWTOKEN", "details": {}}), None),
        Patch::NoToken => answer(STATUS_OK, &json!({"sessionToken": "", "details": {}}), None),
        Patch::Refused => refusal(STATUS_ERROR, "WEBAU-3M9si"),
        Patch::Expired => refusal(STATUS_BAD_REQUEST, "COMMAND-Hkl3d"),
        Patch::Down => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        Patch::Panics => {
            let zero = std::hint::black_box(u16::MIN);
            answer(STATUS_OK / zero, &json!({}), None)
        }
    }
}


fn read_session(zit: &Zit, id: &str) -> Result<HttpResponse, io::Error> {
    let read = lock(&zit.flags).read;
    let organisation = if read == Read::OtherOrganisation { "999" } else { ORGANISATION };
    answer(
        STATUS_OK,
        &json!({"session": {"id": id, "factors": {
            "user": {"verifiedAt": FUTURE, "id": "9", "organizationId": organisation},
            "webAuthN": {"verifiedAt": FUTURE, "userVerified": read != Read::NoUserVerification},
        }}}),
        None,
    )
}


fn stand_in(zit: &Zit, request: HttpRequest) -> Result<HttpResponse, io::Error> {
    let path = request.uri().path().to_owned();
    let query = request.uri().query().unwrap_or("").to_owned();
    let method = request.method().as_str().to_owned();
    if path != "/v2/sessions" || method != "POST" {
        lock(&zit.calls).push(format!("{method} {path}"));
    }
    match (method.as_str(), path.as_str()) {
        ("GET", "/authorize") => {
            let jwt = token_for(&query_value(&query, "nonce")).map_err(|error| io::Error::other(error.to_string()))?;
            let mut issued = lock(&zit.issued);
            let id = format!("V2_{}", issued.len() + 1);
            issued.insert(id.clone(), (query_value(&query, "state"), jwt));
            answer(STATUS_FOUND, &json!({}), Some(&format!("{LOGIN_PREFIX}{id}")))
        }
        ("POST", "/v2/sessions") => create_session(zit, &request),
        ("PATCH", _) => patch_session(zit),
        ("GET", session) => read_session(zit, session.trim_start_matches("/v2/sessions/")),
        ("POST", callback) if callback.starts_with("/v2/oidc/auth_requests/") => {
            let id = callback.trim_start_matches("/v2/oidc/auth_requests/");
            let state = lock(&zit.issued).get(id).map_or_else(String::new, |(state, _)| state.clone());
            let url = format!("https://ostyr.example/auth/oidc/callback?code=CODE_{id}&state={state}");
            answer(STATUS_OK, &json!({"callbackUrl": url}), None)
        }
        ("DELETE", session) => {
            lock(&zit.deletes).push(session.trim_start_matches("/v2/sessions/").to_owned());
            zit.deleted.notify_all();
            answer(STATUS_OK, &json!({}), None)
        }
        _ => answer(STATUS_NOT_FOUND, &json!({}), None),
    }
}


static LOGGING: LazyLock<()> = LazyLock::new(|| {
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(std::io::sink)
        .try_init()
        .inspect_err(|error| tracing::warn!(%error, "a subscriber was already set"))
        .ok();
});


fn new_zit() -> Arc<Zit> {
    LazyLock::force(&LOGGING);
    Arc::new(Zit {
        calls: Mutex::new(Vec::new()),
        flags: Mutex::new(Flags {
            patch: Patch::Good,
            read: Read::Good,
            decoy_missing: false,
            token_fails: false,
        }),
        sessions: AtomicU64::new(FIRST_SESSION),
        issued: Mutex::new(BTreeMap::new()),
        deletes: Mutex::new(Vec::new()),
        deleted: Condvar::new(),
        token_lock: Mutex::new(()),
        token: TokenCell::default(),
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
        rp_id: Some(RP_ID.to_owned()),
        rp_origin: Some(RP_ORIGIN.to_owned()),
        roles_project: None,
    }
}


fn runtime_for(zit: &Arc<Zit>) -> Result<OidcRuntime, TestError> {
    let (calls, tokens, provider) = (zit.clone(), zit.clone(), zit.clone());
    Ok(OidcRuntime {
        zitadel: Some(ZitadelRuntime {
            config: zitadel_config(),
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
            rp_origin: Some(RP_ORIGIN.to_owned()),
            mode: LoginMode::Passkey,
        }),
        fingerprint: "test".to_owned(),
        config: core_auth::oidc::parse_oidc_config(CONFIG_TEXT, "oidc.yaml", &builtin_catalog())?,
        http: Box::new(move |request| {
            let _serial = lock(&provider.token_lock);
            let body = String::from_utf8_lossy(request.body()).into_owned();
            let id = query_value(&body, "code").trim_start_matches("CODE_").to_owned();
            let jwt = lock(&provider.issued).get(&id).map(|(_, jwt)| jwt.clone());
            *lock(&provider.token) = jwt;
            respond(&provider.token, request)
        }),
        resolve: Box::new(|_| Ok(SecretString::from(CLIENT_SECRET))),
        pending: Mutex::new(PendingMap::default()),
        generations: Default::default(),
        refresh: Default::default(),
    })
}


fn no_floor(_runtime: &OidcRuntime, _started: Instant) {}


fn fixture_over(runtime: OidcRuntime) -> Result<Fixture, TestError> {
    LazyLock::force(&LOGGING);
    fixture_with(move |state| {
        Ok(ApiState {
            oidc: ArcSwapOption::from_pointee(runtime),
            passkey_floor: no_floor,
            ..state
        })
    })
}


fn passkey_fixture(zit: &Arc<Zit>) -> Result<Fixture, TestError> {
    fixture_over(runtime_for(zit)?)
}


fn calls_of(zit: &Zit) -> Vec<String> {
    lock(&zit.calls).clone()
}


fn clear_calls(zit: &Zit) {
    lock(&zit.calls).clear();
}


fn set_patch(zit: &Zit, patch: Patch) {
    lock(&zit.flags).patch = patch;
}


fn assertion_with(challenge: &str, origin: &str, flags: u8, rp_id: &str) -> Value {
    let mut authenticator = Sha256::digest(rp_id.as_bytes()).to_vec();
    authenticator.push(flags);
    authenticator.extend_from_slice(&COUNTER);
    let client_data = json!({"type": "webauthn.get", "challenge": challenge, "origin": origin, "crossOrigin": false});
    json!({"id": CREDENTIAL_ID, "rawId": CREDENTIAL_ID, "type": "public-key", "response": {
        "authenticatorData": BASE64URL_NOPAD.encode(&authenticator),
        "clientDataJSON": BASE64URL_NOPAD.encode(client_data.to_string().as_bytes()),
        "signature": BASE64URL_NOPAD.encode(b"signature-bytes"),
        "userHandle": "dXNlcg",
    }})
}


fn good_assertion() -> Value {
    assertion_with(CHALLENGE, RP_ORIGIN, FLAGS_GOOD, RP_ID)
}


async fn start_as(router: &Router, offset: u8, name: &str) -> Result<AxumResponse<Body>, TestError> {
    let body = json!({"username": name}).to_string();
    send_from(router, client(offset), request("POST", START_ENDPOINT, None, Body::from(body))?).await
}


async fn start_id(fx: &Fixture, offset: u8, name: &str) -> Result<String, TestError> {
    let response = start_as(&fx.router, offset, name).await?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(body_json(response)
        .await?
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or("no challenge id")?
        .to_owned())
}


async fn finish_body(fx: &Fixture, offset: u8, body: String) -> Result<AxumResponse<Body>, TestError> {
    send_from(&fx.router, client(offset), request("POST", FINISH_ENDPOINT, None, Body::from(body))?).await
}


async fn finish_with(fx: &Fixture, offset: u8, id: &str, response: &Value) -> Result<AxumResponse<Body>, TestError> {
    finish_body(fx, offset, json!({"challenge_id": id, "response": response}).to_string()).await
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


fn reasons(fx: &Fixture) -> Result<Vec<String>, TestError> {
    Ok(audit_lines(fx)?
        .iter()
        .filter(|line| line.get("action") == Some(&json!("auth.login")))
        .filter_map(|line| line.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn held(fx: &Fixture) -> usize {
    lock_ceremonies(&fx.state).len()
}


fn attempt_keys(fx: &Fixture) -> Vec<String> {
    core_api::state::lock_auth(&fx.state).attempts.keys().cloned().collect()
}


fn pending_len(fx: &Fixture) -> Result<usize, TestError> {
    let runtime = fx.state.oidc.load_full().ok_or("no runtime")?;
    let count = lock(&runtime.pending).len();
    Ok(count)
}


fn live_runtime(fx: &Fixture) -> Result<Arc<OidcRuntime>, TestError> {
    fx.state.oidc.load_full().ok_or_else(|| TestError::from("no runtime"))
}


fn deletes_of(zit: &Zit) -> Vec<String> {
    lock(&zit.deletes).clone()
}


fn wait_deletes(zit: &Zit, count: usize) -> Vec<String> {
    let guard = lock(&zit.deletes);
    let (done, _) = zit
        .deleted
        .wait_timeout_while(guard, HANG_GUARD, |found| found.len() < count)
        .unwrap_or_else(PoisonError::into_inner);
    let mut found = done.clone();
    found.sort();
    found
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


fn in_an_hour() -> OffsetDateTime {
    OffsetDateTime::now_utc() + Duration::from_secs(HOUR_SECONDS)
}


fn long_ago() -> OffsetDateTime {
    OffsetDateTime::now_utc() - Duration::from_secs(HOUR_SECONDS)
}


fn the_one_401(shape: &Shape) -> bool {
    shape.status == StatusCode::UNAUTHORIZED && shape.body.pointer("/error/code") == Some(&json!("invalid_credentials"))
}


#[tokio::test]
async fn a_good_passkey_login_settles_through_zitadel_and_keeps_its_session() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "alice").await?;
    assert_eq!(id.len(), ID_ENCODED_LEN);
    clear_calls(&zit);
    let response = finish_with(&fx, 1, &id, &good_assertion()).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let reply = body_json(response).await?;
    let token = reply.get("token").and_then(Value::as_str).ok_or("no token")?;
    assert_eq!(reply.get("token_type"), Some(&json!("Bearer")));
    assert_eq!(
        calls_of(&zit),
        ["PATCH /v2/sessions/1000", "GET /v2/sessions/1000", "POST /v2/oidc/auth_requests/V2_1"]
    );
    assert!(deletes_of(&zit).iter().all(|session| session != "1000"));
    assert_eq!(held(&fx), 0);
    assert_eq!(pending_len(&fx)?, 0);
    let me = send_from(&fx.router, client(1), request("GET", "/auth/me", Some(token), Body::empty())?).await?;
    assert_eq!(me.status(), StatusCode::OK);
    assert_eq!(body_json(me).await?.get("username"), Some(&json!("oidc:user-1")));
    assert!(attempt_keys(&fx).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_finish_is_single_use_and_a_replay_is_the_one_401_without_a_call() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "alice").await?;
    assert_eq!(finish_with(&fx, 1, &id, &good_assertion()).await?.status(), StatusCode::OK);
    clear_calls(&zit);
    let replay = shape(finish_with(&fx, 1, &id, &good_assertion()).await?).await?;
    assert!(the_one_401(&replay));
    assert!(calls_of(&zit).is_empty());
    assert_eq!(reasons(&fx)?.last().map(String::as_str), Some("expired"));
    Ok(())
}


#[tokio::test]
async fn the_entry_is_taken_before_any_check_so_a_refused_finish_burns_the_ceremony() -> TestResult {
    let zit = new_zit();
    set_patch(&zit, Patch::Refused);
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "alice").await?;
    assert_eq!(held(&fx), 1);
    let refused = shape(finish_with(&fx, 1, &id, &good_assertion()).await?).await?;
    assert!(the_one_401(&refused));
    assert_eq!(held(&fx), 0);
    assert_eq!(pending_len(&fx)?, 0);
    set_patch(&zit, Patch::Good);
    assert!(the_one_401(&shape(finish_with(&fx, 1, &id, &good_assertion()).await?).await?));
    assert_eq!(deletes_of(&zit), ["1000"]);
    assert_eq!(reasons(&fx)?.iter().filter(|reason| reason.as_str() == "assertion_refused").count(), 1);
    Ok(())
}


#[tokio::test]
async fn a_refused_finish_counts_the_source_only_never_an_account_key() -> TestResult {
    let zit = new_zit();
    set_patch(&zit, Patch::Refused);
    let fx = passkey_fixture(&zit)?;
    for _ in 0..SESSIONS_FOR_REAL_FINISH {
        let id = start_id(&fx, 1, "alice").await?;
        assert!(the_one_401(&shape(finish_with(&fx, 1, &id, &good_assertion()).await?).await?));
    }
    let keys = attempt_keys(&fx);
    assert!(keys.iter().any(|key| key == &source_key("127.0.0.2")));
    assert!(keys.iter().all(|key| key.starts_with("source:")), "{keys:?}");
    Ok(())
}


#[tokio::test]
async fn a_source_that_keeps_failing_is_locked_at_the_finish_before_any_call() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let unknown = id_of(UNKNOWN_FILL);
    for _ in 0..REFUSED_FINISHES_BEFORE_LOCK {
        assert!(the_one_401(&shape(finish_with(&fx, 1, &unknown, &good_assertion()).await?).await?));
    }
    clear_calls(&zit);
    let locked = finish_with(&fx, 1, &unknown, &good_assertion()).await?;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(calls_of(&zit).is_empty());
    assert_eq!(reasons(&fx)?.last().map(String::as_str), Some("locked"));
    Ok(())
}


#[tokio::test]
async fn a_decoy_finish_costs_the_same_calls_and_replies_the_same_bytes_as_a_real_one() -> TestResult {
    let zit = new_zit();
    set_patch(&zit, Patch::Refused);
    let fx = passkey_fixture(&zit)?;
    let real_id = start_id(&fx, 1, "alice").await?;
    let decoy_id = start_id(&fx, SECOND_SOURCE, "ghost").await?;
    clear_calls(&zit);
    let real = shape(finish_with(&fx, 1, &real_id, &good_assertion()).await?).await?;
    let real_calls = calls_of(&zit);
    clear_calls(&zit);
    let decoy = shape(finish_with(&fx, SECOND_SOURCE, &decoy_id, &good_assertion()).await?).await?;
    let decoy_calls = calls_of(&zit);
    assert!(the_one_401(&real));
    assert_eq!(real, decoy);
    assert_eq!(real_calls, ["PATCH /v2/sessions/1000", "DELETE /v2/sessions/1000"]);
    assert_eq!(decoy_calls, ["PATCH /v2/sessions/1001", "DELETE /v2/sessions/1001"]);
    assert_eq!(deletes_of(&zit).len(), BOTH_SESSIONS);
    Ok(())
}


#[tokio::test]
async fn a_decoy_that_accepts_the_assertion_is_counted_deleted_and_refused() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let decoy_id = start_id(&fx, 1, "ghost").await?;
    clear_calls(&zit);
    let reply = shape(finish_with(&fx, 1, &decoy_id, &good_assertion()).await?).await?;
    assert!(the_one_401(&reply));
    assert_eq!(fx.state.zitadel_decoy_misses.load(Ordering::SeqCst), 1);
    assert!(calls_of(&zit).iter().any(|call| call == "PATCH /v2/sessions/1000"));
    assert_eq!(deletes_of(&zit), ["1000"]);
    assert!(attempt_keys(&fx).iter().all(|key| key.starts_with("source:")));
    Ok(())
}


#[tokio::test]
async fn a_decoy_that_was_missing_at_start_sends_nothing_and_is_the_same_401() -> TestResult {
    let zit = new_zit();
    lock(&zit.flags).decoy_missing = true;
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "ghost").await?;
    clear_calls(&zit);
    let reply = shape(finish_with(&fx, 1, &id, &good_assertion()).await?).await?;
    assert!(the_one_401(&reply));
    assert!(calls_of(&zit).is_empty());
    assert_eq!(pending_len(&fx)?, 0);
    assert_eq!(held(&fx), 0);
    Ok(())
}


#[tokio::test]
async fn a_forged_assertion_is_refused_before_any_patch_for_real_and_decoy_entries() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let forged = [
        assertion_with("another-challenge", RP_ORIGIN, FLAGS_GOOD, RP_ID),
        assertion_with(CHALLENGE, "https://evil.example", FLAGS_GOOD, RP_ID),
        assertion_with(CHALLENGE, RP_ORIGIN, FLAGS_NO_UV, RP_ID),
        assertion_with(CHALLENGE, RP_ORIGIN, FLAGS_GOOD, "other.example"),
        json!("not an object"),
    ];
    for (index, assertion) in forged.iter().enumerate() {
        for name in ["alice", "ghost"] {
            let id = start_id(&fx, u8::try_from(index)? + 1, name).await?;
            clear_calls(&zit);
            assert!(the_one_401(
                &shape(finish_with(&fx, u8::try_from(index)? + 1, &id, assertion).await?).await?
            ));
            assert!(calls_of(&zit).iter().all(|call| call.starts_with("DELETE")), "{index} {name}");
        }
    }
    assert_eq!(deletes_of(&zit).len(), forged.len() * BOTH_SESSIONS);
    assert_eq!(pending_len(&fx)?, 0);
    Ok(())
}


#[tokio::test]
async fn a_full_pool_or_a_held_slot_refuses_the_finish_and_leaves_the_entry() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "alice").await?;
    clear_calls(&zit);
    let slots: Vec<_> = (0..POOL)
        .map(|index| {
            let peer: IpAddr = format!("127.0.1.{index}").parse()?;
            Ok::<_, TestError>(admit_zitadel(&fx.state, "held", peer, &peer.to_string()))
        })
        .collect::<Result<_, _>>()?;
    assert!(slots.iter().all(Result::is_ok));
    let busy = finish_with(&fx, 1, &id, &good_assertion()).await?;
    assert_eq!(busy.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(calls_of(&zit).is_empty());
    assert_eq!(held(&fx), 1);
    drop(slots);
    assert_eq!(finish_with(&fx, 1, &id, &good_assertion()).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn an_entry_waits_in_the_map_while_its_source_slot_is_held() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "alice").await?;
    let slot = admit_zitadel(&fx.state, "held", "127.0.0.2".parse::<IpAddr>()?, "127.0.0.2");
    assert!(slot.is_ok());
    let refused = finish_with(&fx, 1, &id, &good_assertion()).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(held(&fx), 1);
    drop(slot);
    assert_eq!(finish_with(&fx, 1, &id, &good_assertion()).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn an_expired_entry_is_the_401_expired_and_its_session_is_deleted() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let runtime = live_runtime(&fx)?;
    let id = id_of(1);
    lock_ceremonies(&fx.state).insert(id.clone(), entry(&runtime, "127.0.0.2", Some("777"), long_ago()));
    let reply = shape(finish_with(&fx, 1, &id, &good_assertion()).await?).await?;
    assert!(the_one_401(&reply));
    assert_eq!(wait_deletes(&zit, 1), ["777"]);
    assert_eq!(reasons(&fx)?, ["expired"]);
    assert!(calls_of(&zit).iter().all(|call| !call.starts_with("PATCH")));
    assert!(attempt_keys(&fx).iter().any(|key| key == &source_key("127.0.0.2")));
    Ok(())
}


#[tokio::test]
async fn a_finish_after_a_reload_is_the_401_reloaded_and_its_session_is_deleted() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "alice").await?;
    fx.state.oidc.store(Some(Arc::new(runtime_for(&zit)?)));
    clear_calls(&zit);
    let reply = shape(finish_with(&fx, 1, &id, &good_assertion()).await?).await?;
    assert!(the_one_401(&reply));
    assert_eq!(wait_deletes(&zit, 1), ["1000"]);
    assert_eq!(reasons(&fx)?.last().map(String::as_str), Some("reloaded"));
    assert!(calls_of(&zit).iter().all(|call| !call.starts_with("PATCH")));
    Ok(())
}


#[tokio::test]
async fn the_entry_of_another_start_cannot_be_reached_with_a_guessed_or_malformed_id() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "alice").await?;
    clear_calls(&zit);
    let runtime = live_runtime(&fx)?;
    let long = "A".repeat(ID_ENCODED_LEN + 1);
    let spaced = format!("{} ", "A".repeat(ID_ENCODED_LEN - 1));
    let plus = format!("{}+", "A".repeat(ID_ENCODED_LEN - 1));
    let unstored = "A".repeat(ID_ENCODED_LEN);
    let malformed = ["short", long.as_str(), spaced.as_str(), plus.as_str()];
    for key in malformed {
        lock_ceremonies(&fx.state).insert(key.to_owned(), entry(&runtime, "127.0.0.3", Some("777"), in_an_hour()));
    }
    for wrong in ["", unstored.as_str(), "short", long.as_str(), spaced.as_str(), plus.as_str()] {
        assert!(
            the_one_401(&shape(finish_with(&fx, SECOND_SOURCE, wrong, &good_assertion()).await?).await?),
            "{wrong}"
        );
    }
    assert!(malformed.iter().all(|key| lock_ceremonies(&fx.state).contains_key(*key)));
    assert!(lock_ceremonies(&fx.state).contains_key(&id));
    assert_eq!(held(&fx), 1 + malformed.len());
    assert!(calls_of(&zit).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_bad_body_is_a_400_before_admission_and_without_a_call() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "alice").await?;
    clear_calls(&zit);
    let assertion = good_assertion();
    for body in [
        json!({}).to_string(),
        json!({"challenge_id": id}).to_string(),
        json!({"response": assertion}).to_string(),
        json!({"challenge_id": id, "response": assertion, "extra": 1}).to_string(),
        json!({"challenge_id": NOT_TEXT, "response": assertion}).to_string(),
        "not json".to_owned(),
    ] {
        assert_eq!(finish_body(&fx, 1, body.clone()).await?.status(), StatusCode::BAD_REQUEST, "{body}");
    }
    assert!(calls_of(&zit).is_empty());
    assert_eq!(held(&fx), 1);
    Ok(())
}


#[tokio::test]
async fn the_finish_is_unavailable_unless_passkey_mode_with_a_relying_party() -> TestResult {
    let zit = new_zit();
    let mut runtime = runtime_for(&zit)?;
    if let Some(zitadel) = runtime.zitadel.as_mut() {
        zitadel.mode = LoginMode::Password;
    }
    let fx = fixture_over(runtime)?;
    let id = id_of(1);
    let response = finish_with(&fx, 1, &id, &good_assertion()).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(response).await?.pointer("/error/code"), Some(&json!("passkeys_unavailable")));
    assert!(calls_of(&zit).is_empty());
    Ok(())
}


#[tokio::test]
async fn zitadel_refusals_of_the_session_are_the_same_401_and_an_outage_is_the_503() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    lock(&zit.flags).read = Read::OtherOrganisation;
    let id = start_id(&fx, 1, "alice").await?;
    assert!(the_one_401(&shape(finish_with(&fx, 1, &id, &good_assertion()).await?).await?));
    lock(&zit.flags).read = Read::NoUserVerification;
    let second = start_id(&fx, SECOND_SOURCE, "alice").await?;
    assert!(the_one_401(
        &shape(finish_with(&fx, SECOND_SOURCE, &second, &good_assertion()).await?).await?
    ));
    lock(&zit.flags).read = Read::Good;
    set_patch(&zit, Patch::Expired);
    let third = start_id(&fx, THIRD_SOURCE, "alice").await?;
    assert!(the_one_401(
        &shape(finish_with(&fx, THIRD_SOURCE, &third, &good_assertion()).await?).await?
    ));
    assert!(!fx.state.zitadel_down.load(Ordering::SeqCst));
    for patch in [Patch::Down, Patch::NoToken] {
        set_patch(&zit, patch);
        let offset = FOURTH_SOURCE + u8::from(patch == Patch::NoToken);
        let fourth = start_id(&fx, offset, "alice").await?;
        let outage = finish_with(&fx, offset, &fourth, &good_assertion()).await?;
        assert_eq!(outage.status(), StatusCode::SERVICE_UNAVAILABLE, "{patch:?}");
        assert_eq!(
            body_json(outage).await?.pointer("/error/code"),
            Some(&json!("identity_provider_unavailable"))
        );
    }
    assert_eq!(deletes_of(&zit).len(), REFUSED_SESSIONS);
    assert!(attempt_keys(&fx).iter().all(|key| key.starts_with("source:")));
    Ok(())
}


#[tokio::test]
async fn a_token_file_that_cannot_be_read_is_the_503_and_a_panicking_worker_a_500() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let id = start_id(&fx, 1, "alice").await?;
    lock(&zit.flags).token_fails = true;
    assert_eq!(
        finish_with(&fx, 1, &id, &good_assertion()).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    lock(&zit.flags).token_fails = false;
    let second = start_id(&fx, SECOND_SOURCE, "alice").await?;
    set_patch(&zit, Patch::Panics);
    assert_eq!(
        finish_with(&fx, SECOND_SOURCE, &second, &good_assertion()).await?.status(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    Ok(())
}


#[tokio::test]
async fn expired_never_finished_ceremonies_count_one_source_failure_each_at_the_next_start() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let runtime = live_runtime(&fx)?;
    let other = Arc::new(runtime_for(&zit)?);
    {
        let mut map = lock_ceremonies(&fx.state);
        map.insert("old".to_owned(), entry(&runtime, "10.0.0.1", Some("5"), long_ago()));
        map.insert("swapped".to_owned(), entry(&other, "10.0.0.2", Some("6"), in_an_hour()));
        map.insert(
            "reserved".to_owned(),
            Ceremony {
                runtime: runtime.clone(),
                source: "10.0.0.3".to_owned(),
                expires: long_ago(),
                stage: Stage::Reserved,
            },
        );
    }
    assert_eq!(start_as(&fx.router, 1, "alice").await?.status(), StatusCode::OK);
    let keys = attempt_keys(&fx);
    assert!(keys.iter().any(|key| key == &source_key("10.0.0.1")));
    assert!(!keys.iter().any(|key| key == &source_key("10.0.0.2") || key == &source_key("10.0.0.3")));
    Ok(())
}


#[test]
fn twenty_starts_given_up_from_one_house_write_the_line_of_its_lock() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let runtime = live_runtime(&fx)?;
    let given_up = |count: usize| (0..count).map(|_| entry(&runtime, "10.0.0.1", None, long_ago())).collect::<Vec<_>>();
    let now = OffsetDateTime::now_utc();
    let almost = captured(|| expire_stale(&fx.state, "r", given_up(SOURCE_MAX_FAILURES - 1), now));
    assert!(locked_lines(&almost)?.is_empty());
    let last = captured(|| expire_stale(&fx.state, "r", given_up(1), now));
    assert_eq!(locked_lines(&last)?, [warned("source", "10.0.0.1")]);
    Ok(())
}


fn raw(value: &Value) -> Result<Box<RawValue>, TestError> {
    Ok(RawValue::from_string(value.to_string())?)
}


#[tokio::test]
async fn the_worker_function_refuses_without_a_runtime_without_zitadel_and_for_a_reservation() -> TestResult {
    let zit = new_zit();
    let fx = passkey_fixture(&zit)?;
    let runtime = live_runtime(&fx)?;
    let response = raw(&good_assertion())?;
    let (reserved, plain) = (id_of(RESERVED_FILL), id_of(PLAIN_FILL));
    let mut plain_runtime = runtime_for(&zit)?;
    plain_runtime.zitadel = None;
    let bare = Arc::new(plain_runtime);
    {
        let mut map = lock_ceremonies(&fx.state);
        map.insert(
            reserved.clone(),
            Ceremony {
                runtime: runtime.clone(),
                source: "s".to_owned(),
                expires: in_an_hour(),
                stage: Stage::Reserved,
            },
        );
    }
    let outcome = run_finish(&fx.state, "r1", "127.0.0.2", (&reserved, &response));
    assert!(outcome.is_err());
    fx.state.oidc.store(Some(bare.clone()));
    lock_ceremonies(&fx.state).insert(plain.clone(), entry(&bare, "s", Some("9"), in_an_hour()));
    let unauthorised = run_finish(&fx.state, "r2", "127.0.0.2", (&plain, &response));
    assert!(unauthorised.is_err());
    fx.state.oidc.store(None);
    lock_ceremonies(&fx.state).insert(plain.clone(), entry(&bare, "s", Some("9"), in_an_hour()));
    assert!(run_finish(&fx.state, "r3", "127.0.0.2", (&plain, &response)).is_err());
    assert!(reasons(&fx)?.iter().any(|reason| reason == "reloaded"));
    Ok(())
}


#[tokio::test]
async fn without_zitadel_the_finish_is_the_local_flow() -> TestResult {
    let fx = fixture::fixture()?;
    let id = id_of(1);
    let response = finish_with(&fx, 1, &id, &good_assertion()).await?;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let token = login_token(&fx.router).await?;
    assert_eq!(call(&fx.router, "GET", "/auth/me", Some(&token)).await?.status(), StatusCode::OK);
    assert!(fx.dir.path().exists());
    Ok(())
}
