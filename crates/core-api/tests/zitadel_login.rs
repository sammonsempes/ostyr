#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use core_api::zitadel_login::{
    auth_request_id, bare_https_origin, check_config, classify, create_session, decoy_check, delete_counted, header_value, is_digits, is_error_id,
    is_tenant_name, is_visible_text, login_prefix, open_auth_request, read_callback, read_token, session_refusal, verified_since, zitadel_call,
    zitadel_login, CallLimits, Credentials, Factor, Granted, LoginMode, ZitadelConfig, ZitadelError, ZitadelRuntime, AUTHORIZE_LIMITS,
    CALLBACK_LIMITS, KNOWN_REFUSAL_IDS, LOGIN_SESSION_LIFETIME_SECONDS, MACHINE_USER_ID, NO_PASSWORD_ID, PASSWORD_WRONG_ID, SECOND_FACTOR_IDS,
    SESSION_CREATE_LIMITS, SESSION_DELETE_LIMITS, SESSION_LIFETIME_SECONDS, SESSION_READ_LIMITS, USER_INACTIVE_ID,
};
use core_auth::error::OidcDenial;
use core_auth::oidc::{parse_oidc_config, KeyRefreshGate, OidcConfig, OidcContext};
use core_auth::random::os_random;
use core_auth::rbac::builtin_catalog;
use core_auth::types::PendingMap;
use logging::capture_dispatch;
use openidconnect::http::{HeaderValue, Method, Request, Response, StatusCode};
use openidconnect::{HttpRequest, HttpResponse};
use secrecy::SecretString;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{spawn, JoinHandle};
use std::time::Duration;
use tempfile::tempdir;
use time::{Duration as TimeDuration, OffsetDateTime};
use tracing::dispatcher::with_default;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::{TestError, TestResult};


const OIDC_TEXT: &str = "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\nrole_map:\n  soc-analysts: [analyst]\n";


const FOUR: u64 = 4;


const STATUS_OK: u16 = 200;


const STATUS_CREATED: u16 = 201;


const STATUS_FOUND: u16 = 302;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_UNAUTHORISED: u16 = 401;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_ERROR: u16 = 500;


const STATUS_UNAVAILABLE: u16 = 503;


const CALLS_BEFORE_DELETE: usize = 4;


const INDEX_READ: usize = 2;


const INDEX_CALLBACK: usize = 3;


const INDEX_DELETE: usize = 4;


const TWO_LOGINS: usize = 2;


const AUTHORIZE_AND_CREATE: usize = 2;


const LATER_SECONDS: i64 = 2;


const ID_MAX: usize = 32;


const TEXT_MAX: usize = 8;


const GRPC_INVALID: u8 = 3;


const TENANT_OVER: usize = 64;


#[cfg(unix)]
const OVER_PRIVATE_CAP: usize = 70_000;


const DRAIN_BYTES: usize = 16;


const STATE_MIN: usize = 16;


const NOT_TEXT: u32 = 12;


const OVER_TEXT: usize = 5000;


const OUTCOME_COUNT: usize = 5;


const EMPTY_OBJECT: &[u8] = b"{}";


const LOGIN_PREFIX: &str = "https://login.example/login/login?authRequest=";


const LOGIN_TOKEN: &str = "LOGINCLIENTTOKEN";


const PASSWORD: &str = "PASSWORDMARKER";


const TOTP_CODE: &str = "TOTPMARKER";


const SESSION_TOKEN: &str = "SESSIONTOKENMARKER";


const SESSION_ID: &str = "555";


const REQUEST_ID: &str = "V2_77";


const ORGANISATION: &str = "123";


const FRESH: &str = "1970-01-01T01:00:01Z";


const STALE: &str = "1970-01-01T00:59:59Z";


const HOUR: i64 = 3600;


const SMALL_CAP: u64 = 100;


const DEADLINE: Duration = Duration::from_millis(300);


const HANG_GUARD: Duration = Duration::from_secs(60);


const FILL_BYTE: u8 = b'a';


const BODY_BYTES: usize = 200;


#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    query: String,
    authorization: Option<String>,
    body: String,
    limits: CallLimits,
}


#[derive(Debug, Clone)]
enum Canned {
    Reply { status: u16, body: String, location: Option<String> },
    Fail,
}


struct Standin {
    calls: Mutex<Vec<Seen>>,
    overrides: Mutex<BTreeMap<String, Canned>>,
    state: Mutex<String>,
}


const ISSUER: &str = "https://idp.example";


fn discovery(request: HttpRequest) -> Result<HttpResponse, io::Error> {
    let metadata = json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/authorize"),
        "token_endpoint": format!("{ISSUER}/token"),
        "jwks_uri": format!("{ISSUER}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
    });
    match request.uri().path() {
        "/.well-known/openid-configuration" => reply(STATUS_OK, &metadata.to_string(), None),
        "/jwks" => reply(STATUS_OK, &json!({"keys": []}).to_string(), None),
        _ => reply(STATUS_ERROR, "{}", None),
    }
}


fn lock<Value>(mutex: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn reply(status: u16, body: &str, location: Option<&str>) -> Result<HttpResponse, io::Error> {
    let builder = Response::builder().status(status);
    let located = location.iter().fold(builder, |built, value| built.header("location", *value));
    located.body(body.as_bytes().to_vec()).map_err(io::Error::other)
}


fn session_body(totp: &str, organisation: &str) -> String {
    json!({"session": {"id": SESSION_ID, "factors": {
        "user": {"verifiedAt": FRESH, "id": "9", "loginName": "alice", "organizationId": organisation},
        "password": {"verifiedAt": FRESH},
        "totp": {"verifiedAt": totp},
    }}})
    .to_string()
}


fn default_reply(standin: &Standin, seen: &Seen) -> Result<HttpResponse, io::Error> {
    match (seen.method.as_str(), seen.path.as_str()) {
        ("GET", "/authorize") => reply(STATUS_FOUND, "", Some(&format!("{LOGIN_PREFIX}{REQUEST_ID}"))),
        ("POST", "/v2/sessions") => reply(
            STATUS_CREATED,
            &json!({"sessionId": SESSION_ID, "sessionToken": SESSION_TOKEN}).to_string(),
            None,
        ),
        ("GET", "/v2/sessions/555") => reply(STATUS_OK, &session_body(FRESH, ORGANISATION), None),
        ("POST", "/v2/oidc/auth_requests/V2_77") => {
            let state = lock(&standin.state).clone();
            let url = format!("https://ostyr.example/auth/oidc/callback?code=THECODE&state={state}");
            reply(STATUS_OK, &json!({"callbackUrl": url}).to_string(), None)
        }
        ("DELETE", "/v2/sessions/555") => reply(STATUS_OK, "{}", None),
        _ => reply(STATUS_NOT_FOUND, "{}", None),
    }
}


fn handle(standin: &Standin, request: HttpRequest, limits: CallLimits) -> Result<HttpResponse, io::Error> {
    let seen = Seen {
        method: request.method().to_string(),
        path: request.uri().path().to_owned(),
        query: request.uri().query().unwrap_or("").to_owned(),
        authorization: request
            .headers()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        body: String::from_utf8_lossy(request.body()).into_owned(),
        limits,
    };
    lock(&standin.calls).push(seen.clone());
    if seen.path == "/authorize" {
        let state = seen
            .query
            .split('&')
            .find_map(|pair| pair.strip_prefix("state="))
            .unwrap_or("")
            .to_owned();
        *lock(&standin.state) = state;
    }
    let key = format!("{} {}", seen.method, seen.path);
    let canned = lock(&standin.overrides).get(&key).cloned();
    match canned {
        Some(Canned::Reply { status, body, location }) => reply(status, &body, location.as_deref()),
        Some(Canned::Fail) => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        None => default_reply(standin, &seen),
    }
}


fn standin() -> Arc<Standin> {
    Arc::new(Standin {
        calls: Mutex::new(Vec::new()),
        overrides: Mutex::new(BTreeMap::new()),
        state: Mutex::new(String::new()),
    })
}


fn override_with(standin: &Standin, key: &str, status: u16, body: &str) {
    lock(&standin.overrides).insert(
        key.to_owned(),
        Canned::Reply {
            status,
            body: body.to_owned(),
            location: None,
        },
    );
}


fn override_failure(standin: &Standin, key: &str) {
    lock(&standin.overrides).insert(key.to_owned(), Canned::Fail);
}


fn zitadel_config() -> ZitadelConfig {
    ZitadelConfig {
        base_url: "https://idp.example".to_owned(),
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


fn runtime_with(standin: &Arc<Standin>, token: fn() -> Result<SecretString, ZitadelError>) -> ZitadelRuntime {
    let shared = standin.clone();
    ZitadelRuntime {
        config: zitadel_config(),
        origin: "https://idp.example".to_owned(),
        login_prefix: LOGIN_PREFIX.to_owned(),
        http: Box::new(move |request, limits| handle(&shared, request, limits)),
        token: Box::new(token),
        delete_failures: Default::default(),
        unknown_refusals: Default::default(),
        fingerprint: "test".to_owned(),
        rp_origin: None,
        mode: LoginMode::Password,
    }
}


fn good_token() -> Result<SecretString, ZitadelError> {
    Ok(SecretString::from(LOGIN_TOKEN))
}


fn runtime(standin: &Arc<Standin>) -> ZitadelRuntime {
    runtime_with(standin, good_token)
}


fn oidc_config() -> Result<OidcConfig, TestError> {
    Ok(parse_oidc_config(OIDC_TEXT, "oidc.yaml", &builtin_catalog())?)
}


fn now() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + TimeDuration::seconds(HOUR)
}


fn credentials<'a>(password: &'a SecretString, code: &'a SecretString) -> Credentials<'a> {
    Credentials {
        username: "alice",
        password,
        code,
    }
}


fn full_flow(runtime: &ZitadelRuntime) -> Result<Result<Granted<'_>, ZitadelError>, TestError> {
    let config = oidc_config()?;
    let http = discovery;
    let resolve = |_: &core_config::secret::SecretRef| Ok(SecretString::from("test-secret"));
    let gate = KeyRefreshGate::default();
    let context = OidcContext {
        config: &config,
        http: &http,
        resolve: &resolve,
        refresh: &gate,
    };
    let mut pending = PendingMap::new();
    let password = SecretString::from(PASSWORD);
    let code = SecretString::from(TOTP_CODE);
    let opened = open_auth_request(runtime, &context, &mut pending, now(), (os_random, "203.0.113.9"));
    Ok(opened.and_then(|request| zitadel_login(runtime, &config, &request, &credentials(&password, &code), (now(), "203.0.113.9"))))
}


fn failure_of(runtime: &ZitadelRuntime) -> Result<Option<ZitadelError>, TestError> {
    Ok(full_flow(runtime)?.err())
}


fn requests(standin: &Standin) -> Vec<String> {
    lock(&standin.calls).iter().map(|seen| format!("{} {}", seen.method, seen.path)).collect()
}


fn seen_at(standin: &Standin, index: usize) -> Result<Seen, TestError> {
    Ok(lock(&standin.calls).get(index).cloned().ok_or("no such call")?)
}


const HAPPY_SEQUENCE: [&str; 5] = [
    "GET /authorize",
    "POST /v2/sessions",
    "GET /v2/sessions/555",
    "POST /v2/oidc/auth_requests/V2_77",
    "DELETE /v2/sessions/555",
];


#[test]
fn a_good_login_returns_the_code_and_state_and_deletes_its_session() -> TestResult {
    let standin = standin();
    let runtime = runtime(&standin);
    let granted = full_flow(&runtime)?.map_err(|error| error.to_string())?;
    assert_eq!(
        requests(&standin),
        HAPPY_SEQUENCE.iter().take(CALLS_BEFORE_DELETE).copied().collect::<Vec<_>>()
    );
    let callback = &granted.callback;
    assert_eq!(callback.state, *lock(&standin.state));
    assert_eq!(callback.source, "203.0.113.9");
    assert_eq!(secrecy::ExposeSecret::expose_secret(&callback.code), "THECODE");
    assert!(callback.state.len() > STATE_MIN);
    let authorize = seen_at(&standin, 0)?;
    assert_eq!(authorize.authorization, None);
    assert!(authorize.query.contains("urn%3Azitadel%3Aiam%3Aorg%3Aid%3A123"), "{}", authorize.query);
    assert!(authorize.query.contains("code_challenge_method=S256"));
    assert_eq!(authorize.limits, AUTHORIZE_LIMITS);
    let created = seen_at(&standin, 1)?;
    assert_eq!(created.authorization.as_deref(), Some(format!("Bearer {LOGIN_TOKEN}").as_str()));
    assert_eq!(created.limits, SESSION_CREATE_LIMITS);
    let body: Value = serde_json::from_str(&created.body)?;
    assert_eq!(
        body,
        json!({"checks": {"user": {"loginName": "alice"}, "password": {"password": PASSWORD}, "totp": {"code": TOTP_CODE}},
               "lifetime": format!("{LOGIN_SESSION_LIFETIME_SECONDS}s")})
    );
    assert_eq!(body.get("lifetime").and_then(Value::as_str), Some("28860s"));
    assert_eq!(seen_at(&standin, INDEX_READ)?.limits, SESSION_READ_LIMITS);
    let callback_call = seen_at(&standin, INDEX_CALLBACK)?;
    assert_eq!(callback_call.limits, CALLBACK_LIMITS);
    let callback_body: Value = serde_json::from_str(&callback_call.body)?;
    assert_eq!(
        callback_body,
        json!({"session": {"sessionId": SESSION_ID, "sessionToken": SESSION_TOKEN}})
    );
    drop(granted);
    assert_eq!(requests(&standin), HAPPY_SEQUENCE);
    assert_eq!(seen_at(&standin, INDEX_DELETE)?.limits, SESSION_DELETE_LIMITS);
    assert_eq!(runtime.delete_failures.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn a_session_token_is_never_reused_across_two_logins() -> TestResult {
    let standin = standin();
    let runtime = runtime(&standin);
    full_flow(&runtime)?.map_err(|error| error.to_string())?;
    full_flow(&runtime)?.map_err(|error| error.to_string())?;
    let creations = requests(&standin).iter().filter(|line| line.as_str() == "POST /v2/sessions").count();
    let deletions = requests(&standin)
        .iter()
        .filter(|line| line.as_str() == "DELETE /v2/sessions/555")
        .count();
    assert_eq!((creations, deletions), (TWO_LOGINS, TWO_LOGINS));
    Ok(())
}


#[test]
fn a_redirect_that_is_not_the_configured_login_page_is_refused() -> TestResult {
    let hostile = [
        "https://evil.example/login/login?authRequest=V2_77",
        "https://login.example/login/login?authRequest=V2_77&x=1",
        "https://login.example/login/login?authRequest=V2_../../x",
        "https://login.example/login/login?authRequest=V2_",
        "https://login.example/login/login?authRequest=V2_12a",
        "https://login.example/login/login?authRequest=77",
        "https://login.example/login/login?authRequest=V2_77%2f",
        "https://login.example/login/other?authRequest=V2_77",
        "https://login.example/login/login?authRequest=V2_123456789012345678901234567890123",
        "",
    ];
    hostile.iter().try_for_each(|location| -> TestResult {
        let standin = standin();
        lock(&standin.overrides).insert(
            "GET /authorize".to_owned(),
            Canned::Reply {
                status: STATUS_FOUND,
                body: String::new(),
                location: Some((*location).to_owned()),
            },
        );
        assert_eq!(failure_of(&runtime(&standin))?, Some(ZitadelError::BadLocation), "{location}");
        assert_eq!(requests(&standin), ["GET /authorize"]);
        Ok(())
    })?;
    let standin = standin();
    override_with(&standin, "GET /authorize", STATUS_FOUND, "");
    assert_eq!(failure_of(&runtime(&standin))?, Some(ZitadelError::BadLocation));
    let runtime = runtime(&standin);
    let nonascii = HeaderValue::from_bytes(b"\xff")?;
    assert_eq!(auth_request_id(&runtime, Some(&nonascii)), Err(ZitadelError::BadLocation));
    assert_eq!(auth_request_id(&runtime, None), Err(ZitadelError::BadLocation));
    Ok(())
}


#[test]
fn the_authorize_endpoint_must_be_on_the_configured_origin() -> TestResult {
    let standin = standin();
    let mut runtime = runtime(&standin);
    runtime.origin = "https://other.example".to_owned();
    assert_eq!(failure_of(&runtime)?, Some(ZitadelError::BadLocation));
    assert!(requests(&standin).is_empty());
    Ok(())
}


#[test]
fn a_provider_status_is_classified_by_status_alone() -> TestResult {
    assert_eq!(classify(StatusCode::UNAUTHORIZED), ZitadelError::ClientRejected);
    assert_eq!(classify(StatusCode::FORBIDDEN), ZitadelError::ClientRejected);
    assert_eq!(classify(StatusCode::BAD_REQUEST), ZitadelError::Refused);
    assert_eq!(classify(StatusCode::NOT_FOUND), ZitadelError::Refused);
    assert_eq!(classify(StatusCode::INTERNAL_SERVER_ERROR), ZitadelError::Unavailable);
    assert_eq!(classify(StatusCode::OK), ZitadelError::Unavailable);
    Ok(())
}


#[test]
fn authorize_failures_are_named_and_stop_the_flow() -> TestResult {
    let cases = [
        (STATUS_OK, ZitadelError::Unavailable),
        (STATUS_BAD_REQUEST, ZitadelError::Refused),
        (STATUS_UNAUTHORISED, ZitadelError::ClientRejected),
        (STATUS_ERROR, ZitadelError::Unavailable),
    ];
    cases.iter().try_for_each(|(status, expected)| -> TestResult {
        let standin = standin();
        override_with(&standin, "GET /authorize", *status, "text");
        assert_eq!(failure_of(&runtime(&standin))?, Some(*expected));
        Ok(())
    })?;
    let standin = standin();
    override_failure(&standin, "GET /authorize");
    assert_eq!(failure_of(&runtime(&standin))?, Some(ZitadelError::Unavailable));
    Ok(())
}


#[test]
fn a_failed_check_is_refused_by_status_and_leaves_no_call_beyond_the_session() -> TestResult {
    let cases = [
        (STATUS_BAD_REQUEST, ZitadelError::UnknownUser),
        (STATUS_NOT_FOUND, ZitadelError::UnknownUser),
        (STATUS_UNAUTHORISED, ZitadelError::ClientRejected),
        (STATUS_FORBIDDEN, ZitadelError::ClientRejected),
        (STATUS_ERROR, ZitadelError::Unavailable),
    ];
    cases.iter().try_for_each(|(status, expected)| -> TestResult {
        let standin = standin();
        override_with(
            &standin,
            "POST /v2/sessions",
            *status,
            &json!({"message": "Password is invalid ESC\u{1b}"}).to_string(),
        );
        assert_eq!(failure_of(&runtime(&standin))?, Some(*expected));
        assert_eq!(requests(&standin), ["GET /authorize", "POST /v2/sessions"]);
        Ok(())
    })
}


#[test]
fn a_wrong_password_and_an_unknown_user_make_the_same_calls() -> TestResult {
    let wrong = standin();
    override_with(&wrong, "POST /v2/sessions", STATUS_BAD_REQUEST, &ids_body(&[PASSWORD_WRONG_ID]));
    let unknown = standin();
    override_with(&unknown, "POST /v2/sessions", STATUS_NOT_FOUND, "{}");
    assert_eq!(failure_of(&runtime(&wrong))?, Some(ZitadelError::PasswordWrong));
    assert_eq!(failure_of(&runtime(&unknown))?, Some(ZitadelError::UnknownUser));
    assert_eq!(requests(&wrong), requests(&unknown));
    Ok(())
}


#[test]
fn a_session_reply_that_is_malformed_is_a_bad_reply() -> TestResult {
    let replies = [
        "not json".to_owned(),
        json!({"sessionId": "12/../3", "sessionToken": "t"}).to_string(),
        json!({"sessionId": "", "sessionToken": "t"}).to_string(),
        json!({"sessionId": "12", "sessionToken": "has space"}).to_string(),
        json!({"sessionId": "12", "sessionToken": ""}).to_string(),
        json!({"sessionId": NOT_TEXT, "sessionToken": "t"}).to_string(),
    ];
    replies.iter().try_for_each(|body| -> TestResult {
        let standin = standin();
        override_with(&standin, "POST /v2/sessions", STATUS_CREATED, body);
        assert_eq!(failure_of(&runtime(&standin))?, Some(ZitadelError::BadReply), "{body}");
        assert_eq!(requests(&standin).len(), AUTHORIZE_AND_CREATE);
        Ok(())
    })
}


fn assert_refused_and_deleted(standin: &Standin, runtime: &ZitadelRuntime, expected: ZitadelError) -> TestResult {
    assert_eq!(failure_of(runtime)?, Some(expected));
    assert_eq!(
        requests(standin),
        ["GET /authorize", "POST /v2/sessions", "GET /v2/sessions/555", "DELETE /v2/sessions/555"]
    );
    Ok(())
}


#[test]
fn a_session_without_both_fresh_factors_in_the_tenant_organisation_is_refused_and_deleted() -> TestResult {
    let only_recovery = json!({"session": {"factors": {
        "user": {"organizationId": ORGANISATION}, "password": {"verifiedAt": FRESH}, "recoveryCode": {"verifiedAt": FRESH}}}});
    let no_password = json!({"session": {"factors": {
        "user": {"organizationId": ORGANISATION}, "totp": {"verifiedAt": FRESH}}}});
    let stale_totp = session_body(STALE, ORGANISATION);
    let unparsable = session_body("yesterday", ORGANISATION);
    let other_org = session_body(FRESH, "999");
    let no_user = json!({"session": {"factors": {"password": {"verifiedAt": FRESH}, "totp": {"verifiedAt": FRESH}}}});
    let no_factors = json!({"session": {}});
    let unverified = json!({"session": {"factors": {"user": {"organizationId": ORGANISATION}, "password": {}, "totp": {"verifiedAt": FRESH}}}});
    let cases = [
        (only_recovery.to_string(), ZitadelError::FactorMissing),
        (no_password.to_string(), ZitadelError::FactorMissing),
        (stale_totp, ZitadelError::FactorMissing),
        (unparsable, ZitadelError::BadReply),
        (other_org, ZitadelError::WrongOrganisation),
        (no_user.to_string(), ZitadelError::WrongOrganisation),
        (no_factors.to_string(), ZitadelError::FactorMissing),
        (unverified.to_string(), ZitadelError::FactorMissing),
        ("<html>".to_owned(), ZitadelError::BadReply),
    ];
    cases.iter().try_for_each(|(body, expected)| -> TestResult {
        let standin = standin();
        override_with(&standin, "GET /v2/sessions/555", STATUS_OK, body);
        assert_refused_and_deleted(&standin, &runtime(&standin), *expected)
    })?;
    let statuses = [
        (STATUS_NOT_FOUND, ZitadelError::Refused),
        (STATUS_ERROR, ZitadelError::Unavailable),
        (STATUS_FORBIDDEN, ZitadelError::ClientRejected),
    ];
    statuses.iter().try_for_each(|(status, expected)| -> TestResult {
        let standin = standin();
        override_with(&standin, "GET /v2/sessions/555", *status, "{}");
        assert_refused_and_deleted(&standin, &runtime(&standin), *expected)
    })
}


#[test]
fn a_factor_verified_before_the_flow_started_is_refused() -> TestResult {
    let factor = Factor {
        verified_at: Some(FRESH.to_owned()),
        organization_id: None,
    };
    assert_eq!(verified_since(Some(&factor), now()), Ok(()));
    assert_eq!(
        verified_since(Some(&factor), now() + TimeDuration::seconds(LATER_SECONDS)),
        Err(ZitadelError::FactorMissing)
    );
    assert_eq!(verified_since(None, now()), Err(ZitadelError::FactorMissing));
    Ok(())
}


fn callback_for(url: &str, state: &str) -> Result<core_auth::oidc::Callback, ZitadelError> {
    read_callback(url, "https://ostyr.example/auth/oidc/callback", state, "src")
}


#[test]
fn a_hostile_callback_url_is_refused() -> TestResult {
    let hostile = [
        "https://evil.example/auth/oidc/callback?code=c&state=s",
        "https://ostyr.example/other?code=c&state=s",
        "http://ostyr.example/auth/oidc/callback?code=c&state=s",
        "https://ostyr.example/auth/oidc/callback?code=c&state=other",
        "https://ostyr.example/auth/oidc/callback?code=c&code=d&state=s",
        "https://ostyr.example/auth/oidc/callback?code=c&state=s&state=s",
        "https://ostyr.example/auth/oidc/callback?state=s",
        "https://ostyr.example/auth/oidc/callback?code=c",
        "https://ostyr.example/auth/oidc/callback?code=&state=s",
        "https://ostyr.example/auth/oidc/callback?code=a%20b&state=s",
        "https://ostyr.example/auth/oidc/callback?error=access_denied&state=s",
        "not a url",
    ];
    hostile
        .iter()
        .for_each(|url| assert_eq!(callback_for(url, "s").err(), Some(ZitadelError::BadCallback), "{url}"));
    let good = callback_for("https://ostyr.example/auth/oidc/callback?code=c.d-e_f&state=s", "s").map_err(|error| error.to_string())?;
    assert_eq!(good.state, "s");
    assert_eq!(
        read_callback("https://ostyr.example/x", "not a url", "s", "src").err(),
        Some(ZitadelError::BadCallback)
    );
    let long = format!("https://ostyr.example/auth/oidc/callback?code={}&state=s", "a".repeat(OVER_TEXT));
    assert_eq!(callback_for(&long, "s").err(), Some(ZitadelError::BadCallback));
    Ok(())
}


#[test]
fn a_callback_that_differs_deletes_the_session_and_gives_no_code() -> TestResult {
    let bodies = [
        json!({"callbackUrl": "https://ostyr.example/auth/oidc/callback?code=c&state=forged"}).to_string(),
        json!({"callbackUrl": NOT_TEXT}).to_string(),
        "x".to_owned(),
    ];
    let expected = [ZitadelError::BadCallback, ZitadelError::BadReply, ZitadelError::BadReply];
    bodies.iter().zip(expected).try_for_each(|(body, error)| -> TestResult {
        let standin = standin();
        override_with(&standin, "POST /v2/oidc/auth_requests/V2_77", STATUS_OK, body);
        assert_eq!(failure_of(&runtime(&standin))?, Some(error));
        assert_eq!(requests(&standin).last().map(String::as_str), Some("DELETE /v2/sessions/555"));
        Ok(())
    })?;
    let statuses = [
        (STATUS_BAD_REQUEST, ZitadelError::Refused),
        (STATUS_FORBIDDEN, ZitadelError::ClientRejected),
        (STATUS_UNAVAILABLE, ZitadelError::Unavailable),
    ];
    statuses.iter().try_for_each(|(status, error)| -> TestResult {
        let standin = standin();
        override_with(&standin, "POST /v2/oidc/auth_requests/V2_77", *status, "{}");
        assert_eq!(failure_of(&runtime(&standin))?, Some(*error));
        assert_eq!(requests(&standin).last().map(String::as_str), Some("DELETE /v2/sessions/555"));
        Ok(())
    })
}


fn capture<Output>(action: impl FnOnce() -> Output) -> (Output, String) {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let dispatch = capture_dispatch(BoxMakeWriter::new(move || Sink(writer.clone())));
    let output = with_default(&dispatch, action);
    let text = String::from_utf8_lossy(&lock(&buffer)).into_owned();
    (output, text)
}


struct Sink(Arc<Mutex<Vec<u8>>>);


impl Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        lock(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[test]
fn a_failed_delete_is_counted_and_logged_and_never_fails_the_login() -> TestResult {
    let statuses = [Some(STATUS_ERROR), None];
    statuses.iter().try_for_each(|status| -> TestResult {
        let standin = standin();
        match status {
            Some(code) => override_with(&standin, "DELETE /v2/sessions/555", *code, "{}"),
            None => override_failure(&standin, "DELETE /v2/sessions/555"),
        }
        let runtime = runtime(&standin);
        let (outcome, log) = capture(|| full_flow(&runtime).map(|flow| flow.map(drop)));
        assert!(outcome?.is_ok());
        assert_eq!(runtime.delete_failures.load(Ordering::SeqCst), 1);
        assert!(log.contains("session delete failed"), "{log}");
        assert!(log.contains("\"failures\":1"), "{log}");
        Ok(())
    })?;
    let standin = standin();
    let runtime = runtime(&standin);
    delete_counted(&runtime, &SecretString::from(LOGIN_TOKEN), SESSION_ID);
    assert_eq!(runtime.delete_failures.load(Ordering::SeqCst), 0);
    Ok(())
}


#[test]
fn no_secret_reaches_a_log_across_every_outcome() -> TestResult {
    let outcomes: [(&str, u16); OUTCOME_COUNT] = [
        ("POST /v2/sessions", STATUS_BAD_REQUEST),
        ("POST /v2/sessions", STATUS_CREATED),
        ("GET /v2/sessions/555", STATUS_OK),
        ("DELETE /v2/sessions/555", STATUS_ERROR),
        ("GET /authorize", STATUS_ERROR),
    ];
    let (_, log) = capture(|| {
        outcomes.iter().try_for_each(|(key, status)| -> TestResult {
            let standin = standin();
            override_with(&standin, key, *status, "<ESC\u{1b}>");
            drop(full_flow(&runtime(&standin))?);
            Ok(())
        })
    });
    let good = standin();
    let (_, good_log) = capture(|| full_flow(&runtime(&good)).map(|flow| flow.map(drop)));
    [PASSWORD, TOTP_CODE, SESSION_TOKEN, LOGIN_TOKEN, "THECODE"].iter().for_each(|secret| {
        assert!(!log.contains(secret), "{secret} in {log}");
        assert!(!good_log.contains(secret), "{secret} in {good_log}");
    });
    assert!(!log.contains('\u{1b}') && !log.contains("\\u001b"), "peer text in log");
    Ok(())
}


#[test]
fn every_error_is_a_fixed_text_without_peer_bytes_or_source() -> TestResult {
    let marker = "PEERMARKER\u{1b}";
    let hostile = json!({"sessionId": marker, "sessionToken": marker, "callbackUrl": marker, "message": marker}).to_string();
    let keys = ["POST /v2/sessions", "GET /v2/sessions/555", "POST /v2/oidc/auth_requests/V2_77"];
    keys.iter().try_for_each(|key| -> TestResult {
        let standin = standin();
        override_with(&standin, key, STATUS_OK, &hostile);
        let error = failure_of(&runtime(&standin))?.ok_or("expected a refusal")?;
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("PEERMARKER") && !shown.contains('\u{1b}'));
        assert!(std::error::Error::source(&error).is_none());
        Ok(())
    })?;
    let denial = ZitadelError::Start(OidcDenial::TooManyPending);
    assert!(denial.to_string().contains("could not be started"));
    Ok(())
}


#[test]
fn a_login_cannot_start_when_the_oidc_provider_is_down_or_the_table_is_full() -> TestResult {
    let standin = standin();
    let runtime = runtime(&standin);
    let config = oidc_config()?;
    let failing = |_: HttpRequest| -> Result<HttpResponse, io::Error> { Err(io::Error::from(io::ErrorKind::TimedOut)) };
    let resolve = |_: &core_config::secret::SecretRef| Ok(SecretString::from("test-secret"));
    let gate = KeyRefreshGate::default();
    let down = OidcContext {
        config: &config,
        http: &failing,
        resolve: &resolve,
        refresh: &gate,
    };
    let mut pending = PendingMap::new();
    let outcome = open_auth_request(&runtime, &down, &mut pending, now(), (os_random, "s"));
    assert_eq!(outcome.err(), Some(ZitadelError::Start(OidcDenial::Provider)));
    let http = discovery;
    let up = OidcContext {
        config: &config,
        http: &http,
        resolve: &resolve,
        refresh: &gate,
    };
    let no_entropy = open_auth_request(&runtime, &up, &mut pending, now(), (no_random, "s"));
    assert_eq!(no_entropy.err(), Some(ZitadelError::Start(OidcDenial::Provider)));
    (0..core_auth::oidc::PENDING_MAX).try_for_each(|index| -> TestResult {
        pending.insert(format!("k{index}"), pending_login()?);
        Ok(())
    })?;
    let full = open_auth_request(&runtime, &up, &mut pending, now(), (os_random, "s"));
    assert_eq!(full.err(), Some(ZitadelError::Start(OidcDenial::TooManyPending)));
    assert!(requests(&standin).is_empty());
    Ok(())
}


fn no_random(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn pending_login() -> Result<core_auth::model::PendingLogin, TestError> {
    Ok(core_auth::model::PendingLogin {
        nonce: "n".to_owned(),
        verifier: SecretString::from("v"),
        created_at: now(),
        source: "s".to_owned(),
    })
}


#[test]
fn a_bad_token_file_stops_the_flow_before_any_call() -> TestResult {
    let standin = standin();
    let runtime = runtime_with(&standin, || Err(ZitadelError::TokenFile));
    assert_eq!(failure_of(&runtime)?, Some(ZitadelError::TokenFile));
    assert_eq!(requests(&standin), ["GET /authorize"]);
    let invalid = runtime_with(&standin, || Ok(SecretString::from("bad\ntoken")));
    assert_eq!(failure_of(&invalid)?, Some(ZitadelError::Internal));
    Ok(())
}


#[test]
fn a_session_create_with_no_reachable_provider_is_unavailable() -> TestResult {
    let standin = standin();
    override_failure(&standin, "POST /v2/sessions");
    let runtime = runtime(&standin);
    let password = SecretString::from(PASSWORD);
    let code = SecretString::from(TOTP_CODE);
    let outcome = create_session(
        &runtime,
        &SecretString::from(LOGIN_TOKEN),
        &credentials(&password, &code),
        SESSION_LIFETIME_SECONDS,
    );
    assert_eq!(outcome.err(), Some(ZitadelError::Unavailable));
    Ok(())
}


#[test]
fn the_grammars_refuse_what_they_should() -> TestResult {
    assert!(is_digits("1", ID_MAX) && !is_digits("", ID_MAX) && !is_digits("1a", ID_MAX) && !is_digits(&"1".repeat(ID_MAX + 1), ID_MAX));
    assert!(is_visible_text("a.b-c", TEXT_MAX) && !is_visible_text("a b", TEXT_MAX) && !is_visible_text("", TEXT_MAX));
    assert!(!is_visible_text("abcdefghi", TEXT_MAX));
    assert!(
        is_tenant_name("acme-1_x")
            && !is_tenant_name("-x")
            && !is_tenant_name("")
            && !is_tenant_name("Acme")
            && !is_tenant_name(&"a".repeat(TENANT_OVER))
    );
    assert_eq!(bare_https_origin("https://idp.example").as_deref(), Some("https://idp.example"));
    assert_eq!(
        bare_https_origin("https://idp.example:8443/").as_deref(),
        Some("https://idp.example:8443")
    );
    [
        "http://idp.example",
        "https://idp.example/x",
        "https://idp.example/?q=1",
        "https://idp.example/#f",
        "https://u:p@idp.example",
        "idp",
        "file:///x",
    ]
    .iter()
    .for_each(|text| assert_eq!(bare_https_origin(text), None, "{text}"));
    assert_eq!(login_prefix("https://login.example/login").as_deref(), Some(LOGIN_PREFIX));
    assert_eq!(login_prefix("https://login.example/login/").as_deref(), Some(LOGIN_PREFIX));
    assert_eq!(
        login_prefix("https://login.example").as_deref(),
        Some("https://login.example/login?authRequest=")
    );
    [
        "http://login.example/login",
        "https://login.example/login?x=1",
        "https://login.example/login#f",
        "https://u@login.example/login",
        "nope",
    ]
    .iter()
    .for_each(|text| assert_eq!(login_prefix(text), None, "{text}"));
    Ok(())
}


#[test]
fn a_configuration_is_refused_unless_it_matches_the_oidc_issuer() -> TestResult {
    let good = zitadel_config();
    assert_eq!(
        check_config(&good, "https://idp.example").map(|(origin, _)| origin),
        Ok("https://idp.example".to_owned())
    );
    let refused = |change: fn(&mut ZitadelConfig), issuer: &str| {
        let mut config = zitadel_config();
        change(&mut config);
        check_config(&config, issuer).err()
    };
    assert!(refused(|config| config.base_url = "http://idp.example".to_owned(), "https://idp.example").is_some());
    assert!(refused(|config| config.login_base_uri = "http://x".to_owned(), "https://idp.example").is_some());
    assert!(refused(|_| {}, "https://other.example").is_some());
    assert!(refused(|_| {}, "not a url").is_some());
    assert!(refused(|config| config.organisation_id = "12x".to_owned(), "https://idp.example").is_some());
    assert!(refused(|config| config.tenant = "-bad".to_owned(), "https://idp.example").is_some());
    for decoy in ["", "-x", "Decoy", "a@b", "a b"] {
        let mut config = zitadel_config();
        config.decoy_user = decoy.to_owned();
        assert!(check_config(&config, "https://idp.example").is_err(), "{decoy:?}");
    }
    Ok(())
}


#[cfg(unix)]
fn set_mode(path: &std::path::Path, mode: u32) -> Result<(), TestError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}


#[cfg(not(unix))]
fn set_mode(_path: &std::path::Path, _mode: u32) -> Result<(), TestError> {
    Ok(())
}


const OWNER_ONLY: u32 = 0o600;


#[cfg(unix)]
const GROUP_READABLE: u32 = 0o640;


#[test]
fn the_token_file_is_read_per_use_and_checked() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("token");
    fs::write(&path, "first.token-1\n")?;
    set_mode(&path, OWNER_ONLY)?;
    assert_eq!(secrecy::ExposeSecret::expose_secret(&read_token(&path)?), "first.token-1");
    fs::write(&path, "second\n")?;
    assert_eq!(secrecy::ExposeSecret::expose_secret(&read_token(&path)?), "second");
    [
        b"has space".to_vec(),
        b"".to_vec(),
        vec![FILL_BYTE; OVER_TEXT],
        b"\xff\xfe".to_vec(),
        b"two\nlines".to_vec(),
    ]
    .iter()
    .try_for_each(|content| -> TestResult {
        fs::write(&path, content)?;
        assert_eq!(read_token(&path).err(), Some(ZitadelError::TokenFile));
        Ok(())
    })?;
    assert_eq!(read_token(&dir.path().join("missing")).err(), Some(ZitadelError::TokenFile));
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_loose_or_linked_token_file_is_refused() -> TestResult {
    let dir = tempdir()?;
    let path = dir.path().join("token");
    fs::write(&path, "token")?;
    set_mode(&path, GROUP_READABLE)?;
    assert_eq!(read_token(&path).err(), Some(ZitadelError::TokenFile));
    set_mode(&path, OWNER_ONLY)?;
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&path, &link)?;
    assert_eq!(read_token(&link).err(), Some(ZitadelError::TokenFile));
    let huge = dir.path().join("huge");
    fs::write(&huge, vec![FILL_BYTE; OVER_PRIVATE_CAP])?;
    set_mode(&huge, OWNER_ONLY)?;
    assert_eq!(read_token(&huge).err(), Some(ZitadelError::TokenFile));
    Ok(())
}


struct Wire {
    address: SocketAddr,
    handle: JoinHandle<io::Result<()>>,
}


fn read_request(stream: &TcpStream) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut length = usize::MIN;
    let mut line = String::new();
    let mut headers_done = false;
    for _ in 0..MAX_REQUEST_LINES {
        if !headers_done {
            line.clear();
            headers_done = reader.read_line(&mut line)? == 0 || line.trim_end().is_empty();
            let lowered = line.to_ascii_lowercase();
            length = lowered
                .strip_prefix("content-length:")
                .and_then(|value| value.trim().parse().ok())
                .unwrap_or(length);
        }
    }
    let mut body = vec![u8::MIN; length];
    reader.read_exact(&mut body)
}


const MAX_REQUEST_LINES: usize = 64;


fn serve(response: Vec<u8>, hold_open: bool) -> Result<Wire, TestError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let handle = spawn(move || -> io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(HANG_GUARD))?;
        read_request(&stream)?;
        stream.write_all(&response)?;
        if hold_open {
            let mut rest = [u8::MIN; DRAIN_BYTES];
            let drained: io::Result<Vec<usize>> = (0..MAX_CHUNKS)
                .map(|_| stream.read(&mut rest))
                .take_while(|count| count.as_ref().map_or(true, |read| *read > 0))
                .collect();
            drained?;
        }
        Ok(())
    });
    Ok(Wire { address, handle })
}


fn finish(wire: Wire) -> TestResult {
    wire.handle.join().map_err(|_| "server thread panicked")??;
    Ok(())
}


fn http_reply(status: &str, headers: &str, declared: usize, body: &[u8]) -> Vec<u8> {
    let mut bytes = format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {declared}\r\nConnection: close\r\n\r\n").into_bytes();
    bytes.extend_from_slice(body);
    bytes
}


fn call_over(limits: CallLimits, request: HttpRequest) -> Result<HttpResponse, io::Error> {
    zitadel_call(&ureq::AgentBuilder::new().redirects(0).build(), request, limits)
}


fn request_to(address: SocketAddr, method: Method) -> Result<HttpRequest, TestError> {
    Ok(Request::builder()
        .method(method)
        .uri(format!("http://{address}/v2/sessions"))
        .header("authorization", "Bearer x")
        .body(b"{}".to_vec())?)
}


const WIDE: CallLimits = CallLimits {
    max_bytes: 1024,
    deadline: HANG_GUARD,
};


const SHORT: CallLimits = CallLimits {
    max_bytes: 1024,
    deadline: DEADLINE,
};


const CAPPED: CallLimits = CallLimits {
    max_bytes: SMALL_CAP,
    deadline: HANG_GUARD,
};


const CAP_LEN: usize = 100;


const SHORT_BODY: [u8; 10] = [FILL_BYTE; 10];


#[test]
fn the_transport_keeps_statuses_headers_and_a_capped_body() -> TestResult {
    let json = b"{\"a\":1}";
    let headers = "Content-Type: application/json\r\nLocation: https://x.example/y\r\nX-Other: no\r\n";
    let wire = serve(http_reply("201 Created", headers, json.len(), json), false)?;
    let reply = call_over(WIDE, request_to(wire.address, Method::POST)?)?;
    assert_eq!(reply.status(), StatusCode::CREATED);
    assert_eq!(reply.body().as_slice(), json);
    assert_eq!(
        reply.headers().get("location").and_then(|value| value.to_str().ok()),
        Some("https://x.example/y")
    );
    assert!(reply.headers().get("x-other").is_none());
    finish(wire)?;
    let refused = serve(http_reply("400 Bad Request", "", EMPTY_OBJECT.len(), EMPTY_OBJECT), false)?;
    assert_eq!(
        call_over(WIDE, request_to(refused.address, Method::POST)?)?.status(),
        StatusCode::BAD_REQUEST
    );
    finish(refused)?;
    let redirect = serve(http_reply("302 Found", "Location: https://login.example/login\r\n", 0, b""), false)?;
    let found = call_over(WIDE, request_to(redirect.address, Method::GET)?)?;
    assert_eq!(found.status(), StatusCode::FOUND);
    assert!(found.headers().get("location").is_some());
    finish(redirect)
}


#[test]
fn the_transport_refuses_a_body_over_its_cap() -> TestResult {
    let wire = serve(http_reply("200 OK", "", BODY_BYTES, &[FILL_BYTE; BODY_BYTES]), false)?;
    let error = call_over(CAPPED, request_to(wire.address, Method::GET)?).err().ok_or("accepted")?;
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    finish(wire)?;
    let exact = serve(http_reply("200 OK", "", CAP_LEN, &[FILL_BYTE; CAP_LEN]), false)?;
    assert_eq!(call_over(CAPPED, request_to(exact.address, Method::GET)?)?.body().len(), CAP_LEN);
    finish(exact)
}


#[test]
fn the_transport_fails_on_a_cut_body_a_slow_drip_a_silent_peer_and_a_refused_port() -> TestResult {
    let cut = serve(http_reply("200 OK", "", BODY_BYTES, &SHORT_BODY), false)?;
    assert!(call_over(WIDE, request_to(cut.address, Method::GET)?).is_err());
    finish(cut)?;
    let slow = serve(http_reply("200 OK", "", BODY_BYTES, &SHORT_BODY), true)?;
    assert!(call_over(SHORT, request_to(slow.address, Method::GET)?).is_err());
    finish(slow)?;
    let silent = serve(Vec::new(), true)?;
    assert!(call_over(SHORT, request_to(silent.address, Method::GET)?).is_err());
    finish(silent)?;
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    socket.bind(&"127.0.0.1:0".parse::<SocketAddr>()?.into())?;
    let bound = socket.local_addr()?.as_socket().ok_or("no address")?;
    let refused = call_over(SHORT, request_to(bound, Method::GET)?).err().ok_or("connected")?;
    assert_eq!(refused.kind(), io::ErrorKind::ConnectionAborted);
    Ok(())
}


#[test]
fn the_transport_refuses_a_request_header_that_is_not_text() -> TestResult {
    let address: SocketAddr = "127.0.0.1:9".parse()?;
    let mut request = request_to(address, Method::GET)?;
    request.headers_mut().insert("x-bad", HeaderValue::from_bytes(b"\xff")?);
    let error = call_over(WIDE, request).err().ok_or("sent")?;
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    Ok(())
}


const CHUNK_BYTES: usize = 1024;


const MAX_CHUNKS: usize = 4_000_000;


const ENDLESS_DEADLINE: Duration = Duration::from_secs(5);


#[test]
fn an_endless_body_is_cut_at_the_cap_not_at_the_deadline() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let handle = spawn(move || -> io::Result<usize> {
        let (mut stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(HANG_GUARD))?;
        stream.set_write_timeout(Some(HANG_GUARD))?;
        read_request(&stream)?;
        stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")?;
        let chunk = [FILL_BYTE; CHUNK_BYTES];
        Ok((0..MAX_CHUNKS).take_while(|_| stream.write_all(&chunk).is_ok()).count())
    });
    let limits = CallLimits {
        max_bytes: SMALL_CAP,
        deadline: ENDLESS_DEADLINE,
    };
    let error = call_over(limits, request_to(address, Method::GET)?).err().ok_or("accepted")?;
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    let written = handle.join().map_err(|_| "server thread panicked")??;
    assert!(written < MAX_CHUNKS);
    Ok(())
}


#[test]
fn a_login_keeps_the_snapshot_it_started_with_across_a_reload() -> TestResult {
    let first = standin();
    let second = standin();
    let live = arc_swap::ArcSwap::from_pointee(runtime(&first));
    let held = live.load_full();
    live.store(Arc::new(runtime(&second)));
    drop(full_flow(&held)?.map_err(|error| error.to_string())?);
    assert_eq!(requests(&first), HAPPY_SEQUENCE);
    assert!(requests(&second).is_empty());
    Ok(())
}


#[test]
fn a_reply_header_value_with_a_control_byte_is_a_transport_fault() -> TestResult {
    assert!(header_value("https://login.example/x").is_ok());
    let error = header_value("a\u{1}b").err().ok_or("accepted")?;
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    Ok(())
}


fn reply_for(status: StatusCode, body: &str) -> Result<HttpResponse, TestError> {
    Ok(Response::builder().status(status).body(body.as_bytes().to_vec())?)
}


fn ids_body(ids: &[&str]) -> String {
    json!({"code": GRPC_INVALID, "message": "PEERMARKER", "details": ids.iter().map(|id| json!({"id": id, "message": "PEERMARKER"})).collect::<Vec<Value>>()})
        .to_string()
}


#[test]
fn a_refused_session_check_is_named_by_status_and_zitadel_error_id_only() -> TestResult {
    let cases = [
        (StatusCode::NOT_FOUND, "{}".to_owned(), ZitadelError::UnknownUser),
        (StatusCode::NOT_FOUND, "not json".to_owned(), ZitadelError::UnknownUser),
        (StatusCode::BAD_REQUEST, ids_body(&[USER_INACTIVE_ID]), ZitadelError::UnknownUser),
        (StatusCode::BAD_REQUEST, ids_body(&[PASSWORD_WRONG_ID]), ZitadelError::PasswordWrong),
        (
            StatusCode::BAD_REQUEST,
            ids_body(&["OTHER-1", PASSWORD_WRONG_ID]),
            ZitadelError::PasswordWrong,
        ),
        (StatusCode::BAD_REQUEST, ids_body(&["OTHER-1"]), ZitadelError::UnknownUser),
        (StatusCode::BAD_REQUEST, ids_body(&[MACHINE_USER_ID]), ZitadelError::UnknownUser),
        (StatusCode::BAD_REQUEST, ids_body(&[NO_PASSWORD_ID]), ZitadelError::UnknownUser),
        (StatusCode::NOT_FOUND, ids_body(&[PASSWORD_WRONG_ID]), ZitadelError::UnknownUser),
        (StatusCode::BAD_REQUEST, "{}".to_owned(), ZitadelError::UnknownUser),
        (
            StatusCode::BAD_REQUEST,
            json!({"details": [{"message": "no id"}]}).to_string(),
            ZitadelError::UnknownUser,
        ),
        (StatusCode::BAD_REQUEST, "not json".to_owned(), ZitadelError::UnknownUser),
        (StatusCode::BAD_REQUEST, String::new(), ZitadelError::UnknownUser),
        (StatusCode::TOO_MANY_REQUESTS, ids_body(&[PASSWORD_WRONG_ID]), ZitadelError::Unavailable),
        (StatusCode::TOO_MANY_REQUESTS, "{}".to_owned(), ZitadelError::Unavailable),
        (StatusCode::BAD_GATEWAY, "{}".to_owned(), ZitadelError::Unavailable),
        (StatusCode::MOVED_PERMANENTLY, "{}".to_owned(), ZitadelError::Unavailable),
        (StatusCode::FORBIDDEN, ids_body(&[PASSWORD_WRONG_ID]), ZitadelError::ClientRejected),
        (StatusCode::UNAUTHORIZED, ids_body(&[PASSWORD_WRONG_ID]), ZitadelError::ClientRejected),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            ids_body(&[PASSWORD_WRONG_ID]),
            ZitadelError::Unavailable,
        ),
        (StatusCode::CONFLICT, ids_body(&[PASSWORD_WRONG_ID]), ZitadelError::UnknownUser),
    ];
    let standin = standin();
    let runtime = runtime(&standin);
    cases.iter().try_for_each(|(status, body, expected)| -> TestResult {
        let found = session_refusal(&runtime, &reply_for(*status, body)?);
        assert_eq!(found, *expected, "{status} {body}");
        let shown = format!("{found} {found:?}");
        assert!(!shown.contains("PEERMARKER") && std::error::Error::source(&found).is_none());
        Ok(())
    })?;
    SECOND_FACTOR_IDS.iter().try_for_each(|id| -> TestResult {
        assert_eq!(
            session_refusal(&runtime, &reply_for(StatusCode::BAD_REQUEST, &ids_body(&[id]))?),
            ZitadelError::SecondFactorWrong,
            "{id}"
        );
        assert_eq!(
            session_refusal(&runtime, &reply_for(StatusCode::NOT_FOUND, &ids_body(&[id]))?),
            ZitadelError::UnknownUser
        );
        Ok(())
    })
}


#[test]
fn only_a_decoyed_refusal_with_an_unknown_id_is_counted() -> TestResult {
    let standin = standin();
    let runtime = runtime(&standin);
    let counted = |status: StatusCode, body: &str| -> Result<u64, TestError> {
        let before = runtime.unknown_refusals.load(Ordering::SeqCst);
        session_refusal(&runtime, &reply_for(status, body)?);
        Ok(runtime.unknown_refusals.load(Ordering::SeqCst) - before)
    };
    KNOWN_REFUSAL_IDS.iter().try_for_each(|id| -> TestResult {
        assert_eq!(counted(StatusCode::BAD_REQUEST, &ids_body(&[id]))?, 0, "{id}");
        assert_eq!(counted(StatusCode::NOT_FOUND, &ids_body(&[id, "OTHER-1"]))?, 0, "{id}");
        Ok(())
    })?;
    assert_eq!(counted(StatusCode::BAD_REQUEST, &ids_body(&[PASSWORD_WRONG_ID]))?, 0);
    assert_eq!(counted(StatusCode::BAD_REQUEST, &ids_body(&[SECOND_FACTOR_IDS[0]]))?, 0);
    assert_eq!(counted(StatusCode::TOO_MANY_REQUESTS, "{}")?, 0);
    assert_eq!(counted(StatusCode::UNAUTHORIZED, "{}")?, 0);
    assert_eq!(counted(StatusCode::INTERNAL_SERVER_ERROR, "{}")?, 0);
    assert_eq!(counted(StatusCode::BAD_REQUEST, &ids_body(&["OTHER-1"]))?, 1);
    assert_eq!(counted(StatusCode::BAD_REQUEST, "not json")?, 1);
    assert_eq!(counted(StatusCode::NOT_FOUND, &ids_body(&[PASSWORD_WRONG_ID]))?, 1);
    assert_eq!(counted(StatusCode::BAD_REQUEST, &ids_body(&["bad id with spaces"]))?, 1);
    assert_eq!(runtime.unknown_refusals.load(Ordering::SeqCst), FOUR);
    Ok(())
}


#[test]
fn an_error_id_reaches_a_log_only_in_its_fixed_form() -> TestResult {
    ["COMMAND-3n77z", "A-b", "ABCDEFGHIJKLMNOP-0123456789abcdef"]
        .iter()
        .for_each(|id| assert!(is_error_id(id), "{id}"));
    [
        "",
        "-abc",
        "abc-def",
        "ABC-",
        "ABC",
        "ABC-d-e",
        "ABC-d e",
        "AB1-cd",
        "ABCDEFGHIJKLMNOPQ-abc",
        "ABC-0123456789abcdefg",
        "ABC-\u{e9}",
    ]
    .iter()
    .for_each(|id| assert!(!is_error_id(id), "{id}"));
    Ok(())
}


#[test]
fn the_flow_names_the_failed_factor_from_the_session_reply() -> TestResult {
    let cases = [
        (ids_body(&[PASSWORD_WRONG_ID]), ZitadelError::PasswordWrong),
        (ids_body(&[SECOND_FACTOR_IDS[0]]), ZitadelError::SecondFactorWrong),
    ];
    cases.iter().try_for_each(|(body, expected)| -> TestResult {
        let standin = standin();
        override_with(&standin, "POST /v2/sessions", STATUS_BAD_REQUEST, body);
        assert_eq!(failure_of(&runtime(&standin))?, Some(*expected));
        assert_eq!(requests(&standin), ["GET /authorize", "POST /v2/sessions"]);
        Ok(())
    })
}


#[test]
fn the_decoy_check_sends_the_decoy_login_with_the_given_password_and_code_and_deletes_a_session() -> TestResult {
    let password = SecretString::from(PASSWORD);
    let code = SecretString::from(TOTP_CODE);
    let standin = standin();
    override_with(&standin, "POST /v2/sessions", STATUS_BAD_REQUEST, &ids_body(&[PASSWORD_WRONG_ID]));
    let outcome = decoy_check(&runtime(&standin), "decoy@acme.example", &credentials(&password, &code));
    assert_eq!(outcome, ZitadelError::PasswordWrong);
    let sent = seen_at(&standin, 0)?;
    assert!(sent.body.contains("decoy@acme.example") && sent.body.contains(PASSWORD) && sent.body.contains(TOTP_CODE));
    assert!(sent.body.contains("\"lifetime\":\"60s\""), "{}", sent.body);
    assert!(!sent.body.contains("alice"));
    assert_eq!(requests(&standin), ["POST /v2/sessions"]);
    let accepting = crate::standin();
    let accepted = decoy_check(&runtime(&accepting), "decoy@acme.example", &credentials(&password, &code));
    assert_eq!(accepted, ZitadelError::Internal);
    assert_eq!(requests(&accepting), ["POST /v2/sessions", "DELETE /v2/sessions/555"]);
    let unreachable = crate::standin();
    override_failure(&unreachable, "POST /v2/sessions");
    assert_eq!(
        decoy_check(&runtime(&unreachable), "decoy@acme.example", &credentials(&password, &code)),
        ZitadelError::Unavailable
    );
    let without_token = runtime_with(&crate::standin(), || Err(ZitadelError::TokenFile));
    assert_eq!(
        decoy_check(&without_token, "decoy@acme.example", &credentials(&password, &code)),
        ZitadelError::TokenFile
    );
    Ok(())
}
