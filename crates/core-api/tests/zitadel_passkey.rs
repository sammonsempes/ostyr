#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use core_api::zitadel_login::{
    check_passkey_party, CallLimits, Granted, LoginMode, ZitadelConfig, ZitadelError, ZitadelRuntime, LOGIN_SESSION_LIFETIME_SECONDS,
    SESSION_CREATE_LIMITS,
};
use core_api::zitadel_passkey::{
    check_client_data, check_passkey_session, parse_assertion, passkey_login, set_passkey_assertion, start_passkey_session, PasskeyAssertion,
    PasskeyChallenge, ASSERTION_BODY_MAX, PASSKEY_CEREMONY_SECONDS,
};
use core_auth::oidc::{parse_oidc_config, OidcConfig};
use core_auth::rbac::builtin_catalog;
use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use logging::capture_dispatch;
use openidconnect::http::Response;
use openidconnect::{HttpRequest, HttpResponse};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use time::{Duration as TimeDuration, OffsetDateTime};
use tracing::dispatcher::with_default;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::{TestError, TestResult};


const OIDC_TEXT: &str = "issuer: https://idp.example\nclient_id: test-client\nclient_secret: vault://kv/oidc\nredirect_url: https://ostyr.example/auth/oidc/callback\nrole_map:\n  soc-analysts: [analyst]\n";


const STATUS_OK: u16 = 200;


const STATUS_CREATED: u16 = 201;


const STATUS_NO_CONTENT: u16 = 204;


const STATUS_BAD_REQUEST: u16 = 400;


const STATUS_UNAUTHORISED: u16 = 401;


const STATUS_FORBIDDEN: u16 = 403;


const STATUS_NOT_FOUND: u16 = 404;


const STATUS_CONFLICT: u16 = 409;


const STATUS_TOO_MANY: u16 = 429;


const STATUS_ERROR: u16 = 500;


const STATUS_UNAVAILABLE: u16 = 503;


const ORGANISATION: &str = "123";


const SESSION_ID: &str = "555";


const REQUEST_ID: &str = "V2_77";


const STATE: &str = "STATEVALUE";


const FRESH: &str = "1970-01-01T01:00:01Z";


const STALE: &str = "1970-01-01T00:59:59Z";


const HOUR: i64 = 3600;


const LOGIN_TOKEN: &str = "LOGINCLIENTTOKEN";


const START_TOKEN: &str = "STARTSESSIONTOKEN";


const NEW_TOKEN: &str = "NEWSESSIONTOKEN";


const RP_ID: &str = "ostyr.example";


const ORIGIN: &str = "https://ostyr.example";


const CHALLENGE_BYTES: usize = 32;


const CREDENTIAL_ID: &str = "CREDIDMARKERAAAAAAAAAAA";


const COUNTER: [u8; 4] = [0, 0, 0, 1];


const FLAGS_GOOD: u8 = 0x05;


const FLAGS_NO_UP: u8 = 0x04;


const FLAGS_NO_UV: u8 = 0x01;


const SHORT_AUTH: usize = 36;


const TINY_AUTH: usize = 10;


const KEY_OVER: usize = 14;


const OVER_BYTES: usize = 5_000;


const TIMEOUT_MS: u32 = 300_000;


const ERROR_CODE: u32 = 3;


const CEREMONY_EXPECTED: u64 = 120;


const CHALLENGE_LONG: usize = 172;


const CHALLENGE_SHORT: usize = 21;


const NOT_TEXT_NUMBER: u32 = 7;


const NOT_UTF8: [u8; 3] = [0xff, 0xfe, 0xfd];


const KEYS_UNDER: usize = 12;


const SECOND: usize = 1;


const ENCODED_OVER: usize = 1_367;


const CLIENT_DATA_OVER: usize = 5_463;


const HANDLE_OVER: usize = 343;


const STRAY_HANDLE: &str = "dXNlcg";


const LISTED_START: [(u16, &str); 4] = [
    (STATUS_NOT_FOUND, "QUERY-Dfbg2"),
    (STATUS_BAD_REQUEST, "SESSION-Gj4ko"),
    (STATUS_BAD_REQUEST, "COMMAND-Df4b3"),
    (STATUS_ERROR, "WEBAU-4G8sw"),
];


const LISTED_ASSERT: [(u16, &str); 6] = [
    (STATUS_BAD_REQUEST, "COMMAND-Hkl3d"),
    (STATUS_ERROR, "WEBAU-3M9si"),
    (STATUS_BAD_REQUEST, "COMMAND-Ioqu5"),
    (STATUS_BAD_REQUEST, "SESSION-Gj4ko"),
    (STATUS_BAD_REQUEST, "COMMAND-Df4b3"),
    (STATUS_NOT_FOUND, "WEBAU-3M9si"),
];


#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    authorization: Option<String>,
    body: String,
    limits: CallLimits,
}


#[derive(Debug, Clone)]
enum Canned {
    Reply { status: u16, body: String },
    Fail,
}


struct Standin {
    calls: Mutex<Vec<Seen>>,
    overrides: Mutex<BTreeMap<String, Canned>>,
}


fn lock<Value>(mutex: &Mutex<Value>) -> std::sync::MutexGuard<'_, Value> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}


fn reply(status: u16, body: &str) -> Result<HttpResponse, io::Error> {
    Response::builder()
        .status(status)
        .body(body.as_bytes().to_vec())
        .map_err(io::Error::other)
}


fn challenge_text() -> String {
    BASE64URL_NOPAD.encode(&[b'c'; CHALLENGE_BYTES])
}


fn start_body() -> String {
    json!({
        "sessionId": SESSION_ID,
        "sessionToken": START_TOKEN,
        "challenges": {"webAuthN": {"publicKeyCredentialRequestOptions": {"publicKey": {
            "challenge": challenge_text(),
            "rpId": RP_ID,
            "timeout": TIMEOUT_MS,
            "userVerification": "required",
            "allowCredentials": [{"type": "public-key", "id": CREDENTIAL_ID}],
        }}}},
    })
    .to_string()
}


fn session_body(web_authn: Value, organisation: &str) -> String {
    json!({"session": {"id": SESSION_ID, "factors": {
        "user": {"verifiedAt": FRESH, "id": "9", "organizationId": organisation},
        "webAuthN": web_authn,
    }}})
    .to_string()
}


fn good_factor() -> Value {
    json!({"verifiedAt": FRESH, "userVerified": true})
}


fn default_reply(seen: &Seen) -> Result<HttpResponse, io::Error> {
    match (seen.method.as_str(), seen.path.as_str()) {
        ("POST", "/v2/sessions") => reply(STATUS_CREATED, &start_body()),
        ("PATCH", "/v2/sessions/555") => reply(STATUS_OK, &json!({"sessionToken": NEW_TOKEN, "details": {}}).to_string()),
        ("GET", "/v2/sessions/555") => reply(STATUS_OK, &session_body(good_factor(), ORGANISATION)),
        ("POST", "/v2/oidc/auth_requests/V2_77") => {
            let url = format!("https://ostyr.example/auth/oidc/callback?code=THECODE&state={STATE}");
            reply(STATUS_OK, &json!({"callbackUrl": url}).to_string())
        }
        ("DELETE", "/v2/sessions/555") => reply(STATUS_OK, "{}"),
        _ => reply(STATUS_NOT_FOUND, "{}"),
    }
}


fn handle(standin: &Standin, request: HttpRequest, limits: CallLimits) -> Result<HttpResponse, io::Error> {
    let seen = Seen {
        method: request.method().to_string(),
        path: request.uri().path().to_owned(),
        authorization: request
            .headers()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned),
        body: String::from_utf8_lossy(request.body()).into_owned(),
        limits,
    };
    lock(&standin.calls).push(seen.clone());
    let canned = lock(&standin.overrides).get(&format!("{} {}", seen.method, seen.path)).cloned();
    match canned {
        Some(Canned::Reply { status, body }) => reply(status, &body),
        Some(Canned::Fail) => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        None => default_reply(&seen),
    }
}


fn standin() -> Arc<Standin> {
    Arc::new(Standin {
        calls: Mutex::new(Vec::new()),
        overrides: Mutex::new(BTreeMap::new()),
    })
}


fn override_with(standin: &Standin, key: &str, status: u16, body: &str) {
    lock(&standin.overrides).insert(
        key.to_owned(),
        Canned::Reply {
            status,
            body: body.to_owned(),
        },
    );
}


fn override_failure(standin: &Standin, key: &str) {
    lock(&standin.overrides).insert(key.to_owned(), Canned::Fail);
}


fn error_body(id: &str) -> String {
    json!({"code": ERROR_CODE, "message": "PEERTEXTMARKER", "details": [{"id": id, "message": "PEERDETAILMARKER"}]}).to_string()
}


fn zitadel_config(rp_id: Option<&str>, rp_origin: Option<&str>) -> ZitadelConfig {
    ZitadelConfig {
        base_url: "https://idp.example".to_owned(),
        login_base_uri: "https://login.example/login".to_owned(),
        organisation_id: ORGANISATION.to_owned(),
        tenant: "acme".to_owned(),
        login_domain: Some("acme.example".to_owned()),
        login_client_token_file: "/nonexistent".into(),
        decoy_user: "decoy".to_owned(),
        ca_file: None,
        rp_id: rp_id.map(str::to_owned),
        rp_origin: rp_origin.map(str::to_owned),
        roles_project: None,
    }
}


fn good_token() -> Result<SecretString, ZitadelError> {
    Ok(SecretString::from(LOGIN_TOKEN))
}


fn no_token() -> Result<SecretString, ZitadelError> {
    Err(ZitadelError::TokenFile)
}


fn runtime_with(
    standin: &Arc<Standin>,
    token: fn() -> Result<SecretString, ZitadelError>,
    (rp_id, rp_origin): (Option<&str>, Option<&str>),
) -> ZitadelRuntime {
    let shared = standin.clone();
    ZitadelRuntime {
        config: zitadel_config(rp_id, rp_origin),
        origin: "https://idp.example".to_owned(),
        login_prefix: "https://login.example/login/login?authRequest=".to_owned(),
        http: Box::new(move |request, limits| handle(&shared, request, limits)),
        token: Box::new(token),
        delete_failures: Default::default(),
        unknown_refusals: Default::default(),
        fingerprint: "test".to_owned(),
        rp_origin: rp_origin.and_then(|text| check_passkey_party(&zitadel_config(rp_id, Some(text))).ok().flatten()),
        mode: LoginMode::Passkey,
    }
}


fn runtime(standin: &Arc<Standin>) -> ZitadelRuntime {
    runtime_with(standin, good_token, (Some(RP_ID), Some(ORIGIN)))
}


fn oidc_config() -> Result<OidcConfig, TestError> {
    Ok(parse_oidc_config(OIDC_TEXT, "oidc.yaml", &builtin_catalog())?)
}


fn now() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + TimeDuration::seconds(HOUR)
}


fn token() -> SecretString {
    SecretString::from(LOGIN_TOKEN)
}


fn requests(standin: &Standin) -> Vec<String> {
    lock(&standin.calls).iter().map(|seen| format!("{} {}", seen.method, seen.path)).collect()
}


fn seen_with(standin: &Standin, method: &str) -> Result<Seen, TestError> {
    Ok(lock(&standin.calls)
        .iter()
        .find(|seen| seen.method == method)
        .cloned()
        .ok_or("no such call")?)
}


struct Parts {
    kind: &'static str,
    challenge: String,
    origin: String,
    cross_origin: Option<bool>,
    rp_id: &'static str,
    flags: u8,
    auth_len: Option<usize>,
    extra_keys: usize,
    handle: Option<&'static str>,
    client_data: Option<Vec<u8>>,
}


fn good_parts() -> Parts {
    Parts {
        kind: "webauthn.get",
        challenge: challenge_text(),
        origin: ORIGIN.to_owned(),
        cross_origin: Some(false),
        rp_id: RP_ID,
        flags: FLAGS_GOOD,
        auth_len: None,
        extra_keys: 0,
        handle: Some(STRAY_HANDLE),
        client_data: None,
    }
}


fn client_data_bytes(parts: &Parts) -> Vec<u8> {
    let mut data = json!({"type": parts.kind, "challenge": parts.challenge, "origin": parts.origin});
    if let (Some(flag), Some(object)) = (parts.cross_origin, data.as_object_mut()) {
        object.insert("crossOrigin".to_owned(), Value::Bool(flag));
    }
    if let Some(object) = data.as_object_mut() {
        (0..parts.extra_keys).for_each(|index| {
            object.insert(format!("other_keys_can_be_added_here{index}"), Value::Bool(true));
        });
    }
    parts.client_data.clone().unwrap_or_else(|| data.to_string().into_bytes())
}


fn auth_bytes(parts: &Parts) -> Vec<u8> {
    let mut bytes = Sha256::digest(parts.rp_id.as_bytes()).to_vec();
    bytes.push(parts.flags);
    bytes.extend_from_slice(&COUNTER);
    if let Some(length) = parts.auth_len {
        bytes.resize(length, 0);
        bytes.truncate(length);
    }
    bytes
}


fn assertion_value(parts: &Parts) -> Value {
    let mut response = json!({
        "authenticatorData": BASE64URL_NOPAD.encode(&auth_bytes(parts)),
        "clientDataJSON": BASE64URL_NOPAD.encode(&client_data_bytes(parts)),
        "signature": BASE64URL_NOPAD.encode(b"signature-bytes"),
    });
    if let (Some(handle), Some(object)) = (parts.handle, response.as_object_mut()) {
        object.insert("userHandle".to_owned(), Value::String(handle.to_owned()));
    }
    json!({"id": CREDENTIAL_ID, "rawId": CREDENTIAL_ID, "type": "public-key", "response": response})
}


fn assertion_of(parts: &Parts) -> Result<PasskeyAssertion, TestError> {
    Ok(parse_assertion(assertion_value(parts).to_string().as_bytes())?)
}


fn start(runtime: &ZitadelRuntime) -> Result<PasskeyChallenge, ZitadelError> {
    start_passkey_session(runtime, &token(), "alice")
}


fn login_with<'a>(runtime: &'a ZitadelRuntime, assertion: &PasskeyAssertion) -> Result<Result<Granted<'a>, ZitadelError>, TestError> {
    let config = oidc_config()?;
    let request = core_api::zitadel_login::AuthRequest {
        id: REQUEST_ID.to_owned(),
        state: STATE.to_owned(),
    };
    Ok(start(runtime).and_then(|challenge| passkey_login(runtime, &config, &request, (challenge, assertion), (now(), "203.0.113.9"))))
}


fn refused_before_io(parts: &Parts) -> TestResult {
    let standin = standin();
    let runtime = runtime(&standin);
    let assertion = assertion_of(parts)?;
    let outcome = login_with(&runtime, &assertion)?;
    assert_eq!(outcome.err(), Some(ZitadelError::AssertionRefused));
    assert_eq!(requests(&standin), ["POST /v2/sessions", "DELETE /v2/sessions/555"]);
    Ok(())
}


fn start_error(status: u16, body: &str) -> Result<Option<ZitadelError>, TestError> {
    let standin = standin();
    override_with(&standin, "POST /v2/sessions", status, body);
    Ok(start(&runtime(&standin)).err())
}


fn assert_error(status: u16, body: &str) -> Result<Option<ZitadelError>, TestError> {
    let standin = standin();
    override_with(&standin, "PATCH /v2/sessions/555", status, body);
    let runtime = runtime(&standin);
    let challenge = start(&runtime)?;
    Ok(set_passkey_assertion(&runtime, &token(), &challenge.session, &assertion_of(&good_parts())?).err())
}


#[test]
fn every_listed_start_refusal_maps_to_no_usable_user() -> TestResult {
    LISTED_START.iter().try_for_each(|(status, id)| -> TestResult {
        assert_eq!(start_error(*status, &error_body(id))?, Some(ZitadelError::NoUsableUser), "{id}");
        Ok(())
    })
}


#[test]
fn start_statuses_without_a_listed_id() -> TestResult {
    let rows = [
        (STATUS_UNAUTHORISED, ZitadelError::ClientRejected),
        (STATUS_FORBIDDEN, ZitadelError::ClientRejected),
        (STATUS_TOO_MANY, ZitadelError::Unavailable),
        (STATUS_UNAVAILABLE, ZitadelError::Unavailable),
        (STATUS_ERROR, ZitadelError::Unavailable),
        (STATUS_NO_CONTENT, ZitadelError::Unavailable),
        (STATUS_CONFLICT, ZitadelError::NoUsableUser),
        (STATUS_BAD_REQUEST, ZitadelError::NoUsableUser),
    ];
    rows.iter().try_for_each(|(status, error)| -> TestResult {
        assert_eq!(start_error(*status, "not json")?, Some(*error), "{status}");
        assert_eq!(start_error(*status, &error_body("OTHER-id"))?, Some(*error), "{status}");
        Ok(())
    })
}


#[test]
fn an_unlisted_500_id_is_unavailable_and_counted() -> TestResult {
    let standin = standin();
    override_with(&standin, "POST /v2/sessions", STATUS_ERROR, &error_body("WEBAU-9zzzz"));
    let runtime = runtime(&standin);
    assert_eq!(start(&runtime).err(), Some(ZitadelError::Unavailable));
    assert_eq!(runtime.unknown_refusals.load(Ordering::Relaxed), 1);
    override_with(&standin, "POST /v2/sessions", STATUS_ERROR, &error_body("WEBAU-4G8sw"));
    assert_eq!(start(&runtime).err(), Some(ZitadelError::NoUsableUser));
    assert_eq!(runtime.unknown_refusals.load(Ordering::Relaxed), 1);
    Ok(())
}


#[test]
fn a_transport_failure_is_unavailable_and_both_success_statuses_start() -> TestResult {
    let standin = standin();
    override_failure(&standin, "POST /v2/sessions");
    assert_eq!(start(&runtime(&standin)).err(), Some(ZitadelError::Unavailable));
    override_with(&standin, "POST /v2/sessions", STATUS_OK, &start_body());
    assert!(start(&runtime(&standin)).is_ok());
    Ok(())
}


#[test]
fn the_start_request_is_pinned() -> TestResult {
    let standin = standin();
    let challenge = start(&runtime(&standin))?;
    let seen = seen_with(&standin, "POST")?;
    let body: Value = serde_json::from_str(&seen.body)?;
    assert_eq!(
        body,
        json!({
            "checks": {"user": {"loginName": "alice@acme.example"}},
            "challenges": {"webAuthN": {"domain": RP_ID, "userVerificationRequirement": "USER_VERIFICATION_REQUIREMENT_REQUIRED"}},
            "lifetime": format!("{PASSKEY_CEREMONY_SECONDS}s"),
        })
    );
    assert_eq!(PASSKEY_CEREMONY_SECONDS, CEREMONY_EXPECTED);
    assert_eq!(seen.path, "/v2/sessions");
    assert_eq!(seen.authorization.as_deref(), Some("Bearer LOGINCLIENTTOKEN"));
    assert_eq!(seen.limits, SESSION_CREATE_LIMITS);
    assert_eq!(challenge.session.id, SESSION_ID);
    assert_eq!(challenge.session.token.expose_secret(), START_TOKEN);
    assert_eq!(challenge.challenge, challenge_text());
    Ok(())
}


#[test]
fn a_user_name_outside_the_grammar_or_a_missing_party_makes_no_call() -> TestResult {
    let standin = standin();
    let runtime = runtime(&standin);
    ["Alice", "a@b", "-x", "", "al ice"].iter().try_for_each(|name| -> TestResult {
        assert_eq!(
            start_passkey_session(&runtime, &token(), name).err(),
            Some(ZitadelError::NoUsableUser),
            "{name}"
        );
        Ok(())
    })?;
    let bare = runtime_with(&standin, good_token, (None, None));
    assert_eq!(start(&bare).err(), Some(ZitadelError::Internal));
    assert!(requests(&standin).is_empty());
    Ok(())
}


#[test]
fn the_start_reply_keeps_no_credential_id() -> TestResult {
    let standin = standin();
    let challenge = start(&runtime(&standin))?;
    let hex = HEXLOWER.encode(CREDENTIAL_ID.as_bytes());
    let text = format!("{challenge:?}|{}|{}", challenge.challenge, challenge.session.id);
    let bytes: Vec<String> = CREDENTIAL_ID.bytes().map(|byte| format!("{byte}")).collect();
    let decimal_list = bytes.join(", ");
    let lowered = text.to_lowercase();
    assert!(!text.contains(CREDENTIAL_ID));
    assert!(!lowered.contains(&hex));
    assert!(!text.contains(&decimal_list));
    assert!(!text.contains(START_TOKEN), "{text}");
    assert!(text.contains("REDACTED"), "{text}");
    Ok(())
}


fn broken_start(patch: impl FnOnce(&mut Value)) -> Result<Option<ZitadelError>, TestError> {
    let mut body: Value = serde_json::from_str(&start_body())?;
    patch(&mut body);
    start_error(STATUS_CREATED, &body.to_string())
}


fn set_at(body: &mut Value, pointer: &str, value: Value) {
    let (parent, key) = pointer.rsplit_once('/').unwrap_or(("", pointer));
    if let Some(object) = body.pointer_mut(parent).and_then(Value::as_object_mut) {
        object.insert(key.to_owned(), value);
    }
}


const KEY_POINTER: &str = "/challenges/webAuthN/publicKeyCredentialRequestOptions/publicKey";


#[test]
fn a_bad_start_reply_is_a_bad_reply() -> TestResult {
    let long = "a".repeat(CHALLENGE_LONG);
    let short = "a".repeat(CHALLENGE_SHORT);
    let challenges = [
        Value::String(format!("{}+", challenge_text())),
        Value::String(long),
        Value::String(short),
        Value::String(String::new()),
        Value::String("a=".repeat(CHALLENGE_BYTES)),
        json!(NOT_TEXT_NUMBER),
    ];
    challenges.iter().try_for_each(|candidate| -> TestResult {
        let outcome = broken_start(|body| set_at(body, &format!("{KEY_POINTER}/challenge"), candidate.clone()))?;
        assert_eq!(outcome, Some(ZitadelError::BadReply), "{candidate}");
        Ok(())
    })?;
    let other_party = broken_start(|body| set_at(body, &format!("{KEY_POINTER}/rpId"), json!("other.example")))?;
    assert_eq!(other_party, Some(ZitadelError::BadReply));
    let ids = ["12x", "", "PEERIDMARKER"];
    ids.iter().try_for_each(|id| -> TestResult {
        assert_eq!(broken_start(|body| set_at(body, "/sessionId", json!(id)))?, Some(ZitadelError::BadReply));
        Ok(())
    })?;
    assert_eq!(
        broken_start(|body| set_at(body, "/sessionToken", json!("with space")))?,
        Some(ZitadelError::BadReply)
    );
    assert_eq!(start_error(STATUS_CREATED, "{}")?, Some(ZitadelError::BadReply));
    Ok(())
}


#[test]
fn every_listed_assertion_refusal_maps_to_assertion_refused() -> TestResult {
    LISTED_ASSERT.iter().try_for_each(|(status, id)| -> TestResult {
        assert_eq!(assert_error(*status, &error_body(id))?, Some(ZitadelError::AssertionRefused), "{id}");
        Ok(())
    })
}


#[test]
fn an_expired_session_assertion_is_a_listed_refusal_never_counted_as_unknown() -> TestResult {
    let standin = standin();
    let runtime = runtime(&standin);
    let challenge = start(&runtime)?;
    let assertion = assertion_of(&good_parts())?;
    for (status, id) in LISTED_ASSERT {
        override_with(&standin, "PATCH /v2/sessions/555", status, &error_body(id));
        let outcome = set_passkey_assertion(&runtime, &token(), &challenge.session, &assertion);
        assert_eq!(outcome.err(), Some(ZitadelError::AssertionRefused), "{id}");
    }
    assert_eq!(runtime.unknown_refusals.load(Ordering::Relaxed), 0);
    Ok(())
}


#[test]
fn assertion_statuses_without_a_listed_id() -> TestResult {
    let rows = [
        (STATUS_UNAUTHORISED, ZitadelError::ClientRejected),
        (STATUS_FORBIDDEN, ZitadelError::ClientRejected),
        (STATUS_TOO_MANY, ZitadelError::Unavailable),
        (STATUS_UNAVAILABLE, ZitadelError::Unavailable),
        (STATUS_ERROR, ZitadelError::Unavailable),
        (STATUS_NO_CONTENT, ZitadelError::Unavailable),
        (STATUS_CREATED, ZitadelError::Unavailable),
        (STATUS_CONFLICT, ZitadelError::AssertionRefused),
        (STATUS_BAD_REQUEST, ZitadelError::AssertionRefused),
    ];
    rows.iter().try_for_each(|(status, error)| -> TestResult {
        assert_eq!(assert_error(*status, "not json")?, Some(*error), "{status}");
        assert_eq!(assert_error(*status, &error_body("OTHER-id"))?, Some(*error), "{status}");
        Ok(())
    })
}


#[test]
fn an_unlisted_assertion_500_is_unavailable_and_counted_once_per_unknown_refusal() -> TestResult {
    let standin = standin();
    override_with(&standin, "PATCH /v2/sessions/555", STATUS_ERROR, &error_body("WEBAU-9zzzz"));
    let runtime = runtime(&standin);
    let challenge = start(&runtime)?;
    let assertion = assertion_of(&good_parts())?;
    let outcome = set_passkey_assertion(&runtime, &token(), &challenge.session, &assertion);
    assert_eq!(outcome.err(), Some(ZitadelError::Unavailable));
    assert_eq!(runtime.unknown_refusals.load(Ordering::Relaxed), 1);
    override_with(&standin, "PATCH /v2/sessions/555", STATUS_ERROR, &error_body("WEBAU-3M9si"));
    let listed = set_passkey_assertion(&runtime, &token(), &challenge.session, &assertion);
    assert_eq!(listed.err(), Some(ZitadelError::AssertionRefused));
    assert_eq!(runtime.unknown_refusals.load(Ordering::Relaxed), 1);
    override_failure(&standin, "PATCH /v2/sessions/555");
    let failed = set_passkey_assertion(&runtime, &token(), &challenge.session, &assertion);
    assert_eq!(failed.err(), Some(ZitadelError::Unavailable));
    Ok(())
}


#[test]
fn the_patch_carries_the_typed_fields_the_start_token_and_the_login_lifetime() -> TestResult {
    let standin = standin();
    let runtime = runtime(&standin);
    let challenge = start(&runtime)?;
    let with_handle = assertion_of(&good_parts())?;
    let fresh = set_passkey_assertion(&runtime, &token(), &challenge.session, &with_handle)?;
    assert_eq!(fresh.expose_secret(), NEW_TOKEN);
    let seen = seen_with(&standin, "PATCH")?;
    let expected_response = |parts: &Parts| -> Result<Value, TestError> {
        let value = assertion_value(parts);
        Ok(value.get("response").cloned().ok_or("no response")?)
    };
    let body: Value = serde_json::from_str(&seen.body)?;
    assert_eq!(
        body,
        json!({
            "sessionToken": START_TOKEN,
            "checks": {"webAuthN": {"credentialAssertionData": {
                "id": CREDENTIAL_ID, "rawId": CREDENTIAL_ID, "type": "public-key", "response": expected_response(&good_parts())?,
            }}},
            "lifetime": format!("{LOGIN_SESSION_LIFETIME_SECONDS}s"),
        })
    );
    assert_eq!(seen.authorization.as_deref(), Some("Bearer LOGINCLIENTTOKEN"));
    let without = Parts {
        handle: None,
        ..good_parts()
    };
    set_passkey_assertion(&runtime, &token(), &challenge.session, &assertion_of(&without)?)?;
    let second: Value = serde_json::from_str(
        &lock(&standin.calls)
            .iter()
            .filter(|call| call.method == "PATCH")
            .nth(SECOND)
            .map(|call| call.body.clone())
            .ok_or("no second")?,
    )?;
    let response = second.pointer("/checks/webAuthN/credentialAssertionData/response").ok_or("no response")?;
    assert!(response.get("userHandle").is_none());
    Ok(())
}


#[test]
fn a_patch_reply_without_a_usable_token_is_a_bad_reply() -> TestResult {
    let bodies = ["{}", "{\"sessionToken\": \"with space\"}", "{\"sessionToken\": \"\"}", "not json"];
    bodies.iter().try_for_each(|body| -> TestResult {
        assert_eq!(assert_error(STATUS_OK, body)?, Some(ZitadelError::BadReply), "{body}");
        Ok(())
    })
}


#[test]
fn a_foreign_origin_a_wrong_challenge_and_every_other_forged_part_is_refused_before_the_patch() -> TestResult {
    let foreign = [
        "https://evil.example",
        "http://ostyr.example",
        "https://ostyr.example:8443",
        "https://ostyr.example/",
        "https://OSTYR.example",
    ];
    foreign.iter().try_for_each(|origin| -> TestResult {
        refused_before_io(&Parts {
            origin: (*origin).to_owned(),
            ..good_parts()
        })
    })?;
    refused_before_io(&Parts {
        kind: "webauthn.create",
        ..good_parts()
    })?;
    refused_before_io(&Parts {
        challenge: BASE64URL_NOPAD.encode(&[b'd'; CHALLENGE_BYTES]),
        ..good_parts()
    })?;
    refused_before_io(&Parts {
        cross_origin: Some(true),
        ..good_parts()
    })?;
    refused_before_io(&Parts {
        rp_id: "other.example",
        ..good_parts()
    })?;
    refused_before_io(&Parts {
        flags: FLAGS_NO_UP,
        ..good_parts()
    })?;
    refused_before_io(&Parts {
        flags: FLAGS_NO_UV,
        ..good_parts()
    })?;
    refused_before_io(&Parts {
        auth_len: Some(SHORT_AUTH),
        ..good_parts()
    })?;
    refused_before_io(&Parts {
        auth_len: Some(TINY_AUTH),
        ..good_parts()
    })?;
    refused_before_io(&Parts {
        extra_keys: KEY_OVER,
        ..good_parts()
    })
}


#[test]
fn a_client_data_with_a_duplicated_key_or_not_text_is_refused_before_the_patch() -> TestResult {
    let challenge = challenge_text();
    let duplicated_origin = format!("{{\"type\":\"webauthn.get\",\"challenge\":\"{challenge}\",\"origin\":\"{ORIGIN}\",\"origin\":\"{ORIGIN}\"}}");
    let duplicated_challenge =
        format!("{{\"type\":\"webauthn.get\",\"challenge\":\"{challenge}\",\"challenge\":\"{challenge}\",\"origin\":\"{ORIGIN}\"}}");
    let not_text = NOT_UTF8.to_vec();
    let not_json = b"not json".to_vec();
    let not_object = b"[1,2]".to_vec();
    [
        duplicated_origin.into_bytes(),
        duplicated_challenge.into_bytes(),
        not_text,
        not_json,
        not_object,
    ]
    .into_iter()
    .try_for_each(|bytes| -> TestResult {
        refused_before_io(&Parts {
            client_data: Some(bytes),
            ..good_parts()
        })
    })
}


#[test]
fn a_good_assertion_passes_the_client_data_check_with_sixteen_keys_and_without_the_cross_origin_key() -> TestResult {
    let explicit = (challenge_text(), (RP_ID, ORIGIN));
    check_client_data(&assertion_of(&good_parts())?, &explicit.0, explicit.1)?;
    let absent = Parts {
        cross_origin: None,
        extra_keys: KEYS_UNDER,
        ..good_parts()
    };
    check_client_data(&assertion_of(&absent)?, &explicit.0, explicit.1)?;
    let rejected = check_client_data(&assertion_of(&good_parts())?, &explicit.0, (RP_ID, "https://other.example"));
    assert_eq!(rejected.err(), Some(ZitadelError::AssertionRefused));
    Ok(())
}


fn parse_refused(text: &str) -> bool {
    parse_assertion(text.as_bytes()).err() == Some(ZitadelError::AssertionRefused)
}


fn with_change(change: impl FnOnce(&mut Value)) -> String {
    let mut value = assertion_value(&good_parts());
    change(&mut value);
    value.to_string()
}


#[test]
fn the_assertion_parse_refuses_extra_keys_wrong_shapes_and_oversized_fields() -> TestResult {
    let over = "a".repeat(OVER_BYTES + OVER_BYTES);
    let cases = [
        with_change(|value| set_at(value, "/extra", json!(1))),
        with_change(|value| set_at(value, "/response/extra", json!(1))),
        with_change(|value| set_at(value, "/type", json!("password"))),
        with_change(|value| set_at(value, "/rawId", json!("OTHERID"))),
        with_change(|value| set_at(value, "/id", json!(""))),
        with_change(|value| set_at(value, "/id", json!("a".repeat(ENCODED_OVER)))),
        with_change(|value| set_at(value, "/response/clientDataJSON", json!("a".repeat(CLIENT_DATA_OVER)))),
        with_change(|value| set_at(value, "/response/clientDataJSON", json!(""))),
        with_change(|value| set_at(value, "/response/clientDataJSON", json!("YQ=="))),
        with_change(|value| set_at(value, "/response/authenticatorData", json!("a".repeat(ENCODED_OVER)))),
        with_change(|value| set_at(value, "/response/signature", json!("a".repeat(ENCODED_OVER)))),
        with_change(|value| set_at(value, "/response/signature", json!("sig+nature"))),
        with_change(|value| set_at(value, "/response/userHandle", json!("a".repeat(HANDLE_OVER)))),
        with_change(|value| set_at(value, "/response/userHandle", json!("a b"))),
        with_change(|value| set_at(value, "/clientExtensionResults", json!({"appid": true}))),
        with_change(|value| set_at(value, "/response/signature", json!(over.clone()))),
        "not json".to_owned(),
        "[]".to_owned(),
    ];
    cases.iter().try_for_each(|text| -> TestResult {
        assert!(parse_refused(text), "{text}");
        Ok(())
    })?;
    let oversized = vec![b' '; ASSERTION_BODY_MAX + 1];
    assert_eq!(parse_assertion(&oversized).err(), Some(ZitadelError::AssertionRefused));
    Ok(())
}


#[test]
fn the_two_optional_browser_keys_are_accepted_and_dropped() -> TestResult {
    let accepted = [
        with_change(|value| set_at(value, "/authenticatorAttachment", json!("platform"))),
        with_change(|value| set_at(value, "/authenticatorAttachment", Value::Null)),
        with_change(|value| set_at(value, "/clientExtensionResults", json!({}))),
        with_change(|value| set_at(value, "/response/userHandle", Value::Null)),
    ];
    accepted.iter().try_for_each(|text| -> TestResult {
        assert!(parse_assertion(text.as_bytes()).is_ok(), "{text}");
        Ok(())
    })?;
    let standin = standin();
    let runtime = runtime(&standin);
    let challenge = start(&runtime)?;
    let attached = with_change(|value| set_at(value, "/authenticatorAttachment", json!("PEERATTACHMENTMARKER")));
    set_passkey_assertion(&runtime, &token(), &challenge.session, &parse_assertion(attached.as_bytes())?)?;
    assert!(!seen_with(&standin, "PATCH")?.body.contains("PEERATTACHMENTMARKER"));
    Ok(())
}


fn session_check(web_authn: Value, organisation: &str) -> Result<Result<(), ZitadelError>, TestError> {
    let standin = standin();
    override_with(&standin, "GET /v2/sessions/555", STATUS_OK, &session_body(web_authn, organisation));
    Ok(check_passkey_session(&runtime(&standin), &token(), SESSION_ID, now()))
}


#[test]
fn the_session_must_show_a_user_verified_passkey_of_this_flow_and_organisation() -> TestResult {
    assert_eq!(session_check(good_factor(), ORGANISATION)?, Ok(()));
    let refusals = [
        (
            json!({"verifiedAt": FRESH, "userVerified": false}),
            ORGANISATION,
            ZitadelError::FactorMissing,
        ),
        (json!({"verifiedAt": FRESH}), ORGANISATION, ZitadelError::FactorMissing),
        (
            json!({"verifiedAt": STALE, "userVerified": true}),
            ORGANISATION,
            ZitadelError::FactorMissing,
        ),
        (json!({"userVerified": true}), ORGANISATION, ZitadelError::FactorMissing),
        (
            json!({"verifiedAt": "yesterday", "userVerified": true}),
            ORGANISATION,
            ZitadelError::BadReply,
        ),
        (Value::Null, ORGANISATION, ZitadelError::FactorMissing),
        (good_factor(), "456", ZitadelError::WrongOrganisation),
    ];
    refusals.iter().try_for_each(|(factor, organisation, error)| -> TestResult {
        assert_eq!(session_check(factor.clone(), organisation)?, Err(*error), "{factor}");
        Ok(())
    })
}


#[test]
fn a_password_and_a_totp_factor_are_neither_needed_nor_sufficient() -> TestResult {
    let standin = standin();
    let body = json!({"session": {"id": SESSION_ID, "factors": {
        "user": {"verifiedAt": FRESH, "organizationId": ORGANISATION},
        "password": {"verifiedAt": FRESH},
        "totp": {"verifiedAt": FRESH},
    }}})
    .to_string();
    override_with(&standin, "GET /v2/sessions/555", STATUS_OK, &body);
    let outcome = check_passkey_session(&runtime(&standin), &token(), SESSION_ID, now());
    assert_eq!(outcome, Err(ZitadelError::FactorMissing));
    override_with(&standin, "GET /v2/sessions/555", STATUS_NOT_FOUND, "{}");
    assert_eq!(
        check_passkey_session(&runtime(&standin), &token(), SESSION_ID, now()),
        Err(ZitadelError::Refused)
    );
    Ok(())
}


#[test]
fn a_good_login_uses_the_new_token_for_the_callback_and_deletes_after_the_guard_drops() -> TestResult {
    let standin = standin();
    let runtime = runtime(&standin);
    let granted = login_with(&runtime, &assertion_of(&good_parts())?)??;
    assert_eq!(
        requests(&standin),
        [
            "POST /v2/sessions",
            "PATCH /v2/sessions/555",
            "GET /v2/sessions/555",
            "POST /v2/oidc/auth_requests/V2_77"
        ]
    );
    let callback = lock(&standin.calls)
        .iter()
        .find(|seen| seen.path.starts_with("/v2/oidc"))
        .cloned()
        .ok_or("no callback")?;
    let body: Value = serde_json::from_str(&callback.body)?;
    assert_eq!(body, json!({"session": {"sessionId": SESSION_ID, "sessionToken": NEW_TOKEN}}));
    assert!(!callback.body.contains(START_TOKEN));
    assert_eq!(granted.callback.code.expose_secret(), "THECODE");
    drop(granted);
    assert_eq!(requests(&standin).last().map(String::as_str), Some("DELETE /v2/sessions/555"));
    Ok(())
}


#[test]
fn every_failed_step_of_a_login_deletes_the_session() -> TestResult {
    let standin_for = |key: &str, status: u16, body: &str| {
        let standin = standin();
        override_with(&standin, key, status, body);
        standin
    };
    let failures = [
        (
            standin_for("PATCH /v2/sessions/555", STATUS_ERROR, &error_body("WEBAU-3M9si")),
            ZitadelError::AssertionRefused,
        ),
        (
            standin_for(
                "GET /v2/sessions/555",
                STATUS_OK,
                &session_body(json!({"verifiedAt": FRESH, "userVerified": false}), ORGANISATION),
            ),
            ZitadelError::FactorMissing,
        ),
        (
            standin_for("POST /v2/oidc/auth_requests/V2_77", STATUS_BAD_REQUEST, "{}"),
            ZitadelError::Refused,
        ),
    ];
    failures.iter().try_for_each(|(standin, error)| -> TestResult {
        let runtime = runtime(standin);
        let outcome = login_with(&runtime, &assertion_of(&good_parts())?)?;
        assert_eq!(outcome.err(), Some(*error));
        assert_eq!(requests(standin).last().map(String::as_str), Some("DELETE /v2/sessions/555"));
        Ok(())
    })
}


#[test]
fn a_login_without_a_token_or_without_a_party_fails_closed() -> TestResult {
    let standin = standin();
    let assertion = assertion_of(&good_parts())?;
    let config = oidc_config()?;
    let request = core_api::zitadel_login::AuthRequest {
        id: REQUEST_ID.to_owned(),
        state: STATE.to_owned(),
    };
    let tokenless = runtime_with(&standin, no_token, (Some(RP_ID), Some(ORIGIN)));
    let challenge = start(&runtime(&standin))?;
    let outcome = passkey_login(&tokenless, &config, &request, (challenge, &assertion), (now(), "203.0.113.9"));
    assert_eq!(outcome.err(), Some(ZitadelError::TokenFile));
    let no_origin = runtime_with(&standin, good_token, (Some(RP_ID), None));
    let second = start(&runtime(&standin))?;
    let missing = passkey_login(&no_origin, &config, &request, (second, &assertion), (now(), "203.0.113.9"));
    assert_eq!(missing.err(), Some(ZitadelError::Internal));
    let no_party = runtime_with(&standin, good_token, (None, None));
    let third = start(&runtime(&standin))?;
    let absent = passkey_login(&no_party, &config, &request, (third, &assertion), (now(), "203.0.113.9"));
    assert_eq!(absent.err(), Some(ZitadelError::Internal));
    Ok(())
}


#[test]
fn the_relying_party_pair_is_both_or_neither_and_the_origin_is_serialised_once() -> TestResult {
    let party = |rp_id: Option<&str>, rp_origin: Option<&str>| check_passkey_party(&zitadel_config(rp_id, rp_origin));
    assert_eq!(party(None, None), Ok(None));
    assert_eq!(party(Some(RP_ID), Some(ORIGIN)), Ok(Some(ORIGIN.to_owned())));
    assert_eq!(
        party(Some(RP_ID), Some("https://Login.Ostyr.example:443")),
        Ok(Some("https://login.ostyr.example".to_owned()))
    );
    assert_eq!(
        party(Some(RP_ID), Some("https://ostyr.example:8443")),
        Ok(Some("https://ostyr.example:8443".to_owned()))
    );
    let refused = [
        (Some(RP_ID), None),
        (None, Some(ORIGIN)),
        (Some("Ostyr.example"), Some(ORIGIN)),
        (Some("-ostyr.example"), Some(ORIGIN)),
        (Some(RP_ID), Some("http://ostyr.example")),
        (Some(RP_ID), Some("https://ostyr.example/path")),
        (Some(RP_ID), Some("https://user@ostyr.example")),
        (Some(RP_ID), Some("https://other.example")),
        (Some(RP_ID), Some("https://notostyr.example")),
        (Some(RP_ID), Some("not a url")),
    ];
    refused
        .iter()
        .for_each(|(rp_id, rp_origin)| assert!(party(*rp_id, *rp_origin).is_err(), "{rp_id:?} {rp_origin:?}"));
    Ok(())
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
fn peer_text_reaches_no_error_text_log_line_or_source() -> TestResult {
    let markers = ["PEERTEXTMARKER", "PEERDETAILMARKER", "PEERIDMARKER", "peerlowermarker"];
    let (texts, log) = capture(|| -> Result<Vec<String>, TestError> {
        let mut texts = Vec::new();
        [
            (STATUS_BAD_REQUEST, "peerlowermarker"),
            (STATUS_ERROR, "WEBAU-9zzzz"),
            (STATUS_NOT_FOUND, "QUERY-Dfbg2"),
        ]
        .iter()
        .try_for_each(|(status, id)| -> TestResult {
            let error = start_error(*status, &error_body(id))?;
            texts.push(format!("{error:?}{}", error.map_or_else(|| "none".to_owned(), |found| found.to_string())));
            let refused = assert_error(*status, &error_body(id))?;
            texts.push(format!(
                "{refused:?}{}",
                refused.map_or_else(|| "none".to_owned(), |found| found.to_string())
            ));
            Ok(())
        })?;
        let hostile = with_change(|value| {
            set_at(value, "/id", json!("PEERIDMARKER"));
            set_at(value, "/rawId", json!("PEERIDMARKER"));
            set_at(value, "/extra", json!("PEERTEXTMARKER"));
        });
        let parsed = parse_assertion(hostile.as_bytes());
        texts.push(format!("{:?}", parsed.as_ref().err()));
        texts.push(parsed.err().map_or_else(|| "none".to_owned(), |found| found.to_string()));
        let broken = broken_start(|body| set_at(body, "/sessionId", json!("PEERIDMARKER")))?;
        texts.push(format!("{broken:?}"));
        let standin = standin();
        override_with(&standin, "GET /v2/sessions/555", STATUS_OK, "{\"session\": \"PEERTEXTMARKER\"}");
        let unreadable = check_passkey_session(&runtime(&standin), &token(), SESSION_ID, now());
        texts.push(format!("{unreadable:?}"));
        Ok(texts)
    });
    let joined = texts?.join("|");
    markers.iter().for_each(|marker| {
        assert!(!joined.contains(marker), "{marker} in {joined}");
        assert!(!log.contains(marker), "{marker} in {log}");
    });
    assert!(
        !log.contains(START_TOKEN) && !log.contains(NEW_TOKEN) && !log.contains(LOGIN_TOKEN),
        "{log}"
    );
    Ok(())
}
