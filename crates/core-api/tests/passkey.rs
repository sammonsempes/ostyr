#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/http.rs"]
mod http;
#[path = "support/limits.rs"]
mod limits;
#[path = "support/logging.rs"]
mod logging;
#[path = "support/soft.rs"]
mod soft;
#[path = "support/types.rs"]
mod types;


use axum::body::{Body, Bytes};
use axum::http::{Response, StatusCode};
use axum::Router;
use core_api::config::SETTING_WEBAUTHN;
use core_api::error::StartupError;
use core_api::failure::error_response;
use core_api::logging::reloadable_dispatch;
use core_api::model::{ApiError, ApiSettings, ApiState};
use core_api::passkey::{
    allowed_byte, clear_passwordless, forbidden_line, load_webauthn, note_pool_full, note_source_full, parse_start_body, passkey_failure, start_room,
    valid_origin, valid_rp_id, WEBAUTHN_FILE_MAX_BYTES,
};
use core_api::reload::{build_settings, switch_webauthn, watched_settings_files, FINGERPRINT_WEBAUTHN};
use core_api::state::{auth_context, auth_inputs, lock_auth, refresh_accounts};
use core_audit::log::new_log;
use core_audit::model::GENESIS_HASH;
use core_auth::error::AuthError;
use core_auth::limiter::{passkey_start_key, SOURCE_MAX_FAILURES};
use core_auth::model::ChallengeKind;
use core_auth::random::os_random;
use core_auth::rbac::parse_catalog;
use core_auth::service::State as AuthState;
use core_auth::session::{create_session, mark_sessions_revoked};
use core_auth::store::{load_store_file, update_store_file};
use core_auth::webauthn::PASSWORDLESS_SOURCE_MAX;
use core_auth::webauthn::{
    register_finish, register_start, user_uuid, RegistrationRequest, ANONYMOUS_CHALLENGE_MAX, CHALLENGE_SECONDS, PASSKEY_START_MAX,
};
use core_config::load::load_module;
use core_config::reload::ReloadContext;
use data_encoding::BASE64URL_NOPAD;
use fixture::{fixture, fixture_with, keep, Fixture, PASSWORD, READER};
use http::{audit_lines, body_json, call, client, login_body, login_token, request, send_from};
use limits::with_limits;
use logging::{capture_dispatch, ANCHOR};
use secrecy::ExposeSecret;
use serde_json::{json, Value};
use soft::{discoverable_assertion, edited, origin, register_with, soft_passkey};
use std::fs::{self, File};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use time::OffsetDateTime;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::{TestError, TestResult};
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{PublicKeyCredential, RequestChallengeResponse};


const START: &str = "/auth/passkey/start";


const FINISH: &str = "/auth/passkey/finish";


const RP_ID: &str = "ostyr.example";


const ORIGIN: &str = "https://ostyr.example";


const WEBAUTHN_YAML: &str = "rp_id: ostyr.example\nrp_origin: https://ostyr.example\nrp_name: Ostyr\n";


const OTHER_YAML: &str = "rp_id: other.example\nrp_origin: https://other.example\nrp_name: Other\n";


const MARKER: &str = "MARKERMARKERMARKER";


const HANG_GUARD: Duration = Duration::from_secs(120);


const BODY_OVER_LIMIT: usize = 16_385;


const SOURCES_FOR_POOL: u8 = 33;


const STARTS_PER_SOURCE: usize = PASSWORDLESS_SOURCE_MAX;


const LONG_AGO_SECONDS: i64 = 400;


const OTHER_SOURCE: u8 = 3;


const LOCK_SOURCE: u8 = 6;


const FRESH_SOURCE: u8 = 7;


const FAILURES_TO_LOCK_ACCOUNT: usize = 5;


const TEMP_SUFFIX_LENGTH: usize = 8;


const POWER_OF_TWO_WARNINGS: usize = 4;


const MAX_ATTEMPTS_ONE: usize = 1;


const HIGH_COUNTER: u64 = 1000;


const HIGH_BYTE: u8 = 0x80;


const DELETE_BYTE: u8 = 0x7F;


const SECOND_SOURCE: u8 = 2;


const SECOND_LINE: usize = 2;


const FIRST_SOURCE_ADDRESS: &str = "127.0.0.2";


const SHORT_BODY: &str = "{";


struct Rig {
    fx: Fixture,
    soft: SoftPasskey,
    credential: String,
    webauthn_file: PathBuf,
}


fn rig_with(adjust: impl FnOnce(ApiState) -> Result<ApiState, TestError>) -> Result<Rig, TestError> {
    LazyLock::force(&ANCHOR);
    let fx = fixture_with(adjust)?;
    let webauthn_file = fx.dir.path().join("webauthn.yaml");
    fs::write(&webauthn_file, WEBAUTHN_YAML)?;
    fx.state.webauthn.store(Some(Arc::new(load_webauthn(&webauthn_file)?)));
    let mut soft = soft_passkey();
    let credential = register_reader(&fx, &mut soft)?;
    Ok(Rig {
        fx,
        soft,
        credential,
        webauthn_file,
    })
}


fn rig() -> Result<Rig, TestError> {
    rig_with(keep)
}


fn register_reader(fx: &Fixture, soft: &mut SoftPasskey) -> Result<String, TestError> {
    let runtime = fx.state.webauthn.load_full().ok_or("no relying party")?;
    let mut auth = lock_auth(&fx.state);
    refresh_accounts(&fx.state, &mut auth)?;
    let now = OffsetDateTime::now_utc();
    let token = create_session(&mut auth.sessions, READER, now, os_random)?;
    let inputs = auth_inputs(&fx.state);
    let context = auth_context(&fx.state, "register", &fx.state.verify, &inputs);
    let (challenge, options) = register_start(&mut auth, &context, &runtime.webauthn, now, token.expose_secret(), READER)?;
    let response = register_with(soft, &origin(ORIGIN)?, options)?;
    let finished = RegistrationRequest {
        username: READER.to_owned(),
        challenge_id: challenge,
        name: "laptop".to_owned(),
        response,
    };
    let identifier = register_finish(&mut auth, &context, &runtime.webauthn, now, token.expose_secret(), &finished)?;
    let credentials = auth.credentials.clone();
    auth.sessions.clear();
    drop(auth);
    update_store_file(&fx.config.accounts_store, os_random, |_, stored| {
        stored.clone_from(&credentials);
        Ok(())
    })?
    .saved?;
    Ok(identifier)
}


async fn post(router: &Router, source: u8, path: &str, body: Body) -> Result<Response<Body>, TestError> {
    send_from(router, client(source), request("POST", path, None, body)?).await
}


async fn start_from(rig: &Rig, source: u8) -> Result<(String, RequestChallengeResponse), TestError> {
    let response = post(&rig.fx.router, source, START, Body::empty()).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let json = body_json(response).await?;
    let identifier = json.get("challenge_id").and_then(Value::as_str).ok_or("no challenge id")?.to_owned();
    Ok((identifier, serde_json::from_value(json.get("options").ok_or("no options")?.clone())?))
}


fn sign(rig: &mut Rig, options: RequestChallengeResponse) -> Result<PublicKeyCredential, TestError> {
    let handle = BASE64URL_NOPAD.encode(user_uuid(READER).as_bytes());
    discoverable_assertion(&mut rig.soft, &origin(ORIGIN)?, options, (&rig.credential, &handle))
}


fn finish_body(identifier: &str, response: &PublicKeyCredential) -> Result<Body, TestError> {
    Ok(Body::from(
        json!({ "challenge_id": identifier, "response": serde_json::to_value(response)? }).to_string(),
    ))
}


async fn finish_from(rig: &Rig, source: u8, identifier: &str, response: &PublicKeyCredential) -> Result<Response<Body>, TestError> {
    post(&rig.fx.router, source, FINISH, finish_body(identifier, response)?).await
}


async fn login_with_passkey(rig: &mut Rig, source: u8) -> Result<Response<Body>, TestError> {
    let (identifier, options) = start_from(rig, source).await?;
    let response = sign(rig, options)?;
    finish_from(rig, source, &identifier, &response).await
}


#[derive(Debug, PartialEq, Eq)]
struct Shape {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}


async fn shape_of(response: Response<Body>) -> Result<Shape, TestError> {
    let status = response.status();
    let mut headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .filter(|(name, _)| name.as_str() != "x-request-id")
        .map(|(name, value)| Ok((name.to_string(), value.to_str()?.to_owned())))
        .collect::<Result<_, TestError>>()?;
    headers.sort();
    let bytes = axum::body::to_bytes(response.into_body(), http::BODY_READ_LIMIT).await?;
    Ok(Shape {
        status,
        headers,
        body: bytes.to_vec(),
    })
}


async fn code_of(response: Response<Body>) -> Result<(StatusCode, String), TestError> {
    let status = response.status();
    let json = body_json(response).await?;
    let code = json.pointer("/error/code").and_then(Value::as_str).ok_or("no error code")?;
    Ok((status, code.to_owned()))
}


fn audit_text(fx: &Fixture) -> Result<String, TestError> {
    Ok(fs::read_to_string(&fx.config.audit_log)?)
}


fn reasons(fx: &Fixture) -> Result<Vec<String>, TestError> {
    Ok(audit_lines(fx)?
        .iter()
        .filter_map(|line| line.pointer("/parameters/reason").and_then(Value::as_str).map(str::to_owned))
        .collect())
}


fn edit_store(fx: &Fixture, change: impl FnOnce(&mut Value)) -> TestResult {
    let text = fs::read_to_string(&fx.config.accounts_store)?;
    let mut document: Value = serde_json::from_str(&text)?;
    change(&mut document);
    let mode = fs::metadata(&fx.config.accounts_store)?.permissions();
    fs::write(&fx.config.accounts_store, document.to_string())?;
    fs::set_permissions(&fx.config.accounts_store, mode)?;
    Ok(())
}


#[tokio::test]
async fn a_passkey_login_gives_a_session_that_me_accepts_and_the_store_remembers_it() -> TestResult {
    let mut rig = rig()?;
    let (identifier, options) = start_from(&rig, 1).await?;
    let response = sign(&mut rig, options)?;
    let reply = finish_from(&rig, 1, &identifier, &response).await?;
    assert_eq!(reply.status(), StatusCode::OK);
    let json = body_json(reply).await?;
    assert_eq!(json.get("token_type"), Some(&json!("Bearer")));
    let token = json.get("token").and_then(Value::as_str).ok_or("no token")?.to_owned();
    let me = call(&rig.fx.router, "GET", "/auth/me", Some(&token)).await?;
    assert_eq!(me.status(), StatusCode::OK);
    assert_eq!(body_json(me).await?.get("username"), Some(&json!(READER)));
    let (_, credentials) = load_store_file(&rig.fx.config.accounts_store)?;
    assert!(credentials.get(READER).into_iter().flatten().all(|stored| stored.last_used.is_some()));
    let password_token = login_token(&rig.fx.router).await?;
    assert_ne!(password_token, token);
    let audit = audit_text(&rig.fx)?;
    assert!(!audit.contains(&token));
    assert!(!audit.contains(&identifier));
    let methods: Vec<&str> = audit.lines().filter(|line| line.contains("\"method\":\"passkey\"")).collect();
    assert_eq!(methods.len(), 1);
    let sources: Vec<Value> = audit_lines(&rig.fx)?
        .into_iter()
        .filter(|line| {
            line.get("action")
                .and_then(Value::as_str)
                .is_some_and(|action| action.starts_with("auth."))
        })
        .filter_map(|line| line.pointer("/parameters/source").cloned())
        .collect();
    assert!(sources.contains(&json!(FIRST_SOURCE_ADDRESS)));
    assert!(sources
        .iter()
        .all(|source| *source == json!(FIRST_SOURCE_ADDRESS) || *source == json!("127.0.0.1")));
    Ok(())
}


#[tokio::test]
async fn every_refusal_of_a_finish_is_byte_identical() -> TestResult {
    let mut rig = rig()?;
    let (replayed, options) = start_from(&rig, 1).await?;
    let response = sign(&mut rig, options)?;
    assert_eq!(finish_from(&rig, 1, &replayed, &response).await?.status(), StatusCode::OK);
    let replay = shape_of(finish_from(&rig, 1, &replayed, &response).await?).await?;
    let unknown_challenge = shape_of(finish_from(&rig, 1, "00000000000000000000000000000000", &response).await?).await?;
    let (bad_signature_id, bad_options) = start_from(&rig, 1).await?;
    let signed = sign(&mut rig, bad_options)?;
    let forged = edited(&signed, "/response/signature", json!("AAAA"))?;
    let bad_signature = shape_of(finish_from(&rig, 1, &bad_signature_id, &forged).await?).await?;
    let (expired_id, expired_options) = start_from(&rig, 1).await?;
    let expired_response = sign(&mut rig, expired_options)?;
    lock_auth(&rig.fx.state).challenges.values_mut().for_each(|challenge| {
        challenge.created_at -= time::Duration::seconds(CHALLENGE_SECONDS + LONG_AGO_SECONDS);
    });
    let expired = shape_of(finish_from(&rig, 1, &expired_id, &expired_response).await?).await?;
    edit_store(&rig.fx, |document| {
        if let Some(credentials) = document.pointer_mut("/credentials") {
            *credentials = json!([]);
        }
    })?;
    let (gone_id, gone_options) = start_from(&rig, 1).await?;
    let gone_response = sign(&mut rig, gone_options)?;
    let unknown_credential = shape_of(finish_from(&rig, 1, &gone_id, &gone_response).await?).await?;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    [&unknown_challenge, &bad_signature, &expired, &unknown_credential]
        .iter()
        .for_each(|other| assert_eq!(**other, replay));
    let found = reasons(&rig.fx)?;
    ["bad_challenge", "assertion_invalid", "challenge_expired", "unknown_credential"]
        .iter()
        .for_each(|reason| assert!(found.iter().any(|seen| seen == reason), "{reason} in {found:?}"));
    Ok(())
}


#[tokio::test]
async fn a_refused_finish_still_consumes_its_challenge() -> TestResult {
    let mut rig = rig()?;
    let (identifier, options) = start_from(&rig, 1).await?;
    let response = sign(&mut rig, options)?;
    let forged = edited(&response, "/response/signature", json!("AAAA"))?;
    assert_eq!(finish_from(&rig, 1, &identifier, &forged).await?.status(), StatusCode::UNAUTHORIZED);
    assert!(lock_auth(&rig.fx.state).challenges.is_empty());
    assert_eq!(finish_from(&rig, 1, &identifier, &response).await?.status(), StatusCode::UNAUTHORIZED);
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "bad_challenge"));
    Ok(())
}


#[tokio::test]
async fn addresses_of_one_ipv6_prefix_share_the_start_counter() -> TestResult {
    let rig = rig()?;
    let first: SocketAddr = "[2001:db8:1:2::1]:40000".parse()?;
    let second: SocketAddr = "[2001:db8:1:2:ffff::9]:40000".parse()?;
    let elsewhere: SocketAddr = "[2001:db8:1:3::1]:40000".parse()?;
    for _ in 0..PASSKEY_START_MAX {
        lock_auth(&rig.fx.state).challenges.clear();
        let reply = send_from(&rig.fx.router, first, request("POST", START, None, Body::empty())?).await?;
        assert_eq!(reply.status(), StatusCode::OK);
    }
    let same_prefix = send_from(&rig.fx.router, second, request("POST", START, None, Body::empty())?).await?;
    assert_eq!(same_prefix.status(), StatusCode::TOO_MANY_REQUESTS);
    lock_auth(&rig.fx.state).challenges.clear();
    let other_prefix = send_from(&rig.fx.router, elsewhere, request("POST", START, None, Body::empty())?).await?;
    assert_eq!(other_prefix.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_replayed_lower_counter_is_refused_after_a_forced_refresh() -> TestResult {
    let mut rig = rig()?;
    let (first_id, first_options) = start_from(&rig, 1).await?;
    let (second_id, second_options) = start_from(&rig, 1).await?;
    let older = sign(&mut rig, first_options)?;
    let newer = sign(&mut rig, second_options)?;
    assert_eq!(finish_from(&rig, 1, &second_id, &newer).await?.status(), StatusCode::OK);
    {
        let mut auth = lock_auth(&rig.fx.state);
        refresh_accounts(&rig.fx.state, &mut auth)?;
    }
    let refused = finish_from(&rig, 1, &first_id, &older).await?;
    assert_eq!(code_of(refused).await?, (StatusCode::UNAUTHORIZED, "invalid_credentials".to_owned()));
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "counter_regression"));
    Ok(())
}


#[tokio::test]
async fn a_stored_counter_above_the_assertion_is_a_regression() -> TestResult {
    let mut rig = rig()?;
    edit_store(&rig.fx, |document| {
        if let Some(counter) = document.pointer_mut("/credentials/0/passkey/cred/counter") {
            *counter = json!(HIGH_COUNTER);
        }
    })?;
    let refused = login_with_passkey(&mut rig, 1).await?;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "counter_regression"));
    Ok(())
}


#[tokio::test]
async fn a_credential_removed_between_start_and_finish_is_unknown() -> TestResult {
    let mut rig = rig()?;
    let (identifier, options) = start_from(&rig, 1).await?;
    let response = sign(&mut rig, options)?;
    update_store_file(&rig.fx.config.accounts_store, os_random, |_, credentials| {
        credentials.clear();
        Ok(())
    })?
    .saved?;
    assert_eq!(finish_from(&rig, 1, &identifier, &response).await?.status(), StatusCode::UNAUTHORIZED);
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "unknown_credential"));
    Ok(())
}


#[tokio::test]
async fn starts_from_one_source_reach_the_documented_cap_and_another_source_still_works() -> TestResult {
    let rig = rig()?;
    let mut statuses = Vec::new();
    for _ in 0..=PASSKEY_START_MAX {
        lock_auth(&rig.fx.state).challenges.clear();
        statuses.push(post(&rig.fx.router, SECOND_SOURCE, START, Body::empty()).await?.status());
    }
    assert!(statuses.iter().take(PASSKEY_START_MAX).all(|status| *status == StatusCode::OK));
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    assert_eq!(post(&rig.fx.router, OTHER_SOURCE, START, Body::empty()).await?.status(), StatusCode::OK);
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "locked"));
    Ok(())
}


#[tokio::test]
async fn without_the_setting_both_routes_answer_503_after_the_body_is_read() -> TestResult {
    let fx = fixture()?;
    for path in [START, FINISH] {
        let complete = post(&fx.router, 1, path, Body::from("not json at all")).await?;
        assert_eq!(
            code_of(complete).await?,
            (StatusCode::SERVICE_UNAVAILABLE, "passkeys_unavailable".to_owned())
        );
        let empty = post(&fx.router, 1, path, Body::empty()).await?;
        assert_eq!(empty.status(), StatusCode::SERVICE_UNAVAILABLE);
        let trickled = Body::from_stream(tokio_stream::pending::<Result<Bytes, std::io::Error>>());
        let late = tokio::time::timeout(HANG_GUARD, post(&fx.router, 1, path, trickled)).await??;
        assert_eq!(late.status(), StatusCode::REQUEST_TIMEOUT);
    }
    Ok(())
}


#[tokio::test]
async fn bodies_are_bounded_and_strict() -> TestResult {
    let mut rig = rig()?;
    let big = "x".repeat(BODY_OVER_LIMIT);
    assert_eq!(
        post(&rig.fx.router, 1, FINISH, Body::from(big.clone())).await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        post(&rig.fx.router, 1, START, Body::from(big)).await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    for body in [r#"{"a":1}"#, "[]", SHORT_BODY, r#"{"source":"10.0.0.1"}"#] {
        let refused = post(&rig.fx.router, 1, START, Body::from(body)).await?;
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(code_of(refused).await?, (StatusCode::BAD_REQUEST, "bad_request".to_owned()), "{body}");
    }
    assert_eq!(post(&rig.fx.router, 1, START, Body::from("{}")).await?.status(), StatusCode::OK);
    let (identifier, options) = start_from(&rig, 1).await?;
    let response = sign(&mut rig, options)?;
    for key in ["source", "username", "tenant"] {
        let mut document = json!({ "challenge_id": identifier, "response": serde_json::to_value(&response)? });
        document.as_object_mut().ok_or("not an object")?.insert(key.to_owned(), json!("x"));
        let refused = post(&rig.fx.router, 1, FINISH, Body::from(document.to_string())).await?;
        assert_eq!(code_of(refused).await?, (StatusCode::BAD_REQUEST, "bad_request".to_owned()));
    }
    let largest = finish_body(&identifier, &response)?;
    let size = axum::body::to_bytes(largest, http::BODY_READ_LIMIT).await?.len();
    assert!(size < BODY_OVER_LIMIT - 1);
    assert_eq!(finish_from(&rig, 1, &identifier, &response).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn text_inside_a_refused_body_reaches_no_reply_log_or_audit() -> TestResult {
    let log_dir = tempfile::tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = capture_dispatch(BoxMakeWriter::new(Mutex::new(File::create(&log_path)?)));
    let mut rig = rig_with(|state| Ok(ApiState { dispatch, ..state }))?;
    let outer = post(
        &rig.fx.router,
        1,
        FINISH,
        Body::from(json!({ "challenge_id": MARKER, "response": MARKER }).to_string()),
    )
    .await?;
    let Shape {
        status: outer_status,
        headers: outer_headers,
        body: outer_body,
    } = shape_of(outer).await?;
    assert_eq!(outer_status, StatusCode::BAD_REQUEST);
    let (identifier, options) = start_from(&rig, 1).await?;
    let signed = sign(&mut rig, options)?;
    let client_data = BASE64URL_NOPAD.encode(
        json!({ "type": "webauthn.get", "challenge": MARKER, "origin": MARKER })
            .to_string()
            .as_bytes(),
    );
    let forged = edited(&signed, "/response/clientDataJSON", json!(client_data))?;
    let inner = finish_from(&rig, 1, &identifier, &forged).await?;
    let Shape {
        status: inner_status,
        headers: inner_headers,
        body: inner_body,
    } = shape_of(inner).await?;
    assert_eq!(inner_status, StatusCode::UNAUTHORIZED);
    let everything = [
        String::from_utf8(outer_body)?,
        String::from_utf8(inner_body)?,
        format!("{outer_headers:?}{inner_headers:?}"),
        fs::read_to_string(&log_path)?,
        audit_text(&rig.fx)?,
    ];
    everything.iter().for_each(|text| assert!(!text.contains(MARKER)));
    Ok(())
}


const MARKER_BYTES: &str = "77, 65, 82, 75, 69, 82";


const MARKER_REPEAT: usize = 8;


async fn forged_log(level: LevelFilter, pointer: &str, replacement: Value) -> Result<String, TestError> {
    let log_dir = tempfile::tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let (dispatch, _handle) = reloadable_dispatch(BoxMakeWriter::new(Mutex::new(File::create(&log_path)?)), level);
    LazyLock::force(&ANCHOR);
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let mut rig = rig()?;
    let (identifier, options) = start_from(&rig, 1).await?;
    let signed = sign(&mut rig, options)?;
    let forged = edited(&signed, pointer, replacement)?;
    assert_eq!(finish_from(&rig, 1, &identifier, &forged).await?.status(), StatusCode::UNAUTHORIZED);
    Ok(fs::read_to_string(&log_path)?)
}


#[tokio::test]
async fn a_debug_level_log_holds_no_text_of_a_forged_client_data() -> TestResult {
    let client_data = BASE64URL_NOPAD.encode(
        json!({ "type": "webauthn.get", "challenge": "AAAA", "origin": MARKER })
            .to_string()
            .as_bytes(),
    );
    let log = forged_log(LevelFilter::DEBUG, "/response/clientDataJSON", json!(client_data)).await?;
    assert!(!log.contains(MARKER));
    Ok(())
}


#[tokio::test]
async fn a_log_holds_no_bytes_of_a_forged_authenticator_data_at_any_level() -> TestResult {
    let authenticator_data = json!(BASE64URL_NOPAD.encode(MARKER.repeat(MARKER_REPEAT).as_bytes()));
    let logs = [
        forged_log(LevelFilter::INFO, "/response/authenticatorData", authenticator_data.clone()).await?,
        forged_log(LevelFilter::DEBUG, "/response/authenticatorData", authenticator_data).await?,
    ];
    logs.iter().for_each(|log| {
        assert!(!log.contains(MARKER));
        assert!(!log.contains(MARKER_BYTES));
        assert!(!log.contains("webauthn_rs"));
    });
    Ok(())
}


#[test]
fn one_function_maps_every_refusal_and_the_refusals_are_indistinguishable() -> TestResult {
    let refusals = [
        AuthError::InvalidCredentials,
        AuthError::ChallengeInvalid,
        AuthError::ChallengeExpired,
        AuthError::UnknownCredential,
        AuthError::CounterRegression,
        AuthError::ExternalAccount,
        AuthError::WebauthnRequired,
        AuthError::Webauthn(webauthn_rs::prelude::WebauthnError::CredentialPossibleCompromise),
    ];
    refusals
        .iter()
        .for_each(|error| assert_eq!(passkey_failure(error), ApiError::InvalidCredentials));
    assert_eq!(
        passkey_failure(&AuthError::Locked {
            until: OffsetDateTime::now_utc()
        }),
        ApiError::TooManyRequests
    );
    assert_eq!(passkey_failure(&AuthError::TooManyChallenges), ApiError::Busy);
    assert_eq!(passkey_failure(&AuthError::SourceChallengesFull), ApiError::TooManyRequests);
    assert_eq!(passkey_failure(&AuthError::Encrypt), ApiError::Internal);
    let first = format!("{:?}", error_response(&passkey_failure(&AuthError::ChallengeInvalid)));
    let second = format!("{:?}", error_response(&passkey_failure(&AuthError::CounterRegression)));
    assert_eq!(first, second);
    Ok(())
}


#[test]
fn start_bodies_parse_strictly_and_rooms_follow_the_start_key() -> TestResult {
    assert!(parse_start_body(b"").is_ok());
    assert!(parse_start_body(b"{}").is_ok());
    assert_eq!(parse_start_body(b"{\"a\":1}"), Err(ApiError::BadRequest));
    assert_eq!(parse_start_body(b"[]"), Err(ApiError::BadRequest));
    let mut auth = AuthState::default();
    assert_eq!(start_room(&auth, "10.0.0.1"), 1);
    auth.attempts.insert(passkey_start_key("10.0.0.1"), core_auth::model::Attempts::default());
    assert_eq!(start_room(&auth, "10.0.0.1"), 0);
    Ok(())
}


#[tokio::test]
async fn a_full_failure_table_refuses_new_sources_and_audits_it() -> TestResult {
    let rig = rig_with(|state| Ok(with_limits(state, |limits| limits.max_attempts = MAX_ATTEMPTS_ONE)))?;
    assert_eq!(post(&rig.fx.router, 1, START, Body::empty()).await?.status(), StatusCode::OK);
    assert_eq!(post(&rig.fx.router, 1, START, Body::empty()).await?.status(), StatusCode::OK);
    let refused = post(&rig.fx.router, OTHER_SOURCE, START, Body::empty()).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "table_full"));
    Ok(())
}


#[tokio::test]
async fn a_full_table_on_finish_is_a_429() -> TestResult {
    let mut rig = rig_with(|state| Ok(with_limits(state, |limits| limits.max_attempts = MAX_ATTEMPTS_ONE)))?;
    let (identifier, options) = start_from(&rig, 1).await?;
    let response = sign(&mut rig, options)?;
    let refused = finish_from(&rig, OTHER_SOURCE, &identifier, &response).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[tokio::test]
async fn a_full_table_with_a_failing_audit_is_an_internal_error() -> TestResult {
    let fx = fixture_with(|state| {
        Ok(ApiState {
            audit: new_log(File::open("/dev/null")?, GENESIS_HASH, core_audit::log::sync_file),
            ..with_limits(state, |limits| limits.max_attempts = 0)
        })
    })?;
    let file = fx.dir.path().join("webauthn.yaml");
    fs::write(&file, WEBAUTHN_YAML)?;
    fx.state.webauthn.store(Some(Arc::new(load_webauthn(&file)?)));
    let refused = post(&fx.router, 1, START, Body::empty()).await?;
    assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}


#[tokio::test]
async fn a_full_anonymous_pool_is_a_counted_503_and_registration_still_works() -> TestResult {
    let log_dir = tempfile::tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = capture_dispatch(BoxMakeWriter::new(Mutex::new(File::create(&log_path)?)));
    let rig = rig_with(|state| Ok(ApiState { dispatch, ..state }))?;
    let mut accepted = 0;
    let mut busy = 0;
    for source in 1..=SOURCES_FOR_POOL {
        for _ in 0..STARTS_PER_SOURCE {
            let status = post(&rig.fx.router, source, START, Body::empty()).await?.status();
            accepted += usize::from(status == StatusCode::OK);
            busy += u64::from(status == StatusCode::SERVICE_UNAVAILABLE);
        }
    }
    assert_eq!(accepted, ANONYMOUS_CHALLENGE_MAX);
    assert_eq!(
        busy,
        u64::try_from(usize::from(SOURCES_FOR_POOL) * STARTS_PER_SOURCE - ANONYMOUS_CHALLENGE_MAX)?
    );
    let refused = post(&rig.fx.router, SOURCES_FOR_POOL + 1, START, Body::empty()).await?;
    assert_eq!(code_of(refused).await?, (StatusCode::SERVICE_UNAVAILABLE, "busy".to_owned()));
    assert_eq!(rig.fx.state.passkey_refused.load(std::sync::atomic::Ordering::SeqCst), busy + 1);
    let mut another = soft_passkey();
    assert!(!register_reader(&rig.fx, &mut another)?.is_empty());
    let warnings = fs::read_to_string(&log_path)?
        .lines()
        .filter(|line| line.contains("passkey challenge pool full"))
        .count();
    assert_eq!(warnings, POWER_OF_TWO_WARNINGS);
    assert_eq!(note_pool_full(&rig.fx.state), busy + u64::from(SECOND_SOURCE));
    Ok(())
}


#[tokio::test]
async fn twenty_refused_finishes_lock_the_source() -> TestResult {
    let mut rig = rig()?;
    let (_, options) = start_from(&rig, 1).await?;
    let response = sign(&mut rig, options)?;
    let mut statuses = Vec::new();
    for attempt in 0..=SOURCE_MAX_FAILURES {
        statuses.push(finish_from(&rig, LOCK_SOURCE, &format!("unknown-{attempt}"), &response).await?.status());
    }
    assert!(statuses
        .iter()
        .take(SOURCE_MAX_FAILURES)
        .all(|status| *status == StatusCode::UNAUTHORIZED));
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "locked"));
    Ok(())
}


#[tokio::test]
async fn a_locked_account_still_logs_in_by_passkey_from_another_source() -> TestResult {
    let mut rig = rig()?;
    for _ in 0..FAILURES_TO_LOCK_ACCOUNT {
        let attempt = request("POST", "/auth/login", None, login_body(READER, "wrong password entirely"))?;
        send_from(&rig.fx.router, client(LOCK_SOURCE), attempt).await?;
    }
    let locked = send_from(
        &rig.fx.router,
        client(LOCK_SOURCE),
        request("POST", "/auth/login", None, login_body(READER, PASSWORD))?,
    )
    .await?;
    assert_eq!(locked.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(login_with_passkey(&mut rig, FRESH_SOURCE).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn an_unknown_role_refuses_the_login_and_a_break_glass_account_logs_in_marked() -> TestResult {
    let mut rig = rig()?;
    edit_store(&rig.fx, |document| {
        if let Some(roles) = document.pointer_mut("/accounts/0/roles") {
            *roles = json!(["nonexistent"]);
        }
    })?;
    assert_eq!(login_with_passkey(&mut rig, 1).await?.status(), StatusCode::UNAUTHORIZED);
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "unknown_role"));
    let catalog = parse_catalog(br#"[{"name":"glass","permissions":["users.manage","policy.webauthn_required","policy.break_glass"]}]"#)?;
    rig.fx.state.catalog.store(Arc::new(catalog));
    edit_store(&rig.fx, |document| {
        if let Some(roles) = document.pointer_mut("/accounts/0/roles") {
            *roles = json!(["glass"]);
        }
    })?;
    assert_eq!(login_with_passkey(&mut rig, 1).await?.status(), StatusCode::OK);
    assert!(audit_text(&rig.fx)?
        .lines()
        .any(|line| line.contains("\"method\":\"passkey\"") && line.contains("\"break_glass\":\"true\"")));
    Ok(())
}


#[tokio::test]
async fn a_revoked_account_voids_the_token_a_passkey_login_issued() -> TestResult {
    let mut rig = rig()?;
    let reply = login_with_passkey(&mut rig, 1).await?;
    let token = body_json(reply).await?.get("token").and_then(Value::as_str).ok_or("no token")?.to_owned();
    assert_eq!(call(&rig.fx.router, "GET", "/auth/me", Some(&token)).await?.status(), StatusCode::OK);
    update_store_file(&rig.fx.config.accounts_store, os_random, |accounts, _| {
        mark_sessions_revoked(accounts, READER, OffsetDateTime::now_utc() + time::Duration::seconds(1));
        Ok(())
    })?
    .saved?;
    assert_eq!(
        call(&rig.fx.router, "GET", "/auth/me", Some(&token)).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}


fn fail_on_temporary_name(buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    if buffer.len() == TEMP_SUFFIX_LENGTH {
        Err(getrandom::Error::UNSUPPORTED)
    } else {
        os_random(buffer)
    }
}


#[tokio::test]
async fn a_failed_store_save_discards_the_passkey_session() -> TestResult {
    let mut rig = rig_with(|state| {
        Ok(ApiState {
            random: fail_on_temporary_name,
            ..state
        })
    })?;
    let refused = login_with_passkey(&mut rig, 1).await?;
    assert_eq!(code_of(refused).await?, (StatusCode::UNAUTHORIZED, "invalid_credentials".to_owned()));
    assert!(lock_auth(&rig.fx.state).sessions.is_empty());
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "internal_error"));
    Ok(())
}


#[cfg(unix)]
fn fail_on_internal_error(file: &mut File) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut written = vec![u8::MIN; usize::try_from(file.metadata()?.len()).map_err(std::io::Error::other)?];
    file.read_exact_at(&mut written, 0)?;
    if String::from_utf8_lossy(&written).contains("\"reason\":\"internal_error\"") {
        Err(std::io::Error::other("audit device full"))
    } else {
        Ok(())
    }
}


#[cfg(unix)]
#[tokio::test]
async fn an_audit_failure_after_a_failed_save_is_only_logged() -> TestResult {
    let mut rig = rig_with(|state| {
        Ok(ApiState {
            random: fail_on_temporary_name,
            audit: new_log(tempfile::tempfile()?, GENESIS_HASH, fail_on_internal_error),
            ..state
        })
    })?;
    let refused = login_with_passkey(&mut rig, 1).await?;
    assert_eq!(refused.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(lock_auth(&rig.fx.state).sessions.is_empty());
    Ok(())
}


#[test]
fn byte_and_line_checks_follow_the_allowlist() -> TestResult {
    assert!(allowed_byte(b'a') && allowed_byte(b'\n') && allowed_byte(b' '));
    [b'&', b'*', b'!', b'|', b'>', b'\\', b'\r', b'\t', HIGH_BYTE, 0, DELETE_BYTE]
        .iter()
        .for_each(|byte| assert!(!allowed_byte(*byte), "{byte}"));
    assert_eq!(forbidden_line(b"a: b\nc: d &e\n"), Some(SECOND_LINE));
    assert_eq!(forbidden_line(b"a: b\n<<: c\n"), Some(SECOND_LINE));
    assert_eq!(forbidden_line(b"a: b\nc: d\n"), None);
    assert!(valid_rp_id("a-b.c1"));
    ["", "-a", "A.example", "a_b", "a b"]
        .iter()
        .for_each(|text| assert!(!valid_rp_id(text), "{text}"));
    let accepts = |text: &str| -> Result<bool, TestError> { Ok(valid_origin(&webauthn_rs::prelude::Url::parse(text)?, RP_ID)) };
    ["https://ostyr.example", "https://login.ostyr.example", "https://ostyr.example:8443"]
        .iter()
        .try_for_each(|text| accepts(text).map(|found| assert!(found, "{text}")))?;
    [
        "http://ostyr.example",
        "https://user@ostyr.example",
        "https://:secret@ostyr.example",
        "https://ostyr.example/path",
        "https://ostyr.example/?q=1",
        "https://ostyr.example/#fragment",
        "https://other.example",
        "https://xostyr.example",
    ]
    .iter()
    .try_for_each(|text| accepts(text).map(|found| assert!(!found, "{text}")))?;
    Ok(())
}


fn write_text(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, TestError> {
    let path = dir.join(name);
    fs::write(&path, bytes)?;
    Ok(path)
}


#[test]
fn a_relying_party_file_is_checked_before_it_is_parsed() -> TestResult {
    let dir = tempfile::tempdir()?;
    let good = write_text(dir.path(), "good.yaml", WEBAUTHN_YAML.as_bytes())?;
    let runtime = load_webauthn(&good)?;
    assert_eq!(runtime.fingerprint, core_api::reload::content_digest(WEBAUTHN_YAML.as_bytes()));
    let forbidden: Vec<&[u8]> = vec![
        b"rp_id: ostyr.example\nrp_origin: &a https://ostyr.example\nrp_name: x\n".as_slice(),
        b"rp_id: ostyr.example\nrp_origin: *a\nrp_name: x\n".as_slice(),
        b"rp_id: ostyr.example\nrp_origin: !!str https://ostyr.example\nrp_name: x\n".as_slice(),
        b"rp_id: ostyr.example\nrp_origin: https://ostyr.example\nrp_name: |\n".as_slice(),
        b"rp_id: ostyr.example\nrp_origin: https://ostyr.example\nrp_name: \"a\\u0041\"\n".as_slice(),
        b"rp_id: ostyr.example\n<<: x\nrp_name: x\n".as_slice(),
        b"rp_id: ostyr.example\r\nrp_origin: https://ostyr.example\nrp_name: x\n".as_slice(),
        b"rp_id: ostyr.example\nrp_origin: https://ostyr.example\nrp_name: caf\xc3\xa9\n".as_slice(),
    ];
    for (index, text) in forbidden.iter().enumerate() {
        let path = write_text(dir.path(), &format!("forbidden-{index}.yaml"), text)?;
        assert!(matches!(load_webauthn(&path), Err(StartupError::WebauthnForbiddenByte { .. })), "{index}");
    }
    let shapes = [
        "rp_id: ostyr.example\nrp_origin: https://ostyr.example\n",
        "rp_id: ostyr.example\nrp_origin: https://ostyr.example\nrp_name: x\nextra: y\n",
        "rp_id: ostyr.example\n rp_origin: https://ostyr.example\nrp_name: x\n",
        "rp_id ostyr.example\nrp_origin: https://ostyr.example\nrp_name: x\n",
    ];
    for (index, text) in shapes.iter().enumerate() {
        let path = write_text(dir.path(), &format!("shape-{index}.yaml"), text.as_bytes())?;
        assert!(matches!(load_webauthn(&path), Err(StartupError::WebauthnFile(_))), "{index}");
    }
    let unknown = write_text(
        dir.path(),
        "unknown.yaml",
        b"rp_id: ostyr.example\nrp_origin: https://ostyr.example\nrp_nope: x\n",
    )?;
    assert!(matches!(load_webauthn(&unknown), Err(StartupError::Auth(_))));
    let relying = [
        "rp_id: ostyr.example\nrp_origin: http://ostyr.example\nrp_name: x\n",
        "rp_id: ostyr.example\nrp_origin: https://ostyr.example/login\nrp_name: x\n",
        "rp_id: ostyr.example\nrp_origin: https://other.example\nrp_name: x\n",
        "rp_id: Ostyr.example\nrp_origin: https://ostyr.example\nrp_name: x\n",
        "rp_id: -ostyr.example\nrp_origin: https://-ostyr.example\nrp_name: x\n",
        "rp_id: ostyr.example\nrp_origin: not a url\nrp_name: x\n",
        "rp_id: tyr.example\nrp_origin: https://ostyr.example\nrp_name: x\n",
        "rp_id: ostyr.example\nrp_origin: https://user:pw@ostyr.example\nrp_name: x\n",
    ];
    for (index, text) in relying.iter().enumerate() {
        let path = write_text(dir.path(), &format!("relying-{index}.yaml"), text.as_bytes())?;
        assert!(matches!(load_webauthn(&path), Err(StartupError::WebauthnFile(_))), "{index}");
    }
    let address = write_text(
        dir.path(),
        "address.yaml",
        b"rp_id: 127.0.0.1\nrp_origin: https://127.0.0.1\nrp_name: x\n",
    )?;
    assert!(matches!(load_webauthn(&address), Err(StartupError::Auth(_))));
    let oversize = write_text(dir.path(), "big.yaml", &vec![b'a'; usize::try_from(WEBAUTHN_FILE_MAX_BYTES)? + 1])?;
    assert!(matches!(load_webauthn(&oversize), Err(StartupError::Config(_))));
    assert!(matches!(load_webauthn(&dir.path().join("missing.yaml")), Err(StartupError::Io(_))));
    assert!(load_webauthn(dir.path()).is_err());
    Ok(())
}


#[cfg(unix)]
#[test]
fn a_fifo_or_a_link_to_a_device_is_refused_without_blocking() -> TestResult {
    let dir = tempfile::tempdir()?;
    let fifo = dir.path().join("fifo.yaml");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    assert!(load_webauthn(&fifo).is_err());
    let link = dir.path().join("zero.yaml");
    std::os::unix::fs::symlink("/dev/zero", &link)?;
    assert!(load_webauthn(&link).is_err());
    Ok(())
}


fn settings_for(fx: &Fixture, webauthn: Option<&Path>) -> Result<ApiSettings, TestError> {
    let extra = webauthn.map_or_else(String::new, |path| format!("  {SETTING_WEBAUTHN}: {}\n", path.display()));
    let text = format!(
        "name: example\nversion: 1.0.0\ntenant: acme\nlisten: \"127.0.0.1:0\"\nsettings:\n  accounts_store: {}\n  audit_log: {}\n  key_file: {}\n  compromised_list: {}\n{extra}",
        fx.config.accounts_store.display(),
        fx.config.audit_log.display(),
        fx.config.key_file,
        fx.config.compromised_list.display(),
    );
    let module_file = write_text(fx.dir.path(), "module.yaml", text.as_bytes())?;
    Ok(build_settings(load_module(&module_file)?)?)
}


fn reload_context(fx: &Fixture) -> ReloadContext {
    ReloadContext {
        actor_id: "core-api".to_owned(),
        tenant: "acme".to_owned(),
        module: "example".to_owned(),
        target: fx.config.audit_log.display().to_string(),
        request_id: "reload".to_owned(),
    }
}


#[tokio::test]
async fn a_changed_relying_party_swaps_and_drops_the_pending_challenges_and_a_same_file_does_not() -> TestResult {
    let mut rig = rig()?;
    let (identifier, options) = start_from(&rig, 1).await?;
    let response = sign(&mut rig, options)?;
    let same = settings_for(&rig.fx, Some(&rig.webauthn_file))?;
    assert!(same.fingerprints.contains_key(FINGERPRINT_WEBAUTHN));
    switch_webauthn(&rig.fx.state, &reload_context(&rig.fx), &same);
    assert_eq!(lock_auth(&rig.fx.state).challenges.len(), 1);
    fs::write(&rig.webauthn_file, OTHER_YAML)?;
    let swapped = settings_for(&rig.fx, Some(&rig.webauthn_file))?;
    switch_webauthn(&rig.fx.state, &reload_context(&rig.fx), &swapped);
    assert!(lock_auth(&rig.fx.state).challenges.is_empty());
    let refused = finish_from(&rig, 1, &identifier, &response).await?;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(reasons(&rig.fx)?.iter().any(|reason| reason == "bad_challenge"));
    let audit = audit_text(&rig.fx)?;
    assert!(audit.contains("webauthn relying party changed, 1 pending passkey challenges dropped"));
    let removed = settings_for(&rig.fx, None)?;
    switch_webauthn(&rig.fx.state, &reload_context(&rig.fx), &removed);
    assert_eq!(
        post(&rig.fx.router, 1, START, Body::empty()).await?.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_does_not_stop_the_relying_party_swap() -> TestResult {
    let fx = fixture_with(|state| {
        Ok(ApiState {
            audit: new_log(File::open("/dev/null")?, GENESIS_HASH, core_audit::log::sync_file),
            ..state
        })
    })?;
    let file = write_text(fx.dir.path(), "webauthn.yaml", WEBAUTHN_YAML.as_bytes())?;
    let settings = settings_for(&fx, Some(&file))?;
    switch_webauthn(&fx.state, &reload_context(&fx), &settings);
    assert!(fx.state.webauthn.load().is_some());
    Ok(())
}


#[test]
fn the_relying_party_file_is_watched_and_passwordless_challenges_are_cleared() -> TestResult {
    let fx = fixture()?;
    let file = write_text(fx.dir.path(), "webauthn.yaml", WEBAUTHN_YAML.as_bytes())?;
    let with = settings_for(&fx, Some(&file))?;
    let without = settings_for(&fx, None)?;
    let module_file = fx.dir.path().join("module.yaml");
    let watched = watched_settings_files(&module_file, &with);
    assert!(watched.contains(&file));
    assert_eq!(watched.len(), watched_settings_files(&module_file, &without).len() + 1);
    let mut auth = AuthState::default();
    assert_eq!(clear_passwordless(&mut auth), 0);
    let runtime = load_webauthn(&file)?;
    let (_, discoverable) = runtime.webauthn.start_discoverable_authentication()?;
    auth.challenges.insert(
        "one".to_owned(),
        core_auth::model::Challenge {
            actor: "anonymous".to_owned(),
            user: "anonymous".to_owned(),
            created_at: OffsetDateTime::now_utc(),
            kind: ChallengeKind::Passwordless(discoverable),
            reserved: false,
            source: None,
        },
    );
    assert_eq!(clear_passwordless(&mut auth), 1);
    Ok(())
}


#[tokio::test]
async fn a_ninth_start_from_one_source_is_a_counted_429_with_no_address_in_the_log() -> TestResult {
    let log_dir = tempfile::tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = capture_dispatch(BoxMakeWriter::new(Mutex::new(File::create(&log_path)?)));
    let rig = rig_with(|state| Ok(ApiState { dispatch, ..state }))?;
    for _ in 0..PASSWORDLESS_SOURCE_MAX {
        assert_eq!(post(&rig.fx.router, 1, START, Body::empty()).await?.status(), StatusCode::OK);
    }
    let refused = post(&rig.fx.router, 1, START, Body::empty()).await?;
    assert_eq!(code_of(refused).await?, (StatusCode::TOO_MANY_REQUESTS, "too_many_requests".to_owned()));
    assert_eq!(post(&rig.fx.router, SECOND_SOURCE, START, Body::empty()).await?.status(), StatusCode::OK);
    assert_eq!(rig.fx.state.passkey_source_refused.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(rig.fx.state.passkey_refused.load(std::sync::atomic::Ordering::SeqCst), 0);
    let text = fs::read_to_string(&log_path)?;
    let warned: Vec<&str> = text.lines().filter(|line| line.contains("passkey challenges per source full")).collect();
    assert_eq!(warned.len(), 1);
    assert!(warned.iter().all(|line| !line.contains("127.0.0.")));
    assert_eq!(note_source_full(&rig.fx.state), u64::from(SECOND_SOURCE));
    assert_eq!(note_source_full(&rig.fx.state), u64::from(SECOND_SOURCE) + 1);
    Ok(())
}


#[tokio::test]
async fn addresses_of_one_ipv6_prefix_share_the_challenge_share() -> TestResult {
    let rig = rig()?;
    let first: SocketAddr = "[2001:db8:5:2::1]:40000".parse()?;
    let second: SocketAddr = "[2001:db8:5:2:ffff::9]:40000".parse()?;
    let elsewhere: SocketAddr = "[2001:db8:5:3::1]:40000".parse()?;
    for _ in 0..PASSWORDLESS_SOURCE_MAX {
        let reply = send_from(&rig.fx.router, first, request("POST", START, None, Body::empty())?).await?;
        assert_eq!(reply.status(), StatusCode::OK);
    }
    let same_prefix = send_from(&rig.fx.router, second, request("POST", START, None, Body::empty())?).await?;
    assert_eq!(same_prefix.status(), StatusCode::TOO_MANY_REQUESTS);
    let other_prefix = send_from(&rig.fx.router, elsewhere, request("POST", START, None, Body::empty())?).await?;
    assert_eq!(other_prefix.status(), StatusCode::OK);
    Ok(())
}
