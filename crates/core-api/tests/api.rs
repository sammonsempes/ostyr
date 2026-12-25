#[path = "detached/mod.rs"]
mod detached;
#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/http.rs"]
mod http;
#[path = "support/limits.rs"]
mod limits;
#[path = "support/logging.rs"]
mod logging;
#[path = "support/passkey.rs"]
mod passkey;
#[path = "sender/mod.rs"]
mod sender;
#[path = "support/types.rs"]
mod types;


use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, StatusCode};
use axum::routing::get;
use axum::Router;
use core_api::example::{example_document, PING_REPLY};
use core_api::failure::{auth_failure, error_parts};
use core_api::middleware::{admit_source, audit_exchange, authenticate, count_request, rate_key, MAX_LOGGED_PATH_CHARS, SECURITY_HEADERS};
use core_api::model::Window;
use core_api::model::{ApiError, ApiIdentity, ApiState, Exchange, Requirement, Rule};
use core_api::reload::replace_identity;
use core_api::routes::{admit_login, build_router, commit_login, core_access, BODY_LIMIT_BYTES};
use core_api::state::{build_state_from_files, lock_auth, prune_attempts, MAX_CONCURRENT_HASHES, RATE_MAX_REQUESTS, RATE_WINDOW_SECONDS};
use core_audit::log::{new_log, sync_file};
use core_audit::model::GENESIS_HASH;
use core_audit::verify::verify;
use core_auth::error::AuthError;
use core_auth::limiter::{FAILURE_WINDOW_SECONDS, LOCKOUT_SECONDS};
use core_auth::model::Attempts;
use core_auth::random::os_random;
use core_auth::service::LoginRequest;
use core_auth::session::{create_session, mark_sessions_revoked};
use core_auth::store::{load_store_file, update_store_file};
use core_config::reload::MAX_VALUE_CHARS;
use fixture::{config_in, fixture, fixture_with, seed_reader, set_mode, Fixture, PASSWORD, READER};
use http::{audit_lines, body_json, call, client, login_body, login_token, request, send, send_from};
use limits::with_limits;
use logging::capture_dispatch;
use passkey::fixture_with_passkey;
use secrecy::SecretString;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::{TestError, TestResult};


const READ_ONLY_DIRECTORY: u32 = 0o500;


const WRITABLE_DIRECTORY: u32 = 0o700;


const OWNER_ONLY_FILE: u32 = 0o600;


const CREDENTIALS_AFTER_ADD: usize = 2;


const GENERATED_ID_CHARS: usize = 32;


const TOO_LONG_ID_CHARS: usize = 65;


const FAILURES_BEFORE_LOCK: usize = 5;


const EXTRA_REQUESTS: usize = 10;


const EXPECTED_EVENTS: usize = 3;


const LONG_PATH_CHARS: usize = 60_000;


const MARKER_ALLOWANCE: usize = 64;


const OTHER_SOURCE: u8 = 2;


const AUDIT_SIZE_LIMIT: u64 = 600;


fn failing_random(_buffer: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}


fn broken_random(state: ApiState) -> Result<ApiState, TestError> {
    Ok(ApiState {
        random: failing_random,
        ..state
    })
}


fn read_only_audit(state: ApiState) -> Result<ApiState, TestError> {
    Ok(ApiState {
        audit: new_log(File::open("/dev/null")?, GENESIS_HASH, sync_file),
        ..state
    })
}


fn short_sync(file: &mut File) -> io::Result<()> {
    if file.metadata()?.len() > AUDIT_SIZE_LIMIT {
        Err(io::Error::other("audit device full"))
    } else {
        Ok(())
    }
}


fn two_record_audit(state: ApiState) -> Result<ApiState, TestError> {
    Ok(ApiState {
        audit: new_log(tempfile::tempfile()?, GENESIS_HASH, short_sync),
        ..read_only_store(state)?
    })
}


fn read_only_store(state: ApiState) -> Result<ApiState, TestError> {
    let store = state.store_path.load_full();
    let directory = store.parent().ok_or("store has no directory")?;
    set_mode(directory, READ_ONLY_DIRECTORY)?;
    Ok(state)
}


fn restore_store_directory(fx: &Fixture) -> TestResult {
    set_mode(fx.dir.path(), WRITABLE_DIRECTORY)
}


#[tokio::test]
async fn health_is_public_and_hardened() -> TestResult {
    let fx = fixture()?;
    assert!(fx.dir.path().exists());
    let response = call(&fx.router, "GET", "/health", None).await?;
    assert_eq!(response.status(), StatusCode::OK);
    SECURITY_HEADERS
        .iter()
        .for_each(|(name, value)| assert_eq!(response.headers().get(name), Some(value)));
    let id = response.headers().get("x-request-id").ok_or("no request id")?.to_str()?.to_owned();
    assert_eq!(id.len(), GENERATED_ID_CHARS);
    assert_eq!(body_json(response).await?, json!({ "status": "ok" }));
    Ok(())
}


#[tokio::test]
async fn request_ids_are_propagated_or_replaced() -> TestResult {
    let fx = fixture()?;
    let valid = send(&fx.router, request("GET", "/health", None, Body::empty())?).await?;
    assert!(valid.headers().contains_key("x-request-id"));
    let long_id = "a".repeat(TOO_LONG_ID_CHARS);
    let invalid_bytes = HeaderValue::from_bytes(b"\xff\xfe")?;
    let propagated = [("trace-42_A", true), ("bad id", false), ("", false), (long_id.as_str(), false)];
    for (sent, kept) in propagated {
        let mut built = request("GET", "/health", None, Body::empty())?;
        built.headers_mut().insert("x-request-id", HeaderValue::from_str(sent)?);
        let response = send(&fx.router, built).await?;
        let received = response.headers().get("x-request-id").ok_or("no request id")?.to_str()?.to_owned();
        assert_eq!(received == sent, kept);
    }
    let mut binary = request("GET", "/health", None, Body::empty())?;
    binary.headers_mut().insert("x-request-id", invalid_bytes);
    let response = send(&fx.router, binary).await?;
    assert_eq!(response.headers().get("x-request-id").ok_or("no request id")?.len(), GENERATED_ID_CHARS);
    Ok(())
}


#[tokio::test]
async fn request_id_failure_is_a_generic_error_with_headers() -> TestResult {
    let fx = fixture_with(broken_random)?;
    let response = call(&fx.router, "GET", "/health", None).await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(response.headers().get("x-request-id"), Some(&HeaderValue::from_static("unavailable")));
    assert!(response.headers().contains_key("strict-transport-security"));
    let mut identified = request("GET", "/health", None, Body::empty())?;
    identified.headers_mut().insert("x-request-id", HeaderValue::from_static("given"));
    assert_eq!(send(&fx.router, identified).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn login_me_logout_cycle() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let me = call(&fx.router, "GET", "/auth/me", Some(&token)).await?;
    assert_eq!(me.status(), StatusCode::OK);
    assert_eq!(
        body_json(me).await?,
        json!({ "username": READER, "roles": ["reader"], "mfa_enrolled": false })
    );
    let stored = fs::read_to_string(&fx.config.accounts_store)?;
    assert!(stored.contains(READER));
    assert_eq!(
        call(&fx.router, "POST", "/auth/logout", Some(&token)).await?.status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&fx.router, "GET", "/auth/me", Some(&token)).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call(&fx.router, "POST", "/auth/logout", Some(&token)).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}


#[tokio::test]
async fn logins_keep_every_stored_passkey() -> TestResult {
    let fx = fixture_with_passkey()?;
    let stored_ids = || -> Result<Vec<String>, TestError> {
        let stored: serde_json::Value = serde_json::from_str(&fs::read_to_string(&fx.config.accounts_store)?)?;
        Ok(stored
            .get("credentials")
            .and_then(serde_json::Value::as_array)
            .ok_or("no credentials")?
            .iter()
            .filter_map(|credential| credential.get("id").and_then(serde_json::Value::as_str).map(str::to_owned))
            .collect())
    };
    login_token(&fx.router).await?;
    assert_eq!(stored_ids()?, ["jgUEVIVzNqfEPqeU9eUwhERykDk05jE43P57f36vpz0"]);
    let refused = send(
        &fx.router,
        request("POST", "/auth/login", None, login_body(READER, "wrong password here"))?,
    )
    .await?;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    login_token(&fx.router).await?;
    assert_eq!(stored_ids()?, ["jgUEVIVzNqfEPqeU9eUwhERykDk05jE43P57f36vpz0"]);
    assert_eq!(fx.state.auth.lock().map_err(|_| "poisoned")?.credentials.len(), 1);
    Ok(())
}


#[tokio::test]
async fn me_for_a_vanished_account_is_unauthorised() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    update_store_file(&fx.config.accounts_store, os_random, |accounts, _| {
        accounts.remove(READER);
        Ok(())
    })?
    .saved?;
    assert_eq!(
        call(&fx.router, "GET", "/auth/me", Some(&token)).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}


#[tokio::test]
async fn bad_credentials_look_alike_and_lock_out() -> TestResult {
    let fx = fixture()?;
    let wrong = send(
        &fx.router,
        request("POST", "/auth/login", None, login_body(READER, "wrong password here"))?,
    )
    .await?;
    let unknown = send(&fx.router, request("POST", "/auth/login", None, login_body("nobody", PASSWORD))?).await?;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    let wrong_body = body_json(wrong).await?;
    assert_eq!(wrong_body, body_json(unknown).await?);
    assert_eq!(
        wrong_body,
        json!({ "error": { "code": "invalid_credentials", "message": "invalid credentials" } })
    );
    for _ in 1..FAILURES_BEFORE_LOCK {
        send(
            &fx.router,
            request("POST", "/auth/login", None, login_body(READER, "still wrong password"))?,
        )
        .await?;
    }
    for _ in 0..FAILURES_BEFORE_LOCK {
        send(
            &fx.router,
            request("POST", "/auth/login", None, login_body("nobody", "still wrong password"))?,
        )
        .await?;
    }
    let locked = send(&fx.router, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    let unknown_after = send(&fx.router, request("POST", "/auth/login", None, login_body("nobody", PASSWORD))?).await?;
    assert_eq!(locked.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_after.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(locked).await?, wrong_body);
    assert_eq!(body_json(unknown_after).await?, wrong_body);
    let locked_records = audit_lines(&fx)?
        .into_iter()
        .filter(|line| line.pointer("/parameters/reason") == Some(&json!("locked")))
        .count();
    assert_eq!(locked_records, 1);
    Ok(())
}


#[tokio::test]
async fn malformed_login_bodies_are_bad_requests() -> TestResult {
    let fx = fixture()?;
    let bodies = ["not json", r#"{"username":"a","password":"b","extra":1}"#, r#"{"username":"a"}"#];
    for body in bodies {
        let response = send(&fx.router, request("POST", "/auth/login", None, Body::from(body))?).await?;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(response).await?.pointer("/error/code"), Some(&json!("bad_request")));
    }
    let broken = Body::from_stream(tokio_stream::iter(vec![Ok(Bytes::from("{")), Err(io::Error::other("connection reset"))]));
    let response = send(&fx.router, request("POST", "/auth/login", None, broken)?).await?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    Ok(())
}


#[tokio::test]
async fn oversized_bodies_are_refused() -> TestResult {
    let fx = fixture()?;
    let sized = Body::from(vec![b'a'; BODY_LIMIT_BYTES + 1]);
    let response = send(&fx.router, request("POST", "/auth/login", None, sized)?).await?;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(body_json(response).await?.pointer("/error/code"), Some(&json!("payload_too_large")));
    let chunk = Bytes::from(vec![b'a'; BODY_LIMIT_BYTES]);
    let streamed = Body::from_stream(tokio_stream::iter(vec![Ok::<_, io::Error>(chunk.clone()), Ok(chunk)]));
    let chunked = send(&fx.router, request("POST", "/auth/login", None, streamed)?).await?;
    assert_eq!(chunked.status(), StatusCode::PAYLOAD_TOO_LARGE);
    Ok(())
}


#[tokio::test]
async fn deny_by_default_and_permission_checks() -> TestResult {
    let fx = fixture()?;
    let anonymous = [
        ("GET", "/auth/me"),
        ("POST", "/auth/logout"),
        ("GET", "/example/events"),
        ("GET", "/example/secret"),
        ("GET", "/nowhere"),
        ("PUT", "/auth/me"),
    ];
    for (method, path) in anonymous {
        let response = call(&fx.router, method, path, None).await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    let forged = call(&fx.router, "GET", "/auth/me", Some("forged-token")).await?;
    assert_eq!(forged.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(forged).await?,
        json!({ "error": { "code": "unauthorized", "message": "authentication is required" } })
    );
    let token = login_token(&fx.router).await?;
    let allowed = [
        ("GET", "/example/events", StatusCode::OK),
        ("POST", "/example/change", StatusCode::OK),
        ("GET", "/example/secret", StatusCode::FORBIDDEN),
        ("GET", "/nowhere", StatusCode::FORBIDDEN),
        ("PUT", "/auth/me", StatusCode::FORBIDDEN),
    ];
    for (method, path, expected) in allowed {
        let response = call(&fx.router, method, path, Some(&token)).await?;
        assert_eq!(response.status(), expected, "{method} {path}");
    }
    Ok(())
}


#[tokio::test]
async fn rate_limit_is_per_source() -> TestResult {
    let fx = fixture_with(with_frozen_clock)?;
    let total = usize::try_from(RATE_MAX_REQUESTS)? + EXTRA_REQUESTS;
    let mut statuses = Vec::new();
    for _ in 0..total {
        statuses.push(call(&fx.router, "GET", "/openapi.json", None).await?.status());
    }
    assert_eq!(statuses.first(), Some(&StatusCode::UNAUTHORIZED));
    assert_eq!(statuses.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    let limited = call(&fx.router, "GET", "/openapi.json", None).await?;
    assert!(limited.headers().contains_key("x-content-type-options"));
    assert_eq!(body_json(limited).await?.pointer("/error/code"), Some(&json!("too_many_requests")));
    let other = send_from(&fx.router, client(OTHER_SOURCE), request("GET", "/openapi.json", None, Body::empty())?).await?;
    assert_eq!(other.status(), StatusCode::UNAUTHORIZED);
    let health = call(&fx.router, "GET", "/health", None).await?;
    assert_eq!(health.status(), StatusCode::OK);
    Ok(())
}


const HEALTH_TABLE: usize = 2;


const FRESH_SOURCE: u8 = 200;


fn health_table(state: ApiState) -> Result<ApiState, TestError> {
    Ok(with_limits(state, |limits| limits.max_sources = HEALTH_TABLE))
}


#[tokio::test]
async fn health_answers_200_while_the_limiter_table_is_full() -> TestResult {
    let fx = fixture_with(health_table)?;
    for offset in 0..=HEALTH_TABLE {
        let offset_byte = u8::try_from(offset)?;
        send_from(&fx.router, client(offset_byte), request("GET", "/openapi.json", None, Body::empty())?).await?;
    }
    let fresh = client(FRESH_SOURCE);
    let health = send_from(&fx.router, fresh, request("GET", "/health", None, Body::empty())?).await?;
    assert_eq!(health.status(), StatusCode::OK);
    let refused = send_from(&fx.router, fresh, request("GET", "/openapi.json", None, Body::empty())?).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    let merged = send_from(&fx.router, fresh, request("GET", "/example/ping", None, Body::empty())?).await?;
    assert_eq!(merged.status(), StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[tokio::test]
async fn health_keeps_security_headers_and_one_log_line() -> TestResult {
    let events = logged_events("/health", "GET", None).await?;
    assert_eq!(events.len(), 1);
    assert_eq!(events.first().and_then(|event| event.get("result")), Some(&json!("success")));
    let fx = fixture()?;
    let response = call(&fx.router, "GET", "/health", None).await?;
    SECURITY_HEADERS
        .iter()
        .for_each(|(name, value)| assert_eq!(response.headers().get(name), Some(value)));
    Ok(())
}


#[tokio::test]
async fn health_post_is_405_and_writes_no_audit() -> TestResult {
    let fx = fixture()?;
    for method in ["POST", "PUT", "DELETE"] {
        assert_eq!(call(&fx.router, method, "/health", None).await?.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
    assert_eq!(call(&fx.router, "HEAD", "/health", None).await?.status(), StatusCode::OK);
    assert!(audit_lines(&fx)?.iter().all(|line| line.get("action") != Some(&json!("api.request"))));
    Ok(())
}


#[tokio::test]
async fn openapi_documents_every_route() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let response = call(&fx.router, "GET", "/openapi.json", Some(&token)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let document = body_json(response).await?;
    assert!(document
        .get("openapi")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|version| version.starts_with('3')));
    assert_eq!(document.pointer("/info/title"), Some(&json!("example API")));
    assert!(document.pointer("/components/securitySchemes/bearer").is_some());
    let documented: BTreeSet<String> = document
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .ok_or("no paths")?
        .iter()
        .flat_map(|(path, item)| {
            item.as_object()
                .into_iter()
                .flat_map(|methods| methods.keys().map(|method| format!("{} {path}", method.to_uppercase())))
                .collect::<Vec<_>>()
        })
        .collect();
    let routed: BTreeSet<String> = core_access().into_keys().chain(["GET /example/ping".to_owned()]).collect();
    assert_eq!(documented, routed);
    Ok(())
}


#[tokio::test]
async fn the_openapi_document_refuses_a_request_without_a_session() -> TestResult {
    let fx = fixture()?;
    let refused = call(&fx.router, "GET", "/openapi.json", None).await?;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    let refused_text = body_json(refused).await?;
    let me = body_json(call(&fx.router, "GET", "/auth/me", None).await?).await?;
    assert_eq!(refused_text, me);
    assert!(refused_text.get("openapi").is_none());
    assert!(refused_text.get("paths").is_none());
    Ok(())
}


#[tokio::test]
async fn the_openapi_document_answers_a_session() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let response = call(&fx.router, "GET", "/openapi.json", Some(&token)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(body_json(response).await?.get("openapi").is_some());
    Ok(())
}


#[tokio::test]
async fn health_stays_public() -> TestResult {
    let fx = fixture()?;
    assert_eq!(call(&fx.router, "GET", "/health", None).await?.status(), StatusCode::OK);
    assert!(matches!(
        core_access().get("GET /health").map(|rule| &rule.requirement),
        Some(Requirement::Public)
    ));
    Ok(())
}


#[tokio::test]
async fn the_access_table_lists_the_openapi_document_as_a_session_route() -> TestResult {
    let access = core_access();
    assert!(matches!(
        access.get("GET /openapi.json").map(|rule| &rule.requirement),
        Some(Requirement::Session)
    ));
    assert!(!access.contains_key("HEAD /openapi.json"));
    Ok(())
}


#[tokio::test]
async fn head_and_variants_of_the_openapi_path_never_answer_the_document() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    for (method, path, session) in [
        ("HEAD", "/openapi.json", None),
        ("OPTIONS", "/openapi.json", None),
        ("GET", "/OPENAPI.JSON", None),
        ("GET", "/openapi.json/", None),
        ("GET", "/OPENAPI.JSON", Some(token.as_str())),
        ("GET", "/openapi.json/", Some(token.as_str())),
    ] {
        let response = call(&fx.router, method, path, session).await?;
        assert_ne!(response.status(), StatusCode::OK, "{method} {path}");
    }
    Ok(())
}


#[tokio::test]
async fn cors_is_closed() -> TestResult {
    let fx = fixture()?;
    let mut preflight = request("OPTIONS", "/auth/me", None, Body::empty())?;
    preflight.headers_mut().insert("origin", HeaderValue::from_static("https://evil.example"));
    preflight
        .headers_mut()
        .insert("access-control-request-method", HeaderValue::from_static("GET"));
    let response = send(&fx.router, preflight).await?;
    assert!(response.headers().keys().all(|name| !name.as_str().starts_with("access-control-")));
    let mut cross = request("GET", "/health", None, Body::empty())?;
    cross.headers_mut().insert("origin", HeaderValue::from_static("https://evil.example"));
    let simple = send(&fx.router, cross).await?;
    assert!(!simple.headers().contains_key("access-control-allow-origin"));
    Ok(())
}


#[tokio::test]
async fn audit_records_changes_sensitive_reads_and_denials() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let mut change = request("POST", "/example/change", Some(&token), Body::empty())?;
    change.headers_mut().insert("x-request-id", HeaderValue::from_static("req-change-1"));
    send(&fx.router, change).await?;
    call(&fx.router, "GET", "/auth/me", Some(&token)).await?;
    call(&fx.router, "GET", "/example/secret", Some(&token)).await?;
    call(&fx.router, "GET", "/example/events", Some(&token)).await?;
    call(&fx.router, "GET", "/health", None).await?;
    call(&fx.router, "GET", "/auth/me", None).await?;
    send(&fx.router, request("POST", "/auth/login", None, Body::from("nonsense"))?).await?;
    let lines = audit_lines(&fx)?;
    let api: Vec<(String, String, String)> = lines
        .iter()
        .filter(|line| line.get("action") == Some(&json!("api.request")))
        .map(|line| {
            let text = |name: &str| line.get(name).and_then(serde_json::Value::as_str).unwrap_or("").to_owned();
            (text("target"), text("actor_id"), text("outcome"))
        })
        .collect();
    let expected = [
        ("POST /auth/login", "anonymous", "success"),
        ("POST /example/change", READER, "success"),
        ("GET /auth/me", READER, "success"),
        ("GET /example/secret", READER, "denied"),
        ("GET /auth/me", "anonymous", "denied"),
        ("POST /auth/login", "anonymous", "failure"),
    ]
    .map(|(target, actor, outcome)| (target.to_owned(), actor.to_owned(), outcome.to_owned()));
    assert_eq!(api, expected);
    let change_record = lines
        .iter()
        .find(|line| line.get("target") == Some(&json!("POST /example/change")))
        .ok_or("no change record")?;
    assert_eq!(change_record.get("request_id"), Some(&json!("req-change-1")));
    assert_eq!(change_record.get("tenant"), Some(&json!("acme")));
    assert_eq!(change_record.get("module"), Some(&json!("example")));
    let declared = change_record.get("parameters").ok_or("no parameters")?;
    assert_eq!(declared.get("status"), Some(&json!("200")));
    assert_ne!(declared.get("source"), Some(&json!("[REDACTED]")));
    let text = fs::read_to_string(&fx.config.audit_log)?;
    assert!(!text.contains(PASSWORD));
    assert!(!text.contains(&token));
    let report = verify(BufReader::new(File::open(&fx.config.audit_log)?), None)?;
    assert_eq!(report.records, lines.len());
    Ok(())
}


#[tokio::test]
async fn audit_failures_fail_closed() -> TestResult {
    let fx = fixture_with(read_only_audit)?;
    assert_eq!(call(&fx.router, "GET", "/health", None).await?.status(), StatusCode::OK);
    let login = send(&fx.router, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    assert_eq!(login.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body_json(login).await?.pointer("/error/code"), Some(&json!("internal_error")));
    let token = {
        let mut auth = fx.state.auth.lock().map_err(|_| "poisoned")?;
        create_session(&mut auth.sessions, READER, OffsetDateTime::now_utc(), os_random)?
    };
    let sensitive = call(&fx.router, "GET", "/auth/me", Some(secrecy::ExposeSecret::expose_secret(&token))).await?;
    assert_eq!(sensitive.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let logout = call(&fx.router, "POST", "/auth/logout", Some(secrecy::ExposeSecret::expose_secret(&token))).await?;
    assert_eq!(logout.status(), StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}


#[tokio::test]
async fn a_failed_store_save_discards_the_session() -> TestResult {
    let fx = fixture_with(read_only_store)?;
    let response = send(&fx.router, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await?.pointer("/error/code"), Some(&json!("invalid_credentials")));
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.sessions.is_empty());
    restore_store_directory(&fx)?;
    let reasons: Vec<String> = audit_lines(&fx)?
        .iter()
        .filter(|line| line.get("action") == Some(&json!("auth.login")))
        .filter_map(|line| line.pointer("/parameters/reason").and_then(serde_json::Value::as_str).map(str::to_owned))
        .collect();
    assert_eq!(reasons, ["internal_error"]);
    Ok(())
}


#[tokio::test]
async fn a_failed_store_save_and_a_failed_audit_still_refuse_the_login() -> TestResult {
    let fx = fixture_with(two_record_audit)?;
    let response = send(&fx.router, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.sessions.is_empty());
    restore_store_directory(&fx)?;
    Ok(())
}


#[tokio::test]
async fn request_logs_carry_the_constant_fields() -> TestResult {
    let log_dir = tempfile::tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = capture_dispatch(BoxMakeWriter::new(Mutex::new(File::create(&log_path)?)));
    let fx = fixture_with(|state| Ok(ApiState { dispatch, ..state }))?;
    let mut identified = request("GET", "/health", None, Body::empty())?;
    identified.headers_mut().insert("x-request-id", HeaderValue::from_static("log-1"));
    send(&fx.router, identified).await?;
    send(&fx.router, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    call(&fx.router, "GET", "/auth/me", None).await?;
    let text = fs::read_to_string(&log_path)?;
    assert!(!text.contains(PASSWORD));
    let events: Vec<serde_json::Value> = text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let first = events.first().ok_or("no log line")?;
    assert_eq!(first.get("module"), Some(&json!("example")));
    assert_eq!(first.get("tenant"), Some(&json!("acme")));
    assert_eq!(first.get("request_id"), Some(&json!("log-1")));
    assert_eq!(first.get("result"), Some(&json!("success")));
    assert!(first.get("duration_ms").is_some_and(serde_json::Value::is_number));
    let results: Vec<&str> = events
        .iter()
        .filter_map(|event| event.get("result").and_then(serde_json::Value::as_str))
        .collect();
    assert_eq!(results, ["success", "success", "denied"]);
    assert_eq!(events.len(), EXPECTED_EVENTS);
    Ok(())
}


const SENSITIVE_SESSION: Rule = Rule {
    requirement: Requirement::Session,
    sensitive: true,
};


/// The audit outcome and the log result of a session route that answers `status`.
async fn recorded(status: StatusCode) -> Result<(Option<String>, Option<String>), TestError> {
    let dir = tempfile::tempdir()?;
    let log_path = dir.path().join("platform.log");
    let config = config_in(&dir)?;
    seed_reader(&config)?;
    let access = [("GET /example/status".to_owned(), SENSITIVE_SESSION)].into_iter().collect();
    let state = Arc::new(ApiState {
        dispatch: capture_dispatch(BoxMakeWriter::new(Mutex::new(File::create(&log_path)?))),
        ..build_state_from_files(&config, access, vec![example_document()])?
    });
    let router = build_router(state.clone(), Router::new().route("/example/status", get(move || async move { status })));
    let token = login_token(&router).await?;
    assert_eq!(call(&router, "GET", "/example/status", Some(&token)).await?.status(), status);
    let fx = Fixture { dir, state, router, config };
    let logged: Vec<serde_json::Value> = fs::read_to_string(&log_path)?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    let result = logged.last().and_then(|line| line.get("result")).and_then(serde_json::Value::as_str);
    let audited = audit_lines(&fx)?;
    let outcome = audited.last().and_then(|line| line.get("outcome")).and_then(serde_json::Value::as_str);
    Ok((outcome.map(str::to_owned), result.map(str::to_owned)))
}


#[tokio::test]
async fn a_switching_protocols_reply_is_a_success() -> TestResult {
    for (status, expected) in [
        (StatusCode::SWITCHING_PROTOCOLS, "success"),
        (StatusCode::OK, "success"),
        (StatusCode::CONTINUE, "failure"),
        (StatusCode::PROCESSING, "failure"),
    ] {
        let wanted = Some(expected.to_owned());
        assert_eq!(recorded(status).await?, (wanted.clone(), wanted), "{status}");
    }
    Ok(())
}


async fn logged_events(path: &str, method: &str, token: Option<&str>) -> Result<Vec<serde_json::Value>, TestError> {
    let log_dir = tempfile::tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = capture_dispatch(BoxMakeWriter::new(Mutex::new(File::create(&log_path)?)));
    let fx = fixture_with(|state| Ok(ApiState { dispatch, ..state }))?;
    let mut built = request("GET", "/health", token, Body::empty())?;
    *built.uri_mut() = path.parse()?;
    *built.method_mut() = axum::http::Method::from_bytes(method.as_bytes())?;
    send(&fx.router, built).await?;
    let text = fs::read_to_string(&log_path)?;
    Ok(text.lines().map(serde_json::from_str).collect::<Result<_, _>>()?)
}


#[tokio::test]
async fn a_long_path_is_cut_in_the_request_log_with_the_omitted_count() -> TestResult {
    let path = format!("/{}", "z".repeat(LONG_PATH_CHARS));
    let omitted = path.chars().count() - MAX_LOGGED_PATH_CHARS;
    let events = logged_events(&path, "GET", None).await?;
    let logged = events
        .first()
        .and_then(|event| event.get("path"))
        .and_then(serde_json::Value::as_str)
        .ok_or("no path")?;
    let kept: String = path.chars().take(MAX_LOGGED_PATH_CHARS).collect();
    assert!(logged.starts_with(&kept));
    assert!(logged.ends_with(&format!("[path truncated, {omitted} characters omitted]")));
    assert!(logged.len() <= MAX_LOGGED_PATH_CHARS + MARKER_ALLOWANCE);
    assert_eq!(events.first().and_then(|event| event.get("result")), Some(&json!("denied")));
    Ok(())
}


#[tokio::test]
async fn a_path_of_exactly_the_cap_is_logged_whole_and_encoded_bytes_stay_raw() -> TestResult {
    let path = format!("/{}", "y".repeat(MAX_LOGGED_PATH_CHARS - 1));
    let events = logged_events(&path, "GET", None).await?;
    assert_eq!(events.first().and_then(|event| event.get("path")), Some(&json!(path)));
    let encoded = logged_events("/a%1b%5b31m%0a", "GET", None).await?;
    assert_eq!(encoded.first().and_then(|event| event.get("path")), Some(&json!("/a%1b%5b31m%0a")));
    Ok(())
}


#[tokio::test]
async fn a_long_method_is_cut_in_the_request_log() -> TestResult {
    let method = "M".repeat(LONG_PATH_CHARS);
    let events = logged_events("/health", &method, None).await?;
    let logged = events
        .first()
        .and_then(|event| event.get("method"))
        .and_then(serde_json::Value::as_str)
        .ok_or("no method")?;
    assert!(logged.contains("[method truncated,"));
    assert!(logged.len() <= MAX_LOGGED_PATH_CHARS + MARKER_ALLOWANCE);
    Ok(())
}


#[test]
fn every_error_has_a_stable_status_and_code() -> TestResult {
    let cases = [
        (ApiError::BadRequest, StatusCode::BAD_REQUEST),
        (ApiError::Unauthorized, StatusCode::UNAUTHORIZED),
        (ApiError::InvalidCredentials, StatusCode::UNAUTHORIZED),
        (ApiError::MfaRequired, StatusCode::UNAUTHORIZED),
        (ApiError::MfaInvalid, StatusCode::UNAUTHORIZED),
        (ApiError::MfaEnrolmentRequired, StatusCode::FORBIDDEN),
        (ApiError::Forbidden, StatusCode::FORBIDDEN),
        (ApiError::RequestTimeout, StatusCode::REQUEST_TIMEOUT),
        (ApiError::PayloadTooLarge, StatusCode::PAYLOAD_TOO_LARGE),
        (ApiError::TooManyRequests, StatusCode::TOO_MANY_REQUESTS),
        (ApiError::Internal, StatusCode::INTERNAL_SERVER_ERROR),
    ];
    cases.iter().for_each(|(error, status)| assert_eq!(error_parts(error).0, *status));
    let codes: BTreeSet<&str> = cases.iter().map(|(error, _)| error_parts(error).1).collect();
    assert_eq!(codes.len(), cases.len());
    Ok(())
}


#[test]
fn auth_errors_map_to_api_errors() -> TestResult {
    let until = OffsetDateTime::UNIX_EPOCH;
    let cases = [
        (AuthError::InvalidCredentials, ApiError::InvalidCredentials),
        (AuthError::SessionInvalid, ApiError::Unauthorized),
        (AuthError::PermissionDenied, ApiError::Forbidden),
        (AuthError::MfaRequired, ApiError::MfaRequired),
        (AuthError::MfaInvalid, ApiError::MfaInvalid),
        (AuthError::MfaEnrolmentRequired, ApiError::MfaEnrolmentRequired),
        (AuthError::Locked { until }, ApiError::TooManyRequests),
        (AuthError::Decrypt, ApiError::Internal),
        (AuthError::Io(io::Error::other("disk")), ApiError::Internal),
    ];
    cases.iter().for_each(|(error, expected)| assert_eq!(auth_failure(error), *expected));
    Ok(())
}


const SOURCE_A: u8 = 1;


const SOURCE_B: u8 = 2;


const SOURCE_C: u8 = 3;


const SOURCE_D: u8 = 4;


const SOURCE_E: u8 = 5;


const SMALL_TABLE: usize = 2;


const TWO_KEYS: usize = 2;


const ROTATION_ATTEMPTS: usize = 25;


const SOURCE_LOCKOUT_FAILURES: usize = 20;


const CLIENT_PORT: u16 = 40_000;


const STALE_ENTRIES: usize = 5;


const RECENT_SECONDS: i64 = 10;


const SEQUENCE_LENGTH: usize = 21;


fn failing_verify(_password: &str, _stored: &str) -> Result<bool, AuthError> {
    Err(AuthError::Decrypt)
}


fn panicking_verify(_password: &str, _stored: &str) -> Result<bool, AuthError> {
    let zero = std::hint::black_box(u32::MIN);
    Ok(1 / zero == 0)
}


fn failing_hash(state: ApiState) -> Result<ApiState, TestError> {
    Ok(ApiState {
        verify: failing_verify,
        ..state
    })
}


fn panicking_hash(state: ApiState) -> Result<ApiState, TestError> {
    Ok(ApiState {
        verify: panicking_verify,
        ..state
    })
}


fn closed_gate(state: ApiState) -> Result<ApiState, TestError> {
    state.hashing.close();
    Ok(state)
}


fn small_attempt_table(state: ApiState) -> Result<ApiState, TestError> {
    Ok(with_limits(state, |limits| limits.max_attempts = 1))
}


fn two_key_attempt_table(state: ApiState) -> Result<ApiState, TestError> {
    Ok(with_limits(state, |limits| limits.max_attempts = TWO_KEYS))
}


fn small_source_table(state: ApiState) -> Result<ApiState, TestError> {
    Ok(with_limits(state, |limits| limits.max_sources = SMALL_TABLE))
}


fn login_request(username: &str) -> LoginRequest {
    LoginRequest {
        username: username.to_owned(),
        password: SecretString::from(PASSWORD),
        totp_code: None,
        source: "127.0.0.1".to_owned(),
    }
}


async fn login_status(fixture: &fixture::Fixture, offset: u8, password: &str) -> Result<StatusCode, TestError> {
    let response = send_from(
        &fixture.router,
        client(offset),
        request("POST", "/auth/login", None, login_body(READER, password))?,
    )
    .await?;
    Ok(response.status())
}


async fn login_status_of(router: &axum::Router, offset: u8) -> Result<StatusCode, TestError> {
    let response = send_from(
        router,
        client(offset),
        request("POST", "/auth/login", None, login_body(READER, PASSWORD))?,
    )
    .await?;
    Ok(response.status())
}


#[tokio::test]
async fn a_failing_verification_refuses_the_login_without_a_session() -> TestResult {
    let fx = fixture_with(failing_hash)?;
    let response = send(&fx.router, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await?.pointer("/error/code"), Some(&json!("invalid_credentials")));
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.sessions.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_panicking_verification_is_an_internal_error() -> TestResult {
    let fx = fixture_with(panicking_hash)?;
    assert_eq!(login_status(&fx, 1, PASSWORD).await?, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(fx.state.hashing.available_permits(), MAX_CONCURRENT_HASHES);
    Ok(())
}


#[tokio::test]
async fn a_closed_hashing_gate_is_an_internal_error() -> TestResult {
    let fx = fixture_with(closed_gate)?;
    assert_eq!(login_status(&fx, 1, PASSWORD).await?, StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}


#[tokio::test]
async fn concurrent_logins_all_succeed_and_release_the_gate() -> TestResult {
    let fx = fixture()?;
    assert!(fx.dir.path().exists());
    let (first, second, third, fourth, fifth) = tokio::join!(
        login_status_of(&fx.router, SOURCE_A),
        login_status_of(&fx.router, SOURCE_B),
        login_status_of(&fx.router, SOURCE_C),
        login_status_of(&fx.router, SOURCE_D),
        login_status_of(&fx.router, SOURCE_E),
    );
    for status in [first, second, third, fourth, fifth] {
        assert_eq!(status?, StatusCode::OK);
    }
    assert_eq!(fx.state.hashing.available_permits(), MAX_CONCURRENT_HASHES);
    Ok(())
}


#[tokio::test]
async fn a_changed_hash_or_failed_verdict_fails_closed() -> TestResult {
    let fx = fixture()?;
    let stale = commit_login(&fx.state, "id-1", &login_request(READER), "not the stored hash", Some(true));
    assert!(stale.is_err());
    let unverified = commit_login(&fx.state, "id-2", &login_request(READER), "not the stored hash", None);
    assert!(unverified.is_err());
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.sessions.is_empty());
    Ok(())
}


#[test]
fn pruning_keeps_only_locked_or_recent_entries() -> TestResult {
    let now = OffsetDateTime::now_utc();
    let old = now - time::Duration::seconds(FAILURE_WINDOW_SECONDS + 1);
    let recent = now - time::Duration::seconds(RECENT_SECONDS);
    let mut attempts: core_auth::types::AttemptMap = [
        (
            "stale".to_owned(),
            Attempts {
                failures: vec![old],
                locked_until: None,
            },
        ),
        ("empty".to_owned(), Attempts::default()),
        (
            "expired-lock".to_owned(),
            Attempts {
                failures: vec![],
                locked_until: Some(old),
            },
        ),
        (
            "recent".to_owned(),
            Attempts {
                failures: vec![old, recent],
                locked_until: None,
            },
        ),
        (
            "locked".to_owned(),
            Attempts {
                failures: vec![],
                locked_until: Some(now + time::Duration::seconds(LOCKOUT_SECONDS)),
            },
        ),
    ]
    .into_iter()
    .collect();
    prune_attempts(&mut attempts, now);
    assert_eq!(attempts.keys().map(String::as_str).collect::<Vec<_>>(), ["locked", "recent"]);
    Ok(())
}


#[tokio::test]
async fn a_full_failure_table_refuses_new_sources_until_entries_expire() -> TestResult {
    let fx = fixture_with(two_key_attempt_table)?;
    assert_eq!(login_status(&fx, 1, "wrong password here").await?, StatusCode::UNAUTHORIZED);
    assert_eq!(login_status(&fx, 1, "wrong password here").await?, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(login_status(&fx, SOURCE_B, PASSWORD).await?, StatusCode::TOO_MANY_REQUESTS);
    {
        let mut auth = fx.state.auth.lock().map_err(|_| "poisoned")?;
        auth.attempts.clear();
        (0..STALE_ENTRIES).for_each(|index| {
            auth.attempts.insert(
                format!("account:old-{index}"),
                Attempts {
                    failures: vec![OffsetDateTime::UNIX_EPOCH],
                    locked_until: None,
                },
            );
        });
    }
    assert_eq!(login_status(&fx, SOURCE_C, PASSWORD).await?, StatusCode::OK);
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.attempts.is_empty());
    Ok(())
}


fn takes(state: &ApiState, source: IpAddr) -> bool {
    admit_source(&state.limiter, &state.limits.load_full(), (state.clock)(), source)
}


#[tokio::test]
async fn the_source_table_refuses_new_sources_only_and_idle_sources_expire() -> TestResult {
    let fx = fixture_with(small_source_table)?;
    let (first, second, third) = (client(SOURCE_A).ip(), client(SOURCE_B).ip(), client(SOURCE_C).ip());
    assert!(takes(&fx.state, first));
    assert!(takes(&fx.state, second));
    assert!(!takes(&fx.state, third));
    assert!(takes(&fx.state, first));
    assert!(takes(&fx.state, second));
    assert_eq!(fx.state.limiter.lock().map_err(|_| "poisoned")?.len(), SMALL_TABLE);
    {
        let mut table = fx.state.limiter.lock().map_err(|_| "poisoned")?;
        table.insert(
            rate_key(first),
            Window {
                started: OffsetDateTime::UNIX_EPOCH,
                count: RATE_MAX_REQUESTS,
            },
        );
    }
    assert!(takes(&fx.state, third));
    assert!(fx.state.limiter.lock().map_err(|_| "poisoned")?.len() <= SMALL_TABLE);
    Ok(())
}


#[tokio::test]
async fn a_known_source_over_its_quota_stays_refused_in_a_full_table() -> TestResult {
    let fx = fixture_with(|state| small_source_table(with_frozen_clock(state)?))?;
    let first = client(SOURCE_A).ip();
    let results: Vec<bool> = (0..=RATE_MAX_REQUESTS).map(|_| takes(&fx.state, first)).collect();
    assert_eq!(results.iter().filter(|admitted| **admitted).count(), usize::try_from(RATE_MAX_REQUESTS)?);
    assert_eq!(results.last(), Some(&false));
    let window = *fx
        .state
        .limiter
        .lock()
        .map_err(|_| "poisoned")?
        .get(&rate_key(first))
        .ok_or("no window")?;
    assert!(frozen_clock() - window.started < time::Duration::seconds(RATE_WINDOW_SECONDS));
    Ok(())
}


const FROZEN_SECONDS: i64 = 1_800_000_000;


fn frozen_clock() -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(FROZEN_SECONDS)
}


fn with_frozen_clock(state: ApiState) -> Result<ApiState, TestError> {
    Ok(ApiState {
        clock: frozen_clock,
        ..state
    })
}


#[tokio::test]
async fn rotating_inside_one_64_bit_prefix_still_trips_the_source_lockout() -> TestResult {
    let fx = fixture_with(with_frozen_clock)?;
    let mut statuses = Vec::new();
    for host in 1..=ROTATION_ATTEMPTS {
        let source = SocketAddr::new(format!("2001:db8:1:2::{host:x}").parse()?, CLIENT_PORT);
        let body = login_body(&format!("random-name-{host}"), "wrong password here");
        statuses.push(send_from(&fx.router, source, request("POST", "/auth/login", None, body)?).await?.status());
    }
    let (before, after) = statuses.split_at(SOURCE_LOCKOUT_FAILURES);
    assert!(before.iter().all(|status| *status == StatusCode::UNAUTHORIZED));
    assert!(after.iter().all(|status| *status == StatusCode::TOO_MANY_REQUESTS));
    let keys: Vec<String> = fx.state.auth.lock().map_err(|_| "poisoned")?.attempts.keys().cloned().collect();
    assert_eq!(keys, ["source:2001:db8:1:2::".to_owned()]);
    Ok(())
}


fn full_table_with_failing_hash(state: ApiState) -> Result<ApiState, TestError> {
    Ok(ApiState {
        verify: panicking_verify,
        ..with_limits(state, |limits| limits.max_attempts = 1)
    })
}


#[tokio::test]
async fn a_refused_login_costs_no_password_hashing() -> TestResult {
    let fx = fixture_with(full_table_with_failing_hash)?;
    fx.state.auth.lock().map_err(|_| "poisoned")?.attempts.insert(
        "source:203.0.113.9".to_owned(),
        Attempts {
            failures: vec![OffsetDateTime::now_utc()],
            locked_until: None,
        },
    );
    assert_eq!(login_status(&fx, SOURCE_B, PASSWORD).await?, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[test]
fn ipv6_sources_share_one_bucket_per_64_bit_prefix() -> TestResult {
    let first: IpAddr = "2001:db8:1:2::1".parse()?;
    let same_prefix: IpAddr = "2001:db8:1:2:ffff::9".parse()?;
    let other_prefix: IpAddr = "2001:db8:1:3::1".parse()?;
    let v4: IpAddr = "192.0.2.7".parse()?;
    assert_eq!(rate_key(first), rate_key(same_prefix));
    assert_ne!(rate_key(first), rate_key(other_prefix));
    assert_eq!(rate_key(v4), v4);
    Ok(())
}


#[test]
fn an_expired_window_restarts_its_count() -> TestResult {
    let now = OffsetDateTime::now_utc();
    let mut spent = Window {
        started: OffsetDateTime::UNIX_EPOCH,
        count: RATE_MAX_REQUESTS,
    };
    let limits = fixture()?.config.limits;
    assert!(count_request(&mut spent, now, &limits));
    assert_eq!((spent.started, spent.count), (now, 1));
    let mut full = Window {
        started: now,
        count: RATE_MAX_REQUESTS,
    };
    assert!(!count_request(&mut full, now, &limits));
    assert_eq!(full.count, RATE_MAX_REQUESTS);
    Ok(())
}


#[tokio::test]
async fn the_example_module_answers_a_permitted_session() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let response = call(&fx.router, "GET", "/example/ping", Some(&token)).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), BODY_LIMIT_BYTES).await?;
    assert_eq!(bytes, PING_REPLY.as_bytes());
    assert!(serde_json::to_value(example_document())?.pointer("/paths/~1example~1ping/get").is_some());
    Ok(())
}


fn mapped_and_plain_keys() -> Result<(IpAddr, IpAddr, IpAddr), TestError> {
    Ok(("::ffff:192.0.2.1".parse()?, "::ffff:198.51.100.7".parse()?, "192.0.2.1".parse()?))
}


#[test]
fn an_ipv4_mapped_address_is_keyed_as_its_ipv4_address() -> TestResult {
    let (first, second, plain) = mapped_and_plain_keys()?;
    assert_eq!(rate_key(first), plain);
    assert_eq!(rate_key(second), "198.51.100.7".parse::<IpAddr>()?);
    assert_ne!(rate_key(first), rate_key(second));
    Ok(())
}


fn locked_for_a_while() -> Attempts {
    Attempts {
        failures: Vec::new(),
        locked_until: Some(OffsetDateTime::now_utc() + time::Duration::seconds(LOCKOUT_SECONDS)),
    }
}


#[tokio::test]
async fn a_locked_source_is_refused_without_hashing_but_an_account_lock_is_not() -> TestResult {
    let fx = fixture_with(panicking_hash)?;
    let mut request = login_request(READER);
    request.source = "203.0.113.50".to_owned();
    assert!(admit_login(&fx.state, "id-admit", &request).is_ok());
    fx.state
        .auth
        .lock()
        .map_err(|_| "poisoned")?
        .attempts
        .insert("source:203.0.113.50".to_owned(), locked_for_a_while());
    assert!(matches!(admit_login(&fx.state, "id-admit", &request), Err(ApiError::TooManyRequests)));
    assert_eq!(login_status(&fx, SOURCE_A, PASSWORD).await?, StatusCode::INTERNAL_SERVER_ERROR);
    {
        let mut auth = fx.state.auth.lock().map_err(|_| "poisoned")?;
        auth.attempts.clear();
        auth.attempts.insert(format!("account:{READER}"), locked_for_a_while());
    }
    assert!(admit_login(&fx.state, "id-admit", &request).is_ok());
    Ok(())
}


#[tokio::test]
async fn a_lock_on_an_unknown_account_name_is_ignored_before_hashing() -> TestResult {
    let fx = fixture()?;
    fx.state
        .auth
        .lock()
        .map_err(|_| "poisoned")?
        .attempts
        .insert("account:nobody".to_owned(), locked_for_a_while());
    assert!(admit_login(&fx.state, "id-admit", &login_request("nobody")).is_ok());
    Ok(())
}


#[tokio::test]
async fn commit_login_repeats_the_full_table_check() -> TestResult {
    let fx = fixture_with(small_attempt_table)?;
    fx.state.auth.lock().map_err(|_| "poisoned")?.attempts.insert(
        "source:203.0.113.9".to_owned(),
        Attempts {
            failures: vec![OffsetDateTime::now_utc()],
            locked_until: None,
        },
    );
    let stored = core_api::routes::stored_hash(&fx.state, READER);
    let refused = commit_login(&fx.state, "id-3", &login_request(READER), &stored, Some(true));
    assert!(matches!(refused, Err(ApiError::TooManyRequests)));
    assert_eq!(login_refusal_reasons(&fx)?, ["table_full"]);
    Ok(())
}


#[tokio::test]
async fn in_flight_logins_cannot_grow_the_failure_table_past_its_cap() -> TestResult {
    let fx = fixture_with(small_attempt_table)?;
    let (first, second, third, fourth, fifth) = tokio::join!(
        wrong_login_status(&fx.router, SOURCE_A),
        wrong_login_status(&fx.router, SOURCE_B),
        wrong_login_status(&fx.router, SOURCE_C),
        wrong_login_status(&fx.router, SOURCE_D),
        wrong_login_status(&fx.router, SOURCE_E),
    );
    let statuses = [first?, second?, third?, fourth?, fifth?];
    assert!(statuses
        .iter()
        .all(|status| *status == StatusCode::UNAUTHORIZED || *status == StatusCode::TOO_MANY_REQUESTS));
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.attempts.len() <= 1);
    Ok(())
}


async fn wrong_login_status(router: &axum::Router, offset: u8) -> Result<StatusCode, TestError> {
    let body = login_body(&format!("stranger-{offset}"), "wrong password here");
    Ok(send_from(router, client(offset), request("POST", "/auth/login", None, body)?)
        .await?
        .status())
}


#[tokio::test]
async fn an_existing_account_needs_room_for_both_of_its_failure_keys() -> TestResult {
    let fx = fixture_with(two_key_attempt_table)?;
    fx.state.auth.lock().map_err(|_| "poisoned")?.attempts.insert(
        "source:203.0.113.9".to_owned(),
        Attempts {
            failures: vec![OffsetDateTime::now_utc()],
            locked_until: None,
        },
    );
    let mut known = login_request(READER);
    known.source = "198.51.100.1".to_owned();
    assert!(matches!(admit_login(&fx.state, "id-room", &known), Err(ApiError::TooManyRequests)));
    let mut unknown = login_request("stranger");
    unknown.source = "198.51.100.1".to_owned();
    assert!(matches!(admit_login(&fx.state, "id-room", &unknown), Err(ApiError::TooManyRequests)));
    Ok(())
}


async fn status_sequence(router: &axum::Router, offset: u8, username: &str) -> Result<Vec<StatusCode>, TestError> {
    let mut statuses = Vec::new();
    for _ in 0..SEQUENCE_LENGTH {
        let body = login_body(username, "wrong password here");
        statuses.push(
            send_from(router, client(offset), request("POST", "/auth/login", None, body)?)
                .await?
                .status(),
        );
    }
    Ok(statuses)
}


#[tokio::test]
async fn a_real_name_and_an_unknown_name_give_identical_status_sequences_from_one_source() -> TestResult {
    let fx = fixture_with(with_frozen_clock)?;
    let real = status_sequence(&fx.router, 1, READER).await?;
    let unknown = status_sequence(&fx.router, OTHER_SOURCE, "nobody").await?;
    assert_eq!(real, unknown);
    assert_eq!(real.last(), Some(&StatusCode::TOO_MANY_REQUESTS));
    assert_eq!(real.first(), Some(&StatusCode::UNAUTHORIZED));
    Ok(())
}


async fn wrong_reader_status(router: &axum::Router, offset: u8) -> Result<StatusCode, TestError> {
    let body = login_body(READER, "wrong password here");
    Ok(send_from(router, client(offset), request("POST", "/auth/login", None, body)?)
        .await?
        .status())
}


#[tokio::test]
async fn in_flight_logins_for_an_existing_account_cannot_grow_the_table_past_its_cap() -> TestResult {
    let fx = fixture_with(two_key_attempt_table)?;
    let (first, second, third, fourth, fifth) = tokio::join!(
        wrong_reader_status(&fx.router, SOURCE_A),
        wrong_reader_status(&fx.router, SOURCE_B),
        wrong_reader_status(&fx.router, SOURCE_C),
        wrong_reader_status(&fx.router, SOURCE_D),
        wrong_reader_status(&fx.router, SOURCE_E),
    );
    let statuses = [first?, second?, third?, fourth?, fifth?];
    assert!(statuses.contains(&StatusCode::UNAUTHORIZED));
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.attempts.len() <= TWO_KEYS);
    Ok(())
}


#[tokio::test]
async fn a_login_refused_for_a_lock_is_audited_as_denied_locked() -> TestResult {
    let fx = fixture()?;
    fx.state
        .auth
        .lock()
        .map_err(|_| "poisoned")?
        .attempts
        .insert(format!("account:{READER}"), locked_for_a_while());
    assert_eq!(login_status(&fx, SOURCE_A, PASSWORD).await?, StatusCode::UNAUTHORIZED);
    let denied: Vec<serde_json::Value> = audit_lines(&fx)?
        .into_iter()
        .filter(|line| line.get("action") == Some(&json!("auth.login")))
        .collect();
    assert_eq!(denied.len(), 1);
    let line = denied.first().ok_or("no record")?;
    assert_eq!(line.get("outcome"), Some(&json!("denied")));
    assert_eq!(line.pointer("/parameters/reason"), Some(&json!("locked")));
    Ok(())
}


#[tokio::test]
async fn a_failing_audit_on_a_locked_refusal_fails_closed() -> TestResult {
    let fx = fixture_with(read_only_audit)?;
    fx.state
        .auth
        .lock()
        .map_err(|_| "poisoned")?
        .attempts
        .insert("source:203.0.113.50".to_owned(), locked_for_a_while());
    let mut request = login_request("stranger");
    request.source = "203.0.113.50".to_owned();
    assert!(matches!(admit_login(&fx.state, "id-audit", &request), Err(ApiError::Internal)));
    Ok(())
}


fn login_refusal_reasons(fixture: &fixture::Fixture) -> Result<Vec<String>, TestError> {
    Ok(audit_lines(fixture)?
        .iter()
        .filter(|line| line.get("action") == Some(&json!("auth.login")))
        .filter_map(|line| line.pointer("/parameters/reason").and_then(serde_json::Value::as_str))
        .map(ToOwned::to_owned)
        .collect())
}


const FILLED_TABLE: usize = 5;


fn filler_attempts(auth: &mut core_auth::service::State, count: usize) {
    (0..count).for_each(|index| {
        auth.attempts.insert(
            format!("source:198.51.100.{index}"),
            Attempts {
                failures: vec![OffsetDateTime::now_utc()],
                locked_until: None,
            },
        );
    });
}


async fn three_step_statuses(username: &str) -> Result<Vec<StatusCode>, TestError> {
    let fx = fixture_with(|state| Ok(with_limits(state, |limits| limits.max_attempts = FILLED_TABLE)))?;
    let mut statuses = Vec::new();
    let first = send_from(
        &fx.router,
        client(SOURCE_A),
        request("POST", "/auth/login", None, login_body(username, "wrong password here"))?,
    )
    .await?;
    statuses.push(first.status());
    {
        let mut auth = fx.state.auth.lock().map_err(|_| "poisoned")?;
        let present = auth.attempts.len();
        filler_attempts(&mut auth, FILLED_TABLE - present);
    }
    let retry = send_from(
        &fx.router,
        client(SOURCE_A),
        request("POST", "/auth/login", None, login_body(username, "wrong password here"))?,
    )
    .await?;
    statuses.push(retry.status());
    Ok(statuses)
}


#[tokio::test]
async fn a_login_refused_for_a_full_table_is_audited_as_denied_table_full() -> TestResult {
    let fx = fixture_with(two_key_attempt_table)?;
    assert_eq!(login_status(&fx, 1, "wrong password here").await?, StatusCode::UNAUTHORIZED);
    assert_eq!(login_status(&fx, SOURCE_B, PASSWORD).await?, StatusCode::TOO_MANY_REQUESTS);
    let refused: Vec<serde_json::Value> = audit_lines(&fx)?
        .into_iter()
        .filter(|line| line.get("action") == Some(&json!("auth.login")) && line.get("outcome") == Some(&json!("denied")))
        .collect();
    assert_eq!(refused.len(), 1);
    let line = refused.first().ok_or("no record")?;
    assert_eq!(line.pointer("/parameters/reason"), Some(&json!("table_full")));
    assert_eq!(line.pointer("/parameters/source"), Some(&json!("127.0.0.3")));
    Ok(())
}


#[tokio::test]
async fn a_full_table_answers_a_real_and_an_unknown_name_alike_after_one_failure() -> TestResult {
    let real = three_step_statuses(READER).await?;
    let unknown = three_step_statuses("nobody").await?;
    assert_eq!(real, unknown);
    assert_eq!(real.first(), Some(&StatusCode::UNAUTHORIZED));
    Ok(())
}


#[tokio::test]
async fn a_full_table_and_a_locked_source_is_audited_as_locked() -> TestResult {
    let fx = fixture_with(small_attempt_table)?;
    fx.state
        .auth
        .lock()
        .map_err(|_| "poisoned")?
        .attempts
        .insert("source:198.51.100.1".to_owned(), locked_for_a_while());
    let mut request = login_request(READER);
    request.source = "198.51.100.1".to_owned();
    assert!(matches!(admit_login(&fx.state, "id-both", &request), Err(ApiError::TooManyRequests)));
    assert_eq!(login_refusal_reasons(&fx)?, ["locked"]);
    Ok(())
}


#[tokio::test]
async fn audit_records_carry_the_folded_source_key() -> TestResult {
    let fx = fixture()?;
    let source = SocketAddr::new("::ffff:203.0.113.7".parse()?, CLIENT_PORT_FOR_AUDIT);
    send_from(&fx.router, source, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    let wide = SocketAddr::new("2001:db8:1:2:ffff::9".parse()?, CLIENT_PORT_FOR_AUDIT);
    send_from(
        &fx.router,
        wide,
        request("POST", "/auth/login", None, login_body(READER, "wrong password here"))?,
    )
    .await?;
    let sources: Vec<String> = audit_lines(&fx)?
        .iter()
        .filter(|line| line.get("action") == Some(&json!("api.request")))
        .filter_map(|line| line.pointer("/parameters/source").and_then(serde_json::Value::as_str))
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(sources, ["203.0.113.7", "2001:db8:1:2::"]);
    Ok(())
}


const CLIENT_PORT_FOR_AUDIT: u16 = 40_001;


const LOGIN_RECORDS: usize = 3;


const MARKED_RECORDS: usize = 2;


#[tokio::test]
async fn every_login_record_about_a_break_glass_account_carries_the_marker() -> TestResult {
    let fx = fixture()?;
    let glass = r#"[{"name":"glass","permissions":["events.read","policy.break_glass","policy.webauthn_required"]}]"#;
    fx.state
        .catalog
        .store(std::sync::Arc::new(core_auth::rbac::load_catalog(glass.as_bytes())?));
    {
        let mut auth = fx.state.auth.lock().map_err(|_| "poisoned")?;
        auth.accounts.get_mut(READER).ok_or("no reader")?.roles = std::iter::once("glass".to_owned()).collect();
        auth.attempts.insert("source:198.51.100.1".to_owned(), locked_for_a_while());
    }
    core_auth::store::update_store_file(&fx.config.accounts_store, core_auth::random::os_random, |accounts, _| {
        accounts.get_mut(READER).ok_or(AuthError::NoSuchAccount)?.roles = std::iter::once("glass".to_owned()).collect();
        Ok(())
    })?
    .saved?;
    let mut locked = login_request(READER);
    locked.source = "198.51.100.1".to_owned();
    assert!(matches!(admit_login(&fx.state, "id-locked", &locked), Err(ApiError::TooManyRequests)));
    let mut unknown = login_request("nobody");
    unknown.source = "198.51.100.1".to_owned();
    assert!(matches!(admit_login(&fx.state, "id-unknown", &unknown), Err(ApiError::TooManyRequests)));
    send(&fx.router, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    let records: Vec<serde_json::Value> = audit_lines(&fx)?
        .into_iter()
        .filter(|line| line.get("action") == Some(&json!("auth.login")))
        .collect();
    let marked = |line: &&serde_json::Value| line.pointer("/parameters/break_glass") == Some(&json!("true"));
    assert_eq!(records.len(), LOGIN_RECORDS);
    assert_eq!(records.iter().filter(marked).count(), MARKED_RECORDS);
    assert!(records
        .iter()
        .any(|line| marked(&line) && line.pointer("/parameters/reason") == Some(&json!("locked"))));
    assert!(records
        .iter()
        .any(|line| marked(&line) && line.pointer("/parameters/reason") == Some(&json!("webauthn_required"))));
    Ok(())
}


#[tokio::test]
async fn a_body_that_stalls_is_answered_with_408() -> TestResult {
    let fx = fixture()?;
    let stalled = Body::from_stream(tokio_stream::pending::<Result<Bytes, io::Error>>());
    let response = send(&fx.router, request("POST", "/auth/login", None, stalled)?).await?;
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(body_json(response).await?.pointer("/error/code"), Some(&json!("request_timeout")));
    let partial = Body::from_stream(tokio_stream::StreamExt::chain(
        tokio_stream::iter(vec![Ok::<_, io::Error>(Bytes::from("{\"username\":"))]),
        tokio_stream::pending(),
    ));
    let slow = send(&fx.router, request("POST", "/auth/login", None, partial)?).await?;
    assert_eq!(slow.status(), StatusCode::REQUEST_TIMEOUT);
    let timed_out: Vec<String> = audit_lines(&fx)?
        .iter()
        .filter_map(|line| line.pointer("/parameters/status").and_then(serde_json::Value::as_str))
        .map(ToOwned::to_owned)
        .collect();
    assert_eq!(timed_out, ["408", "408"]);
    Ok(())
}


#[tokio::test]
async fn a_locked_account_login_logs_no_warning() -> TestResult {
    let log_dir = tempfile::tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = capture_dispatch(BoxMakeWriter::new(Mutex::new(File::create(&log_path)?)));
    let fx = fixture()?;
    fx.state
        .auth
        .lock()
        .map_err(|_| "poisoned")?
        .attempts
        .insert(format!("account:{READER}"), locked_for_a_while());
    let status = {
        let _scoped = tracing::dispatcher::set_default(&dispatch);
        login_status(&fx, SOURCE_A, PASSWORD).await?
    };
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let text = fs::read_to_string(&log_path)?;
    assert!(!text.contains("WARN"), "{text}");
    assert!(!text.contains("dummy verification"), "{text}");
    Ok(())
}


#[tokio::test]
async fn a_passkey_removed_in_the_file_stays_removed_after_an_api_login() -> TestResult {
    let fx = fixture_with_passkey()?;
    login_token(&fx.router).await?;
    update_store_file(&fx.config.accounts_store, os_random, |_, credentials| {
        credentials.clear();
        Ok(())
    })?
    .saved?;
    login_token(&fx.router).await?;
    assert!(load_store_file(&fx.config.accounts_store)?.1.is_empty());
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.credentials.is_empty());
    Ok(())
}


#[tokio::test]
async fn a_passkey_added_in_the_file_survives_an_api_login() -> TestResult {
    let fx = fixture_with_passkey()?;
    login_token(&fx.router).await?;
    update_store_file(&fx.config.accounts_store, os_random, |_, credentials| {
        let mut added = credentials
            .get(READER)
            .and_then(|held| held.first())
            .ok_or(AuthError::Usage("no credential".to_owned()))?
            .clone();
        added.id = "second".to_owned();
        credentials.entry(READER.to_owned()).or_default().push(added);
        Ok(())
    })?
    .saved?;
    login_token(&fx.router).await?;
    assert_eq!(
        load_store_file(&fx.config.accounts_store)?.1.get(READER).map(Vec::len),
        Some(CREDENTIALS_AFTER_ADD)
    );
    Ok(())
}


#[tokio::test]
async fn a_role_change_in_the_file_survives_an_api_login_and_applies_at_once() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    update_store_file(&fx.config.accounts_store, os_random, |accounts, _| {
        accounts.get_mut(READER).ok_or(AuthError::Usage("no account".to_owned()))?.roles = ["auditor".to_owned()].into();
        Ok(())
    })?
    .saved?;
    let me = body_json(call(&fx.router, "GET", "/auth/me", Some(&token)).await?).await?;
    assert_eq!(me.pointer("/roles"), Some(&json!(["auditor"])));
    login_token(&fx.router).await?;
    let stored = load_store_file(&fx.config.accounts_store)?.0;
    assert_eq!(
        stored.get(READER).map(|account| account.roles.clone()),
        Some(["auditor".to_owned()].into())
    );
    Ok(())
}


#[tokio::test]
async fn an_unreadable_store_refuses_the_login_without_a_session() -> TestResult {
    let fx = fixture()?;
    fs::write(&fx.config.accounts_store, "not json")?;
    set_mode(&fx.config.accounts_store, OWNER_ONLY_FILE)?;
    let response = send(&fx.router, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    assert_ne!(response.status(), StatusCode::OK);
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.sessions.is_empty());
    Ok(())
}


#[tokio::test]
async fn an_unreadable_store_refuses_an_authenticated_request_and_audits_it() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    fs::write(&fx.config.accounts_store, "not json")?;
    set_mode(&fx.config.accounts_store, OWNER_ONLY_FILE)?;
    let denied = call(&fx.router, "GET", "/auth/me", Some(&token)).await?;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    assert!(audit_lines(&fx)?.iter().any(|line| {
        let text = line.to_string();
        text.contains("api.request") && text.contains("denied")
    }));
    Ok(())
}


#[tokio::test]
async fn a_revocation_marker_in_the_file_ends_the_api_session_at_the_next_request() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    assert_eq!(call(&fx.router, "GET", "/auth/me", Some(&token)).await?.status(), StatusCode::OK);
    update_store_file(&fx.config.accounts_store, os_random, |accounts, _| {
        mark_sessions_revoked(accounts, READER, OffsetDateTime::now_utc());
        Ok(())
    })?
    .saved?;
    assert_eq!(
        call(&fx.router, "GET", "/auth/me", Some(&token)).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(fx.state.auth.lock().map_err(|_| "poisoned")?.sessions.is_empty());
    let fresh = login_token(&fx.router).await?;
    assert_eq!(call(&fx.router, "GET", "/auth/me", Some(&fresh)).await?.status(), StatusCode::OK);
    Ok(())
}


const OVERSIZE: usize = 100;


#[tokio::test]
async fn an_oversized_request_source_is_cut_before_it_is_audited() -> TestResult {
    let fx = fixture()?;
    let exchange = Exchange {
        request_id: "req-long".to_owned(),
        actor: READER.to_owned(),
        route: "POST /example/change".to_owned(),
        state_changing: true,
        sensitive: false,
        source: "s".repeat(MAX_VALUE_CHARS + OVERSIZE),
        forwarded_by: None,
        status: StatusCode::OK,
        identity: fx.state.identity.load_full(),
        reason: None,
    };
    audit_exchange(&fx.state, &exchange)?;
    let lines = audit_lines(&fx)?;
    let record = lines
        .iter()
        .find(|line| line.get("request_id") == Some(&json!("req-long")))
        .ok_or("no record")?;
    let source = record
        .get("parameters")
        .and_then(|parameters| parameters.get("source"))
        .and_then(serde_json::Value::as_str);
    let marker = format!("[value truncated, {OVERSIZE} characters omitted]");
    assert_eq!(source.map(str::len), Some(MAX_VALUE_CHARS + marker.len()));
    assert!(source.is_some_and(|text| text.ends_with(&marker)));
    Ok(())
}


fn other_tenant(state: &ApiState) -> ApiIdentity {
    let current = state.identity.load_full();
    ApiIdentity {
        tenant: "other-tenant".to_owned(),
        generation: current.generation + 1,
        ..(*current).clone()
    }
}


#[tokio::test]
async fn an_admitted_session_carries_the_identity_it_was_validated_under() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let decision = authenticate(&fx.state, Some(&Requirement::Session), token, OffsetDateTime::now_utc());
    assert!(decision.error.is_none());
    let admitted = decision.identity.ok_or("no identity")?;
    assert!(Arc::ptr_eq(&admitted, &fx.state.identity.load_full()));
    Ok(())
}


#[tokio::test]
async fn a_session_checked_between_the_identity_store_and_the_session_clear_is_refused() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let next = other_tenant(&fx.state);
    let decision = std::thread::scope(|scope| {
        let mut held = lock_auth(&fx.state);
        let request = scope.spawn(|| authenticate(&fx.state, Some(&Requirement::Session), token.clone(), OffsetDateTime::now_utc()));
        fx.state.identity.store(Arc::new(next.clone()));
        held.sessions.clear();
        drop(held);
        request.join()
    });
    let refused = decision.map_err(|_| "authenticate panicked")?;
    assert!(matches!(refused.error, Some(ApiError::Unauthorized)));
    assert!(refused.identity.is_none());
    Ok(())
}


#[tokio::test]
async fn replacing_the_identity_ends_the_sessions_in_the_same_step() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let next = other_tenant(&fx.state);
    replace_identity(&fx.state, &next);
    assert_eq!(fx.state.identity.load().tenant, "other-tenant");
    assert!(lock_auth(&fx.state).sessions.is_empty());
    assert_eq!(
        call(&fx.router, "GET", "/auth/me", Some(&token)).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    Ok(())
}


#[tokio::test]
async fn the_audit_and_the_log_of_a_request_use_the_identity_that_admitted_it() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let admitted = fx.state.identity.load_full();
    let exchange = Exchange {
        request_id: "req-identity".to_owned(),
        actor: READER.to_owned(),
        route: "POST /example/change".to_owned(),
        state_changing: true,
        sensitive: false,
        source: "s".to_owned(),
        forwarded_by: None,
        status: StatusCode::OK,
        identity: Arc::new(other_tenant(&fx.state)),
        reason: None,
    };
    audit_exchange(&fx.state, &exchange)?;
    let lines = audit_lines(&fx)?;
    let last = lines.last().ok_or("no record")?;
    assert_eq!(last.get("tenant").and_then(serde_json::Value::as_str), Some("other-tenant"));
    assert_ne!(admitted.tenant, "other-tenant");
    assert_eq!(call(&fx.router, "GET", "/auth/me", Some(&token)).await?.status(), StatusCode::OK);
    Ok(())
}


const LONG_METHOD_CHARS: usize = 400_000;


const MAX_TARGET_CHARS: usize = 100;


const MIN_OTHER_TARGETS: usize = 3;


#[tokio::test]
async fn an_unknown_method_is_audited_as_other_and_known_methods_keep_their_name() -> TestResult {
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let long_method = "M".repeat(LONG_METHOD_CHARS);
    call(&fx.router, &long_method, "/auth/me", None).await?;
    call(&fx.router, &long_method, "/auth/me", Some(&token)).await?;
    call(&fx.router, "get", "/auth/me", Some(&token)).await?;
    call(&fx.router, "DELETE", "/example/secret", Some(&token)).await?;
    call(&fx.router, "PATCH", "/example/secret", Some(&token)).await?;
    let targets: Vec<String> = audit_lines(&fx)?
        .iter()
        .filter_map(|line| line.get("target").and_then(serde_json::Value::as_str).map(str::to_owned))
        .collect();
    assert!(targets.iter().all(|target| target.len() < MAX_TARGET_CHARS));
    assert!(targets.iter().filter(|target| target.starts_with("OTHER ")).count() >= MIN_OTHER_TARGETS);
    assert!(targets.iter().any(|target| target.starts_with("DELETE ")));
    assert!(targets.iter().any(|target| target.starts_with("PATCH ")));
    assert!(!targets.iter().any(|target| target.contains("MMMM") || target.starts_with("get ")));
    Ok(())
}


fn empty_cache(digest: String) -> core_api::model::StoreCache {
    core_api::model::StoreCache {
        digest,
        accounts: core_auth::types::AccountMap::new(),
        credentials: core_auth::types::CredentialMap::new(),
    }
}


#[test]
fn a_store_rewritten_in_place_with_the_same_size_and_mtime_is_seen_on_the_next_refresh() -> TestResult {
    let fx = fixture()?;
    let path = fx.config.accounts_store.clone();
    let mut auth = fx.state.auth.lock().map_err(|_| "poisoned")?;
    core_api::state::refresh_accounts(&fx.state, &mut auth)?;
    assert!(auth.accounts.get(READER).is_some_and(|account| account.roles.contains("reader")));
    let before = fs::metadata(&path)?;
    let rewritten = String::from_utf8(fs::read(&path)?)?.replace("\"reader\"\n", "\"Reader\"\n");
    fs::write(&path, rewritten)?;
    File::options().write(true).open(&path)?.set_modified(before.modified()?)?;
    let after = fs::metadata(&path)?;
    assert_eq!((after.len(), after.modified()?), (before.len(), before.modified()?));
    core_api::state::refresh_accounts(&fx.state, &mut auth)?;
    assert!(auth.accounts.get(READER).is_some_and(|account| account.roles.contains("Reader")));
    assert!(auth.accounts.get(READER).is_some_and(|account| !account.roles.contains("reader")));
    Ok(())
}


#[test]
fn bytes_hashing_as_the_cached_digest_reuse_the_parsed_maps_and_a_clear_forgets_them() -> TestResult {
    let fx = fixture()?;
    let bytes = fs::read(&fx.config.accounts_store)?;
    let digest = core_api::reload::content_digest(&bytes);
    *fx.state.store_cache.lock().map_err(|_| "poisoned")? = Some(empty_cache(digest));
    assert!(core_api::state::parse_store_cached(&fx.state, &bytes)?.0.is_empty());
    core_api::state::clear_store_cache(&fx.state);
    assert!(fx.state.store_cache.lock().map_err(|_| "poisoned")?.is_none());
    assert!(core_api::state::parse_store_cached(&fx.state, &bytes)?.0.contains_key(READER));
    assert!(fx.state.store_cache.lock().map_err(|_| "poisoned")?.is_some());
    *fx.state.store_cache.lock().map_err(|_| "poisoned")? = Some(empty_cache("other".to_owned()));
    assert!(core_api::state::parse_store_cached(&fx.state, &bytes)?.0.contains_key(READER));
    Ok(())
}


#[test]
fn bytes_that_do_not_parse_are_refused_and_never_cached() -> TestResult {
    let fx = fixture()?;
    assert!(matches!(
        core_api::state::parse_store_cached(&fx.state, b"not json"),
        Err(AuthError::Format(_))
    ));
    assert!(fx.state.store_cache.lock().map_err(|_| "poisoned")?.is_none());
    Ok(())
}


#[test]
fn a_store_over_the_size_cap_refuses_the_refresh_and_keeps_the_accounts() -> TestResult {
    let fx = fixture()?;
    let mut auth = fx.state.auth.lock().map_err(|_| "poisoned")?;
    core_api::state::refresh_accounts(&fx.state, &mut auth)?;
    File::options()
        .write(true)
        .open(&fx.config.accounts_store)?
        .set_len(core_auth::store::MAX_STORE_BYTES + 1)?;
    assert!(matches!(
        core_api::state::refresh_accounts(&fx.state, &mut auth),
        Err(AuthError::StoreTooLarge { .. })
    ));
    assert!(auth.accounts.contains_key(READER));
    Ok(())
}
