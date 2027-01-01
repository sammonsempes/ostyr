#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/http.rs"]
mod http;
#[path = "support/limits.rs"]
mod limits;
#[path = "support/types.rs"]
mod types;


use axum::body::{to_bytes, Body};
use axum::http::StatusCode;
use core_api::model::{ApiState, Requirement};
use core_api::routes::core_access;
use core_audit::log::{new_log, sync_file};
use core_audit::model::GENESIS_HASH;
use fixture::{fixture, fixture_with, keep, Fixture, PASSWORD, READER};
use http::{audit_lines, body_json, call, client, login_body, login_token, request, send, send_from, BODY_READ_LIMIT, HANG_GUARD};
use limits::with_limits;
use serde_json::json;
use std::fs::File;
use std::sync::mpsc::channel;
use std::sync::Arc;
use types::{TestError, TestResult};


const ROUTE: &str = "/health/audit";


const SOUND: &[u8] = br#"{"status":"ok"}"#;


const BROKEN: &[u8] = br#"{"status":"audit"}"#;


const FRESH_SOURCE: u8 = 9;


const SEVERAL: usize = 5;


fn failing_audit(state: ApiState) -> Result<ApiState, TestError> {
    Ok(ApiState {
        audit: new_log(File::open("/dev/null")?, GENESIS_HASH, sync_file),
        ..state
    })
}


async fn answer(fx: &Fixture, method: &str, path: &str) -> Result<(StatusCode, Vec<u8>), TestError> {
    let response = call(&fx.router, method, path, None).await?;
    let status = response.status();
    Ok((status, to_bytes(response.into_body(), BODY_READ_LIMIT).await?.to_vec()))
}


#[tokio::test]
async fn a_failed_append_makes_the_audit_health_503_and_leaves_health_alone() -> TestResult {
    let fx = fixture_with(failing_audit)?;
    assert_eq!(answer(&fx, "GET", ROUTE).await?, (StatusCode::OK, SOUND.to_vec()));
    let change = send(&fx.router, request("POST", "/auth/login", None, login_body(READER, PASSWORD))?).await?;
    assert_eq!(change.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(answer(&fx, "GET", ROUTE).await?, (StatusCode::SERVICE_UNAVAILABLE, BROKEN.to_vec()));
    assert_eq!(answer(&fx, "HEAD", ROUTE).await?, (StatusCode::SERVICE_UNAVAILABLE, Vec::new()));
    assert_eq!(answer(&fx, "GET", "/health").await?, (StatusCode::OK, SOUND.to_vec()));
    Ok(())
}


#[tokio::test]
async fn the_audit_health_answers_while_both_limiters_refuse_the_address() -> TestResult {
    let fx = fixture_with(|state| {
        state.anonymous_limit.store(Some(Arc::new(1)));
        Ok(with_limits(state, |limits| limits.max_sources = 1))
    })?;
    call(&fx.router, "GET", "/openapi.json", None).await?;
    let fresh = client(FRESH_SOURCE);
    let refused = send_from(&fx.router, fresh, request("GET", "/openapi.json", None, Body::empty())?).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    for _ in 0..SEVERAL {
        let health = send_from(&fx.router, fresh, request("GET", ROUTE, None, Body::empty())?).await?;
        assert_eq!(health.status(), StatusCode::OK);
    }
    Ok(())
}


#[tokio::test]
async fn the_audit_health_writes_no_record_and_only_its_exact_path_answers() -> TestResult {
    let fx = fixture_with(keep)?;
    assert!(fx.dir.path().exists());
    assert_eq!(answer(&fx, "GET", ROUTE).await?.0, StatusCode::OK);
    assert_eq!(answer(&fx, "HEAD", ROUTE).await?, (StatusCode::OK, Vec::new()));
    for method in ["POST", "PUT", "DELETE"] {
        assert_eq!(answer(&fx, method, ROUTE).await?.0, StatusCode::METHOD_NOT_ALLOWED);
    }
    assert!(audit_lines(&fx)?.is_empty());
    for path in ["/health/audit/x", "/health/audit/", "/health/other", "/health/"] {
        assert_eq!(answer(&fx, "GET", path).await?.0, StatusCode::UNAUTHORIZED, "{path}");
    }
    Ok(())
}


#[test]
fn the_audit_health_answers_while_every_lock_it_could_wait_on_is_held() -> TestResult {
    let fx = fixture()?;
    let state = fx.state.clone();
    let ((held, is_held), (release, released), (answered, answers)) = (channel(), channel::<()>(), channel());
    let holder = std::thread::spawn(move || {
        let _locks = (
            state.audit.pending.lock(),
            state.audit.state.lock(),
            state.auth.lock(),
            state.limiter.lock(),
        );
        held.send(()).is_ok() && released.recv_timeout(HANG_GUARD).is_ok()
    });
    is_held.recv_timeout(HANG_GUARD)?;
    let router = fx.router.clone();
    std::thread::spawn(move || {
        let status = tokio::runtime::Runtime::new()
            .map_err(TestError::from)
            .and_then(|runtime| runtime.block_on(call(&router, "GET", ROUTE, None)))
            .map(|response| response.status())
            .map_err(|error| error.to_string());
        answered.send(status).is_ok()
    });
    let status = answers.recv_timeout(HANG_GUARD);
    release.send(())?;
    assert!(holder.join().map_err(|_| "holder thread")?);
    assert_eq!(status??, StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn the_audit_health_is_a_public_route_and_its_document_does_not_promise_a_writable_log() -> TestResult {
    assert!(matches!(
        core_access().get("GET /health/audit").map(|rule| (&rule.requirement, rule.sensitive)),
        Some((Requirement::Public, false))
    ));
    let fx = fixture()?;
    let token = login_token(&fx.router).await?;
    let document = body_json(call(&fx.router, "GET", "/openapi.json", Some(&token)).await?).await?;
    let described = |code: &str| {
        document
            .pointer(&format!("/paths/~1health~1audit/get/responses/{code}/description"))
            .cloned()
    };
    assert_eq!(described("200"), Some(json!("No write has failed since the audit log was opened")));
    assert_eq!(described("503"), Some(json!("A write of the audit log failed: every change is refused")));
    Ok(())
}
