use super::{
    assert_untouched, bad_authorizations, counted_body, finish, fixture_with, open_and_wait, pool_free, probe, send_ingest, slots_held, start, text,
    token_alpha, token_beta, Probe, BODY_LIMIT_BYTES, CHUNKS, CHUNK_BYTES, PROTOBUF, ROUTE_INGEST, ROUTE_MAIL, SENDER_ALPHA, SENDER_BETA, SMALL_POOL,
};
use crate::fixture::Fixture;
use crate::http::{audit_lines, guarded, login_body};
use crate::logging::capture_dispatch;
use crate::types::{TestError, TestResult};
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use core_api::middleware::detaches;
use core_api::model::{ApiState, Requirement, Rule};
use core_api::state::{detached_pool, replace_mail_senders, MAX_TRACE_DECODES_PER_SENDER};
use core_api::types::AccessTable;
use std::collections::BTreeSet;
use std::convert::Infallible;
use std::fs::{self, File};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use tempfile::tempdir;
use tokio_stream::StreamExt;
use tracing_subscriber::fmt::writer::BoxMakeWriter;


const RFC822: &str = "message/rfc822";


const MAIL_CEILING: usize = 4096;


const PROTOBUF_CEILING: usize = 8192;


const ROUTES_PUSHED: usize = 3;


const MARKER: &str = "mail-body-marker-7f3a91c2";


fn mail_access() -> AccessTable {
    [
        (
            format!("POST {ROUTE_MAIL}"),
            Rule {
                requirement: Requirement::MailSender(MAIL_CEILING),
                sensitive: false,
            },
        ),
        (
            format!("POST {ROUTE_INGEST}"),
            Rule {
                requirement: Requirement::Sender(PROTOBUF_CEILING),
                sensitive: false,
            },
        ),
    ]
    .into_iter()
    .collect()
}


fn mail_key() -> String {
    format!("POST {ROUTE_MAIL}")
}


fn names(admitted: &[&str]) -> BTreeSet<String> {
    admitted.iter().map(|name| (*name).to_owned()).collect()
}


fn mail_fixture(probe: &Probe) -> Result<Fixture, TestError> {
    mail_fixture_for(probe, &[SENDER_ALPHA, SENDER_BETA], |state| state)
}


fn mail_fixture_for(probe: &Probe, admitted: &[&str], adjust: impl FnOnce(ApiState) -> ApiState) -> Result<Fixture, TestError> {
    let fx = fixture_with(probe, mail_access(), adjust)?;
    replace_mail_senders(&fx.state, &mail_key(), names(admitted));
    Ok(fx)
}


fn mail_request(token: Option<&str>, body: Body) -> Result<Request<Body>, TestError> {
    let mut builder = Request::builder().method("POST").uri(ROUTE_MAIL).header("content-type", RFC822);
    if let Some(value) = token {
        builder = builder.header("authorization", format!("Bearer {value}"));
    }
    Ok(builder.body(body)?)
}


#[tokio::test]
async fn a_mail_route_serves_a_valid_token_with_the_message_type() -> TestResult {
    let probe = probe();
    let fx = mail_fixture(&probe)?;
    probe.gate.add_permits(1);
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let response = fx_send(&fx, mail_request(Some(&token_alpha()), counted_body(&reads))?).await?;
    assert_eq!(response.status(), StatusCode::OK);
    let tenant = fx.state.identity.load().tenant.clone();
    assert_eq!(text(response).await?, format!("{SENDER_ALPHA}:{tenant}:{}", CHUNKS * CHUNK_BYTES));
    pool_free(&fx).await?;
    assert_eq!(slots_held(&fx), 0);
    Ok(())
}


async fn fx_send(fx: &Fixture, request: Request<Body>) -> Result<axum::http::Response<Body>, TestError> {
    send_ingest(fx, 1, request).await
}


#[tokio::test]
async fn a_mail_route_refuses_every_other_media_type_before_the_body() -> TestResult {
    let variants: Vec<Vec<(&str, &str)>> = vec![
        vec![("content-type", PROTOBUF)],
        vec![],
        vec![("content-type", RFC822), ("content-type", RFC822)],
        vec![("content-type", "message/rfc822; charset=utf-8")],
        vec![("content-type", RFC822), ("content-encoding", "gzip")],
        vec![
            ("content-type", RFC822),
            ("content-encoding", "identity"),
            ("content-encoding", "identity"),
        ],
    ];
    for headers in variants {
        let probe = probe();
        let fx = mail_fixture(&probe)?;
        let mut builder = Request::builder()
            .method("POST")
            .uri(ROUTE_MAIL)
            .header("authorization", format!("Bearer {}", token_alpha()));
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let response = fx_send(&fx, builder.body(counted_body(&probe.reads))?).await?;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_untouched(&fx, &probe);
    }
    Ok(())
}


#[tokio::test]
async fn a_mail_route_accepts_the_identity_encoding() -> TestResult {
    let probe = probe();
    let fx = mail_fixture(&probe)?;
    probe.gate.add_permits(1);
    let request = Request::builder()
        .method("POST")
        .uri(ROUTE_MAIL)
        .header("authorization", format!("Bearer {}", token_alpha()))
        .header("content-type", RFC822)
        .header("content-encoding", "identity")
        .body(Body::empty())?;
    assert_eq!(fx_send(&fx, request).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn a_mail_route_refuses_a_bad_token_before_any_body_byte_or_slot() -> TestResult {
    for headers in bad_authorizations() {
        let probe = probe();
        let fx = mail_fixture(&probe)?;
        let mut builder = Request::builder().method("POST").uri(ROUTE_MAIL).header("content-type", RFC822);
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        let response = fx_send(&fx, builder.body(counted_body(&probe.reads))?).await?;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_untouched(&fx, &probe);
    }
    Ok(())
}


#[tokio::test]
async fn a_protobuf_route_refuses_the_message_type() -> TestResult {
    let probe = probe();
    let fx = mail_fixture(&probe)?;
    let request = Request::builder()
        .method("POST")
        .uri(ROUTE_INGEST)
        .header("authorization", format!("Bearer {}", token_alpha()))
        .header("content-type", RFC822)
        .body(counted_body(&probe.reads))?;
    assert_eq!(fx_send(&fx, request).await?.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_untouched(&fx, &probe);
    Ok(())
}


#[tokio::test]
async fn the_mail_ceiling_is_exact_and_other_routes_keep_theirs() -> TestResult {
    let probe = probe();
    let fx = mail_fixture(&probe)?;
    probe.gate.add_permits(1);
    let exact = fx_send(&fx, mail_request(Some(&token_alpha()), Body::from(vec![u8::MIN; MAIL_CEILING]))?).await?;
    assert_eq!(exact.status(), StatusCode::OK);
    let over = fx_send(&fx, mail_request(Some(&token_alpha()), Body::from(vec![u8::MIN; MAIL_CEILING + 1]))?).await?;
    assert_eq!(over.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(text(over).await?.contains("\"payload_too_large\""));
    assert_eq!(probe.handled.load(Ordering::SeqCst), 1);
    let padding = "x".repeat(BODY_LIMIT_BYTES);
    let login = Request::builder()
        .method("POST")
        .uri("/auth/login")
        .header("content-type", "application/json")
        .body(login_body("reader", &padding))?;
    assert_eq!(fx_send(&fx, login).await?.status(), StatusCode::PAYLOAD_TOO_LARGE);
    pool_free(&fx).await?;
    assert_eq!(slots_held(&fx), 0);
    Ok(())
}


#[tokio::test]
async fn a_streamed_mail_body_over_the_ceiling_is_413() -> TestResult {
    let probe = probe();
    let fx = mail_fixture(&probe)?;
    let chunks = MAIL_CEILING / CHUNK_BYTES + 1;
    let body = Body::from_stream(tokio_stream::iter(0..chunks).map(|_| Ok::<Bytes, Infallible>(Bytes::from(vec![u8::MIN; CHUNK_BYTES]))));
    assert_eq!(
        fx_send(&fx, mail_request(Some(&token_alpha()), body)?).await?.status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(probe.handled.load(Ordering::SeqCst), 0);
    pool_free(&fx).await?;
    assert_eq!(slots_held(&fx), 0);
    Ok(())
}


#[tokio::test]
async fn a_mail_request_holds_a_slot_and_a_permit_until_released() -> TestResult {
    let probe = probe();
    let fx = mail_fixture(&probe)?;
    let mut running = Vec::new();
    for _ in 0..MAX_TRACE_DECODES_PER_SENDER {
        running.push(start(&fx, 1, mail_request(Some(&token_alpha()), Body::empty())?));
    }
    guarded(probe.started.acquire_many(u32::try_from(MAX_TRACE_DECODES_PER_SENDER)?))
        .await??
        .forget();
    assert_eq!(slots_held(&fx), MAX_TRACE_DECODES_PER_SENDER);
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let refused = fx_send(&fx, mail_request(Some(&token_alpha()), counted_body(&reads))?).await?;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    let other_kind = Request::builder()
        .method("POST")
        .uri(ROUTE_INGEST)
        .header("authorization", format!("Bearer {}", token_alpha()))
        .header("content-type", PROTOBUF)
        .body(Body::empty())?;
    assert_eq!(fx_send(&fx, other_kind).await?.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(slots_held(&fx), MAX_TRACE_DECODES_PER_SENDER);
    assert!(fx.state.sender_pool.permits.available_permits() < usize::from(core_api::state::MAX_TRACE_DECODES));
    running.push(start(&fx, 1, mail_request(Some(&token_beta()), Body::empty())?));
    guarded(probe.started.acquire_many(1)).await??.forget();
    open_and_wait(&probe, &fx, running).await?;
    assert_eq!(slots_held(&fx), 0);
    probe.gate.add_permits(1);
    let served = finish(start(&fx, 1, mail_request(Some(&token_alpha()), Body::empty())?)).await?;
    assert_eq!(served.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn refusals_audit_the_actor_and_the_body_marker_reaches_neither_log_nor_audit() -> TestResult {
    let log_dir = tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = capture_dispatch(BoxMakeWriter::new(Mutex::new(File::create(&log_path)?)));
    let probe = probe();
    let fx = mail_fixture_for(&probe, &[SENDER_ALPHA], |state| ApiState { dispatch, ..state })?;
    let body = || Body::from(format!("Subject: {MARKER}\r\n\r\n{MARKER}"));
    let unknown = "9".repeat(super::TOKEN_LENGTH);
    assert_eq!(
        fx_send(&fx, mail_request(Some(&unknown), body())?).await?.status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong_type = Request::builder()
        .method("POST")
        .uri(ROUTE_MAIL)
        .header("authorization", format!("Bearer {}", token_alpha()))
        .header("content-type", PROTOBUF)
        .body(body())?;
    assert_eq!(fx_send(&fx, wrong_type).await?.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    probe.gate.add_permits(1);
    assert_eq!(fx_send(&fx, mail_request(Some(&token_alpha()), body())?).await?.status(), StatusCode::OK);
    let actors: Vec<String> = audit_lines(&fx)?
        .iter()
        .filter_map(|line| line.get("actor_id").and_then(serde_json::Value::as_str).map(str::to_owned))
        .collect();
    assert_eq!(
        actors,
        vec!["anonymous".to_owned(), format!("sender:{SENDER_ALPHA}"), format!("sender:{SENDER_ALPHA}")]
    );
    let (audit, log) = (fs::read_to_string(&fx.config.audit_log)?, fs::read_to_string(&log_path)?);
    assert!(!audit.contains(MARKER));
    assert!(!log.contains(MARKER));
    Ok(())
}


#[test]
fn a_mail_route_is_never_detached() -> TestResult {
    let rule = Rule {
        requirement: Requirement::MailSender(MAIL_CEILING),
        sensitive: false,
    };
    assert!(!detaches(Some(&rule)));
    Ok(())
}


#[tokio::test]
async fn a_sender_off_the_allowlist_is_403_before_any_body_byte_slot_or_handler() -> TestResult {
    let probe = probe();
    let fx = mail_fixture_for(&probe, &[SENDER_ALPHA], |state| state)?;
    let response = fx_send(&fx, mail_request(Some(&token_beta()), counted_body(&probe.reads))?).await?;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let body = text(response).await?;
    assert!(body.contains("sender_not_allowed"));
    assert!(!body.contains(SENDER_BETA));
    assert_untouched(&fx, &probe);
    assert_eq!(fx.state.sender_refused.load(Ordering::SeqCst), 1);
    let actors: Vec<String> = audit_lines(&fx)?
        .iter()
        .filter_map(|line| line.get("actor_id").and_then(serde_json::Value::as_str).map(str::to_owned))
        .collect();
    assert_eq!(actors, vec![format!("sender:{SENDER_BETA}")]);
    Ok(())
}


#[tokio::test]
async fn a_mail_route_with_no_pushed_set_or_an_empty_one_refuses_everyone() -> TestResult {
    let probe = probe();
    let fx = fixture_with(&probe, mail_access(), |state| state)?;
    let absent = fx_send(&fx, mail_request(Some(&token_alpha()), counted_body(&probe.reads))?).await?;
    assert_eq!(absent.status(), StatusCode::FORBIDDEN);
    replace_mail_senders(&fx.state, &mail_key(), names(&[]));
    let empty = fx_send(&fx, mail_request(Some(&token_alpha()), counted_body(&probe.reads))?).await?;
    assert_eq!(empty.status(), StatusCode::FORBIDDEN);
    replace_mail_senders(&fx.state, "POST /elsewhere", names(&[SENDER_ALPHA]));
    let other_route = fx_send(&fx, mail_request(Some(&token_alpha()), counted_body(&probe.reads))?).await?;
    assert_eq!(other_route.status(), StatusCode::FORBIDDEN);
    assert_untouched(&fx, &probe);
    Ok(())
}


#[tokio::test]
async fn a_full_global_pool_still_answers_403_to_a_sender_off_the_allowlist() -> TestResult {
    let probe = probe();
    let fx = mail_fixture_for(&probe, &[SENDER_ALPHA], |mut state| {
        state.sender_pool = detached_pool(SMALL_POOL);
        state
    })?;
    let mut running = Vec::new();
    for _ in 0..SMALL_POOL {
        running.push(start(&fx, 1, mail_request(Some(&token_alpha()), Body::empty())?));
    }
    guarded(probe.started.acquire_many(u32::from(SMALL_POOL))).await??.forget();
    assert_eq!(fx.state.sender_pool.permits.available_permits(), 0);
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let refused = fx_send(&fx, mail_request(Some(&token_beta()), counted_body(&reads))?).await?;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let busy = fx_send(&fx, mail_request(Some(&token_alpha()), counted_body(&reads))?).await?;
    assert_eq!(busy.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    open_and_wait(&probe, &fx, running).await?;
    Ok(())
}


#[tokio::test]
async fn a_request_in_flight_keeps_its_snapshot_of_the_allowlist_and_the_next_one_sees_the_new_one() -> TestResult {
    let probe = probe();
    let fx = mail_fixture_for(&probe, &[SENDER_ALPHA], |state| state)?;
    let held = start(&fx, 1, mail_request(Some(&token_alpha()), Body::empty())?);
    guarded(probe.started.acquire_many(1)).await??.forget();
    replace_mail_senders(&fx.state, &mail_key(), names(&[SENDER_BETA]));
    let next = fx_send(&fx, mail_request(Some(&token_alpha()), counted_body(&probe.reads))?).await?;
    assert_eq!(next.status(), StatusCode::FORBIDDEN);
    assert_eq!(probe.reads.load(Ordering::SeqCst), 0);
    probe.gate.add_permits(1);
    assert_eq!(finish(held).await?.status(), StatusCode::OK);
    pool_free(&fx).await?;
    Ok(())
}


#[tokio::test]
async fn the_allowlist_is_checked_only_on_mail_routes() -> TestResult {
    let probe = probe();
    let fx = mail_fixture_for(&probe, &[SENDER_BETA], |state| state)?;
    probe.gate.add_permits(1);
    let request = Request::builder()
        .method("POST")
        .uri(ROUTE_INGEST)
        .header("authorization", format!("Bearer {}", token_alpha()))
        .header("content-type", PROTOBUF)
        .body(Body::empty())?;
    assert_eq!(fx_send(&fx, request).await?.status(), StatusCode::OK);
    Ok(())
}


#[tokio::test]
async fn pushing_one_route_keeps_the_names_of_the_others() -> TestResult {
    let probe = probe();
    let fx = mail_fixture(&probe)?;
    replace_mail_senders(&fx.state, "POST /other", names(&[SENDER_BETA]));
    replace_mail_senders(&fx.state, "POST /third", names(&[SENDER_ALPHA]));
    let table = fx.state.mail_senders.load();
    assert_eq!(
        table.get(&mail_key()).map(|found| found.as_ref().clone()),
        Some(names(&[SENDER_ALPHA, SENDER_BETA]))
    );
    assert_eq!(table.get("POST /other").map(|found| found.as_ref().clone()), Some(names(&[SENDER_BETA])));
    assert_eq!(table.get("POST /third").map(|found| found.as_ref().clone()), Some(names(&[SENDER_ALPHA])));
    replace_mail_senders(&fx.state, "POST /other", names(&[]));
    assert_eq!(fx.state.mail_senders.load().get("POST /other").map(|found| found.len()), Some(0));
    assert_eq!(fx.state.mail_senders.load().len(), ROUTES_PUSHED);
    Ok(())
}
