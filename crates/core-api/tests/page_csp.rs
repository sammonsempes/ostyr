#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/limits.rs"]
mod limits;
#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use axum::body::{Body, Bytes};
use axum::extract::ConnectInfo;
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY_REPORT_ONLY};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use axum::response::Response as AxumResponse;
use axum::routing::{get, MethodRouter};
use axum::Router;
use core_api::middleware::{decorate, page_policy_kept, PAGE_CSP, REPORTING_HEADERS, SECURITY_HEADERS};
use core_api::model::{ApiState, Requirement, Rule};
use core_api::routes::{build_router, BODY_LIMIT_BYTES};
use core_api::types::{AccessTable, SharedState};
use fixture::{fixture, fixture_with, Fixture};
use limits::with_limits;
use logging::capture_dispatch;
use std::fs;
use std::io::Error;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Duration;
use tempfile::tempdir;
use tokio_stream::wrappers::ReceiverStream;
use tower::ServiceExt;
use tracing_subscriber::fmt::writer::BoxMakeWriter;
use types::{TestError, TestResult};


const CLIENT: ([u8; 4], u16) = ([127, 0, 0, 2], 40_000);


const DEFAULT_CSP: &str = "default-src 'none'; frame-ancestors 'none'";


const FORMER_CSP: &str = "content-security-policy";


const REPORT_ONLY: &str = "content-security-policy-report-only";


const WEAK_VALUE: &str = "default-src *";


const SHORT_BODY_TIMEOUT: Duration = Duration::from_millis(50);


const REFUSED_CALLS: u64 = 3;


const REFUSED_REPLIES: u64 = 2;


const LOGGED_COUNTS: [u64; 2] = [1, 2];


fn csp(value: &str) -> (&'static str, String) {
    (FORMER_CSP, value.to_owned())
}


fn cases() -> Vec<(&'static str, Vec<(&'static str, String)>)> {
    vec![
        ("/page/ok", vec![csp(PAGE_CSP)]),
        ("/page/star", vec![csp(WEAK_VALUE)]),
        ("/page/inline", vec![csp("default-src 'self' 'unsafe-inline'")]),
        ("/page/trailing", vec![csp(&format!("{PAGE_CSP} "))]),
        ("/page/upper", vec![csp(&PAGE_CSP.to_ascii_uppercase())]),
        ("/page/prefix", vec![csp(&format!("{PAGE_CSP}; script-src *"))]),
        ("/page/twice", vec![csp(PAGE_CSP), csp(PAGE_CSP)]),
        ("/page/first", vec![csp(PAGE_CSP), csp(WEAK_VALUE)]),
        ("/page/last", vec![csp(WEAK_VALUE), csp(PAGE_CSP)]),
        ("/page/none", vec![]),
        ("/page/reportonly", vec![(REPORT_ONLY, PAGE_CSP.to_owned())]),
        (
            "/page/reporting",
            vec![
                csp(PAGE_CSP),
                (REPORT_ONLY, PAGE_CSP.to_owned()),
                ("report-to", "x".to_owned()),
                ("reporting-endpoints", "x".to_owned()),
            ],
        ),
        (
            "/page/others",
            vec![
                csp(PAGE_CSP),
                ("strict-transport-security", "max-age=1".to_owned()),
                ("x-content-type-options", "sniff".to_owned()),
                ("x-frame-options", "ALLOWALL".to_owned()),
                ("cache-control", "public".to_owned()),
                ("referrer-policy", "unsafe-url".to_owned()),
            ],
        ),
    ]
}


fn page(headers: &[(&'static str, String)]) -> Result<MethodRouter<SharedState>, TestError> {
    let built = headers
        .iter()
        .map(|(name, value)| Ok((HeaderName::from_static(name), HeaderValue::from_str(value)?)))
        .collect::<Result<Vec<_>, TestError>>()?;
    let handler = move || {
        let held = built.clone();
        async move {
            let mut reply = AxumResponse::new(Body::empty());
            held.into_iter().for_each(|(name, value)| {
                reply.headers_mut().append(name, value);
            });
            reply
        }
    };
    Ok(get(handler.clone()).post(handler))
}


fn page_access() -> AccessTable {
    cases()
        .iter()
        .map(|(path, _)| {
            (
                format!("GET {path}"),
                Rule {
                    requirement: Requirement::Public,
                    sensitive: false,
                },
            )
        })
        .chain([(
            "POST /page/ok".to_owned(),
            Rule {
                requirement: Requirement::Session,
                sensitive: false,
            },
        )])
        .collect()
}


fn page_fixture(adjust: impl FnOnce(ApiState) -> ApiState) -> Result<Fixture, TestError> {
    let fx = fixture_with(|state| {
        Ok(adjust(ApiState {
            access: page_access(),
            ..state
        }))
    })?;
    let extra = cases().iter().try_fold(Router::new(), |router, (path, headers)| {
        Ok::<_, TestError>(router.route(path, page(headers)?))
    })?;
    let router = build_router(fx.state.clone(), extra);
    Ok(Fixture { router, ..fx })
}


fn request(method: &str, path: &str, body: Body) -> Result<Request<Body>, TestError> {
    Ok(Request::builder().method(method).uri(path).body(body)?)
}


async fn send(router: &Router, mut built: Request<Body>) -> Result<Response<Body>, TestError> {
    built.extensions_mut().insert(ConnectInfo(SocketAddr::from(CLIENT)));
    Ok(router.clone().oneshot(built).await?)
}


async fn get_page(fx: &Fixture, path: &str) -> Result<Response<Body>, TestError> {
    send(&fx.router, request("GET", path, Body::empty())?).await
}


fn csp_values(response: &Response<Body>) -> Result<Vec<String>, TestError> {
    response
        .headers()
        .get_all(CONTENT_SECURITY_POLICY)
        .iter()
        .map(|value| Ok(value.to_str()?.to_owned()))
        .collect()
}


fn assert_default(response: &Response<Body>) -> TestResult {
    assert_eq!(csp_values(response)?, vec![DEFAULT_CSP.to_owned()]);
    assert!(!response.headers().contains_key(CONTENT_SECURITY_POLICY_REPORT_ONLY));
    Ok(())
}


fn assert_forced_others(response: &Response<Body>) {
    SECURITY_HEADERS
        .iter()
        .filter(|(name, _)| name != CONTENT_SECURITY_POLICY)
        .for_each(|(name, value)| assert_eq!(response.headers().get_all(name).iter().collect::<Vec<_>>(), vec![value], "{name}"));
}


#[tokio::test]
async fn page_csp_alone_is_kept() -> TestResult {
    let fx = page_fixture(|state| state)?;
    let response = get_page(&fx, "/page/ok").await?;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(csp_values(&response)?, vec![PAGE_CSP.to_owned()]);
    assert_forced_others(&response);
    assert_eq!(fx.state.refused_page_policy.load(Ordering::Relaxed), 0);
    Ok(())
}


#[tokio::test]
async fn every_other_handler_policy_gives_the_default() -> TestResult {
    let fx = page_fixture(|state| state)?;
    for path in [
        "/page/star",
        "/page/inline",
        "/page/trailing",
        "/page/upper",
        "/page/prefix",
        "/page/none",
        "/page/reportonly",
    ] {
        let response = get_page(&fx, path).await?;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_default(&response)?;
        assert_forced_others(&response);
    }
    Ok(())
}


#[tokio::test]
async fn a_second_policy_after_page_csp_gives_the_default() -> TestResult {
    let fx = page_fixture(|state| state)?;
    assert_default(&get_page(&fx, "/page/first").await?)?;
    assert_default(&get_page(&fx, "/page/last").await?)?;
    Ok(())
}


#[tokio::test]
async fn page_csp_sent_twice_gives_the_default() -> TestResult {
    let fx = page_fixture(|state| state)?;
    assert_default(&get_page(&fx, "/page/twice").await?)?;
    Ok(())
}


#[tokio::test]
async fn reporting_headers_are_absent_and_page_csp_kept() -> TestResult {
    let fx = page_fixture(|state| state)?;
    let response = get_page(&fx, "/page/reporting").await?;
    assert_eq!(csp_values(&response)?, vec![PAGE_CSP.to_owned()]);
    REPORTING_HEADERS
        .iter()
        .for_each(|name| assert!(!response.headers().contains_key(name), "{name}"));
    Ok(())
}


#[tokio::test]
async fn every_other_forced_header_overrides_the_handler() -> TestResult {
    let fx = page_fixture(|state| state)?;
    let response = get_page(&fx, "/page/others").await?;
    assert_eq!(csp_values(&response)?, vec![PAGE_CSP.to_owned()]);
    assert_forced_others(&response);
    Ok(())
}


#[tokio::test]
async fn a_413_on_the_page_route_carries_the_default() -> TestResult {
    let fx = page_fixture(|state| state)?;
    let response = send(&fx.router, request("GET", "/page/ok", Body::from(vec![0u8; BODY_LIMIT_BYTES + 1]))?).await?;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_default(&response)?;
    Ok(())
}


#[tokio::test]
async fn a_408_on_the_page_route_carries_the_default() -> TestResult {
    let fx = page_fixture(|state| with_limits(state, |limits| limits.body_read_timeout = SHORT_BODY_TIMEOUT))?;
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, Error>>(1);
    let response = send(&fx.router, request("GET", "/page/ok", Body::from_stream(ReceiverStream::new(receiver)))?).await?;
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    assert_default(&response)?;
    drop(sender);
    Ok(())
}


#[tokio::test]
async fn a_429_on_the_page_route_carries_the_default() -> TestResult {
    let fx = page_fixture(|state| with_limits(state, |limits| limits.rate_max_requests = 1))?;
    let first = get_page(&fx, "/page/ok").await?;
    assert_eq!(csp_values(&first)?, vec![PAGE_CSP.to_owned()]);
    let second = get_page(&fx, "/page/ok").await?;
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_default(&second)?;
    Ok(())
}


#[tokio::test]
async fn a_401_on_the_page_route_carries_the_default() -> TestResult {
    let fx = page_fixture(|state| state)?;
    let response = send(&fx.router, request("POST", "/page/ok", Body::empty())?).await?;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_default(&response)?;
    Ok(())
}


#[tokio::test]
async fn refused_policies_are_counted_not_kept_ones() -> TestResult {
    let fx = page_fixture(|state| state)?;
    get_page(&fx, "/page/star").await?;
    get_page(&fx, "/page/ok").await?;
    get_page(&fx, "/page/none").await?;
    get_page(&fx, "/page/twice").await?;
    assert_eq!(fx.state.refused_page_policy.load(Ordering::Relaxed), REFUSED_REPLIES);
    Ok(())
}


#[tokio::test]
async fn refusals_are_logged_at_powers_of_two_without_header_bytes() -> TestResult {
    let log_dir = tempdir()?;
    let log_path = log_dir.path().join("platform.log");
    let dispatch = capture_dispatch(BoxMakeWriter::new(Mutex::new(fs::File::create(&log_path)?)));
    let fx = page_fixture(|state| ApiState { dispatch, ..state })?;
    for _ in 0..REFUSED_CALLS {
        get_page(&fx, "/page/star").await?;
    }
    assert_eq!(fx.state.refused_page_policy.load(Ordering::Relaxed), REFUSED_CALLS);
    let text = fs::read_to_string(&log_path)?;
    let warned = text
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()?
        .iter()
        .filter(|record| record.to_string().contains("content security policy refused"))
        .map(|record| {
            record
                .pointer("/count")
                .or(record.pointer("/fields/count"))
                .and_then(serde_json::Value::as_u64)
        })
        .collect::<Vec<_>>();
    assert_eq!(warned, LOGGED_COUNTS.map(Some), "{text}");
    assert!(!text.contains(WEAK_VALUE), "{text}");
    Ok(())
}


#[test]
fn decorate_reports_a_refusal_and_page_policy_kept_reads_the_whole_header() -> TestResult {
    let mut kept = HeaderMap::new();
    kept.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(PAGE_CSP));
    assert!(page_policy_kept(&kept));
    assert!(!decorate(&mut kept, "id"));
    let mut weak = HeaderMap::new();
    weak.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(WEAK_VALUE));
    assert!(!page_policy_kept(&weak));
    assert!(decorate(&mut weak, "id"));
    assert!(!decorate(&mut HeaderMap::new(), "id"));
    Ok(())
}


#[tokio::test]
async fn health_on_the_plain_fixture_carries_the_default() -> TestResult {
    let fx = fixture()?;
    assert!(fx.dir.path().exists() && fx.config.audit_log.parent().is_some());
    let response = send(&fx.router, request("GET", "/health", Body::empty())?).await?;
    assert_default(&response)?;
    assert_eq!(fx.state.refused_page_policy.load(Ordering::Relaxed), 0);
    Ok(())
}
