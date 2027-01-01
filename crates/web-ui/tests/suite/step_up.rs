use crate::harness::menu;
use crate::logging;
use crate::types::{TestError, TestResult};
use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use core_auth::random::os_random;
use maud::Markup;
use secrecy::SecretString;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use tower::ServiceExt;
use web_ui::client::build_client;
use web_ui::error::{ApiFailure, TlsClass};
use web_ui::model::{ApiSection, Language, WebLimits, WebState};
use web_ui::pages::{step_up_page, STEP_UP_SCRIPT};
use web_ui::passkey::{ASSERTION_BODY_MAX, MAX_TIMEOUT_MILLIS};
use web_ui::routes::{api_refusal, build_router, CSP, LOGIN_CSP_PATHS};
use web_ui::server::new_state;
use web_ui::session::{create_session, find_session};
use web_ui::step_up::{step_up_status, StepUpSummary, API_UNAVAILABLE, DEPLOYMENT_KIND, STEP_UP_KINDS};


pub const ID: &str = "0123456789abcdef0123456789abcdef";


const OTHER_ID: &str = "fedcba9876543210fedcba9876543210";


/// `ID` with another last character.
const NEAR_ID: &str = "0123456789abcdef0123456789abcdee";


pub const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


const CHALLENGE: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";


pub const TOKEN: &str = "tok-step-up-alice";


pub const MARKER: &str = "SECRET-MARKER-51c7";


const REFUSED: &str = "{\"error\":\"refused\"}";


const ASSERTION: &str = "{ \"type\" : \"public-key\",  \"id\":\"abc\", \"response\": {\"signature\":\"zz\" , \"authenticatorData\":\"yy\"} }";


const LOGIN_TOKEN: &str = "login-page-token";


const PLACEHOLDER_CSRF: &str = "CSRF-PLACEHOLDER";


const BODY_LIMIT: usize = 4_194_304;


const API_TIMEOUT: u64 = 5;


const SHORT_API_TIMEOUT: u64 = 1;


const CONNECTIONS: usize = 4;


const CLIENT_PORT: u16 = 40_000;


const CLIENT: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);


const FORWARDED_CLIENT: &str = "for=192.0.2.7";


const SESSION_SECONDS: u64 = 100;


const BODY_MAX: usize = 16_384;


const REPLY_MAX: usize = 4_096;


const ROWS_MAX: usize = 1_056;


const VALUE_MAX: usize = 256;


const DEVICES: usize = 1_024;


const HANG_GUARD: Duration = Duration::from_secs(120);


const LIMITS: WebLimits = WebLimits {
    session_seconds: SESSION_SECONDS,
    form_timeout: Duration::from_secs(5),
    form_bytes: 8_192,
    login_max: 50,
    login_window_seconds: 60,
    max_sources: 4,
};


#[derive(Clone)]
pub enum Answer {
    Text(StatusCode, String),
    Endless,
    Silent,
    Held(Arc<Gate>, String),
    Each(Vec<(String, Answer)>),
}


/// Says that a call came in, then holds its answer until it is released.
#[derive(Default)]
pub struct Gate {
    pub entered: Notify,
    pub release: Notify,
}


#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub method: String,
    pub path: String,
    pub authorization: Option<String>,
    pub forwarded: Option<String>,
    pub body: String,
}


pub struct Shared {
    pub calls: Mutex<Vec<Call>>,
    pub answer: Mutex<Answer>,
}


pub struct Rig {
    pub router: Router,
    pub state: Arc<WebState>,
    pub shared: Arc<Shared>,
    pub clock: Arc<AtomicU64>,
    pub task: JoinHandle<()>,
    pub session: String,
    pub csrf: String,
}


impl Drop for Rig {
    fn drop(&mut self) {
        self.task.abort();
    }
}


pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}


#[derive(Clone)]
pub struct Shot {
    pub path: String,
    pub cookies: Vec<String>,
    pub tokens: Vec<String>,
}


async fn api_handler(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, BODY_LIMIT).await.unwrap_or_else(|error| {
        tracing::error!(%error, "stand-in body unreadable");
        Bytes::new()
    });
    let header = |name: &str| parts.headers.get(name).and_then(|value| value.to_str().ok()).map(str::to_owned);
    shared.calls.lock().unwrap_or_else(PoisonError::into_inner).push(Call {
        method: parts.method.to_string(),
        path: parts.uri.to_string(),
        authorization: header("authorization"),
        forwarded: header("forwarded"),
        body: String::from_utf8_lossy(&bytes).into_owned(),
    });
    let planted = shared.answer.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let called = format!("{} {}", parts.method, parts.uri);
    let answer = match planted {
        Answer::Each(answers) => answers
            .into_iter()
            .find_map(|(call, answer)| (call == called).then_some(answer))
            .unwrap_or(Answer::Text(StatusCode::NOT_FOUND, String::new())),
        other => other,
    };
    match answer {
        Answer::Text(status, text) => (status, [("content-type", "application/json"), ("x-api", MARKER)], text).into_response(),
        Answer::Endless => Body::from_stream(tokio_stream::iter(std::iter::repeat_with(|| {
            Ok::<Bytes, Infallible>(Bytes::from_static(MARKER.as_bytes()))
        })))
        .into_response(),
        Answer::Held(gate, text) => {
            gate.entered.notify_one();
            gate.release.notified().await;
            text.into_response()
        }
        Answer::Silent | Answer::Each(_) => std::future::pending().await,
    }
}


pub async fn rig_at(base_url: String, timeout_seconds: u64, shared: Arc<Shared>, task: JoinHandle<()>) -> Result<Rig, TestError> {
    let client = build_client(&ApiSection {
        base_url,
        ca: None,
        timeout_seconds,
        max_connections: CONNECTIONS,
    })?;
    let clock = Arc::new(AtomicU64::new(0));
    let ticking = clock.clone();
    let state = Arc::new(new_state(
        client,
        LIMITS,
        Box::new(move || ticking.load(Ordering::SeqCst)),
        Box::new(|| 0),
        os_random,
    ));
    let (session, csrf) = open(&state, "alice")?;
    Ok(Rig {
        router: build_router(state.clone()),
        state,
        shared,
        clock,
        task,
        session,
        csrf,
    })
}


pub fn open(state: &WebState, user: &str) -> Result<(String, String), TestError> {
    let opened = create_session(state, user, SecretString::from(TOKEN.to_owned()))?;
    let mut headers = HeaderMap::new();
    headers.insert("cookie", format!("__Host-ostyr_session={}", opened.id).parse()?);
    let csrf = find_session(state, &headers).ok_or("no session")?.csrf;
    Ok((opened.id, csrf))
}


pub fn shared_with(answer: Answer) -> Arc<Shared> {
    Arc::new(Shared {
        calls: Mutex::new(Vec::new()),
        answer: Mutex::new(answer),
    })
}


pub async fn rig_timed(answer: Answer, timeout_seconds: u64) -> Result<Rig, TestError> {
    let shared = shared_with(answer);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let app = Router::new().fallback(api_handler).with_state(shared.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .unwrap_or_else(|error| tracing::error!(%error, "stand-in API stopped"));
    });
    rig_at(format!("http://{address}/"), timeout_seconds, shared, task).await
}


pub async fn rig(answer: Answer) -> Result<Rig, TestError> {
    rig_timed(answer, API_TIMEOUT).await
}


fn begun_with(id: &str, challenge: &str, rp_id: &str, timeout_millis: u64, verification: &str) -> String {
    format!(
        "{{\"request_id\":\"{id}\",\"options\":{{\"publicKey\":{{\"challenge\":\"{challenge}\",\"rpId\":\"{rp_id}\",\"timeout\":{timeout_millis},\
         \"userVerification\":\"{verification}\"}}}}}}"
    )
}


pub fn begun() -> String {
    begun_with(ID, CHALLENGE, "ostyr.test", MAX_TIMEOUT_MILLIS, "required")
}


pub fn completed(id: &str) -> String {
    format!("{{\"request_id\":\"{id}\",\"verified_at\":\"2026-12-23T20:26:47Z\"}}")
}


fn ok(text: String) -> Answer {
    Answer::Text(StatusCode::OK, text)
}


pub fn answer_with(rig: &Rig, answer: Answer) {
    *rig.shared.answer.lock().unwrap_or_else(PoisonError::into_inner) = answer;
}


pub fn calls(rig: &Rig) -> Vec<Call> {
    rig.shared.calls.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


fn path_of(part: &str) -> String {
    format!("/step-up/deployment/{ID}/{part}")
}


pub fn shot(rig: &Rig, path: &str) -> Shot {
    Shot {
        path: path.to_owned(),
        cookies: vec![format!("__Host-ostyr_session={}", rig.session)],
        tokens: vec![rig.csrf.clone()],
    }
}


pub async fn send(rig: &Rig, method: &str, request: &Shot, body: Body) -> Result<Reply, TestError> {
    let mut builder = Request::builder().method(method).uri(&request.path);
    if !request.cookies.is_empty() {
        builder = builder.header("cookie", request.cookies.join("; "));
    }
    for token in &request.tokens {
        builder = builder.header("x-csrf-token", token);
    }
    let mut built = builder.body(body)?;
    built
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(IpAddr::V4(CLIENT), CLIENT_PORT)));
    let response = rig.router.clone().oneshot(built).await?;
    let (parts, response_body) = response.into_parts();
    let bytes = to_bytes(response_body, BODY_LIMIT).await?;
    Ok(Reply {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    })
}


async fn post(rig: &Rig, request: &Shot, body: &str) -> Result<Reply, TestError> {
    send(rig, "POST", request, Body::from(body.to_owned())).await
}


async fn begin(rig: &Rig) -> Result<Reply, TestError> {
    post(rig, &shot(rig, &path_of("begin")), "").await
}


async fn complete(rig: &Rig, body: &str) -> Result<Reply, TestError> {
    post(rig, &shot(rig, &path_of("complete")), body).await
}


fn refused(reply: &Reply, status: StatusCode, what: &str) {
    assert_eq!(reply.status, status, "{what}");
    assert_eq!(reply.body, REFUSED, "{what}");
}


#[tokio::test]
async fn begin_posts_an_empty_body_with_the_session_token_and_hands_back_only_the_rebuilt_options() -> TestResult {
    let rig = rig(ok(begun())).await?;
    let reply = post(&rig, &shot(&rig, &path_of("begin")), "ignored by begin").await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.body,
        format!(
            "{{\"publicKey\":{{\"challenge\":\"{CHALLENGE}\",\"rpId\":\"ostyr.test\",\"timeout\":{MAX_TIMEOUT_MILLIS},\"userVerification\":\"required\"}}}}"
        )
    );
    assert_eq!(reply.headers.get("cache-control").ok_or("no cache header")?, "no-store");
    assert_eq!(
        calls(&rig),
        [Call {
            method: "POST".to_owned(),
            path: format!("/access-requests/deployment/{ID}/step-up/begin"),
            authorization: Some(format!("Bearer {TOKEN}")),
            forwarded: Some(FORWARDED_CLIENT.to_owned()),
            body: String::new(),
        }]
    );
    Ok(())
}


#[tokio::test]
async fn complete_forwards_the_assertion_byte_for_byte_and_answers_an_empty_object() -> TestResult {
    let rig = rig(ok(completed(ID))).await?;
    let reply = complete(&rig, ASSERTION).await?;
    assert_eq!((reply.status, reply.body.as_str()), (StatusCode::OK, "{}"));
    assert_eq!(
        calls(&rig),
        [Call {
            method: "POST".to_owned(),
            path: format!("/access-requests/deployment/{ID}/step-up/complete"),
            authorization: Some(format!("Bearer {TOKEN}")),
            forwarded: Some(FORWARDED_CLIENT.to_owned()),
            body: ASSERTION.to_owned(),
        }]
    );
    Ok(())
}


#[tokio::test]
async fn a_request_without_a_live_session_is_a_401_before_every_other_check() -> TestResult {
    let rig = rig(ok(begun())).await?;
    for part in ["begin", "complete"] {
        let good = shot(&rig, &path_of(part));
        let anonymous = Shot {
            cookies: Vec::new(),
            ..good.clone()
        };
        refused(&post(&rig, &anonymous, ASSERTION).await?, StatusCode::UNAUTHORIZED, part);
        let unknown = Shot {
            cookies: vec!["__Host-ostyr_session=unknown".to_owned()],
            ..good.clone()
        };
        refused(&post(&rig, &unknown, ASSERTION).await?, StatusCode::UNAUTHORIZED, part);
        for path in [
            format!("/step-up/deployment/zz/{part}"),
            format!("/step-up/terminal/{ID}/{part}"),
            format!("/step-up/deployment/%ff/{part}"),
        ] {
            let bad_target = Shot {
                path: path.clone(),
                ..anonymous.clone()
            };
            refused(&post(&rig, &bad_target, ASSERTION).await?, StatusCode::UNAUTHORIZED, &path);
        }
    }
    rig.clock.store(SESSION_SECONDS, Ordering::SeqCst);
    for part in ["begin", "complete"] {
        refused(
            &post(&rig, &shot(&rig, &path_of(part)), ASSERTION).await?,
            StatusCode::UNAUTHORIZED,
            "expired",
        );
    }
    assert_eq!(calls(&rig).len(), 0);
    Ok(())
}


#[tokio::test]
async fn a_kind_or_an_id_outside_the_grammar_is_a_404_before_the_token_check() -> TestResult {
    let rig = rig(ok(begun())).await?;
    let targets = [
        ("terminal", ID),
        ("desktop", ID),
        ("Deployment", ID),
        ("deployments", ID),
        ("deploy", ID),
        ("ment", ID),
        ("xdeployment", ID),
        ("..", ID),
        ("%2e%2e", ID),
        ("deployment%2f..", ID),
        ("%ff", ID),
        ("deployment", "0123456789abcdef0123456789abcde"),
        ("deployment", "0123456789abcdef0123456789abcdef0"),
        ("deployment", "0123456789ABCDEF0123456789abcdef"),
        ("deployment", "0123456789abcdef0123456789abcdeg"),
        ("deployment", "%2e%2e"),
        ("deployment", ".."),
        ("deployment", "0123456789abcdef%2f..%2fdesktop%2f"),
        ("deployment", "%ff"),
    ];
    for part in ["begin", "complete"] {
        for (kind, id) in targets {
            let path = format!("/step-up/{kind}/{id}/{part}");
            let good = shot(&rig, &path);
            refused(&post(&rig, &good, ASSERTION).await?, StatusCode::NOT_FOUND, &path);
            let no_token = Shot { tokens: Vec::new(), ..good };
            refused(&post(&rig, &no_token, ASSERTION).await?, StatusCode::NOT_FOUND, &path);
        }
    }
    assert_eq!(calls(&rig).len(), 0);
    Ok(())
}


#[tokio::test]
async fn only_one_token_header_equal_to_the_session_token_is_accepted_before_the_body_is_read() -> TestResult {
    let rig = rig(ok(begun())).await?;
    let (_, other_csrf) = open(&rig.state, "bob")?;
    let with_login = vec![
        format!("__Host-ostyr_session={}", rig.session),
        format!("__Host-ostyr_login={LOGIN_TOKEN}"),
    ];
    let last = if rig.csrf.ends_with('-') { '_' } else { '-' };
    let mut near = rig.csrf.clone();
    near.pop();
    near.push(last);
    let swapped: String = rig
        .csrf
        .chars()
        .map(|character| {
            if character.is_ascii_lowercase() {
                character.to_ascii_uppercase()
            } else {
                character.to_ascii_lowercase()
            }
        })
        .collect();
    assert!(near != rig.csrf && swapped != rig.csrf);
    let cut_at_end: String = rig.csrf.chars().take(rig.csrf.len() - 1).collect();
    let cut_at_start: String = rig.csrf.chars().skip(1).collect();
    let variants = [
        Vec::new(),
        vec![String::new()],
        vec![near],
        vec![swapped],
        vec![cut_at_end],
        vec![cut_at_start],
        vec![format!("{}x", rig.csrf)],
        vec![format!("x{}", rig.csrf)],
        vec![other_csrf],
        vec![LOGIN_TOKEN.to_owned()],
        vec![rig.csrf.clone(), rig.csrf.clone()],
        vec![rig.csrf.clone(), "x".to_owned()],
        vec!["x".to_owned(), rig.csrf.clone()],
        vec!["é".to_owned()],
    ];
    for part in ["begin", "complete"] {
        for tokens in &variants {
            let forged = Shot {
                cookies: with_login.clone(),
                tokens: tokens.clone(),
                ..shot(&rig, &path_of(part))
            };
            let oversized = "x".repeat(BODY_MAX + 1);
            refused(&post(&rig, &forged, &oversized).await?, StatusCode::FORBIDDEN, part);
            let endless = Body::from_stream(tokio_stream::pending::<Result<Bytes, Infallible>>());
            refused(&send(&rig, "POST", &forged, endless).await?, StatusCode::FORBIDDEN, part);
        }
    }
    assert_eq!(calls(&rig).len(), 0);
    Ok(())
}


#[tokio::test]
async fn an_assertion_that_is_not_one_bounded_json_object_never_reaches_the_api() -> TestResult {
    let rig = rig(ok(completed(ID))).await?;
    for body in [
        "",
        "[]",
        "\"x\"",
        "1",
        "null",
        "{}{}",
        "{} x",
        "{\"id\":\"abc\"",
        "{\"id\":}",
        "id=abc",
        "[{}]",
        "\"{}\"",
    ] {
        refused(&complete(&rig, body).await?, StatusCode::BAD_REQUEST, body);
    }
    let invalid = Body::from(vec![b'{', b'"', u8::MAX, b'"', b':', b'1', b'}']);
    refused(
        &send(&rig, "POST", &shot(&rig, &path_of("complete")), invalid).await?,
        StatusCode::BAD_REQUEST,
        "invalid UTF-8",
    );
    let frame = "{\"id\":\"\"}".len();
    let over = format!("{{\"id\":\"{}\"}}", "a".repeat(BODY_MAX + 1 - frame));
    assert_eq!(over.len(), BODY_MAX + 1);
    refused(&complete(&rig, &over).await?, StatusCode::PAYLOAD_TOO_LARGE, "one byte over");
    assert_eq!(calls(&rig).len(), 0);
    let full = format!("{{\"id\":\"{}\"}}", "a".repeat(BODY_MAX - frame));
    assert_eq!(complete(&rig, &full).await?.status, StatusCode::OK);
    assert_eq!(calls(&rig).first().map(|call| call.body.len()), Some(BODY_MAX));
    assert_eq!(ASSERTION_BODY_MAX, BODY_MAX);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_stalled_assertion_is_a_408_at_the_form_timeout() -> TestResult {
    let shared = shared_with(ok(completed(ID)));
    let rig = rig_at(
        "http://127.0.0.1:9/".to_owned(),
        API_TIMEOUT,
        shared,
        tokio::spawn(std::future::ready(())),
    )
    .await?;
    let started = Instant::now();
    let endless = Body::from_stream(tokio_stream::pending::<Result<Bytes, Infallible>>());
    let reply = send(&rig, "POST", &shot(&rig, &path_of("complete")), endless).await?;
    refused(&reply, StatusCode::REQUEST_TIMEOUT, "stalled");
    assert_eq!(started.elapsed().as_secs(), LIMITS.form_timeout.as_secs());
    Ok(())
}


struct Capture(Arc<Mutex<Vec<u8>>>);


impl io::Write for Capture {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn no_marker(reply: &Reply, what: &str) {
    assert!(!reply.body.contains(MARKER), "{what}");
    assert!(!format!("{:?}", reply.headers).contains(MARKER), "{what}");
}


fn bad_replies(good: &str) -> Vec<String> {
    let padding = " ".repeat(REPLY_MAX + 1 - good.len());
    let cut_at_end: String = ID.chars().take(ID.len() - 1).collect();
    let cut_at_start: String = ID.chars().skip(1).collect();
    vec![
        good.replace(ID, ""),
        good.replace(ID, &cut_at_end),
        good.replace(ID, &cut_at_start),
        good.replace(ID, &format!("{ID}0")),
        good.replace(ID, &format!("0{ID}")),
        good.replace(ID, OTHER_ID),
        good.replace(ID, NEAR_ID),
        good.replace(ID, &ID.to_uppercase()),
        good.replace(ID, MARKER),
        good.replace("\"request_id\"", "\"other_id\""),
        format!("<html>{MARKER}</html>"),
        format!("[\"{MARKER}\"]"),
        String::new(),
        format!("{good}{padding}"),
    ]
}


#[tokio::test]
async fn a_reply_outside_the_shape_is_a_502_and_its_text_goes_nowhere() -> TestResult {
    let written = Arc::new(Mutex::new(Vec::new()));
    let sink = written.clone();
    let dispatch = logging::capture_dispatch(move || Capture(sink.clone()));
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let rig = rig(ok(begun())).await?;
    assert_ne!(ID.to_uppercase(), ID);
    let options = [
        begun_with(ID, MARKER, "ostyr.test", MAX_TIMEOUT_MILLIS, "required"),
        begun_with(ID, CHALLENGE, "SECRET MARKER", MAX_TIMEOUT_MILLIS, "required"),
        begun_with(ID, CHALLENGE, "ostyr.test", MAX_TIMEOUT_MILLIS + 1, "required"),
        begun_with(ID, CHALLENGE, "ostyr.test", MAX_TIMEOUT_MILLIS, "preferred"),
        begun_with(ID, CHALLENGE, "ostyr.test", MAX_TIMEOUT_MILLIS, ""),
        begun_with(ID, CHALLENGE, "ostyr.test", MAX_TIMEOUT_MILLIS, "require"),
        begun_with(ID, CHALLENGE, "ostyr.test", MAX_TIMEOUT_MILLIS, "Required"),
        begun().replace("\"challenge\"", "\"other\""),
        begun().replace("\"rpId\"", "\"other\""),
        begun().replace("\"timeout\"", "\"other\""),
        begun().replace("\"userVerification\"", "\"other\""),
        begun().replace("\"publicKey\"", "\"other\""),
    ];
    for text in options.into_iter().chain(bad_replies(&begun())) {
        answer_with(&rig, ok(text.clone()));
        let reply = begin(&rig).await?;
        refused(&reply, StatusCode::BAD_GATEWAY, &text);
        no_marker(&reply, &text);
    }
    for text in bad_replies(&completed(ID)) {
        answer_with(&rig, ok(text.clone()));
        let reply = complete(&rig, ASSERTION).await?;
        refused(&reply, StatusCode::BAD_GATEWAY, &text);
        no_marker(&reply, &text);
    }
    answer_with(&rig, Answer::Endless);
    refused(&begin(&rig).await?, StatusCode::BAD_GATEWAY, "endless");
    refused(&complete(&rig, ASSERTION).await?, StatusCode::BAD_GATEWAY, "endless");
    let log = String::from_utf8(written.lock().unwrap_or_else(PoisonError::into_inner).clone())?;
    assert!(log.contains("step-up call failed") && log.contains("malformed") && log.contains("too_large"));
    for secret in [MARKER, CHALLENGE, TOKEN, ID, rig.csrf.as_str()] {
        assert!(!log.contains(secret), "{secret}");
    }
    Ok(())
}


#[tokio::test]
async fn a_reply_at_the_byte_limit_is_accepted_and_an_extra_option_is_dropped() -> TestResult {
    let rig = rig(ok(format!("{}{}", begun(), " ".repeat(REPLY_MAX - begun().len())))).await?;
    assert_eq!(begin(&rig).await?.status, StatusCode::OK);
    let extra = format!("\"timeout\":{MAX_TIMEOUT_MILLIS},\"allowCredentials\":[{{\"id\":\"{MARKER}\"}}],\"extensions\":{{\"x\":\"{MARKER}\"}}");
    answer_with(&rig, ok(begun().replace(&format!("\"timeout\":{MAX_TIMEOUT_MILLIS}"), &extra)));
    let reply = begin(&rig).await?;
    assert_eq!(reply.status, StatusCode::OK);
    no_marker(&reply, "extra option");
    assert!(!reply.body.contains("allowCredentials") && !reply.body.contains("extensions"));
    let padded = format!("{{\"note\":\"{MARKER}\",\"request_id\":\"{ID}\"}}");
    answer_with(&rig, ok(padded));
    let done = complete(&rig, ASSERTION).await?;
    assert_eq!((done.status, done.body.as_str()), (StatusCode::OK, "{}"));
    Ok(())
}


#[tokio::test]
async fn every_api_status_has_its_own_fixed_answer_and_only_a_401_ends_the_session() -> TestResult {
    let table = [
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS),
        (StatusCode::SERVICE_UNAVAILABLE, StatusCode::SERVICE_UNAVAILABLE),
        (StatusCode::BAD_REQUEST, StatusCode::BAD_GATEWAY),
        (StatusCode::CONFLICT, StatusCode::BAD_GATEWAY),
        (StatusCode::PAYLOAD_TOO_LARGE, StatusCode::BAD_GATEWAY),
        (StatusCode::UNPROCESSABLE_ENTITY, StatusCode::BAD_GATEWAY),
        (StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_GATEWAY),
        (StatusCode::FOUND, StatusCode::BAD_GATEWAY),
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
    ];
    for part in ["begin", "complete"] {
        let rig = rig(ok(begun())).await?;
        for (upstream, expected) in table {
            let text = format!("{{\"error\":{{\"code\":\"{MARKER}\",\"message\":\"{MARKER}\"}}}}");
            answer_with(&rig, Answer::Text(upstream, text));
            let reply = post(&rig, &shot(&rig, &path_of(part)), ASSERTION).await?;
            refused(&reply, expected, upstream.as_str());
            no_marker(&reply, upstream.as_str());
        }
        assert_eq!(calls(&rig).len(), table.len());
        let page = send(&rig, "GET", &shot(&rig, "/status-incidents"), Body::empty()).await?;
        assert_eq!(page.status, StatusCode::SEE_OTHER);
        assert_eq!(page.headers.get("location").ok_or("no location")?, "/login");
    }
    Ok(())
}


#[tokio::test]
async fn a_dead_api_is_a_503_and_a_silent_one_too() -> TestResult {
    let held = TcpSocket::new_v4()?;
    held.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))?;
    let shared = shared_with(ok(begun()));
    let dead = rig_at(
        format!("http://{}/", held.local_addr()?),
        API_TIMEOUT,
        shared,
        tokio::spawn(std::future::ready(())),
    )
    .await?;
    refused(&begin(&dead).await?, StatusCode::SERVICE_UNAVAILABLE, "dead");
    refused(&complete(&dead, ASSERTION).await?, StatusCode::SERVICE_UNAVAILABLE, "dead");
    let silent = rig_timed(Answer::Silent, SHORT_API_TIMEOUT).await?;
    refused(&timeout(HANG_GUARD, begin(&silent)).await??, StatusCode::SERVICE_UNAVAILABLE, "silent");
    Ok(())
}


#[tokio::test]
async fn the_calls_take_a_page_permit_and_never_a_login_permit() -> TestResult {
    let rig = rig(ok(begun())).await?;
    rig.state.api.load_full().login_permits.close();
    assert_eq!(begin(&rig).await?.status, StatusCode::OK);
    answer_with(&rig, ok(completed(ID)));
    assert_eq!(complete(&rig, ASSERTION).await?.status, StatusCode::OK);
    let before = calls(&rig).len();
    rig.state.api.load_full().permits.close();
    refused(&begin(&rig).await?, StatusCode::TOO_MANY_REQUESTS, "no permit");
    refused(&complete(&rig, ASSERTION).await?, StatusCode::TOO_MANY_REQUESTS, "no permit");
    assert_eq!(calls(&rig).len(), before);
    Ok(())
}


#[test]
fn the_status_map_names_every_failure() -> TestResult {
    let others = [
        ApiFailure::BadId,
        ApiFailure::BadRequest,
        ApiFailure::Handshake(TlsClass::Alert),
        ApiFailure::Conflict("x"),
        ApiFailure::OpenRefused(API_UNAVAILABLE, "x"),
        ApiFailure::Unreadable,
        ApiFailure::ReadLimit,
        ApiFailure::RowsOverBound,
        ApiFailure::Status(API_UNAVAILABLE - 1),
        ApiFailure::TooLarge,
        ApiFailure::Malformed("x"),
    ];
    others
        .iter()
        .for_each(|failure| assert_eq!(step_up_status(failure), StatusCode::BAD_GATEWAY, "{failure:?}"));
    assert_eq!(step_up_status(&ApiFailure::Status(API_UNAVAILABLE)), StatusCode::SERVICE_UNAVAILABLE);
    Ok(())
}


#[tokio::test]
async fn the_script_is_served_in_both_login_modes_with_the_usual_headers() -> TestResult {
    let rig = rig(ok(begun())).await?;
    for passkey in [false, true] {
        rig.state.passkey.store(passkey, Ordering::SeqCst);
        let anonymous = Shot {
            path: "/step-up.js".to_owned(),
            cookies: Vec::new(),
            tokens: Vec::new(),
        };
        let served = send(&rig, "GET", &anonymous, Body::empty()).await?;
        assert_eq!((served.status, served.body.as_str()), (StatusCode::OK, STEP_UP_SCRIPT));
        assert_eq!(served.headers.get("content-type").ok_or("no type")?, "text/javascript; charset=utf-8");
        assert_eq!(served.headers.get("cache-control").ok_or("no cache header")?, "no-store");
        assert_eq!(served.headers.get("content-security-policy").ok_or("no csp")?, CSP);
        assert_eq!(begin(&rig).await?.status, StatusCode::OK);
        let read = send(&rig, "GET", &shot(&rig, &path_of("begin")), Body::empty()).await?;
        assert_eq!(read.status, StatusCode::METHOD_NOT_ALLOWED);
    }
    assert_eq!(
        LOGIN_CSP_PATHS,
        [
            "/login",
            "/passkey.js",
            "/step-up/update",
            "/step-up/change_policy",
            "/step-up/deployment",
            "/step-up/shell",
        ]
    );
    Ok(())
}


#[test]
fn the_script_never_inserts_text_and_names_only_fixed_paths() -> TestResult {
    for forbidden in [
        "innerHTML",
        "outerHTML",
        "insertAdjacent",
        "document.write",
        "document.cookie",
        "location",
        "eval(",
    ] {
        assert!(!STEP_UP_SCRIPT.contains(forbidden), "{forbidden}");
    }
    assert!(STEP_UP_SCRIPT
        .lines()
        .all(|line| !line.trim_start().starts_with("//") && !line.contains("/*")));
    assert!(STEP_UP_SCRIPT.contains("/^[0-9a-f]{32}$/.test(id)"));
    Ok(())
}


fn summary() -> StepUpSummary {
    StepUpSummary {
        kind: DEPLOYMENT_KIND,
        request_id: ID.to_owned(),
        digest: Some(DIGEST.to_owned()),
        rows: vec![
            ("col_package", "firefox-esr (apt)".to_owned()),
            ("col_version", "140.6.0esr-1".to_owned()),
            ("col_asset", "pc-01".to_owned()),
        ],
        action: "/deployments/advance".to_owned(),
        fields: vec![("deployment", "firefox-esr".to_owned())],
    }
}


fn page_of(summary: &StepUpSummary) -> Result<Markup, ApiFailure> {
    step_up_page(Language::English, menu(PLACEHOLDER_CSRF), summary)
}


#[test]
fn the_page_shows_every_fact_and_carries_the_hidden_final_form() -> TestResult {
    let body = page_of(&summary())?.0;
    for expected in [
        "<tr><th>Package</th><td>firefox-esr (apt)</td></tr>".to_owned(),
        "<tr><th>Version</th><td>140.6.0esr-1</td></tr>".to_owned(),
        "<tr><th>Asset</th><td>pc-01</td></tr>".to_owned(),
        format!("<tr><th>Digest</th><td>{DIGEST}</td></tr>"),
        format!(
            "<button type=\"button\" id=\"step-up-confirm\" data-kind=\"deployment\" data-id=\"{ID}\" data-csrf=\"{PLACEHOLDER_CSRF}\">\
             Confirm with your passkey</button>"
        ),
        "id=\"step-up-401\" data-outcome hidden>Your session has ended. Sign in again.</div>".to_owned(),
        "id=\"step-up-403\" data-outcome hidden>The confirmation was refused.</div>".to_owned(),
        "id=\"step-up-404\" data-outcome hidden>This request is no longer valid. Start again.</div>".to_owned(),
        "id=\"step-up-429\" data-outcome hidden>Too many attempts. Wait, then try again.</div>".to_owned(),
        "id=\"step-up-failed\" data-outcome hidden>The confirmation failed. Try again.</div>".to_owned(),
        format!(
            "<form method=\"post\" action=\"/deployments/advance\" id=\"step-up-form\" hidden><input type=\"hidden\" name=\"csrf\" \
             value=\"{PLACEHOLDER_CSRF}\"><input type=\"hidden\" name=\"request_id\" value=\"{ID}\"><input type=\"hidden\" name=\"digest\" \
             value=\"{DIGEST}\"><input type=\"hidden\" name=\"deployment\" value=\"firefox-esr\"></form>"
        ),
    ] {
        assert!(body.contains(&expected), "{expected}: {body}");
    }
    std::fs::write(concat!(env!("CARGO_TARGET_TMPDIR"), "/step-up-page.html"), &body)?;
    let french = step_up_page(Language::French, menu(PLACEHOLDER_CSRF), &summary())?.0;
    assert!(french.contains("Confirmer avec votre clé d'accès") && !french.contains("???") && !body.contains("???"));
    Ok(())
}


#[test]
fn the_page_loads_its_one_script_after_everything_the_script_reads() -> TestResult {
    let body = page_of(&summary())?.0;
    assert_eq!(body.matches("<script").count(), 1);
    let script = body.find("<script src=\"/step-up.js\"></script></main>").ok_or("no script at the end")?;
    for before in [
        "id=\"step-up-confirm\"",
        "id=\"step-up-401\"",
        "id=\"step-up-failed\"",
        "id=\"step-up-form\"",
    ] {
        assert!(body.find(before).ok_or(before)? < script, "{before}");
    }
    for handler in ["onclick", "onsubmit", "onload", "javascript:"] {
        assert!(!body.contains(handler), "{handler}");
    }
    Ok(())
}


fn assert_no_page(summary: &StepUpSummary, what: &str) -> TestResult {
    let failure = page_of(summary).err().ok_or(format!("a page was rendered: {what}"))?;
    let answer = api_refusal(Language::English, &failure);
    assert_eq!(answer.status(), StatusCode::BAD_GATEWAY, "{what}");
    Ok(())
}


/// Each kind, and whether the platform gives a digest of its requests.
const KINDS: [(&str, bool); 4] = [("deployment", true), ("update", true), ("change_policy", true), ("shell", false)];


#[test]
fn a_digest_is_there_exactly_when_the_kind_has_one() -> TestResult {
    let known: Vec<(&str, bool)> = STEP_UP_KINDS.iter().map(|kind| (kind.word, kind.digest)).collect();
    assert_eq!(known, KINDS);
    for (kind, required) in KINDS {
        for digest in [None, Some(DIGEST.to_owned()), Some(String::new()), Some(ID.to_owned())] {
            let good = if required { digest.as_deref() == Some(DIGEST) } else { digest.is_none() };
            let what = format!("{kind} {digest:?}");
            let asked = StepUpSummary { kind, digest, ..summary() };
            if good {
                let body = page_of(&asked)?.0;
                assert_eq!(body.contains("<th>Digest</th>"), required, "{what}");
                assert_eq!(body.contains("name=\"digest\""), required, "{what}");
            } else {
                assert_no_page(&asked, &what)?;
            }
        }
    }
    Ok(())
}


#[test]
fn a_kind_outside_the_table_gives_no_page() -> TestResult {
    for kind in ["", "desktop", "Update", "updates", "access-requests/command/update"] {
        assert_no_page(&StepUpSummary { kind, ..summary() }, kind)?;
    }
    for (kind, required) in KINDS {
        let digest = required.then(|| DIGEST.to_owned());
        let body = page_of(&StepUpSummary { kind, digest, ..summary() })?.0;
        assert!(body.contains(&format!("data-kind=\"{kind}\"")), "{kind}");
    }
    Ok(())
}


#[test]
fn a_summary_with_a_bad_identity_or_action_gives_no_page() -> TestResult {
    let long_id = format!("{ID}0");
    for request_id in [
        "",
        "0123456789abcdef0123456789abcde",
        "0123456789ABCDEF0123456789abcdef",
        DIGEST,
        &long_id,
    ] {
        let changed = StepUpSummary {
            request_id: request_id.to_owned(),
            ..summary()
        };
        assert_no_page(&changed, request_id)?;
    }
    let short_digest: String = DIGEST.chars().skip(1).collect();
    let long_digest = format!("{DIGEST}0");
    let inner_digest = DIGEST.replacen('a', "g", 1);
    for digest in ["", ID, &DIGEST.to_uppercase(), &short_digest, &long_digest, &inner_digest] {
        let changed = StepUpSummary {
            digest: Some(digest.to_owned()),
            ..summary()
        };
        assert_no_page(&changed, digest)?;
    }
    for action in [
        "",
        "/",
        "deployments",
        "//evil.example",
        "/deployments//x",
        "/deployments/../x",
        "/Deployments",
        "/deployments?x=1",
        "/deployments#x",
        "/a b",
        "/a\\b",
        "https://evil.example/",
        "javascript:x",
    ] {
        let changed = StepUpSummary {
            action: action.to_owned(),
            ..summary()
        };
        assert_no_page(&changed, action)?;
    }
    for name in ["csrf", "request_id", "digest", "submit"] {
        let refused_field = (name, "x".to_owned());
        let valid_field = ("deployment", "firefox-esr".to_owned());
        for fields in [
            vec![refused_field.clone()],
            vec![valid_field.clone(), refused_field.clone()],
            vec![refused_field.clone(), valid_field.clone()],
        ] {
            let changed = StepUpSummary { fields, ..summary() };
            assert_no_page(&changed, name)?;
        }
    }
    for name in ["CSRF", "Request_Id", "Digest", "Submit"] {
        let changed = StepUpSummary {
            fields: vec![(name, "x".to_owned())],
            ..summary()
        };
        assert!(page_of(&changed).is_ok(), "{name}");
    }
    let every_character = StepUpSummary {
        action: "/az09/x._-y".to_owned(),
        ..summary()
    };
    assert!(page_of(&every_character).is_ok());
    Ok(())
}


#[test]
fn a_value_that_would_be_cut_or_marked_gives_no_page() -> TestResult {
    let too_long = "a".repeat(VALUE_MAX + 1);
    for value in [
        "",
        " ",
        "pc-01 ",
        " pc-01",
        "pc  01",
        "pc\u{a0}01",
        "pc\u{1b}[31m",
        "pc\u{202e}10",
        "pc\u{3164}01",
        "pc\n01",
        too_long.as_str(),
    ] {
        for position in [0, summary().rows.len()] {
            let mut changed = summary();
            changed.rows.insert(position, ("col_asset", value.to_owned()));
            assert_no_page(&changed, value)?;
        }
    }
    let mut longest = summary();
    longest.rows.push(("col_asset", "a".repeat(VALUE_MAX)));
    assert!(page_of(&longest)?.0.contains(&"a".repeat(VALUE_MAX)));
    Ok(())
}


#[test]
fn a_row_whose_label_has_no_text_gives_no_page() -> TestResult {
    for label in ["", "col_nowhere", "Asset", "Col_asset"] {
        for position in [0, summary().rows.len()] {
            let mut changed = summary();
            changed.rows.insert(position, (label, "pc-01".to_owned()));
            assert_no_page(&changed, label)?;
        }
    }
    Ok(())
}


fn rows(count: usize) -> Vec<(&'static str, String)> {
    (0..count).map(|index| ("col_asset", format!("pc-{index:04}"))).collect()
}


#[test]
fn every_machine_is_listed_and_the_row_count_is_bounded() -> TestResult {
    let machines = StepUpSummary {
        rows: rows(DEVICES),
        ..summary()
    };
    let body = page_of(&machines)?.0;
    assert!(rows(DEVICES).iter().all(|(_, name)| body.contains(&format!("<td>{name}</td>"))));
    let none = StepUpSummary {
        rows: Vec::new(),
        ..summary()
    };
    assert_no_page(&none, "no row")?;
    let full = StepUpSummary {
        rows: rows(ROWS_MAX),
        ..summary()
    };
    assert!(page_of(&full).is_ok());
    let over = StepUpSummary {
        rows: rows(ROWS_MAX + 1),
        ..summary()
    };
    assert_no_page(&over, "one row over")
}


#[test]
fn markup_in_a_value_or_a_field_is_escaped() -> TestResult {
    let mut hostile = summary();
    hostile.rows.push(("col_asset", "<script>x</script>".to_owned()));
    hostile.fields.push(("note", "\"><script>x</script>".to_owned()));
    let body = page_of(&hostile)?.0;
    assert_eq!(body.matches("<script").count(), 1);
    assert!(body.contains("<td>&lt;script&gt;x&lt;/script&gt;</td>"));
    assert!(body.contains("value=\"&quot;&gt;&lt;script&gt;"));
    Ok(())
}
