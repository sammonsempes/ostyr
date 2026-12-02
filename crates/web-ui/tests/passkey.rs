#[path = "support/logging.rs"]
mod logging;
#[path = "support/types.rs"]
mod types;


use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use core_auth::random::os_random;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tower::ServiceExt;
use types::{TestError, TestResult};
use web_ui::client::{build_client, prepare};
use web_ui::config::{config_state, load_web_config};
use web_ui::error::ApiFailure;
use web_ui::model::{ApiSection, LoginMode, WebLimits, WebState};
use web_ui::passkey::{
    base64url_shaped, header_csrf_valid, refusal_status, session_name_shaped, start_reply_shaped, StartReplyView, ASSERTION_BODY_MAX,
    FINISH_BODY_MAX, MAX_RP_ID_BYTES, MAX_TIMEOUT_MILLIS,
};
use web_ui::routes::build_router;
use web_ui::server::{apply_pending, new_state};
use web_ui::types::PendingRuntime;


const CSRF: &str = "csrf-value-of-the-login-page";


const LOGIN_COOKIE: &str = "__Host-ostyr_login";


const SOURCE: u8 = 7;


const CLIENT_PORT: u16 = 40_000;


const LOOPBACK_FIRST: u8 = 127;


const BODY_LIMIT: usize = 4_194_304;


const API_TIMEOUT: u64 = 5;


const CONNECTIONS: usize = 4;


const SHORT_FORM_MILLIS: u64 = 50;


const THROTTLE_MAX: u32 = 2;


const TOKEN: &str = "tok-passkey-alice";


const ALICE: &str = "alice";


const ID_CHARS: usize = 43;


const MARKER: &str = "SECRET-MARKER-9f3a";


const OVERSIZE_EXTRA: usize = 10;


const HALF: usize = 2;


const SHAPE_MAX: usize = 6;


const INVALID_BYTE: u8 = 255;


const LIMITS: WebLimits = WebLimits {
    session_seconds: 100,
    form_timeout: Duration::from_secs(5),
    form_bytes: 512,
    login_max: 50,
    login_window_seconds: 60,
    max_sources: 4,
};


struct Call {
    method: String,
    path: String,
    authorization: Option<String>,
    forwarded: Option<String>,
    body: String,
}


struct Script {
    start: (StatusCode, String),
    finish: (StatusCode, String),
    me: (StatusCode, String),
}


struct Shared {
    calls: Mutex<Vec<Call>>,
    script: Mutex<Script>,
    close_on_finish: Mutex<Option<Arc<Semaphore>>>,
}


struct Upstream {
    shared: Arc<Shared>,
    address: SocketAddr,
    task: JoinHandle<()>,
}


impl Drop for Upstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}


struct Rig {
    router: Router,
    state: Arc<WebState>,
    upstream: Upstream,
}


struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}


fn id_text(letter: char) -> String {
    std::iter::repeat_n(letter, ID_CHARS).collect()
}


fn start_json(challenge_id: &str, challenge: &str, rp_id: &str, timeout: u64, verification: &str) -> String {
    format!(
        "{{\"challenge_id\":\"{challenge_id}\",\"options\":{{\"publicKey\":{{\"challenge\":\"{challenge}\",\"rpId\":\"{rp_id}\",\"timeout\":{timeout},\
         \"userVerification\":\"{verification}\",\"allowCredentials\":[{{\"id\":\"leak\"}}],\"extra\":1}},\"mediation\":\"x\"}}}}"
    )
}


fn good_start() -> String {
    start_json(&id_text('A'), &id_text('B'), "ostyr.test", MAX_TIMEOUT_MILLIS, "required")
}


fn good_script() -> Script {
    Script {
        start: (StatusCode::OK, good_start()),
        finish: (StatusCode::OK, format!("{{\"token\":\"{TOKEN}\",\"token_type\":\"Bearer\"}}")),
        me: (
            StatusCode::OK,
            format!("{{\"username\":\"{ALICE}\",\"roles\":[\"analyst\"],\"mfa_enrolled\":true}}"),
        ),
    }
}


async fn upstream_handler(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = to_bytes(body, BODY_LIMIT).await.unwrap_or_else(|error| {
        tracing::error!(%error, "stand-in body unreadable");
        Bytes::new()
    });
    let header = |name: &str| parts.headers.get(name).and_then(|value| value.to_str().ok()).map(str::to_owned);
    let call = Call {
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        authorization: header("authorization"),
        forwarded: header("forwarded"),
        body: String::from_utf8_lossy(&bytes).into_owned(),
    };
    let answer = {
        let script = shared.script.lock().unwrap_or_else(PoisonError::into_inner);
        match call.path.as_str() {
            "/auth/passkey/start" => script.start.clone(),
            "/auth/passkey/finish" => script.finish.clone(),
            "/auth/me" => script.me.clone(),
            _ => (StatusCode::OK, "{}".to_owned()),
        }
    };
    if call.path == "/auth/passkey/finish" {
        if let Some(pool) = shared.close_on_finish.lock().unwrap_or_else(PoisonError::into_inner).take() {
            pool.close();
        }
    }
    shared.calls.lock().unwrap_or_else(PoisonError::into_inner).push(call);
    (answer.0, [("content-type", "application/json")], answer.1).into_response()
}


async fn start_upstream(script: Script) -> Result<Upstream, TestError> {
    let shared = Arc::new(Shared {
        calls: Mutex::new(Vec::new()),
        script: Mutex::new(script),
        close_on_finish: Mutex::new(None),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let app = Router::new().fallback(upstream_handler).with_state(shared.clone());
    let task = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .unwrap_or_else(|error| tracing::error!(%error, "stand-in API stopped"));
    });
    Ok(Upstream { shared, address, task })
}


async fn rig_with(passkey: bool, script: Script, limits: WebLimits) -> Result<Rig, TestError> {
    let upstream = start_upstream(script).await?;
    let client = build_client(&ApiSection {
        base_url: format!("http://{}/", upstream.address),
        ca: None,
        timeout_seconds: API_TIMEOUT,
        max_connections: CONNECTIONS,
    })?;
    let state = Arc::new(new_state(client, limits, Box::new(|| 0), Box::new(|| 0), os_random));
    state.passkey.store(passkey, Ordering::SeqCst);
    Ok(Rig {
        router: build_router(state.clone()),
        state,
        upstream,
    })
}


async fn rig(script: Script) -> Result<Rig, TestError> {
    rig_with(true, script, LIMITS).await
}


fn calls_to(rig: &Rig, path: &str) -> Vec<(String, Option<String>, Option<String>, String)> {
    rig.upstream
        .shared
        .calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|call| call.path == path)
        .map(|call| (call.method.clone(), call.authorization.clone(), call.forwarded.clone(), call.body.clone()))
        .collect()
}


fn call_count(rig: &Rig) -> usize {
    rig.upstream.shared.calls.lock().unwrap_or_else(PoisonError::into_inner).len()
}


struct Shot {
    path: String,
    cookie: Option<String>,
    header: Option<String>,
}


fn with_csrf(path: &str) -> Shot {
    Shot {
        path: path.to_owned(),
        cookie: Some(format!("{LOGIN_COOKIE}={CSRF}")),
        header: Some(CSRF.to_owned()),
    }
}


fn build(shot: &Shot, body: Body) -> Result<Request<Body>, axum::http::Error> {
    let mut request = Request::builder()
        .method("POST")
        .uri(&shot.path)
        .header("content-type", "application/json");
    if let Some(cookie) = &shot.cookie {
        request = request.header("cookie", cookie);
    }
    if let Some(header) = &shot.header {
        request = request.header("x-csrf-token", header);
    }
    request.body(body)
}


async fn fire(rig: &Rig, builder: &Shot, body: Body) -> Result<Reply, TestError> {
    let mut request = build(builder, body)?;
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(LOOPBACK_FIRST, 0, 0, SOURCE)), CLIENT_PORT);
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = rig.router.clone().oneshot(request).await?;
    let (parts, response_body) = response.into_parts();
    let bytes = to_bytes(response_body, BODY_LIMIT).await?;
    Ok(Reply {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    })
}


async fn post_json(rig: &Rig, path: &str, body: &str) -> Result<Reply, TestError> {
    fire(rig, &with_csrf(path), Body::from(body.to_owned())).await
}


fn finish_body(response: &str) -> String {
    format!("{{\"challenge_id\":\"{}\",\"response\":{response}}}", id_text('A'))
}


const FINISH: &str = "/login/passkey/finish";


const START: &str = "/login/passkey/start";


const ASSERTION: &str = "{ \"type\" : \"public-key\",  \"id\":\"abc\", \"response\": {\"signature\":\"zz\" , \"authenticatorData\":\"yy\"} }";


fn only(text: &str, reply: &Reply, status: StatusCode) {
    assert_eq!(reply.status, status);
    assert_eq!(reply.body, text);
}


const REFUSED: &str = "{\"error\":\"refused\"}";


#[tokio::test]
async fn start_hands_the_browser_only_the_rebuilt_options_and_forwards_the_client_source() -> TestResult {
    let rig = rig(good_script()).await?;
    let reply = post_json(&rig, START, &format!("{{\"username\":\"{ALICE}\"}}")).await?;
    assert_eq!(reply.status, StatusCode::OK);
    let sent: serde_json::Value = serde_json::from_str(&reply.body)?;
    let expected = serde_json::json!({
        "challenge_id": id_text('A'),
        "publicKey": {"challenge": id_text('B'), "rpId": "ostyr.test", "timeout": MAX_TIMEOUT_MILLIS, "userVerification": "required"}
    });
    assert_eq!(sent, expected);
    assert!(!reply.body.contains("allowCredentials") && !reply.body.contains("mediation") && !reply.body.contains("extra"));
    let calls = calls_to(&rig, "/auth/passkey/start");
    assert_eq!(calls.len(), 1);
    let call = calls.first().ok_or("no call")?;
    assert_eq!(call.0, "POST");
    assert_eq!(call.3, format!("{{\"username\":\"{ALICE}\"}}"));
    assert_eq!(call.2.as_deref(), Some(format!("for={LOOPBACK_FIRST}.0.0.{SOURCE}").as_str()));
    assert!(call.1.is_none());
    Ok(())
}


#[tokio::test]
async fn a_username_is_not_lowercased_and_uppercase_is_not_refused() -> TestResult {
    let rig = rig(good_script()).await?;
    let reply = post_json(&rig, START, "{\"username\":\"Alice\"}").await?;
    assert_eq!(reply.status, StatusCode::OK);
    let calls = calls_to(&rig, "/auth/passkey/start");
    assert_eq!(calls.first().map(|call| call.3.as_str()), Some("{\"username\":\"Alice\"}"));
    Ok(())
}


#[tokio::test]
async fn the_passkey_routes_and_the_password_post_follow_the_mode() -> TestResult {
    let password_mode = rig_with(false, good_script(), LIMITS).await?;
    let before = post_json(&password_mode, START, "{\"username\":\"alice\"}").await?;
    assert_eq!(before.status, StatusCode::NOT_FOUND);
    assert_eq!(
        post_json(&password_mode, FINISH, &finish_body(ASSERTION)).await?.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(call_count(&password_mode), 0);
    let passkey_mode = rig(good_script()).await?;
    let login = post_json(&passkey_mode, "/login", "username=alice&password=x&csrf=x").await?;
    assert_eq!(login.status, StatusCode::NOT_FOUND);
    assert_eq!(call_count(&passkey_mode), 0);
    Ok(())
}


#[tokio::test]
async fn a_post_without_the_csrf_double_submit_is_refused_before_the_body_and_the_api() -> TestResult {
    let rig = rig(good_script()).await?;
    let body = format!("{{\"username\":\"{ALICE}\"}}");
    let finish = finish_body(ASSERTION);
    let variants: Vec<Shot> = vec![
        Shot {
            cookie: None,
            ..with_csrf(START)
        },
        Shot {
            header: None,
            ..with_csrf(START)
        },
        Shot {
            header: Some("forged".to_owned()),
            ..with_csrf(START)
        },
        Shot {
            cookie: Some(format!("{LOGIN_COOKIE}=")),
            header: Some(String::new()),
            ..with_csrf(START)
        },
    ];
    for builder in &variants {
        only(REFUSED, &fire(&rig, builder, Body::from(body.clone())).await?, StatusCode::FORBIDDEN);
        let finishing = Shot {
            path: FINISH.to_owned(),
            cookie: builder.cookie.clone(),
            header: builder.header.clone(),
        };
        only(REFUSED, &fire(&rig, &finishing, Body::from(finish.clone())).await?, StatusCode::FORBIDDEN);
    }
    assert_eq!(call_count(&rig), 0);
    Ok(())
}


#[tokio::test]
async fn the_csrf_check_runs_before_the_body_is_read() -> TestResult {
    let rig = rig(good_script()).await?;
    let builder = Shot {
        header: None,
        ..with_csrf(START)
    };
    let endless = Body::from_stream(tokio_stream::pending::<Result<Bytes, Infallible>>());
    only(REFUSED, &fire(&rig, &builder, endless).await?, StatusCode::FORBIDDEN);
    Ok(())
}


#[tokio::test]
async fn the_per_source_throttle_counts_both_halves_and_runs_before_the_csrf_check() -> TestResult {
    let limits = WebLimits {
        login_max: THROTTLE_MAX,
        ..LIMITS
    };
    let rig = rig_with(true, good_script(), limits).await?;
    let start = post_json(&rig, START, "{\"username\":\"alice\"}").await?;
    assert_eq!(start.status, StatusCode::OK);
    let finish = post_json(&rig, FINISH, &finish_body(ASSERTION)).await?;
    assert_eq!(finish.status, StatusCode::OK);
    let forged = Shot {
        header: None,
        ..with_csrf(START)
    };
    only(REFUSED, &fire(&rig, &forged, Body::from("{}")).await?, StatusCode::TOO_MANY_REQUESTS);
    Ok(())
}


#[tokio::test]
async fn start_refuses_a_bad_body_a_bad_name_an_oversize_body_and_a_stalled_body() -> TestResult {
    let rig = rig(good_script()).await?;
    only(REFUSED, &post_json(&rig, START, "not json").await?, StatusCode::BAD_REQUEST);
    only(
        REFUSED,
        &post_json(&rig, START, "{\"username\":\"a\",\"extra\":1}").await?,
        StatusCode::BAD_REQUEST,
    );
    only(REFUSED, &post_json(&rig, START, "{\"username\":\"\"}").await?, StatusCode::UNAUTHORIZED);
    let long: String = std::iter::repeat_n('a', web_ui::routes::MAX_USERNAME_BYTES + 1).collect();
    only(
        REFUSED,
        &post_json(&rig, START, &format!("{{\"username\":\"{long}\"}}")).await?,
        StatusCode::UNAUTHORIZED,
    );
    let huge: String = std::iter::repeat_n('a', web_ui::passkey::START_BODY_MAX + 1).collect();
    only(
        REFUSED,
        &post_json(&rig, START, &format!("{{\"username\":\"{huge}\"}}")).await?,
        StatusCode::PAYLOAD_TOO_LARGE,
    );
    assert_eq!(call_count(&rig), 0);
    let quick = WebLimits {
        form_timeout: Duration::from_millis(SHORT_FORM_MILLIS),
        ..LIMITS
    };
    let slow = rig_with(true, good_script(), quick).await?;
    let endless = Body::from_stream(tokio_stream::pending::<Result<Bytes, Infallible>>());
    only(REFUSED, &fire(&slow, &with_csrf(START), endless).await?, StatusCode::REQUEST_TIMEOUT);
    assert_eq!(call_count(&slow), 0);
    Ok(())
}


#[tokio::test]
async fn a_start_reply_outside_the_shape_is_a_502_and_every_api_refusal_is_one_fixed_answer() -> TestResult {
    let bad = start_json(&id_text('A'), &id_text('B'), "ostyr.test", MAX_TIMEOUT_MILLIS, "preferred");
    let rig = rig(Script {
        start: (StatusCode::OK, bad),
        ..good_script()
    })
    .await?;
    only(
        REFUSED,
        &post_json(&rig, START, "{\"username\":\"alice\"}").await?,
        StatusCode::BAD_GATEWAY,
    );
    let outcomes = [
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        (StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS),
        (StatusCode::SERVICE_UNAVAILABLE, StatusCode::SERVICE_UNAVAILABLE),
    ];
    for (upstream, expected) in outcomes {
        let leaking = rig_with(
            true,
            Script {
                start: (upstream, format!("{{\"error\":{{\"code\":\"x\",\"message\":\"{MARKER}\"}}}}")),
                ..good_script()
            },
            LIMITS,
        )
        .await?;
        only(REFUSED, &post_json(&leaking, START, "{\"username\":\"alice\"}").await?, expected);
    }
    let garbled = rig_with(
        true,
        Script {
            start: (StatusCode::OK, "not json".to_owned()),
            ..good_script()
        },
        LIMITS,
    )
    .await?;
    only(
        REFUSED,
        &post_json(&garbled, START, "{\"username\":\"alice\"}").await?,
        StatusCode::BAD_GATEWAY,
    );
    Ok(())
}


#[tokio::test]
async fn a_good_finish_forwards_the_response_bytes_and_opens_a_session_named_by_the_api() -> TestResult {
    let rig = rig(good_script()).await?;
    let reply = post_json(&rig, FINISH, &finish_body(ASSERTION)).await?;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, "{}");
    let sent = calls_to(&rig, "/auth/passkey/finish");
    assert_eq!(sent.first().map(|call| call.3.clone()), Some(finish_body(ASSERTION)));
    let me = calls_to(&rig, "/auth/me");
    assert_eq!(me.len(), 1);
    assert_eq!(me.first().and_then(|call| call.1.clone()), Some(format!("Bearer {TOKEN}")));
    assert_eq!(me.first().map(|call| call.0.as_str()), Some("GET"));
    let cookies: Vec<String> = reply
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_owned)
        .collect();
    assert!(cookies
        .iter()
        .any(|cookie| cookie.starts_with("__Host-ostyr_session=") && cookie.contains("Max-Age=100")));
    assert!(cookies
        .iter()
        .any(|cookie| cookie.starts_with(&format!("{LOGIN_COOKIE}=;")) && cookie.contains("Max-Age=0")));
    let names: Vec<String> = rig
        .state
        .sessions
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
        .map(|session| session.username.clone())
        .collect();
    assert_eq!(names, vec![ALICE.to_owned()]);
    Ok(())
}


#[tokio::test]
async fn a_name_from_the_browser_never_reaches_the_session() -> TestResult {
    let rig = rig(good_script()).await?;
    let body = format!(
        "{{\"challenge_id\":\"{}\",\"username\":\"mallory\",\"response\":{ASSERTION}}}",
        id_text('A')
    );
    only(REFUSED, &post_json(&rig, FINISH, &body).await?, StatusCode::BAD_REQUEST);
    assert_eq!(call_count(&rig), 0);
    assert!(rig.state.sessions.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
    Ok(())
}


#[tokio::test]
async fn a_replayed_finish_is_the_api_refusal_and_opens_nothing() -> TestResult {
    let rig = rig(Script {
        finish: (StatusCode::UNAUTHORIZED, "{}".to_owned()),
        ..good_script()
    })
    .await?;
    only(
        REFUSED,
        &post_json(&rig, FINISH, &finish_body(ASSERTION)).await?,
        StatusCode::UNAUTHORIZED,
    );
    assert!(calls_to(&rig, "/auth/me").is_empty());
    assert!(rig.state.sessions.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
    Ok(())
}


#[tokio::test]
async fn finish_refuses_a_bad_envelope_before_any_call() -> TestResult {
    let rig = rig(good_script()).await?;
    only(REFUSED, &post_json(&rig, FINISH, "not json").await?, StatusCode::BAD_REQUEST);
    only(
        REFUSED,
        &post_json(&rig, FINISH, &format!("{{\"challenge_id\":\"{}\"}}", id_text('A'))).await?,
        StatusCode::BAD_REQUEST,
    );
    let short = "{\"challenge_id\":\"short\",\"response\":{}}";
    only(REFUSED, &post_json(&rig, FINISH, short).await?, StatusCode::UNAUTHORIZED);
    let dotted = format!(
        "{{\"challenge_id\":\"{}.\",\"response\":{{}}}}",
        id_text('A').chars().skip(1).collect::<String>()
    );
    only(REFUSED, &post_json(&rig, FINISH, &dotted).await?, StatusCode::UNAUTHORIZED);
    let nested: String = std::iter::repeat_n('[', FINISH_BODY_MAX / HALF).collect();
    only(REFUSED, &post_json(&rig, FINISH, &finish_body(&nested)).await?, StatusCode::BAD_REQUEST);
    let padding: String = std::iter::repeat_n('a', FINISH_BODY_MAX + OVERSIZE_EXTRA).collect();
    only(
        REFUSED,
        &post_json(&rig, FINISH, &finish_body(&format!("\"{padding}\""))).await?,
        StatusCode::PAYLOAD_TOO_LARGE,
    );
    assert_eq!(call_count(&rig), 0);
    let room = FINISH_BODY_MAX - finish_body("\"\"").len();
    let exact: String = std::iter::repeat_n('a', room).collect();
    let fitting = finish_body(&format!("\"{exact}\""));
    assert_eq!(fitting.len(), FINISH_BODY_MAX);
    assert_eq!(post_json(&rig, FINISH, &fitting).await?.status, StatusCode::OK);
    assert_eq!(FINISH_BODY_MAX - ASSERTION_BODY_MAX, web_ui::passkey::FINISH_SLACK_BYTES);
    Ok(())
}


#[tokio::test]
async fn finish_maps_a_bad_token_a_failed_me_and_a_bad_name_to_fixed_answers_and_ends_the_token() -> TestResult {
    let bad_token = rig(Script {
        finish: (StatusCode::OK, "{\"token\":\"has space\"}".to_owned()),
        ..good_script()
    })
    .await?;
    only(
        REFUSED,
        &post_json(&bad_token, FINISH, &finish_body(ASSERTION)).await?,
        StatusCode::BAD_GATEWAY,
    );
    let cases = [
        (StatusCode::INTERNAL_SERVER_ERROR, "{}".to_owned(), StatusCode::SERVICE_UNAVAILABLE),
        (StatusCode::UNAUTHORIZED, "{}".to_owned(), StatusCode::UNAUTHORIZED),
        (StatusCode::OK, "{\"username\":\"\"}".to_owned(), StatusCode::UNAUTHORIZED),
        (StatusCode::OK, "{\"username\":\"a\\u001bb\"}".to_owned(), StatusCode::UNAUTHORIZED),
        (StatusCode::OK, "nonsense".to_owned(), StatusCode::BAD_GATEWAY),
    ];
    for (status, body, expected) in cases {
        let failing = rig(Script {
            me: (status, body),
            ..good_script()
        })
        .await?;
        only(REFUSED, &post_json(&failing, FINISH, &finish_body(ASSERTION)).await?, expected);
        let logouts = calls_to(&failing, "/auth/logout");
        assert_eq!(logouts.len(), 1);
        assert_eq!(logouts.first().and_then(|call| call.1.clone()), Some(format!("Bearer {TOKEN}")));
        assert!(failing.state.sessions.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
    }
    Ok(())
}


#[tokio::test]
async fn a_full_session_table_gives_the_fixed_answer_and_ends_the_token() -> TestResult {
    let rig = rig(good_script()).await?;
    rig.state.sessions_max.store(0, Ordering::SeqCst);
    only(
        REFUSED,
        &post_json(&rig, FINISH, &finish_body(ASSERTION)).await?,
        StatusCode::SERVICE_UNAVAILABLE,
    );
    assert_eq!(calls_to(&rig, "/auth/logout").len(), 1);
    Ok(())
}


#[tokio::test]
async fn an_unreachable_api_is_a_503() -> TestResult {
    let mut rig = rig(good_script()).await?;
    rig.upstream.task.abort();
    let _ended = (&mut rig.upstream.task).await;
    only(
        REFUSED,
        &post_json(&rig, START, "{\"username\":\"alice\"}").await?,
        StatusCode::SERVICE_UNAVAILABLE,
    );
    Ok(())
}


#[derive(Clone)]
struct Sink(Arc<Mutex<Vec<u8>>>);


impl io::Write for Sink {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


#[tokio::test]
async fn logs_hold_neither_the_name_nor_the_assertion_nor_the_api_text() -> TestResult {
    let captured = Arc::new(Mutex::new(Vec::new()));
    let dispatch = logging::capture_dispatch({
        let writer = Sink(captured.clone());
        move || writer.clone()
    });
    let _guard = tracing::dispatcher::set_default(&dispatch);
    let rig = rig(Script {
        start: (StatusCode::UNAUTHORIZED, MARKER.to_owned()),
        finish: (StatusCode::UNAUTHORIZED, MARKER.to_owned()),
        ..good_script()
    })
    .await?;
    post_json(&rig, START, &format!("{{\"username\":\"{MARKER}\"}}")).await?;
    post_json(&rig, FINISH, &finish_body(&format!("\"{MARKER}\""))).await?;
    post_json(&rig, START, &format!("{{\"username\":\"{MARKER}\",\"{MARKER}\":1}}")).await?;
    post_json(&rig, FINISH, &format!("{{\"challenge_id\":\"{MARKER}\",\"response\":{{}}}}")).await?;
    let text = String::from_utf8_lossy(&captured.lock().unwrap_or_else(PoisonError::into_inner)).into_owned();
    assert!(text.contains("passkey call failed"));
    assert!(text.contains("passkey body refused"));
    assert!(!text.contains(MARKER));
    Ok(())
}


fn view(text: &str) -> Result<StartReplyView, TestError> {
    Ok(serde_json::from_str(text)?)
}


#[test]
fn the_start_reply_shape_refuses_each_field_alone() -> TestResult {
    let long_rp: String = std::iter::repeat_n('a', MAX_RP_ID_BYTES + 1).collect();
    let long_challenge: String = std::iter::repeat_n('B', web_ui::passkey::CHALLENGE_MAX_CHARS + 1).collect();
    assert!(start_reply_shaped(&view(&good_start())?));
    let bad = [
        start_json(&id_text('.'), &id_text('B'), "ostyr.test", 1, "required"),
        start_json(&id_text('A'), "short", "ostyr.test", 1, "required"),
        start_json(&id_text('A'), &long_challenge, "ostyr.test", 1, "required"),
        start_json(&id_text('A'), &id_text('B'), &long_rp, 1, "required"),
        start_json(&id_text('A'), &id_text('B'), "Bad.Host", 1, "required"),
        start_json(&id_text('A'), &id_text('B'), "ostyr.test", MAX_TIMEOUT_MILLIS + 1, "required"),
        start_json(&id_text('A'), &id_text('B'), "ostyr.test", 1, "discouraged"),
    ];
    for text in &bad {
        assert!(!start_reply_shaped(&view(text)?));
    }
    assert!(base64url_shaped("ab-_09", 1, SHAPE_MAX));
    assert!(!base64url_shaped("ab=", 1, SHAPE_MAX));
    Ok(())
}


#[test]
fn the_session_name_shape_and_the_failure_statuses_are_fixed() -> TestResult {
    assert!(session_name_shaped("alice"));
    assert!(!session_name_shaped(""));
    assert!(!session_name_shaped(&"a".repeat(web_ui::routes::MAX_USERNAME_BYTES + 1)));
    assert!(!session_name_shaped("a\u{1b}b"));
    assert_eq!(refusal_status(&ApiFailure::Forbidden), StatusCode::UNAUTHORIZED);
    assert_eq!(refusal_status(&ApiFailure::Throttled), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        refusal_status(&ApiFailure::Status(StatusCode::BAD_GATEWAY.as_u16())),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(refusal_status(&ApiFailure::Malformed("x")), StatusCode::BAD_GATEWAY);
    Ok(())
}


#[test]
fn the_csrf_header_is_compared_with_the_cookie() -> TestResult {
    let mut headers = HeaderMap::new();
    headers.insert("cookie", HeaderValue::from_str(&format!("{LOGIN_COOKIE}={CSRF}"))?);
    assert!(!header_csrf_valid(&headers));
    headers.insert("x-csrf-token", HeaderValue::from_bytes(&[INVALID_BYTE])?);
    assert!(!header_csrf_valid(&headers));
    headers.insert("x-csrf-token", HeaderValue::from_static("other"));
    assert!(!header_csrf_valid(&headers));
    headers.insert("x-csrf-token", HeaderValue::from_static(CSRF));
    assert!(header_csrf_valid(&headers));
    Ok(())
}


const YAML_HEAD: &str = "listen: 127.0.0.1:0\napi:\n  base_url: http://127.0.0.1:1\n  timeout_seconds: 5\n";


#[tokio::test]
async fn the_login_setting_defaults_to_password_and_a_reload_swaps_it() -> TestResult {
    let directory = tempfile::tempdir()?;
    let audit = directory.path().join("audit.log");
    let write = |extra: &str| -> Result<web_ui::model::WebConfig, TestError> {
        let file = directory.path().join("web-ui.yaml");
        std::fs::write(&file, format!("{YAML_HEAD}audit_file: {}\n{extra}", audit.display()))?;
        Ok(load_web_config(&file)?)
    };
    let password = write("")?;
    let passkey = write("login: passkey\n")?;
    assert_eq!(password.login, LoginMode::Password);
    assert_eq!(passkey.login, LoginMode::Passkey);
    assert!(write("login: other\n").is_err());
    assert_eq!(config_state(&password).get("login").map(String::as_str), Some("password"));
    assert_eq!(config_state(&passkey).get("login").map(String::as_str), Some("passkey"));
    let rig = rig_with(false, good_script(), LIMITS).await?;
    let pending = PendingRuntime::default();
    *pending.lock().unwrap_or_else(PoisonError::into_inner) = Some(prepare(&passkey)?);
    apply_pending(&rig.state, &None, &pending);
    assert!(rig.state.passkey.load(Ordering::SeqCst));
    *pending.lock().unwrap_or_else(PoisonError::into_inner) = Some(prepare(&password)?);
    apply_pending(&rig.state, &None, &pending);
    assert!(!rig.state.passkey.load(Ordering::SeqCst));
    Ok(())
}


#[tokio::test]
async fn a_closed_login_pool_throttles_start_finish_and_the_me_step_while_page_loads_stay_free() -> TestResult {
    let rig = rig(good_script()).await?;
    let client = rig.state.api.load_full();
    client.login_permits.close();
    only(
        REFUSED,
        &post_json(&rig, START, "{\"username\":\"alice\"}").await?,
        StatusCode::TOO_MANY_REQUESTS,
    );
    only(
        REFUSED,
        &post_json(&rig, FINISH, &finish_body(ASSERTION)).await?,
        StatusCode::TOO_MANY_REQUESTS,
    );
    assert_eq!(call_count(&rig), 0);
    assert!(client.permits.available_permits() > 0);
    let me_rig = rig_with(true, good_script(), LIMITS).await?;
    let me_client = me_rig.state.api.load_full();
    *me_rig.upstream.shared.close_on_finish.lock().unwrap_or_else(PoisonError::into_inner) = Some(me_client.login_permits.clone());
    only(
        REFUSED,
        &post_json(&me_rig, FINISH, &finish_body(ASSERTION)).await?,
        StatusCode::TOO_MANY_REQUESTS,
    );
    assert_eq!(calls_to(&me_rig, "/auth/passkey/finish").len(), 1);
    assert!(calls_to(&me_rig, "/auth/me").is_empty());
    assert!(me_rig.state.sessions.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
    Ok(())
}


#[tokio::test]
async fn page_loads_holding_half_of_the_pool_do_not_stop_start_and_finish() -> TestResult {
    let rig = rig(good_script()).await?;
    let held = rig
        .state
        .api
        .load_full()
        .permits
        .clone()
        .try_acquire_many_owned(u32::try_from(CONNECTIONS / HALF)?)?;
    assert_eq!(held.num_permits(), CONNECTIONS / HALF);
    assert_eq!(post_json(&rig, START, "{\"username\":\"alice\"}").await?.status, StatusCode::OK);
    only("{}", &post_json(&rig, FINISH, &finish_body(ASSERTION)).await?, StatusCode::OK);
    assert_eq!(calls_to(&rig, "/auth/me").len(), 1);
    Ok(())
}
