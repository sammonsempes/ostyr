use crate::stub::{start_stub, Mode, Stub};
use crate::types::TestError;
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use core_auth::random::os_random;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use web_ui::client::build_client;
use web_ui::model::{ApiSection, Language, Menu, WebLimits, WebState};
use web_ui::routes::build_router;
use web_ui::server::new_state;
use web_ui::strings::text;
use web_ui::types::Random;


pub const CONNECTIONS: usize = 4;


pub const BODY_LIMIT: usize = 4_194_304;


pub const CLIENT_PORT: u16 = 40_000;


/// The longest deadline the settings accept: on a loaded host an honest stub call can outlast 5 s and becomes a 502.
pub const API_TIMEOUT: u64 = 60;


pub const LOOPBACK_FIRST: u8 = 127;


pub const HARNESS_SESSIONS: usize = 2;


pub const LIMITS: WebLimits = WebLimits {
    session_seconds: 100,
    form_timeout: Duration::from_secs(5),
    form_bytes: 512,
    login_max: 10,
    login_window_seconds: 60,
    max_sources: 2,
};


pub const WALL_NOW: i64 = 1_700_000_000;


/// The bar of a page drawn without a server: no link is hidden.
pub fn menu(csrf: &str) -> Menu<'_> {
    Menu { csrf, hidden: &[] }
}


pub struct Harness {
    pub router: Router,
    pub state: Arc<WebState>,
    pub stub: Stub,
    pub clock: Arc<AtomicU64>,
}


#[derive(Default)]
pub struct Req {
    pub post: bool,
    pub path: String,
    pub cookies: Vec<String>,
    pub language: Option<String>,
    pub body: Option<String>,
    pub source: u8,
    pub headers: Vec<(String, String)>,
    pub peer: Option<IpAddr>,
}


pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}


pub async fn harness_custom(mode: Mode, random: Random, limits: WebLimits) -> Result<Harness, TestError> {
    let stub = start_stub(mode).await?;
    let client = build_client(&ApiSection {
        base_url: format!("http://{}/", stub.address),
        ca: None,
        timeout_seconds: API_TIMEOUT,
        max_connections: CONNECTIONS,
    })?;
    let clock = Arc::new(AtomicU64::new(0));
    let ticking = clock.clone();
    let state = Arc::new(new_state(
        client,
        limits,
        Box::new(move || ticking.load(Ordering::SeqCst)),
        Box::new(|| WALL_NOW),
        random,
    ));
    state.sessions_max.store(HARNESS_SESSIONS, Ordering::SeqCst);
    Ok(Harness {
        router: build_router(state.clone()),
        state,
        stub,
        clock,
    })
}


/// The terminal is on exactly while there is a public origin.
pub fn terminal_switched(state: &WebState, terminal: bool) {
    state.public_origin.store(Arc::new(terminal.then(|| "https://ostyr.example".to_owned())));
}


pub async fn harness(mode: Mode) -> Result<Harness, TestError> {
    harness_custom(mode, os_random, LIMITS).await
}


pub fn get(path: &str) -> Req {
    Req {
        path: path.to_owned(),
        source: 1,
        ..Req::default()
    }
}


pub fn get_with(path: &str, session: &str) -> Req {
    Req {
        cookies: vec![format!("__Host-ostyr_session={session}")],
        ..get(path)
    }
}


pub fn post_form(path: &str, cookies: Vec<String>, body: &str) -> Req {
    Req {
        post: true,
        cookies,
        body: Some(body.to_owned()),
        ..get(path)
    }
}


pub async fn fire_body(router: &Router, request: Req, body: Body) -> Result<Reply, TestError> {
    let mut builder = Request::builder()
        .method(if request.post { "POST" } else { "GET" })
        .uri(&request.path)
        .header("content-type", "application/x-www-form-urlencoded");
    if !request.cookies.is_empty() {
        builder = builder.header("cookie", request.cookies.join("; "));
    }
    if let Some(language) = &request.language {
        builder = builder.header("accept-language", language);
    }
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    let mut built = builder.body(body)?;
    let address = request.peer.unwrap_or(IpAddr::V4(Ipv4Addr::new(LOOPBACK_FIRST, 0, 0, request.source)));
    let peer = SocketAddr::new(address, CLIENT_PORT);
    built.extensions_mut().insert(ConnectInfo(peer));
    let response = router.clone().oneshot(built).await?;
    let (parts, response_body) = response.into_parts();
    let bytes = to_bytes(response_body, BODY_LIMIT).await?;
    Ok(Reply {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    })
}


pub async fn fire(harness: &Harness, request: Req) -> Result<Reply, TestError> {
    let body = request.body.clone().map_or_else(Body::empty, Body::from);
    fire_body(&harness.router, request, body).await
}


pub fn set_cookie_of(reply: &Reply, name: &str) -> Option<String> {
    reply
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|line| line.starts_with(&format!("{name}=")))
        .map(str::to_owned)
}


pub fn cookie_value_of(set_cookie: &str) -> Option<String> {
    set_cookie
        .split(';')
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(_, value)| value.to_owned())
}


pub fn location_of(reply: &Reply) -> Option<String> {
    reply.headers.get("location").and_then(|value| value.to_str().ok()).map(str::to_owned)
}


pub fn csrf_in(body: &str) -> Option<String> {
    let marker = "name=\"csrf\" value=\"";
    let start = body.find(marker)? + marker.len();
    let rest = body.get(start..)?;
    rest.find('"').and_then(|end| rest.get(..end)).map(str::to_owned)
}


pub fn without_tokens(body: &str) -> String {
    let marker = "name=\"csrf\" value=\"";
    body.split(marker)
        .enumerate()
        .map(|(position, part)| match (position, part.split_once('"')) {
            (0, _) | (_, None) => part.to_owned(),
            (_, Some((_, rest))) => format!("{marker}\"{rest}"),
        })
        .collect::<String>()
}


pub async fn login_csrf(harness: &Harness) -> Result<String, TestError> {
    let reply = fire(harness, get("/login")).await?;
    let cookie = set_cookie_of(&reply, "__Host-ostyr_login").ok_or("no login cookie")?;
    Ok(cookie_value_of(&cookie).ok_or("no login cookie value")?)
}


pub fn login_body(csrf: &str, username: &str, password: &str) -> String {
    format!("csrf={csrf}&username={username}&password={password}&totp_code=")
}


pub async fn post_login(harness: &Harness, username: &str, password: &str) -> Result<Reply, TestError> {
    let csrf = login_csrf(harness).await?;
    fire(
        harness,
        post_form(
            "/login",
            vec![format!("__Host-ostyr_login={csrf}")],
            &login_body(&csrf, username, password),
        ),
    )
    .await
}


pub const REFUSAL_KEYS: [&str; 7] = [
    "error_throttled",
    "error_unavailable",
    "error_full",
    "error_csrf",
    "error_not_found",
    "error_forbidden",
    "error_bad_request",
];


/// What came in place of the session cookie: the status and the name of the refusal the page renders.
pub fn no_session(reply: &Reply) -> String {
    let name = REFUSAL_KEYS
        .into_iter()
        .find(|key| reply.body.contains(text(Language::English, key)))
        .unwrap_or("unnamed");
    format!("no session cookie: status {}, refusal {name}", reply.status.as_u16())
}


pub fn session_value(reply: &Reply) -> Result<String, TestError> {
    let cookie = set_cookie_of(reply, "__Host-ostyr_session").ok_or_else(|| no_session(reply))?;
    Ok(cookie_value_of(&cookie).ok_or("no session value")?)
}


pub async fn sign_in(harness: &Harness) -> Result<String, TestError> {
    session_value(&post_login(harness, "alice", "secret").await?)
}
