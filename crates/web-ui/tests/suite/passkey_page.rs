use crate::types::{TestError, TestResult};
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use core_auth::random::os_random;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;
use web_ui::client::build_client;
use web_ui::model::{ApiSection, WebLimits};
use web_ui::pages::PASSKEY_SCRIPT;
use web_ui::routes::{build_router, CSP, LOGIN_CSP};
use web_ui::server::new_state;


const BODY_LIMIT: usize = 4_194_304;


const PORT: u16 = 40_000;


const TIMEOUT: u64 = 5;


const CONNECTIONS: usize = 4;


const LIMITS: WebLimits = WebLimits {
    session_seconds: 100,
    form_timeout: Duration::from_secs(5),
    form_bytes: 512,
    login_max: 50,
    login_window_seconds: 60,
    max_sources: 4,
};


struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}


fn router(passkey: bool) -> Result<Router, TestError> {
    let client = build_client(&ApiSection {
        base_url: "http://127.0.0.1:9/".to_owned(),
        ca: None,
        timeout_seconds: TIMEOUT,
        max_connections: CONNECTIONS,
    })?;
    let state = Arc::new(new_state(client, LIMITS, Box::new(|| 0), Box::new(|| 0), os_random));
    state.passkey.store(passkey, Ordering::SeqCst);
    Ok(build_router(state))
}


async fn get(router: &Router, method: &str, path: &str) -> Result<Reply, TestError> {
    let mut request = Request::builder().method(method).uri(path).body(Body::empty())?;
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), PORT)));
    let response = router.clone().oneshot(request).await?;
    let (parts, body) = response.into_parts();
    let bytes = to_bytes(body, BODY_LIMIT).await?;
    Ok(Reply {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8_lossy(&bytes).into_owned(),
    })
}


fn csp(reply: &Reply) -> Result<&str, TestError> {
    Ok(reply.headers.get("content-security-policy").ok_or("no csp")?.to_str()?)
}


#[tokio::test]
async fn the_passkey_page_carries_the_username_field_the_button_the_script_and_the_token() -> TestResult {
    let reply = get(&router(true)?, "GET", "/login").await?;
    assert_eq!(reply.status, StatusCode::OK);
    let cookie = reply.headers.get("set-cookie").ok_or("no cookie")?.to_str()?;
    let token = cookie.split(';').next().and_then(|pair| pair.split('=').nth(1)).ok_or("no token")?;
    assert!(reply.body.contains(&format!("data-csrf=\"{token}\"")));
    assert!(reply.body.contains("src=\"/passkey.js\""));
    assert!(reply.body.contains("id=\"passkey-error\""));
    assert!(reply.body.contains("name=\"username\""));
    assert!(!reply.body.contains("type=\"password\""));
    assert!(!reply.body.contains("<script>"));
    Ok(())
}


#[tokio::test]
async fn the_password_page_has_no_script_and_no_passkey_elements() -> TestResult {
    let reply = get(&router(false)?, "GET", "/login").await?;
    assert!(reply.body.contains("type=\"password\""));
    assert!(!reply.body.contains("passkey"));
    assert!(!reply.body.contains("data-csrf"));
    Ok(())
}


#[tokio::test]
async fn the_script_is_served_in_passkey_mode_only() -> TestResult {
    let served = get(&router(true)?, "GET", "/passkey.js").await?;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.body, PASSKEY_SCRIPT);
    assert_eq!(served.headers.get("content-type").ok_or("no type")?, "text/javascript; charset=utf-8");
    let hidden = get(&router(false)?, "GET", "/passkey.js").await?;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert!(!hidden.body.contains("navigator.credentials"));
    Ok(())
}


#[test]
fn the_script_follows_the_fixed_shape() -> TestResult {
    assert!(!PASSKEY_SCRIPT.contains("innerHTML"));
    assert!(!PASSKEY_SCRIPT.contains("document.cookie"));
    assert!(PASSKEY_SCRIPT
        .lines()
        .all(|line| !line.trim_start().starts_with("//") && !line.contains("/*")));
    assert!(PASSKEY_SCRIPT.contains("\"/alerts\""));
    assert!(PASSKEY_SCRIPT.contains("form.dataset.csrf"));
    assert!(!PASSKEY_SCRIPT.contains(".message") && !PASSKEY_SCRIPT.contains("statusText"));
    Ok(())
}


#[tokio::test]
async fn only_the_two_exact_paths_get_the_scripted_policy() -> TestResult {
    let router = router(true)?;
    for path in ["/login", "/passkey.js", "/passkey.js?x=1"] {
        assert_eq!(csp(&get(&router, "GET", path).await?)?, LOGIN_CSP, "{path}");
    }
    assert_eq!(csp(&get(&router, "POST", "/login").await?)?, LOGIN_CSP);
    for path in [
        "/alerts",
        "/style.css",
        "/nothing",
        "/login/",
        "/loginx",
        "/LOGIN",
        "/%6Cogin",
        "/passkey.js/",
        "/login/passkey/start",
    ] {
        assert_eq!(csp(&get(&router, "GET", path).await?)?, CSP, "{path}");
    }
    assert_eq!(csp(&get(&router, "PUT", "/alerts").await?)?, CSP);
    assert_eq!(csp(&get(&router, "DELETE", "/style.css").await?)?, CSP);
    assert_eq!(
        CSP,
        "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    );
    assert!(LOGIN_CSP.starts_with(CSP));
    assert!(LOGIN_CSP.ends_with("; script-src 'self'; connect-src 'self'"));
    Ok(())
}
