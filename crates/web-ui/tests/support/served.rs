use super::host_flows::{api_router, doubles_of, full, plain_rules};
use crate::flows::{capture_logs, logged_text, LogBuffer};
use crate::harness::{fire_body, post_form, session_value, Reply, API_TIMEOUT};
use crate::stub::{id_of, start_stub, Mode};
use crate::terminal_policy::policy_for;
use crate::types::{TestError, TestResult};
use arc_swap::ArcSwap;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use core_api::server::{bind_socket, serve_socket};
use core_api::types::{ConnectionTable, ServerHandle};
use core_audit::error::AuditError;
use core_auth::random::os_random;
use core_config::reload::{reload, ReloadEngine, ReloadOutcome};
use hyper_util::rt::TokioIo;
use rcgen::generate_simple_self_signed;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::{copy, split, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use web_ui::client::{client_tls, prepare};
use web_ui::config::{load_web_config, DEFAULT_LIMITS};
use web_ui::error::WebError;
use web_ui::meanings::{load_table, next_table, LoadedMeanings};
use web_ui::model::{TlsSection, WebConfig, WebState};
use web_ui::routes::{build_router, CSP};
use web_ui::server::{
    audit_into, build_engine, monotonic_seconds, new_state, reload_context, reload_subscriber, serve_web, watch_settings, CONNECTION_LIMITS,
    HEADER_READ_TIMEOUT,
};
use web_ui::terminal::{reserve, terminal_words, TERMINAL_OFF, TERMINAL_ON};
use web_ui::types::PendingRuntime;


const OWNER_ONLY: u32 = 0o600;


const WORLD_READABLE: u32 = 0o644;


/// Together a hang guard of a minute, never a speed bound.
const MAX_LOOKS: usize = 600;


const LOOK_PAUSE: Duration = Duration::from_millis(100);


const TWO_LOGINS: usize = 2;


const LOGIN_FORM: &str = "csrf=abc&username=alice&password=secret";


struct Pki {
    certificate: PathBuf,
    key: PathBuf,
}


fn write_pki(dir: &TempDir, stem: &str) -> Result<Pki, TestError> {
    let generated = generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let certificate = dir.path().join(format!("{stem}.pem"));
    let key = dir.path().join(format!("{stem}.key"));
    fs::write(&certificate, generated.cert.pem())?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(OWNER_ONLY)
        .open(&key)?
        .write_all(generated.signing_key.serialize_pem().as_bytes())?;
    Ok(Pki { certificate, key })
}


fn settings(dir: &TempDir, listen: &str, base_url: &str, tls: Option<&Pki>, ca: Option<&Path>) -> Result<PathBuf, TestError> {
    let tls_text = tls.map_or_else(String::new, |pki| {
        format!("tls:\n  certificate: {}\n  key: {}\n", pki.certificate.display(), pki.key.display())
    });
    let ca_text = ca.map_or_else(String::new, |path| format!("  ca: {}\n", path.display()));
    let file = dir.path().join("web-ui.yaml");
    fs::write(
        &file,
        format!(
            "listen: {listen}\n{tls_text}api:\n  base_url: {base_url}\n  timeout_seconds: {API_TIMEOUT}\n{ca_text}audit_file: {}\n",
            dir.path().join("audit.log").display()
        ),
    )?;
    Ok(file)
}


struct Engine {
    engine: Arc<ReloadEngine<WebConfig>>,
    router: Router,
    tls: Option<RustlsConfig>,
    state: Arc<WebState>,
}


fn settings_with(dir: &TempDir, base_url: &str, extra: &str) -> Result<PathBuf, TestError> {
    let file = dir.path().join("web-ui.yaml");
    fs::write(
        &file,
        format!(
            "listen: 127.0.0.1:0\napi:\n  base_url: {base_url}\n  timeout_seconds: {API_TIMEOUT}\naudit_file: {}\n{extra}",
            dir.path().join("audit.log").display()
        ),
    )?;
    Ok(file)
}


fn open_running(file: &Path) -> Result<Engine, TestError> {
    let config = load_web_config(file)?;
    let prepared = prepare(&config)?;
    let state = Arc::new(new_state(prepared.client, DEFAULT_LIMITS, Box::new(|| 0), Box::new(|| 0), os_random));
    let tls = prepared.tls.map(RustlsConfig::from_config);
    let subscriber = reload_subscriber(config.clone(), state.clone(), tls.clone(), PendingRuntime::default());
    let engine = Arc::new(build_engine(config.clone(), file, subscriber, audit_into(&config.audit_file)?));
    Ok(Engine {
        engine,
        router: build_router(state.clone()),
        tls,
        state,
    })
}


async fn login_through(router: &Router) -> Result<StatusCode, TestError> {
    let reply = fire_body(
        router,
        post_form("/login", vec!["__Host-ostyr_login=abc".to_owned()], LOGIN_FORM),
        Body::from(LOGIN_FORM),
    )
    .await?;
    Ok(reply.status)
}


#[tokio::test]
async fn a_reload_swaps_the_api_and_the_certificate_and_refuses_what_cannot_change() -> TestResult {
    let (first_api, second_api) = (start_stub(Mode::Normal).await?, start_stub(Mode::Normal).await?);
    let dir = tempdir()?;
    let pki = write_pki(&dir, "one")?;
    let base_one = format!("http://{}/", first_api.address);
    let file = settings(&dir, "127.0.0.1:0", &base_one, Some(&pki), None)?;
    let running = open_running(&file)?;
    assert_eq!(reload(&running.engine), ReloadOutcome::Unchanged);
    assert_eq!(login_through(&running.router).await?, StatusCode::SEE_OTHER);
    assert_eq!(first_api.state.logins.load(Ordering::SeqCst), 1);

    let second_pki = write_pki(&dir, "two")?;
    let before = running.tls.as_ref().ok_or("no tls")?.get_inner();
    let base_two = format!("http://{}/", second_api.address);
    settings(&dir, "127.0.0.1:0", &base_two, Some(&second_pki), None)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(login_through(&running.router).await?, StatusCode::SEE_OTHER);
    assert_eq!(second_api.state.logins.load(Ordering::SeqCst), 1);
    assert_eq!(first_api.state.logins.load(Ordering::SeqCst), 1);
    assert!(!Arc::ptr_eq(&before, &running.tls.as_ref().ok_or("no tls")?.get_inner()));

    for (listen, tls, base) in [
        ("127.0.0.1:1", Some(&second_pki), base_two.as_str()),
        ("127.0.0.1:0", None, base_two.as_str()),
        ("127.0.0.1:0", Some(&second_pki), "http://example.test/"),
    ] {
        settings(&dir, listen, base, tls, None)?;
        assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }), "{listen} {base}");
    }
    let missing_ca = dir.path().join("absent-ca.pem");
    settings(&dir, "127.0.0.1:0", &base_two, Some(&second_pki), Some(&missing_ca))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(login_through(&running.router).await?, StatusCode::SEE_OTHER);
    assert_eq!(second_api.state.logins.load(Ordering::SeqCst), TWO_LOGINS);
    let audit = fs::read_to_string(dir.path().join("audit.log"))?;
    assert!(audit.contains("config.reload") && audit.contains("applied") && audit.contains("refused"));
    assert_eq!(
        first_api.state.logouts.load(Ordering::SeqCst) + first_api.state.details.load(Ordering::SeqCst),
        0
    );
    assert!(first_api.state.last_query.lock().map_err(|_| "poisoned")?.is_empty());
    assert!(matches!(*first_api.state.mode.lock().map_err(|_| "poisoned")?, Mode::Normal));
    Ok(())
}


#[tokio::test]
async fn the_server_runs_over_tls_and_stops_on_its_handle() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let pki = write_pki(&dir, "srv")?;
    let file = settings(&dir, "127.0.0.1:0", &format!("http://{}/", api.address), Some(&pki), None)?;
    let handle = ServerHandle::new();
    let serving = tokio::spawn({
        let stopping = handle.clone();
        async move { serve_web(&file, stopping).await }
    });
    let address = handle.listening().await.ok_or("not listening")?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(client_tls(Some(&pki.certificate))?)
        .resolve("localhost", address)
        .build()?;
    let response = client.get(format!("https://localhost:{}/login", address.port())).send().await?;
    assert_eq!(response.status(), StatusCode::OK);
    let policy = response.headers().get("content-security-policy").ok_or("no csp")?;
    assert!(policy.to_str()?.contains("frame-ancestors 'none'"));
    let cookie = response.headers().get("set-cookie").ok_or("no cookie")?.to_str()?.to_owned();
    assert!(cookie.contains("Secure") && cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
    handle.graceful_shutdown(None);
    serving.await??;
    assert!(fs::read_to_string(dir.path().join("audit.log"))?.is_empty());
    Ok(())
}


#[tokio::test]
async fn startup_refusals() -> TestResult {
    let dir = tempdir()?;
    let open_listen = settings(&dir, "0.0.0.0:0", "https://api.test/", None, None)?;
    assert!(matches!(serve_web(&open_listen, ServerHandle::new()).await, Err(WebError::Startup(_))));
    let absent = dir.path().join("absent.yaml");
    assert!(matches!(serve_web(&absent, ServerHandle::new()).await, Err(WebError::Config(_))));
    let busy = std::net::TcpListener::bind("127.0.0.1:0")?;
    let taken = settings(&dir, &busy.local_addr()?.to_string(), "https://api.test/", None, None)?;
    assert!(serve_web(&taken, ServerHandle::new()).await.is_err());
    let missing_ca = dir.path().join("none.pem");
    let bad_ca = settings(&dir, "127.0.0.1:0", "https://api.test/", None, Some(&missing_ca))?;
    assert!(matches!(serve_web(&bad_ca, ServerHandle::new()).await, Err(WebError::Io(_))));
    let blocked = dir.path().join("blocked");
    fs::create_dir(&blocked)?;
    assert!(audit_into(&blocked).is_err());
    let unauditable = dir.path().join("unauditable.yaml");
    fs::write(
        &unauditable,
        format!(
            "listen: 127.0.0.1:0\napi:\n  base_url: https://api.test/\n  timeout_seconds: 5\naudit_file: {}\n",
            blocked.display()
        ),
    )?;
    assert!(matches!(serve_web(&unauditable, ServerHandle::new()).await, Err(WebError::Audit(_))));
    let pki = write_pki(&dir, "open")?;
    let loose = dir.path().join("loose.key");
    fs::copy(&pki.key, &loose)?;
    fs::set_permissions(&loose, fs::Permissions::from_mode(WORLD_READABLE))?;
    let insecure = WebConfig {
        tls: Some(TlsSection {
            certificate: pki.certificate,
            key: loose,
        }),
        ..load_web_config(&open_listen)?
    };
    assert!(prepare(&insecure).is_err());
    let first = monotonic_seconds();
    assert!(monotonic_seconds() >= first);
    Ok(())
}


const KEPT_WORKSTATIONS: usize = 2;


const RELOADED_SESSIONS: usize = 7;


const RELOADED_USER_SESSIONS: usize = 3;


#[tokio::test]
async fn a_reload_swaps_the_session_caps() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let base = format!("http://{}/", api.address);
    let file = settings_with(&dir, &base, "")?;
    let running = open_running(&file)?;
    assert_ne!(running.state.sessions_max.load(Ordering::SeqCst), RELOADED_SESSIONS);
    assert_ne!(running.state.user_sessions_max.load(Ordering::SeqCst), RELOADED_USER_SESSIONS);
    settings_with(&dir, &base, "max_sessions: 7\nmax_sessions_per_user: 3\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(running.state.sessions_max.load(Ordering::SeqCst), RELOADED_SESSIONS);
    assert_eq!(running.state.user_sessions_max.load(Ordering::SeqCst), RELOADED_USER_SESSIONS);
    Ok(())
}


#[tokio::test]
async fn a_reload_swaps_the_workstations_and_a_bad_list_keeps_the_old_one() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let base = format!("http://{}/", api.address);
    let file = settings_with(&dir, &base, "")?;
    let running = open_running(&file)?;
    assert!(running.state.workstations.load().is_empty());
    settings_with(&dir, &base, "workstations: [pc-01, pc-02]\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(**running.state.workstations.load(), vec!["pc-01".to_owned(), "pc-02".to_owned()]);
    settings_with(&dir, &base, "workstations: [pc-01, pc.02]\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(running.state.workstations.load().len(), KEPT_WORKSTATIONS);
    settings_with(&dir, &base, "workstations: [pc-03]\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(**running.state.workstations.load(), vec!["pc-03".to_owned()]);
    let audit = fs::read_to_string(dir.path().join("audit.log"))?;
    assert!(audit.contains("workstations") && audit.contains("refused"));
    assert!(audit.contains(r#""changed_settings":"[\"workstations\"]""#), "{audit}");
    assert!(
        audit.contains(r#""diff":"--- a/workstations\n+++ b/workstations\n@@ -0,0 +1 @@\n+pc-01,pc-02"#),
        "{audit}"
    );
    assert!(
        audit.contains(r#"@@ -1 +1 @@\n-pc-01,pc-02\n\\ No newline at end of file\n+pc-03"#),
        "{audit}"
    );
    Ok(())
}


#[tokio::test]
async fn a_reload_swaps_the_menu_settings_and_a_bad_list_keeps_the_old_ones() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let base = format!("http://{}/", api.address);
    let file = settings_with(&dir, &base, "")?;
    let running = open_running(&file)?;
    let shown = || (running.state.hidden_links.load().to_vec(), running.state.absent_pages.load().to_vec());
    let page = |name: &str| vec![name.to_owned()];
    assert_eq!(shown(), (vec![], vec![]));
    settings_with(&dir, &base, "hidden_links: [/backups]\nabsent_pages: [/dhcp]\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(shown(), (page("/backups"), page("/dhcp")));
    for bad in [
        "hidden_links: [/backup]\n",
        "absent_pages: [/backup]\n",
        "hidden_links: [/dhcp, /dhcp]\n",
        "absent_pages: [/dhcp, /dhcp]\n",
    ] {
        settings_with(&dir, &base, bad)?;
        assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }), "{bad}");
        assert_eq!(shown(), (page("/backups"), page("/dhcp")), "{bad}");
    }
    settings_with(&dir, &base, "absent_pages: [/dhcp]\n")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(shown(), (vec![], page("/dhcp")));
    settings_with(&dir, &base, "")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(shown(), (vec![], vec![]));
    Ok(())
}


#[tokio::test]
async fn a_served_config_draws_its_menu_from_the_start() -> TestResult {
    let api = start_stub(Mode::Status(StatusCode::FORBIDDEN)).await?;
    let dir = tempdir()?;
    let base = format!("http://{}/", api.address);
    let file = settings_with(&dir, &base, "hidden_links: [/backups]\nabsent_pages: [/vulnerabilities]\n")?;
    let handle = ServerHandle::new();
    let serving = tokio::spawn({
        let stopping = handle.clone();
        async move { serve_web(&file, stopping).await }
    });
    let address = handle.listening().await.ok_or("not listening")?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(client_tls(None)?)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let signed = client
        .post(format!("http://{address}/login"))
        .header("cookie", "__Host-ostyr_login=abc")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(LOGIN_FORM)
        .send()
        .await?;
    let cookies: Vec<&str> = signed
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    let session = cookies
        .iter()
        .find(|value| value.starts_with("__Host-ostyr_session="))
        .ok_or("no session")?;
    let page = client
        .get(format!("http://{address}/vulnerabilities"))
        .header("cookie", session.split(';').next().ok_or("no value")?)
        .send()
        .await?
        .text()
        .await?;
    assert!(page.contains("This page is not switched on."), "{page}");
    assert!(!page.contains("action=\"/backups\""));
    assert_eq!(page.matches("action=\"/dhcp\"").count(), 1);
    handle.graceful_shutdown(None);
    serving.await??;
    Ok(())
}


async fn served_login(client: &reqwest::Client, port: u16, username: &str) -> Result<StatusCode, TestError> {
    let reply = client
        .post(format!("http://127.0.0.1:{port}/login"))
        .header("cookie", "__Host-ostyr_login=abc")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("csrf=abc&username={username}&password=secret"))
        .send()
        .await?;
    Ok(reply.status())
}


#[tokio::test]
async fn a_served_config_applies_its_session_caps_from_the_start() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let file = settings_with(&dir, &format!("http://{}/", api.address), "max_sessions: 2\nmax_sessions_per_user: 1\n")?;
    let handle = ServerHandle::new();
    let serving = tokio::spawn({
        let stopping = handle.clone();
        async move { serve_web(&file, stopping).await }
    });
    let address = handle.listening().await.ok_or("not listening")?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(client_tls(None)?)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let first_three = [
        served_login(&client, address.port(), "alice").await?,
        served_login(&client, address.port(), "alice").await?,
        served_login(&client, address.port(), "alice").await?,
    ];
    assert!(first_three.iter().all(|status| *status == StatusCode::SEE_OTHER));
    assert_eq!(served_login(&client, address.port(), "multi").await?, StatusCode::SEE_OTHER);
    assert_eq!(served_login(&client, address.port(), "Alice").await?, StatusCode::SERVICE_UNAVAILABLE);
    handle.graceful_shutdown(None);
    serving.await??;
    Ok(())
}


const TRUSTED_LOOPBACK: &str = "trusted_forwarders: \"127.0.0.0/24\"\n";


const TOO_WIDE: &str = "trusted_forwarders: \"127.0.0.0/8\"\n";


#[tokio::test]
async fn a_reload_of_only_the_trusted_forwarders_applies_and_an_invalid_one_keeps_the_old_list() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let base = format!("http://{}/", api.address);
    let file = settings_with(&dir, &base, "")?;
    let running = open_running(&file)?;
    assert_eq!(login_through(&running.router).await?, StatusCode::SEE_OTHER);
    settings_with(&dir, &base, TRUSTED_LOOPBACK)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(running.state.forwarders.load().len(), 1);
    assert_eq!(login_through(&running.router).await?, StatusCode::BAD_REQUEST);
    settings_with(&dir, &base, TOO_WIDE)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Refused { .. }));
    assert_eq!(running.state.forwarders.load().len(), 1);
    assert_eq!(login_through(&running.router).await?, StatusCode::BAD_REQUEST);
    settings_with(&dir, &base, "")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert!(running.state.forwarders.load().is_empty());
    assert_eq!(login_through(&running.router).await?, StatusCode::SEE_OTHER);
    Ok(())
}


#[tokio::test]
async fn a_served_config_applies_its_trusted_forwarders_from_the_start() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let file = settings_with(&dir, &format!("http://{}/", api.address), TRUSTED_LOOPBACK)?;
    let handle = ServerHandle::new();
    let serving = tokio::spawn({
        let stopping = handle.clone();
        async move { serve_web(&file, stopping).await }
    });
    let address = handle.listening().await.ok_or("not listening")?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(client_tls(None)?)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    assert_eq!(served_login(&client, address.port(), "alice").await?, StatusCode::BAD_REQUEST);
    let named = client
        .post(format!("http://127.0.0.1:{}/login", address.port()))
        .header("forwarded", "for=192.0.2.1")
        .header("cookie", "__Host-ostyr_login=abc")
        .header("content-type", "application/x-www-form-urlencoded")
        .body("csrf=abc&username=alice&password=secret")
        .send()
        .await?;
    assert_eq!(named.status(), StatusCode::SEE_OTHER);
    handle.graceful_shutdown(None);
    serving.await??;
    Ok(())
}


const STARTUP_WORKSTATIONS: &str = "workstations: [aaa]\n";


#[tokio::test]
async fn a_served_config_lists_its_workstations_from_the_start() -> TestResult {
    let doubles = doubles_of(&["name:agent:aaa", "name:agent:srv"], full, &plain_rules());
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let api_address = listener.local_addr()?;
    let router = api_router(doubles);
    tokio::spawn(async move { axum::serve(listener, router).await });
    let dir = tempdir()?;
    let file = settings_with(&dir, &format!("http://{api_address}/"), STARTUP_WORKSTATIONS)?;
    let handle = ServerHandle::new();
    let serving = tokio::spawn({
        let stopping = handle.clone();
        async move { serve_web(&file, stopping).await }
    });
    let address = handle.listening().await.ok_or("not listening")?;
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(client_tls(None)?)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let login = client
        .post(format!("http://127.0.0.1:{}/login", address.port()))
        .header("cookie", "__Host-ostyr_login=abc")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(LOGIN_FORM)
        .send()
        .await?;
    let answer = Reply {
        status: login.status(),
        headers: login.headers().clone(),
        body: login.text().await?,
    };
    let session = format!("__Host-ostyr_session={}", session_value(&answer)?);
    let page = client
        .get(format!("http://127.0.0.1:{}/workstations", address.port()))
        .header("cookie", session)
        .send()
        .await?
        .text()
        .await?;
    handle.graceful_shutdown(None);
    serving.await??;
    assert!(page.contains("name%3Aagent%3Aaaa") && !page.contains("name%3Aagent%3Asrv"), "{page}");
    assert!(!page.contains("No workstation among"), "{page}");
    Ok(())
}


const HANG_GUARD: Duration = Duration::from_secs(120);


const MAX_HEAD_BYTES: usize = 16_384;


const ECHO_REQUEST: &[u8] = b"GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n";


const ECHOED: &[u8] = b"bytes past the upgrade";


async fn echo(request: Request) -> Result<Response, StatusCode> {
    let pending = hyper::upgrade::on(request);
    tokio::spawn(async move {
        let upgraded = pending.await.map_err(io::Error::other)?;
        let (mut reader, mut writer) = split(TokioIo::new(upgraded));
        copy(&mut reader, &mut writer).await
    });
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header("connection", "upgrade")
        .header("upgrade", "echo")
        .body(Body::empty())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}


#[tokio::test]
async fn an_upgrade_completes_on_the_web_listener() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let file = settings_with(&dir, &format!("http://{}/", api.address), "")?;
    let handle = ServerHandle::new();
    let serving = tokio::spawn(serve_socket(
        bind_socket("127.0.0.1:0".parse()?)?,
        None,
        open_running(&file)?.router.merge(Router::new().route("/echo", get(echo))),
        handle.clone(),
        HEADER_READ_TIMEOUT,
        ConnectionTable::default(),
        Arc::new(ArcSwap::from_pointee(CONNECTION_LIMITS)),
    ));
    let mut stream = TcpStream::connect(handle.listening().await.ok_or("not listening")?).await?;
    stream.write_all(ECHO_REQUEST).await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") && head.len() < MAX_HEAD_BYTES {
        head.push(tokio::time::timeout(HANG_GUARD, stream.read_u8()).await??);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"));
    stream.write_all(ECHOED).await?;
    let mut back = vec![0; ECHOED.len()];
    tokio::time::timeout(HANG_GUARD, stream.read_exact(&mut back)).await??;
    assert_eq!(back, ECHOED);
    handle.graceful_shutdown(None);
    serving.await??;
    Ok(())
}


/// The preface, an empty SETTINGS frame, then `GET /login` in one HEADERS frame that ends the headers and the stream.
const HTTP2_LOGIN_REQUEST: &[u8] =
    b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x0d\x01\x05\x00\x00\x00\x01\x82\x86\x04\x06/login\x41\x01x";


const FRAME_HEAD_BYTES: usize = 9;


const FRAME_TYPE_OFFSET: usize = 3;


const HEADERS_FRAME: u8 = 1;


const SETTINGS_FRAME: u8 = 4;


/// The bytes after the first HTTP/2 frame of `bytes`, unless no whole frame is left.
fn after_frame(bytes: &[u8]) -> Option<&[u8]> {
    let (head, rest) = bytes.split_at_checked(FRAME_HEAD_BYTES)?;
    let length = head
        .iter()
        .take(FRAME_TYPE_OFFSET)
        .fold(0, |total, byte| (total << u8::BITS) | usize::from(*byte));
    rest.get(length..)
}


#[tokio::test]
async fn an_http2_request_gets_no_reply_from_the_web_listener() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let file = settings_with(&dir, &format!("http://{}/", api.address), "")?;
    let handle = ServerHandle::new();
    let serving = tokio::spawn({
        let stopping = handle.clone();
        async move { serve_web(&file, stopping).await }
    });
    let mut stream = TcpStream::connect(handle.listening().await.ok_or("not listening")?).await?;
    stream.write_all(HTTP2_LOGIN_REQUEST).await?;
    let mut bytes = Vec::new();
    tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut bytes)).await??;
    let kinds: Vec<u8> = std::iter::successors(Some(bytes.as_slice()), |left| after_frame(left))
        .filter_map(|left| left.get(FRAME_TYPE_OFFSET).copied())
        .collect();
    assert_eq!(kinds.first(), Some(&SETTINGS_FRAME));
    assert!(!kinds.contains(&HEADERS_FRAME), "{kinds:?}");
    handle.graceful_shutdown(None);
    serving.await??;
    Ok(())
}


const SOURCE_CONNECTION_CAP: usize = 64;


const LOGIN_PAGE_KEPT: &[u8] = b"GET /login HTTP/1.1\r\nHost: localhost\r\n\r\n";


const LOGIN_PAGE_CLOSING: &[u8] = b"GET /login HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";


const SECOND_SOURCE: &str = "127.0.0.2:0";


/// Pauses the tokio clock and keeps it from advancing by itself until the sender is dropped, or `HANG_GUARD` of real time has passed.
fn frozen_clock() -> Sender<()> {
    tokio::time::pause();
    let (release, held) = channel::<()>();
    tokio::task::spawn_blocking(move || held.recv_timeout(HANG_GUARD));
    release
}


/// The reply to one request, empty when the server refused the connection, whether it then closed or reset it.
async fn page_or_refusal(mut stream: TcpStream) -> Result<String, TestError> {
    stream.write_all(LOGIN_PAGE_CLOSING).await?;
    let mut bytes = Vec::new();
    let outcome = tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut bytes)).await?;
    assert!(outcome.map_or_else(|error| error.kind() == io::ErrorKind::ConnectionReset, |_| true));
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}


/// The clock never moves, so no timeout frees a slot; accepts follow the connect order, so the last held reply proves all are admitted.
#[tokio::test]
async fn the_web_listener_refuses_the_connection_past_the_cap_of_one_source() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let file = settings_with(&dir, &format!("http://{}/", api.address), "")?;
    let _frozen = frozen_clock();
    let handle = ServerHandle::new();
    let serving = tokio::spawn({
        let stopping = handle.clone();
        async move { serve_web(&file, stopping).await }
    });
    let address = handle.listening().await.ok_or("not listening")?;
    let mut held = Vec::new();
    for _ in 1..SOURCE_CONNECTION_CAP {
        held.push(TcpStream::connect(address).await?);
    }
    let mut last = TcpStream::connect(address).await?;
    last.write_all(LOGIN_PAGE_KEPT).await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") && head.len() < MAX_HEAD_BYTES {
        head.push(tokio::time::timeout(HANG_GUARD, last.read_u8()).await??);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"));
    let refused = page_or_refusal(TcpStream::connect(address).await?).await?;
    assert!(refused.is_empty(), "{refused}");
    let socket = TcpSocket::new_v4()?;
    socket.bind(SECOND_SOURCE.parse()?)?;
    let other = page_or_refusal(socket.connect(address).await?).await?;
    assert!(other.starts_with("HTTP/1.1 200"), "{other}");
    handle.shutdown();
    assert!(serving.await?.is_ok());
    Ok(())
}


fn words(title: &str) -> String {
    let texts = format!("      title: \"{title}\"\n      meaning: \"{title} meaning.\"\n      action: \"{title} action.\"\n");
    format!("version: 1\nentries:\n  - rule: rule-1\n    keep_title: false\n    en:\n{texts}    fr:\n{texts}")
}


/// A new content put in place at once, as Git and the installer do.
fn put(table: &Path, content: &str) -> TestResult {
    let beside = table.with_extension("new");
    fs::write(&beside, content)?;
    Ok(fs::rename(&beside, table)?)
}


fn title_in(state: &WebState) -> Option<String> {
    let table = state.meanings.load_full();
    table.entries.first().and_then(|entry| entry.en.title.clone())
}


#[tokio::test]
async fn a_reload_reads_the_table_again_and_keeps_the_last_good_one() -> TestResult {
    let dir = tempdir()?;
    let table = dir.path().join("words.yaml");
    let named = format!("meanings_file: {}\n", table.display());
    let running = open_running(&settings_with(&dir, "http://127.0.0.1:1/", &named)?)?;
    assert_eq!(title_in(&running.state), None);
    put(&table, &words("First"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(title_in(&running.state).as_deref(), Some("First"));
    put(&table, &words("Second"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(title_in(&running.state).as_deref(), Some("Second"));
    for broken in ["version: 9\nentries: []\n", "not a table"] {
        put(&table, broken)?;
        assert_eq!(reload(&running.engine), ReloadOutcome::Unchanged);
        assert_eq!(title_in(&running.state).as_deref(), Some("Second"));
    }
    fs::remove_file(&table)?;
    settings_with(&dir, "http://127.0.0.1:2/", &named)?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(title_in(&running.state).as_deref(), Some("Second"));
    let audit = fs::read_to_string(dir.path().join("audit.log"))?;
    assert!(
        audit.lines().any(|entry| entry.contains("words.yaml") && entry.contains("refused")),
        "{audit}"
    );
    settings_with(&dir, "http://127.0.0.1:2/", "")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(title_in(&running.state), None);
    Ok(())
}


#[test]
fn a_refused_table_whose_audit_fails_keeps_the_one_before() -> TestResult {
    let dir = tempdir()?;
    let table = dir.path().join("words.yaml");
    put(&table, &words("Good"))?;
    let good = load_table(&table)?;
    put(&table, "broken")?;
    let refusing = |_entry| Err(AuditError::Io(io::Error::other("full")));
    assert_eq!(next_table(Some(&table), &good, &refusing, &reload_context(&table)), good);
    assert_eq!(next_table(None, &good, &refusing, &reload_context(&table)), LoadedMeanings::default());
    Ok(())
}


/// A served web-ui with its settings, and a session of alice.
struct Served {
    address: std::net::SocketAddr,
    handle: ServerHandle,
    serving: tokio::task::JoinHandle<Result<(), WebError>>,
    client: reqwest::Client,
    session: String,
}


async fn serve(file: PathBuf) -> Result<Served, TestError> {
    let handle = ServerHandle::new();
    let mut serving = tokio::spawn({
        let stopping = handle.clone();
        async move { serve_web(&file, stopping).await }
    });
    let address = tokio::select! {
        bound = handle.listening() => bound.ok_or("not listening")?,
        ended = &mut serving => Err(format!("the server ended before it listened: {ended:?}"))?,
    };
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(client_tls(None)?)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let signed = client
        .post(format!("http://{address}/login"))
        .header("cookie", "__Host-ostyr_login=abc")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(LOGIN_FORM)
        .send()
        .await?;
    let session = signed
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("__Host-ostyr_session="))
        .and_then(|value| value.split(';').next())
        .ok_or("no session")?
        .to_owned();
    Ok(Served {
        address,
        handle,
        serving,
        client,
        session,
    })
}


async fn alert_body(served: &Served) -> Result<String, TestError> {
    let reply = served
        .client
        .get(format!("http://{}/alerts/{}", served.address, id_of('a')))
        .header("cookie", &served.session)
        .send()
        .await?;
    assert_eq!(reply.status(), StatusCode::OK);
    Ok(reply.text().await?)
}


/// The page once it holds the text; the cap is a hang guard only.
async fn body_with(served: &Served, wanted: &str) -> Result<String, TestError> {
    let mut body = alert_body(served).await?;
    let mut attempts = 0;
    while !body.contains(wanted) && attempts < MAX_LOOKS {
        tokio::time::sleep(LOOK_PAUSE).await;
        body = alert_body(served).await?;
        attempts += 1;
    }
    Ok(body)
}


#[tokio::test]
async fn a_served_page_follows_the_table_while_it_runs() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let table_dir = tempdir()?;
    let table = table_dir.path().join("words.yaml");
    put(&table, &words("Start"))?;
    let named = format!("meanings_file: {}\n", table.display());
    let served = serve(settings_with(&dir, &format!("http://{}/", api.address), &named)?).await?;
    assert!(alert_body(&served).await?.contains("<h1>Start</h1>"));
    put(&table, &words("Changed"))?;
    let changed = body_with(&served, "<h1>Changed</h1>").await?;
    assert!(changed.contains("<h1>Changed</h1>") && changed.contains("Changed action."), "{changed}");
    served.handle.graceful_shutdown(None);
    served.serving.await??;
    Ok(())
}


#[tokio::test]
async fn a_table_broken_or_out_of_reach_at_the_start_hides_no_alert() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let broken = dir.path().join("words.yaml");
    put(&broken, "broken")?;
    for table in [broken, dir.path().join("absent").join("words.yaml")] {
        let named = format!("meanings_file: {}\n", table.display());
        let served = serve(settings_with(&dir, &format!("http://{}/", api.address), &named)?).await?;
        let body = alert_body(&served).await?;
        assert!(
            body.contains("<h1>Brute force</h1>") && body.contains("ev-1") && !body.contains("What it means"),
            "{body}"
        );
        served.handle.graceful_shutdown(None);
        served.serving.await??;
        let audit = fs::read_to_string(dir.path().join("audit.log"))?;
        assert!(audit.contains(&table.display().to_string()), "{audit}");
    }
    Ok(())
}


#[tokio::test]
async fn settings_that_cannot_be_watched_are_an_error_without_a_table() -> TestResult {
    let dir = tempdir()?;
    let running = open_running(&settings_with(&dir, "http://127.0.0.1:1/", "")?)?;
    let config = load_web_config(&dir.path().join("web-ui.yaml"))?;
    let gone = dir.path().join("absent").join("web-ui.yaml");
    assert!(watch_settings(&running.engine, &gone, &config).is_err());
    let named = WebConfig {
        meanings_file: Some(dir.path().join("absent").join("words.yaml")),
        ..config
    };
    assert!(watch_settings(&running.engine, &gone, &named).is_err());
    assert!(watch_settings(&running.engine, &dir.path().join("web-ui.yaml"), &named).is_ok());
    let with_origin = WebConfig {
        public_origin_file: Some(dir.path().join("absent").join("origin.yaml")),
        ..named
    };
    assert!(watch_settings(&running.engine, &gone, &with_origin).is_err());
    Ok(())
}


fn origin_text(host: &str) -> String {
    format!("public_origin: https://{host}\n")
}


fn origin_in(state: &WebState) -> Option<String> {
    state.public_origin.load().as_ref().clone()
}


/// The policy that this router, made before the reloads, gives the address of the terminal.
async fn terminal_policy_of(router: &Router) -> Result<String, TestError> {
    let request = Request::builder().uri("/terminal/open").body(Body::empty())?;
    let response = tower::ServiceExt::oneshot(router.clone(), request).await?;
    let policy = response.headers().get("content-security-policy").ok_or("no policy")?;
    Ok(policy.to_str()?.to_owned())
}


/// The refusals of the origin's file in the audit of a rig.
fn origin_refusals(dir: &TempDir) -> Result<usize, TestError> {
    Ok(fs::read_to_string(dir.path().join("audit.log"))?
        .lines()
        .filter(|entry| entry.contains("origin.yaml") && entry.contains(r#""outcome":"denied""#))
        .count())
}


#[tokio::test]
async fn a_reload_reads_the_origin_again_and_keeps_the_last_good_one() -> TestResult {
    let dir = tempdir()?;
    let origin = dir.path().join("origin.yaml");
    let named = format!("public_origin_file: {}\n", origin.display());
    put(&origin, &origin_text("first.example"))?;
    let running = open_running(&settings_with(&dir, "http://127.0.0.1:1/", &named)?)?;
    assert_eq!(terminal_words(&running.state), TERMINAL_OFF);
    let router = build_router(Arc::clone(&running.state));
    assert_eq!(terminal_policy_of(&router).await?, CSP);
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(terminal_policy_of(&router).await?, policy_for("wss://first.example"));
    assert_eq!(origin_in(&running.state).as_deref(), Some("https://first.example"));
    assert_eq!(terminal_words(&running.state), TERMINAL_ON);
    assert_eq!(reload(&running.engine), ReloadOutcome::Unchanged);
    let _held = reserve(&running.state.handles, os_random, "alice", 0)?;
    put(&origin, &origin_text("second.example"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(terminal_policy_of(&router).await?, policy_for("wss://second.example"));
    assert_eq!(origin_in(&running.state).as_deref(), Some("https://second.example"));
    assert_eq!(running.state.handles.lock().map_err(|_| "poisoned")?.len(), 1);
    assert_eq!(origin_refusals(&dir)?, 0);
    for (refused, broken) in ["", "public_origin: http://third.example\n"].into_iter().enumerate() {
        put(&origin, broken)?;
        assert_eq!(reload(&running.engine), ReloadOutcome::Unchanged);
        assert_eq!(origin_in(&running.state).as_deref(), Some("https://second.example"));
        assert_eq!(terminal_policy_of(&router).await?, policy_for("wss://second.example"));
        assert_eq!(origin_refusals(&dir)?, refused + 1);
    }
    put(&origin, &origin_text("third.example"))?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(origin_in(&running.state).as_deref(), Some("https://third.example"));
    settings_with(&dir, "http://127.0.0.1:1/", "")?;
    assert!(matches!(reload(&running.engine), ReloadOutcome::Applied { .. }));
    assert_eq!(origin_in(&running.state), None);
    assert_eq!(terminal_policy_of(&router).await?, CSP);
    Ok(())
}


async fn status_of(served: &Served, path: &str) -> Result<StatusCode, TestError> {
    Ok(served.client.get(format!("http://{}{path}", served.address)).send().await?.status())
}


/// The status once it is the wanted one; the cap is a hang guard only.
async fn status_until(served: &Served, path: &str, wanted: StatusCode) -> Result<StatusCode, TestError> {
    let mut status = status_of(served, path).await?;
    let mut attempts = 0;
    while status != wanted && attempts < MAX_LOOKS {
        tokio::time::sleep(LOOK_PAUSE).await;
        status = status_of(served, path).await?;
        attempts += 1;
    }
    Ok(status)
}


#[tokio::test]
async fn an_origin_out_of_reach_at_the_start_stops_neither_the_service_nor_its_reloads() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let base = format!("http://{}/", api.address);
    for (origin_at, words_at, left_out) in [
        ("origin.yaml", None, 0),
        ("absent/origin.yaml", None, 1),
        ("absent/origin.yaml", Some("words.yaml"), 1),
        ("absent/origin.yaml", Some("gone/words.yaml"), 1 + 1),
    ] {
        let dir = tempdir()?;
        put(&dir.path().join("words.yaml"), &words("Start"))?;
        let words_line = words_at.map_or_else(String::new, |at| format!("meanings_file: {}\n", dir.path().join(at).display()));
        let extra = format!("public_origin_file: {}\n{words_line}", dir.path().join(origin_at).display());
        let buffer = LogBuffer::default();
        let guard = capture_logs(&buffer);
        let served = serve(settings_with(&dir, &base, &extra)?).await?;
        drop(guard);
        let logs = logged_text(&buffer);
        assert_eq!(status_of(&served, "/health").await?, StatusCode::OK);
        assert!(logs.contains(TERMINAL_OFF) && !logs.contains(TERMINAL_ON), "{logs}");
        assert_eq!(logs.matches("the public origin is refused, the terminal stays off").count(), 1, "{logs}");
        assert_eq!(logs.matches("is left out").count(), left_out, "{logs}");
        assert_eq!(origin_refusals(&dir)?, 1);
        assert_eq!(status_of(&served, "/passkey.js").await?, StatusCode::NOT_FOUND);
        settings_with(&dir, &base, &format!("{extra}login: passkey\n"))?;
        assert_eq!(status_until(&served, "/passkey.js", StatusCode::OK).await?, StatusCode::OK, "{origin_at}");
        served.handle.graceful_shutdown(None);
        served.serving.await??;
    }
    Ok(())
}


#[tokio::test]
async fn a_served_terminal_is_on_with_a_good_origin_and_follows_its_file() -> TestResult {
    let api = start_stub(Mode::Normal).await?;
    let dir = tempdir()?;
    let origin_dir = tempdir()?;
    let origin = origin_dir.path().join("origin.yaml");
    put(&origin, &origin_text("first.example"))?;
    let named = format!("public_origin_file: {}\n", origin.display());
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    let served = serve(settings_with(&dir, &format!("http://{}/", api.address), &named)?).await?;
    drop(guard);
    let logs = logged_text(&buffer);
    assert!(logs.contains(TERMINAL_ON) && !logs.contains(TERMINAL_OFF), "{logs}");
    assert_eq!(origin_refusals(&dir)?, 0);
    put(&origin, &origin_text("second.example"))?;
    let audit = dir.path().join("audit.log");
    let mut attempts = 0;
    while !fs::read_to_string(&audit)?.contains("+https://second.example") && attempts < MAX_LOOKS {
        tokio::time::sleep(LOOK_PAUSE).await;
        attempts += 1;
    }
    assert!(fs::read_to_string(&audit)?.contains("+https://second.example"));
    served.handle.graceful_shutdown(None);
    served.serving.await??;
    Ok(())
}
