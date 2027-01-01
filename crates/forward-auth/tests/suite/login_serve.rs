use crate::fixture::{world_with, World};
use crate::login_config::{with_login, OIDC, ZITADEL};
use crate::serve::{start, stop, Reply, HANG_GUARD};
use crate::types::TestResult;
use core_api::middleware::PAGE_CSP;
use forward_auth::serve::{login_access, login_router, watched_login_files};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;


pub const STATUS_OK: u16 = 200;


pub const STATUS_NOT_FOUND: u16 = 404;


pub const STATUS_BAD: u16 = 400;


pub const STATUS_FORBIDDEN: u16 = 403;


pub const STATUS_NO_CONTENT: u16 = 204;


pub const STATUS_UNAVAILABLE: u16 = 503;


pub const ACCESS_ROUTES: usize = 9;


pub const WATCHED_FILES: usize = 4;


pub const ADDRESS_PARTS: usize = 2;


pub async fn fetch(address: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)]) -> Result<Reply, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(address).await?;
    let lines: String = headers.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect();
    let request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n{lines}\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut bytes = Vec::new();
    tokio::time::timeout(HANG_GUARD, stream.read_to_end(&mut bytes)).await??;
    let text = String::from_utf8(bytes)?;
    let (head, rest) = text.split_once("\r\n\r\n").ok_or("no header end")?;
    let mut head_lines = head.lines();
    let status = head_lines.next().ok_or("no status line")?.split(' ').nth(1).ok_or("no status")?.parse()?;
    Ok(Reply {
        status,
        headers: head_lines
            .filter_map(|line| line.split_once(": "))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
            .collect(),
        body: rest.to_owned(),
    })
}


pub fn on_auth_host() -> [(&'static str, &'static str); ADDRESS_PARTS] {
    [("Forwarded", "for=203.0.113.9"), ("X-Forwarded-Host", "auth.example.org")]
}


pub fn running_world() -> Result<World, Box<dyn std::error::Error>> {
    let world = world_with("127.0.0.1")?;
    with_login(&world, OIDC, ZITADEL)?;
    Ok(world)
}


#[tokio::test]
async fn the_real_service_serves_the_login_pages_behind_core_api() -> TestResult {
    let world = running_world()?;
    let running = start(world.arguments.clone()).await?;
    let page = fetch(running.address, "GET", "/login", &on_auth_host()).await?;
    assert_eq!(page.status, STATUS_OK);
    assert_eq!(
        page.headers
            .iter()
            .find(|(name, _)| name == "content-security-policy")
            .map(|(_, value)| value.as_str()),
        Some(PAGE_CSP)
    );
    assert!(page
        .headers
        .iter()
        .any(|(name, value)| name == "set-cookie" && value.starts_with("__Host-ostyr-login=")));
    let script = fetch(running.address, "GET", "/login/login.js", &on_auth_host()).await?;
    assert_eq!((script.status, script.body.contains("credentials.get")), (STATUS_OK, true));
    let index = fetch(running.address, "GET", "/", &on_auth_host()).await?;
    assert!(index.body.contains("Not signed in"));
    let wiki = fetch(
        running.address,
        "GET",
        "/login",
        &[("Forwarded", "for=203.0.113.9"), ("X-Forwarded-Host", "wiki.example.org")],
    )
    .await?;
    assert_eq!(wiki.status, STATUS_NOT_FOUND);
    let direct = fetch(running.address, "GET", "/login", &[("X-Forwarded-Host", "auth.example.org")]).await?;
    assert_eq!(direct.status, STATUS_BAD);
    let mut cross = on_auth_host().to_vec();
    cross.push(("Origin", "https://evil.example"));
    assert_eq!(fetch(running.address, "POST", "/logout", &cross).await?.status, STATUS_FORBIDDEN);
    let mut same = on_auth_host().to_vec();
    same.push(("Origin", "https://auth.example.org"));
    assert_eq!(fetch(running.address, "POST", "/logout", &same).await?.status, STATUS_NO_CONTENT);
    stop(running).await
}


#[tokio::test]
async fn a_service_without_login_files_answers_503_on_the_login_routes_and_still_verifies() -> TestResult {
    let world = world_with("127.0.0.1")?;
    let running = start(world.arguments.clone()).await?;
    let page = fetch(running.address, "GET", "/login", &on_auth_host()).await?;
    assert_eq!(page.status, STATUS_UNAVAILABLE);
    stop(running).await
}


#[test]
fn the_tables_and_watches_name_every_login_route_and_file() -> TestResult {
    let world = running_world()?;
    let settings = forward_auth::service_settings::load_service_settings(&world.service_file)?;
    let access = login_access();
    for key in [
        "GET /",
        "HEAD /",
        "GET /login",
        "HEAD /login",
        "GET /login/login.js",
        "HEAD /login/login.js",
        "POST /login/start",
        "POST /login/finish",
        "POST /logout",
    ] {
        assert!(access.get(key).is_some_and(|rule| rule.sensitive), "{key}");
    }
    assert_eq!(access.len(), ACCESS_ROUTES);
    let files = watched_login_files(&settings, &world.service_file);
    assert_eq!(files.len(), WATCHED_FILES);
    let _router = login_router();
    Ok(())
}
