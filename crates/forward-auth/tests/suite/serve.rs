use crate::fixture::{cookie_for, secret, service_text, world, world_with, World, LOGIN, NOW, WIKI};
use crate::types::TestResult;
use core_api::server::{listening_address, new_listener, stop_listener};
use core_api::types::SharedListener;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_config::types::InterruptWait;
use forward_auth::endpoint::WORD_UNAVAILABLE;
use forward_auth::serve::{module_audit, serve_forward_auth, stop_on, unix_now, NOT_OPEN};
use forward_auth::serve_error::ServeError;
use forward_auth::session::COOKIE_NAME;
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;


const STATUS_OK: u16 = 200;


pub const STATUS_FOUND: u16 = 302;


const STATUS_BAD: u16 = 400;


pub const STATUS_FORBIDDEN: u16 = 403;


const STATUS_UNAVAILABLE: u16 = 503;


pub const HANG_GUARD: Duration = Duration::from_secs(60);


pub const RELOAD_POLLS: u32 = 3000;


pub const RELOAD_POLL: Duration = Duration::from_millis(10);


const CLIENT: &str = "for=203.0.113.9";


const NOW_MARGIN: u64 = 100_000_000;


pub const SECOND_KEY: [u8; 32] = [11; 32];


pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}


pub struct Running {
    pub listener: SharedListener,
    pub task: JoinHandle<Result<(), ServeError>>,
    pub address: SocketAddr,
}


pub async fn start(arguments: Vec<String>) -> Result<Running, Box<dyn Error>> {
    let listener = new_listener();
    let running = listener.clone();
    let task = tokio::spawn(async move { serve_forward_auth(&arguments, running, None).await });
    let address = tokio::time::timeout(HANG_GUARD, listening_address(&listener))
        .await?
        .ok_or("the server did not start")?;
    Ok(Running { listener, task, address })
}


pub async fn stop(running: Running) -> Result<(), Box<dyn Error>> {
    stop_listener(&running.listener, None);
    tokio::time::timeout(HANG_GUARD, running.task).await???;
    Ok(())
}


pub async fn send(address: SocketAddr, method: &str, headers: &[(&str, &str)], body: &str) -> Result<Reply, Box<dyn Error>> {
    send_to(address, "/verify", method, headers, body).await
}


pub async fn send_to(address: SocketAddr, path: &str, method: &str, headers: &[(&str, &str)], body: &str) -> Result<Reply, Box<dyn Error>> {
    let mut stream = TcpStream::connect(address).await?;
    let lines: String = headers.iter().map(|(name, value)| format!("{name}: {value}\r\n")).collect();
    let request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{lines}\r\n{body}");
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


pub fn header<'a>(reply: &'a Reply, name: &str) -> Option<&'a str> {
    reply.headers.iter().find(|(found, _)| found == name).map(|(_, value)| value.as_str())
}


pub fn forwarded_headers<'a>(cookie: &'a str, extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    [
        ("Forwarded", CLIENT),
        ("X-Forwarded-Host", WIKI),
        ("X-Forwarded-Uri", "/"),
        ("X-Forwarded-Method", "GET"),
        ("Cookie", cookie),
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .collect()
}


pub fn real_cookie(environment: &World, groups: &[&str]) -> Result<String, Box<dyn Error>> {
    let minted = cookie_for(environment, "alice", groups, WIKI, unix_now())?;
    Ok(format!("{COOKIE_NAME}={minted}"))
}


pub async fn status_until(address: SocketAddr, headers: &[(&str, &str)], wanted: u16) -> Result<u16, Box<dyn Error>> {
    let mut seen = send(address, "GET", headers, "").await?.status;
    let mut polls = 0;
    while seen != wanted && polls < RELOAD_POLLS {
        tokio::time::sleep(RELOAD_POLL).await;
        seen = send(address, "GET", headers, "").await?.status;
        polls += 1;
    }
    Ok(seen)
}


fn audit_records(environment: &World) -> Result<usize, Box<dyn Error>> {
    Ok(fs::read_to_string(environment.dir.path().join("audit.log"))?
        .matches("config.reload")
        .count())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_trusted_forwarder_gets_the_whole_decision_over_the_real_server() -> TestResult {
    let environment = world()?;
    let running = start(environment.arguments.clone()).await?;
    let cookie = real_cookie(&environment, &["staff", "other"])?;
    let allowed = send(running.address, "GET", &forwarded_headers(&cookie, &[]), "").await?;
    assert_eq!(allowed.status, STATUS_OK, "{}", allowed.body);
    assert_eq!(header(&allowed, "remote-user"), Some("alice"));
    assert_eq!(header(&allowed, "remote-groups"), Some("staff"));
    assert_eq!(header(&allowed, "cache-control"), Some("no-store"));
    let head = send(running.address, "HEAD", &forwarded_headers(&cookie, &[]), "").await?;
    assert_eq!(head.status, STATUS_OK);
    let anonymous = send(running.address, "GET", &forwarded_headers("a=b", &[]), "").await?;
    assert_eq!(anonymous.status, STATUS_FOUND);
    let wanted = format!("{LOGIN}?rd=https%3A%2F%2Fwiki%2Eexample%2Eorg%2F&sb=");
    assert!(header(&anonymous, "location").is_some_and(|found| found.starts_with(&wanted)));
    let posted = send(running.address, "POST", &forwarded_headers(&cookie, &[]), "").await?;
    assert_ne!(posted.status, STATUS_OK);
    assert!(header(&posted, "remote-user").is_none());
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn the_client_address_is_the_forwarded_for_of_a_trusted_peer_and_nothing_else() -> TestResult {
    let environment = world()?;
    let running = start(environment.arguments.clone()).await?;
    let cookie = real_cookie(&environment, &["staff"])?;
    let without: Vec<(&str, &str)> = forwarded_headers(&cookie, &[])
        .into_iter()
        .filter(|(name, _)| *name != "Forwarded")
        .collect();
    assert_eq!(send(running.address, "GET", &without, "").await?.status, STATUS_BAD);
    let twice = send(
        running.address,
        "GET",
        &forwarded_headers(&cookie, &[("Forwarded", "for=203.0.113.10")]),
        "",
    )
    .await?;
    assert_eq!(twice.status, STATUS_BAD);
    let only_xff: Vec<(&str, &str)> = without.iter().copied().chain([("X-Forwarded-For", "203.0.113.9")]).collect();
    assert_eq!(send(running.address, "GET", &only_xff, "").await?.status, STATUS_BAD);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_is_not_a_trusted_forwarder_gets_a_403_with_every_header_set() -> TestResult {
    let environment = world_with("10.9.0.1")?;
    let running = start(environment.arguments.clone()).await?;
    let cookie = real_cookie(&environment, &["staff"])?;
    let reply = send(running.address, "GET", &forwarded_headers(&cookie, &[]), "").await?;
    assert_eq!(reply.status, STATUS_FORBIDDEN);
    assert!(header(&reply, "remote-user").is_none());
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_request_with_a_body_is_refused_with_400() -> TestResult {
    let environment = world()?;
    let running = start(environment.arguments.clone()).await?;
    let cookie = real_cookie(&environment, &["staff"])?;
    let with_length = forwarded_headers(&cookie, &[("Content-Length", "5")]);
    assert_eq!(send(running.address, "GET", &with_length, "hello").await?.status, STATUS_BAD);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn the_rights_file_reloads_live_and_a_bad_file_keeps_the_old_rights() -> TestResult {
    let environment = world()?;
    let running = start(environment.arguments.clone()).await?;
    let cookie = real_cookie(&environment, &["staff"])?;
    let headers = forwarded_headers(&cookie, &[]);
    assert_eq!(send(running.address, "GET", &headers, "").await?.status, STATUS_OK);
    let before = audit_records(&environment)?;
    fs::write(&environment.rights_file, "services: [")?;
    let mut records = before;
    let mut polls = 0;
    while records <= before && polls < RELOAD_POLLS {
        tokio::time::sleep(RELOAD_POLL).await;
        records = audit_records(&environment)?;
        polls += 1;
    }
    assert!(records > before, "no refusal record");
    assert_eq!(send(running.address, "GET", &headers, "").await?.status, STATUS_OK);
    fs::write(
        &environment.rights_file,
        "services:\n  - name: wiki\n    hosts:\n      - wiki.example.org\n    groups:\n      - admins\n",
    )?;
    assert_eq!(status_until(running.address, &headers, STATUS_FORBIDDEN).await?, STATUS_FORBIDDEN);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_session_key_ends_the_old_sessions_live() -> TestResult {
    let environment = world()?;
    let running = start(environment.arguments.clone()).await?;
    let cookie = real_cookie(&environment, &["staff"])?;
    let headers = forwarded_headers(&cookie, &[]);
    assert_eq!(send(running.address, "GET", &headers, "").await?.status, STATUS_OK);
    fs::remove_file(&environment.key_file)?;
    secret(&environment.key_file, &SECOND_KEY)?;
    assert_eq!(status_until(running.address, &headers, STATUS_FOUND).await?, STATUS_FOUND);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_rights_or_key_file_that_never_loaded_answers_503_to_everything() -> TestResult {
    let no_rights = world()?;
    let cookie = real_cookie(&no_rights, &["staff"])?;
    fs::write(&no_rights.rights_file, "services: [")?;
    let running = start(no_rights.arguments.clone()).await?;
    let reply = send(running.address, "GET", &forwarded_headers(&cookie, &[]), "").await?;
    assert_eq!(reply.status, STATUS_UNAVAILABLE);
    assert!(header(&reply, "remote-user").is_none());
    assert_eq!(header(&reply, "cache-control"), Some("no-store"));
    stop(running).await?;
    let no_keys = world()?;
    let cookie_for_keys = real_cookie(&no_keys, &["staff"])?;
    secret(&no_keys.key_file, b"short")?;
    let second = start(no_keys.arguments.clone()).await?;
    assert_eq!(
        send(second.address, "GET", &forwarded_headers(&cookie_for_keys, &[]), "").await?.status,
        STATUS_UNAVAILABLE
    );
    assert_eq!(WORD_UNAVAILABLE, "unavailable");
    stop(second).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_bad_command_line_or_file_stops_the_service_with_a_named_error() -> TestResult {
    let environment = world()?;
    let usage = serve_forward_auth(&[], new_listener(), None).await;
    assert!(matches!(usage, Err(ServeError::Usage)));
    let service_name = environment.service_file.display().to_string();
    let missing_module = serve_forward_auth(&["/nonexistent/module.yaml".to_owned(), service_name], new_listener(), None).await;
    assert!(matches!(missing_module, Err(ServeError::Settings(_))));
    let module_name = environment.module_file.display().to_string();
    let missing_service = serve_forward_auth(&[module_name, "/nonexistent/service.yaml".to_owned()], new_listener(), None).await;
    assert!(matches!(missing_service, Err(ServeError::Settings(_))));
    fs::write(&environment.service_file, format!("{}extra: 1\n", service_text(environment.dir.path())))?;
    let bad_service = serve_forward_auth(&environment.arguments, new_listener(), None).await;
    assert!(matches!(bad_service, Err(ServeError::Settings(_))));
    Ok(())
}


#[test]
fn the_module_audit_is_an_error_until_the_log_is_open_and_the_clock_is_real() -> TestResult {
    let audit = module_audit(new_listener());
    let entry = NewEntry {
        timestamp: time::OffsetDateTime::UNIX_EPOCH,
        module: "forward-auth".to_owned(),
        request_id: "r".to_owned(),
        justification: None,
        tenant: "default".to_owned(),
        actor: Actor {
            id: "forward-auth".to_owned(),
            kind: ActorKind::System,
        },
        action: "config.reload".to_owned(),
        target: "x".to_owned(),
        outcome: Outcome::Success,
        parameters: Default::default(),
    };
    assert!(audit(entry).err().is_some_and(|error| error.to_string().contains(NOT_OPEN)));
    assert!(unix_now() > NOW - NOW_MARGIN);
    Ok(())
}


#[tokio::test]
async fn the_listener_stops_once_the_stop_future_resolves() -> TestResult {
    let environment = world()?;
    let running = start(environment.arguments.clone()).await?;
    let stop_future: InterruptWait = Box::pin(async {});
    stop_on(running.listener.clone(), stop_future).await;
    tokio::time::timeout(HANG_GUARD, running.task).await???;
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_rights_file_that_never_loaded_is_applied_live_once_a_good_one_is_written() -> TestResult {
    let environment = world()?;
    let cookie = real_cookie(&environment, &["staff"])?;
    let headers = forwarded_headers(&cookie, &[]);
    let good = fs::read_to_string(&environment.rights_file)?;
    fs::write(&environment.rights_file, "services: [")?;
    let running = start(environment.arguments.clone()).await?;
    assert_eq!(send(running.address, "GET", &headers, "").await?.status, STATUS_UNAVAILABLE);
    fs::write(&environment.rights_file, good)?;
    assert_eq!(status_until(running.address, &headers, STATUS_OK).await?, STATUS_OK);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_key_file_that_never_loaded_is_applied_live_once_a_good_one_is_written() -> TestResult {
    let environment = world()?;
    let cookie = real_cookie(&environment, &["staff"])?;
    let headers = forwarded_headers(&cookie, &[]);
    fs::remove_file(&environment.key_file)?;
    let running = start(environment.arguments.clone()).await?;
    assert_eq!(send(running.address, "GET", &headers, "").await?.status, STATUS_UNAVAILABLE);
    secret(&environment.key_file, &crate::fixture::SESSION_KEY)?;
    assert_eq!(status_until(running.address, &headers, STATUS_OK).await?, STATUS_OK);
    stop(running).await
}


#[tokio::test(flavor = "multi_thread")]
async fn the_exchange_route_is_served_with_its_own_headers_and_refuses_what_it_does_not_know() -> TestResult {
    let environment = world()?;
    let running = start(environment.arguments.clone()).await?;
    let known = [("Forwarded", CLIENT), ("X-Forwarded-Host", WIKI)];
    let unknown = send_to(running.address, "/.ostyr/sso/exchange?code=short", "GET", &known, "").await?;
    assert_eq!(unknown.status, STATUS_BAD);
    let missing = send_to(
        running.address,
        "/.ostyr/sso/exchange?code=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9",
        "GET",
        &known,
        "",
    )
    .await?;
    assert_eq!(missing.status, STATUS_FORBIDDEN);
    assert_eq!(header(&missing, "cache-control"), Some("no-store"));
    assert_eq!(header(&missing, "referrer-policy"), Some("no-referrer"));
    assert_eq!(header(&missing, "x-content-type-options"), Some("nosniff"));
    let direct = send_to(
        running.address,
        "/.ostyr/sso/exchange?code=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyZm9",
        "GET",
        &[("X-Forwarded-Host", WIKI)],
        "",
    )
    .await?;
    assert_eq!(direct.status, STATUS_BAD);
    stop(running).await
}
