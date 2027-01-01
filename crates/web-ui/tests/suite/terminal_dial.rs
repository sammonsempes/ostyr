use crate::flows::{capture_logs, logged_text, LogBuffer};
use crate::harness::LIMITS;
use crate::platform_stub::{
    arrivals, authority, authority_for, start_platform, start_raw, Authority, Platform, Reply, Script, ACCEPT_MARK, GUARD, OPEN,
};
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use core_auth::random::os_random;
use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use secrecy::SecretString;
use std::error::Error;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::PoisonError;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::time::{advance, pause, resume, timeout, Instant};
use tokio_tungstenite::tungstenite::{Error as SocketError, Message};
use web_ui::api::get_case;
use web_ui::client::{build_client, client_tls};
use web_ui::config::load_web_config;
use web_ui::error::{ApiFailure, DialRefusal};
use web_ui::model::{ApiClient, ApiSection, WebState};
use web_ui::server::{apply_pending, new_state, validate_reload};
use web_ui::terminal_dial::{dial, dial_request, socket_config};
use web_ui::types::{PendingRuntime, PlatformSocket};


const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));


const SOURCE_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));


const BEARER: &str = "bearer-5c1d";


const TICKET: &str = "ticket-9e42";


const MARKER: &str = "peer-marker-31";


/// Seconds a real exchange may take on a loaded host.
const PATIENT: u64 = 60;


const HTTP_SECONDS: u64 = 10;


const DEADLINE_SECONDS: u64 = 3;


const SILENCE: Duration = Duration::from_secs(600);


const PAGES: usize = 16;


const PAGE_COUNT: u32 = 16;


const WIRE_BYTES: usize = 65_537;


const READ_BYTES: usize = 16_384;


const WRITE_BYTES: usize = 65_536;


const WRITE_MAX_BYTES: usize = 262_144;


const FRAGMENT_BYTES: usize = 40_000;


const DIALS: usize = 2;


const FIRST: &[u8] = b"first";


const FIRST_LENGTH: u8 = 5;


const BINARY_FINAL: u8 = 0x82;


const BINARY_OPEN: u8 = 0x02;


const CONTINUATION_FINAL: u8 = 0x80;


const LONG_LENGTH: u8 = 127;


const FLOOD_BYTES: usize = 10_485_760;


const CHUNK_BYTES: usize = 65_536;


const CHUNKS: usize = 1_000_000;


const PROXY_CHILD: &str = "WEB_UI_DIAL_CHILD";


const PROXY_CA: &str = "WEB_UI_DIAL_CA";


const GOOD_HEAD: &str = "HTTP/1.1 101 Switching Protocols\r\nconnection: upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: {accept}\r\n\r\n";


struct Side {
    dir: TempDir,
    state: WebState,
}


fn client_of(ca: &Path, base: &str, seconds: u64) -> Result<ApiClient, TestError> {
    Ok(build_client(&ApiSection {
        base_url: base.to_owned(),
        ca: Some(ca.to_path_buf()),
        timeout_seconds: seconds,
        max_connections: PAGES,
    })?)
}


fn state_of(client: ApiClient) -> WebState {
    new_state(client, LIMITS, Box::new(|| 0), Box::new(|| 0), os_random)
}


fn side(ca_pem: &str, base: &str, seconds: u64) -> Result<Side, TestError> {
    let dir = tempdir()?;
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, ca_pem)?;
    let state = state_of(client_of(&ca, base, seconds)?);
    Ok(Side { dir, state })
}


async fn dial_from(state: &WebState, source: IpAddr) -> Result<PlatformSocket, DialRefusal> {
    dial(state, source, &SecretString::from(BEARER), SecretString::from(TICKET)).await
}


async fn dial_once(state: &WebState) -> Result<PlatformSocket, DialRefusal> {
    dial_from(state, SOURCE).await
}


async fn refusal(state: &WebState) -> Result<DialRefusal, TestError> {
    Ok(timeout(GUARD, dial_once(state)).await?.err().ok_or("a socket was opened")?)
}


async fn next(socket: &mut PlatformSocket) -> Result<Result<Message, SocketError>, TestError> {
    Ok(timeout(GUARD, socket.next()).await?.ok_or("the socket ended")?)
}


async fn echoes(socket: &mut PlatformSocket, text: &'static [u8]) -> TestResult {
    socket.send(Message::binary(text)).await?;
    assert_eq!(next(socket).await??, Message::binary(text));
    Ok(())
}


fn requests(platform: &Platform) -> usize {
    platform.watch.seen.lock().unwrap_or_else(PoisonError::into_inner).len()
}


fn untouched(listener: &TcpListener) -> bool {
    listener.accept().is_err_and(|error| error.kind() == ErrorKind::WouldBlock)
}


fn quiet_listener() -> Result<TcpListener, TestError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}


fn head(extra: &str) -> String {
    GOOD_HEAD.replace("\r\n\r\n", &format!("\r\n{extra}\r\n\r\n"))
}


fn script(head_text: &str) -> Script {
    Script {
        head: head_text.to_owned(),
        ..Script::default()
    }
}


fn long_frame(first: u8, announced: usize, payload: usize) -> Result<Vec<u8>, TestError> {
    let mut frame = vec![first, LONG_LENGTH];
    frame.extend_from_slice(&u64::try_from(announced)?.to_be_bytes());
    frame.extend(std::iter::repeat_n(b'x', payload));
    Ok(frame)
}


async fn raw_side(authority: &Authority, played: Script) -> Result<(Side, crate::platform_stub::Raw), TestError> {
    let raw = start_raw(authority, played)?;
    Ok((side(&authority.ca_pem, &raw.base, PATIENT)?, raw))
}


#[tokio::test]
async fn the_platform_gets_exactly_the_promised_headers() -> TestResult {
    let trust = authority()?;
    let platform = start_platform(&trust, Reply::Echo, OPEN, OPEN)?;
    let caller = side(&trust.ca_pem, &platform.base, PATIENT)?;
    let mut first = dial_once(&caller.state).await?;
    echoes(&mut first, b"typed").await?;
    let mut second = dial_from(&caller.state, SOURCE_V6).await?;
    echoes(&mut second, b"again").await?;
    let seen = platform.watch.seen.lock().unwrap_or_else(PoisonError::into_inner);
    let host = platform.base.trim_start_matches("https://").trim_end_matches('/').to_owned();
    let bearer = format!("Bearer {BEARER}");
    let shown = seen
        .iter()
        .map(|request| {
            let mut pairs = request
                .headers
                .iter()
                .filter(|(name, _value)| *name != "sec-websocket-key")
                .map(|(name, value)| (name.as_str(), value.as_bytes()))
                .collect::<Vec<_>>();
            pairs.sort_unstable();
            (request.target.as_str(), pairs)
        })
        .collect::<Vec<_>>();
    let expected = |forwarded: &'static str| {
        (
            "/terminal/ws",
            vec![
                ("accept", b"*/*".as_slice()),
                ("authorization", bearer.as_bytes()),
                ("connection", b"Upgrade".as_slice()),
                ("forwarded", forwarded.as_bytes()),
                ("host", host.as_bytes()),
                ("sec-websocket-version", b"13".as_slice()),
                ("upgrade", b"websocket".as_slice()),
                ("x-ostyr-terminal-ticket", TICKET.as_bytes()),
            ],
        )
    };
    assert_eq!(shown, vec![expected("for=192.0.2.7"), expected("for=\"[2001:db8::7]\"")]);
    let keys = seen
        .iter()
        .map(|request| request.headers.get_all("sec-websocket-key").iter().collect::<Vec<_>>())
        .collect::<Vec<_>>();
    assert!(keys.iter().all(|sent| sent.len() == 1), "one key in each request");
    assert_ne!(keys.first(), keys.last(), "a fresh key for each dial");
    Ok(())
}


#[test]
fn the_bearer_and_the_ticket_are_marked_sensitive() -> TestResult {
    let caller = side(&authority()?.ca_pem, "https://127.0.0.1:1/", PATIENT)?;
    let client = caller.state.api.load_full();
    let asked = dial_request(&client, SOURCE, &SecretString::from(BEARER), SecretString::from(TICKET), "key").map_err(|fault| fault.class)?;
    let sealed = asked.build()?;
    let hidden = sealed
        .headers()
        .iter()
        .filter(|(_name, value)| value.is_sensitive())
        .map(|(name, _value)| name.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(hidden, ["authorization", "x-ostyr-terminal-ticket"].into());
    Ok(())
}


#[tokio::test]
async fn two_dials_are_two_connections() -> TestResult {
    let trust = authority()?;
    let platform = start_platform(&trust, Reply::Echo, OPEN, OPEN)?;
    let caller = side(&trust.ca_pem, &platform.base, PATIENT)?;
    let mut first = dial_once(&caller.state).await?;
    first.close(None).await?;
    drop(first);
    let mut second = dial_once(&caller.state).await?;
    echoes(&mut second, b"second").await?;
    let seen = platform.watch.seen.lock().unwrap_or_else(PoisonError::into_inner);
    let peers = seen.iter().map(|request| request.peer).collect::<std::collections::BTreeSet<_>>();
    assert_eq!((seen.len(), peers.len()), (DIALS, DIALS));
    Ok(())
}


#[tokio::test]
async fn a_socket_lives_past_the_deadline_of_its_dial() -> TestResult {
    let trust = authority()?;
    let platform = start_platform(&trust, Reply::Echo, OPEN, OPEN)?;
    let caller = side(&trust.ca_pem, &platform.base, PATIENT)?;
    let mut socket = dial_once(&caller.state).await?;
    pause();
    advance(SILENCE).await;
    resume();
    echoes(&mut socket, b"still here").await
}


#[tokio::test]
async fn a_server_of_another_ca_gets_neither_the_bearer_nor_the_ticket() -> TestResult {
    let trust = authority()?;
    let other = authority()?;
    let platform = start_platform(&other, Reply::Echo, OPEN, OPEN)?;
    let caller = side(&trust.ca_pem, &platform.base, PATIENT)?;
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    assert_eq!(refusal(&caller.state).await?, DialRefusal::Broken);
    drop(guard);
    assert_eq!(requests(&platform), 0);
    assert!(logged_text(&buffer).contains("no terminal from the platform: broken (handshake)"));
    Ok(())
}


#[test]
fn the_client_trusts_the_configured_ca_and_nothing_else() -> TestResult {
    let dir = tempdir()?;
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, authority()?.ca_pem)?;
    assert!(format!("{:?}", client_tls(Some(&ca))?).contains("(1 roots)"));
    assert!(format!("{:?}", client_tls(None)?).contains("(0 roots)"));
    Ok(())
}


fn reload_to(state: &WebState, dir: &Path, base: &str, ca: &Path) -> TestResult {
    let file = dir.join("web-ui.yaml");
    std::fs::write(
        &file,
        format!(
            "listen: 127.0.0.1:0\napi:\n  base_url: {base}\n  timeout_seconds: {PATIENT}\n  ca: {}\naudit_file: {}\n",
            ca.display(),
            dir.join("audit.log").display()
        ),
    )?;
    let config = load_web_config(&file)?;
    let pending = PendingRuntime::default();
    validate_reload(&config, &pending, &config).map_err(|error| error.to_string())?;
    apply_pending(state, &None, &pending);
    Ok(())
}


#[tokio::test]
async fn a_reload_of_the_ca_applies_to_the_next_dial() -> TestResult {
    let before = authority()?;
    let after = authority()?;
    let first = start_platform(&before, Reply::Echo, OPEN, OPEN)?;
    let second = start_platform(&after, Reply::Echo, OPEN, OPEN)?;
    let caller = side(&before.ca_pem, &first.base, PATIENT)?;
    let mut old = dial_once(&caller.state).await?;
    let ca = caller.dir.path().join("after.pem");
    std::fs::write(&ca, &after.ca_pem)?;
    reload_to(&caller.state, caller.dir.path(), &first.base, &ca)?;
    assert_eq!(refusal(&caller.state).await?, DialRefusal::Broken);
    assert_eq!(requests(&first), 1);
    echoes(&mut old, b"the open socket stays").await?;
    reload_to(&caller.state, caller.dir.path(), &second.base, &ca)?;
    echoes(&mut dial_once(&caller.state).await?, b"new").await
}


#[tokio::test]
async fn a_redirect_is_not_followed() -> TestResult {
    let trust = authority()?;
    let elsewhere = quiet_listener()?;
    let target = format!("https://{}/terminal/ws", elsewhere.local_addr()?);
    let platform = start_platform(&trust, Reply::Redirect(target), OPEN, OPEN)?;
    let caller = side(&trust.ca_pem, &platform.base, HTTP_SECONDS)?;
    assert_eq!(refusal(&caller.state).await?, DialRefusal::Broken);
    assert_eq!(requests(&platform), 1);
    assert!(untouched(&elsewhere));
    Ok(())
}


/// The body of the child of the next test; alone it has nothing to do.
#[tokio::test]
async fn proxy_child() -> TestResult {
    let asked = std::env::var(PROXY_CHILD).ok().zip(std::env::var_os(PROXY_CA));
    let refused = match asked {
        Some((base, ca)) => {
            let state = state_of(client_of(Path::new(&ca), &base, HTTP_SECONDS)?);
            dial_once(&state).await.err()
        }
        None => None,
    };
    assert_eq!(refused, None);
    Ok(())
}


#[tokio::test]
async fn no_proxy_of_the_environment_is_used() -> TestResult {
    let trust = authority()?;
    let platform = start_platform(&trust, Reply::Echo, OPEN, OPEN)?;
    let dir = tempdir()?;
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &trust.ca_pem)?;
    let proxy = quiet_listener()?;
    let address = format!("http://{}", proxy.local_addr()?);
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(["--exact", "terminal_dial::proxy_child"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"].iter().for_each(|name| {
        command.env(name, &address);
    });
    command
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env(PROXY_CHILD, &platform.base)
        .env(PROXY_CA, &ca);
    let ended = tokio::task::spawn_blocking(move || command.status()).await??;
    assert!(ended.success());
    assert_eq!(requests(&platform), 1);
    assert!(untouched(&proxy));
    Ok(())
}


#[tokio::test]
async fn only_a_right_101_becomes_a_socket() -> TestResult {
    let trust = authority()?;
    let refused = [
        (GOOD_HEAD.replace("upgrade: websocket\r\n", ""), "upgrade"),
        (GOOD_HEAD.replace("websocket\r\n", "h2c\r\n"), "upgrade"),
        (head("upgrade: websocket"), "upgrade"),
        (GOOD_HEAD.replace(ACCEPT_MARK, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "accept"),
        (GOOD_HEAD.replace("sec-websocket-accept: {accept}\r\n", ""), "accept"),
        (head("sec-websocket-accept: {accept}"), "accept"),
        (head("sec-websocket-protocol: chat"), "protocol"),
        (head("sec-websocket-extensions: permessage-deflate"), "extensions"),
    ];
    for (answer, class) in refused {
        let (caller, _raw) = raw_side(&trust, script(&answer)).await?;
        let buffer = LogBuffer::default();
        let guard = capture_logs(&buffer);
        assert_eq!(refusal(&caller.state).await?, DialRefusal::Broken, "{answer}");
        drop(guard);
        assert!(logged_text(&buffer).contains(&format!("broken ({class})")), "{answer}");
    }
    let (caller, _raw) = raw_side(&trust, script(&GOOD_HEAD.replace("websocket\r\n", "WebSocket\r\n"))).await?;
    assert!(dial_once(&caller.state).await.is_ok());
    Ok(())
}


#[tokio::test]
async fn each_status_has_its_refusal() -> TestResult {
    let trust = authority()?;
    let table = [
        (StatusCode::UNAUTHORIZED, DialRefusal::SignedOut),
        (StatusCode::FORBIDDEN, DialRefusal::Refused),
        (StatusCode::CONFLICT, DialRefusal::Refused),
        (StatusCode::TOO_MANY_REQUESTS, DialRefusal::Busy),
        (StatusCode::SERVICE_UNAVAILABLE, DialRefusal::Unavailable),
        (StatusCode::BAD_REQUEST, DialRefusal::Broken),
        (StatusCode::NOT_FOUND, DialRefusal::Broken),
        (StatusCode::OK, DialRefusal::Broken),
        (StatusCode::INTERNAL_SERVER_ERROR, DialRefusal::Broken),
    ];
    for (status, expected) in table {
        let platform = start_platform(&trust, Reply::Status(status), OPEN, OPEN)?;
        let caller = side(&trust.ca_pem, &platform.base, PATIENT)?;
        assert_eq!(refusal(&caller.state).await?, expected, "{status}");
    }
    Ok(())
}


#[tokio::test]
async fn a_ticket_that_is_no_header_value_is_never_sent() -> TestResult {
    let trust = authority()?;
    let platform = start_platform(&trust, Reply::Echo, OPEN, OPEN)?;
    let caller = side(&trust.ca_pem, &platform.base, PATIENT)?;
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    let refused = dial(&caller.state, SOURCE, &SecretString::from(BEARER), SecretString::from("a\r\nb: c")).await;
    drop(guard);
    assert_eq!(refused.err(), Some(DialRefusal::Broken));
    assert_eq!(requests(&platform), 0);
    assert!(logged_text(&buffer).contains("broken (ticket)"));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_silent_server_is_refused_at_the_deadline_of_the_dial() -> TestResult {
    let trust = authority()?;
    let silent = TcpListener::bind("127.0.0.1:0")?;
    let mut caller = side(&trust.ca_pem, "https://127.0.0.1:1/", HTTP_SECONDS)?;
    let mut client = client_of(
        &caller.dir.path().join("ca.pem"),
        &format!("https://{}/", silent.local_addr()?),
        HTTP_SECONDS,
    )?;
    client.deadline = Duration::from_secs(DEADLINE_SECONDS);
    caller.state = state_of(client);
    let buffer = LogBuffer::default();
    let guard = capture_logs(&buffer);
    let began = Instant::now();
    let refused = dial_once(&caller.state).await.err();
    drop(guard);
    assert_eq!(refused, Some(DialRefusal::Broken));
    assert_eq!(began.elapsed().as_secs(), DEADLINE_SECONDS);
    assert!(logged_text(&buffer).contains("broken (deadline)"));
    Ok(())
}


#[tokio::test]
async fn a_frame_sent_with_the_101_is_delivered() -> TestResult {
    let trust = authority()?;
    let played = Script {
        after: [&[BINARY_FINAL, FIRST_LENGTH], FIRST].concat(),
        ..script(GOOD_HEAD)
    };
    let (caller, _raw) = raw_side(&trust, played).await?;
    let mut socket = dial_once(&caller.state).await?;
    assert_eq!(next(&mut socket).await??, Message::binary(FIRST));
    Ok(())
}


#[tokio::test]
async fn a_message_of_the_platforms_size_passes() -> TestResult {
    let trust = authority()?;
    let played = Script {
        after: long_frame(BINARY_FINAL, WIRE_BYTES, WIRE_BYTES)?,
        ..script(GOOD_HEAD)
    };
    let (caller, _raw) = raw_side(&trust, played).await?;
    let mut socket = dial_once(&caller.state).await?;
    assert_eq!(next(&mut socket).await??.len(), WIRE_BYTES);
    Ok(())
}


#[tokio::test]
async fn an_oversized_frame_or_message_ends_the_socket() -> TestResult {
    let trust = authority()?;
    let announced = long_frame(BINARY_FINAL, WIRE_BYTES + 1, 0)?;
    let fragments = [
        long_frame(BINARY_OPEN, FRAGMENT_BYTES, FRAGMENT_BYTES)?,
        long_frame(CONTINUATION_FINAL, FRAGMENT_BYTES, FRAGMENT_BYTES)?,
    ]
    .concat();
    for after in [announced, fragments] {
        let (caller, _raw) = raw_side(&trust, Script { after, ..script(GOOD_HEAD) }).await?;
        let mut socket = dial_once(&caller.state).await?;
        assert!(matches!(next(&mut socket).await?, Err(SocketError::Capacity(_))));
    }
    Ok(())
}


#[test]
fn the_socket_limits_are_those_of_the_platform() -> TestResult {
    let limits = socket_config();
    assert_eq!(limits.max_message_size, Some(WIRE_BYTES));
    assert_eq!(limits.max_frame_size, Some(WIRE_BYTES));
    assert_eq!(limits.read_buffer_size, READ_BYTES);
    assert_eq!(limits.write_buffer_size, WRITE_BYTES);
    assert_eq!(limits.max_write_buffer_size, WRITE_MAX_BYTES);
    assert!(!limits.accept_unmasked_frames);
    Ok(())
}


async fn open_page(client: &ApiClient) -> bool {
    let answer = get_case(client, SOURCE, &SecretString::from(BEARER), "ok-1").await;
    matches!(answer, Err(ApiFailure::NotFound))
}


#[tokio::test]
async fn dials_and_pages_take_nothing_from_each_other() -> TestResult {
    let trust = authority()?;
    let platform = start_platform(&trust, Reply::Echo, 0, 0)?;
    let caller = side(&trust.ca_pem, &platform.base, PATIENT)?;
    let watch = &platform.watch;
    let client = caller.state.api.load_full();
    let pages = join_all((0..PAGES).map(|_page| open_page(&client)));
    let steps = async {
        arrivals(&watch.pages, PAGE_COUNT).await?;
        assert_eq!(client.permits.available_permits(), 0, "every slot of the pages is taken");
        watch.dial_gate.add_permits(1);
        let opened = timeout(GUARD, dial_once(&caller.state)).await?.is_ok();
        watch.page_gate.add_permits(PAGES);
        Ok::<bool, TestError>(opened)
    };
    let (served, opened) = tokio::join!(pages, steps);
    assert!(opened? && served.iter().all(|page| *page));
    arrivals(&watch.dials, 1).await?;
    let late = async {
        arrivals(&watch.dials, 1).await?;
        let held = join_all((0..PAGES).map(|_page| open_page(&client)));
        let release = async {
            let reached = arrivals(&watch.pages, PAGE_COUNT).await.is_ok();
            watch.page_gate.add_permits(PAGES);
            watch.dial_gate.add_permits(1);
            reached
        };
        let (answers, reached) = tokio::join!(held, release);
        Ok::<bool, TestError>(reached && answers.iter().all(|page| *page))
    };
    let (dialled, all) = tokio::join!(dial_once(&caller.state), late);
    assert!(all? && dialled.is_ok());
    Ok(())
}


fn chain(error: &(dyn Error + 'static)) -> String {
    std::iter::successors(Some(error), |inner| (*inner).source())
        .map(|inner| format!("{inner} {inner:?}"))
        .collect::<Vec<_>>()
        .join(" | ")
}


#[tokio::test]
async fn no_text_of_the_platform_and_no_secret_is_told() -> TestResult {
    let trust = authority()?;
    let hostile = authority_for(&format!("{MARKER}.example"))?;
    let answers = [
        (
            &trust,
            format!("HTTP/1.1 500 {MARKER}\r\nx-{MARKER}: {MARKER}\r\ncontent-length: 14\r\n\r\n{MARKER}"),
        ),
        (&trust, format!("HTTP/1.1 {MARKER}\r\n\r\n")),
        (&trust, GOOD_HEAD.replace(ACCEPT_MARK, MARKER)),
        (&trust, head(&format!("sec-websocket-protocol: {MARKER}"))),
        (&hostile, GOOD_HEAD.to_owned()),
    ];
    for (server, answer) in answers {
        let (caller, raw) = raw_side(server, script(&answer)).await?;
        let buffer = LogBuffer::default();
        let guard = capture_logs(&buffer);
        let refused = refusal(&caller.state).await?;
        drop(guard);
        let told = format!("{} {}", logged_text(&buffer), chain(&refused));
        let address = raw.base.trim_start_matches("https://").trim_end_matches('/');
        assert!(told.contains("no terminal from the platform: broken ("), "{told}");
        assert!(
            [MARKER, BEARER, TICKET, address, "terminal/ws"].iter().all(|text| !told.contains(text)),
            "{told}"
        );
    }
    Ok(())
}


#[tokio::test]
async fn hostile_answers_end_the_dial_or_the_socket() -> TestResult {
    let trust = authority()?;
    let endless_head = Script {
        again: (format!("x-pad: {}\r\n", "a".repeat(CHUNK_BYTES)).into_bytes(), CHUNKS),
        ..script("HTTP/1.1 101 Switching Protocols\r\n")
    };
    let endless_body = Script {
        again: (vec![b'a'; CHUNK_BYTES], CHUNKS),
        ..script("HTTP/1.1 200 OK\r\n\r\n")
    };
    for played in [endless_head, endless_body] {
        let (caller, raw) = raw_side(&trust, played).await?;
        assert_eq!(refusal(&caller.state).await?, DialRefusal::Broken);
        assert_eq!(raw.asked.load(Ordering::SeqCst), 1);
        assert_eq!(raw.accepted.load(Ordering::SeqCst), 1);
    }
    let flood = Script {
        after: vec![0; FLOOD_BYTES],
        ..script(GOOD_HEAD)
    };
    let (caller, _raw) = raw_side(&trust, flood).await?;
    let mut socket = dial_once(&caller.state).await?;
    assert!(matches!(next(&mut socket).await?, Err(SocketError::Protocol(_))));
    Ok(())
}
