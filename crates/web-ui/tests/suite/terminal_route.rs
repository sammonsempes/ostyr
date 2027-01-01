use crate::flows::{capture_logs, logged_text, LogBuffer};
use crate::harness::LIMITS;
use crate::logging::ANCHOR;
use crate::platform_stub::{authority, start_platform, Platform, Reply, OPEN};
use crate::relay_types::Socket;
use crate::types::{TestError, TestResult};
use axum::http::StatusCode;
use axum::Extension;
use core_auth::random::os_random;
use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use secrecy::SecretString;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, PoisonError};
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::yield_now;
use tokio::time::advance;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use web_ui::client::build_client;
use web_ui::error::DialRefusal;
use web_ui::model::ApiSection;
use web_ui::routes::build_router;
use web_ui::server::new_state;
use web_ui::session::{create_session, drop_session, session_key, session_lives};
use web_ui::terminal::{admit_relay, fill, reserve};
use web_ui::terminal_route::dial_status;
use web_ui::types::SharedWeb;


/// Turns of the runtime a wait may take: a hang guard. A waiting test keeps the runtime busy, so its paused clock never moves by itself.
const TURNS: usize = 30_000_000;


const LINK_BYTES: usize = 65_536;


/// Too narrow for the head of a 101: the server cannot finish it until the browser reads.
const NARROW_BYTES: usize = 64;


const HEAD_BYTES: usize = 4_096;


const API_SECONDS: u64 = 60;


const API_CONNECTIONS: usize = 4;


const UPGRADE_LIMIT: Duration = Duration::from_secs(10);


/// Enough for a timer that is due to be seen in the log.
const TIMER_TURNS: usize = 100;


const MOMENT: Duration = Duration::from_millis(1);


const WATCH_PERIOD: Duration = Duration::from_secs(15);


const HANDLE_LIFE: u64 = 25;


const SESSION_LIFE: u64 = 100;


const ORIGIN: &str = "https://ostyr.example:9443";


const BEARER: &str = "bearer-77ab";


const TICKET: &str = "ticket-3f0c";


const SESSION_ID: &str = "0123456789abcdef0123456789abcdef";


const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));


/// Each source is this address plus its number.
const SOURCE_NETWORK: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 0);


const FORWARDED_SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));


const REFUSED_BODY: &str = "{\"error\":\"refused\"}";


const UPGRADE_HEADERS: &str =
    "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";


const USER_CLOSE: &[u8] = &[2];


const TYPED: &[u8] = b"\0typed-marker-60";


const SESSION_ENDED: &[u8] = &[3, 0x81];


const DATA_CAP: usize = 65_536;


/// The tag and one byte more than a message may carry.
const OVER_CAP: usize = DATA_CAP + 2;


const BAD_ORIGINS: usize = 15;


const AT_ONCE: usize = 50;


const SOURCES: u8 = 8;


const SESSIONS_OF_A_SOURCE: usize = 4;


const RELAYS_OF_A_SESSION: usize = 2;


const RELAYS: usize = 64;


const PINGS: usize = 20_000;


const PING_BYTES: usize = 100;


/// A last binary frame, masked, with its size in eight bytes.
const MASKED_LONG_FRAME: [u8; 2] = [0x82, 0xff];


const NO_MASK: [u8; 4] = [0; 4];


struct Rig {
    _dir: TempDir,
    state: SharedWeb,
    platform: Platform,
    now: Arc<AtomicU64>,
}


/// One signed-in browser.
struct User {
    cookie: String,
    key: String,
}


struct Ask {
    method: &'static str,
    query: Option<String>,
    cookie: Option<String>,
    origins: Vec<String>,
    headers: String,
    source: IpAddr,
    link: usize,
}


fn rig(reply: Reply, dial_gate: usize) -> Result<Rig, TestError> {
    LazyLock::force(&ANCHOR);
    let trust = authority()?;
    let platform = start_platform(&trust, reply, dial_gate, OPEN)?;
    let dir = tempdir()?;
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, &trust.ca_pem)?;
    let client = build_client(&ApiSection {
        base_url: platform.base.clone(),
        ca: Some(ca),
        timeout_seconds: API_SECONDS,
        max_connections: API_CONNECTIONS,
    })?;
    let now = Arc::new(AtomicU64::new(0));
    let clock = Arc::clone(&now);
    let state = Arc::new(new_state(
        client,
        LIMITS,
        Box::new(move || clock.load(Ordering::SeqCst)),
        Box::new(|| 0),
        os_random,
    ));
    state.public_origin.store(Arc::new(Some(ORIGIN.to_owned())));
    Ok(Rig {
        _dir: dir,
        state,
        platform,
        now,
    })
}


fn sign_in(rig: &Rig, name: &str) -> Result<User, TestError> {
    let id = create_session(&rig.state, name, SecretString::from(BEARER))?.id;
    Ok(User {
        cookie: format!("__Host-ostyr_session={id}"),
        key: session_key(&id),
    })
}


fn handle_for(rig: &Rig, user: &User, session_id: &str) -> Result<String, TestError> {
    let now = rig.now.load(Ordering::SeqCst);
    let guard = reserve(&rig.state.handles, os_random, &user.key, now)?;
    Ok(fill(guard, SecretString::from(TICKET), session_id.to_owned(), now)?)
}


fn good_handle(rig: &Rig, user: &User) -> Result<String, TestError> {
    handle_for(rig, user, SESSION_ID)
}


fn ask(user: &User, handle: &str) -> Ask {
    Ask {
        method: "GET",
        query: Some(format!("handle={handle}")),
        cookie: Some(user.cookie.clone()),
        origins: vec![ORIGIN.to_owned()],
        headers: UPGRADE_HEADERS.to_owned(),
        source: SOURCE,
        link: LINK_BYTES,
    }
}


/// Runs `work` with the clock stopped: the turns taken meanwhile keep the runtime from moving it.
async fn steady<Work: Future>(work: Work) -> Result<Work::Output, TestError> {
    tokio::select! {
        done = work => Ok(done),
        () = spin() => Err("nothing came".into()),
    }
}


async fn spin() {
    for _turn in 0..TURNS {
        yield_now().await;
    }
}


async fn until(what: &str, reached: impl Fn() -> bool) -> TestResult {
    let mut turns = 0;
    while !reached() && turns < TURNS {
        yield_now().await;
        turns += 1;
    }
    assert!(reached(), "{what}");
    Ok(())
}


fn seats(rig: &Rig) -> usize {
    rig.state.relays.lock().unwrap_or_else(PoisonError::into_inner).seats.len()
}


fn handles(rig: &Rig) -> usize {
    rig.state.handles.lock().unwrap_or_else(PoisonError::into_inner).len()
}


fn dials(rig: &Rig) -> usize {
    rig.platform.watch.seen.lock().unwrap_or_else(PoisonError::into_inner).len()
}


fn heard(rig: &Rig) -> Vec<Vec<u8>> {
    rig.platform.watch.heard.lock().unwrap_or_else(PoisonError::into_inner).clone()
}


fn ended(rig: &Rig) -> usize {
    rig.platform.watch.ends.available_permits()
}


/// Sends the request of a browser to the production router, over a link in memory.
async fn knock(rig: &Rig, asked: &Ask) -> Result<DuplexStream, TestError> {
    let router = build_router(Arc::clone(&rig.state)).layer(Extension(axum::extract::ConnectInfo(SocketAddr::new(asked.source, 1))));
    let (mut browser, server) = duplex(asked.link);
    tokio::spawn(
        http1::Builder::new()
            .serve_connection(TokioIo::new(server), TowerToHyperService::new(router))
            .with_upgrades(),
    );
    let query = asked.query.as_ref().map_or_else(String::new, |text| format!("?{text}"));
    let cookie = asked.cookie.as_ref().map_or_else(String::new, |value| format!("Cookie: {value}\r\n"));
    let origins = asked.origins.iter().map(|value| format!("Origin: {value}\r\n")).collect::<String>();
    let head = format!(
        "{} /terminal/ws{query} HTTP/1.1\r\nHost: localhost\r\n{cookie}{origins}{}\r\n",
        asked.method, asked.headers
    );
    steady(browser.write_all(head.as_bytes())).await??;
    Ok(browser)
}


async fn read_head(link: &mut DuplexStream) -> Result<String, TestError> {
    let mut head = Vec::new();
    for _byte in 0..HEAD_BYTES {
        if !head.ends_with(b"\r\n\r\n") {
            head.push(steady(link.read_u8()).await??);
        }
    }
    Ok(String::from_utf8(head)?)
}


fn status_in(head: &str) -> Result<u16, TestError> {
    Ok(head.split(' ').nth(1).ok_or("no status")?.parse()?)
}


/// The status of an answer; a refusal must be the one fixed text.
async fn answer(rig: &Rig, asked: &Ask) -> Result<(u16, DuplexStream), TestError> {
    let mut link = knock(rig, asked).await?;
    let head = read_head(&mut link).await?;
    let status = status_in(&head)?;
    if status != StatusCode::SWITCHING_PROTOCOLS.as_u16() && asked.method == "GET" {
        assert!(head.contains("content-type: application/json\r\n"), "{head}");
        assert!(head.contains("cache-control: no-store\r\n"), "{head}");
        let mut body = vec![0; REFUSED_BODY.len()];
        steady(link.read_exact(&mut body)).await??;
        assert!(head.contains(&format!("content-length: {}\r\n", REFUSED_BODY.len())), "{head}");
        assert_eq!(String::from_utf8(body)?, REFUSED_BODY);
    }
    Ok((status, link))
}


async fn refused(rig: &Rig, asked: &Ask) -> Result<u16, TestError> {
    Ok(answer(rig, asked).await?.0)
}


async fn opened(rig: &Rig, asked: &Ask) -> Result<Socket, TestError> {
    let (status, link) = answer(rig, asked).await?;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS.as_u16());
    Ok(WebSocketStream::from_raw_socket(link, Role::Client, None).await)
}


async fn next(socket: &mut Socket) -> Result<Message, TestError> {
    Ok(steady(socket.next()).await?.ok_or("the socket ended")??)
}


async fn echoes(socket: &mut Socket, bytes: &[u8]) -> TestResult {
    steady(socket.send(Message::binary(bytes.to_vec()))).await??;
    assert!(next(socket).await? == Message::binary(bytes.to_vec()), "{} bytes", bytes.len());
    Ok(())
}


/// The user closes the terminal, then reads to the end of the socket.
async fn leave(mut socket: Socket) -> TestResult {
    steady(socket.send(Message::binary(USER_CLOSE))).await??;
    let _said = steady(socket.collect::<Vec<_>>()).await?;
    Ok(())
}


/// The handle and the places are as before, and the platform saw nothing.
fn nothing_spent(rig: &Rig, what: &str) {
    assert_eq!((handles(rig), seats(rig), dials(rig)), (1, 0, 0), "{what}");
}


#[tokio::test(start_paused = true)]
async fn a_good_browser_types_and_reads_through_the_router() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let handle = good_handle(&rig, &user)?;
    let offer = "Sec-WebSocket-Protocol: xterm\r\nSec-WebSocket-Extensions: permessage-deflate\r\n";
    let asked = Ask {
        headers: format!("{UPGRADE_HEADERS}{offer}"),
        ..ask(&user, &handle)
    };
    let mut link = knock(&rig, &asked).await?;
    let head = read_head(&mut link).await?;
    assert_eq!(status_in(&head)?, StatusCode::SWITCHING_PROTOCOLS.as_u16());
    assert!(
        !head.contains("sec-websocket-protocol") && !head.contains("sec-websocket-extensions"),
        "{head}"
    );
    assert!(head.contains("sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"), "{head}");
    let mut socket = WebSocketStream::from_raw_socket(link, Role::Client, None).await;
    echoes(&mut socket, TYPED).await?;
    echoes(&mut socket, &vec![0; DATA_CAP + 1]).await?;
    assert_eq!((handles(&rig), seats(&rig), dials(&rig)), (0, 1, 1));
    {
        let seen = rig.platform.watch.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let request = seen.first().ok_or("no dial")?;
        assert_eq!(request.target, "/terminal/ws");
        let sent = |name: &str| request.headers.get(name).and_then(|value| value.to_str().ok());
        assert_eq!(sent("authorization"), Some(format!("Bearer {BEARER}").as_str()));
        assert_eq!(sent("x-ostyr-terminal-ticket"), Some(TICKET));
        assert_eq!(sent("forwarded"), Some("for=192.0.2.7"));
        assert_eq!(sent("origin"), None);
    }
    leave(socket).await?;
    until("the place is free after the end", || seats(&rig) == 0).await?;
    until("the platform's side has ended", || ended(&rig) == 1).await?;
    assert_eq!(heard(&rig).last().map(Vec::as_slice), Some(USER_CLOSE));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_message_over_the_cap_ends_the_terminal() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let mut socket = opened(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?;
    let sent = steady(socket.send(Message::binary(vec![0; OVER_CAP]))).await?;
    until("the terminal has ended", || seats(&rig) == 0).await?;
    assert_eq!(heard(&rig), [USER_CLOSE], "{}", sent.is_ok());

    let mut parts = opened(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?;
    let piece = |opcode, last| {
        use tokio_tungstenite::tungstenite::protocol::frame::Frame;
        Message::Frame(Frame::message(vec![0; DATA_CAP], opcode, last))
    };
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};
    let first = steady(parts.send(piece(OpCode::Data(Data::Binary), false))).await?;
    let second = steady(parts.send(piece(OpCode::Data(Data::Continue), true))).await?;
    until("the fragments have ended it", || seats(&rig) == 0).await?;
    assert_eq!(heard(&rig), [USER_CLOSE, USER_CLOSE], "{} {}", first.is_ok(), second.is_ok());
    Ok(())
}


/// The announced size is enough: nothing of the frame is waited for, nor kept.
#[tokio::test(start_paused = true)]
async fn a_frame_announced_over_the_cap_ends_the_terminal_before_its_bytes() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let (status, mut link) = answer(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?;
    assert_eq!(status, StatusCode::SWITCHING_PROTOCOLS.as_u16());
    let announced = u64::try_from(OVER_CAP)?.to_be_bytes();
    let head = [&MASKED_LONG_FRAME[..], &announced[..], &NO_MASK[..]].concat();
    steady(link.write_all(&head)).await??;
    until("the terminal has ended", || seats(&rig) == 0).await?;
    assert_eq!(heard(&rig), [USER_CLOSE]);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn without_a_public_origin_the_route_does_not_exist() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let good = ask(&user, &good_handle(&rig, &user)?);
    rig.state.public_origin.store(Arc::new(None));
    assert_eq!(refused(&rig, &good).await?, StatusCode::NOT_FOUND.as_u16());
    let stranger = Ask { cookie: None, ..good };
    assert_eq!(refused(&rig, &stranger).await?, StatusCode::NOT_FOUND.as_u16());
    nothing_spent(&rig, "off");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn without_a_live_session_nothing_is_judged() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let handle = good_handle(&rig, &user)?;
    let none = Ask {
        cookie: None,
        ..ask(&user, &handle)
    };
    let unknown = Ask {
        cookie: Some("__Host-ostyr_session=unknown".to_owned()),
        ..ask(&user, &handle)
    };
    let foreign = Ask {
        cookie: None,
        origins: vec!["https://evil.example".to_owned()],
        ..ask(&user, "bad")
    };
    for asked in [none, unknown, foreign] {
        assert_eq!(refused(&rig, &asked).await?, StatusCode::UNAUTHORIZED.as_u16());
    }
    nothing_spent(&rig, "no session");
    rig.now.store(SESSION_LIFE, Ordering::SeqCst);
    assert_eq!(refused(&rig, &ask(&user, &handle)).await?, StatusCode::UNAUTHORIZED.as_u16());
    nothing_spent(&rig, "an expired session");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_origin_that_is_not_the_public_one_is_refused_and_spends_nothing() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let handle = good_handle(&rig, &user)?;
    let bad: [&[&str]; BAD_ORIGINS] = [
        &[],
        &[""],
        &["null"],
        &["https://evil.example"],
        &["https://a.ostyr.example:9443"],
        &["https://ostyr.example"],
        &["https://ostyr.example:443"],
        &["https://ostyr.example:94433"],
        &["https://ostyr.example:9443/"],
        &["https://ostyr.example:9443.evil.example"],
        &["http://ostyr.example:9443"],
        &["https://OSTYR.example:9443"],
        &["https://ostyr.example:9443, https://ostyr.example:9443"],
        &[ORIGIN, ORIGIN],
        &[ORIGIN, "https://evil.example"],
    ];
    for origins in bad {
        let asked = Ask {
            origins: origins.iter().map(|value| (*value).to_owned()).collect(),
            ..ask(&user, &handle)
        };
        assert_eq!(refused(&rig, &asked).await?, StatusCode::FORBIDDEN.as_u16(), "{origins:?}");
        nothing_spent(&rig, "a bad origin");
    }
    let evil_first = Ask {
        origins: vec!["https://evil.example".to_owned(), ORIGIN.to_owned()],
        ..ask(&user, "bad")
    };
    assert_eq!(refused(&rig, &evil_first).await?, StatusCode::FORBIDDEN.as_u16(), "before the query");
    let good = ask(&user, &handle);
    rig.state.public_origin.store(Arc::new(Some("https://other.example".to_owned())));
    assert_eq!(refused(&rig, &good).await?, StatusCode::FORBIDDEN.as_u16(), "the origin of this moment");
    rig.state.public_origin.store(Arc::new(Some(ORIGIN.to_owned())));
    echoes(&mut opened(&rig, &good).await?, TYPED).await
}


#[tokio::test(start_paused = true)]
async fn a_query_that_is_not_one_handle_is_refused_and_spends_nothing() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let handle = good_handle(&rig, &user)?;
    let first = handle.bytes().next().ok_or("an empty handle")?;
    let rest = handle.get(1..).ok_or("a short handle")?;
    let bad = [
        String::new(),
        "handle=".to_owned(),
        handle.clone(),
        format!("handle={rest}"),
        format!("handle={handle}0"),
        format!("handle=%{first:02x}{rest}"),
        format!("handle=g{rest}"),
        format!("handle=A{rest}"),
        format!("handle={handle}&handle={handle}"),
        format!("handle={handle}&x=1"),
        format!("x=1&handle={handle}"),
        format!("Handle={handle}"),
        format!("handle={handle}&"),
    ];
    for query in bad {
        let asked = Ask {
            query: Some(query.clone()),
            ..ask(&user, &handle)
        };
        assert_eq!(refused(&rig, &asked).await?, StatusCode::BAD_REQUEST.as_u16(), "{query}");
        nothing_spent(&rig, &query);
    }
    let none = Ask {
        query: None,
        ..ask(&user, &handle)
    };
    assert_eq!(refused(&rig, &none).await?, StatusCode::BAD_REQUEST.as_u16());
    echoes(&mut opened(&rig, &ask(&user, &handle)).await?, TYPED).await
}


#[tokio::test(start_paused = true)]
async fn a_request_that_is_no_handshake_spends_nothing() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let handle = good_handle(&rig, &user)?;
    let bad = [
        String::new(),
        UPGRADE_HEADERS.replace("13", "8"),
        UPGRADE_HEADERS.replace("Upgrade: websocket\r\n", "Upgrade: h2c\r\n"),
        UPGRADE_HEADERS.replace("Connection: Upgrade", "Connection: keep-alive"),
        UPGRADE_HEADERS.replace("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", ""),
    ];
    for headers in bad {
        let asked = Ask {
            headers: headers.clone(),
            ..ask(&user, &handle)
        };
        assert_eq!(refused(&rig, &asked).await?, StatusCode::BAD_REQUEST.as_u16(), "{headers}");
        nothing_spent(&rig, &headers);
    }
    let head = Ask {
        method: "HEAD",
        ..ask(&user, &handle)
    };
    assert_eq!(refused(&rig, &head).await?, StatusCode::BAD_REQUEST.as_u16());
    let post = Ask {
        method: "POST",
        ..ask(&user, &handle)
    };
    assert_eq!(refused(&rig, &post).await?, StatusCode::METHOD_NOT_ALLOWED.as_u16());
    nothing_spent(&rig, "another method");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_full_cap_is_said_before_the_handle_is_touched() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let first = opened(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?;
    let _second = opened(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?;
    let third = ask(&user, &good_handle(&rig, &user)?);
    let busy = StatusCode::TOO_MANY_REQUESTS.as_u16();
    assert_eq!(refused(&rig, &third).await?, busy);
    assert_eq!(refused(&rig, &ask(&user, SESSION_ID)).await?, busy, "whatever the handle");
    let plain = Ask {
        headers: String::new(),
        ..ask(&user, SESSION_ID)
    };
    assert_eq!(
        refused(&rig, &plain).await?,
        StatusCode::BAD_REQUEST.as_u16(),
        "no handshake is said before the caps"
    );
    assert_eq!((handles(&rig), dials(&rig)), (1, RELAYS_OF_A_SESSION));
    leave(first).await?;
    until("one place is free", || seats(&rig) == 1).await?;
    echoes(&mut opened(&rig, &third).await?, TYPED).await
}


#[tokio::test(start_paused = true)]
async fn a_handle_that_opens_nothing_has_one_answer_and_no_dial() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let (user, other) = (sign_in(&rig, "ana")?, sign_in(&rig, "bob")?);
    let forbidden = StatusCode::FORBIDDEN.as_u16();
    assert_eq!(refused(&rig, &ask(&user, SESSION_ID)).await?, forbidden, "unknown");
    let handle = good_handle(&rig, &user)?;
    assert_eq!(refused(&rig, &ask(&other, &handle)).await?, forbidden, "of another session");
    nothing_spent(&rig, "another session cannot burn it");
    let reserved = reserve(&rig.state.handles, os_random, &user.key, 0)?;
    assert_eq!(refused(&rig, &ask(&user, &reserved.handle)).await?, forbidden, "not filled yet");
    drop(reserved);
    nothing_spent(&rig, "a reservation");
    drop(opened(&rig, &ask(&user, &handle)).await?);
    assert_eq!(refused(&rig, &ask(&user, &handle)).await?, forbidden, "spent");
    assert_eq!(dials(&rig), 1);
    let old = good_handle(&rig, &user)?;
    rig.now.store(HANDLE_LIFE, Ordering::SeqCst);
    assert_eq!(refused(&rig, &ask(&user, &old)).await?, forbidden, "too old, by the clock of this moment");
    assert_eq!(dials(&rig), 1);
    until("a refusal keeps no place", || seats(&rig) == 0).await
}


#[tokio::test(start_paused = true)]
async fn one_handle_in_many_upgrades_at_once_is_one_dial() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let asked = ask(&user, &good_handle(&rig, &user)?);
    let answers = join_all((0..AT_ONCE).map(|_one| answer(&rig, &asked)))
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
    let opened_count = answers
        .iter()
        .filter(|(status, _link)| *status == StatusCode::SWITCHING_PROTOCOLS.as_u16())
        .count();
    assert_eq!((opened_count, dials(&rig), seats(&rig)), (1, 1, 1));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_refused_dial_gives_no_101_and_frees_the_place() -> TestResult {
    let cases = [
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED),
        (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN),
        (StatusCode::CONFLICT, StatusCode::FORBIDDEN),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::TOO_MANY_REQUESTS),
        (StatusCode::SERVICE_UNAVAILABLE, StatusCode::SERVICE_UNAVAILABLE),
        (StatusCode::BAD_REQUEST, StatusCode::BAD_GATEWAY),
        (StatusCode::OK, StatusCode::BAD_GATEWAY),
    ];
    for (said, shown) in cases {
        let rig = rig(Reply::Status(said), OPEN)?;
        let (user, other) = (sign_in(&rig, "ana")?, sign_in(&rig, "ana")?);
        let asked = ask(&user, &good_handle(&rig, &user)?);
        assert_eq!(refused(&rig, &asked).await?, shown.as_u16(), "{said}");
        assert_eq!((handles(&rig), seats(&rig), dials(&rig)), (0, 0, 1), "{said}");
        assert_eq!(session_lives(&rig.state, &user.key), said != StatusCode::UNAUTHORIZED, "{said}");
        assert!(session_lives(&rig.state, &other.key), "the other session of the user stays");
    }
    assert_eq!(dial_status(DialRefusal::Broken), StatusCode::BAD_GATEWAY);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_id_that_cannot_be_logged_opens_nothing() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let forged = "0123456789abcdef0123456789abcde\n".to_owned();
    for session_id in [forged, SESSION_ID.to_uppercase(), format!("{SESSION_ID}0"), String::new()] {
        let asked = ask(&user, &handle_for(&rig, &user, &session_id)?);
        let logs = LogBuffer::default();
        let guard = capture_logs(&logs);
        assert_eq!(refused(&rig, &asked).await?, StatusCode::BAD_GATEWAY.as_u16());
        drop(guard);
        assert!(logged_text(&logs).contains("a terminal has a malformed session id"));
        assert_eq!((seats(&rig), dials(&rig)), (0, 0));
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_browser_that_leaves_during_the_dial_frees_its_place() -> TestResult {
    let rig = rig(Reply::Echo, 0)?;
    let user = sign_in(&rig, "ana")?;
    let link = knock(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?;
    until("the dial waits", || dials(&rig) == 1).await?;
    assert_eq!(seats(&rig), 1, "the place is held while the platform is asked");
    drop(link);
    until("the place is free while the platform still waits", || seats(&rig) == 0).await?;
    rig.platform.watch.dial_gate.add_permits(1);
    assert!(heard(&rig).is_empty());
    Ok(())
}


/// No time passes here: only the failed upgrade can free the place.
#[tokio::test(start_paused = true)]
async fn a_browser_that_leaves_inside_the_101_frees_everything_at_once() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let asked = Ask {
        link: NARROW_BYTES,
        ..ask(&user, &good_handle(&rig, &user)?)
    };
    let logs = LogBuffer::default();
    let guard = capture_logs(&logs);
    let mut link = knock(&rig, &asked).await?;
    assert_eq!(steady(link.read_u8()).await??, b'H');
    assert_eq!(seats(&rig), 1);
    drop(link);
    until("the place is free", || seats(&rig) == 0).await?;
    until("the platform's side has ended", || ended(&rig) == 1).await?;
    drop(guard);
    assert_eq!(heard(&rig), [USER_CLOSE]);
    let text = logged_text(&logs);
    assert!(text.contains("upgrade_failed") && text.contains(SESSION_ID), "{text}");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_101_that_is_never_read_is_given_up_after_ten_seconds() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let asked = Ask {
        link: NARROW_BYTES,
        ..ask(&user, &good_handle(&rig, &user)?)
    };
    let logs = LogBuffer::default();
    let guard = capture_logs(&logs);
    let mut link = knock(&rig, &asked).await?;
    assert_eq!(steady(link.read_u8()).await??, b'H');
    advance(UPGRADE_LIMIT - MOMENT).await;
    for _turn in 0..TIMER_TURNS {
        yield_now().await;
    }
    assert!(!logged_text(&logs).contains("upgrade_timeout"), "not before its time");
    assert_eq!((seats(&rig), heard(&rig).len()), (1, 0));
    advance(MOMENT + MOMENT).await;
    until("the place is free", || seats(&rig) == 0).await?;
    assert_eq!(heard(&rig), [USER_CLOSE]);
    let late = read_head(&mut link).await?;
    let mut socket = WebSocketStream::from_raw_socket(link, Role::Client, None).await;
    let next_message = steady(socket.next()).await?;
    assert!(
        next_message.is_none_or(|message| message.is_err()),
        "a late browser gets no terminal: {late}"
    );
    drop(guard);
    let text = logged_text(&logs);
    assert!(text.contains("upgrade_timeout") && !text.contains("upgrade_failed"), "{text}");
    assert!(!text.contains("terminal relay started"), "{text}");
    Ok(())
}


/// The relay outlives the limit of the upgrade: the timer finds an empty seat.
#[tokio::test(start_paused = true)]
async fn a_terminal_that_runs_is_not_cut_by_the_upgrade_limit() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let mut socket = opened(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?;
    echoes(&mut socket, TYPED).await?;
    advance(UPGRADE_LIMIT + MOMENT).await;
    echoes(&mut socket, TYPED).await?;
    assert_eq!(seats(&rig), 1);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_logout_during_the_dial_or_the_terminal_closes_the_shell() -> TestResult {
    let rig = rig(Reply::Echo, 0)?;
    let user = sign_in(&rig, "ana")?;
    let mut link = knock(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?;
    until("the dial waits", || dials(&rig) == 1).await?;
    drop_session(&rig.state, &user.key);
    rig.platform.watch.dial_gate.add_permits(OPEN);
    assert_eq!(status_in(&read_head(&mut link).await?)?, StatusCode::SWITCHING_PROTOCOLS.as_u16());
    let mut late = WebSocketStream::from_raw_socket(link, Role::Client, None).await;
    assert_eq!(next(&mut late).await?, Message::binary(SESSION_ENDED));

    let again = sign_in(&rig, "ana")?;
    let mut running = opened(&rig, &ask(&again, &good_handle(&rig, &again)?)).await?;
    echoes(&mut running, TYPED).await?;
    drop_session(&rig.state, &again.key);
    advance(WATCH_PERIOD + MOMENT).await;
    let words = [next(&mut running).await?, next(&mut running).await?];
    assert!(words.contains(&Message::binary(SESSION_ENDED)), "{words:?}");
    Ok(())
}


/// The pongs of a browser that never reads must not pile up: past the write limit they replace each other, so fewer come back than were asked.
#[tokio::test(start_paused = true)]
async fn a_browser_that_pings_and_never_reads_fills_no_memory() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let mut socket = opened(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?;
    steady(async {
        for _ping in 0..PINGS {
            socket.send(Message::Ping(vec![b'p'; PING_BYTES].into())).await?;
        }
        socket.send(Message::binary(TYPED)).await
    })
    .await??;
    until("every ping was read", || !heard(&rig).is_empty()).await?;
    let pongs = steady(
        socket
            .take_while(|message| std::future::ready(message.as_ref().is_ok_and(Message::is_pong)))
            .count(),
    )
    .await?;
    assert!(pongs > 0 && pongs < PINGS, "{pongs} pongs of {PINGS} were kept");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn neither_the_handle_nor_the_ticket_nor_a_typed_byte_is_logged() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    let handle = good_handle(&rig, &user)?;
    let logs = LogBuffer::default();
    let guard = capture_logs(&logs);
    let mut socket = opened(&rig, &ask(&user, &handle)).await?;
    echoes(&mut socket, TYPED).await?;
    assert_eq!(refused(&rig, &ask(&user, &handle)).await?, StatusCode::FORBIDDEN.as_u16());
    leave(socket).await?;
    until("the end", || seats(&rig) == 0).await?;
    drop(guard);
    let text = logged_text(&logs);
    assert!(text.contains(SESSION_ID) && text.contains("terminal relay ended"), "{text}");
    for secret in [
        handle.as_str(),
        TICKET,
        BEARER,
        "typed-marker",
        user.key.as_str(),
        user.cookie.as_str(),
        "handle=",
    ] {
        assert!(!text.contains(secret), "{secret}");
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_source_behind_a_trusted_forwarder_is_the_browser() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let user = sign_in(&rig, "ana")?;
    rig.state.forwarders.store(Arc::new(vec![SOURCE.into()]));
    let asked = Ask {
        headers: format!("{UPGRADE_HEADERS}Forwarded: for=203.0.113.9\r\n"),
        ..ask(&user, &good_handle(&rig, &user)?)
    };
    let _socket = opened(&rig, &asked).await?;
    let held = rig
        .state
        .relays
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .seats
        .first()
        .map(|seat| seat.source);
    assert_eq!(held, Some(FORWARDED_SOURCE));
    let seen = rig.platform.watch.seen.lock().unwrap_or_else(PoisonError::into_inner);
    let forwarded = seen.first().and_then(|request| request.headers.get("forwarded")).cloned();
    assert_eq!(forwarded.ok_or("no address")?, "for=203.0.113.9");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_ninth_terminal_of_one_source_is_refused() -> TestResult {
    const OF_ONE_SOURCE: usize = 8;
    let rig = rig(Reply::Echo, OPEN)?;
    let mut running = Vec::new();
    for i in 0..OF_ONE_SOURCE {
        let user = sign_in(&rig, &format!("user-{i}"))?;
        running.push(opened(&rig, &ask(&user, &good_handle(&rig, &user)?)).await?);
    }
    let late = sign_in(&rig, "late")?;
    let ninth = ask(&late, &good_handle(&rig, &late)?);
    assert_eq!(refused(&rig, &ninth).await?, StatusCode::TOO_MANY_REQUESTS.as_u16());
    let elsewhere = Ask {
        source: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..ninth
    };
    echoes(&mut opened(&rig, &elsewhere).await?, TYPED).await
}


/// Sixty-four terminals of eight sources run; the next one is refused and the pages still answer.
#[tokio::test(start_paused = true)]
async fn the_sixty_fifth_terminal_is_refused_and_the_pages_answer() -> TestResult {
    let rig = rig(Reply::Echo, OPEN)?;
    let mut running = Vec::new();
    for host in 1..=SOURCES {
        for i in 0..SESSIONS_OF_A_SOURCE {
            let user = sign_in(&rig, &format!("user-{host}-{i}"))?;
            for _relay in 0..RELAYS_OF_A_SESSION {
                let asked = Ask {
                    source: IpAddr::V4(Ipv4Addr::from(u32::from(SOURCE_NETWORK) + u32::from(host))),
                    ..ask(&user, &good_handle(&rig, &user)?)
                };
                running.push(opened(&rig, &asked).await?);
            }
        }
    }
    let late = sign_in(&rig, "late")?;
    let last = ask(&late, &good_handle(&rig, &late)?);
    assert_eq!(refused(&rig, &last).await?, StatusCode::TOO_MANY_REQUESTS.as_u16());
    assert_eq!((running.len(), seats(&rig), dials(&rig), handles(&rig)), (RELAYS, RELAYS, RELAYS, 1));
    for socket in &mut running {
        echoes(socket, TYPED).await?;
    }
    let mut page = duplex(LINK_BYTES);
    let router = build_router(Arc::clone(&rig.state)).layer(Extension(axum::extract::ConnectInfo(SocketAddr::new(SOURCE, 1))));
    tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(page.1), TowerToHyperService::new(router)));
    let request = format!("GET /terminal HTTP/1.1\r\nHost: localhost\r\nCookie: {}\r\n\r\n", late.cookie);
    page.0.write_all(request.as_bytes()).await?;
    assert_eq!(status_in(&read_head(&mut page.0).await?)?, StatusCode::OK.as_u16());
    drop(running.pop());
    until("the place of the one that left is free", || seats(&rig) < RELAYS).await?;
    echoes(&mut opened(&rig, &last).await?, TYPED).await?;
    let nobody = admit_relay(&rig.state.relays, SOURCE, "another");
    assert!(nobody.is_err(), "the store is full again");
    Ok(())
}
