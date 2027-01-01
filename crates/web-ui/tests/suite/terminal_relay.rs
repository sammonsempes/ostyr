use crate::flows::{logged_text, LogBuffer};
use crate::harness::LIMITS;
use crate::logging::ANCHOR;
use crate::relay_types::{Heard, Socket, Speaker};
use crate::types::{TestError, TestResult};
use axum::extract::ws::WebSocketUpgrade;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use core_auth::random::os_random;
use futures_util::{SinkExt, StreamExt};
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use secrecy::SecretString;
use std::future::ready;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{advance, sleep, timeout, Instant};
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::frame::Frame;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use tracing::Dispatch;
use web_ui::client::build_client;
use web_ui::model::ApiSection;
use web_ui::server::new_state;
use web_ui::session::{create_session, drop_session, session_key, session_lives};
use web_ui::terminal::admit_relay;
use web_ui::terminal_dial::socket_config;
use web_ui::terminal_relay::{browser_side, from_platform, judge_browser, platform_side, relay, relay_run, Incoming, RelayEnd, RelayRun};
use web_ui::terminal_route::browser_sizes;
use web_ui::types::SharedWeb;


/// Virtual time: the clock is paused and jumps, so this guard costs nothing.
const HANG_GUARD: Duration = Duration::from_secs(86_400);


/// Bytes each direction of an in-memory link holds, as a TCP window would.
const LINK_BYTES: usize = 65_536;


const NARROW_BYTES: usize = 4_096;


const HEAD_BYTES: usize = 4_096;


const DATA_CAP: usize = 65_536;


const PRODUCTION_STEPS: u64 = 10_000_000;


const SESSION_SECONDS: u64 = 100;


const SESSIONS_OF_ONE_USER: usize = 5;


const SECOND: Duration = Duration::from_secs(1);


const PERIOD: Duration = Duration::from_secs(15);


const DEAD_LIMIT: Duration = Duration::from_secs(45);


const BROWSER_SEND: Duration = Duration::from_secs(10);


const PLATFORM_SEND: Duration = Duration::from_secs(20);


const CLOSE_LIMIT: Duration = Duration::from_secs(5);


/// A paused timer may fire a few milliseconds late, never early.
const LATE: Duration = Duration::from_millis(10);


const USER: &str = "ana";


const SESSION_ID: &str = "terminal-41c7";


const MARKER: &str = "terminal-bytes-marker";


const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));


const USER_CLOSE: &[u8] = &[2];


const RESIZE: &[u8] = b"\x01\x00\x50\x00\x18";


const END_TAG: u8 = 3;


const ENDED_BY_USER: &[u8] = &[3, 5];


const CHANNEL_DEAD: &[u8] = &[3, 4];


const UNKNOWN: &[u8] = &[3, 0];


const SLOW_CLIENT: &[u8] = &[3, 0x80];


const SESSION_ENDED: &[u8] = &[3, 0x81];


const FLOOD: usize = 2_000;


struct Seat {
    run: RelayRun,
    platform: DuplexStream,
    done: oneshot::Sender<(RelayEnd, Instant)>,
}


struct Plan {
    browser_link: usize,
    platform_link: usize,
    max_steps: Option<u64>,
    logged_out: bool,
}


struct Rig {
    browser: DuplexStream,
    stub: DuplexStream,
    done: oneshot::Receiver<(RelayEnd, Instant)>,
    state: SharedWeb,
    key: String,
    now: Arc<AtomicU64>,
    began: Instant,
}


/// A rig whose two sides read, answer the pings and note what they get.
struct Talk {
    browser: Speaker,
    stub: Speaker,
    browser_heard: Heard,
    stub_heard: Heard,
    done: oneshot::Receiver<(RelayEnd, Instant)>,
    state: SharedWeb,
    key: String,
    now: Arc<AtomicU64>,
    began: Instant,
}


/// What each side was told, and how the relay ended.
struct Told {
    end: RelayEnd,
    ended_at: Duration,
    browser: Vec<(Duration, Message)>,
    stub: Vec<(Duration, Message)>,
}


const USUAL: Plan = Plan {
    browser_link: LINK_BYTES,
    platform_link: LINK_BYTES,
    max_steps: None,
    logged_out: false,
};


async fn attach(State(seat): State<Arc<Mutex<Option<Seat>>>>, upgrade: WebSocketUpgrade) -> Response {
    let taken = seat.lock().unwrap_or_else(PoisonError::into_inner).take();
    match taken {
        Some(Seat { run, platform, done }) => browser_sizes(upgrade).on_upgrade(move |socket| async move {
            let dialed = WebSocketStream::from_raw_socket(platform, Role::Client, Some(socket_config())).await;
            let end = relay(run, browser_side(socket), platform_side(dialed)).await;
            assert!(done.send((end, Instant::now())).is_ok(), "the test waits for the end");
        }),
        None => StatusCode::CONFLICT.into_response(),
    }
}


async fn read_head(link: &mut DuplexStream) -> Result<String, TestError> {
    let mut head = Vec::new();
    for _byte in 0..HEAD_BYTES {
        if !head.ends_with(b"\r\n\r\n") {
            head.push(link.read_u8().await?);
        }
    }
    Ok(String::from_utf8(head)?)
}


fn web_state(now: &Arc<AtomicU64>) -> Result<SharedWeb, TestError> {
    let client = build_client(&ApiSection {
        base_url: "http://127.0.0.1:1/".to_owned(),
        ca: None,
        timeout_seconds: 1,
        max_connections: 1,
    })?;
    let clock = Arc::clone(now);
    Ok(Arc::new(new_state(
        client,
        LIMITS,
        Box::new(move || clock.load(Ordering::SeqCst)),
        Box::new(|| 0),
        os_random,
    )))
}


fn sign_in(state: &SharedWeb) -> Result<String, TestError> {
    Ok(session_key(&create_session(state, USER, SecretString::from("token"))?.id))
}


/// The anchor comes before the first log line of any relay: a line that another test meets first is never cached as unwanted.
async fn rig(plan: Plan) -> Result<Rig, TestError> {
    LazyLock::force(&ANCHOR);
    let now = Arc::new(AtomicU64::new(0));
    let state = web_state(&now)?;
    let key = sign_in(&state)?;
    let permit = admit_relay(&state.relays, SOURCE, &key)?;
    let mut run = relay_run(Arc::clone(&state), permit, SESSION_ID.to_owned());
    assert_eq!(run.max_steps, PRODUCTION_STEPS);
    run.max_steps = plan.max_steps.unwrap_or(run.max_steps);
    if plan.logged_out {
        drop_session(&state, &key);
    }
    let (stub, platform) = duplex(plan.platform_link);
    let (sender, done) = oneshot::channel();
    let seat = Arc::new(Mutex::new(Some(Seat { run, platform, done: sender })));
    let router = Router::new().route("/terminal", get(attach)).with_state(seat);
    let (mut browser, server) = duplex(plan.browser_link);
    tokio::spawn(
        http1::Builder::new()
            .serve_connection(TokioIo::new(server), TowerToHyperService::new(router))
            .with_upgrades(),
    );
    browser
        .write_all(
            b"GET /terminal HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .await?;
    let head = timeout(HANG_GUARD, read_head(&mut browser)).await??;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    Ok(Rig {
        browser,
        stub,
        done,
        state,
        key,
        now,
        began: Instant::now(),
    })
}


async fn speak(link: DuplexStream, role: Role) -> Socket {
    WebSocketStream::from_raw_socket(link, role, None).await
}


fn attend(socket: Socket, began: Instant) -> (Speaker, Heard) {
    let (speaker, reads) = socket.split();
    let heard = tokio::spawn(
        reads
            .take_while(|message| ready(message.is_ok()))
            .filter_map(move |message| ready(message.ok().map(|said| (began.elapsed(), said))))
            .collect::<Vec<_>>(),
    );
    (speaker, heard)
}


async fn talk(plan: Plan) -> Result<Talk, TestError> {
    let Rig {
        browser: browser_link,
        stub: stub_link,
        done,
        state,
        key,
        now,
        began,
    } = rig(plan).await?;
    let (browser, browser_heard) = attend(speak(browser_link, Role::Client).await, began);
    let (stub, stub_heard) = attend(speak(stub_link, Role::Server).await, began);
    Ok(Talk {
        browser,
        stub,
        browser_heard,
        stub_heard,
        done,
        state,
        key,
        now,
        began,
    })
}


async fn ended(done: &mut oneshot::Receiver<(RelayEnd, Instant)>, began: Instant) -> Result<(RelayEnd, Duration), TestError> {
    let (end, at) = timeout(HANG_GUARD, done).await??;
    Ok((end, at.duration_since(began)))
}


async fn told(rig: Talk) -> Result<Told, TestError> {
    let Talk {
        browser,
        stub,
        browser_heard,
        stub_heard,
        mut done,
        began,
        ..
    } = rig;
    drop((browser, stub));
    let (end, ended_at) = ended(&mut done, began).await?;
    Ok(Told {
        end,
        ended_at,
        browser: timeout(HANG_GUARD, browser_heard).await??,
        stub: timeout(HANG_GUARD, stub_heard).await??,
    })
}


/// What was said, without the pings and the pongs.
fn said(heard: &[(Duration, Message)]) -> Vec<Message> {
    heard
        .iter()
        .filter(|(_at, message)| !message.is_ping() && !message.is_pong())
        .map(|(_at, message)| message.clone())
        .collect()
}


fn then_close(messages: &[&[u8]]) -> Vec<Message> {
    messages
        .iter()
        .map(|bytes| Message::binary(bytes.to_vec()))
        .chain([Message::Close(None)])
        .collect()
}


fn time_of(heard: &[(Duration, Message)], bytes: &[u8]) -> Result<Duration, TestError> {
    let wanted = Message::binary(bytes.to_vec());
    Ok(heard
        .iter()
        .find(|(_at, message)| *message == wanted)
        .map(|(at, _message)| *at)
        .ok_or("this message never came")?)
}


fn assert_at(measured: Duration, expected: Duration) {
    assert!(measured >= expected && measured <= expected + LATE, "{measured:?} for {expected:?}");
}


fn data(length: usize) -> Vec<u8> {
    [vec![0], vec![b'x'; length]].concat()
}


/// Sends output until the relay takes no more; the count is what it took.
fn flood(mut stub: Speaker) -> JoinHandle<usize> {
    tokio::spawn(async move {
        let mut taken = 0;
        for _message in 0..FLOOD {
            taken += usize::from(stub.send(Message::binary(data(DATA_CAP))).await.is_ok());
        }
        taken
    })
}


/// One client frame masked with zeros; the header may announce more than the payload.
fn raw_frame(payload: &[u8], announced: u64) -> Vec<u8> {
    const BINARY_FINAL: u8 = 0x82;
    const MASKED_LONG: u8 = 0xff;
    [&[BINARY_FINAL, MASKED_LONG][..], &announced.to_be_bytes(), &[0, 0, 0, 0], payload].concat()
}


fn trace_dispatch(buffer: &LogBuffer) -> Dispatch {
    LazyLock::force(&ANCHOR);
    let writer = buffer.clone();
    Dispatch::new(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish(),
    )
}


#[tokio::test(start_paused = true)]
async fn the_messages_go_both_ways_unchanged() -> TestResult {
    let mut rig = talk(USUAL).await?;
    let typed = [data(DATA_CAP), RESIZE.to_vec(), data(1)];
    for message in &typed {
        rig.browser.send(Message::binary(message.clone())).await?;
    }
    let shown = [data(DATA_CAP), vec![0], data(1)];
    for message in &shown {
        rig.stub.send(Message::binary(message.clone())).await?;
    }
    sleep(SECOND).await;
    rig.browser.send(Message::binary(USER_CLOSE)).await?;
    let told = told(rig).await?;
    assert_eq!(told.end, RelayEnd::BrowserClosed);
    assert_at(told.ended_at, SECOND);
    let [first, second, third] = &typed;
    assert!(said(&told.stub) == then_close(&[first, second, third, USER_CLOSE]));
    let [large, empty, small] = &shown;
    assert!(said(&told.browser) == then_close(&[large, empty, small]));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_bad_message_of_the_browser_ends_the_relay_and_is_not_passed_on() -> TestResult {
    let bad = [
        Message::text("ls"),
        Message::text("\0ls"),
        Message::binary(b"".as_slice()),
        Message::binary(b"\x00".as_slice()),
        Message::binary(b"\x01\x00\x50\x00".as_slice()),
        Message::binary(b"\x01\x00\x50\x00\x18\x00".as_slice()),
        Message::binary(b"\x02\x00".as_slice()),
        Message::binary(b"\x03\x05".as_slice()),
        Message::binary(b"\x09\x09".as_slice()),
    ];
    for message in bad {
        let mut rig = talk(USUAL).await?;
        rig.browser.send(message.clone()).await?;
        let told = told(rig).await?;
        let length = message.len();
        assert_eq!(told.end, RelayEnd::BrowserFrame, "{length}");
        assert_at(told.ended_at, Duration::ZERO);
        assert_eq!(said(&told.stub), then_close(&[USER_CLOSE]));
        assert_eq!(said(&told.browser), then_close(&[]));
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn each_reason_of_the_platform_reaches_the_browser() -> TestResult {
    const REASONS: &[u8; 15] = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
    for reason in *REASONS {
        let mut rig = talk(USUAL).await?;
        rig.stub.send(Message::binary(vec![END_TAG, reason])).await?;
        let told = told(rig).await?;
        assert_eq!(told.end, RelayEnd::PlatformEnded(reason));
        assert_at(told.ended_at, Duration::ZERO);
        assert_eq!(said(&told.browser), then_close(&[&[END_TAG, reason]]));
        assert_eq!(said(&told.stub), then_close(&[]), "its own end is not told to it");
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_platform_never_speaks_in_the_name_of_web_ui() -> TestResult {
    let bad = [
        Message::binary(SLOW_CLIENT),
        Message::binary(SESSION_ENDED),
        Message::binary(UNKNOWN),
        Message::binary(b"\x03\x10".as_slice()),
        Message::binary(b"\x03".as_slice()),
        Message::binary(b"\x03\x05\x06".as_slice()),
        Message::binary(b"".as_slice()),
        Message::binary(RESIZE),
        Message::binary(USER_CLOSE),
        Message::text("out"),
    ];
    for message in bad {
        let mut rig = talk(USUAL).await?;
        rig.stub.send(message.clone()).await?;
        let told = told(rig).await?;
        assert_eq!(told.end, RelayEnd::PlatformFrame, "{message:?}");
        assert_eq!(said(&told.browser), then_close(&[UNKNOWN]), "{message:?}");
        assert_eq!(said(&told.stub), then_close(&[USER_CLOSE]), "{message:?}");
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_message_over_the_cap_of_the_platform_ends_the_relay() -> TestResult {
    let mut rig = talk(USUAL).await?;
    let sent = rig.stub.send(Message::binary(data(DATA_CAP + 1))).await;
    let told = told(rig).await?;
    assert_eq!(told.end, RelayEnd::PlatformGone, "{}", sent.is_ok());
    assert_eq!(said(&told.browser), then_close(&[CHANNEL_DEAD]));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_side_that_goes_closes_the_other() -> TestResult {
    let mut closing = talk(USUAL).await?;
    closing.browser.send(Message::Close(None)).await?;
    let by_browser = told(closing).await?;
    assert_eq!(by_browser.end, RelayEnd::BrowserClosed);
    assert_eq!(said(&by_browser.stub), then_close(&[USER_CLOSE]));

    let lost = rig(USUAL).await?;
    let (_, heard) = attend(speak(lost.stub, Role::Server).await, lost.began);
    drop(lost.browser);
    let mut done = lost.done;
    let (end, at) = ended(&mut done, lost.began).await?;
    assert_eq!(end, RelayEnd::BrowserLost);
    assert_at(at, Duration::ZERO);
    assert_eq!(said(&timeout(HANG_GUARD, heard).await??), then_close(&[USER_CLOSE]));

    let mut leaving = talk(USUAL).await?;
    leaving.stub.send(Message::Close(None)).await?;
    let by_platform = told(leaving).await?;
    assert_eq!(by_platform.end, RelayEnd::PlatformGone);
    assert_eq!(said(&by_platform.browser), then_close(&[CHANNEL_DEAD]));

    let killed = rig(USUAL).await?;
    let (_, browser_heard) = attend(speak(killed.browser, Role::Client).await, killed.began);
    drop(killed.stub);
    let mut gone = killed.done;
    let (last, when) = ended(&mut gone, killed.began).await?;
    assert_eq!(last, RelayEnd::PlatformGone);
    assert_at(when, Duration::ZERO);
    assert_eq!(said(&timeout(HANG_GUARD, browser_heard).await??), then_close(&[CHANNEL_DEAD]));
    Ok(())
}


/// The reading of the side that went is held by a full link, so only the write notices.
#[tokio::test(start_paused = true)]
async fn a_write_to_a_side_that_is_gone_names_that_side() -> TestResult {
    let mut platform_gone = rig(USUAL).await?;
    let mut stub = speak(platform_gone.stub, Role::Server).await;
    let blocked = timeout(SECOND, async {
        for _message in 0..FLOOD {
            stub.send(Message::binary(data(DATA_CAP))).await?;
        }
        Ok::<_, TestError>(())
    })
    .await;
    assert!(blocked.is_err(), "the browser reads nothing");
    drop(stub);
    platform_gone.browser.write_all(&raw_frame(&data(1), 1 + 1)).await?;
    assert_eq!(ended(&mut platform_gone.done, platform_gone.began).await?.0, RelayEnd::PlatformGone);

    let mut browser_gone = rig(Plan {
        platform_link: NARROW_BYTES,
        ..USUAL
    })
    .await?;
    let length = u64::try_from(DATA_CAP + 1)?;
    browser_gone.browser.write_all(&raw_frame(&data(DATA_CAP), length)).await?;
    sleep(SECOND).await;
    drop(browser_gone.browser);
    let mut speaker = speak(browser_gone.stub, Role::Server).await;
    speaker.send(Message::binary(data(1))).await?;
    assert_eq!(ended(&mut browser_gone.done, browser_gone.began).await?.0, RelayEnd::BrowserLost);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_idle_terminal_lives_and_both_sides_are_pinged() -> TestResult {
    const ROUNDS: usize = 20;
    let mut rig = talk(USUAL).await?;
    for _round in 0..ROUNDS {
        rig.stub.send(Message::Ping(MARKER.into())).await?;
        sleep(PERIOD).await;
        rig.now.store(0, Ordering::SeqCst);
        assert!(rig.done.try_recv().is_err(), "an idle terminal is alive");
    }
    rig.browser.send(Message::binary(USER_CLOSE)).await?;
    let told = told(rig).await?;
    assert_eq!(told.end, RelayEnd::BrowserClosed);
    let pings = |heard: &[(Duration, Message)]| heard.iter().filter(|(_at, message)| *message == Message::Ping(Vec::new().into())).count();
    assert!(pings(&told.browser) >= ROUNDS - 1 && pings(&told.stub) >= ROUNDS - 1);
    let pongs = told.stub.iter().filter(|(_at, message)| *message == Message::Pong(MARKER.into())).count();
    assert_eq!(pongs, ROUNDS, "each ping of the platform is answered while the browser is idle");
    assert!(
        !told.browser.iter().any(|(_at, message)| *message == Message::Ping(MARKER.into())),
        "a ping is not forwarded"
    );
    Ok(())
}


/// The browser takes one frame each 9 s: a write to it is always waiting, and the platform is pinged on time all the same.
#[tokio::test(start_paused = true)]
async fn a_slow_browser_that_answers_is_alive_and_the_platform_is_pinged() -> TestResult {
    const FRAMES: usize = 14;
    const EACH: Duration = Duration::from_secs(9);
    const BETWEEN: usize = 3;
    let mut rig = rig(Plan {
        browser_link: NARROW_BYTES,
        ..USUAL
    })
    .await?;
    let (stub, stub_heard) = attend(speak(rig.stub, Role::Server).await, rig.began);
    let sending = flood(stub);
    let mut browser = speak(rig.browser, Role::Client).await;
    let mut shown = 0;
    for _frame in 0..FRAMES {
        sleep(EACH).await;
        let before = shown;
        for _message in 0..=BETWEEN {
            if shown == before {
                let message = timeout(HANG_GUARD, browser.next()).await?.ok_or("the relay left")??;
                shown += usize::from(message.is_binary());
                browser.flush().await?;
            }
        }
        assert!(rig.done.try_recv().is_err(), "a slow terminal is alive");
    }
    let until = rig.began.elapsed();
    browser.send(Message::binary(USER_CLOSE)).await?;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, RelayEnd::BrowserClosed);
    drop(browser);
    assert_eq!(shown, FRAMES);
    let heard = timeout(HANG_GUARD, stub_heard).await??;
    let pinged = [Duration::ZERO]
        .into_iter()
        .chain(heard.iter().filter(|(_at, message)| message.is_ping()).map(|(at, _message)| *at))
        .chain([until])
        .collect::<Vec<_>>();
    let widest = pinged
        .iter()
        .zip(pinged.iter().skip(1))
        .map(|(before, after)| after.saturating_sub(*before))
        .max();
    assert!(widest.is_some_and(|gap| gap <= PERIOD + LATE), "{widest:?}");
    assert!(timeout(HANG_GUARD, sending).await?? < FLOOD);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_silent_side_is_dead_after_forty_five_seconds() -> TestResult {
    let mut quiet_browser = rig(USUAL).await?;
    let (_, stub_heard) = attend(speak(quiet_browser.stub, Role::Server).await, quiet_browser.began);
    assert_eq!(ended(&mut quiet_browser.done, quiet_browser.began).await?.0, RelayEnd::BrowserDead);
    let heard = timeout(HANG_GUARD, stub_heard).await??;
    assert_at(time_of(&heard, USER_CLOSE)?, DEAD_LIMIT);
    assert_eq!(said(&heard), then_close(&[USER_CLOSE]));

    let mut quiet_platform = rig(USUAL).await?;
    let (_, browser_heard) = attend(speak(quiet_platform.browser, Role::Client).await, quiet_platform.began);
    assert_eq!(ended(&mut quiet_platform.done, quiet_platform.began).await?.0, RelayEnd::PlatformDead);
    let words = timeout(HANG_GUARD, browser_heard).await??;
    assert_at(time_of(&words, CHANNEL_DEAD)?, DEAD_LIMIT);
    assert_eq!(said(&words), then_close(&[CHANNEL_DEAD]));
    Ok(())
}


/// The last message of the browser waits 18 s for the platform: this wait is not silence, and the 40 s before the message are forgotten.
#[tokio::test(start_paused = true)]
async fn the_silence_counts_from_the_last_message_and_only_while_the_side_is_read() -> TestResult {
    const TYPED_AT: Duration = Duration::from_secs(40);
    const HELD: Duration = Duration::from_secs(18);
    let mut rig = rig(Plan {
        platform_link: NARROW_BYTES,
        ..USUAL
    })
    .await?;
    let mut stub = speak(rig.stub, Role::Server).await;
    let typed = Message::binary(data(DATA_CAP));
    let early = timeout(TYPED_AT, async {
        for _ping in 0..FLOOD {
            assert!(stub.next().await.is_some_and(|message| message.is_ok_and(|ping| ping.is_ping())));
        }
    })
    .await;
    assert!(early.is_err());
    rig.browser.write_all(&raw_frame(&data(DATA_CAP), u64::try_from(DATA_CAP + 1)?)).await?;
    sleep(HELD).await;
    let (_, stub_heard) = attend(stub, rig.began);
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, RelayEnd::BrowserDead);
    let heard = timeout(HANG_GUARD, stub_heard).await??;
    assert!(said(&heard).first() == Some(&typed));
    assert_at(time_of(&heard, USER_CLOSE)?, TYPED_AT + HELD + DEAD_LIMIT);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_browser_that_reads_nothing_is_ended_and_nothing_piles_up() -> TestResult {
    const HELD_MESSAGES: usize = 6;
    let mut rig = rig(USUAL).await?;
    let (stub, stub_heard) = attend(speak(rig.stub, Role::Server).await, rig.began);
    let sending = flood(stub);
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, RelayEnd::SlowClient);
    assert_at(at, BROWSER_SEND + CLOSE_LIMIT);
    assert_at(time_of(&timeout(HANG_GUARD, stub_heard).await??, USER_CLOSE)?, BROWSER_SEND);
    let taken = timeout(HANG_GUARD, sending).await??;
    assert!(taken <= HELD_MESSAGES, "{taken}");
    drop(rig.browser);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_slow_browser_that_comes_back_reads_why() -> TestResult {
    let mut rig = rig(USUAL).await?;
    let (stub, _stub_heard) = attend(speak(rig.stub, Role::Server).await, rig.began);
    let sending = flood(stub);
    sleep(BROWSER_SEND + SECOND).await;
    let (_, browser_heard) = attend(speak(rig.browser, Role::Client).await, rig.began);
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, RelayEnd::SlowClient);
    assert_at(at, BROWSER_SEND + SECOND);
    let heard = said(&timeout(HANG_GUARD, browser_heard).await??);
    assert!(heard.ends_with(&then_close(&[SLOW_CLIENT])));
    let whole = Message::binary(data(DATA_CAP));
    assert!(heard.iter().rev().skip(1 + 1).all(|message| *message == whole), "no message is cut short");
    assert!(timeout(HANG_GUARD, sending).await?? < FLOOD);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_platform_that_reads_nothing_is_ended_after_twenty_seconds() -> TestResult {
    let mut rig = rig(Plan {
        platform_link: NARROW_BYTES,
        ..USUAL
    })
    .await?;
    let (mut browser, browser_heard) = attend(speak(rig.browser, Role::Client).await, rig.began);
    browser.send(Message::binary(data(DATA_CAP))).await?;
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, RelayEnd::PlatformStalled);
    assert_at(at, PLATFORM_SEND + CLOSE_LIMIT);
    let heard = timeout(HANG_GUARD, browser_heard).await??;
    assert_at(time_of(&heard, CHANNEL_DEAD)?, PLATFORM_SEND);
    assert_eq!(said(&heard), then_close(&[CHANNEL_DEAD]));
    drop(rig.stub);
    Ok(())
}


/// A blocked write to the browser never stops the reading of its close.
#[tokio::test(start_paused = true)]
async fn the_close_of_a_browser_is_read_while_its_output_is_blocked() -> TestResult {
    let mut rig = rig(USUAL).await?;
    let (stub, stub_heard) = attend(speak(rig.stub, Role::Server).await, rig.began);
    let sending = flood(stub);
    sleep(SECOND).await;
    rig.browser.write_all(&raw_frame(USER_CLOSE, 1)).await?;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, RelayEnd::BrowserClosed);
    assert_at(time_of(&timeout(HANG_GUARD, stub_heard).await??, USER_CLOSE)?, SECOND);
    assert!(timeout(HANG_GUARD, sending).await?? < FLOOD);
    Ok(())
}


fn log_out(state: &SharedWeb, key: &str, _now: &AtomicU64) -> TestResult {
    drop_session(state, key);
    Ok(())
}


fn evict(state: &SharedWeb, _key: &str, _now: &AtomicU64) -> TestResult {
    (0..SESSIONS_OF_ONE_USER).try_for_each(|_login| sign_in(state).map(drop))
}


fn expire(_state: &SharedWeb, _key: &str, now: &AtomicU64) -> TestResult {
    now.store(SESSION_SECONDS, Ordering::SeqCst);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_end_of_the_web_session_ends_the_relay_at_the_next_tick() -> TestResult {
    let ways = [log_out as fn(&SharedWeb, &str, &AtomicU64) -> TestResult, evict, expire];
    for way in ways {
        let mut rig = talk(USUAL).await?;
        rig.now.store(SESSION_SECONDS - 1, Ordering::SeqCst);
        sleep(PERIOD + SECOND).await;
        assert!(rig.done.try_recv().is_err(), "a live session goes on");
        assert!(session_lives(&rig.state, &rig.key));
        way(&rig.state, &rig.key, &rig.now)?;
        let told = told(rig).await?;
        assert_eq!(told.end, RelayEnd::SessionEnded);
        assert_at(told.ended_at, PERIOD + PERIOD);
        assert_eq!(said(&told.browser), then_close(&[SESSION_ENDED]));
        assert_eq!(said(&told.stub), then_close(&[USER_CLOSE]));
    }
    Ok(())
}


/// Output is blocked from the 8th second, input from the start: the watch waits for neither.
#[tokio::test(start_paused = true)]
async fn a_logout_ends_a_relay_whose_two_directions_are_blocked() -> TestResult {
    const BLOCKED_AT: Duration = Duration::from_secs(8);
    let mut rig = rig(Plan {
        platform_link: NARROW_BYTES,
        ..USUAL
    })
    .await?;
    rig.browser.write_all(&raw_frame(&data(DATA_CAP), u64::try_from(DATA_CAP + 1)?)).await?;
    let (speaker, stub_reads) = speak(rig.stub, Role::Server).await.split();
    sleep(BLOCKED_AT).await;
    let sending = flood(speaker);
    drop_session(&rig.state, &rig.key);
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, RelayEnd::SessionEnded);
    assert_at(at, PERIOD + PLATFORM_SEND);
    drop(stub_reads);
    assert!(timeout(HANG_GUARD, sending).await?? < FLOOD);
    Ok(())
}


/// Both sides always have a message ready, so the relay never sleeps: the clock is moved by hand.
#[tokio::test(start_paused = true)]
async fn a_logout_ends_a_relay_under_a_flood() -> TestResult {
    let mut rig = talk(USUAL).await?;
    let sending = flood(rig.stub);
    for _message in 0..HEAD_BYTES {
        rig.browser.feed(Message::Ping(Vec::new().into())).await?;
    }
    rig.browser.flush().await?;
    assert!(rig.done.try_recv().is_err());
    drop_session(&rig.state, &rig.key);
    advance(PERIOD).await;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, RelayEnd::SessionEnded);
    let shown = said(&timeout(HANG_GUARD, rig.browser_heard).await??);
    assert!(shown.ends_with(&then_close(&[SESSION_ENDED])));
    let taken = timeout(HANG_GUARD, sending).await??;
    assert!(taken < FLOOD, "{taken}");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn nothing_typed_after_a_logout_reaches_the_platform() -> TestResult {
    let mut rig = talk(USUAL).await?;
    rig.browser.send(Message::binary(data(1))).await?;
    sleep(SECOND).await;
    drop_session(&rig.state, &rig.key);
    rig.browser.send(Message::binary(data(1 + 1))).await?;
    let told = told(rig).await?;
    assert_eq!(told.end, RelayEnd::SessionEnded);
    assert_at(told.ended_at, SECOND);
    assert_eq!(said(&told.stub), then_close(&[&data(1), USER_CLOSE]));
    assert_eq!(said(&told.browser), then_close(&[SESSION_ENDED]));
    Ok(())
}


/// The output waits in the link before the relay starts: a session that ended during the dial shows none of it.
#[tokio::test(start_paused = true)]
async fn a_logout_during_the_dial_shows_and_carries_nothing() -> TestResult {
    let mut rig = talk(Plan { logged_out: true, ..USUAL }).await?;
    let _sent = rig.stub.send(Message::binary(data(1))).await.is_ok();
    let told = told(rig).await?;
    assert_eq!(told.end, RelayEnd::SessionEnded);
    assert_at(told.ended_at, Duration::ZERO);
    assert_eq!(said(&told.browser), then_close(&[SESSION_ENDED]));
    assert_eq!(said(&told.stub), then_close(&[USER_CLOSE]));
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_place_is_free_once_both_sides_are_gone() -> TestResult {
    let mut rig = rig(USUAL).await?;
    let seats = |state: &SharedWeb| state.relays.lock().unwrap_or_else(PoisonError::into_inner).seats.len();
    let mut browser = speak(rig.browser, Role::Client).await;
    browser.send(Message::binary(USER_CLOSE)).await?;
    drop(browser);
    sleep(CLOSE_LIMIT - SECOND).await;
    assert_eq!(seats(&rig.state), 1, "the platform has not answered the close");
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, RelayEnd::BrowserClosed);
    assert_at(at, CLOSE_LIMIT);
    assert_eq!(seats(&rig.state), 0);
    drop(rig.stub);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn each_direction_ends_past_its_steps_with_one_warning() -> TestResult {
    const STEPS: u64 = 3;
    for from_browser in [true, false] {
        let buffer = LogBuffer::default();
        let guard = tracing::dispatcher::set_default(&trace_dispatch(&buffer));
        let mut rig = talk(Plan {
            max_steps: Some(STEPS),
            ..USUAL
        })
        .await?;
        let mut speaker = if from_browser { rig.browser } else { rig.stub };
        for _message in 1..STEPS {
            speaker.send(Message::binary(data(1))).await?;
        }
        sleep(SECOND).await;
        assert!(rig.done.try_recv().is_err());
        speaker.send(Message::binary(data(1))).await?;
        let (end, at) = ended(&mut rig.done, rig.began).await?;
        assert_eq!(end, RelayEnd::StepCap);
        assert!(at < PERIOD, "{at:?}");
        let browser_said = said(&timeout(HANG_GUARD, rig.browser_heard).await??);
        assert!(browser_said.ends_with(&then_close(&[UNKNOWN])));
        let stub_said = said(&timeout(HANG_GUARD, rig.stub_heard).await??);
        assert!(stub_said.ends_with(&then_close(&[USER_CLOSE])));
        drop(guard);
        assert_eq!(logged_text(&buffer).matches("WARN").count(), 1);
    }
    Ok(())
}


fn close_with_marker() -> Message {
    Message::Close(Some(CloseFrame {
        code: CloseCode::Normal,
        reason: MARKER.into(),
    }))
}


#[tokio::test(start_paused = true)]
async fn the_log_has_the_id_the_end_and_the_counts_and_no_content() -> TestResult {
    const RELAYS: usize = 4;
    let buffer = LogBuffer::default();
    let guard = tracing::dispatcher::set_default(&trace_dispatch(&buffer));
    let marked = [&[0], MARKER.as_bytes()].concat();
    let mut ending = talk(USUAL).await?;
    ending.browser.send(Message::binary(marked.clone())).await?;
    ending.stub.send(Message::binary(marked.clone())).await?;
    ending.stub.send(Message::binary(marked.clone())).await?;
    sleep(SECOND).await;
    ending.stub.send(Message::binary(ENDED_BY_USER)).await?;
    ending.stub.send(close_with_marker()).await?;
    let ended_well = told(ending).await?;
    assert_eq!(said(&ended_well.browser), then_close(&[&marked, &marked, ENDED_BY_USER]));

    let mut leaving = talk(USUAL).await?;
    leaving.stub.send(close_with_marker()).await?;
    assert_eq!(said(&told(leaving).await?.browser), then_close(&[CHANNEL_DEAD]));

    let mut closing = talk(USUAL).await?;
    closing.browser.send(close_with_marker()).await?;
    assert_eq!(said(&told(closing).await?.stub), then_close(&[USER_CLOSE]));

    let mut bad = talk(USUAL).await?;
    bad.browser.send(Message::text(MARKER)).await?;
    assert_eq!(told(bad).await?.end, RelayEnd::BrowserFrame);
    drop(guard);
    let log = logged_text(&buffer);
    let lines = log.lines().filter(|line| line.contains(" INFO ")).collect::<Vec<_>>();
    let first = lines.get(1).ok_or("no end line")?;
    let length = marked.len();
    let counts = format!("seconds=1 typed_bytes={length} shown_bytes={}", length + length);
    assert!(
        first.contains(SESSION_ID) && first.contains("platform_ended_05") && first.contains(&counts),
        "{first}"
    );
    let started = lines.iter().filter(|line| line.contains("terminal relay started")).count();
    let stopped = lines.iter().filter(|line| line.contains("terminal relay ended")).count();
    assert_eq!((started, stopped, lines.len()), (RELAYS, RELAYS, RELAYS + RELAYS));
    assert!(!log.contains(MARKER), "{log}");
    Ok(())
}


/// The close of the peer that sent a reason is answered by the library with the same reason; it goes back to that peer alone.
#[test]
fn a_raw_frame_is_only_a_sign_of_life() -> TestResult {
    assert!(matches!(from_platform(Message::Frame(Frame::pong(Vec::new()))), Incoming::Alive));
    Ok(())
}


#[test]
fn each_end_has_its_word() -> TestResult {
    const AGENT_EXIT: u8 = 0x0b;
    let words = [
        (RelayEnd::BrowserClosed, "browser_closed"),
        (RelayEnd::BrowserLost, "browser_lost"),
        (RelayEnd::BrowserDead, "browser_dead"),
        (RelayEnd::BrowserFrame, "browser_frame"),
        (RelayEnd::SlowClient, "slow_client"),
        (RelayEnd::SessionEnded, "session_ended"),
        (RelayEnd::PlatformEnded(AGENT_EXIT), "platform_ended_0b"),
        (RelayEnd::PlatformGone, "platform_gone"),
        (RelayEnd::PlatformDead, "platform_dead"),
        (RelayEnd::PlatformStalled, "platform_stalled"),
        (RelayEnd::PlatformFrame, "platform_frame"),
        (RelayEnd::StepCap, "step_cap"),
    ];
    words.iter().for_each(|(end, word)| assert_eq!(end.to_string(), *word));
    Ok(())
}


/// Hostile framing: 1 GB announced, fragments that never end, a frame that comes one byte a second.
#[tokio::test(start_paused = true)]
async fn hostile_frames_of_a_browser_end_the_relay() -> TestResult {
    const HUGE: u64 = 1 << 30;
    const FRAGMENT: usize = 40_000;
    const DRIPS: usize = 60;
    const BINARY_OPEN: u8 = 2;
    let mut announced = rig(USUAL).await?;
    announced.browser.write_all(&raw_frame(&[], HUGE)).await?;
    let (_, heard) = attend(speak(announced.stub, Role::Server).await, announced.began);
    let (end, at) = ended(&mut announced.done, announced.began).await?;
    assert_eq!(end, RelayEnd::BrowserLost);
    assert_at(at, Duration::ZERO);
    assert_eq!(said(&timeout(HANG_GUARD, heard).await??), then_close(&[USER_CLOSE]));

    let mut fragments = rig(USUAL).await?;
    let (_, _heard) = attend(speak(fragments.stub, Role::Server).await, fragments.began);
    let mut part = raw_frame(&data(FRAGMENT), u64::try_from(FRAGMENT + 1)?);
    part.splice(..1, [BINARY_OPEN]);
    fragments.browser.write_all(&part).await?;
    part.splice(..1, [0]);
    for _fragment in 0..DRIPS {
        let _written = fragments.browser.write_all(&part).await.is_ok();
    }
    assert_eq!(ended(&mut fragments.done, fragments.began).await?.0, RelayEnd::BrowserLost);

    let mut dripping = rig(USUAL).await?;
    let (_, drip_heard) = attend(speak(dripping.stub, Role::Server).await, dripping.began);
    let slow = raw_frame(&data(DRIPS), u64::try_from(DRIPS + 1)?);
    for byte in slow.iter().take(DRIPS) {
        let _taken = dripping.browser.write_all(&[*byte]).await.is_ok();
        sleep(SECOND).await;
    }
    assert_eq!(ended(&mut dripping.done, dripping.began).await?.0, RelayEnd::BrowserDead);
    assert_at(time_of(&timeout(HANG_GUARD, drip_heard).await??, USER_CLOSE)?, DEAD_LIMIT);
    Ok(())
}


/// The judge has the bound of its own, whatever sizes the socket was given.
#[test]
fn a_message_of_the_browser_is_judged_by_its_length() -> TestResult {
    assert_eq!(judge_browser(data(DATA_CAP).into()).map(|message| message.len()), Ok(DATA_CAP + 1));
    assert_eq!(judge_browser(data(DATA_CAP + 1).into()), Err(RelayEnd::BrowserFrame));
    Ok(())
}


/// Each ping costs one write, so these pings fill more than thirty turns of the task: a fixed order of the directions would read them all, and the text behind them, before it looks at the web session.
#[tokio::test(start_paused = true)]
async fn a_flood_of_pings_never_starves_the_watch_of_the_session() -> TestResult {
    const PINGS: usize = 8_000;
    const PING_FRAME: [u8; 6] = [0x89, 0x80, 0, 0, 0, 0];
    const TEXT_FRAME: [u8; 6] = [0x81, 0x80, 0, 0, 0, 0];
    let mut rig = rig(USUAL).await?;
    let (_, stub_heard) = attend(speak(rig.stub, Role::Server).await, rig.began);
    sleep(SECOND).await;
    rig.browser.write_all(&[PING_FRAME.repeat(PINGS), TEXT_FRAME.to_vec()].concat()).await?;
    drop_session(&rig.state, &rig.key);
    advance(PERIOD).await;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, RelayEnd::SessionEnded);
    assert_eq!(said(&timeout(HANG_GUARD, stub_heard).await??), then_close(&[USER_CLOSE]));
    Ok(())
}
