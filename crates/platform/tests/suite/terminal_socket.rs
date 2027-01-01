use crate::commands_site::{anchor, capture};
use crate::types::{Driven, Driver, TestError, TestResult};
use agent_channel::model::MAX_SHELL_BYTES_PER_SESSION;
use axum::extract::ws::{WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use futures_util::StreamExt;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use platform::terminal_socket::{
    apply_event, pump, run_steps, start_state, terminal_channels, terminal_upgrade, PumpEnd, PumpEnds, PumpEvent, Revocation, SessionSide,
};
use platform::terminal_wire::ClientItem;
use platform::types::EndCause;
use remote_shell::policy::{validate_policy, ShellPolicy, ValidatedPolicy};
use remote_shell::session::{session_step, CloseReason, SessionEvent, SessionState};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::oneshot;
use tokio::time::{interval, sleep, timeout, Instant};
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;
use zeroize::Zeroizing;


/// Virtual time: the clock is paused and jumps, so this guard costs nothing.
const HANG_GUARD: Duration = Duration::from_secs(86_400);


/// Bytes each direction of the in-memory link holds, as a small TCP window would.
const LINK_BYTES: usize = 65_536;


const HEAD_BYTES: usize = 4_096;


const MARKER: &str = "peer-bytes-marker";


const SESSION: &str = "0123456789abcdef0123456789abcdef";


const WORD: &str = "permission_lost";


const TEXT: u8 = 1;


pub const BINARY: u8 = 2;


pub const CONTINUATION: u8 = 0;


const CLOSE: u8 = 8;


pub const PING: u8 = 9;


const FINAL: u8 = 0x80;


const MASKED: u8 = 0x80;


const LONG_LENGTH: u8 = 127;


const DATA_CAP: usize = 65_536;


const QUEUED_ITEMS: usize = 32;


const PRODUCTION_STEPS: u64 = 10_000_000;


const MS: Duration = Duration::from_millis(1);


const PING_AT: Duration = Duration::from_secs(15);


const BEFORE_PING: Duration = Duration::from_secs(7);


const DEAD_AT: Duration = Duration::from_secs(20);


const SEND_LIMIT: Duration = Duration::from_secs(10);


const ROOM_LIMIT: Duration = Duration::from_secs(10);


const CLOSE_LIMIT: Duration = Duration::from_secs(5);


const FRAMES_A_SECOND: usize = 1_000;


/// Our empty ping and close frames, as they leave the server.
const PING_FRAME: [u8; 2] = [0x89, 0];


const CLOSE_FRAME: [u8; 2] = [0x88, 0];


const HUGE: usize = 1 << 62;


const RESIZE_1_BY_2: &[u8] = &[1, 0, 1, 0, 2];


const USER_CLOSE: &[u8] = &[2];


const OUT_FRAME: &[u8; 6] = b"\x82\x04\x00out";


const END_LENGTH: usize = 4;


const END_AGENT_EXIT: &[u8; END_LENGTH] = b"\x82\x02\x03\x0b";


const END_IDLE_TIMEOUT: &[u8; END_LENGTH] = b"\x82\x02\x03\x01";


const END_CHANNEL_DEAD: &[u8; END_LENGTH] = b"\x82\x02\x03\x04";


/// The last output, the end with its reason, the close.
const LAST_WORDS: &[u8; 12] = b"\x82\x04\x00bye\x82\x02\x03\x0b\x88\x00";


struct Seat {
    ends: PumpEnds,
    done: oneshot::Sender<(PumpEnd, Instant)>,
    driver: Driver,
    revocation: Revocation,
}


pub struct Rig {
    pub link: DuplexStream,
    pub side: SessionSide,
    pub done: oneshot::Receiver<(PumpEnd, Instant)>,
    revoke: Option<oneshot::Sender<&'static str>>,
    cause: EndCause,
    head: String,
    began: Instant,
}


fn production(socket: WebSocket, ends: PumpEnds, revocation: Revocation) -> Driven {
    Box::pin(pump(socket, ends, revocation))
}


async fn attach(State(seat): State<Arc<Mutex<Option<Seat>>>>, upgrade: WebSocketUpgrade) -> Response {
    let taken = seat.lock().map(|mut held| held.take());
    match taken {
        Ok(Some(Seat {
            ends,
            done,
            driver,
            revocation,
        })) => terminal_upgrade(upgrade).on_upgrade(move |socket| async move {
            let end = driver(socket, ends, revocation).await;
            if done.send((end, Instant::now())).is_err() {
                tracing::debug!("the test does not wait for this end");
            }
        }),
        _taken_or_poisoned => StatusCode::CONFLICT.into_response(),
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


async fn rig_with(driver: Driver, headers: &str, max_steps: Option<u64>) -> Result<Rig, TestError> {
    rig_over(LINK_BYTES, driver, headers, max_steps).await
}


async fn rig_over(link_bytes: usize, driver: Driver, headers: &str, max_steps: Option<u64>) -> Result<Rig, TestError> {
    let (mut ends, side) = terminal_channels();
    ends.max_steps = max_steps.unwrap_or(ends.max_steps);
    let (sender, done) = oneshot::channel();
    let (revoke, word) = oneshot::channel();
    let cause = EndCause::default();
    let revocation = Revocation {
        word,
        cause: Arc::clone(&cause),
        session: SESSION.to_owned(),
    };
    let seat = Arc::new(Mutex::new(Some(Seat {
        ends,
        done: sender,
        driver,
        revocation,
    })));
    let router = Router::new().route("/terminal", get(attach)).with_state(seat);
    let (mut link, server) = duplex(link_bytes);
    let connection = http1::Builder::new()
        .serve_connection(TokioIo::new(server), TowerToHyperService::new(router))
        .with_upgrades();
    tokio::spawn(connection);
    let request = format!(
        "GET /terminal HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{headers}\r\n"
    );
    link.write_all(request.as_bytes()).await?;
    let head = timeout(HANG_GUARD, read_head(&mut link)).await??;
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    Ok(Rig {
        link,
        side,
        done,
        revoke: Some(revoke),
        cause,
        head,
        began: Instant::now(),
    })
}


pub async fn rig() -> Result<Rig, TestError> {
    rig_with(production, "", None).await
}


/// One client frame, masked with zeros, whose header declares `declared` bytes whatever the payload is.
pub fn frame_declaring(first: u8, payload: &[u8], declared: usize) -> Result<Vec<u8>, TestError> {
    let mut bytes = vec![first, MASKED | LONG_LENGTH];
    bytes.extend_from_slice(&u64::try_from(declared)?.to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 0]);
    bytes.extend_from_slice(payload);
    Ok(bytes)
}


pub fn frame(opcode: u8, payload: &[u8]) -> Result<Vec<u8>, TestError> {
    frame_declaring(FINAL | opcode, payload, payload.len())
}


pub fn typed(length: usize) -> Vec<u8> {
    let mut message = vec![b'x'; length + 1];
    if let Some(tag) = message.first_mut() {
        *tag = 0;
    }
    message
}


/// The end of the pump and the virtual time since the upgrade.
async fn ended(done: &mut oneshot::Receiver<(PumpEnd, Instant)>, began: Instant) -> Result<(PumpEnd, Duration), TestError> {
    let (end, at) = timeout(HANG_GUARD, done).await??;
    Ok((end, at.duration_since(began)))
}


/// A paused timer may fire up to a millisecond or two late, never early.
fn assert_at(measured: Duration, expected: Duration) {
    assert!(
        measured >= expected && measured <= expected + MS + MS + MS,
        "{measured:?} for {expected:?}"
    );
}


async fn received(side: &mut SessionSide) -> Result<Option<ClientItem>, TestError> {
    Ok(timeout(HANG_GUARD, side.input.recv()).await?)
}


async fn all_the_client_reads(link: &mut DuplexStream) -> Result<Vec<u8>, TestError> {
    let mut read = Vec::new();
    timeout(HANG_GUARD, link.read_to_end(&mut read)).await??;
    Ok(read)
}


async fn send_output(side: &SessionSide, data: Vec<u8>) -> Result<(), TestError> {
    Ok(timeout(HANG_GUARD, side.output.send(Zeroizing::new(data))).await??)
}


/// Fills the input queue, then one more item that waits for room.
async fn fill_input(link: &mut DuplexStream) -> Result<(), TestError> {
    for _item in 0..=QUEUED_ITEMS {
        link.write_all(&frame(BINARY, &typed(1))?).await?;
    }
    sleep(MS).await;
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_channels_carry_the_production_bounds() -> TestResult {
    let (ends, side) = terminal_channels();
    assert_eq!((ends.input.max_capacity(), side.output.max_capacity()), (QUEUED_ITEMS, QUEUED_ITEMS));
    assert_eq!(ends.max_steps, PRODUCTION_STEPS);
    Ok(())
}


async fn show_upgrade(upgrade: WebSocketUpgrade) -> String {
    format!("{:?}", terminal_upgrade(upgrade))
}


#[tokio::test(start_paused = true)]
async fn the_upgrade_carries_the_four_sizes() -> TestResult {
    let (mut link, server) = duplex(LINK_BYTES);
    let router = Router::new().route("/terminal", get(show_upgrade));
    tokio::spawn(
        http1::Builder::new()
            .serve_connection(TokioIo::new(server), TowerToHyperService::new(router))
            .with_upgrades(),
    );
    link.write_all(
        b"GET /terminal HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade, close\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    )
    .await?;
    let shown = String::from_utf8(all_the_client_reads(&mut link).await?)?;
    for size in [
        "max_frame_size: Some(65537),",
        "max_message_size: Some(65537),",
        "read_buffer_size: 16384,",
        " write_buffer_size: 65536,",
        "max_write_buffer_size: 262144,",
        "accept_unmasked_frames: false",
    ] {
        assert!(shown.contains(size), "{size} in {shown}");
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_offered_extension_or_protocol_is_never_echoed() -> TestResult {
    let offered = format!("Sec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Protocol: {MARKER}\r\n");
    let rig = rig_with(production, &offered, None).await?;
    let head = rig.head.to_ascii_lowercase();
    assert!(
        !head.contains("extensions") && !head.contains("protocol:") && !head.contains(MARKER),
        "{head}"
    );
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_items_of_a_client_arrive_in_order() -> TestResult {
    let mut rig = rig().await?;
    rig.link.write_all(&frame(BINARY, &typed(DATA_CAP))?).await?;
    rig.link.write_all(&frame(BINARY, RESIZE_1_BY_2)?).await?;
    rig.link.write_all(&frame(BINARY, USER_CLOSE)?).await?;
    assert!(received(&mut rig.side).await? == Some(ClientItem::Data(Zeroizing::new(vec![b'x'; DATA_CAP]))));
    let (cols, rows) = (1, 1 + 1);
    assert!(received(&mut rig.side).await? == Some(ClientItem::Resize { cols, rows }));
    assert!(received(&mut rig.side).await?.is_none());
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::ClientClosed);
    assert_at(at, Duration::ZERO);
    assert_eq!(all_the_client_reads(&mut rig.link).await?, CLOSE_FRAME);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn an_oversized_header_ends_the_socket_before_its_payload() -> TestResult {
    for declared in [DATA_CAP + 1 + 1, HUGE] {
        let mut rig = rig().await?;
        rig.link.write_all(&frame_declaring(FINAL | BINARY, &[], declared)?).await?;
        let (end, at) = ended(&mut rig.done, rig.began).await?;
        assert_eq!(end, PumpEnd::Broken, "{declared}");
        assert_at(at, Duration::ZERO);
        assert!(received(&mut rig.side).await?.is_none());
        assert!(all_the_client_reads(&mut rig.link).await?.is_empty(), "a broken socket is cut");
    }
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn fragments_over_the_cap_end_the_socket() -> TestResult {
    const PART: usize = 40_000;
    let mut rig = rig().await?;
    rig.link.write_all(&frame_declaring(BINARY, &vec![0; PART], PART)?).await?;
    rig.link.write_all(&frame_declaring(CONTINUATION, &vec![0; PART], PART)?).await?;
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::Broken);
    assert_at(at, Duration::ZERO);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_text_frame_ends_the_socket() -> TestResult {
    let mut rig = rig().await?;
    rig.link.write_all(&frame(TEXT, b"\0ls")?).await?;
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::BadFrame);
    assert!(received(&mut rig.side).await?.is_none());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_lost_link_is_broken_and_a_close_frame_is_the_client() -> TestResult {
    let mut lost = rig().await?;
    drop(lost.link);
    assert_eq!(ended(&mut lost.done, lost.began).await?.0, PumpEnd::Broken);
    let mut unmasked = rig().await?;
    unmasked.link.write_all(&[FINAL | BINARY, 1, 0]).await?;
    assert_eq!(ended(&mut unmasked.done, unmasked.began).await?.0, PumpEnd::Broken);
    let mut closing = rig().await?;
    closing.link.write_all(&frame(CLOSE, &[])?).await?;
    assert_eq!(ended(&mut closing.done, closing.began).await?.0, PumpEnd::ClientClosed);
    assert_eq!(all_the_client_reads(&mut closing.link).await?, CLOSE_FRAME);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_socket_past_its_steps_is_broken() -> TestResult {
    const STEPS: u64 = 3;
    let mut rig = rig_with(production, "", Some(STEPS)).await?;
    for _ping in 1..STEPS {
        rig.link.write_all(&frame(PING, &[])?).await?;
    }
    sleep(MS).await;
    assert!(rig.done.try_recv().is_err());
    rig.link.write_all(&frame(PING, &[])?).await?;
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::Broken);
    assert!(at < PING_AT, "{at:?}");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_silent_client_is_dead_after_twenty_seconds() -> TestResult {
    let mut rig = rig().await?;
    let mut ping = [0; PING_FRAME.len()];
    timeout(HANG_GUARD, rig.link.read_exact(&mut ping)).await??;
    assert_eq!(ping, PING_FRAME);
    assert_at(rig.began.elapsed(), PING_AT);
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::Dead);
    assert_at(at, DEAD_AT);
    assert!(all_the_client_reads(&mut rig.link).await?.is_empty(), "a dead socket is cut");
    Ok(())
}


/// The client answers four pings, at 15 to 60 s, then reads nothing more: dead 20 s after its last pong.
#[tokio::test(start_paused = true)]
async fn a_pong_keeps_it_alive() -> TestResult {
    const PINGS: u32 = 5;
    let mut rig = rig().await?;
    let mut client = WebSocketStream::from_raw_socket(rig.link, Role::Client, None).await;
    for _ping in 0..PINGS {
        let message = timeout(HANG_GUARD, client.next()).await?.ok_or("the server left")??;
        assert_eq!(message, Message::Ping(Vec::new().into()));
    }
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::Dead);
    let last_pong = PING_AT * (PINGS - 1);
    assert!(at >= last_pong + DEAD_AT && at < last_pong + DEAD_AT + PING_AT, "{at:?}");
    Ok(())
}


/// A send blocked for 9 s from the 12th second is not silence: dead at 29 s, not at 20.
#[tokio::test(start_paused = true)]
async fn a_blocked_send_does_not_count_as_silence() -> TestResult {
    const SENT_AT: Duration = Duration::from_secs(12);
    const BLOCKED: Duration = Duration::from_secs(9);
    let mut rig = rig().await?;
    sleep(SENT_AT).await;
    send_output(&rig.side, vec![0; DATA_CAP]).await?;
    sleep(BLOCKED).await;
    assert!(!rig.side.output.is_closed());
    let read = all_the_client_reads(&mut rig.link).await?;
    assert!(read.len() > DATA_CAP);
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::Dead);
    assert_at(at, DEAD_AT + BLOCKED);
    Ok(())
}


/// Applies the silence timer once the test says a message is ready, then once more with nothing to read.
fn silent_twice(socket: WebSocket, ends: PumpEnds, _revocation: Revocation) -> Driven {
    Box::pin(async move {
        let mut state = start_state(socket, ends);
        let signal = state.ends.output.recv().await;
        let ready = apply_event(&mut state, PumpEvent::Silent).await;
        let alive = signal.is_some() && ready.is_ok() && state.pending.is_some();
        let nothing = apply_event(&mut state, PumpEvent::Silent).await;
        nothing.err().filter(|_end| alive).unwrap_or(PumpEnd::Broken)
    })
}


#[tokio::test(start_paused = true)]
async fn a_ready_message_wins_over_the_silence_timer() -> TestResult {
    let mut rig = rig_with(silent_twice, "", None).await?;
    rig.link.write_all(&frame(BINARY, &typed(1))?).await?;
    send_output(&rig.side, Vec::new()).await?;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::Dead);
    let mut gone = rig_with(silent_twice, "", None).await?;
    drop(gone.link);
    send_output(&gone.side, Vec::new()).await?;
    assert_eq!(ended(&mut gone.done, gone.began).await?.0, PumpEnd::Broken);
    Ok(())
}


/// Output is always ready, since every send waits for the client and the queue fills meanwhile: the client's close is read all the same.
#[tokio::test(start_paused = true)]
async fn a_flood_of_output_never_starves_the_client() -> TestResult {
    const FLOOD: usize = 200;
    let mut rig = rig().await?;
    let output = rig.side.output.clone();
    let producer = tokio::spawn(async move {
        let mut taken = 0;
        for _frame in 0..FLOOD {
            taken += usize::from(output.send(Zeroizing::new(vec![0; DATA_CAP])).await.is_ok());
        }
        taken
    });
    rig.link.write_all(&frame(BINARY, USER_CLOSE)?).await?;
    let (mut reading, _writing) = tokio::io::split(rig.link);
    let reader = tokio::spawn(async move {
        let mut read = Vec::new();
        reading.read_to_end(&mut read).await
    });
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::ClientClosed);
    assert!(timeout(HANG_GUARD, producer).await?? < FLOOD);
    timeout(HANG_GUARD, reader).await???;
    Ok(())
}


/// Empty continuations never surface as a message, and one turn of the task reads 2 MiB of them at most: the output leaves during such a flood, not after it.
#[tokio::test(start_paused = true)]
async fn a_flood_of_continuations_never_starves_the_output() -> TestResult {
    const FLOOD_BYTES: usize = 33_554_432;
    let mut rig = rig_over(FLOOD_BYTES + LINK_BYTES, production, "", None).await?;
    let empty = frame_declaring(CONTINUATION, &[], 0)?;
    let mut flood = frame_declaring(BINARY, &[], 0)?;
    flood.extend(empty.repeat(FLOOD_BYTES / empty.len()));
    flood.extend(frame(CONTINUATION, USER_CLOSE)?);
    rig.link.write_all(&flood).await?;
    send_output(&rig.side, b"out".to_vec()).await?;
    let mut read = [0; OUT_FRAME.len()];
    timeout(HANG_GUARD, rig.link.read_exact(&mut read)).await??;
    assert_eq!(&read, OUT_FRAME);
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::ClientClosed);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_client_that_never_reads_hits_the_send_deadline() -> TestResult {
    let mut rig = rig().await?;
    send_output(&rig.side, vec![0; DATA_CAP]).await?;
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::SlowClient);
    assert_at(at, SEND_LIMIT);
    assert!(rig.side.output.is_closed());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_full_input_queue_stops_the_reads_then_stalls() -> TestResult {
    let mut rig = rig().await?;
    fill_input(&mut rig.link).await?;
    assert_eq!(rig.side.input.len(), QUEUED_ITEMS);
    let flood = frame(BINARY, &typed(DATA_CAP))?;
    let written = timeout(CLOSE_LIMIT, async {
        rig.link.write_all(&flood).await?;
        rig.link.write_all(&flood).await
    })
    .await;
    assert!(written.is_err(), "the socket is still read");
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::Stalled);
    assert_at(at, ROOM_LIMIT + CLOSE_LIMIT);
    assert_eq!(rig.side.input.len(), QUEUED_ITEMS);
    Ok(())
}


/// Room after 9 s, three times over: the wait starts again for each item and never counts as silence.
#[tokio::test(start_paused = true)]
async fn an_input_queue_drained_in_time_goes_on() -> TestResult {
    const DRAINED_AFTER: Duration = Duration::from_secs(9);
    const ROUNDS: usize = 3;
    let mut rig = rig().await?;
    fill_input(&mut rig.link).await?;
    for _round in 0..ROUNDS {
        rig.link.write_all(&frame(BINARY, &typed(1))?).await?;
        sleep(DRAINED_AFTER).await;
        assert!(received(&mut rig.side).await?.is_some());
    }
    sleep(MS).await;
    assert!(rig.done.try_recv().is_err());
    for _item in 0..=QUEUED_ITEMS {
        assert!(received(&mut rig.side).await?.is_some());
    }
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::ClientClosed);
    Ok(())
}


/// Room after 9 s, then nothing from the client: dead 20 s after the room, at 29 s.
#[tokio::test(start_paused = true)]
async fn a_wait_for_room_does_not_count_as_silence() -> TestResult {
    const DRAINED_AFTER: Duration = Duration::from_secs(9);
    let mut rig = rig().await?;
    fill_input(&mut rig.link).await?;
    sleep(DRAINED_AFTER).await;
    assert!(received(&mut rig.side).await?.is_some());
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::Dead);
    assert_at(at, DEAD_AT + DRAINED_AFTER + MS);
    Ok(())
}


/// With an item waiting for room, from the 8th to the 18th second, the output, the ping of the 15th and the end still leave.
#[tokio::test(start_paused = true)]
async fn a_full_input_queue_never_stops_the_output() -> TestResult {
    const FILLED_AT: Duration = Duration::from_secs(8);
    let mut rig = rig().await?;
    sleep(FILLED_AT).await;
    fill_input(&mut rig.link).await?;
    send_output(&rig.side, b"out".to_vec()).await?;
    let mut read = [0; OUT_FRAME.len()];
    timeout(MS, rig.link.read_exact(&mut read)).await??;
    assert_eq!(&read, OUT_FRAME);
    let mut ping = [0; PING_FRAME.len()];
    timeout(HANG_GUARD, rig.link.read_exact(&mut ping)).await??;
    assert_eq!(ping, PING_FRAME);
    assert_at(rig.began.elapsed(), PING_AT);
    let SessionSide { input, output, end, .. } = rig.side;
    assert!(end.send(CloseReason::AgentExit).is_ok());
    drop(output);
    let mut last = [0; END_LENGTH];
    timeout(MS, rig.link.read_exact(&mut last)).await??;
    assert_eq!(&last, END_AGENT_EXIT);
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::Ended);
    assert_eq!(input.len(), QUEUED_ITEMS);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_session_that_no_longer_listens_discards_the_input() -> TestResult {
    let mut rig = rig().await?;
    let SessionSide { input, output, end, .. } = rig.side;
    drop(input);
    for _item in 0..=QUEUED_ITEMS {
        rig.link.write_all(&frame(BINARY, &typed(1))?).await?;
    }
    sleep(MS).await;
    assert!(rig.done.try_recv().is_err());
    assert!(end.send(CloseReason::IdleTimeout).is_ok());
    drop(output);
    let mut last = [0; END_LENGTH];
    timeout(MS, rig.link.read_exact(&mut last)).await??;
    assert_eq!(&last, END_IDLE_TIMEOUT);
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::Ended);
    assert_eq!(all_the_client_reads(&mut rig.link).await?, CLOSE_FRAME);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_1001st_frame_of_a_second_is_over_budget() -> TestResult {
    let mut rig = rig().await?;
    let second = frame(PING, &[])?.repeat(FRAMES_A_SECOND);
    rig.link.write_all(&second).await?;
    sleep(Duration::from_secs(1)).await;
    rig.link.write_all(&second).await?;
    sleep(MS).await;
    assert!(rig.done.try_recv().is_err());
    rig.link.write_all(&frame(PING, &[])?).await?;
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::OverBudget);
    assert_at(at, Duration::from_secs(1));
    Ok(())
}


/// Pongs get no reply, so the close frame is all the client can read.
#[tokio::test(start_paused = true)]
async fn a_client_over_budget_gets_the_close_handshake() -> TestResult {
    let mut rig = rig().await?;
    rig.link.write_all(&frame(PING + 1, &[])?.repeat(FRAMES_A_SECOND + 1)).await?;
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    assert_eq!(all_the_client_reads(&mut rig.link).await?, CLOSE_FRAME);
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::OverBudget);
    Ok(())
}


/// The first byte of the output proves the send has started, and the link is too small for it to have finished.
#[tokio::test(start_paused = true)]
async fn a_link_lost_during_a_blocked_send_is_broken() -> TestResult {
    let mut rig = rig().await?;
    send_output(&rig.side, vec![0; DATA_CAP]).await?;
    timeout(HANG_GUARD, rig.link.read_u8()).await??;
    drop(rig.link);
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::Broken);
    assert_at(at, Duration::ZERO);
    Ok(())
}


/// The production loop with a meter four bytes short of the byte budget of a session.
fn nearly_spent(socket: WebSocket, ends: PumpEnds, _revocation: Revocation) -> Driven {
    const LEFT: u64 = 4;
    Box::pin(async move {
        let mut state = start_state(socket, ends);
        state.meter.bytes = MAX_SHELL_BYTES_PER_SESSION - LEFT;
        run_steps(&mut state).await
    })
}


#[tokio::test(start_paused = true)]
async fn every_kind_of_message_counts_its_bytes() -> TestResult {
    for opcode in [TEXT, BINARY, PING, PING + 1] {
        let mut rig = rig_with(nearly_spent, "", None).await?;
        rig.link.write_all(&frame(opcode, b"\0four")?).await?;
        assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::OverBudget, "{opcode}");
    }
    let mut exact = rig_with(nearly_spent, "", None).await?;
    exact.link.write_all(&frame(BINARY, b"\0thr")?).await?;
    assert!(received(&mut exact.side).await?.is_some());
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_end_frame_is_sent_before_the_close() -> TestResult {
    let mut rig = rig().await?;
    let SessionSide {
        input: _input, output, end, ..
    } = rig.side;
    output.send(Zeroizing::new(b"bye".to_vec())).await?;
    assert!(end.send(CloseReason::AgentExit).is_ok());
    drop(output);
    let mut read = [0; LAST_WORDS.len()];
    timeout(MS, rig.link.read_exact(&mut read)).await??;
    assert_eq!(&read, LAST_WORDS);
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    let (last, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(last, PumpEnd::Ended);
    assert_at(at, Duration::ZERO);
    Ok(())
}


/// The queue is full and the client reads nothing yet: the end still arrives, after every queued frame.
#[tokio::test(start_paused = true)]
async fn a_full_output_queue_never_loses_the_end() -> TestResult {
    let mut rig = rig().await?;
    for _frame in 0..=QUEUED_ITEMS {
        send_output(&rig.side, vec![b'o'; DATA_CAP]).await?;
    }
    let SessionSide {
        input: _input, output, end, ..
    } = rig.side;
    assert!(output.try_send(Zeroizing::new(Vec::new())).is_err());
    assert!(end.send(CloseReason::MaxDuration).is_ok());
    drop(output);
    let mut client = WebSocketStream::from_raw_socket(rig.link, Role::Client, None).await;
    let mut lengths = Vec::new();
    for _frame in 0..=QUEUED_ITEMS {
        let message = timeout(HANG_GUARD, client.next()).await?.ok_or("the server left")??;
        lengths.push(message.into_data().len());
    }
    assert_eq!(lengths, vec![DATA_CAP + 1; QUEUED_ITEMS + 1]);
    let last = timeout(HANG_GUARD, client.next()).await?.ok_or("no end")??;
    assert_eq!(last.into_data().as_ref(), b"\x03\x02");
    assert_eq!(timeout(HANG_GUARD, client.next()).await?.ok_or("no close")??, Message::Close(None));
    assert!(timeout(HANG_GUARD, client.next()).await?.is_none());
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::Ended);
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn a_session_gone_without_a_reason_is_channel_dead() -> TestResult {
    let mut rig = rig().await?;
    drop(rig.side);
    let mut last = [0; END_LENGTH];
    timeout(MS, rig.link.read_exact(&mut last)).await??;
    assert_eq!(&last, END_CHANNEL_DEAD);
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::Ended);
    Ok(())
}


/// The session learns the end at once; the client has 5 s to answer, whatever it sends meanwhile.
#[tokio::test(start_paused = true)]
async fn a_client_that_ignores_the_close_is_cut() -> TestResult {
    let mut rig = rig().await?;
    rig.link.write_all(&frame(BINARY, &[])?).await?;
    assert!(received(&mut rig.side).await?.is_none());
    assert!(rig.side.output.is_closed());
    assert_at(rig.began.elapsed(), Duration::ZERO);
    sleep(Duration::from_secs(1)).await;
    rig.link.write_all(&frame(BINARY, &typed(1))?).await?;
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::BadFrame);
    assert_at(at, CLOSE_LIMIT);
    assert_eq!(all_the_client_reads(&mut rig.link).await?, CLOSE_FRAME);
    Ok(())
}


/// The last frame of an ended session has the send deadline too, and a client that misses it is cut with no handshake.
#[tokio::test(start_paused = true)]
async fn an_end_the_client_never_reads_is_slow_client() -> TestResult {
    let (_guard, captured) = capture();
    let mut rig = rig().await?;
    const FITS: usize = LINK_BYTES - 1 - 4;
    send_output(&rig.side, vec![0; FITS]).await?;
    drop(rig.side);
    let (end, at) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::SlowClient);
    assert_at(at, SEND_LIMIT);
    let text = String::from_utf8(captured.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert!(text.contains("terminal_socket_end=\"slow_client\""), "{text}");
    Ok(())
}


#[tokio::test(start_paused = true)]
async fn the_log_holds_one_word_and_no_peer_byte() -> TestResult {
    let (_guard, captured) = capture();
    let offered = format!("Sec-WebSocket-Protocol: {MARKER}\r\nX-Marker: {MARKER}\r\n");
    let mut bad = rig_with(production, &offered, None).await?;
    bad.link.write_all(&frame(TEXT, MARKER.as_bytes())?).await?;
    bad.link.write_all(&frame(CLOSE, &[])?).await?;
    ended(&mut bad.done, bad.began).await?;
    let mut closing = rig().await?;
    let reason = [b"\x03\xe8", MARKER.as_bytes()].concat();
    closing.link.write_all(&frame(CLOSE, &reason)?).await?;
    ended(&mut closing.done, closing.began).await?;
    let text = String::from_utf8(captured.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    assert_eq!(text.matches("terminal_socket_end").count(), 1 + 1, "{text}");
    assert!(text.contains("bad_frame") && text.contains("client_closed"), "{text}");
    assert!(!text.contains(MARKER), "{text}");
    Ok(())
}


#[test]
fn every_end_has_its_word() -> TestResult {
    let words = [
        (PumpEnd::ClientClosed, "client_closed"),
        (PumpEnd::Ended, "ended"),
        (PumpEnd::Dead, "dead"),
        (PumpEnd::SlowClient, "slow_client"),
        (PumpEnd::Stalled, "stalled"),
        (PumpEnd::OverBudget, "over_budget"),
        (PumpEnd::BadFrame, "bad_frame"),
        (PumpEnd::Broken, "broken"),
        (PumpEnd::Revoked, "revoked"),
    ];
    for (end, word) in words {
        assert_eq!(end.to_string(), word);
    }
    Ok(())
}


const IDLE_LIMIT: u64 = 60;


const LONGEST: u64 = 120;


/// A stand-in for the recorder: every second and every item go through the real `session_step`, whose close it hands to the pump as the bridge must.
async fn bridge_double(mut side: SessionSide, policy: ValidatedPolicy) -> Result<(), TestError> {
    let began = Instant::now();
    let mut ticker = interval(Duration::from_secs(1));
    let mut state = SessionState::Open {
        opened_at: 0,
        last_activity: 0,
    };
    let mut steps = 0;
    while matches!(state, SessionState::Open { .. }) && steps < PRODUCTION_STEPS {
        let event = tokio::select! {
            _tick = ticker.tick() => SessionEvent::Tick,
            Some(_item) = side.input.recv() => SessionEvent::Input,
        };
        state = session_step(&policy, state, event, i64::try_from(began.elapsed().as_secs())?);
        steps += 1;
    }
    let reason = match state {
        SessionState::Closed(reason) => reason,
        SessionState::Open { .. } => CloseReason::ChannelDead,
    };
    side.end.send(reason).map_err(|_unheard| "the pump is gone")?;
    Ok(())
}


/// The pump has no duration of its own: what the client sends without typing never moves the idle end, and what it types never moves the longest one.
#[tokio::test(start_paused = true)]
async fn the_idle_and_the_maximum_duration_end_a_client_that_never_stops() -> TestResult {
    const EMPTY_FRAMES: usize = 1_000;
    let limits = ShellPolicy {
        idle_timeout_seconds: IDLE_LIMIT,
        max_duration_seconds: LONGEST,
        ..ShellPolicy::default()
    };
    let unfinished = frame_declaring(BINARY, &[], 0)?;
    let flood = [frame_declaring(CONTINUATION, &[], 0)?.repeat(EMPTY_FRAMES), frame(PING + 1, &[])?].concat();
    for (first, every_second, seconds, last_words) in [
        (unfinished, flood, IDLE_LIMIT, b"\x82\x02\x03\x01\x88\x00"),
        (Vec::new(), frame(BINARY, &typed(1))?, LONGEST, b"\x82\x02\x03\x02\x88\x00"),
    ] {
        let Rig {
            mut link,
            side,
            mut done,
            began,
            revoke: _kept,
            ..
        } = rig().await?;
        let double = bridge_double(side, validate_policy(&limits, "limits")?);
        let client = async {
            link.write_all(&first).await?;
            let mut open = true;
            for _second in 0..LONGEST + LONGEST {
                open = open && link.write_all(&every_second).await.is_ok();
                sleep(Duration::from_secs(u64::from(open))).await;
            }
            all_the_client_reads(&mut link).await
        };
        let (bridged, read, end) = tokio::join!(double, client, ended(&mut done, began));
        bridged?;
        let (last, at) = end?;
        assert_eq!(last, PumpEnd::Ended);
        assert_at(at, Duration::from_secs(seconds) + CLOSE_LIMIT);
        assert!(read?.ends_with(last_words));
    }
    Ok(())
}


/// Says the word to the pump and waits for what the session hears of it.
async fn revoked(rig: &mut Rig) -> Result<(PumpEnd, Duration), TestError> {
    rig.revoke.take().ok_or("said twice")?.send(WORD).map_err(|_unheard| "the pump is gone")?;
    let told = timeout(HANG_GUARD, &mut rig.side.pump_end).await??;
    Ok((told, rig.began.elapsed()))
}


/// At the moment the cause is said, it is written and the recorder has not heard of the end: its record can never miss it.
#[tokio::test(start_paused = true)]
async fn the_cause_is_written_before_the_session_hears_the_end() -> TestResult {
    anchor();
    let mut rig = rig().await?;
    let (_unused, silent) = oneshot::channel();
    let heard = Mutex::new(std::mem::replace(&mut rig.side.pump_end, silent));
    let (cause, seen) = (Arc::clone(&rig.cause), Arc::new(Mutex::new(Vec::new())));
    let notes = Arc::clone(&seen);
    let look = move || {
        if let (Some(word), Ok(mut end), Ok(mut kept)) = (cause.get(), heard.lock(), notes.lock()) {
            kept.push((*word, end.try_recv().ok()));
        }
        std::io::sink()
    };
    let dispatch = tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(look).finish());
    let _guard = tracing::dispatcher::set_default(&dispatch);
    rig.revoke.take().ok_or("said twice")?.send(WORD).map_err(|_unheard| "the pump is gone")?;
    let mut last = [0; END_LENGTH];
    timeout(HANG_GUARD, rig.link.read_exact(&mut last)).await??;
    let first = seen.lock().map_err(|_poisoned| "poisoned")?.first().copied();
    assert_eq!(first, Some((WORD, None)));
    Ok(())
}


/// The session hears it at once; the client reads `0x03 0x04`, then the close.
#[tokio::test(start_paused = true)]
async fn a_revoked_client_is_told_before_the_close() -> TestResult {
    let (_guard, captured) = capture();
    let mut rig = rig().await?;
    sleep(BEFORE_PING).await;
    let (told, at) = revoked(&mut rig).await?;
    assert_eq!(told, PumpEnd::Revoked);
    assert_at(at, BEFORE_PING);
    assert_eq!(rig.cause.get(), Some(&WORD));
    assert!(received(&mut rig.side).await?.is_none() && rig.side.output.is_closed());
    let mut last = [0; END_LENGTH];
    timeout(MS, rig.link.read_exact(&mut last)).await??;
    assert_eq!(&last, END_CHANNEL_DEAD);
    rig.link.write_all(&frame(CLOSE, &[])?).await?;
    assert_eq!(all_the_client_reads(&mut rig.link).await?, CLOSE_FRAME);
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::Revoked);
    let text = String::from_utf8(captured.lock().map_err(|_poisoned| "poisoned")?.clone())?;
    let warned: Vec<_> = text.lines().filter(|line| line.contains("terminal_revoked")).collect();
    assert_eq!(warned.len(), 1, "{text}");
    assert!(
        warned
            .iter()
            .all(|line| line.contains("WARN") && line.contains(SESSION) && line.contains(WORD) && line.contains("first=true")),
        "{warned:?}"
    );
    Ok(())
}


/// The checks are gone without a word: nobody knows any more whether the client may stay.
#[tokio::test(start_paused = true)]
async fn checks_that_are_lost_end_the_socket() -> TestResult {
    let mut rig = rig().await?;
    drop(rig.revoke.take());
    assert_eq!(timeout(HANG_GUARD, &mut rig.side.pump_end).await??, PumpEnd::Revoked);
    assert_eq!(rig.cause.get(), Some(&"recheck_lost"));
    Ok(())
}


/// The client reads nothing: the send in progress is cut at once for the session, and the client has the send limit for its last frame.
#[tokio::test(start_paused = true)]
async fn a_revocation_cuts_a_blocked_send() -> TestResult {
    const BLOCKED: Duration = Duration::from_secs(3);
    let mut rig = rig().await?;
    send_output(&rig.side, vec![0; DATA_CAP]).await?;
    sleep(BLOCKED).await;
    let (told, at) = revoked(&mut rig).await?;
    assert_eq!(told, PumpEnd::Revoked);
    assert_at(at, BLOCKED);
    let (end, over) = ended(&mut rig.done, rig.began).await?;
    assert_eq!(end, PumpEnd::SlowClient);
    assert_at(over, BLOCKED + SEND_LIMIT);
    Ok(())
}


/// 32 MiB of empty frames that end with the client's own close are ready with the word: the word is read first, not after the flood.
#[tokio::test(start_paused = true)]
async fn a_client_that_floods_never_hides_the_revocation() -> TestResult {
    const FLOOD_BYTES: usize = 33_554_432;
    let mut rig = rig_over(FLOOD_BYTES + LINK_BYTES, production, "", None).await?;
    let empty = frame_declaring(CONTINUATION, &[], 0)?;
    let mut flood = frame_declaring(BINARY, &[], 0)?;
    flood.extend(empty.repeat(FLOOD_BYTES / empty.len()));
    flood.extend(frame(CONTINUATION, USER_CLOSE)?);
    rig.link.write_all(&flood).await?;
    assert_eq!(revoked(&mut rig).await?.0, PumpEnd::Revoked);
    assert_eq!(rig.cause.get(), Some(&WORD));
    Ok(())
}


/// The agent's output is always ready and the client reads all of it: the flood is cut long before its end.
#[tokio::test(start_paused = true)]
async fn an_agent_that_floods_never_hides_the_revocation() -> TestResult {
    const FLOOD: usize = 2_000;
    let Rig {
        link,
        side,
        mut done,
        revoke,
        began,
        cause,
        ..
    } = rig().await?;
    let output = side.output.clone();
    let producer = tokio::spawn(async move {
        let mut taken = 0;
        for _frame in 0..FLOOD {
            taken += usize::from(output.send(Zeroizing::new(vec![0; DATA_CAP])).await.is_ok());
        }
        taken
    });
    let (mut reading, _writing) = tokio::io::split(link);
    let mut some = vec![0; DATA_CAP];
    timeout(HANG_GUARD, reading.read_exact(&mut some)).await??;
    revoke.ok_or("no sender")?.send(WORD).map_err(|_unheard| "the pump is gone")?;
    let reader = tokio::spawn(async move {
        let mut read = Vec::new();
        reading.read_to_end(&mut read).await
    });
    assert_eq!(ended(&mut done, began).await?.0, PumpEnd::Revoked);
    assert!(timeout(HANG_GUARD, producer).await?? < FLOOD);
    timeout(HANG_GUARD, reader).await???;
    assert_eq!(cause.get(), Some(&WORD));
    Ok(())
}


/// The word and the client's own close are both there before the first look: the word is read first, every time.
#[tokio::test(start_paused = true)]
async fn a_word_that_is_ready_wins_over_the_clients_close() -> TestResult {
    const TIMES: usize = 32;
    for _time in 0..TIMES {
        let mut rig = rig().await?;
        rig.link.write_all(&frame(BINARY, USER_CLOSE)?).await?;
        assert_eq!(revoked(&mut rig).await?.0, PumpEnd::Revoked);
    }
    Ok(())
}


/// The client has closed and the pump waits for its last frame: a word that comes then changes nothing.
#[tokio::test(start_paused = true)]
async fn a_word_after_the_clients_close_is_no_cause() -> TestResult {
    let mut rig = rig().await?;
    rig.link.write_all(&frame(BINARY, USER_CLOSE)?).await?;
    assert_eq!(timeout(HANG_GUARD, &mut rig.side.pump_end).await??, PumpEnd::ClientClosed);
    let said = rig.revoke.take().ok_or("said twice")?.send(WORD);
    assert_eq!(said, Err(WORD));
    assert_eq!(ended(&mut rig.done, rig.began).await?.0, PumpEnd::ClientClosed);
    assert_eq!(rig.cause.get(), None);
    Ok(())
}


/// The session ended by itself and the client is still reading its last output: the word cuts it, and the record keeps the session's own reason.
#[tokio::test(start_paused = true)]
async fn a_session_already_over_keeps_its_own_end() -> TestResult {
    let mut rig = rig().await?;
    for _frame in 0..=1 {
        send_output(&rig.side, vec![b'o'; DATA_CAP]).await?;
    }
    sleep(MS).await;
    let SessionSide {
        input: _input,
        output,
        end,
        mut pump_end,
    } = rig.side;
    assert!(end.send(CloseReason::AgentExit).is_ok());
    drop(output);
    rig.revoke.take().ok_or("said twice")?.send(WORD).map_err(|_unheard| "the pump is gone")?;
    assert_eq!(timeout(HANG_GUARD, &mut pump_end).await??, PumpEnd::Revoked);
    assert_eq!(rig.cause.get(), None);
    let mut client = WebSocketStream::from_raw_socket(rig.link, Role::Client, None).await;
    let first = timeout(HANG_GUARD, client.next()).await?.ok_or("the server left")??;
    assert_eq!(first.into_data().len(), DATA_CAP + 1);
    let last = timeout(HANG_GUARD, client.next()).await?.ok_or("no end")??;
    assert_eq!(last.into_data().as_ref(), b"\x03\x0b");
    Ok(())
}
