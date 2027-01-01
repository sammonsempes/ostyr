//! The relay of one browser terminal: it carries the messages both ways, reads their first byte and their length, and ends with either side or with the web session.

use crate::session::session_lives;
use crate::terminal::RelayPermit;
use crate::terminal_dial::MAX_WIRE_BYTES;
use crate::types::{JudgeFn, RelayReads, RelayWrites, SharedWeb};
use axum::body::Bytes;
use axum::extract::ws::{Message as BrowserMessage, WebSocket};
use futures_util::{SinkExt, StreamExt};
use std::fmt;
use std::future::ready;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{interval_at, sleep, timeout, Instant, Interval};
use tokio_tungstenite::tungstenite::{Error as SocketError, Message as PlatformMessage};
use tokio_tungstenite::WebSocketStream;
use tracing::{debug, info, warn};


/// Both sides: bytes of the terminal.
pub const TAG_DATA: u8 = 0x00;


/// Browser: columns then rows, two big-endian `u16`.
pub const TAG_RESIZE: u8 = 0x01;


/// Browser: the user closes the session.
pub const TAG_CLOSE: u8 = 0x02;


/// Platform: the session ended, with one reason byte.
pub const TAG_END: u8 = 0x03;


/// The tag and one typed byte.
pub const MIN_DATA_BYTES: usize = 2;


pub const RESIZE_BYTES: usize = 5;


pub const CLOSE_BYTES: usize = 1;


/// The reasons a platform may give.
pub const PLATFORM_REASONS: RangeInclusive<u8> = 0x01..=0x0f;


/// No reason a browser may trust: the page shows its general text.
pub const REASON_UNKNOWN: u8 = 0x00;


/// The platform's `REASON_CHANNEL_DEAD`.
pub const REASON_CHANNEL_DEAD: u8 = 0x04;


/// Said by web-ui alone, like `REASON_SESSION_ENDED`.
pub const REASON_SLOW_CLIENT: u8 = 0x80;


pub const REASON_SESSION_ENDED: u8 = 0x81;


/// Each side is pinged this often, whatever the other side does.
pub const RELAY_PING_SECONDS: u64 = 15;


/// A side that says nothing for this long, counted only while it could be read, is dead.
pub const RELAY_DEAD_SECONDS: u64 = 45;


pub const RELAY_SESSION_SECONDS: u64 = 15;


/// Each message to the browser leaves within this.
pub const BROWSER_SEND_SECONDS: u64 = 10;


/// Each message to the platform leaves within this: the platform itself waits 10 s for room.
pub const PLATFORM_SEND_SECONDS: u64 = 20;


/// The whole close handshake of one side.
pub const RELAY_CLOSE_SECONDS: u64 = 5;


/// The platform's `MAX_SESSION_STEPS`, for each direction.
pub const MAX_RELAY_STEPS: u64 = 10_000_000;


/// Why a relay ended; the word is the only thing logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayEnd {
    BrowserClosed,
    BrowserLost,
    BrowserDead,
    BrowserFrame,
    SlowClient,
    SessionEnded,
    PlatformEnded(u8),
    PlatformGone,
    PlatformDead,
    PlatformStalled,
    PlatformFrame,
    StepCap,
}


impl fmt::Display for RelayEnd {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RelayEnd::BrowserClosed => formatter.write_str("browser_closed"),
            RelayEnd::BrowserLost => formatter.write_str("browser_lost"),
            RelayEnd::BrowserDead => formatter.write_str("browser_dead"),
            RelayEnd::BrowserFrame => formatter.write_str("browser_frame"),
            RelayEnd::SlowClient => formatter.write_str("slow_client"),
            RelayEnd::SessionEnded => formatter.write_str("session_ended"),
            RelayEnd::PlatformEnded(reason) => write!(formatter, "platform_ended_{reason:02x}"),
            RelayEnd::PlatformGone => formatter.write_str("platform_gone"),
            RelayEnd::PlatformDead => formatter.write_str("platform_dead"),
            RelayEnd::PlatformStalled => formatter.write_str("platform_stalled"),
            RelayEnd::PlatformFrame => formatter.write_str("platform_frame"),
            RelayEnd::StepCap => formatter.write_str("step_cap"),
        }
    }
}


/// A socket that can no longer be written; the error behind it can hold terminal bytes and is dropped.
#[derive(Debug)]
pub struct Cut;


impl From<axum::Error> for Cut {
    fn from(_error: axum::Error) -> Self {
        Cut
    }
}


impl From<SocketError> for Cut {
    fn from(_error: SocketError) -> Self {
        Cut
    }
}


/// One message of a side; no `Debug`, it holds terminal bytes.
pub enum Incoming {
    Data(Bytes),
    Alive,
    Text,
    Closed,
    Lost,
}


pub enum Outgoing {
    Data(Bytes),
    Ping,
    Close,
}


/// One socket, without the type of its stream.
pub struct RelaySide {
    pub reads: RelayReads,
    pub writes: RelayWrites,
}


/// What a relay holds until both sides are gone; the web session is the one of the permit.
pub struct RelayRun {
    pub state: SharedWeb,
    pub permit: RelayPermit,
    pub session_id: String,
    pub max_steps: u64,
}


/// The word for each way a direction can end.
#[derive(Clone, Copy)]
pub struct LaneEnds {
    pub closed: RelayEnd,
    pub lost: RelayEnd,
    pub dead: RelayEnd,
    pub text: RelayEnd,
    pub stalled: RelayEnd,
    pub cut: RelayEnd,
}


/// One direction: it reads a side, and writes to the other and pings it.
pub struct Lane<'a> {
    pub reads: &'a mut RelayReads,
    pub writes: &'a mut RelayWrites,
    pub judge: JudgeFn<'a>,
    pub ends: LaneEnds,
    pub send_limit: Duration,
    pub max_steps: u64,
    pub passed: &'a AtomicU64,
    pub ping: Interval,
    pub silence: Duration,
}


pub enum Turn {
    Ping,
    Read(Incoming),
    Silent,
}


pub const FROM_BROWSER: LaneEnds = LaneEnds {
    closed: RelayEnd::BrowserClosed,
    lost: RelayEnd::BrowserLost,
    dead: RelayEnd::BrowserDead,
    text: RelayEnd::BrowserFrame,
    stalled: RelayEnd::PlatformStalled,
    cut: RelayEnd::PlatformGone,
};


pub const FROM_PLATFORM: LaneEnds = LaneEnds {
    closed: RelayEnd::PlatformGone,
    lost: RelayEnd::PlatformGone,
    dead: RelayEnd::PlatformDead,
    text: RelayEnd::PlatformFrame,
    stalled: RelayEnd::SlowClient,
    cut: RelayEnd::BrowserLost,
};


/// A relay with the production bound.
pub fn relay_run(state: SharedWeb, permit: RelayPermit, session_id: String) -> RelayRun {
    RelayRun {
        state,
        permit,
        session_id,
        max_steps: MAX_RELAY_STEPS,
    }
}


/// The code and the reason of a close are dropped here.
pub fn from_browser(message: BrowserMessage) -> Incoming {
    match message {
        BrowserMessage::Binary(data) => Incoming::Data(data),
        BrowserMessage::Ping(_) | BrowserMessage::Pong(_) => Incoming::Alive,
        BrowserMessage::Text(_) => Incoming::Text,
        BrowserMessage::Close(_) => Incoming::Closed,
    }
}


pub fn from_platform(message: PlatformMessage) -> Incoming {
    match message {
        PlatformMessage::Binary(data) => Incoming::Data(data),
        PlatformMessage::Ping(_) | PlatformMessage::Pong(_) | PlatformMessage::Frame(_) => Incoming::Alive,
        PlatformMessage::Text(_) => Incoming::Text,
        PlatformMessage::Close(_) => Incoming::Closed,
    }
}


pub fn to_browser(piece: Outgoing) -> BrowserMessage {
    match piece {
        Outgoing::Data(data) => BrowserMessage::Binary(data),
        Outgoing::Ping => BrowserMessage::Ping(Bytes::new()),
        Outgoing::Close => BrowserMessage::Close(None),
    }
}


pub fn to_platform(piece: Outgoing) -> PlatformMessage {
    match piece {
        Outgoing::Data(data) => PlatformMessage::Binary(data),
        Outgoing::Ping => PlatformMessage::Ping(Bytes::new()),
        Outgoing::Close => PlatformMessage::Close(None),
    }
}


pub fn browser_side(socket: WebSocket) -> RelaySide {
    let (writes, reads) = socket.split();
    RelaySide {
        reads: Box::pin(reads.map(|message| message.map_or(Incoming::Lost, from_browser))),
        writes: Box::pin(writes.with(|piece| ready(Ok::<_, Cut>(to_browser(piece))))),
    }
}


pub fn platform_side<Link>(socket: WebSocketStream<Link>) -> RelaySide
where
    Link: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (writes, reads) = socket.split();
    RelaySide {
        reads: Box::pin(reads.map(|message| message.map_or(Incoming::Lost, from_platform))),
        writes: Box::pin(writes.with(|piece| ready(Ok::<_, Cut>(to_platform(piece))))),
    }
}


/// Judges a message of the browser by its first byte and its length; the platform checks the rest.
pub fn judge_browser(data: Bytes) -> Result<Bytes, RelayEnd> {
    match (data.first().copied(), data.len()) {
        (Some(TAG_DATA), MIN_DATA_BYTES..=MAX_WIRE_BYTES) | (Some(TAG_RESIZE), RESIZE_BYTES) => Ok(data),
        (Some(TAG_CLOSE), CLOSE_BYTES) => Err(RelayEnd::BrowserClosed),
        _bad => Err(RelayEnd::BrowserFrame),
    }
}


/// An end message is never passed on as it is: web-ui builds its own from the end.
pub fn judge_platform(data: Bytes) -> Result<Bytes, RelayEnd> {
    let end = match data.as_ref() {
        [TAG_DATA, ..] => None,
        [TAG_END, reason] if PLATFORM_REASONS.contains(reason) => Some(RelayEnd::PlatformEnded(*reason)),
        _bad => Some(RelayEnd::PlatformFrame),
    };
    end.map_or(Ok(data), Err)
}


/// What the browser is told; an end that it made itself has no reason.
pub fn reason_for_browser(end: RelayEnd) -> Option<u8> {
    match end {
        RelayEnd::PlatformEnded(reason) => Some(reason),
        RelayEnd::PlatformGone | RelayEnd::PlatformDead | RelayEnd::PlatformStalled => Some(REASON_CHANNEL_DEAD),
        RelayEnd::PlatformFrame | RelayEnd::StepCap => Some(REASON_UNKNOWN),
        RelayEnd::SlowClient => Some(REASON_SLOW_CLIENT),
        RelayEnd::SessionEnded => Some(REASON_SESSION_ENDED),
        RelayEnd::BrowserClosed | RelayEnd::BrowserLost | RelayEnd::BrowserDead | RelayEnd::BrowserFrame => None,
    }
}


pub fn browser_words(end: RelayEnd) -> Option<Bytes> {
    reason_for_browser(end).map(|reason| Bytes::from(vec![TAG_END, reason]))
}


/// Every end that did not come from the platform is told to it as a close of the user.
pub fn platform_words(end: RelayEnd) -> Option<Bytes> {
    match end {
        RelayEnd::PlatformEnded(_) | RelayEnd::PlatformGone => None,
        _ours => Some(Bytes::from(vec![TAG_CLOSE])),
    }
}


/// The last message to a side that already took none in time has the short deadline.
pub fn last_limit(end: RelayEnd, stuck: RelayEnd, usual: u64) -> Duration {
    Duration::from_secs(if end == stuck { RELAY_CLOSE_SECONDS } else { usual })
}


/// The next event of a direction: the ping is due once a period, so it starves nothing, and a message that is ready wins over the silence.
pub async fn next_turn(lane: &mut Lane<'_>) -> Turn {
    let began = Instant::now();
    let allowed = Duration::from_secs(RELAY_DEAD_SECONDS).saturating_sub(lane.silence);
    let turn = tokio::select! {
        biased;
        _tick = lane.ping.tick() => Turn::Ping,
        message = lane.reads.next() => Turn::Read(message.unwrap_or(Incoming::Lost)),
        () = sleep(allowed) => Turn::Silent,
    };
    lane.silence += began.elapsed();
    turn
}


/// One message leaves, flush included, before the next one is read.
pub async fn pass_on(lane: &mut Lane<'_>, piece: Outgoing) -> Result<(), RelayEnd> {
    timeout(lane.send_limit, lane.writes.send(piece))
        .await
        .map_err(|_elapsed| lane.ends.stalled)?
        .map_err(|_cut| lane.ends.cut)
}


pub async fn apply_message(lane: &mut Lane<'_>, message: Incoming) -> Result<(), RelayEnd> {
    lane.silence = Duration::ZERO;
    match message {
        Incoming::Data(data) => {
            let piece = (lane.judge)(data)?;
            let length = u64::try_from(piece.len()).unwrap_or(u64::MAX);
            pass_on(lane, Outgoing::Data(piece)).await?;
            lane.passed.fetch_add(length, Ordering::Relaxed);
            Ok(())
        }
        Incoming::Alive => Ok(()),
        Incoming::Text => Err(lane.ends.text),
        Incoming::Closed => Err(lane.ends.closed),
        Incoming::Lost => Err(lane.ends.lost),
    }
}


pub async fn apply_turn(lane: &mut Lane<'_>, turn: Turn) -> Result<(), RelayEnd> {
    match turn {
        Turn::Ping => pass_on(lane, Outgoing::Ping).await,
        Turn::Read(message) => apply_message(lane, message).await,
        Turn::Silent => Err(lane.ends.dead),
    }
}


pub async fn run_lane(mut lane: Lane<'_>) -> RelayEnd {
    let running = AtomicBool::new(true);
    let mut end = None;
    for _step in (0..lane.max_steps).take_while(|_step| running.load(Ordering::Relaxed)) {
        let turn = next_turn(&mut lane).await;
        end = apply_turn(&mut lane, turn).await.err();
        running.store(end.is_none(), Ordering::Relaxed);
    }
    end.unwrap_or_else(|| {
        warn!("a terminal relay reached its step cap");
        RelayEnd::StepCap
    })
}


pub fn every(seconds: u64) -> Interval {
    let period = Duration::from_secs(seconds);
    interval_at(Instant::now() + period, period)
}


/// Resolves at the first tick that finds the web session gone; it waits for neither direction.
pub async fn watch_session(run: &RelayRun) -> RelayEnd {
    let mut tick = every(RELAY_SESSION_SECONDS);
    let alive = AtomicBool::new(true);
    for _tick in (0..MAX_RELAY_STEPS).take_while(|_tick| alive.load(Ordering::Relaxed)) {
        tick.tick().await;
        alive.store(session_lives(&run.state, &run.permit.seat.session_key), Ordering::Relaxed);
    }
    RelayEnd::SessionEnded
}


/// Both directions and the watch of the web session run in one task, in a random order at each turn; the first end is the end.
pub async fn carry(run: &RelayRun, browser: &mut RelaySide, platform: &mut RelaySide, typed: &AtomicU64, shown: &AtomicU64) -> RelayEnd {
    let judge_typed = |data: Bytes| {
        if session_lives(&run.state, &run.permit.seat.session_key) {
            judge_browser(data)
        } else {
            Err(RelayEnd::SessionEnded)
        }
    };
    let from_browser_lane = Lane {
        reads: &mut browser.reads,
        writes: &mut platform.writes,
        judge: &judge_typed,
        ends: FROM_BROWSER,
        send_limit: Duration::from_secs(PLATFORM_SEND_SECONDS),
        max_steps: run.max_steps,
        passed: typed,
        ping: every(RELAY_PING_SECONDS),
        silence: Duration::ZERO,
    };
    let from_platform_lane = Lane {
        reads: &mut platform.reads,
        writes: &mut browser.writes,
        judge: &judge_platform,
        ends: FROM_PLATFORM,
        send_limit: Duration::from_secs(BROWSER_SEND_SECONDS),
        max_steps: run.max_steps,
        passed: shown,
        ping: every(RELAY_PING_SECONDS),
        silence: Duration::ZERO,
    };
    tokio::select! {
        end = run_lane(from_browser_lane) => end,
        end = run_lane(from_platform_lane) => end,
        end = watch_session(run) => end,
    }
}


/// Our close, or the reply to the peer's, then what still comes is discarded until the peer is gone.
pub async fn shake(side: RelaySide) {
    let RelaySide { reads, mut writes } = side;
    let asked = writes.send(Outgoing::Close).await.is_ok();
    debug!(asked, "terminal relay close frame");
    reads.for_each(|_discarded| ready(())).await;
}


/// Says the last words within `limit`, then closes; a side that does not take them is cut.
pub async fn part(mut side: RelaySide, words: Option<Bytes>, limit: Duration) {
    let heard = match words {
        Some(last) => matches!(timeout(limit, side.writes.send(Outgoing::Data(last))).await, Ok(Ok(()))),
        None => true,
    };
    let answered = heard && timeout(Duration::from_secs(RELAY_CLOSE_SECONDS), shake(side)).await.is_ok();
    debug!(heard, answered, "terminal relay side closed");
}


/// Runs one terminal to its end; the permit is freed once both sides are gone.
pub async fn relay(run: RelayRun, mut browser: RelaySide, mut platform: RelaySide) -> RelayEnd {
    let began = Instant::now();
    let (typed, shown) = (AtomicU64::new(0), AtomicU64::new(0));
    let session_id = run.session_id.as_str();
    info!(session_id, "terminal relay started");
    let end = if session_lives(&run.state, &run.permit.seat.session_key) {
        carry(&run, &mut browser, &mut platform, &typed, &shown).await
    } else {
        RelayEnd::SessionEnded
    };
    let word = end.to_string();
    let seconds = began.elapsed().as_secs();
    let (typed_bytes, shown_bytes) = (typed.into_inner(), shown.into_inner());
    info!(session_id, end = word, seconds, typed_bytes, shown_bytes, "terminal relay ended");
    let browser_limit = last_limit(end, RelayEnd::SlowClient, BROWSER_SEND_SECONDS);
    let platform_limit = last_limit(end, RelayEnd::PlatformStalled, PLATFORM_SEND_SECONDS);
    tokio::join!(
        part(browser, browser_words(end), browser_limit),
        part(platform, platform_words(end), platform_limit),
    );
    end
}
