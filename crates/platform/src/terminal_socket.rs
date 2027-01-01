//! The pump of one terminal WebSocket: caps, ping, deadlines and input budget; it knows no ticket, no NATS and no recording.
#![cfg(unix)]


use crate::terminal_bridge::MAX_SESSION_STEPS;
use crate::terminal_recheck::RECHECK_LOST;
use crate::terminal_wire::{decode_client, encode_end, encode_output, ClientFrame, ClientItem, MAX_WIRE_BYTES};
use crate::types::EndCause;
use agent_channel::model::ShellMeter;
use agent_channel::shell::{fresh_meter, meter_frame};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use bytes::Bytes;
use futures_util::{FutureExt, StreamExt};
use remote_shell::session::CloseReason;
use std::fmt;
use std::future::ready;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{channel, Receiver, Sender};
use tokio::sync::oneshot;
use tokio::time::{interval_at, sleep, sleep_until, timeout, Instant, Interval};
use zeroize::Zeroizing;


/// Bytes tungstenite reads at once, and keeps for each idle socket.
pub const READ_BUFFER_BYTES: usize = 16_384;


/// Bytes buffered before the socket is written to; every send flushes anyway.
pub const WRITE_BUFFER_BYTES: usize = 65_536;


/// Above the write buffer plus one message; tungstenite asserts that it is above the write buffer.
pub const MAX_WRITE_BUFFER_BYTES: usize = 262_144;


pub const PING_SECONDS: u64 = 15;


/// No message of any kind for this long, counted only while the pump could read, ends the socket.
pub const DEAD_SECONDS: u64 = 20;


/// Every message to the client leaves within this, or the socket ends.
pub const SEND_SECONDS: u64 = 10;


/// A client message waits this long for room in the input queue.
pub const ROOM_SECONDS: u64 = 10;


/// The whole close handshake, from our close frame to the client's.
pub const CLOSE_SECONDS: u64 = 5;


/// Client items waiting for the session: 2 MiB at most.
pub const INPUT_ITEMS: usize = 32;


/// Output frames waiting for the client: 2 MiB at most.
pub const OUTPUT_FRAMES: usize = 32;


/// Why a socket ended; the word is the only thing logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PumpEnd {
    ClientClosed,
    Ended,
    Dead,
    SlowClient,
    Stalled,
    OverBudget,
    BadFrame,
    Broken,
    Revoked,
}


impl fmt::Display for PumpEnd {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            PumpEnd::ClientClosed => "client_closed",
            PumpEnd::Ended => "ended",
            PumpEnd::Dead => "dead",
            PumpEnd::SlowClient => "slow_client",
            PumpEnd::Stalled => "stalled",
            PumpEnd::OverBudget => "over_budget",
            PumpEnd::BadFrame => "bad_frame",
            PumpEnd::Broken => "broken",
            PumpEnd::Revoked => "revoked",
        })
    }
}


/// The pump's side of one session; the end reason has its own channel, so a full output queue never loses it.
pub struct PumpEnds {
    pub input: Sender<ClientItem>,
    pub output: Receiver<Zeroizing<Vec<u8>>>,
    pub end: oneshot::Receiver<CloseReason>,
    pub pump_end: oneshot::Sender<PumpEnd>,
    pub max_steps: u64,
}


/// The session's side: it sends the reason first, then drops `output`, which is what ends the pump; `pump_end` holds the pump's own end before its halves are dropped.
pub struct SessionSide {
    pub input: Receiver<ClientItem>,
    pub output: Sender<Zeroizing<Vec<u8>>>,
    pub end: oneshot::Sender<CloseReason>,
    pub pump_end: oneshot::Receiver<PumpEnd>,
}


/// The word that ends the right to one socket, and where the pump writes it when it ended the session; `session` is for the log.
pub struct Revocation {
    pub word: oneshot::Receiver<&'static str>,
    pub cause: EndCause,
    pub session: String,
}


/// What the pump keeps between two events.
pub struct PumpState {
    pub socket: WebSocket,
    pub ends: PumpEnds,
    pub ping: Interval,
    pub meter: ShellMeter,
    pub silence: Duration,
    pub pending: Option<ClientItem>,
    pub room_deadline: Instant,
}


/// One turn of the pump; `Read(None)` is a socket that can no longer be read.
pub enum PumpEvent {
    Read(Option<Message>),
    Output(Option<Zeroizing<Vec<u8>>>),
    Room,
    Ping,
    Silent,
}


/// The size caps of a terminal socket, set before its first byte is read.
pub fn terminal_upgrade(upgrade: WebSocketUpgrade) -> WebSocketUpgrade {
    upgrade
        .max_frame_size(MAX_WIRE_BYTES)
        .max_message_size(MAX_WIRE_BYTES)
        .read_buffer_size(READ_BUFFER_BYTES)
        .write_buffer_size(WRITE_BUFFER_BYTES)
        .max_write_buffer_size(MAX_WRITE_BUFFER_BYTES)
}


/// Both sides of one session, with the production bounds.
pub fn terminal_channels() -> (PumpEnds, SessionSide) {
    let (input_sender, input) = channel(INPUT_ITEMS);
    let (output, output_receiver) = channel(OUTPUT_FRAMES);
    let (end, end_receiver) = oneshot::channel();
    let (pump_end_sender, pump_end) = oneshot::channel();
    let ends = PumpEnds {
        input: input_sender,
        output: output_receiver,
        end: end_receiver,
        pump_end: pump_end_sender,
        max_steps: MAX_SESSION_STEPS,
    };
    let side = SessionSide {
        input,
        output,
        end,
        pump_end,
    };
    (ends, side)
}


pub fn start_state(socket: WebSocket, ends: PumpEnds) -> PumpState {
    let now = Instant::now();
    let period = Duration::from_secs(PING_SECONDS);
    PumpState {
        socket,
        ends,
        ping: interval_at(now + period, period),
        meter: fresh_meter(now.into_std()),
        silence: Duration::ZERO,
        pending: None,
        room_deadline: now,
    }
}


/// Sends one message, flush included, under `SEND_SECONDS`; neither error is kept, both may hold peer bytes.
pub async fn send_message(socket: &mut WebSocket, message: Message) -> Result<(), PumpEnd> {
    timeout(Duration::from_secs(SEND_SECONDS), socket.send(message))
        .await
        .map_err(|_elapsed| PumpEnd::SlowClient)?
        .map_err(|_unusable| PumpEnd::Broken)
}


/// The next event, at random among those ready, so a flood on one branch never starves another; the socket is read only while no item waits for room.
pub async fn next_event(state: &mut PumpState) -> PumpEvent {
    let began = Instant::now();
    let waiting = state.pending.is_some();
    let allowed = Duration::from_secs(DEAD_SECONDS).saturating_sub(state.silence);
    let event = tokio::select! {
        message = state.socket.recv(), if !waiting => PumpEvent::Read(message.and_then(Result::ok)),
        () = sleep(allowed), if !waiting => PumpEvent::Silent,
        _permit = state.ends.input.reserve(), if waiting => PumpEvent::Room,
        () = sleep_until(state.room_deadline), if waiting => PumpEvent::Room,
        frame = state.ends.output.recv() => PumpEvent::Output(frame),
        _tick = state.ping.tick() => PumpEvent::Ping,
    };
    if !waiting {
        state.silence += began.elapsed();
    }
    event
}


/// Meters one client message, pings included; its item then waits for room in the input queue.
pub fn take_message(state: &mut PumpState, message: Message) -> Result<(), PumpEnd> {
    let now = Instant::now();
    state.silence = Duration::ZERO;
    let length = match &message {
        Message::Text(text) => text.len(),
        Message::Binary(data) | Message::Ping(data) | Message::Pong(data) => data.len(),
        Message::Close(_) => 0,
    };
    state.meter = meter_frame(state.meter, now.into_std(), length).map_err(|_bound| PumpEnd::OverBudget)?;
    match message {
        Message::Binary(data) => match decode_client(&data).ok_or(PumpEnd::BadFrame)? {
            ClientFrame::Item(item) => {
                state.pending = Some(item);
                state.room_deadline = now + Duration::from_secs(ROOM_SECONDS);
                Ok(())
            }
            ClientFrame::Close => Err(PumpEnd::ClientClosed),
        },
        Message::Text(_) => Err(PumpEnd::BadFrame),
        Message::Ping(_) | Message::Pong(_) => Ok(()),
        Message::Close(_) => Err(PumpEnd::ClientClosed),
    }
}


/// The waiting item leaves if there is room, whichever of the room and its deadline came first; a session that no longer listens discards it, its end is on the way.
pub fn hand_over(state: &mut PumpState) -> Result<(), PumpEnd> {
    match state.pending.take().map(|item| state.ends.input.try_send(item)) {
        Some(Err(TrySendError::Full(_item))) => Err(PumpEnd::Stalled),
        _sent_or_unheard => Ok(()),
    }
}


/// The last read of a socket silent for too long: a message that is ready wins over the timer.
pub fn last_read(socket: &mut WebSocket) -> Result<Message, PumpEnd> {
    socket
        .recv()
        .now_or_never()
        .ok_or(PumpEnd::Dead)?
        .and_then(Result::ok)
        .ok_or(PumpEnd::Broken)
}


pub async fn apply_event(state: &mut PumpState, event: PumpEvent) -> Result<(), PumpEnd> {
    match event {
        PumpEvent::Read(message) => take_message(state, message.ok_or(PumpEnd::Broken)?),
        PumpEvent::Silent => {
            let message = last_read(&mut state.socket)?;
            take_message(state, message)
        }
        PumpEvent::Room => hand_over(state),
        PumpEvent::Output(frame) => {
            let data = frame.ok_or(PumpEnd::Ended)?;
            send_message(&mut state.socket, Message::Binary(encode_output(&data))).await
        }
        PumpEvent::Ping => send_message(&mut state.socket, Message::Ping(Bytes::new())).await,
    }
}


pub fn end_of(end: &Mutex<Option<PumpEnd>>) -> Option<PumpEnd> {
    *end.lock().unwrap_or_else(PoisonError::into_inner)
}


/// Runs the socket until its end; past `max_steps` it is `Broken`.
pub async fn run_steps(state: &mut PumpState) -> PumpEnd {
    let end = Mutex::new(None);
    for _step in (0..state.ends.max_steps).take_while(|_step| end_of(&end).is_none()) {
        let event = next_event(state).await;
        let outcome = apply_event(state, event).await;
        *end.lock().unwrap_or_else(PoisonError::into_inner) = outcome.err();
    }
    end_of(&end).unwrap_or(PumpEnd::Broken)
}


/// Our close frame, or the reply to the client's, then what the client still sends is discarded until its own close.
pub async fn shake(mut socket: WebSocket) {
    let asked = socket.send(Message::Close(None)).await.is_ok();
    tracing::debug!(asked, "terminal close frame");
    socket.take_while(|message| ready(message.is_ok())).for_each(|_discarded| ready(())).await;
}


pub async fn close_socket(socket: WebSocket) {
    let answered = timeout(Duration::from_secs(CLOSE_SECONDS), shake(socket)).await.is_ok();
    tracing::debug!(answered, "terminal close handshake");
}


/// What the client still gets: the reason of an ended or revoked session, then the close; a socket that is dead, slow or broken is cut.
pub async fn finish(mut socket: WebSocket, end: PumpEnd, reason: CloseReason) -> PumpEnd {
    let told = if matches!(end, PumpEnd::Ended | PumpEnd::Revoked) {
        send_message(&mut socket, Message::Binary(encode_end(reason))).await
    } else {
        Ok(())
    };
    let last = told.err().unwrap_or(end);
    match last {
        PumpEnd::Dead | PumpEnd::SlowClient | PumpEnd::Broken => drop(socket),
        PumpEnd::ClientClosed | PumpEnd::Ended | PumpEnd::Stalled | PumpEnd::OverBudget | PumpEnd::BadFrame | PumpEnd::Revoked => {
            close_socket(socket).await;
        }
    }
    last
}


/// Runs the socket to its own end or to the word that revokes it, which comes first and cuts a blocked send too; checks that are gone without a word revoke it as well.
pub async fn run_watched(state: &mut PumpState, word: oneshot::Receiver<&'static str>) -> (PumpEnd, Option<&'static str>) {
    tokio::select! {
        biased;
        told = word => (PumpEnd::Revoked, Some(told.unwrap_or(RECHECK_LOST))),
        end = run_steps(state) => (end, None),
    }
}


/// Writes why the terminal was taken from its user, once, for the close record and the log.
pub fn note_cause(cause: &EndCause, session: &str, word: &'static str) {
    let first = cause.set(word).is_ok();
    tracing::warn!(session, first, terminal_revoked = word);
}


/// Runs one terminal socket to its end; the session's halves are dropped before the last words to the client, so the session never waits for it. A session that had already told its own end keeps it: no cause is written then.
pub async fn pump(socket: WebSocket, ends: PumpEnds, revocation: Revocation) -> PumpEnd {
    let Revocation { word, cause, session } = revocation;
    let mut state = start_state(socket, ends);
    let (end, revoked) = run_watched(&mut state, word).await;
    let PumpState {
        socket: closing,
        ends: held,
        pending,
        ..
    } = state;
    let PumpEnds {
        input,
        output,
        end: mut told,
        pump_end,
        ..
    } = held;
    let own_end = told.try_recv().ok();
    if let Some(taken) = revoked.filter(|_word| own_end.is_none()) {
        note_cause(&cause, &session, taken);
    }
    let session_heard = pump_end.send(end).is_ok();
    drop(input);
    drop(output);
    drop(pending);
    let last = finish(closing, end, own_end.unwrap_or(CloseReason::ChannelDead)).await;
    let log_word = last.to_string();
    tracing::info!(session_heard, terminal_socket_end = log_word);
    last
}
