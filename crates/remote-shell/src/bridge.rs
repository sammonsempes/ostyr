use crate::bridge_model::{
    BridgeEvent, BridgeOutcome, Ends, Live, RowClose, StaleSweep, AUDIT_CLOSE_UNRECORDED, MAX_BRIDGE_EVENTS, MAX_CLOSE_ATTEMPTS, MAX_TERMINAL_SIDE,
    MIN_TERMINAL_SIDE, NOTE_OVERSIZED,
};
use crate::error::StoreError;
use crate::open::MAX_CLOCK_SKEW_SECONDS;
use crate::open_store::close_without_recording;
use crate::policy::{policy_of, ValidatedPolicy};
use crate::recording::{close, new_writer, push, Direction, Header, Limits, Trailer, MAX_FRAME_BYTES};
use crate::session::{session_step, CloseReason, SessionEvent, SessionState};
use crate::sign::SIGN_LIFETIME_SECONDS;
use crate::store::reason_token;
use crate::store_model::{CloseRecord, SessionRow, Statement};
use crate::types::{Row, Seconds};
use core_pg::scope::TenantScope;
use std::future::Future;
use std::io::Write;
use std::ops::ControlFlow;


pub fn session_event_of(event: &BridgeEvent) -> SessionEvent {
    match event {
        BridgeEvent::BrowserInput(_bytes) => SessionEvent::Input,
        BridgeEvent::AgentData(_bytes) => SessionEvent::Output,
        BridgeEvent::BrowserResize { .. } | BridgeEvent::Tick => SessionEvent::Tick,
        BridgeEvent::AgentEnded | BridgeEvent::BrowserClose => SessionEvent::UserClose,
        BridgeEvent::BrowserDead | BridgeEvent::ChannelDead => SessionEvent::ChannelDead,
    }
}


pub fn is_open(state: SessionState) -> bool {
    matches!(state, SessionState::Open { .. })
}


/// Ends the session with a terminal event; a session already closed keeps its first reason.
pub fn fail(live: &mut Live<'_, '_>, event: SessionEvent, now: Seconds) {
    live.state = session_step(live.policy, live.state, event, now);
}


/// The recording takes the bytes first; only a recorded chunk is forwarded, and either failure ends the session.
pub fn carry(live: &mut Live<'_, '_>, direction: Direction, bytes: &[u8], now: Seconds) {
    if bytes.len() > MAX_FRAME_BYTES {
        live.note = Some(NOTE_OVERSIZED);
        fail(live, SessionEvent::ChannelDead, now);
    } else if let Err(error) = push(&mut live.writer, direction, bytes, now) {
        let cause = error.to_string();
        tracing::warn!(recording_push_failed = cause);
        fail(live, SessionEvent::RecordingFailed, now);
    } else if forward(live, direction, bytes).is_err() {
        fail(live, SessionEvent::ChannelDead, now);
    }
}


pub fn forward(live: &mut Live<'_, '_>, direction: Direction, bytes: &[u8]) -> Result<(), crate::bridge_model::PeerGone> {
    match direction {
        Direction::In => (live.ends.to_agent)(bytes),
        Direction::Out => (live.ends.to_browser)(bytes),
    }
}


/// A size outside 1 to 1 000 per side is refused alone: counted, never forwarded, the session goes on.
pub fn resize(live: &mut Live<'_, '_>, (cols, rows): (u32, u32), now: Seconds) {
    let sides = MIN_TERMINAL_SIDE..=MAX_TERMINAL_SIDE;
    if !sides.contains(&cols) || !sides.contains(&rows) {
        live.resizes_refused = live.resizes_refused.saturating_add(1);
    } else if (live.ends.resize)(cols, rows).is_err() {
        fail(live, SessionEvent::ChannelDead, now);
    }
}


pub fn relay(live: &mut Live<'_, '_>, event: &BridgeEvent, now: Seconds) {
    match event {
        BridgeEvent::AgentData(bytes) => carry(live, Direction::Out, bytes, now),
        BridgeEvent::BrowserInput(bytes) => carry(live, Direction::In, bytes, now),
        BridgeEvent::BrowserResize { cols, rows } => resize(live, (*cols, *rows), now),
        BridgeEvent::AgentEnded | BridgeEvent::BrowserClose | BridgeEvent::BrowserDead | BridgeEvent::ChannelDead | BridgeEvent::Tick => {}
    }
}


/// The session's own limits decide first (`session_step`); only a session still open relays the event.
pub fn handle(live: &mut Live<'_, '_>, event: &BridgeEvent) {
    let now = (live.ends.now)();
    live.state = session_step(live.policy, live.state, session_event_of(event), now);
    if is_open(live.state) {
        relay(live, event, now);
    }
}


/// Runs until the session closes; a bridge that outlives `MAX_BRIDGE_EVENTS` events ends `ChannelDead`.
pub fn drive(live: &mut Live<'_, '_>, cap: u64) {
    let finished = (0..cap).try_for_each(|_event_number| {
        if is_open(live.state) {
            let event = (live.ends.next_event)();
            handle(live, &event);
            ControlFlow::Continue(())
        } else {
            ControlFlow::Break(())
        }
    });
    if finished.is_continue() {
        let now = (live.ends.now)();
        fail(live, SessionEvent::ChannelDead, now);
    }
}


/// Tries the close at most `MAX_CLOSE_ATTEMPTS` times; the attempt number that worked.
pub fn close_with_retry(attempt: &mut dyn FnMut() -> Result<(), StoreError>) -> Option<u32> {
    (1..=MAX_CLOSE_ATTEMPTS).find(|number| {
        attempt()
            .map_err(|error| {
                let cause = error.to_string();
                tracing::warn!(close_row_failed = cause, attempt = number);
            })
            .is_ok()
    })
}


/// A row that stayed open after every attempt is audited: the recording, when there is one, stays on disk.
pub fn settled(ends: &mut Ends<'_>, session_id: &str, attempts: Option<u32>) -> RowClose {
    match attempts {
        Some(number) => RowClose::Closed { attempts: number },
        None => {
            tracing::error!(close_unrecorded = session_id);
            (ends.audit)(AUDIT_CLOSE_UNRECORDED, session_id);
            RowClose::Unrecorded
        }
    }
}


pub fn reason_of(state: SessionState) -> CloseReason {
    match state {
        SessionState::Closed(reason) => reason,
        SessionState::Open { .. } => CloseReason::ChannelDead,
    }
}


pub fn bare_outcome(ends: &mut Ends<'_>, header: &Header, reason: CloseReason, closed_at: Seconds) -> BridgeOutcome {
    let at = closed_at.max(header.opened_at);
    let attempts = close_with_retry(&mut || (ends.close_bare)(reason, at));
    let row = settled(ends, &header.session_id, attempts);
    BridgeOutcome {
        reason,
        trailer_reason: reason_token(reason).to_owned(),
        final_hash: None,
        frames: 0,
        bytes: 0,
        row,
        resizes_refused: 0,
    }
}


/// The trailer, the final hash and the one close of the register row; no trailer means a recording-less close.
pub fn finish(mut live: Live<'_, '_>) -> BridgeOutcome {
    let reason = reason_of(live.state);
    let trailer_reason = live.note.unwrap_or(reason_token(reason));
    let at = (live.ends.now)().max(live.writer.last_at);
    match close(&mut live.writer, trailer_reason, at) {
        Ok(final_hash) => {
            let frames = live.writer.next_seq;
            let bytes = live.writer.bytes;
            let record = CloseRecord {
                header: live.header.clone(),
                reason,
                trailer: Trailer {
                    seq: frames.saturating_sub(1),
                    at,
                    reason: trailer_reason.to_owned(),
                },
                final_hash,
                frames,
                bytes,
            };
            let attempts = close_with_retry(&mut || (live.ends.close_row)(&record));
            let row = settled(&mut live.ends, &live.header.session_id, attempts);
            BridgeOutcome {
                reason,
                trailer_reason: trailer_reason.to_owned(),
                final_hash: Some(final_hash),
                frames,
                bytes,
                row,
                resizes_refused: live.resizes_refused,
            }
        }
        Err(error) => {
            let cause = error.to_string();
            tracing::warn!(recording_trailer_failed = cause);
            let frames = live.writer.next_seq;
            let bytes = live.writer.bytes;
            let bare = bare_outcome(&mut live.ends, &live.header, reason, at);
            BridgeOutcome {
                frames,
                bytes,
                resizes_refused: live.resizes_refused,
                ..bare
            }
        }
    }
}


/// Drives one session: header first, every byte recorded before it is forwarded, one close of the register row at the end.
pub fn run_bridge<'run>(policy: &'run ValidatedPolicy, header: &Header, limits: Limits, write: &mut dyn Write, ends: Ends<'run>) -> BridgeOutcome {
    run_bridge_capped(policy, header, limits, write, ends, MAX_BRIDGE_EVENTS)
}


/// `run_bridge` with its event cap given, so a test reaches the cap without a billion events.
pub fn run_bridge_capped<'run>(
    policy: &'run ValidatedPolicy,
    header: &Header,
    limits: Limits,
    write: &mut dyn Write,
    mut ends: Ends<'run>,
    cap: u64,
) -> BridgeOutcome {
    match new_writer(write, header, limits) {
        Ok(writer) => {
            let mut live = Live {
                policy,
                header: header.clone(),
                writer,
                ends,
                state: SessionState::Open {
                    opened_at: header.opened_at,
                    last_activity: header.opened_at,
                },
                note: None,
                resizes_refused: 0,
            };
            drive(&mut live, cap);
            finish(live)
        }
        Err(error) => {
            let cause = error.to_string();
            tracing::warn!(recording_header_failed = cause);
            let at = (ends.now)();
            bare_outcome(&mut ends, header, CloseReason::RecordingFailed, at)
        }
    }
}


/// An open row older than its order's lifetime, the longest session and the clock skew is a crashed bridge's; overflow is never stale.
pub fn is_stale(row: &SessionRow, policy: &ValidatedPolicy, now: Seconds) -> bool {
    let longest = i64::try_from(policy_of(policy).max_duration_seconds).ok();
    let deadline = longest
        .and_then(|seconds| row.opened_at.checked_add(seconds))
        .and_then(|time| time.checked_add(SIGN_LIFETIME_SECONDS))
        .and_then(|time| time.checked_add(MAX_CLOCK_SKEW_SECONDS));
    row.closed_at.is_none() && deadline.is_some_and(|limit| now > limit)
}


/// Closes every stale open row `abandoned`, once each; a row that fails is counted and the sweep goes on.
pub async fn close_stale<Executor, Pending>(
    exec: &mut Executor,
    scope: &TenantScope,
    rows: &[SessionRow],
    policy: &ValidatedPolicy,
    now: Seconds,
) -> StaleSweep
where
    Executor: FnMut(&TenantScope, Statement) -> Pending,
    Pending: Future<Output = Result<Vec<Row>, StoreError>>,
{
    let mut sweep = StaleSweep {
        closed: 0,
        already_closed: 0,
        failed: 0,
    };
    for row in rows.iter().filter(|row| is_stale(row, policy, now)) {
        match close_without_recording(exec, scope, &row.session_id, CloseReason::Abandoned, now).await {
            Ok(()) => sweep.closed = sweep.closed.saturating_add(1),
            Err(StoreError::AlreadyClosed { .. }) => sweep.already_closed = sweep.already_closed.saturating_add(1),
            Err(error) => {
                let cause = error.to_string();
                tracing::warn!(stale_close_failed = cause);
                sweep.failed = sweep.failed.saturating_add(1);
            }
        }
    }
    sweep
}
